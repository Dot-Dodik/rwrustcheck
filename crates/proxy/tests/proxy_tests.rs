#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::Router;
use chrono::Utc;
use ingest_push::IngestState;
use ingest_push::gzip::decompress_gzip;
use proxy::ProxyRunner;
use proxy::config::{ProxyConfig, ProxyTarget};
use proxy::ring_buffer::OfflineRingBuffer;
use shared_proto::gzip_enc::compress_gzip;
use shared_proto::{BranchMode, CheckBatch, CheckResult, CheckSource, HostState};
use state_engine::{DEFAULT_STALE_CHECK_INTERVAL, StateEngine};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use storage::db::init_in_memory_pool;
use storage::metrics::MetricBatchWriter;
use storage::repo::{
    BranchFailoverUpdate, NewBranch, UpsertHost, get_branch, insert_api_token,
    update_branch_failover_state, upsert_branch, upsert_host,
};
use tokio::net::TcpListener;
use tokio::sync::watch;

fn unique_tmp(label: &str) -> PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("rustmon_proxy_test_{label}_{ns}"))
}

#[test]
fn gzip_compress_roundtrips_through_ingest_decompressor() {
    for raw in [
        b"".as_slice(),
        b"{\"hello\":\"rustmon-proxy\"}",
        &b"{\"branch\":\"depo-sby\",\"metric\":\"bps_in\",\"val\":123456.78}\n".repeat(300),
    ] {
        let compressed = compress_gzip(raw);
        if raw.len() > 256 {
            assert!(
                compressed.len() < raw.len() / 2,
                "expected significant compression ratio on repetitive JSON"
            );
        }
        let decompressed = decompress_gzip(&compressed, 1024 * 1024).unwrap();
        assert_eq!(decompressed, raw);
    }
}

#[tokio::test]
async fn ring_buffer_enforces_500_batch_limit_and_fifo_order() {
    let dir = unique_tmp("ring500");
    let rb = OfflineRingBuffer::new(dir.clone(), 500);

    for i in 1..=505u64 {
        let batch = CheckBatch {
            batch_id: format!("b-{i}"),
            source: CheckSource::SatelliteProxy,
            branch_id: Some("depo-sby".to_string()),
            proxy_host_id: Some("proxy-sby".to_string()),
            sent_at_utc: Utc::now(),
            is_historical_replay: false,
            results: vec![CheckResult {
                host_id: "h1".to_string(),
                service_name: None,
                state: HostState::Up.as_code(),
                summary: format!("seq-{i}"),
                metrics: vec![],
                timestamp_utc: Utc::now(),
                ttl_sec: None,
            }],
        };
        rb.enqueue(&batch).await.unwrap();
    }

    assert_eq!(rb.len().await.unwrap(), 500);
    // Oldest retained batch after evicting 1..=5 must be b-6!
    let (oldest_path, oldest_batch) = rb.peek_oldest().await.unwrap().unwrap();
    assert_eq!(oldest_batch.batch_id, "b-6");
    rb.acknowledge(&oldest_path).await.unwrap();
    assert_eq!(rb.len().await.unwrap(), 499);

    let (_, next_batch) = rb.peek_oldest().await.unwrap().unwrap();
    assert_eq!(next_batch.batch_id, "b-7");

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn proxy_buffers_offline_batches_then_replays_gzip_fifo_and_recovers_branch() {
    let buf_dir = unique_tmp("e2e_buf");
    let tpl_dir = unique_tmp("e2e_tpl");
    let pool = init_in_memory_pool().await.unwrap();

    // Branch currently in FALLBACK_DIRECT waiting 2 healthy live proxy batches to recover
    upsert_branch(
        &pool,
        &NewBranch {
            id: "depo-sby".to_string(),
            name: "Depo Surabaya".to_string(),
            polling_strategy: "HYBRID_PROXY_FIRST".to_string(),
            vpn_fallback_enabled: true,
            proxy_host_id: Some("sby-proxy".to_string()),
            proxy_ttl_sec: 90,
            recovery_confirm_count: 2,
        },
    )
    .await
    .unwrap();
    update_branch_failover_state(
        &pool,
        &BranchFailoverUpdate {
            branch_id: "depo-sby".to_string(),
            current_mode: "FALLBACK_DIRECT".to_string(),
            consecutive_proxy_ok: 0,
            last_proxy_seen_utc: None,
            last_mode_change_utc: Some(Utc::now().to_rfc3339()),
        },
    )
    .await
    .unwrap();

    for hid in ["sby-proxy", "sby-app"] {
        upsert_host(
            &pool,
            &UpsertHost {
                id: hid.to_string(),
                display_name: hid.to_string(),
                folder_id: "root".to_string(),
                branch_id: Some("depo-sby".to_string()),
                parent_host_id: None,
                host_type: if hid == "sby-proxy" {
                    "satellite_proxy".to_string()
                } else {
                    "icmp_only".to_string()
                },
                ip_address: Some("127.0.0.1".to_string()),
                os_or_vendor: None,
                snmp_template: None,
                credential_id: None,
                check_interval_sec: 30,
                ttl_sec: 90,
                max_check_attempts: 1,
                tags_json: "{}".to_string(),
                is_enabled: true,
            },
        )
        .await
        .unwrap();
    }

    insert_api_token(
        &pool,
        "tok-proxy-sby",
        "Proxy SBY",
        "proxy-secret-token",
        "satellite_proxy",
        Some("depo-sby"),
        None,
    )
    .await
    .unwrap();

    // Local TCP target on LAN for proxy to probe
    let lan_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lan_addr = lan_tcp.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((_sock, _)) = lan_tcp.accept().await {}
    });

    // Phase 1: Internet WAN unreachable -> point proxy at closed ephemeral port
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let cfg_offline = ProxyConfig {
        central_url: format!("http://{dead_addr}"),
        bearer_token: "proxy-secret-token".to_string(),
        branch_id: "depo-sby".to_string(),
        proxy_host_id: Some("sby-proxy".to_string()),
        templates_dir: tpl_dir.clone(),
        buffer_dir: buf_dir.clone(),
        max_buffer_batches: 500,
        poll_interval_sec: 5,
        bypass_env_proxy: true,
        targets: vec![ProxyTarget::Tcp {
            host_id: "sby-app".to_string(),
            service_name: "ERP_Port".to_string(),
            addr: lan_addr.to_string(),
            timeout_ms: 1000,
        }],
        ..ProxyConfig::default()
    };

    let offline_runner = ProxyRunner::new(cfg_offline.clone()).await.unwrap();
    offline_runner.run_once().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    offline_runner.run_once().await.unwrap();
    assert_eq!(offline_runner.ring_buffer().len().await.unwrap(), 2);

    // Phase 2: Start central ingest server and recover connectivity
    let (metric_writer, metric_worker) = MetricBatchWriter::spawn_default(pool.clone());
    let engine = StateEngine::load_from_db(pool.clone(), None).await.unwrap();
    let (eng_shutdown_tx, eng_shutdown_rx) = watch::channel(false);
    let (state_tx, eng_handle) = engine.spawn(eng_shutdown_rx, DEFAULT_STALE_CHECK_INTERVAL);

    let central_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let central_addr = central_listener.local_addr().unwrap();
    let ingest_app: Router = ingest_push::router(IngestState {
        pool: pool.clone(),
        metric_writer: metric_writer.clone(),
        state_tx: state_tx.clone(),
    });
    let (srv_tx, mut srv_rx) = watch::channel(false);
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(central_listener, ingest_app)
            .with_graceful_shutdown(async move {
                let _ = srv_rx.changed().await;
            })
            .await;
    });

    let mut cfg_online = cfg_offline;
    cfg_online.central_url = format!("http://{central_addr}");
    let online_runner = ProxyRunner::new(cfg_online).await.unwrap();

    // First online cycle: replays 2 historical batches (historical replay=true) + sends live batch 1 (-> RECOVERY_STABILIZING)
    online_runner.run_once().await.unwrap();
    assert_eq!(online_runner.ring_buffer().len().await.unwrap(), 0);

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    assert_eq!(
        engine.get_branch("depo-sby").unwrap().current_mode,
        BranchMode::RecoveryStabilizing
    );

    // Second live healthy batch completes hysteresis recovery -> ACTIVE_PROXY
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    online_runner.run_once().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    assert_eq!(
        engine.get_branch("depo-sby").unwrap().current_mode,
        BranchMode::ActiveProxy
    );
    assert_eq!(
        get_branch(&pool, "depo-sby").await.unwrap().unwrap().current_mode,
        "ACTIVE_PROXY"
    );

    // Tear down & flush metrics (2 replayed offline batches + 2 live recovery batches = 4 metric samples)
    let _ = srv_tx.send(true);
    let _ = srv_handle.await;
    drop(state_tx);
    let _ = eng_shutdown_tx.send(true);
    let _ = eng_handle.await;
    drop(metric_writer);
    metric_worker.join().await;

    let ts_now = Utc::now().timestamp();
    let ts_res = storage::repo_m4::query_timeseries(
        &pool,
        "sby-app",
        "ERP_Port",
        "tcp_rtt_ms",
        ts_now - 3600,
        ts_now + 60,
    )
    .await
    .unwrap();
    assert_eq!(ts_res.points.len(), 4);

    let _ = std::fs::remove_dir_all(buf_dir);
    let _ = std::fs::remove_dir_all(tpl_dir);
}
