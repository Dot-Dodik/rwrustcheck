#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::Utc;
use ingest_push::IngestState;
use server::config::ServerConfig;
use server::{build_server_router, serve_with_listener};
use shared_proto::rss::current_rss_bytes;
use shared_proto::{AgentPushPayload, AgentServiceItem, MetricPoint};
use state_engine::{DEFAULT_STALE_CHECK_INTERVAL, StateEngine};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use storage::crypto::CredentialCipher;
use storage::db::{init_in_memory_pool, init_sqlite_pool};
use storage::metrics::MetricBatchWriter;
use storage::repo::{UpsertHost, insert_api_token, upsert_host};
use storage::repo_m3::{
    UpsertNotificationChannel, UpsertNotificationRule, UpsertUser, add_contact_group_member,
    upsert_contact_group, upsert_notification_channel, upsert_notification_rule, upsert_user,
};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinSet;
use tower::ServiceExt;

fn unique_tmp(label: &str) -> PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("rustmon_m5_{label}_{ns}"))
}

#[tokio::test]
async fn server_healthz_push_and_graceful_shutdown_flushes_metrics_and_spooler() {
    let tmp_dir = unique_tmp("shutdown");
    let db_path = tmp_dir.join("rustmon_m5.db");
    let tpl_dir = tmp_dir.join("templates");
    std::fs::create_dir_all(&tpl_dir).unwrap();

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        db_path: db_path.clone(),
        templates_dir: tpl_dir.clone(),
        master_key: [11u8; 32],
        jwt_secret: vec![22u8; 32],
        cookie_secure: false,
        session_ttl_secs: 3600,
        snmp_concurrency: 4,
        icmp_concurrency: 4,
        ping_timeout_ms: 500,
        ui_base_url: None,
        bootstrap_admin_user: "admin".to_string(),
        bootstrap_admin_password: Some("adminpass123".to_string()),
    };

    let pool = init_sqlite_pool(&db_path).await.unwrap();
    let cipher = cfg.cipher();

    upsert_host(
        &pool,
        &UpsertHost {
            id: "pos-kasir-01".to_string(),
            display_name: "Kasir 01".to_string(),
            folder_id: "root".to_string(),
            branch_id: None,
            parent_host_id: None,
            host_type: "push_agent".to_string(),
            ip_address: Some("10.0.5.10".to_string()),
            os_or_vendor: None,
            snmp_template: None,
            credential_id: None,
            check_interval_sec: 60,
            ttl_sec: 180,
            max_check_attempts: 1,
            tags_json: "{}".to_string(),
            is_enabled: true,
        },
    )
    .await
    .unwrap();
    insert_api_token(
        &pool,
        "tok-kasir",
        "Kasir 01",
        "kasir-token-m5",
        "agent_push",
        None,
        Some("pos-kasir-01"),
    )
    .await
    .unwrap();

    // Seed notification rule with 30s bulk window & unreachable offline channel so shutdown MUST flush it to notification_spooler!
    upsert_user(
        &pool,
        &UpsertUser {
            id: "u-noc".to_string(),
            username: "noc".to_string(),
            display_name: "NOC".to_string(),
            password_hash: "unused".to_string(),
            role: "Operator".to_string(),
            is_active: true,
            email: None,
            telegram_chat_id: Some("123456".to_string()),
            whatsapp_target: None,
            personal_timeperiod: "24x7".to_string(),
            notify_telegram: true,
            notify_whatsapp: false,
            notify_email: false,
        },
    )
    .await
    .unwrap();
    upsert_contact_group(&pool, "cg-noc", "NOC", "").await.unwrap();
    add_contact_group_member(&pool, "cg-noc", "u-noc")
        .await
        .unwrap();
    upsert_notification_channel(
        &pool,
        &cipher,
        &UpsertNotificationChannel {
            id: "tg-offline".to_string(),
            name: "TG Offline".to_string(),
            provider: "telegram".to_string(),
            config_json: r#"{"api_base_url":"http://127.0.0.1:9"}"#.to_string(),
            plaintext_secret: "dummy-bot-token".to_string(),
            is_enabled: true,
        },
    )
    .await
    .unwrap();
    upsert_notification_rule(
        &pool,
        &UpsertNotificationRule {
            id: "rule-crit".to_string(),
            priority: 1,
            name: "Crit Alert".to_string(),
            is_enabled: true,
            match_json: "{}".to_string(),
            timeperiod_id: "24x7".to_string(),
            channel_id: "tg-offline".to_string(),
            contact_group_id: "cg-noc".to_string(),
            escalate_after_min: 0,
            bulk_window_sec: 30,
        },
    )
    .await
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown_notify = Arc::new(Notify::new());
    let waiter = shutdown_notify.clone();

    let srv_handle = tokio::spawn(async move {
        serve_with_listener(pool, cfg, listener, async move {
            waiter.notified().await;
        })
        .await
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Check /healthz
    let hz = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(hz.status(), reqwest::StatusCode::OK);
    let hz_json: serde_json::Value = hz.json().await.unwrap();
    assert_eq!(hz_json["status"], "ok");
    assert_eq!(hz_json["sqlite"], "ok");

    // 2. Push 10 metrics (< 100 batch threshold) + HARD CRIT service well within < 5s flush window
    let payload = AgentPushPayload {
        host_id: "pos-kasir-01".to_string(),
        hostname: Some("pos-kasir-01".to_string()),
        agent_os: Some("linux".to_string()),
        agent_version: Some("1.0.0".to_string()),
        branch_id: None,
        timestamp_utc: Utc::now(),
        ttl_sec: Some(180),
        services: (0..10)
            .map(|i| AgentServiceItem {
                service_name: format!("Svc_{i}"),
                state: if i == 0 { 2 } else { 0 },
                summary: format!("Status {i}"),
                metrics: vec![MetricPoint {
                    key: "val".to_string(),
                    value: f64::from(i) * 10.0,
                    unit: Some("%".to_string()),
                    warn: None,
                    crit: None,
                    min: None,
                    max: None,
                }],
                timestamp_utc: None,
                ttl_sec: None,
            })
            .collect(),
    };
    let push_resp = client
        .post(format!("http://{addr}/api/v1/push/agent"))
        .bearer_auth("kasir-token-m5")
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(push_resp.status(), reqwest::StatusCode::ACCEPTED);

    // Give StateEngine + event router 150ms to ingest into bulk buffer, then trigger immediate shutdown!
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    shutdown_notify.notify_one();
    srv_handle.await.unwrap().unwrap();

    // Reopen persisted SQLite DB and verify both buffered metrics (10 rows) AND bulk notification spooler were flushed!
    let verify_pool = init_sqlite_pool(&db_path).await.unwrap();
    let (metric_cnt,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM metrics_raw WHERE host_id = 'pos-kasir-01'")
        .fetch_one(&verify_pool)
        .await
        .unwrap();
    assert_eq!(metric_cnt, 10);

    let (spool_cnt,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM notification_spooler")
        .fetch_one(&verify_pool)
        .await
        .unwrap();
    assert!(spool_cnt >= 1, "expected bulk alert flushed to SQLite spooler on shutdown");

    verify_pool.close().await;
    let _ = std::fs::remove_dir_all(tmp_dir);
}

#[tokio::test]
async fn load_500_push_hosts_5000_services_stays_under_150mb_rss() {
    let pool = init_in_memory_pool().await.unwrap();
    let cipher = CredentialCipher::from_bytes([33u8; 32]);

    // Seed 500 Push hosts + one shared agent_push bearer token
    for h in 0..500usize {
        upsert_host(
            &pool,
            &UpsertHost {
                id: format!("host-{h:04}"),
                display_name: format!("Host {h:04}"),
                folder_id: "root".to_string(),
                branch_id: None,
                parent_host_id: None,
                host_type: "push_agent".to_string(),
                ip_address: None,
                os_or_vendor: None,
                snmp_template: None,
                credential_id: None,
                check_interval_sec: 60,
                ttl_sec: 180,
                max_check_attempts: 3,
                tags_json: "{}".to_string(),
                is_enabled: true,
            },
        )
        .await
        .unwrap();
    }
    insert_api_token(
        &pool,
        "tok-load",
        "Load Test",
        "load-token-500",
        "agent_push",
        None,
        None,
    )
    .await
    .unwrap();

    let (metric_writer, metric_worker) = MetricBatchWriter::spawn_default(pool.clone());
    let engine = StateEngine::load_from_db(pool.clone(), None).await.unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (state_tx, engine_handle) = engine.spawn(shutdown_rx, DEFAULT_STALE_CHECK_INTERVAL);

    let app = build_server_router(
        server::HealthState {
            pool: pool.clone(),
            engine: engine.clone(),
        },
        IngestState {
            pool: pool.clone(),
            metric_writer: metric_writer.clone(),
            state_tx: state_tx.clone(),
        },
        web_api::rbac::WebApiState::new(
            pool.clone(),
            cipher,
            vec![44u8; 32],
            unique_tmp("load_tpl"),
        )
        .with_state_engine(engine.clone()),
    );

    // Push 500 hosts x 10 services = 5,000 services across 2 concurrent sweeps
    let sem = Arc::new(Semaphore::new(64));
    let mut peak_rss = 0u64;

    for sweep in 0..2usize {
        let mut set = JoinSet::new();
        let now = Utc::now();
        for h in 0..500usize {
            let app_c = app.clone();
            let perm = sem.clone().acquire_owned().await.unwrap();
            set.spawn(async move {
                let _p = perm;
                let payload = AgentPushPayload {
                    host_id: format!("host-{h:04}"),
                    hostname: Some(format!("host-{h:04}")),
                    agent_os: Some("linux".to_string()),
                    agent_version: Some("1.0".to_string()),
                    branch_id: None,
                    timestamp_utc: now,
                    ttl_sec: Some(180),
                    services: (0..10)
                        .map(|s| AgentServiceItem {
                            service_name: format!("Svc_{s:02}"),
                            state: if sweep == 1 && s == 0 && h % 20 == 0 {
                                1
                            } else {
                                0
                            },
                            summary: "OK".to_string(),
                            metrics: vec![MetricPoint {
                                key: "pct".to_string(),
                                value: ((h + s + sweep) % 90) as f64,
                                unit: Some("%".to_string()),
                                warn: Some(80.0),
                                crit: Some(95.0),
                                min: Some(0.0),
                                max: Some(100.0),
                            }],
                            timestamp_utc: None,
                            ttl_sec: None,
                        })
                        .collect(),
                };
                let req = Request::builder()
                    .method("POST")
                    .uri("/api/v1/push/agent")
                    .header(header::AUTHORIZATION, "Bearer load-token-500")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                    .unwrap();
                let resp = app_c.oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::ACCEPTED);
                let _ = to_bytes(resp.into_body(), 65536).await.unwrap();
            });
        }
        while let Some(res) = set.join_next().await {
            res.unwrap();
        }
        if let Some(rss) = current_rss_bytes() {
            peak_rss = peak_rss.max(rss);
        }
    }

    drop(app);
    drop(state_tx);
    let _ = shutdown_tx.send(true);
    let _ = engine_handle.await;
    drop(metric_writer);
    metric_worker.join().await;

    let (svc_cnt,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM services_current")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(svc_cnt, 5000);

    let (raw_cnt,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM metrics_raw")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(raw_cnt, 10_000);

    let rss_limit = 150 * 1024 * 1024;
    if peak_rss > 0 {
        assert!(
            peak_rss < rss_limit,
            "RSS exceeded 150MB limit: {} bytes",
            peak_rss
        );
    }
}
