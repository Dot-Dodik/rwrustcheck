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
        receiver_bind_addr: None,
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

#[tokio::test]
async fn agent_receiver_mtls_registration_renewal_and_pull_roundtrip() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use poller_net::cmk_agent::{AgentMtlsPullCredentials, pull_cmk_agent_full};
    use poller_net::mtls_pki::{
        RUSTMON_SITE_CN, build_ecdsa_csr_pem, decode_pem, ensure_ring_provider,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::server::WebPkiClientVerifier;
    use rustls::{ClientConfig, RootCertStore, ServerConfig};
    use server::agent_receiver::{SitePkiRuntime, run_agent_receiver_loop};
    use shared_proto::zlib_inflate::encode_zlib_stored;
    use storage::repo::get_host;
    use storage::repo_tls::get_agent_tls_registration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    use web_api::auth::hash_password;

    let tmp_dir = unique_tmp("mtls_receiver");
    let db_path = tmp_dir.join("mtls_receiver.db");
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let pool = init_sqlite_pool(&db_path).await.unwrap();
    let cipher = CredentialCipher::from_bytes([19u8; 32]);

    let pw_hash = hash_password("adminpass123".to_string()).await.unwrap();
    upsert_user(
        &pool,
        &UpsertUser {
            id: "u-admin".to_string(),
            username: "admin".to_string(),
            display_name: "Admin".to_string(),
            password_hash: pw_hash,
            role: "SuperAdmin".to_string(),
            is_active: true,
            email: None,
            telegram_chat_id: None,
            whatsapp_target: None,
            personal_timeperiod: "24X7".to_string(),
            notify_telegram: false,
            notify_whatsapp: false,
            notify_email: false,
        },
    )
    .await
    .unwrap();

    upsert_host(
        &pool,
        &UpsertHost {
            id: "win-srv-01".to_string(),
            display_name: "WINTESTHOST".to_string(),
            folder_id: "root".to_string(),
            branch_id: None,
            parent_host_id: None,
            host_type: "cmk_agent_pull".to_string(),
            ip_address: Some("192.0.2.212:6556".to_string()),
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

    let pki = SitePkiRuntime::load_or_init(&pool, &cipher).await.unwrap();
    let (reload_tx, reload_rx) = watch::channel(0u64);
    let (force_tx, mut force_rx) = tokio::sync::mpsc::channel(16);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let rx_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rx_addr = rx_listener.local_addr().unwrap();
    let rx_task = tokio::spawn(run_agent_receiver_loop(
        rx_listener,
        pool.clone(),
        pki.clone(),
        reload_tx,
        force_tx,
        shutdown_rx,
    ));

    // Helper for TLS HTTP/1.1 POST against the agent receiver
    async fn post_https(
        addr: std::net::SocketAddr,
        connector: &TlsConnector,
        path: &str,
        auth_header: Option<&str>,
        json_body: &str,
    ) -> (u16, String) {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let server_name = ServerName::try_from(RUSTMON_SITE_CN.to_string()).unwrap();
        let mut tls = connector.connect(server_name, tcp).await.unwrap();
        let auth_line = auth_header
            .map(|h| format!("Authorization: {h}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {RUSTMON_SITE_CN}\r\n{auth_line}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
            json_body.len()
        );
        tls.write_all(req.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        let mut resp_bytes = Vec::new();
        tls.read_to_end(&mut resp_bytes).await.unwrap();
        let resp_str = String::from_utf8(resp_bytes).unwrap();
        let (head, body) = resp_str.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, body.to_string())
    }

    // 1. Register existing with Basic admin auth (server-only TLS)
    let provider = ensure_ring_provider();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(pki.ca_cert_der.clone()))
        .unwrap();
    let reg_client_cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(Arc::new(roots.clone()))
        .with_no_client_auth();
    let reg_connector = TlsConnector::from(Arc::new(reg_client_cfg));

    let agent_uuid = "550e8400-e29b-41d4-a716-446655440077";
    let (csr_pem, agent_key_der) = build_ecdsa_csr_pem(agent_uuid).unwrap();
    let basic = format!("Basic {}", B64.encode("admin:adminpass123"));
    let reg_body = serde_json::json!({
        "uuid": agent_uuid,
        "csr": csr_pem,
        "host_name": "win-srv-01"
    })
    .to_string();

    let (st, reg_resp_str) = post_https(
        rx_addr,
        &reg_connector,
        "/rustmon/agent-receiver/register_existing",
        Some(&basic),
        &reg_body,
    )
    .await;
    assert_eq!(st, 200, "register_existing failed: {reg_resp_str}");
    let reg_json: serde_json::Value = serde_json::from_str(&reg_resp_str).unwrap();
    assert_eq!(reg_json["connection_mode"], "pull-agent");
    let root_cert_pem = reg_json["root_cert"].as_str().unwrap();
    let agent_cert_pem = reg_json["agent_cert"].as_str().unwrap();
    assert_eq!(root_cert_pem, pki.ca_cert_pem);

    let host_rec = get_host(&pool, "win-srv-01").await.unwrap().unwrap();
    assert_eq!(host_rec.agent_tls_uuid.as_deref(), Some(agent_uuid));
    assert!(get_agent_tls_registration(&pool, agent_uuid).await.unwrap().is_some());
    assert!(*reload_rx.borrow() >= 1);
    assert_eq!(force_rx.recv().await.as_deref(), Some("win-srv-01"));

    // 2. Renew certificate over mTLS presenting the newly issued agent_cert
    let initial_cert_der = decode_pem(agent_cert_pem, "CERTIFICATE").unwrap();
    let renew_client_cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(Arc::new(roots.clone()))
        .with_client_auth_cert(
            vec![CertificateDer::from(initial_cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(agent_key_der.clone())),
        )
        .unwrap();
    let renew_connector = TlsConnector::from(Arc::new(renew_client_cfg));
    let (csr_pem2, agent_key_der2) = build_ecdsa_csr_pem(agent_uuid).unwrap();
    let renew_body = serde_json::json!({ "csr": csr_pem2 }).to_string();

    let (st, renew_resp_str) = post_https(
        rx_addr,
        &renew_connector,
        &format!("/rustmon/agent-receiver/renew_certificate/{agent_uuid}"),
        None,
        &renew_body,
    )
    .await;
    assert_eq!(st, 200, "renew_certificate failed: {renew_resp_str}");
    let renew_json: serde_json::Value = serde_json::from_str(&renew_resp_str).unwrap();
    let renewed_cert_pem = renew_json["agent_cert"].as_str().unwrap();
    let renewed_cert_der = decode_pem(renewed_cert_pem, "CERTIFICATE").unwrap();

    // 3. Mock Checkmk b"16" mTLS agent using the renewed cert/key and verify full pull
    let client_verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    let agent_srv_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(
            vec![CertificateDer::from(renewed_cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(agent_key_der2)),
        )
        .unwrap();
    let agent_acceptor = TlsAcceptor::from(Arc::new(agent_srv_cfg));
    let agent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let agent_addr = agent_listener.local_addr().unwrap();

    let mock_agent = tokio::spawn(async move {
        let (mut tcp, _) = agent_listener.accept().await.unwrap();
        tcp.write_all(b"16").await.unwrap();
        tcp.flush().await.unwrap();
        let mut tls = agent_acceptor.accept(tcp).await.unwrap();
        let payload = concat!(
            "<<<check_mk>>>\n",
            "Version: Agen BMS : 1.0.2\n",
            "AgentOS: windows\n",
            "<<<mem>>>\n",
            "MemTotal:     33273288 kB\n",
            "MemFree:      17420000 kB\n",
            "<<<win_os:sep(124)>>>\n",
            "WINTESTHOST|Windows 11 Pro|10.0.26300|64-bit||0|2026-11-17\n",
        );
        let mut framed = vec![0x00, 0x00, 0x01];
        framed.extend_from_slice(&encode_zlib_stored(payload.as_bytes()));
        tls.write_all(&framed).await.unwrap();
        tls.shutdown().await.unwrap();
    });

    let creds = AgentMtlsPullCredentials {
        ca_cert_der: &pki.ca_cert_der,
        client_cert_der: &pki.site_cert_der,
        client_key_pkcs8_der: &pki.site_key_pkcs8_der,
        agent_uuid,
    };
    let pulled = pull_cmk_agent_full(
        "win-srv-01",
        agent_addr,
        std::time::Duration::from_secs(5),
        Some(180),
        Some(&creds),
        Utc::now(),
    )
    .await;
    mock_agent.await.unwrap();

    assert!(pulled.results.iter().any(|r| r.service_name.is_none() && r.state == 0));
    assert!(pulled
        .results
        .iter()
        .any(|r| r.service_name.as_deref() == Some("Memory")));
    assert!(pulled
        .results
        .iter()
        .any(|r| r.service_name.as_deref() == Some("Check_MK_HW_SW_Inventory")));
    let inv = pulled.inventory.expect("inventory extracted");
    assert_eq!(inv.os.get("Name").map(String::as_str), Some("Windows 11 Pro"));

    let _ = shutdown_tx.send(true);
    let _ = rx_task.await;
    let _ = std::fs::remove_dir_all(tmp_dir);
}
