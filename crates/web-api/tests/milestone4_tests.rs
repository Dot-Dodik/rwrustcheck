#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::StreamExt;
use shared_proto::{CheckBatch, CheckResult, CheckSource, HostState, MetricPoint, ServiceState};
use state_engine::{EVENT_CHANNEL_CAPACITY, StateEngine};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use storage::crypto::CredentialCipher;
use storage::db::init_in_memory_pool;
use storage::repo::{
    BranchFailoverUpdate, HostLiveStateUpdate, NewBranch, NewFolder, UpsertHost,
    UpsertServiceCurrent, update_branch_failover_state, update_host_live_state, upsert_branch,
    upsert_folder, upsert_host, upsert_service_current, verify_api_token,
};
use storage::repo_m3::{UpsertUser, set_user_folder_scopes, upsert_user};
use tokio::sync::mpsc;
use tower::ServiceExt;
use web_api::auth::{Role, hash_password};
use web_api::rbac::WebApiState;
use web_api::router;
use web_api::sse::spawn_sse_bridge;

fn test_cipher() -> CredentialCipher {
    CredentialCipher::from_bytes([7u8; 32])
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("rustmon_m4_{label}_{nanos}"))
}

async fn seed_user(pool: &sqlx::SqlitePool, id: &str, username: &str, password: &str, role: Role) {
    let pw_hash = hash_password(password.to_string()).await.unwrap();
    upsert_user(
        pool,
        &UpsertUser {
            id: id.to_string(),
            username: username.to_string(),
            display_name: username.to_string(),
            password_hash: pw_hash,
            role: role.as_str().to_string(),
            is_active: true,
            email: Some(format!("{username}@example.test")),
            telegram_chat_id: None,
            whatsapp_target: None,
            personal_timeperiod: "24X7".to_string(),
            notify_telegram: true,
            notify_whatsapp: false,
            notify_email: false,
        },
    )
    .await
    .unwrap();
}

async fn login_cookie(app: &Router, username: &str, password: &str) -> String {
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({ "username": username, "password": password }).to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    set_cookie
        .split(';')
        .next()
        .unwrap()
        .trim()
        .to_string()
}

async fn send_json(
    app: &Router,
    method: &str,
    uri: &str,
    cookie: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let payload = body.map(|v| v.to_string()).unwrap_or_default();
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, cookie);
    if !payload.is_empty() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    let req = builder.body(Body::from(payload)).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024).await.unwrap();
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|_| {
            serde_json::Value::String(String::from_utf8_lossy(&bytes).into_owned())
        })
    };
    (status, json)
}

#[tokio::test]
async fn monitor_tactical_overview_downtime_and_metrics_raw_vs_hourly() {
    let pool = init_in_memory_pool().await.unwrap();
    let cipher = test_cipher();
    let tpl_dir = unique_temp_dir("monitor");
    seed_user(&pool, "u-admin", "admin", "secret123", Role::SuperAdmin).await;

    // Seed branch in FALLBACK_DIRECT so mode_badge renders "FALLBACK VPN"
    upsert_branch(
        &pool,
        &NewBranch {
            id: "depo-sby".to_string(),
            name: "Depo Surabaya".to_string(),
            polling_strategy: "HYBRID_PROXY_FIRST".to_string(),
            vpn_fallback_enabled: true,
            proxy_host_id: None,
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

    upsert_folder(
        &pool,
        &NewFolder {
            id: "f-sby".to_string(),
            parent_folder_id: Some("root".to_string()),
            name: "Surabaya".to_string(),
            branch_id: Some("depo-sby".to_string()),
            default_parent_host_id: None,
            default_check_interval: Some(60),
            default_contact_group_id: None,
            default_snmp_cred_id: None,
            tags_json: r#"{"city":"sby"}"#.to_string(),
        },
    )
    .await
    .unwrap();

    for (hid, name, htype, branch, st) in [
        ("sby-gw", "Router SBY", "snmp_device", Some("depo-sby"), 1i64),
        ("sby-sw", "Switch SBY", "snmp_device", Some("depo-sby"), 0i64),
        ("kasir-01", "Kasir Push", "push_agent", None, 0i64),
    ] {
        upsert_host(
            &pool,
            &UpsertHost {
                id: hid.to_string(),
                display_name: name.to_string(),
                folder_id: "f-sby".to_string(),
                branch_id: branch.map(ToOwned::to_owned),
                parent_host_id: None,
                host_type: htype.to_string(),
                ip_address: Some("10.10.1.1".to_string()),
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
        update_host_live_state(
            &pool,
            &HostLiveStateUpdate {
                host_id: hid.to_string(),
                state: st,
                state_type: "HARD".to_string(),
                current_attempt: 1,
                is_flapping: false,
                is_acknowledged: false,
                ack_by: None,
                ack_comment: None,
                last_source: Some("CentralFallback".to_string()),
                last_seen_utc: Some(Utc::now().to_rfc3339()),
                last_state_change: Some(Utc::now().to_rfc3339()),
                summary: format!("Host {hid} state={st}"),
            },
        )
        .await
        .unwrap();
    }

    let cpu_metrics = vec![MetricPoint {
        key: "util".to_string(),
        value: 95.0,
        unit: Some("%".to_string()),
        warn: Some(80.0),
        crit: Some(90.0),
        min: Some(0.0),
        max: Some(100.0),
    }];
    upsert_service_current(
        &pool,
        &UpsertServiceCurrent {
            host_id: "sby-gw".to_string(),
            service_name: "CPU".to_string(),
            state: 2,
            state_type: "HARD".to_string(),
            current_attempt: 3,
            is_flapping: false,
            is_acknowledged: false,
            ack_by: None,
            ack_comment: None,
            summary: "CRIT: CPU 95%".to_string(),
            metrics_json: serde_json::to_string(&cpu_metrics).unwrap(),
            last_source: Some("CentralFallback".to_string()),
            last_check_utc: Utc::now().to_rfc3339(),
            last_state_change: Utc::now().to_rfc3339(),
        },
    )
    .await
    .unwrap();
    upsert_service_current(
        &pool,
        &UpsertServiceCurrent {
            host_id: "sby-sw".to_string(),
            service_name: "Uptime".to_string(),
            state: 0,
            state_type: "HARD".to_string(),
            current_attempt: 1,
            is_flapping: false,
            is_acknowledged: false,
            ack_by: None,
            ack_comment: None,
            summary: "OK: 12d".to_string(),
            metrics_json: "[]".to_string(),
            last_source: Some("CentralFallback".to_string()),
            last_check_utc: Utc::now().to_rfc3339(),
            last_state_change: Utc::now().to_rfc3339(),
        },
    )
    .await
    .unwrap();

    // Seed raw (recent) + hourly (older than 7d) metrics for sby-gw/CPU/util
    let now_epoch = Utc::now().timestamp();
    sqlx::query(
        "INSERT INTO metrics_raw (ts_epoch, host_id, service_name, metric_key, value, unit) VALUES (?1, 'sby-gw', 'CPU', 'util', 95.0, '%')",
    )
    .bind(now_epoch - 300)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO metrics_hourly (hour_epoch, host_id, service_name, metric_key, min_val, max_val, avg_val, samples, unit) VALUES (?1, 'sby-gw', 'CPU', 'util', 40.0, 88.0, 62.5, 60, '%')",
    )
    .bind(((now_epoch - 10 * 86_400) / 3600) * 3600)
    .execute(&pool)
    .await
    .unwrap();

    let engine = StateEngine::load_from_db(pool.clone(), None).await.unwrap();
    let (fc_tx, mut fc_rx) = mpsc::channel(8);
    let state = WebApiState::new(
        pool.clone(),
        cipher,
        b"super-secret-jwt-key-minimum-32bytes!".to_vec(),
        tpl_dir.clone(),
    )
    .with_state_engine(engine.clone())
    .with_force_check_tx(fc_tx);
    let app = router(state);
    let cookie = login_cookie(&app, "admin", "secret123").await;

    // 1. Tactical Overview counts
    let (st, tac) = send_json(&app, "GET", "/api/v1/monitor/tactical-overview", &cookie, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tac["hosts_total"], 3);
    assert_eq!(tac["hosts_problems"], 1);
    assert_eq!(tac["hosts_unhandled"], 1);
    assert_eq!(tac["services_total"], 2);
    assert_eq!(tac["services_problems"], 1);
    assert_eq!(tac["services_unhandled"], 1);

    // 2. Host list badges (FALLBACK VPN vs PUSH)
    let (st, hosts_json) = send_json(
        &app,
        "GET",
        "/api/v1/monitor/hosts?unhandled_only=true",
        &cookie,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hosts_json.as_array().unwrap().len(), 1);
    assert_eq!(hosts_json[0]["id"], "sby-gw");
    assert_eq!(hosts_json[0]["mode_badge"], "FALLBACK VPN");

    let (st, push_hosts) = send_json(&app, "GET", "/api/v1/monitor/hosts?q=kasir", &cookie, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(push_hosts[0]["mode_badge"], "PUSH");

    // 3. Scheduled downtime drops hosts_unhandled -> 0, then DELETE restores -> 1
    let start = (Utc::now() - ChronoDuration::minutes(5)).to_rfc3339();
    let end = (Utc::now() + ChronoDuration::hours(1)).to_rfc3339();
    let (st, dt_created) = send_json(
        &app,
        "POST",
        "/api/v1/monitor/downtimes",
        &cookie,
        Some(serde_json::json!({
            "scope_type": "host",
            "target_id": "sby-gw",
            "start_utc": start,
            "end_utc": end,
            "comment": "Router replacement"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let dt_id = dt_created["id"].as_str().unwrap().to_string();

    let (st, tac_dt) = send_json(&app, "GET", "/api/v1/monitor/tactical-overview", &cookie, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tac_dt["hosts_problems"], 1);
    assert_eq!(tac_dt["hosts_unhandled"], 0);

    let (st, _) = send_json(
        &app,
        "DELETE",
        &format!("/api/v1/monitor/downtimes/{dt_id}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (_, tac_after_del) =
        send_json(&app, "GET", "/api/v1/monitor/tactical-overview", &cookie, None).await;
    assert_eq!(tac_after_del["hosts_unhandled"], 1);

    // 4. Acknowledge service updates DB + StateEngine in-memory state
    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v1/monitor/acknowledge",
        &cookie,
        Some(serde_json::json!({
            "host_id": "sby-gw",
            "service_name": "CPU",
            "comment": "Investigating CPU spike"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(engine.get_service("sby-gw", "CPU").unwrap().is_acknowledged);

    let (_, tac_after_ack) =
        send_json(&app, "GET", "/api/v1/monitor/tactical-overview", &cookie, None).await;
    assert_eq!(tac_after_ack["services_unhandled"], 0);

    // 5. Metrics auto raw (1h) vs hourly (30d) + WARN/CRIT lines
    let (st, raw_m) = send_json(
        &app,
        "GET",
        "/api/v1/monitor/metrics?host_id=sby-gw&service_name=CPU&metric_key=util&range=1h",
        &cookie,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(raw_m["resolution"], "raw");
    assert_eq!(raw_m["points"].as_array().unwrap().len(), 1);
    assert_eq!(raw_m["warn"], 80.0);
    assert_eq!(raw_m["crit"], 90.0);

    let (st, hr_m) = send_json(
        &app,
        "GET",
        "/api/v1/monitor/metrics?host_id=sby-gw&service_name=CPU&metric_key=util&range=30d",
        &cookie,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hr_m["resolution"], "hourly");
    assert_eq!(hr_m["points"].as_array().unwrap().len(), 1);

    // 6. Branch Failover overview & Force Check trigger
    let (st, br_list) =
        send_json(&app, "GET", "/api/v1/monitor/branches/failover", &cookie, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(br_list[0]["id"], "depo-sby");
    assert_eq!(br_list[0]["central_polling_active"], true);

    let (st, fc_res) = send_json(
        &app,
        "POST",
        "/api/v1/monitor/force-check",
        &cookie,
        Some(serde_json::json!({ "host_id": "sby-gw" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(fc_res["dispatched"], true);
    assert_eq!(fc_rx.recv().await.unwrap(), "sby-gw");

    let _ = std::fs::remove_dir_all(tpl_dir);
}

#[tokio::test]
async fn wato_folder_inheritance_and_atomic_activate_changes() {
    let pool = init_in_memory_pool().await.unwrap();
    let cipher = test_cipher();
    let tpl_dir = unique_temp_dir("activate");
    seed_user(&pool, "u-admin", "admin", "secret123", Role::SuperAdmin).await;

    // Seed an existing live UP host before Activate Changes runs
    upsert_host(
        &pool,
        &UpsertHost {
            id: "hq-core".to_string(),
            display_name: "HQ Core".to_string(),
            folder_id: "root".to_string(),
            branch_id: None,
            parent_host_id: None,
            host_type: "push_agent".to_string(),
            ip_address: Some("10.0.0.1".to_string()),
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

    let engine = StateEngine::load_from_db(pool.clone(), None).await.unwrap();
    engine
        .process_batch(CheckBatch {
            batch_id: "b1".to_string(),
            source: CheckSource::AgentPush,
            branch_id: None,
            proxy_host_id: None,
            sent_at_utc: Utc::now(),
            is_historical_replay: false,
            results: vec![CheckResult {
                host_id: "hq-core".to_string(),
                service_name: None,
                state: HostState::Up.as_code(),
                summary: "PING OK".to_string(),
                metrics: vec![],
                timestamp_utc: Utc::now(),
                ttl_sec: Some(180),
            }],
        })
        .await
        .unwrap();
    assert_eq!(engine.get_host("hq-core").unwrap().state, HostState::Up);

    let state = WebApiState::new(
        pool.clone(),
        cipher,
        b"super-secret-jwt-key-minimum-32bytes!".to_vec(),
        tpl_dir.clone(),
    )
    .with_state_engine(engine.clone());
    let reload_rx = state.subscribe_reload();
    let app = router(state);
    let cookie = login_cookie(&app, "admin", "secret123").await;

    // Create branch + nested folders to verify WATO inheritance
    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v1/setup/branches",
        &cookie,
        Some(serde_json::json!({
            "id": "b-jkt",
            "name": "Jakarta Branch",
            "polling_strategy": "HYBRID_PROXY_FIRST",
            "vpn_fallback_enabled": true,
            "proxy_ttl_sec": 90,
            "recovery_confirm_count": 2
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v1/setup/folders",
        &cookie,
        Some(serde_json::json!({
            "id": "f-region",
            "parent_folder_id": "root",
            "name": "Region",
            "branch_id": "b-jkt",
            "default_check_interval": 30,
            "tags_json": "{\"env\":\"prod\"}"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v1/setup/folders",
        &cookie,
        Some(serde_json::json!({
            "id": "f-child",
            "parent_folder_id": "f-region",
            "name": "ChildJKT",
            "tags_json": "{\"city\":\"jkt\"}"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Check resolved inheritance on folders
    let (st, folders) = send_json(&app, "GET", "/api/v1/setup/folders", &cookie, None).await;
    assert_eq!(st, StatusCode::OK);
    let child = folders
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "f-child")
        .unwrap();
    assert_eq!(
        child["effective"]["path_names"],
        serde_json::json!(["Main", "Region", "ChildJKT"])
    );
    assert_eq!(child["effective"]["branch_id"], "b-jkt");
    assert_eq!(child["effective"]["check_interval_sec"], 30);
    assert_eq!(child["effective"]["tags"]["env"], "prod");
    assert_eq!(child["effective"]["tags"]["city"], "jkt");

    // Stage host in f-child without explicit branch_id
    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v1/setup/hosts",
        &cookie,
        Some(serde_json::json!({
            "id": "jkt-sw-01",
            "display_name": "Jakarta Switch",
            "folder_id": "f-child",
            "host_type": "snmp_device",
            "ip_address": "10.20.1.2"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Before Activate Changes: 4 pending changes, StateEngine does NOT yet have jkt-sw-01
    let (st, pend) =
        send_json(&app, "GET", "/api/v1/setup/pending-changes", &cookie, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pend["count"], 4);
    assert!(engine.get_host("jkt-sw-01").is_none());

    // Activate Changes!
    let (st, act) = send_json(
        &app,
        "POST",
        "/api/v1/setup/activate-changes",
        &cookie,
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(act["activated_count"], 4);
    assert_eq!(act["reload_generation"], 1);
    assert!(reload_rx.has_changed().unwrap());

    // After Activate Changes: pending_changes == 0, StateEngine hydrated jkt-sw-01 with inherited b-jkt,
    // AND existing hq-core preserved live UP state!
    let (_, pend_after) =
        send_json(&app, "GET", "/api/v1/setup/pending-changes", &cookie, None).await;
    assert_eq!(pend_after["count"], 0);
    let new_live = engine.get_host("jkt-sw-01").expect("hydrated after activate");
    assert_eq!(new_live.branch_id.as_deref(), Some("b-jkt"));
    assert_eq!(engine.get_host("hq-core").unwrap().state, HostState::Up);

    let (st, audit) = send_json(&app, "GET", "/api/v1/setup/audit-log", &cookie, None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(audit
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["action"] == "ACTIVATE_CHANGES"));

    let _ = std::fs::remove_dir_all(tpl_dir);
}

#[tokio::test]
async fn setup_yaml_validation_token_generation_and_rbac_scopes() {
    let pool = init_in_memory_pool().await.unwrap();
    let cipher = test_cipher();
    let tpl_dir = unique_temp_dir("yaml_rbac");

    seed_user(&pool, "u-super", "super", "secret123", Role::SuperAdmin).await;
    seed_user(&pool, "u-branch", "badmin", "secret123", Role::BranchAdmin).await;
    upsert_folder(
        &pool,
        &NewFolder {
            id: "f-allowed".to_string(),
            parent_folder_id: Some("root".to_string()),
            name: "AllowedBranch".to_string(),
            branch_id: None,
            default_parent_host_id: None,
            default_check_interval: Some(60),
            default_contact_group_id: None,
            default_snmp_cred_id: None,
            tags_json: "{}".to_string(),
        },
    )
    .await
    .unwrap();
    upsert_folder(
        &pool,
        &NewFolder {
            id: "f-other".to_string(),
            parent_folder_id: Some("root".to_string()),
            name: "OtherBranch".to_string(),
            branch_id: None,
            default_parent_host_id: None,
            default_check_interval: Some(60),
            default_contact_group_id: None,
            default_snmp_cred_id: None,
            tags_json: "{}".to_string(),
        },
    )
    .await
    .unwrap();
    set_user_folder_scopes(&pool, "u-branch", &["f-allowed".to_string()])
        .await
        .unwrap();

    let state = WebApiState::new(
        pool.clone(),
        cipher,
        b"super-secret-jwt-key-minimum-32bytes!".to_vec(),
        tpl_dir.clone(),
    );
    let app = router(state);
    let super_cookie = login_cookie(&app, "super", "secret123").await;
    let branch_cookie = login_cookie(&app, "badmin", "secret123").await;

    // 1. SNMP YAML validate & save + invalid syntax rejection + traversal protection
    let invalid_yaml = "id: broken\nchecks: [not_a_map";
    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v1/setup/snmp-templates/validate",
        &super_cookie,
        Some(serde_json::json!({ "yaml": invalid_yaml })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let valid_yaml = r#"id: custom_switch
name: Custom Switch Template
vendor: custom
checks:
  - id: uptime
    service_name: Uptime
    kind: scalar
    oid: "1.3.6.1.2.1.1.3.0"
    value_type: timeticks_sec
"#;
    let (st, saved) = send_json(
        &app,
        "PUT",
        "/api/v1/setup/snmp-templates/custom_switch",
        &super_cookie,
        Some(serde_json::json!({ "yaml": valid_yaml })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(saved["valid"], true);
    assert_eq!(saved["checks_count"], 1);

    let (st, listed_tpls) =
        send_json(&app, "GET", "/api/v1/setup/snmp-templates", &super_cookie, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(listed_tpls.as_array().unwrap().len(), 1);
    assert_eq!(listed_tpls[0]["id"], "custom_switch");

    let (st, _) = send_json(
        &app,
        "PUT",
        "/api/v1/setup/snmp-templates/..%2Fbad",
        &super_cookie,
        Some(serde_json::json!({ "yaml": valid_yaml })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 2. Bearer Token generation returns plaintext once, stores SHA-256 hash
    let (st, tok) = send_json(
        &app,
        "POST",
        "/api/v1/setup/tokens",
        &super_cookie,
        Some(serde_json::json!({
            "name": "Kasir Agent",
            "scope": "agent_push",
            "bound_host_id": "kasir-01"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let raw_tok = tok["raw_token"].as_str().unwrap().to_string();
    assert!(raw_tok.starts_with("rm_live_"));
    assert!(verify_api_token(&pool, &raw_tok).await.unwrap().is_some());

    let (st, tok_list) = send_json(&app, "GET", "/api/v1/setup/tokens", &super_cookie, None).await;
    assert_eq!(st, StatusCode::OK);
    let dump = tok_list.to_string();
    assert!(!dump.contains(&raw_tok));
    assert!(!dump.contains("token_hash"));

    // 3. SuperAdmin user list omits password_hash
    let (st, users) = send_json(&app, "GET", "/api/v1/setup/users", &super_cookie, None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!users.to_string().contains("password_hash"));

    // 4. BranchAdmin RBAC boundary checks
    let (st, _) = send_json(&app, "GET", "/api/v1/setup/users", &branch_cookie, None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v1/setup/hosts",
        &branch_cookie,
        Some(serde_json::json!({
            "id": "denied-host",
            "display_name": "Denied",
            "folder_id": "f-other",
            "host_type": "icmp_only"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v1/setup/hosts",
        &branch_cookie,
        Some(serde_json::json!({
            "id": "allowed-host",
            "display_name": "Allowed Host",
            "folder_id": "f-allowed",
            "host_type": "icmp_only"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v1/setup/activate-changes",
        &branch_cookie,
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let _ = std::fs::remove_dir_all(tpl_dir);
}

#[tokio::test]
async fn embedded_ui_serves_static_assets_and_api_json_404() {
    let pool = init_in_memory_pool().await.unwrap();
    let cipher = test_cipher();
    let state = WebApiState::new(
        pool,
        cipher,
        b"super-secret-jwt-key-minimum-32bytes!".to_vec(),
        unique_temp_dir("ui"),
    );
    let app = router(state);

    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(ct.contains("text/html"));
    let html = String::from_utf8(to_bytes(resp.into_body(), 1024 * 1024).await.unwrap().to_vec())
        .unwrap();
    assert!(html.contains("RustMon"));

    let js_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/app.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(js_resp.status(), StatusCode::OK);
    assert!(
        js_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("application/javascript")
    );

    // SPA route fallback
    let spa_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/branches/overview")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spa_resp.status(), StatusCode::OK);
    assert!(
        spa_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("text/html")
    );

    // Unknown /api/* returns JSON 404 rather than HTML
    let api_404 = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/unknown-endpoint")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_404.status(), StatusCode::NOT_FOUND);
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(api_404.into_body(), 65536).await.unwrap()).unwrap();
    assert!(body.get("error").is_some());
}

#[tokio::test]
async fn sse_events_stream_delivers_live_state_changes() {
    let pool = init_in_memory_pool().await.unwrap();
    let cipher = test_cipher();
    seed_user(&pool, "u-op", "operator", "secret123", Role::Operator).await;

    let (ev_tx, ev_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
    let engine = StateEngine::load_from_db(pool.clone(), Some(ev_tx))
        .await
        .unwrap();
    upsert_host(
        &pool,
        &UpsertHost {
            id: "sse-host".to_string(),
            display_name: "SSE Host".to_string(),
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
            max_check_attempts: 1,
            tags_json: "{}".to_string(),
            is_enabled: true,
        },
    )
    .await
    .unwrap();

    let state = WebApiState::new(
        pool.clone(),
        cipher,
        b"super-secret-jwt-key-minimum-32bytes!".to_vec(),
        unique_temp_dir("sse"),
    )
    .with_state_engine(engine.clone());
    let bridge = spawn_sse_bridge(ev_rx, state.sse_tx.clone());
    let app = router(state);
    let cookie = login_cookie(&app, "operator", "secret123").await;

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/events/stream")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("text/event-stream")
    );

    // Trigger a state transition that flows through StateEngine -> spawn_sse_bridge -> SSE client
    engine
        .process_batch(CheckBatch {
            batch_id: "sse-b1".to_string(),
            source: CheckSource::AgentPush,
            branch_id: None,
            proxy_host_id: None,
            sent_at_utc: Utc::now(),
            is_historical_replay: false,
            results: vec![CheckResult {
                host_id: "sse-host".to_string(),
                service_name: Some("Memory".to_string()),
                state: ServiceState::Crit.as_code(),
                summary: "RAM 98%".to_string(),
                metrics: vec![],
                timestamp_utc: Utc::now(),
                ttl_sec: Some(180),
            }],
        })
        .await
        .unwrap();

    let mut stream = resp.into_body().into_data_stream();
    let chunk = tokio::time::timeout(std::time::Duration::from_secs(3), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let txt = String::from_utf8(chunk.to_vec()).unwrap();
    assert!(txt.contains("state_change"));
    assert!(txt.contains("sse-host"));

    bridge.abort();
}

#[tokio::test]
async fn cmk_agent_pull_host_setup_and_monitor_badge() {
    let pool = init_in_memory_pool().await.unwrap();
    let cipher = test_cipher();
    seed_user(&pool, "u-super", "super", "secret123", Role::SuperAdmin).await;

    let tpl_dir = unique_temp_dir("cmk_pull_badge");
    let state = WebApiState::new(
        pool,
        cipher,
        b"super-secret-jwt-key-minimum-32bytes!".to_vec(),
        tpl_dir.clone(),
    );
    let app = router(state);
    let cookie = login_cookie(&app, "super", "secret123").await;

    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v1/setup/hosts",
        &cookie,
        Some(serde_json::json!({
            "id": "pull-srv-01",
            "display_name": "Pull Server 01",
            "folder_id": "root",
            "host_type": "cmk_agent_pull",
            "ip_address": "10.10.1.50:6556"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, hosts_json) =
        send_json(&app, "GET", "/api/v1/monitor/hosts", &cookie, None).await;
    assert_eq!(st, StatusCode::OK);
    let hosts = hosts_json.as_array().unwrap();
    let host = hosts.iter().find(|h| h["id"] == "pull-srv-01").unwrap();
    assert_eq!(host["host_type"], "cmk_agent_pull");
    assert_eq!(host["ip_address"], "10.10.1.50:6556");
    assert_eq!(host["mode_badge"], "PULL");

    let js_resp = app
        .oneshot(
            Request::builder()
                .uri("/assets/app.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(js_resp.status(), StatusCode::OK);
    let js = String::from_utf8(to_bytes(js_resp.into_body(), 1024 * 1024).await.unwrap().to_vec())
        .unwrap();
    assert!(js.contains("cmk_agent_pull"));

    let _ = std::fs::remove_dir_all(tpl_dir);
}

#[tokio::test]
async fn discover_receiver_inventory_api_and_tls_registered_flag() {
    use shared_proto::inventory::{HostInventorySnapshot, SoftwarePackageEntry};
    use storage::repo_tls::{bind_host_tls_registration, upsert_host_inventory};

    let pool = init_in_memory_pool().await.unwrap();
    let cipher = test_cipher();
    seed_user(&pool, "u-super", "super", "secret123", Role::SuperAdmin).await;

    let tpl_dir = unique_temp_dir("inv_mtls");
    let state = WebApiState::new(
        pool.clone(),
        cipher,
        b"super-secret-jwt-key-minimum-32bytes!".to_vec(),
        tpl_dir.clone(),
    )
    .with_receiver_port(8443);
    let app = router(state);

    // Public Checkmk discover-receiver endpoint returns configured HTTPS receiver port
    let disc_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/rustmon/check_mk/api/1.0/domain-types/internal/actions/discover-receiver/invoke")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disc_resp.status(), StatusCode::OK);
    let disc_body = String::from_utf8(to_bytes(disc_resp.into_body(), 1024).await.unwrap().to_vec())
        .unwrap();
    assert_eq!(disc_body, "8443");

    let cookie = login_cookie(&app, "super", "secret123").await;
    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v1/setup/hosts",
        &cookie,
        Some(serde_json::json!({
            "id": "inv-host",
            "display_name": "Inventory Test Host",
            "folder_id": "root",
            "host_type": "cmk_agent_pull",
            "ip_address": "192.0.2.50:6556"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, hosts_before) =
        send_json(&app, "GET", "/api/v1/monitor/hosts", &cookie, None).await;
    assert_eq!(st, StatusCode::OK);
    let host_before = hosts_before
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["id"] == "inv-host")
        .unwrap();
    assert_eq!(host_before["tls_registered"], false);

    let (st, inv_empty) = send_json(
        &app,
        "GET",
        "/api/v1/monitor/hosts/inv-host/inventory",
        &cookie,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(inv_empty["total_entries"], 0);

    bind_host_tls_registration(
        &pool,
        "inv-host",
        "550e8400-e29b-41d4-a716-446655440011",
        "-----BEGIN CERTIFICATE-----\nDUMMY\n-----END CERTIFICATE-----\n",
    )
    .await
    .unwrap();

    let mut snap = HostInventorySnapshot::default();
    snap.system
        .insert("Model".to_string(), "Vostro 3400".to_string());
    snap.os
        .insert("Name".to_string(), "Windows 11 Pro".to_string());
    snap.software_packages.push(SoftwarePackageEntry {
        name: "7-Zip".to_string(),
        version: "24.09".to_string(),
        publisher: "Igor Pavlov".to_string(),
        install_date: "2026-11-17".to_string(),
        size: "5200".to_string(),
        path: "C:\\Program Files\\7-Zip".to_string(),
        pkg_type: "registry".to_string(),
    });
    snap.recompute_total_entries();
    upsert_host_inventory(&pool, "inv-host", &snap, Utc::now())
        .await
        .unwrap();

    let (st, hosts_after) =
        send_json(&app, "GET", "/api/v1/monitor/hosts", &cookie, None).await;
    assert_eq!(st, StatusCode::OK);
    let host_after = hosts_after
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["id"] == "inv-host")
        .unwrap();
    assert_eq!(host_after["tls_registered"], true);

    let (st, inv_full) = send_json(
        &app,
        "GET",
        "/api/v1/monitor/hosts/inv-host/inventory",
        &cookie,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(inv_full["host_id"], "inv-host");
    assert_eq!(inv_full["total_entries"], snap.total_entries as i64);
    assert_eq!(inv_full["inventory"]["system"]["Model"], "Vostro 3400");
    assert_eq!(inv_full["inventory"]["software_packages"][0]["name"], "7-Zip");

    let _ = std::fs::remove_dir_all(tpl_dir);
}
