//! Multi-channel notifier: Telegram Bot API, WhatsApp Webhook Adapter, Async SMTP (`lettre`),
//! rule evaluator, timeperiods, bulk grouping, escalation timers, and persistent SQLite retry spooler.

pub mod providers;
pub mod rules;
pub mod spooler;
pub mod templates;
pub mod timeperiod;

use thiserror::Error;

/// Errors returned by `notifier`.
#[derive(Debug, Error)]
pub enum NotifierError {
    #[error("storage error: {0}")]
    Storage(#[from] storage::StorageError),

    #[error("JSON serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("HTTP delivery error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("SMTP delivery error: {0}")]
    Smtp(String),

    #[error("invalid regex pattern: {0}")]
    InvalidPattern(String),

    #[error("invalid channel configuration: {0}")]
    InvalidConfig(String),

    #[error("provider delivery failed: {0}")]
    Delivery(String),
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::providers::{
        NotificationTransport, RealNotificationTransport, TelegramChannelConfig,
        WhatsAppChannelConfig,
    };
    use super::rules::{NotificationContext, NotificationEventKind, RuleMatchSpec};
    use super::spooler::{MAX_SPOOLER_RETRIES, NotifierEngine};
    use super::timeperiod::DEFAULT_TZ_OFFSET_SECS;
    use super::*;
    use axum::Json;
    use axum::Router;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use chrono::{Duration as ChronoDuration, TimeZone, Utc};
    use shared_proto::{CheckSource, StateType};
    use state_engine::types::StateTransitionEvent;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use storage::crypto::CredentialCipher;
    use storage::db::init_in_memory_pool;
    use storage::repo::{UpsertHost, upsert_host};
    use storage::repo_m3::{
        UpsertNotificationChannel, UpsertNotificationRule, UpsertUser, add_contact_group_member,
        list_spooler_logs, upsert_contact_group, upsert_notification_channel,
        upsert_notification_rule, upsert_user,
    };
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    fn sample_crit_ctx(host_id: &str, service: Option<&str>) -> NotificationContext {
        NotificationContext {
            event: StateTransitionEvent {
                occurred_utc: Utc.with_ymd_and_hms(2026, 12, 2, 3, 0, 0).unwrap(),
                host_id: host_id.to_string(),
                branch_id: Some("depo-sby".to_string()),
                service_name: service.map(ToOwned::to_owned),
                prev_state: 0,
                new_state: 2,
                state_type: StateType::Hard,
                source: CheckSource::SatelliteProxy,
                summary: "CPU 99% CRIT".to_string(),
                is_flapping: false,
                suppressed_by_parent: false,
                is_recovery: false,
                should_notify: true,
            },
            branch_name: Some("Depo Surabaya".to_string()),
            folder_id: "root".to_string(),
            host_tags: HashMap::new(),
        }
    }

    type SentRecord = (String, String, String, Option<String>);

    struct FlakyMockTransport {
        should_fail: AtomicBool,
        sent_log: Mutex<Vec<SentRecord>>,
    }

    impl FlakyMockTransport {
        fn new(fail_initially: bool) -> Self {
            Self {
                should_fail: AtomicBool::new(fail_initially),
                sent_log: Mutex::new(Vec::new()),
            }
        }
    }

    impl NotificationTransport for FlakyMockTransport {
        async fn deliver(
            &self,
            _channel_id: &str,
            provider: &str,
            _config_json: &str,
            plaintext_secret: &str,
            recipient: &str,
            subject: &str,
            body_text: &str,
            body_html: Option<&str>,
        ) -> Result<(), NotifierError> {
            assert!(!plaintext_secret.is_empty());
            if self.should_fail.load(Ordering::SeqCst) {
                return Err(NotifierError::Delivery("simulated gateway timeout".to_string()));
            }
            self.sent_log.lock().await.push((
                provider.to_string(),
                recipient.to_string(),
                format!("{subject}::{body_text}"),
                body_html.map(ToOwned::to_owned),
            ));
            Ok(())
        }
    }

    #[tokio::test]
    async fn telegram_and_whatsapp_http_providers_send_expected_payloads() {
        #[derive(Clone, Default)]
        struct Capture {
            tg: Arc<Mutex<Vec<serde_json::Value>>>,
            wa: Arc<Mutex<Vec<(String, serde_json::Value)>>>,
        }

        async fn tg_handler(
            State(cap): State<Capture>,
            Json(body): Json<serde_json::Value>,
        ) -> StatusCode {
            cap.tg.lock().await.push(body);
            StatusCode::OK
        }

        async fn wa_handler(
            State(cap): State<Capture>,
            headers: HeaderMap,
            Json(body): Json<serde_json::Value>,
        ) -> StatusCode {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            cap.wa.lock().await.push((auth, body));
            StatusCode::OK
        }

        let cap = Capture::default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/botTOKEN_123/sendMessage", post(tg_handler))
            .route("/api/sendText", post(wa_handler))
            .with_state(cap.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let transport = RealNotificationTransport::new_no_proxy().unwrap();

        let tg_cfg = serde_json::to_string(&TelegramChannelConfig {
            api_base_url: format!("http://{addr}"),
            message_thread_id: None,
            disable_notification: false,
        })
        .unwrap();

        transport
            .deliver(
                "tg-main",
                "telegram",
                &tg_cfg,
                "TOKEN_123",
                "-100999888:77",
                "Alert",
                "<b>CRIT</b> Router Down",
                None,
            )
            .await
            .unwrap();

        let tg_reqs = cap.tg.lock().await;
        assert_eq!(tg_reqs.len(), 1);
        assert_eq!(tg_reqs[0]["chat_id"], "-100999888");
        assert_eq!(tg_reqs[0]["message_thread_id"], 77);
        assert_eq!(tg_reqs[0]["parse_mode"], "HTML");

        let wa_cfg = serde_json::to_string(&WhatsAppChannelConfig {
            preset: "waha".to_string(),
            endpoint_url: format!("http://{addr}/api/sendText"),
            auth_header: Some("Authorization".to_string()),
            auth_prefix: Some("Bearer ".to_string()),
            session: Some("noc-bot".to_string()),
            payload_template: None,
            rate_limit_ms: 10,
        })
        .unwrap();

        transport
            .deliver(
                "wa-waha",
                "whatsapp",
                &wa_cfg,
                "wa-key-xyz",
                "628123456789",
                "Alert",
                "Router SBY DOWN",
                None,
            )
            .await
            .unwrap();

        let wa_reqs = cap.wa.lock().await;
        assert_eq!(wa_reqs.len(), 1);
        assert_eq!(wa_reqs[0].0, "Bearer wa-key-xyz");
        assert_eq!(wa_reqs[0].1["chatId"], "628123456789@c.us");
        assert_eq!(wa_reqs[0].1["session"], "noc-bot");
    }

    #[tokio::test]
    async fn escalation_checks_ack_and_spooler_retries_with_backoff() {
        let pool = init_in_memory_pool().await.unwrap();
        let cipher = CredentialCipher::from_bytes([9u8; 32]);

        upsert_host(
            &pool,
            &UpsertHost {
                id: "sby-gw".to_string(),
                display_name: "Gateway SBY".to_string(),
                folder_id: "root".to_string(),
                branch_id: None,
                parent_host_id: None,
                host_type: "snmp_device".to_string(),
                ip_address: Some("10.10.1.1".to_string()),
                os_or_vendor: Some("mikrotik".to_string()),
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

        // Set host to CRIT (state=1/2 non-zero) unacknowledged
        sqlx::query("UPDATE hosts SET state = 1, is_acknowledged = 0 WHERE id = 'sby-gw'")
            .execute(&pool)
            .await
            .unwrap();

        upsert_user(
            &pool,
            &UpsertUser {
                id: "u-sys".to_string(),
                username: "sysadmin".to_string(),
                display_name: "SysAdmin".to_string(),
                password_hash: "hash".to_string(),
                role: "SysAdmin".to_string(),
                is_active: true,
                email: Some("sys@example.com".to_string()),
                telegram_chat_id: Some("1001".to_string()),
                whatsapp_target: None,
                personal_timeperiod: "24x7".to_string(),
                notify_telegram: true,
                notify_whatsapp: false,
                notify_email: true,
            },
        )
        .await
        .unwrap();

        upsert_contact_group(&pool, "cg-sys", "SysAdmin Core", "")
            .await
            .unwrap();
        add_contact_group_member(&pool, "cg-sys", "u-sys")
            .await
            .unwrap();

        upsert_notification_channel(
            &pool,
            &cipher,
            &UpsertNotificationChannel {
                id: "smtp-main".to_string(),
                name: "SMTP Main".to_string(),
                provider: "smtp".to_string(),
                config_json: r#"{"host":"127.0.0.1","port":2525}"#.to_string(),
                plaintext_secret: "smtp-secret-pw".to_string(),
                is_enabled: true,
            },
        )
        .await
        .unwrap();

        // Escalation rule: 15 minutes
        upsert_notification_rule(
            &pool,
            &UpsertNotificationRule {
                id: "rule-esc".to_string(),
                priority: 10,
                name: "Escalate Unacked Host".to_string(),
                is_enabled: true,
                match_json: serde_json::to_string(&RuleMatchSpec {
                    events: vec![NotificationEventKind::HostDown],
                    ..Default::default()
                })
                .unwrap(),
                timeperiod_id: "24x7".to_string(),
                channel_id: "smtp-main".to_string(),
                contact_group_id: "cg-sys".to_string(),
                escalate_after_min: 15,
                bulk_window_sec: 0,
            },
        )
        .await
        .unwrap();

        let mock = Arc::new(FlakyMockTransport::new(true));
        let engine = NotifierEngine::new(
            pool.clone(),
            cipher.clone(),
            mock.clone(),
            Some(DEFAULT_TZ_OFFSET_SECS),
            Some("https://rustmon.local".to_string()),
        );

        let t0 = Utc.with_ymd_and_hms(2026, 12, 2, 3, 0, 0).unwrap();
        engine
            .dispatch_event(sample_crit_ctx("sby-gw", None), t0)
            .await
            .unwrap();

        // Before 15 mins -> nothing enqueued in spooler yet
        assert_eq!(
            engine
                .process_escalations_at(t0 + ChronoDuration::minutes(10))
                .await
                .unwrap(),
            0
        );

        // At 15 mins (still unacked) -> escalation fires into spooler!
        assert_eq!(
            engine
                .process_escalations_at(t0 + ChronoDuration::minutes(15))
                .await
                .unwrap(),
            1
        );

        // First delivery attempt fails -> retry_count = 1, next_retry = +10s
        let t_esc = t0 + ChronoDuration::minutes(15);
        assert_eq!(engine.process_due_spooler_at(t_esc).await.unwrap(), 0);
        let logs1 = list_spooler_logs(&pool, 10).await.unwrap();
        assert_eq!(logs1[0].status, "PENDING");
        assert_eq!(logs1[0].retry_count, 1);

        // Recover transport & advance +11s -> succeeds and marks SENT with Checkmk HTML body
        mock.should_fail.store(false, Ordering::SeqCst);
        assert_eq!(
            engine
                .process_due_spooler_at(t_esc + ChronoDuration::seconds(11))
                .await
                .unwrap(),
            1
        );
        let logs2 = list_spooler_logs(&pool, 10).await.unwrap();
        assert_eq!(logs2[0].status, "SENT");
        let sent = mock.sent_log.lock().await;
        assert_eq!(sent.len(), 1);
        assert!(sent[0].3.as_deref().unwrap().contains("Open Host in RustMon"));

        // Acknowledge host and verify a second escalation does NOT fire
        storage::repo_m3::acknowledge_target(&pool, "sby-gw", None, "admin", "investigating")
            .await
            .unwrap();
        engine
            .dispatch_event(sample_crit_ctx("sby-gw", None), t0 + ChronoDuration::minutes(20))
            .await
            .unwrap();
        assert_eq!(
            engine
                .process_escalations_at(t0 + ChronoDuration::minutes(35))
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn bulk_grouping_merges_multiple_alerts_and_spooler_exhausts_max_retries() {
        let pool = init_in_memory_pool().await.unwrap();
        let cipher = CredentialCipher::from_bytes([3u8; 32]);

        upsert_user(
            &pool,
            &UpsertUser {
                id: "u-noc".to_string(),
                username: "noc".to_string(),
                display_name: "NOC".to_string(),
                password_hash: "h".to_string(),
                role: "Operator".to_string(),
                is_active: true,
                email: None,
                telegram_chat_id: Some("999".to_string()),
                whatsapp_target: None,
                personal_timeperiod: "24x7".to_string(),
                notify_telegram: true,
                notify_whatsapp: false,
                notify_email: false,
            },
        )
        .await
        .unwrap();
        upsert_contact_group(&pool, "cg-noc", "NOC", "")
            .await
            .unwrap();
        add_contact_group_member(&pool, "cg-noc", "u-noc")
            .await
            .unwrap();

        upsert_notification_channel(
            &pool,
            &cipher,
            &UpsertNotificationChannel {
                id: "tg-noc".to_string(),
                name: "TG NOC".to_string(),
                provider: "telegram".to_string(),
                config_json: "{}".to_string(),
                plaintext_secret: "tg-bot-token".to_string(),
                is_enabled: true,
            },
        )
        .await
        .unwrap();

        upsert_notification_rule(
            &pool,
            &UpsertNotificationRule {
                id: "rule-bulk".to_string(),
                priority: 1,
                name: "Bulk TG".to_string(),
                is_enabled: true,
                match_json: "{}".to_string(),
                timeperiod_id: "24x7".to_string(),
                channel_id: "tg-noc".to_string(),
                contact_group_id: "cg-noc".to_string(),
                escalate_after_min: 0,
                bulk_window_sec: 15,
            },
        )
        .await
        .unwrap();

        struct AlwaysFailTransport(AtomicUsize);
        impl NotificationTransport for AlwaysFailTransport {
            async fn deliver(
                &self,
                _: &str,
                _: &str,
                _: &str,
                _: &str,
                _: &str,
                _: &str,
                _: &str,
                _: Option<&str>,
            ) -> Result<(), NotifierError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(NotifierError::Delivery("permanent failure".to_string()))
            }
        }

        let transport = Arc::new(AlwaysFailTransport(AtomicUsize::new(0)));
        let engine = NotifierEngine::new(pool.clone(), cipher, transport.clone(), None, None);
        let t0 = Utc::now();

        for svc in ["CPU", "RAM", "Disk"] {
            engine
                .dispatch_event(sample_crit_ctx("h1", Some(svc)), t0)
                .await
                .unwrap();
        }
        // Not flushed yet at +10s
        assert_eq!(
            engine
                .flush_bulk_at(t0 + ChronoDuration::seconds(10))
                .await
                .unwrap(),
            0
        );
        // Flushed into 1 grouped spooler item at +16s
        assert_eq!(
            engine
                .flush_bulk_at(t0 + ChronoDuration::seconds(16))
                .await
                .unwrap(),
            1
        );

        let logs = list_spooler_logs(&pool, 10).await.unwrap();
        assert_eq!(logs.len(), 1);
        assert!(logs[0].subject.contains("3 alerts grouped"));

        // Drive MAX_SPOOLER_RETRIES failures
        let mut cursor = t0 + ChronoDuration::seconds(16);
        for _ in 0..MAX_SPOOLER_RETRIES {
            let _ = engine.process_due_spooler_at(cursor).await.unwrap();
            cursor += ChronoDuration::minutes(10);
        }
        let final_logs = list_spooler_logs(&pool, 10).await.unwrap();
        assert_eq!(final_logs[0].status, "FAILED");
        assert_eq!(final_logs[0].retry_count, MAX_SPOOLER_RETRIES);
    }
}
