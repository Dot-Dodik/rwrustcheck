//! Pluggable delivery providers: Telegram Bot API, WhatsApp Webhook Adapter, and Async SMTP (`lettre`).

use crate::NotifierError;
use crate::templates::render_whatsapp_payload;
use dashmap::DashMap;
use lettre::message::{Mailbox, MultiPart, SinglePart, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TelegramChannelConfig {
    pub api_base_url: String,
    pub message_thread_id: Option<i64>,
    pub disable_notification: bool,
}

impl Default for TelegramChannelConfig {
    fn default() -> Self {
        Self {
            api_base_url: "https://api.telegram.org".to_string(),
            message_thread_id: None,
            disable_notification: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WhatsAppChannelConfig {
    /// Preset: `waha`, `evolution`, `fonnte`, or `generic`.
    pub preset: String,
    pub endpoint_url: String,
    pub auth_header: Option<String>,
    pub auth_prefix: Option<String>,
    pub session: Option<String>,
    /// Optional custom JSON template using `{{target}}` and `{{message}}`.
    pub payload_template: Option<String>,
    /// Minimum spacing between WhatsApp messages in ms to prevent account bans.
    pub rate_limit_ms: u64,
}

impl Default for WhatsAppChannelConfig {
    fn default() -> Self {
        Self {
            preset: "generic".to_string(),
            endpoint_url: String::new(),
            auth_header: Some("Authorization".to_string()),
            auth_prefix: Some("Bearer ".to_string()),
            session: Some("default".to_string()),
            payload_template: None,
            rate_limit_ms: 2000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SmtpChannelConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub from_addr: String,
    /// `starttls`, `tls`, or `none`.
    pub tls_mode: String,
    pub timeout_sec: u64,
}

impl Default for SmtpChannelConfig {
    fn default() -> Self {
        Self {
            host: "localhost".to_string(),
            port: 587,
            username: String::new(),
            from_addr: "rustmon@localhost".to_string(),
            tls_mode: "starttls".to_string(),
            timeout_sec: 15,
        }
    }
}

/// Abstract transport used by the spooler for delivery (mockable in unit/integration tests).
pub trait NotificationTransport: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    fn deliver(
        &self,
        channel_id: &str,
        provider: &str,
        config_json: &str,
        plaintext_secret: &str,
        recipient: &str,
        subject: &str,
        body_text: &str,
        body_html: Option<&str>,
    ) -> impl Future<Output = Result<(), NotifierError>> + Send;
}

/// Production HTTP/SMTP delivery transport with per-channel WhatsApp rate limiting.
pub struct RealNotificationTransport {
    http: reqwest::Client,
    wa_rate_gates: DashMap<String, Arc<Mutex<Option<Instant>>>>,
}

impl RealNotificationTransport {
    pub fn new() -> Result<Self, NotifierError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self {
            http,
            wa_rate_gates: DashMap::new(),
        })
    }

    /// Variant bypassing env HTTP proxies (useful for loopback test servers and LAN gateways).
    pub fn new_no_proxy() -> Result<Self, NotifierError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .no_proxy()
            .build()?;
        Ok(Self {
            http,
            wa_rate_gates: DashMap::new(),
        })
    }

    async fn wait_rate_limit(&self, channel_id: &str, min_spacing_ms: u64) {
        if min_spacing_ms == 0 {
            return;
        }
        let gate = {
            self.wa_rate_gates
                .entry(channel_id.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(None)))
                .clone()
        };
        let mut guard = gate.lock().await;
        let spacing = Duration::from_millis(min_spacing_ms);
        if let Some(last) = *guard {
            let elapsed = last.elapsed();
            if elapsed < spacing {
                tokio::time::sleep(spacing - elapsed).await;
            }
        }
        *guard = Some(Instant::now());
    }

    async fn send_telegram(
        &self,
        cfg: &TelegramChannelConfig,
        bot_token: &str,
        recipient: &str,
        body_html: &str,
    ) -> Result<(), NotifierError> {
        if bot_token.trim().is_empty() {
            return Err(NotifierError::InvalidConfig(
                "telegram bot_token is empty".to_string(),
            ));
        }

        let (chat_id, recipient_thread) = match recipient.split_once(':') {
            Some((cid, tid_str)) => (cid.trim(), tid_str.trim().parse::<i64>().ok()),
            None => (recipient.trim(), None),
        };
        let thread_id = recipient_thread.or(cfg.message_thread_id);

        let base = cfg.api_base_url.trim_end_matches('/');
        let url = format!("{base}/bot{}/sendMessage", bot_token.trim());

        let mut payload = serde_json::json!({
            "chat_id": chat_id,
            "text": body_html,
            "parse_mode": "HTML",
            "disable_notification": cfg.disable_notification
        });
        if let Some(tid) = thread_id
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert("message_thread_id".to_string(), serde_json::json!(tid));
        }

        let resp = self.http.post(url).json(&payload).send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(NotifierError::Delivery(format!(
                "telegram HTTP {status}: {text}"
            )));
        }
        Ok(())
    }

    async fn send_whatsapp(
        &self,
        channel_id: &str,
        cfg: &WhatsAppChannelConfig,
        api_key: &str,
        recipient: &str,
        message: &str,
    ) -> Result<(), NotifierError> {
        if cfg.endpoint_url.trim().is_empty() {
            return Err(NotifierError::InvalidConfig(
                "whatsapp endpoint_url is empty".to_string(),
            ));
        }
        self.wait_rate_limit(channel_id, cfg.rate_limit_ms).await;

        let body_json = render_whatsapp_payload(cfg, recipient, message)?;
        let mut req = self
            .http
            .post(cfg.endpoint_url.trim())
            .header("Content-Type", "application/json")
            .body(body_json);

        if !api_key.trim().is_empty()
            && let Some(ref hdr) = cfg.auth_header
            && !hdr.trim().is_empty()
        {
            let prefix = cfg.auth_prefix.as_deref().unwrap_or("");
            req = req.header(hdr.trim(), format!("{prefix}{}", api_key.trim()));
        }

        let resp = req.send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(NotifierError::Delivery(format!(
                "whatsapp HTTP {status}: {text}"
            )));
        }
        Ok(())
    }

    async fn send_smtp(
        &self,
        cfg: &SmtpChannelConfig,
        password: &str,
        recipient: &str,
        subject: &str,
        body_text: &str,
        body_html: Option<&str>,
    ) -> Result<(), NotifierError> {
        let from_mb: Mailbox = cfg
            .from_addr
            .parse()
            .map_err(|e| NotifierError::InvalidConfig(format!("invalid from_addr: {e}")))?;
        let to_mb: Mailbox = recipient
            .parse()
            .map_err(|e| NotifierError::InvalidConfig(format!("invalid recipient email: {e}")))?;

        let builder = Message::builder()
            .from(from_mb)
            .to(to_mb)
            .subject(subject);

        let email = match body_html {
            Some(html) => builder
                .multipart(
                    MultiPart::alternative()
                        .singlepart(
                            SinglePart::builder()
                                .header(ContentType::TEXT_PLAIN)
                                .body(body_text.to_string()),
                        )
                        .singlepart(
                            SinglePart::builder()
                                .header(ContentType::TEXT_HTML)
                                .body(html.to_string()),
                        ),
                )
                .map_err(|e| NotifierError::Smtp(e.to_string()))?,
            None => builder
                .body(body_text.to_string())
                .map_err(|e| NotifierError::Smtp(e.to_string()))?,
        };

        let timeout = Some(Duration::from_secs(cfg.timeout_sec.max(1)));
        let mut transport_builder = match cfg.tls_mode.to_ascii_lowercase().as_str() {
            "tls" | "smtps" => AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.host)
                .map_err(|e| NotifierError::Smtp(e.to_string()))?,
            "none" | "plain" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&cfg.host),
            _ => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.host)
                .map_err(|e| NotifierError::Smtp(e.to_string()))?,
        };
        transport_builder = transport_builder.port(cfg.port).timeout(timeout);

        if !cfg.username.trim().is_empty() {
            transport_builder = transport_builder
                .credentials(Credentials::new(cfg.username.clone(), password.to_string()));
        }

        let mailer = transport_builder.build();
        mailer
            .send(email)
            .await
            .map_err(|e| NotifierError::Smtp(e.to_string()))?;
        Ok(())
    }
}

impl NotificationTransport for RealNotificationTransport {
    async fn deliver(
        &self,
        channel_id: &str,
        provider: &str,
        config_json: &str,
        plaintext_secret: &str,
        recipient: &str,
        subject: &str,
        body_text: &str,
        body_html: Option<&str>,
    ) -> Result<(), NotifierError> {
        match provider {
            "telegram" => {
                let cfg: TelegramChannelConfig = serde_json::from_str(config_json)?;
                self.send_telegram(&cfg, plaintext_secret, recipient, body_text)
                    .await
            }
            "whatsapp" => {
                let cfg: WhatsAppChannelConfig = serde_json::from_str(config_json)?;
                self.send_whatsapp(channel_id, &cfg, plaintext_secret, recipient, body_text)
                    .await
            }
            "smtp" => {
                let cfg: SmtpChannelConfig = serde_json::from_str(config_json)?;
                self.send_smtp(
                    &cfg,
                    plaintext_secret,
                    recipient,
                    subject,
                    body_text,
                    body_html,
                )
                .await
            }
            other => Err(NotifierError::InvalidConfig(format!(
                "unknown notification provider '{other}'"
            ))),
        }
    }
}
