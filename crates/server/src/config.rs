//! Environment configuration loading and key derivation for `rustmon-server`.

use rand::RngCore;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use storage::crypto::CredentialCipher;
use tracing::warn;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_addr: String,
    pub db_path: PathBuf,
    pub templates_dir: PathBuf,
    pub master_key: [u8; 32],
    pub jwt_secret: Vec<u8>,
    pub cookie_secure: bool,
    pub session_ttl_secs: i64,
    pub snmp_concurrency: usize,
    pub icmp_concurrency: usize,
    pub ping_timeout_ms: u64,
    pub ui_base_url: Option<String>,
    pub bootstrap_admin_user: String,
    pub bootstrap_admin_password: Option<String>,
    pub receiver_bind_addr: Option<String>,
}

impl ServerConfig {
    /// Parses runtime configuration from environment variables with OMV/Docker defaults.
    pub fn from_env() -> Self {
        let bind_addr =
            std::env::var("RUSTMON_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
        let db_path = PathBuf::from(
            std::env::var("RUSTMON_DB_PATH").unwrap_or_else(|_| "/data/rustmon.db".to_string()),
        );
        let templates_dir = PathBuf::from(
            std::env::var("RUSTMON_TEMPLATES_DIR")
                .unwrap_or_else(|_| "/app/templates/snmp".to_string()),
        );

        let master_key = resolve_32_byte_key(
            std::env::var("RUSTMON_MASTER_KEY").ok().as_deref(),
            "RUSTMON_MASTER_KEY",
        );
        let jwt_secret = resolve_32_byte_key(
            std::env::var("RUSTMON_JWT_SECRET").ok().as_deref(),
            "RUSTMON_JWT_SECRET",
        )
        .to_vec();

        let cookie_secure = std::env::var("RUSTMON_COOKIE_SECURE")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

        let session_ttl_secs = std::env::var("RUSTMON_SESSION_TTL_SECS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|&v| v > 60)
            .unwrap_or(8 * 3600);

        let snmp_concurrency = std::env::var("RUSTMON_SNMP_CONCURRENCY")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(32);

        let icmp_concurrency = std::env::var("RUSTMON_ICMP_CONCURRENCY")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(32);

        let ping_timeout_ms = std::env::var("RUSTMON_PING_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v >= 100)
            .unwrap_or(1500);

        let ui_base_url = std::env::var("RUSTMON_UI_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let bootstrap_admin_user = std::env::var("RUSTMON_ADMIN_USER")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "admin".to_string());

        let bootstrap_admin_password = std::env::var("RUSTMON_ADMIN_PASSWORD")
            .ok()
            .filter(|s| !s.trim().is_empty());

        let receiver_bind_addr = match std::env::var("RUSTMON_RECEIVER_BIND_ADDR") {
            Ok(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty()
                    || trimmed.eq_ignore_ascii_case("disabled")
                    || trimmed.eq_ignore_ascii_case("off")
                {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            Err(_) => Some("0.0.0.0:8000".to_string()),
        };

        Self {
            bind_addr,
            db_path,
            templates_dir,
            master_key,
            jwt_secret,
            cookie_secure,
            session_ttl_secs,
            snmp_concurrency,
            icmp_concurrency,
            ping_timeout_ms,
            ui_base_url,
            bootstrap_admin_user,
            bootstrap_admin_password,
            receiver_bind_addr,
        }
    }

    pub fn cipher(&self) -> CredentialCipher {
        CredentialCipher::from_bytes(self.master_key)
    }
}

fn resolve_32_byte_key(raw: Option<&str>, var_name: &str) -> [u8; 32] {
    if let Some(val) = raw.map(str::trim).filter(|v| !v.is_empty())
        && !val.starts_with("CHANGE_ME")
    {
        if val.len() == 64
            && let Ok(bytes) = hex::decode(val)
            && let Ok(arr) = <[u8; 32]>::try_from(bytes)
        {
            return arr;
        }
        let digest = Sha256::digest(val.as_bytes());
        return digest.into();
    }

    warn!(
        env = var_name,
        "using ephemeral random key because env var is unset or still placeholder"
    );
    let mut random_key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random_key);
    random_key
}
