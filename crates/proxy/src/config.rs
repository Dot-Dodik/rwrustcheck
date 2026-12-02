//! Configuration models for `rustmon-proxy` branch satellite collectors.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Default maximum offline ring-buffer batches (`500` batches per PRD/Milestone 5).
pub const DEFAULT_MAX_BUFFER_BATCHES: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    pub central_url: String,
    pub bearer_token: String,
    pub branch_id: String,
    pub proxy_host_id: Option<String>,
    pub templates_dir: PathBuf,
    pub buffer_dir: PathBuf,
    pub max_buffer_batches: usize,
    pub poll_interval_sec: u64,
    pub snmp_concurrency: usize,
    pub icmp_concurrency: usize,
    pub request_timeout_sec: u64,
    pub accept_invalid_certs: bool,
    pub bypass_env_proxy: bool,
    pub targets: Vec<ProxyTarget>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            central_url: "http://127.0.0.1:8080".to_string(),
            bearer_token: String::new(),
            branch_id: "branch-default".to_string(),
            proxy_host_id: None,
            templates_dir: PathBuf::from("./templates/snmp"),
            buffer_dir: PathBuf::from("./proxy_buffer"),
            max_buffer_batches: DEFAULT_MAX_BUFFER_BATCHES,
            poll_interval_sec: 30,
            snmp_concurrency: 16,
            icmp_concurrency: 16,
            request_timeout_sec: 15,
            accept_invalid_certs: false,
            bypass_env_proxy: false,
            targets: Vec::new(),
        }
    }
}

impl ProxyConfig {
    /// Loads configuration from a JSON file (`RUSTMON_PROXY_CONFIG`) or falls back to env vars.
    pub async fn load() -> Result<Self, crate::ProxyError> {
        if let Ok(path_str) = std::env::var("RUSTMON_PROXY_CONFIG")
            && !path_str.trim().is_empty()
        {
            let mut cfg = Self::from_file(Path::new(path_str.trim())).await?;
            cfg.apply_env_overrides();
            return Ok(cfg);
        }

        let mut cfg = Self::default();
        cfg.apply_env_overrides();
        Ok(cfg)
    }

    /// Reads and parses a JSON config file off Tokio's worker pool (`spawn_blocking`).
    pub async fn from_file(path: &Path) -> Result<Self, crate::ProxyError> {
        let p = path.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<Self, crate::ProxyError> {
            let content = std::fs::read_to_string(&p)?;
            let parsed: ProxyConfig = serde_json::from_str(&content)?;
            Ok(parsed)
        })
        .await
        .map_err(|e| crate::ProxyError::Io(std::io::Error::other(e.to_string())))?
    }

    pub fn apply_env_overrides(&mut self) {
        if let Ok(v) = std::env::var("RUSTMON_CENTRAL_URL")
            && !v.trim().is_empty()
        {
            self.central_url = v.trim().trim_end_matches('/').to_string();
        }
        if let Ok(v) = std::env::var("RUSTMON_PROXY_TOKEN")
            && !v.trim().is_empty()
        {
            self.bearer_token = v.trim().to_string();
        }
        if let Ok(v) = std::env::var("RUSTMON_BRANCH_ID")
            && !v.trim().is_empty()
        {
            self.branch_id = v.trim().to_string();
        }
        if let Ok(v) = std::env::var("RUSTMON_PROXY_HOST_ID")
            && !v.trim().is_empty()
        {
            self.proxy_host_id = Some(v.trim().to_string());
        }
        if let Ok(v) = std::env::var("RUSTMON_TEMPLATES_DIR")
            && !v.trim().is_empty()
        {
            self.templates_dir = PathBuf::from(v.trim());
        }
        if let Ok(v) = std::env::var("RUSTMON_BUFFER_DIR")
            && !v.trim().is_empty()
        {
            self.buffer_dir = PathBuf::from(v.trim());
        }
        if let Ok(v) = std::env::var("RUSTMON_POLL_INTERVAL_SEC")
            && let Ok(secs) = v.trim().parse::<u64>()
            && secs >= 5
        {
            self.poll_interval_sec = secs;
        }
        if let Ok(v) = std::env::var("RUSTMON_MAX_BUFFER_BATCHES")
            && let Ok(max_b) = v.trim().parse::<usize>()
            && max_b >= 1
        {
            self.max_buffer_batches = max_b;
        }
    }
}

/// Target device specification polled asynchronously on the branch LAN.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProxyTarget {
    Snmp {
        host_id: String,
        ip: String,
        #[serde(default = "default_snmp_port")]
        port: u16,
        template_id: String,
        #[serde(default = "default_snmp_version")]
        version: String,
        #[serde(default = "default_community")]
        community: String,
        #[serde(default)]
        username: String,
        #[serde(default)]
        auth_protocol: String,
        #[serde(default)]
        auth_password: String,
        #[serde(default)]
        priv_protocol: String,
        #[serde(default)]
        priv_password: String,
        #[serde(default = "default_snmp_timeout_ms")]
        timeout_ms: u64,
    },
    Icmp {
        host_id: String,
        ip: String,
        service_name: Option<String>,
        #[serde(default = "default_icmp_count")]
        count: u32,
        #[serde(default = "default_icmp_timeout_ms")]
        timeout_ms: u64,
    },
    Tcp {
        host_id: String,
        service_name: String,
        addr: String,
        #[serde(default = "default_tcp_timeout_ms")]
        timeout_ms: u64,
    },
    CmkAgent {
        host_id: String,
        addr: String,
        #[serde(default = "default_cmk_agent_timeout_ms")]
        timeout_ms: u64,
    },
    Http {
        host_id: String,
        service_name: String,
        url: String,
        #[serde(default)]
        expected_status: u16,
        #[serde(default = "default_tcp_timeout_ms")]
        timeout_ms: u64,
    },
    Unifi {
        host_id: String,
        base_url: String,
        #[serde(default = "default_unifi_site")]
        site: String,
        username: String,
        password: String,
        #[serde(default = "default_true")]
        is_unifi_os: bool,
        #[serde(default = "default_true")]
        accept_invalid_certs: bool,
        device_match: Option<String>,
        #[serde(default = "default_unifi_timeout_ms")]
        timeout_ms: u64,
    },
}

fn default_snmp_port() -> u16 {
    161
}
fn default_snmp_version() -> String {
    "2c".to_string()
}
fn default_community() -> String {
    "public".to_string()
}
fn default_snmp_timeout_ms() -> u64 {
    3000
}
fn default_icmp_count() -> u32 {
    3
}
fn default_icmp_timeout_ms() -> u64 {
    1500
}
fn default_tcp_timeout_ms() -> u64 {
    2000
}
fn default_cmk_agent_timeout_ms() -> u64 {
    5000
}
fn default_unifi_site() -> String {
    "default".to_string()
}
fn default_unifi_timeout_ms() -> u64 {
    5000
}
fn default_true() -> bool {
    true
}
