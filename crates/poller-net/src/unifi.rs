//! UniFi Network Controller REST API client (`/api/s/{site}/stat/device`) for UniFi AP U7 Outdoor.

use crate::NetPollerError;
use chrono::{DateTime, Utc};
use reqwest::header::{COOKIE, HeaderMap, SET_COOKIE};
use serde::{Deserialize, Serialize};
use shared_proto::{CheckResult, MetricPoint, ServiceState};
use std::fmt;
use std::time::Duration;
use tokio::sync::Mutex;

/// Connection settings for a UniFi Network Controller (classic or UniFi OS).
#[derive(Clone)]
pub struct UniFiConfig {
    pub base_url: String,
    pub site: String,
    pub username: String,
    pub password: String,
    pub is_unifi_os: bool,
    pub accept_invalid_certs: bool,
    pub timeout: Duration,
}

impl fmt::Debug for UniFiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UniFiConfig")
            .field("base_url", &self.base_url)
            .field("site", &self.site)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("is_unifi_os", &self.is_unifi_os)
            .finish()
    }
}

#[derive(Serialize)]
struct LoginRequest<'a> {
    username: &'a str,
    password: &'a str,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct UniFiDeviceResponse {
    pub data: Vec<UniFiDevice>,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct UniFiDevice {
    pub mac: String,
    pub name: String,
    pub model: String,
    pub ip: String,
    /// UniFi adoption/connection state: `1` = connected/online.
    pub state: i32,
    pub adopted: bool,
    pub uptime: u64,
    pub num_sta: u32,
    #[serde(rename = "user-num_sta")]
    pub user_num_sta: Option<u32>,
    #[serde(rename = "guest-num_sta")]
    pub guest_num_sta: Option<u32>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub general_temperature: Option<f64>,
    #[serde(rename = "system-stats")]
    pub system_stats: Option<UniFiSystemStats>,
    pub radio_table_stats: Vec<UniFiRadioStats>,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct UniFiSystemStats {
    pub cpu: Option<String>,
    pub mem: Option<String>,
    pub uptime: Option<String>,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct UniFiRadioStats {
    pub name: String,
    /// Radio band: `ng` (2.4 GHz), `na` (5 GHz), `6e` (6 GHz).
    pub radio: String,
    pub channel: Option<u32>,
    pub cu_total: Option<f64>,
    pub cu_self_rx: Option<f64>,
    pub cu_self_tx: Option<f64>,
    pub num_sta: u32,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
}

/// Async UniFi Controller REST API client maintaining cookie session state.
pub struct UniFiClient {
    config: UniFiConfig,
    http: reqwest::Client,
    session_cookie: Mutex<Option<String>>,
}

impl UniFiClient {
    pub fn new(config: UniFiConfig) -> Result<Self, NetPollerError> {
        let http = reqwest::Client::builder()
            .timeout(config.timeout)
            .danger_accept_invalid_certs(config.accept_invalid_certs)
            .no_proxy()
            .build()?;
        Ok(Self {
            config,
            http,
            session_cookie: Mutex::new(None),
        })
    }

    fn base(&self) -> &str {
        self.config.base_url.trim_end_matches('/')
    }

    fn login_url(&self) -> String {
        if self.config.is_unifi_os {
            format!("{}/api/auth/login", self.base())
        } else {
            format!("{}/api/login", self.base())
        }
    }

    fn stat_device_url(&self) -> String {
        let site = self.config.site.trim();
        let site = if site.is_empty() { "default" } else { site };
        if self.config.is_unifi_os {
            format!("{}/proxy/network/api/s/{site}/stat/device", self.base())
        } else {
            format!("{}/api/s/{site}/stat/device", self.base())
        }
    }

    async fn login(&self) -> Result<String, NetPollerError> {
        let resp = self
            .http
            .post(self.login_url())
            .json(&LoginRequest {
                username: &self.config.username,
                password: &self.config.password,
            })
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(NetPollerError::UniFiAuth(format!(
                "login HTTP {}",
                resp.status()
            )));
        }

        let cookie = extract_cookie_header(resp.headers());
        *self.session_cookie.lock().await = Some(cookie.clone());
        Ok(cookie)
    }

    /// Fetches all devices reported by `/api/s/{site}/stat/device`, auto-retrying login once on 401.
    pub async fn fetch_devices(&self) -> Result<Vec<UniFiDevice>, NetPollerError> {
        let cookie = {
            let guard = self.session_cookie.lock().await;
            guard.clone()
        };
        let cookie = match cookie {
            Some(c) => c,
            None => self.login().await?,
        };

        let url = self.stat_device_url();
        let mut req = self.http.get(&url);
        if !cookie.is_empty() {
            req = req.header(COOKIE, &cookie);
        }
        let resp = req.send().await?;

        let resp = if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            let fresh_cookie = self.login().await?;
            let mut retry = self.http.get(&url);
            if !fresh_cookie.is_empty() {
                retry = retry.header(COOKIE, &fresh_cookie);
            }
            retry.send().await?
        } else {
            resp
        };

        if !resp.status().is_success() {
            return Err(NetPollerError::UniFiApi(format!(
                "stat/device HTTP {}",
                resp.status()
            )));
        }

        let parsed: UniFiDeviceResponse = resp.json().await?;
        Ok(parsed.data)
    }
}

fn extract_cookie_header(headers: &HeaderMap) -> String {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|s| s.split(';').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("; ")
}

/// Converts a single `UniFiDevice` (e.g., AP UniFi U7 Outdoor) into Checkmk-style `CheckResult`s.
pub fn unifi_device_to_check_results(
    host_id: &str,
    dev: &UniFiDevice,
    now: DateTime<Utc>,
) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let online = dev.state == 1;
    let status_state = if online {
        ServiceState::Ok
    } else {
        ServiceState::Crit
    };

    results.push(CheckResult {
        host_id: host_id.to_string(),
        service_name: Some("UniFi_AP_Status".to_string()),
        state: status_state.as_code(),
        summary: format!(
            "{} ({}) state={} adopted={} uptime={}s",
            if dev.name.is_empty() { &dev.mac } else { &dev.name },
            dev.model,
            if online { "ONLINE" } else { "OFFLINE" },
            dev.adopted,
            dev.uptime
        ),
        metrics: vec![
            MetricPoint {
                key: "uptime_sec".to_string(),
                value: dev.uptime as f64,
                unit: Some("s".to_string()),
                warn: None,
                crit: None,
                min: Some(0.0),
                max: None,
            },
            MetricPoint {
                key: "tx_bytes".to_string(),
                value: dev.tx_bytes as f64,
                unit: Some("B".to_string()),
                warn: None,
                crit: None,
                min: Some(0.0),
                max: None,
            },
            MetricPoint {
                key: "rx_bytes".to_string(),
                value: dev.rx_bytes as f64,
                unit: Some("B".to_string()),
                warn: None,
                crit: None,
                min: Some(0.0),
                max: None,
            },
        ],
        timestamp_utc: now,
        ttl_sec: None,
    });

    // Clients summary + per-band count
    let mut clients_2g = 0u32;
    let mut clients_5g = 0u32;
    let mut clients_6g = 0u32;

    for r in &dev.radio_table_stats {
        match r.radio.as_str() {
            "ng" => clients_2g += r.num_sta,
            "na" => clients_5g += r.num_sta,
            "6e" | "ax6e" | "be6" => clients_6g += r.num_sta,
            _ => {}
        }

        let band_label = match r.radio.as_str() {
            "ng" => "2G",
            "na" => "5G",
            "6e" | "ax6e" | "be6" => "6G",
            other if !other.is_empty() => other,
            _ => &r.name,
        };
        let cu = r.cu_total.unwrap_or_else(|| {
            r.cu_self_rx.unwrap_or(0.0) + r.cu_self_tx.unwrap_or(0.0)
        });
        let cu_state = if cu > 85.0 {
            ServiceState::Crit
        } else if cu > 70.0 {
            ServiceState::Warn
        } else {
            ServiceState::Ok
        };

        results.push(CheckResult {
            host_id: host_id.to_string(),
            service_name: Some(format!("UniFi_Radio_{band_label}")),
            state: cu_state.as_code(),
            summary: format!(
                "ch={} util={cu:.1}% clients={} tx={}B rx={}B",
                r.channel.unwrap_or(0),
                r.num_sta,
                r.tx_bytes,
                r.rx_bytes
            ),
            metrics: vec![
                MetricPoint {
                    key: "channel_util_pct".to_string(),
                    value: cu,
                    unit: Some("%".to_string()),
                    warn: Some(70.0),
                    crit: Some(85.0),
                    min: Some(0.0),
                    max: Some(100.0),
                },
                MetricPoint {
                    key: "radio_clients".to_string(),
                    value: f64::from(r.num_sta),
                    unit: None,
                    warn: None,
                    crit: None,
                    min: Some(0.0),
                    max: None,
                },
                MetricPoint {
                    key: "tx_bytes".to_string(),
                    value: r.tx_bytes as f64,
                    unit: Some("B".to_string()),
                    warn: None,
                    crit: None,
                    min: Some(0.0),
                    max: None,
                },
                MetricPoint {
                    key: "rx_bytes".to_string(),
                    value: r.rx_bytes as f64,
                    unit: Some("B".to_string()),
                    warn: None,
                    crit: None,
                    min: Some(0.0),
                    max: None,
                },
            ],
            timestamp_utc: now,
            ttl_sec: None,
        });
    }

    results.push(CheckResult {
        host_id: host_id.to_string(),
        service_name: Some("UniFi_Clients".to_string()),
        state: ServiceState::Ok.as_code(),
        summary: format!(
            "total={} (2.4G={clients_2g}, 5G={clients_5g}, 6G={clients_6g})",
            dev.num_sta
        ),
        metrics: vec![
            MetricPoint {
                key: "clients_total".to_string(),
                value: f64::from(dev.num_sta),
                unit: None,
                warn: None,
                crit: None,
                min: Some(0.0),
                max: None,
            },
            MetricPoint {
                key: "clients_2g".to_string(),
                value: f64::from(clients_2g),
                unit: None,
                warn: None,
                crit: None,
                min: Some(0.0),
                max: None,
            },
            MetricPoint {
                key: "clients_5g".to_string(),
                value: f64::from(clients_5g),
                unit: None,
                warn: None,
                crit: None,
                min: Some(0.0),
                max: None,
            },
            MetricPoint {
                key: "clients_6g".to_string(),
                value: f64::from(clients_6g),
                unit: None,
                warn: None,
                crit: None,
                min: Some(0.0),
                max: None,
            },
        ],
        timestamp_utc: now,
        ttl_sec: None,
    });

    // System stats (CPU / RAM / Temp)
    if dev.system_stats.is_some() || dev.general_temperature.is_some() {
        let mut sys_metrics = Vec::new();
        let mut sys_parts = Vec::new();
        let mut sys_state = ServiceState::Ok;

        if let Some(ref ss) = dev.system_stats {
            if let Some(cpu) = ss.cpu.as_deref().and_then(|s| s.trim().parse::<f64>().ok()) {
                if cpu > 95.0 {
                    sys_state = ServiceState::Crit;
                } else if cpu > 80.0 {
                    sys_state = ServiceState::Warn;
                }
                sys_parts.push(format!("CPU={cpu:.1}%"));
                sys_metrics.push(MetricPoint {
                    key: "cpu_pct".to_string(),
                    value: cpu,
                    unit: Some("%".to_string()),
                    warn: Some(80.0),
                    crit: Some(95.0),
                    min: Some(0.0),
                    max: Some(100.0),
                });
            }
            if let Some(mem) = ss.mem.as_deref().and_then(|s| s.trim().parse::<f64>().ok()) {
                if mem > 92.0 {
                    sys_state = ServiceState::Crit;
                } else if mem > 80.0 && sys_state == ServiceState::Ok {
                    sys_state = ServiceState::Warn;
                }
                sys_parts.push(format!("RAM={mem:.1}%"));
                sys_metrics.push(MetricPoint {
                    key: "mem_pct".to_string(),
                    value: mem,
                    unit: Some("%".to_string()),
                    warn: Some(80.0),
                    crit: Some(92.0),
                    min: Some(0.0),
                    max: Some(100.0),
                });
            }
        }

        if let Some(temp) = dev.general_temperature {
            sys_parts.push(format!("Temp={temp:.1}C"));
            sys_metrics.push(MetricPoint {
                key: "temp_c".to_string(),
                value: temp,
                unit: Some("C".to_string()),
                warn: Some(70.0),
                crit: Some(85.0),
                min: None,
                max: None,
            });
        }

        if !sys_metrics.is_empty() {
            results.push(CheckResult {
                host_id: host_id.to_string(),
                service_name: Some("UniFi_System".to_string()),
                state: sys_state.as_code(),
                summary: sys_parts.join(", "),
                metrics: sys_metrics,
                timestamp_utc: now,
                ttl_sec: None,
            });
        }
    }

    results
}
