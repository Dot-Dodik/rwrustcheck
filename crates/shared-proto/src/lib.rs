//! Shared wire DTOs, state enums, ZLIB/DEFLATE helpers, and Checkmk text-agent parser for RustMon.

pub mod checkmk_text;
pub mod gzip_enc;
pub mod inventory;
pub mod logging;
pub mod rss;
pub mod zlib_inflate;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

/// Origin of a check result or batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CheckSource {
    AgentPush,
    SatelliteProxy,
    CentralFallback,
}

impl CheckSource {
    /// Returns the canonical database/wire string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AgentPush => "AgentPush",
            Self::SatelliteProxy => "SatelliteProxy",
            Self::CentralFallback => "CentralFallback",
        }
    }
}

impl fmt::Display for CheckSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Host availability state matching `hosts.state` integer values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum HostState {
    Up = 0,
    Down = 1,
    Unreachable = 2,
    Pending = 4,
}

impl HostState {
    /// Converts a raw integer code into a `HostState`, defaulting unknown values to `Pending`.
    pub fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Up,
            1 => Self::Down,
            2 => Self::Unreachable,
            _ => Self::Pending,
        }
    }

    /// Returns the numeric code stored in SQLite.
    pub fn as_code(self) -> u8 {
        self as u8
    }
}

/// Service health state matching Checkmk and `services_current.state` integer values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ServiceState {
    Ok = 0,
    Warn = 1,
    Crit = 2,
    Unknown = 3,
    Pending = 4,
}

impl ServiceState {
    /// Converts a raw integer code into a `ServiceState`, clamping unrecognized codes to `Unknown`.
    pub fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Ok,
            1 => Self::Warn,
            2 => Self::Crit,
            4 => Self::Pending,
            _ => Self::Unknown,
        }
    }

    /// Returns the numeric code stored in SQLite.
    pub fn as_code(self) -> u8 {
        self as u8
    }
}

/// Soft vs Hard state transition type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum StateType {
    Soft,
    Hard,
}

impl StateType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Soft => "SOFT",
            Self::Hard => "HARD",
        }
    }
}

/// Branch polling strategy configured in `branches.polling_strategy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PollingStrategy {
    HybridProxyFirst,
    ProxyOnly,
    DirectOnly,
}

/// Active hybrid failover mode for a branch in `branches.current_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BranchMode {
    ActiveProxy,
    FallbackDirect,
    RecoveryStabilizing,
}

/// A single numeric time-series measurement attached to a `CheckResult`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricPoint {
    pub key: String,
    pub value: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crit: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
}

/// Single host-level (`service_name = None`) or service-level check evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckResult {
    pub host_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    /// Numeric state code: 0=OK/UP, 1=WARN/DOWN, 2=CRIT/UNREACH, 3=UNKNOWN, 4=PENDING.
    pub state: u8,
    pub summary: String,
    #[serde(default)]
    pub metrics: Vec<MetricPoint>,
    pub timestamp_utc: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_sec: Option<u64>,
}

/// Batch of check results emitted by push agents, satellite proxies, or central pollers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckBatch {
    pub batch_id: String,
    pub source: CheckSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_host_id: Option<String>,
    pub sent_at_utc: DateTime<Utc>,
    #[serde(default)]
    pub is_historical_replay: bool,
    pub results: Vec<CheckResult>,
}

/// Structured JSON payload accepted on `POST /api/v1/push/agent`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentPushPayload {
    pub host_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_id: Option<String>,
    #[serde(default = "Utc::now")]
    pub timestamp_utc: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_sec: Option<u64>,
    #[serde(default)]
    pub services: Vec<AgentServiceItem>,
}

/// Service item within `AgentPushPayload`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentServiceItem {
    pub service_name: String,
    pub state: u8,
    pub summary: String,
    #[serde(default)]
    pub metrics: Vec<MetricPoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_utc: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_sec: Option<u64>,
}

impl AgentPushPayload {
    /// Converts a JSON push payload into a normalized `CheckBatch` including a host heartbeat check.
    pub fn into_check_batch(self, batch_id: String) -> Result<CheckBatch, ProtoError> {
        let host_id = self.host_id.trim().to_string();
        if host_id.is_empty() {
            return Err(ProtoError::MissingField("host_id"));
        }

        let mut results = Vec::with_capacity(self.services.len() + 1);
        let agent_summary = match (&self.agent_os, &self.agent_version) {
            (Some(os), Some(ver)) => format!("Agent push OK ({os}, {ver})"),
            (Some(os), None) => format!("Agent push OK ({os})"),
            _ => "Agent push OK".to_string(),
        };

        results.push(CheckResult {
            host_id: host_id.clone(),
            service_name: None,
            state: HostState::Up.as_code(),
            summary: agent_summary,
            metrics: Vec::new(),
            timestamp_utc: self.timestamp_utc,
            ttl_sec: self.ttl_sec,
        });

        for svc in self.services {
            let name = svc.service_name.trim().to_string();
            if name.is_empty() {
                continue;
            }
            results.push(CheckResult {
                host_id: host_id.clone(),
                service_name: Some(name),
                state: ServiceState::from_code(svc.state).as_code(),
                summary: svc.summary,
                metrics: svc.metrics,
                timestamp_utc: svc.timestamp_utc.unwrap_or(self.timestamp_utc),
                ttl_sec: svc.ttl_sec.or(self.ttl_sec),
            });
        }

        Ok(CheckBatch {
            batch_id,
            source: CheckSource::AgentPush,
            branch_id: self.branch_id,
            proxy_host_id: None,
            sent_at_utc: self.timestamp_utc,
            is_historical_replay: false,
            results,
        })
    }
}

/// Response returned on HTTP 202 Accepted by push endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushAckResponse {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch_id: Option<String>,
    pub accepted_results: usize,
    pub historical_metrics_only: usize,
}

/// Errors returned by protocol parsing or DTO validation.
#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("missing required protocol field: {0}")]
    MissingField(&'static str),
    #[error("invalid Checkmk agent payload: {0}")]
    InvalidCheckmkPayload(String),
    #[error("decompression error: {0}")]
    Decompress(String),
    #[error("decompressed payload exceeds allowed size limit")]
    PayloadTooLarge,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn check_batch_json_roundtrip() {
        let now = Utc::now();
        let batch = CheckBatch {
            batch_id: "b-1".to_string(),
            source: CheckSource::SatelliteProxy,
            branch_id: Some("depo-surabaya".to_string()),
            proxy_host_id: Some("proxy-sby-01".to_string()),
            sent_at_utc: now,
            is_historical_replay: false,
            results: vec![CheckResult {
                host_id: "sw-sby-01".to_string(),
                service_name: Some("CPU_Utilization".to_string()),
                state: ServiceState::Ok.as_code(),
                summary: "CPU 18%".to_string(),
                metrics: vec![MetricPoint {
                    key: "cpu_pct".to_string(),
                    value: 18.0,
                    unit: Some("%".to_string()),
                    warn: Some(80.0),
                    crit: Some(95.0),
                    min: Some(0.0),
                    max: Some(100.0),
                }],
                timestamp_utc: now,
                ttl_sec: Some(90),
            }],
        };

        let json = serde_json::to_string(&batch).expect("serialize batch");
        let parsed: CheckBatch = serde_json::from_str(&json).expect("deserialize batch");
        assert_eq!(parsed, batch);
        assert_eq!(parsed.source.as_str(), "SatelliteProxy");
    }

    #[test]
    fn agent_push_payload_builds_host_and_services() {
        let payload = AgentPushPayload {
            host_id: "kasir-01".to_string(),
            hostname: Some("KASIR-01".to_string()),
            agent_os: Some("windows".to_string()),
            agent_version: Some("1.0.2".to_string()),
            branch_id: Some("depo-malang".to_string()),
            timestamp_utc: Utc::now(),
            ttl_sec: Some(180),
            services: vec![
                AgentServiceItem {
                    service_name: "Disk_C".to_string(),
                    state: 1,
                    summary: "82% used".to_string(),
                    metrics: vec![],
                    timestamp_utc: None,
                    ttl_sec: None,
                },
                AgentServiceItem {
                    service_name: "   ".to_string(),
                    state: 0,
                    summary: "ignored".to_string(),
                    metrics: vec![],
                    timestamp_utc: None,
                    ttl_sec: None,
                },
            ],
        };

        let batch = payload.into_check_batch("b-agent".to_string()).expect("batch");
        assert_eq!(batch.source, CheckSource::AgentPush);
        assert_eq!(batch.results.len(), 2);
        assert_eq!(batch.results[0].service_name, None);
        assert_eq!(batch.results[0].state, HostState::Up.as_code());
        assert_eq!(batch.results[1].service_name.as_deref(), Some("Disk_C"));
        assert_eq!(batch.results[1].state, ServiceState::Warn.as_code());
    }
}
