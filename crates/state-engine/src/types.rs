//! Core live-state data structures, errors, and conversion helpers for `state-engine`.

use chrono::{DateTime, Utc};
use shared_proto::{CheckSource, HostState, MetricPoint, ServiceState, StateType};
use std::collections::VecDeque;
use thiserror::Error;

/// Errors returned by `state-engine` operations.
#[derive(Debug, Error)]
pub enum StateEngineError {
    #[error("storage error: {0}")]
    Storage(#[from] storage::StorageError),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("state ingest channel closed")]
    ChannelClosed,
}

/// In-memory live monitoring state for a single host (`DashMap` value).
#[derive(Debug, Clone)]
pub struct HostLiveState {
    pub host_id: String,
    pub branch_id: Option<String>,
    pub parent_host_id: Option<String>,
    pub ttl_sec: u64,
    pub max_check_attempts: u32,
    pub is_enabled: bool,
    pub state: HostState,
    pub state_type: StateType,
    pub current_attempt: u32,
    pub is_flapping: bool,
    pub is_acknowledged: bool,
    pub ack_by: Option<String>,
    pub ack_comment: Option<String>,
    pub last_source: Option<CheckSource>,
    pub last_seen_utc: Option<DateTime<Utc>>,
    pub last_state_change: Option<DateTime<Utc>>,
    pub summary: String,
    pub change_history: VecDeque<DateTime<Utc>>,
}

/// In-memory live monitoring state for a single `(host_id, service_name)` pair.
#[derive(Debug, Clone)]
pub struct ServiceLiveState {
    pub host_id: String,
    pub service_name: String,
    pub state: ServiceState,
    pub state_type: StateType,
    pub current_attempt: u32,
    pub is_flapping: bool,
    pub is_acknowledged: bool,
    pub ack_by: Option<String>,
    pub ack_comment: Option<String>,
    pub summary: String,
    pub metrics: Vec<MetricPoint>,
    pub last_source: Option<CheckSource>,
    pub last_check_utc: DateTime<Utc>,
    pub last_state_change: DateTime<Utc>,
    pub ttl_sec: Option<u64>,
    pub change_history: VecDeque<DateTime<Utc>>,
}

/// Emitted whenever a host or service undergoes a state or state-type transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateTransitionEvent {
    pub occurred_utc: DateTime<Utc>,
    pub host_id: String,
    pub branch_id: Option<String>,
    pub service_name: Option<String>,
    pub prev_state: u8,
    pub new_state: u8,
    pub state_type: StateType,
    pub source: CheckSource,
    pub summary: String,
    pub is_flapping: bool,
    pub suppressed_by_parent: bool,
    pub is_recovery: bool,
    pub should_notify: bool,
}

/// Parses a `StateType` string from SQLite (`SOFT` or `HARD`).
pub fn parse_state_type(raw: &str) -> StateType {
    if raw.eq_ignore_ascii_case("SOFT") {
        StateType::Soft
    } else {
        StateType::Hard
    }
}

/// Parses a `CheckSource` string from SQLite.
pub fn parse_check_source(raw: Option<&str>) -> Option<CheckSource> {
    match raw? {
        "AgentPush" => Some(CheckSource::AgentPush),
        "SatelliteProxy" => Some(CheckSource::SatelliteProxy),
        "CentralFallback" => Some(CheckSource::CentralFallback),
        _ => None,
    }
}

/// Parses an RFC 3339 or SQLite `%Y-%m-%dT%H:%M:%SZ` timestamp string into `DateTime<Utc>`.
pub fn parse_utc_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}
