//! Notification rule matching (branch, folder, tags, host/service regex, and event types).

use crate::NotifierError;
use regex_automata::meta::Regex;
use serde::{Deserialize, Serialize};
use state_engine::types::StateTransitionEvent;
use state_engine::branch_failover::PROXY_HEALTH_SERVICE_NAME;
use std::collections::HashMap;

/// Event classification matched against `match_json.events`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationEventKind {
    HostDown,
    HostUp,
    ServiceWarn,
    ServiceCrit,
    ServiceUnknown,
    ServiceRecovery,
    ProxyFailover,
    ProxyRecovery,
    Flapping,
}

impl NotificationEventKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::HostDown => "HOST DOWN",
            Self::HostUp => "HOST UP",
            Self::ServiceWarn => "WARN",
            Self::ServiceCrit => "CRIT",
            Self::ServiceUnknown => "UNKNOWN",
            Self::ServiceRecovery => "RECOVERY",
            Self::ProxyFailover => "PROXY FAILOVER",
            Self::ProxyRecovery => "PROXY RECOVERY",
            Self::Flapping => "FLAPPING",
        }
    }
}

/// Classifies a `StateTransitionEvent` into a `NotificationEventKind`.
pub fn classify_event(ev: &StateTransitionEvent) -> NotificationEventKind {
    if ev.is_flapping {
        return NotificationEventKind::Flapping;
    }
    if ev.service_name.as_deref() == Some(PROXY_HEALTH_SERVICE_NAME) {
        return if ev.is_recovery || ev.new_state == 0 {
            NotificationEventKind::ProxyRecovery
        } else {
            NotificationEventKind::ProxyFailover
        };
    }
    if ev.service_name.is_none() {
        return if ev.new_state == 0 {
            NotificationEventKind::HostUp
        } else {
            NotificationEventKind::HostDown
        };
    }
    if ev.is_recovery || ev.new_state == 0 {
        NotificationEventKind::ServiceRecovery
    } else {
        match ev.new_state {
            1 => NotificationEventKind::ServiceWarn,
            2 => NotificationEventKind::ServiceCrit,
            _ => NotificationEventKind::ServiceUnknown,
        }
    }
}

/// Deserialized rule matching specification from `notification_rules.match_json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleMatchSpec {
    pub branch_ids: Vec<String>,
    pub folder_ids: Vec<String>,
    pub host_regex: Option<String>,
    pub service_regex: Option<String>,
    pub tags: HashMap<String, String>,
    pub events: Vec<NotificationEventKind>,
}

/// Enriched event context evaluated by notification rules and templates.
#[derive(Debug, Clone)]
pub struct NotificationContext {
    pub event: StateTransitionEvent,
    pub branch_name: Option<String>,
    pub folder_id: String,
    pub host_tags: HashMap<String, String>,
}

/// Evaluates whether `spec` matches `ctx`.
pub fn rule_matches(spec: &RuleMatchSpec, ctx: &NotificationContext) -> Result<bool, NotifierError> {
    if !spec.branch_ids.is_empty() {
        let Some(ref bid) = ctx.event.branch_id else {
            return Ok(false);
        };
        if !spec.branch_ids.iter().any(|b| b == bid) {
            return Ok(false);
        }
    }

    if !spec.folder_ids.is_empty() && !spec.folder_ids.iter().any(|f| f == &ctx.folder_id) {
        return Ok(false);
    }

    for (k, v) in &spec.tags {
        if ctx.host_tags.get(k) != Some(v) {
            return Ok(false);
        }
    }

    if let Some(ref pat) = spec.host_regex {
        let re = Regex::new(pat)
            .map_err(|e| NotifierError::InvalidPattern(format!("host_regex '{pat}': {e}")))?;
        if !re.is_match(&ctx.event.host_id) {
            return Ok(false);
        }
    }

    if let Some(ref pat) = spec.service_regex {
        let re = Regex::new(pat)
            .map_err(|e| NotifierError::InvalidPattern(format!("service_regex '{pat}': {e}")))?;
        let svc_name = ctx.event.service_name.as_deref().unwrap_or("_HOST_");
        if !re.is_match(svc_name) {
            return Ok(false);
        }
    }

    if !spec.events.is_empty() {
        let kind = classify_event(&ctx.event);
        if !spec.events.contains(&kind) {
            return Ok(false);
        }
    }

    Ok(true)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use chrono::Utc;
    use shared_proto::{CheckSource, StateType};

    fn sample_ctx() -> NotificationContext {
        NotificationContext {
            event: StateTransitionEvent {
                occurred_utc: Utc::now(),
                host_id: "depo-sby-sw-01".to_string(),
                branch_id: Some("depo-surabaya".to_string()),
                service_name: Some("PoE_Budget_Unit_1".to_string()),
                prev_state: 0,
                new_state: 2,
                state_type: StateType::Hard,
                source: CheckSource::SatelliteProxy,
                summary: "PoE 95% CRIT".to_string(),
                is_flapping: false,
                suppressed_by_parent: false,
                is_recovery: false,
                should_notify: true,
            },
            branch_name: Some("Depo Surabaya".to_string()),
            folder_id: "f-sby-net".to_string(),
            host_tags: HashMap::from([("vendor".to_string(), "ruijie".to_string())]),
        }
    }

    #[test]
    fn matches_branch_folder_tags_regex_and_events() {
        let ctx = sample_ctx();
        let spec = RuleMatchSpec {
            branch_ids: vec!["depo-surabaya".to_string()],
            folder_ids: vec!["f-sby-net".to_string()],
            host_regex: Some("^depo-sby-".to_string()),
            service_regex: Some("PoE_".to_string()),
            tags: HashMap::from([("vendor".to_string(), "ruijie".to_string())]),
            events: vec![NotificationEventKind::ServiceCrit],
        };
        assert!(rule_matches(&spec, &ctx).unwrap());

        let wrong_tag = RuleMatchSpec {
            tags: HashMap::from([("vendor".to_string(), "mikrotik".to_string())]),
            ..spec.clone()
        };
        assert!(!rule_matches(&wrong_tag, &ctx).unwrap());

        let wrong_event = RuleMatchSpec {
            events: vec![NotificationEventKind::HostDown],
            ..spec
        };
        assert!(!rule_matches(&wrong_event, &ctx).unwrap());
    }
}
