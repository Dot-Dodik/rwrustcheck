//! Pure state-transition functions for hosts and services (Soft/Hard, Ack reset, Flapping, Suppression).

use crate::flapping::record_and_evaluate_flapping;
use crate::types::{HostLiveState, ServiceLiveState, StateTransitionEvent};
use chrono::{DateTime, Utc};
use shared_proto::{CheckSource, HostState, MetricPoint, ServiceState, StateType};

/// Result of applying a single host-level evaluation.
#[derive(Debug, Clone)]
pub struct HostTransitionOutcome {
    pub event: Option<StateTransitionEvent>,
    pub record_state_event: bool,
    pub became_hard_down: bool,
}

/// Result of applying a single service-level evaluation.
#[derive(Debug, Clone)]
pub struct ServiceTransitionOutcome {
    pub event: Option<StateTransitionEvent>,
    pub record_state_event: bool,
}

/// Applies Soft/Hard, Parent-Child suppression, and Flapping rules to a host state.
///
/// Synthetic stale checks pass `update_last_seen = false` so `last_seen_utc` continues to reflect
/// the last real observation received from an agent, proxy, or poller.
pub fn apply_host_transition(
    host: &mut HostLiveState,
    incoming: HostState,
    parent_hard_down: bool,
    source: CheckSource,
    summary: String,
    now: DateTime<Utc>,
    update_last_seen: bool,
) -> HostTransitionOutcome {
    let prev_state = host.state;
    let prev_type = host.state_type;
    let was_pending = prev_state == HostState::Pending;
    let attempts = host.max_check_attempts.max(1);

    if update_last_seen {
        host.last_seen_utc = Some(now);
    }
    host.last_source = Some(source);
    host.summary = summary.clone();

    let (effective, suppressed) = match incoming {
        HostState::Down if parent_hard_down => (HostState::Unreachable, true),
        HostState::Unreachable => (HostState::Unreachable, parent_hard_down),
        other => (other, false),
    };

    match effective {
        HostState::Up => {
            host.state = HostState::Up;
            host.state_type = StateType::Hard;
            host.current_attempt = 1;
            host.is_acknowledged = false;
            host.ack_by = None;
            host.ack_comment = None;
        }
        HostState::Unreachable => {
            host.state = HostState::Unreachable;
            host.state_type = StateType::Hard;
            host.current_attempt = 1;
        }
        HostState::Down => {
            if matches!(
                prev_state,
                HostState::Up | HostState::Pending | HostState::Unreachable
            ) {
                host.current_attempt = 1;
                host.state_type = if attempts <= 1 {
                    StateType::Hard
                } else {
                    StateType::Soft
                };
            } else if prev_type == StateType::Soft {
                host.current_attempt = host.current_attempt.saturating_add(1);
                host.state_type = if host.current_attempt >= attempts {
                    StateType::Hard
                } else {
                    StateType::Soft
                };
            } else {
                host.state_type = StateType::Hard;
            }
            host.state = HostState::Down;
        }
        HostState::Pending => {
            host.state = HostState::Pending;
            host.state_type = StateType::Hard;
            host.current_attempt = 1;
        }
    }

    let state_changed = prev_state != host.state;
    let type_changed = prev_type != host.state_type;

    if state_changed || type_changed {
        host.last_state_change = Some(now);
    }

    host.is_flapping =
        record_and_evaluate_flapping(&mut host.change_history, state_changed, was_pending, now);

    let is_recovery = host.state == HostState::Up
        && state_changed
        && !was_pending
        && prev_type == StateType::Hard
        && prev_state == HostState::Down;

    let became_hard_down = host.state == HostState::Down
        && host.state_type == StateType::Hard
        && !(prev_state == HostState::Down && prev_type == StateType::Hard);

    let should_notify = !suppressed
        && !host.is_flapping
        && !host.is_acknowledged
        && (became_hard_down || is_recovery);

    let transitioned = state_changed || type_changed;
    let event = transitioned.then(|| StateTransitionEvent {
        occurred_utc: now,
        host_id: host.host_id.clone(),
        branch_id: host.branch_id.clone(),
        service_name: None,
        prev_state: prev_state.as_code(),
        new_state: host.state.as_code(),
        state_type: host.state_type,
        source,
        summary,
        is_flapping: host.is_flapping,
        suppressed_by_parent: suppressed,
        is_recovery,
        should_notify,
    });

    HostTransitionOutcome {
        event,
        record_state_event: transitioned,
        became_hard_down,
    }
}

/// Applies Soft/Hard, Parent-Child suppression, and Flapping rules to a service state.
#[allow(clippy::too_many_arguments)]
pub fn apply_service_transition(
    svc: &mut ServiceLiveState,
    host_branch_id: Option<String>,
    host_suppressed: bool,
    max_check_attempts: u32,
    incoming: ServiceState,
    source: CheckSource,
    summary: String,
    metrics: Vec<MetricPoint>,
    now: DateTime<Utc>,
    ttl_sec: Option<u64>,
    update_last_check: bool,
) -> ServiceTransitionOutcome {
    let prev_state = svc.state;
    let prev_type = svc.state_type;
    let was_pending = prev_state == ServiceState::Pending;
    let attempts = max_check_attempts.max(1);

    if update_last_check {
        svc.last_check_utc = now;
    }
    svc.last_source = Some(source);
    svc.summary = summary.clone();
    svc.metrics = metrics;
    if let Some(ttl) = ttl_sec {
        svc.ttl_sec = Some(ttl);
    }

    match incoming {
        ServiceState::Ok => {
            svc.state = ServiceState::Ok;
            svc.state_type = StateType::Hard;
            svc.current_attempt = 1;
            svc.is_acknowledged = false;
            svc.ack_by = None;
            svc.ack_comment = None;
        }
        ServiceState::Pending => {
            svc.state = ServiceState::Pending;
            svc.state_type = StateType::Hard;
            svc.current_attempt = 1;
        }
        non_ok => {
            if matches!(prev_state, ServiceState::Ok | ServiceState::Pending) {
                svc.current_attempt = 1;
                svc.state_type = if attempts <= 1 {
                    StateType::Hard
                } else {
                    StateType::Soft
                };
            } else if prev_type == StateType::Soft {
                svc.current_attempt = svc.current_attempt.saturating_add(1);
                svc.state_type = if svc.current_attempt >= attempts {
                    StateType::Hard
                } else {
                    StateType::Soft
                };
            } else {
                svc.state_type = StateType::Hard;
            }
            svc.state = non_ok;
        }
    }

    let state_changed = prev_state != svc.state;
    let type_changed = prev_type != svc.state_type;

    if state_changed || type_changed {
        svc.last_state_change = now;
    }

    svc.is_flapping =
        record_and_evaluate_flapping(&mut svc.change_history, state_changed, was_pending, now);

    let is_recovery = svc.state == ServiceState::Ok
        && state_changed
        && !was_pending
        && prev_type == StateType::Hard;

    let became_hard_problem = svc.state != ServiceState::Ok
        && svc.state != ServiceState::Pending
        && svc.state_type == StateType::Hard
        && (prev_type != StateType::Hard
            || matches!(prev_state, ServiceState::Ok | ServiceState::Pending));

    let hard_problem_changed = svc.state != ServiceState::Ok
        && svc.state != ServiceState::Pending
        && svc.state_type == StateType::Hard
        && prev_type == StateType::Hard
        && !matches!(prev_state, ServiceState::Ok | ServiceState::Pending)
        && prev_state != svc.state;

    let should_notify = !host_suppressed
        && !svc.is_flapping
        && !svc.is_acknowledged
        && (became_hard_problem || hard_problem_changed || is_recovery);

    let transitioned = state_changed || type_changed;
    let event = transitioned.then(|| StateTransitionEvent {
        occurred_utc: now,
        host_id: svc.host_id.clone(),
        branch_id: host_branch_id,
        service_name: Some(svc.service_name.clone()),
        prev_state: prev_state.as_code(),
        new_state: svc.state.as_code(),
        state_type: svc.state_type,
        source,
        summary,
        is_flapping: svc.is_flapping,
        suppressed_by_parent: host_suppressed,
        is_recovery,
        should_notify,
    });

    ServiceTransitionOutcome {
        event,
        record_state_event: transitioned,
    }
}
