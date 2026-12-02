//! Branch Hybrid Failover State Machine (`ACTIVE_PROXY` <-> `FALLBACK_DIRECT` with hysteresis).

use chrono::{DateTime, Utc};
use shared_proto::{BranchMode, PollingStrategy};

/// Constant service name used for branch satellite proxy health alerts.
pub const PROXY_HEALTH_SERVICE_NAME: &str = "Branch_Proxy_Health";

/// In-memory runtime configuration & failover state for a single branch.
#[derive(Debug, Clone)]
pub struct BranchLiveState {
    pub branch_id: String,
    pub name: String,
    pub polling_strategy: PollingStrategy,
    pub vpn_fallback_enabled: bool,
    pub proxy_host_id: Option<String>,
    pub proxy_ttl_sec: u64,
    pub recovery_confirm_count: u32,
    pub current_mode: BranchMode,
    pub consecutive_proxy_ok: u32,
    pub last_proxy_seen_utc: Option<DateTime<Utc>>,
    pub last_mode_change_utc: Option<DateTime<Utc>>,
}

impl BranchLiveState {
    /// Returns `true` when the central server's pollers should actively poll devices in this branch.
    pub fn is_central_polling_active(&self) -> bool {
        match self.polling_strategy {
            PollingStrategy::DirectOnly => true,
            PollingStrategy::ProxyOnly => false,
            PollingStrategy::HybridProxyFirst => matches!(
                self.current_mode,
                BranchMode::FallbackDirect | BranchMode::RecoveryStabilizing
            ),
        }
    }
}

/// High-level alert action emitted when a branch crosses between Mode 2 and Mode 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyHealthAction {
    FailoverToDirect {
        branch_id: String,
        proxy_host_id: Option<String>,
        summary: String,
    },
    RecoveredToProxy {
        branch_id: String,
        proxy_host_id: Option<String>,
        summary: String,
    },
}

/// Output produced by branch failover state evaluations.
#[derive(Debug, Clone, Default)]
pub struct BranchFailoverOutcome {
    pub changed: bool,
    pub mode_transition: Option<(BranchMode, BranchMode)>,
    pub proxy_health_action: Option<ProxyHealthAction>,
}

/// Processes a live batch from a branch Satellite Proxy, driving recovery hysteresis.
pub fn on_proxy_batch_received(
    branch: &mut BranchLiveState,
    batch_ts: DateTime<Utc>,
    is_historical_replay: bool,
) -> BranchFailoverOutcome {
    if is_historical_replay {
        return BranchFailoverOutcome::default();
    }
    if branch
        .last_proxy_seen_utc
        .is_some_and(|seen| batch_ts < seen)
    {
        return BranchFailoverOutcome::default();
    }

    branch.last_proxy_seen_utc = Some(batch_ts);
    let prev_mode = branch.current_mode;
    let confirm_needed = branch.recovery_confirm_count.max(1);

    match prev_mode {
        BranchMode::ActiveProxy => {
            branch.consecutive_proxy_ok = 0;
            BranchFailoverOutcome {
                changed: true,
                mode_transition: None,
                proxy_health_action: None,
            }
        }
        BranchMode::FallbackDirect => {
            branch.consecutive_proxy_ok = 1;
            if confirm_needed <= 1 {
                branch.current_mode = BranchMode::ActiveProxy;
                branch.consecutive_proxy_ok = 0;
                branch.last_mode_change_utc = Some(batch_ts);
                BranchFailoverOutcome {
                    changed: true,
                    mode_transition: Some((prev_mode, BranchMode::ActiveProxy)),
                    proxy_health_action: Some(ProxyHealthAction::RecoveredToProxy {
                        branch_id: branch.branch_id.clone(),
                        proxy_host_id: branch.proxy_host_id.clone(),
                        summary: format!(
                            "Branch '{}' satellite proxy recovered; central fallback paused",
                            branch.name
                        ),
                    }),
                }
            } else {
                branch.current_mode = BranchMode::RecoveryStabilizing;
                branch.last_mode_change_utc = Some(batch_ts);
                BranchFailoverOutcome {
                    changed: true,
                    mode_transition: Some((prev_mode, BranchMode::RecoveryStabilizing)),
                    proxy_health_action: None,
                }
            }
        }
        BranchMode::RecoveryStabilizing => {
            branch.consecutive_proxy_ok = branch.consecutive_proxy_ok.saturating_add(1);
            if branch.consecutive_proxy_ok >= confirm_needed {
                branch.current_mode = BranchMode::ActiveProxy;
                branch.consecutive_proxy_ok = 0;
                branch.last_mode_change_utc = Some(batch_ts);
                BranchFailoverOutcome {
                    changed: true,
                    mode_transition: Some((prev_mode, BranchMode::ActiveProxy)),
                    proxy_health_action: Some(ProxyHealthAction::RecoveredToProxy {
                        branch_id: branch.branch_id.clone(),
                        proxy_host_id: branch.proxy_host_id.clone(),
                        summary: format!(
                            "Branch '{}' satellite proxy stabilized after {} batches; central fallback paused",
                            branch.name, confirm_needed
                        ),
                    }),
                }
            } else {
                BranchFailoverOutcome {
                    changed: true,
                    mode_transition: None,
                    proxy_health_action: None,
                }
            }
        }
    }
}

/// Evaluates whether a branch's satellite proxy has exceeded `proxy_ttl_sec` and triggers Mode 1 fallback.
pub fn evaluate_proxy_ttl(
    branch: &mut BranchLiveState,
    now: DateTime<Utc>,
) -> BranchFailoverOutcome {
    if branch.polling_strategy != PollingStrategy::HybridProxyFirst || !branch.vpn_fallback_enabled
    {
        return BranchFailoverOutcome::default();
    }
    let Some(last_seen) = branch.last_proxy_seen_utc else {
        return BranchFailoverOutcome::default();
    };
    if (now - last_seen).num_seconds() <= branch.proxy_ttl_sec as i64 {
        return BranchFailoverOutcome::default();
    }

    let prev_mode = branch.current_mode;
    match prev_mode {
        BranchMode::ActiveProxy => {
            branch.current_mode = BranchMode::FallbackDirect;
            branch.consecutive_proxy_ok = 0;
            branch.last_mode_change_utc = Some(now);
            BranchFailoverOutcome {
                changed: true,
                mode_transition: Some((prev_mode, BranchMode::FallbackDirect)),
                proxy_health_action: Some(ProxyHealthAction::FailoverToDirect {
                    branch_id: branch.branch_id.clone(),
                    proxy_host_id: branch.proxy_host_id.clone(),
                    summary: format!(
                        "Branch '{}' satellite proxy heartbeat missed > {}s; central VPN fallback activated",
                        branch.name, branch.proxy_ttl_sec
                    ),
                }),
            }
        }
        BranchMode::RecoveryStabilizing => {
            branch.current_mode = BranchMode::FallbackDirect;
            branch.consecutive_proxy_ok = 0;
            branch.last_mode_change_utc = Some(now);
            BranchFailoverOutcome {
                changed: true,
                mode_transition: Some((prev_mode, BranchMode::FallbackDirect)),
                proxy_health_action: None,
            }
        }
        BranchMode::FallbackDirect => BranchFailoverOutcome::default(),
    }
}

pub fn parse_polling_strategy(raw: &str) -> PollingStrategy {
    match raw {
        "PROXY_ONLY" => PollingStrategy::ProxyOnly,
        "DIRECT_ONLY" => PollingStrategy::DirectOnly,
        _ => PollingStrategy::HybridProxyFirst,
    }
}

pub fn parse_branch_mode(raw: &str) -> BranchMode {
    match raw {
        "FALLBACK_DIRECT" => BranchMode::FallbackDirect,
        "RECOVERY_STABILIZING" => BranchMode::RecoveryStabilizing,
        _ => BranchMode::ActiveProxy,
    }
}

pub fn branch_mode_str(mode: BranchMode) -> &'static str {
    match mode {
        BranchMode::ActiveProxy => "ACTIVE_PROXY",
        BranchMode::FallbackDirect => "FALLBACK_DIRECT",
        BranchMode::RecoveryStabilizing => "RECOVERY_STABILIZING",
    }
}
