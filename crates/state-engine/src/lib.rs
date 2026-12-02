//! In-memory live state (`DashMap`), Soft/Hard state transitions, Flapping detector,
//! Parent-Child suppression, periodic Stale/TTL checker, and bounded `mpsc(4096)` pipeline.

pub mod branch_failover;
pub mod flapping;
pub mod transitions;
pub mod types;

use crate::branch_failover::{
    BranchLiveState, PROXY_HEALTH_SERVICE_NAME, ProxyHealthAction, branch_mode_str,
    evaluate_proxy_ttl, on_proxy_batch_received, parse_branch_mode, parse_polling_strategy,
};
use crate::flapping::{FLAPPING_THRESHOLD, prune_history};
use crate::transitions::{apply_host_transition, apply_service_transition};
use crate::types::{
    HostLiveState, ServiceLiveState, StateEngineError, StateTransitionEvent, parse_check_source,
    parse_state_type, parse_utc_timestamp,
};
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use shared_proto::{
    CheckBatch, CheckResult, CheckSource, HostState, MetricPoint, ServiceState, StateType,
};
use sqlx::SqlitePool;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;
use storage::repo::{
    BranchFailoverUpdate, BranchRecord, HostLiveStateUpdate, HostRecord, NewStateEvent,
    ServiceCurrentRecord, UpsertServiceCurrent, get_branch as db_get_branch,
    get_host as db_get_host, insert_state_event, list_branches as db_list_branches,
    list_folders as db_list_folders, list_hosts as db_list_hosts, list_services_current,
    update_branch_failover_state, update_host_live_state, upsert_service_current,
};
use storage::repo_m4::resolve_effective_folders;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, error, warn};

pub use types::{
    HostLiveState as HostStateSnapshot, ServiceLiveState as ServiceStateSnapshot,
    StateEngineError as EngineError, StateTransitionEvent as TransitionEvent,
};

/// Summary produced by `StateEngine::reconcile_from_db` during atomic `Activate Changes`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReconcileStats {
    pub hosts_synced: usize,
    pub hosts_removed: usize,
    pub branches_synced: usize,
    pub branches_removed: usize,
}

/// Bounded pipeline capacity between ingest/pollers and the state engine.
pub const INGEST_CHANNEL_CAPACITY: usize = 4096;
/// Bounded channel capacity for outgoing state transition events (consumed by `notifier`/`web-api`).
pub const EVENT_CHANNEL_CAPACITY: usize = 1024;
/// Default interval for background stale/TTL checks (15 seconds).
pub const DEFAULT_STALE_CHECK_INTERVAL: Duration = Duration::from_secs(15);
/// Maximum parent-chain traversal depth to guard against cyclic topologies.
const MAX_PARENT_DEPTH: usize = 32;

/// Handle used by `ingest-push` and pollers to submit check batches.
#[derive(Clone, Debug)]
pub struct StateIngestHandle {
    tx: mpsc::Sender<CheckBatch>,
}

impl StateIngestHandle {
    /// Creates a new handle from a bounded `mpsc::Sender<CheckBatch>`.
    pub fn new(tx: mpsc::Sender<CheckBatch>) -> Self {
        Self { tx }
    }

    /// Sends a batch into the bounded state-engine pipeline.
    pub async fn send(&self, batch: CheckBatch) -> Result<(), mpsc::error::SendError<CheckBatch>> {
        self.tx.send(batch).await
    }
}

struct StateEngineInner {
    pool: SqlitePool,
    hosts: DashMap<String, HostLiveState>,
    services: DashMap<(String, String), ServiceLiveState>,
    branches: DashMap<String, BranchLiveState>,
    event_tx: Option<mpsc::Sender<StateTransitionEvent>>,
}

/// Thread-safe, deadlock-free state engine backed by `DashMap` and SQLite persistence.
#[derive(Clone)]
pub struct StateEngine {
    inner: Arc<StateEngineInner>,
}

impl StateEngine {
    /// Hydrates live host, service, and branch failover state from SQLite into in-memory `DashMap`s.
    pub async fn load_from_db(
        pool: SqlitePool,
        event_tx: Option<mpsc::Sender<StateTransitionEvent>>,
    ) -> Result<Self, StateEngineError> {
        let host_rows = db_list_hosts(&pool).await?;
        let service_rows = list_services_current(&pool).await?;
        let branch_rows = db_list_branches(&pool).await?;

        let hosts = DashMap::with_capacity(host_rows.len());
        for row in host_rows {
            let live = host_from_record(&row, VecDeque::new());
            hosts.insert(live.host_id.clone(), live);
        }

        let services = DashMap::with_capacity(service_rows.len());
        for row in service_rows {
            let live = service_from_record(&row);
            services.insert((live.host_id.clone(), live.service_name.clone()), live);
        }

        let branches = DashMap::with_capacity(branch_rows.len());
        for row in branch_rows {
            let live = branch_from_record(&row);
            branches.insert(live.branch_id.clone(), live);
        }

        Ok(Self {
            inner: Arc::new(StateEngineInner {
                pool,
                hosts,
                services,
                branches,
                event_tx,
            }),
        })
    }

    /// Returns a snapshot clone of a host's live state (drops `DashMap` guard immediately).
    pub fn get_host(&self, host_id: &str) -> Option<HostLiveState> {
        self.inner.hosts.get(host_id).map(|r| r.clone())
    }

    /// Returns a snapshot clone of a service's live state (drops `DashMap` guard immediately).
    pub fn get_service(&self, host_id: &str, service_name: &str) -> Option<ServiceLiveState> {
        self.inner
            .services
            .get(&(host_id.to_string(), service_name.to_string()))
            .map(|r| r.clone())
    }

    /// Returns a snapshot clone of a branch's hybrid failover state (drops `DashMap` guard immediately).
    pub fn get_branch(&self, branch_id: &str) -> Option<BranchLiveState> {
        self.inner.branches.get(branch_id).map(|r| r.clone())
    }

    /// Returns `true` if central pollers should actively poll devices belonging to `branch_id`.
    pub fn is_central_polling_active(&self, branch_id: &str) -> bool {
        self.inner
            .branches
            .get(branch_id)
            .map(|b| b.is_central_polling_active())
            .unwrap_or(false)
    }

    /// Lists all `branch_id`s currently requiring central polling (DirectOnly, FallbackDirect, or RecoveryStabilizing).
    pub fn list_central_poll_branches(&self) -> Vec<String> {
        self.inner
            .branches
            .iter()
            .filter(|entry| entry.value().is_central_polling_active())
            .map(|entry| entry.key().clone())
            .collect()
    }

    /// Loads or refreshes a branch record from SQLite into `DashMap`.
    pub async fn reload_branch_from_db(&self, branch_id: &str) -> Result<bool, StateEngineError> {
        let Some(row) = db_get_branch(&self.inner.pool, branch_id).await? else {
            return Ok(false);
        };
        let live = branch_from_record(&row);
        self.inner.branches.insert(live.branch_id.clone(), live);
        Ok(true)
    }

    /// Loads or refreshes a host record from SQLite into `DashMap`.
    pub async fn reload_host_from_db(&self, host_id: &str) -> Result<bool, StateEngineError> {
        let Some(row) = db_get_host(&self.inner.pool, host_id).await? else {
            return Ok(false);
        };
        let existing_history = self
            .inner
            .hosts
            .get(host_id)
            .map(|r| r.change_history.clone())
            .unwrap_or_default();
        let live = host_from_record(&row, existing_history);
        self.inner.hosts.insert(live.host_id.clone(), live);
        Ok(true)
    }

    /// Updates the in-memory `is_acknowledged` flag on a host or service immediately.
    pub fn set_acknowledged(
        &self,
        host_id: &str,
        service_name: Option<&str>,
        ack_by: &str,
        comment: &str,
    ) {
        match service_name {
            Some(svc) => {
                if let Some(mut entry) = self
                    .inner
                    .services
                    .get_mut(&(host_id.to_string(), svc.to_string()))
                {
                    entry.is_acknowledged = true;
                    entry.ack_by = Some(ack_by.to_string());
                    entry.ack_comment = Some(comment.to_string());
                }
            }
            None => {
                if let Some(mut entry) = self.inner.hosts.get_mut(host_id) {
                    entry.is_acknowledged = true;
                    entry.ack_by = Some(ack_by.to_string());
                    entry.ack_comment = Some(comment.to_string());
                }
            }
        }
    }

    /// Atomically reconciles configuration from SQLite (`hosts`, `folders`, `branches`) into live `DashMap`s
    /// without resetting runtime monitoring states or disconnecting push agents.
    pub async fn reconcile_from_db(&self) -> Result<ReconcileStats, StateEngineError> {
        let host_rows = db_list_hosts(&self.inner.pool).await?;
        let folder_rows = db_list_folders(&self.inner.pool).await?;
        let branch_rows = db_list_branches(&self.inner.pool).await?;
        let eff_folders = resolve_effective_folders(&folder_rows);

        let mut stats = ReconcileStats::default();
        let mut active_host_ids = HashSet::with_capacity(host_rows.len());

        for row in host_rows {
            active_host_ids.insert(row.id.clone());
            let eff = eff_folders.get(&row.folder_id);
            let resolved_branch = row
                .branch_id
                .clone()
                .or_else(|| eff.and_then(|e| e.branch_id.clone()));
            let resolved_parent = row
                .parent_host_id
                .clone()
                .or_else(|| eff.and_then(|e| e.parent_host_id.clone()));
            let ttl_sec = u64::try_from(row.ttl_sec).unwrap_or(180);
            let max_attempts = u32::try_from(row.max_check_attempts).unwrap_or(3).max(1);
            let is_enabled = row.is_enabled != 0;

            if let Some(mut existing) = self.inner.hosts.get_mut(&row.id) {
                existing.branch_id = resolved_branch;
                existing.parent_host_id = resolved_parent;
                existing.ttl_sec = ttl_sec;
                existing.max_check_attempts = max_attempts;
                existing.is_enabled = is_enabled;
            } else {
                let mut live = host_from_record(&row, VecDeque::new());
                live.branch_id = resolved_branch;
                live.parent_host_id = resolved_parent;
                self.inner.hosts.insert(row.id, live);
            }
            stats.hosts_synced += 1;
        }

        let stale_host_ids: Vec<String> = self
            .inner
            .hosts
            .iter()
            .filter(|e| !active_host_ids.contains(e.key()))
            .map(|e| e.key().clone())
            .collect();
        for hid in stale_host_ids {
            self.inner.hosts.remove(&hid);
            let svc_keys: Vec<(String, String)> = self
                .inner
                .services
                .iter()
                .filter(|e| e.key().0 == hid)
                .map(|e| e.key().clone())
                .collect();
            for sk in svc_keys {
                self.inner.services.remove(&sk);
            }
            stats.hosts_removed += 1;
        }

        let mut active_branch_ids = HashSet::with_capacity(branch_rows.len());
        for row in branch_rows {
            active_branch_ids.insert(row.id.clone());
            let strategy = parse_polling_strategy(&row.polling_strategy);
            let vpn_fallback = row.vpn_fallback_enabled != 0;
            let ttl_sec = u64::try_from(row.proxy_ttl_sec).unwrap_or(90);
            let confirm_cnt = u32::try_from(row.recovery_confirm_count).unwrap_or(2).max(1);

            if let Some(mut existing) = self.inner.branches.get_mut(&row.id) {
                existing.name = row.name;
                existing.polling_strategy = strategy;
                existing.vpn_fallback_enabled = vpn_fallback;
                existing.proxy_host_id = row.proxy_host_id;
                existing.proxy_ttl_sec = ttl_sec;
                existing.recovery_confirm_count = confirm_cnt;
            } else {
                self.inner
                    .branches
                    .insert(row.id.clone(), branch_from_record(&row));
            }
            stats.branches_synced += 1;
        }

        let stale_branch_ids: Vec<String> = self
            .inner
            .branches
            .iter()
            .filter(|e| !active_branch_ids.contains(e.key()))
            .map(|e| e.key().clone())
            .collect();
        for bid in stale_branch_ids {
            self.inner.branches.remove(&bid);
            stats.branches_removed += 1;
        }

        Ok(stats)
    }

    /// Spawns the single-writer Tokio pipeline consuming `mpsc(4096)` batches and ticking every `stale_interval`.
    pub fn spawn(
        &self,
        mut shutdown: watch::Receiver<bool>,
        stale_interval: Duration,
    ) -> (StateIngestHandle, JoinHandle<()>) {
        let (tx, mut rx) = mpsc::channel(INGEST_CHANNEL_CAPACITY);
        let engine = self.clone();

        let join_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(stale_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;

            loop {
                tokio::select! {
                    maybe_batch = rx.recv() => {
                        match maybe_batch {
                            Some(batch) => {
                                if let Err(err) = engine.process_batch(batch).await {
                                    error!(error = %err, "failed to process check batch");
                                }
                            }
                            None => break,
                        }
                    }
                    _ = ticker.tick() => {
                        if let Err(err) = engine.run_stale_check_at(Utc::now()).await {
                            error!(error = %err, "stale/TTL check pass failed");
                        }
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }

            // Drain any remaining buffered batches on graceful shutdown.
            rx.close();
            while let Some(batch) = rx.recv().await {
                if let Err(err) = engine.process_batch(batch).await {
                    error!(error = %err, "failed to flush check batch during shutdown");
                }
            }
        });

        (StateIngestHandle::new(tx), join_handle)
    }

    /// Evaluates all checks inside a `CheckBatch` (branch failover gate first, then host checks, then service checks).
    pub async fn process_batch(&self, batch: CheckBatch) -> Result<(), StateEngineError> {
        let source = batch.source;
        let sent_at = batch.sent_at_utc;
        let is_historical_replay = batch.is_historical_replay;

        if let Some(ref branch_id) = batch.branch_id {
            match source {
                CheckSource::SatelliteProxy => {
                    self.handle_proxy_batch_heartbeat(branch_id, sent_at, is_historical_replay)
                        .await?;
                }
                CheckSource::CentralFallback => {
                    if self.ensure_branch_loaded(branch_id).await?
                        && !self.is_central_polling_active(branch_id)
                    {
                        debug!(
                            branch_id = %branch_id,
                            "dropping late CentralFallback batch because branch is in ACTIVE_PROXY"
                        );
                        return Ok(());
                    }
                }
                CheckSource::AgentPush => {}
            }
        }

        let mut host_results = Vec::new();
        let mut service_results = Vec::new();

        for result in batch.results {
            if result.service_name.is_none() {
                host_results.push(result);
            } else {
                service_results.push(result);
            }
        }

        for result in host_results {
            self.process_host_result(source, result).await?;
        }
        for result in service_results {
            self.process_service_result(source, result).await?;
        }

        Ok(())
    }

    /// Runs a periodic stale/TTL pass at timestamp `now`, plus flapping window cleanup.
    pub async fn run_stale_check_at(&self, now: DateTime<Utc>) -> Result<(), StateEngineError> {
        // 1. Prune flapping windows on hosts with active flapping flags (snapshot keys first).
        let flapping_host_ids: Vec<String> = self
            .inner
            .hosts
            .iter()
            .filter(|entry| entry.value().is_enabled && entry.value().is_flapping)
            .map(|entry| entry.key().clone())
            .collect();

        for host_id in flapping_host_ids {
            let db_update = {
                let Some(mut host) = self.inner.hosts.get_mut(&host_id) else {
                    continue;
                };
                prune_history(&mut host.change_history, now);
                let still_flapping = host.change_history.len() >= FLAPPING_THRESHOLD;
                if host.is_flapping != still_flapping {
                    host.is_flapping = still_flapping;
                    Some(build_host_update(&host))
                } else {
                    None
                }
            };
            if let Some(update) = db_update {
                update_host_live_state(&self.inner.pool, &update).await?;
            }
        }

        // 2. Identify hosts exceeding `ttl_sec` (snapshot IDs & TTLs first; drop guards immediately).
        let mut stale_hosts: Vec<(usize, String, u64, CheckSource)> = self
            .inner
            .hosts
            .iter()
            .filter_map(|entry| {
                let h = entry.value();
                if !h.is_enabled {
                    return None;
                }
                if h.state_type == StateType::Hard
                    && matches!(h.state, HostState::Down | HostState::Unreachable)
                {
                    return None;
                }
                let seen = h.last_seen_utc?;
                if (now - seen).num_seconds() > h.ttl_sec as i64 {
                    Some((
                        0,
                        h.host_id.clone(),
                        h.ttl_sec,
                        h.last_source.unwrap_or(CheckSource::AgentPush),
                    ))
                } else {
                    None
                }
            })
            .collect();

        for item in &mut stale_hosts {
            item.0 = self.host_depth(&item.1);
        }
        // Sort ancestors before descendants so parent HARD DOWN cascades UNREACHABLE first.
        stale_hosts.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        for (_, host_id, ttl_sec, source) in stale_hosts {
            let parent_hard_down = self.has_hard_down_ancestor(&host_id).is_some();
            let summary = format!("Host check stale: no update within {ttl_sec}s TTL");

            let persist_payload = {
                let Some(mut host) = self.inner.hosts.get_mut(&host_id) else {
                    continue;
                };
                if host.state_type == StateType::Hard
                    && matches!(host.state, HostState::Down | HostState::Unreachable)
                {
                    continue;
                }
                // Re-verify inside lock in case a concurrent batch refreshed it before stale tick.
                if let Some(seen) = host.last_seen_utc
                    && (now - seen).num_seconds() <= host.ttl_sec as i64
                {
                    continue;
                }
                let prev_state = host.state;
                let outcome = apply_host_transition(
                    &mut host,
                    HostState::Down,
                    parent_hard_down,
                    source,
                    summary,
                    now,
                    false,
                );
                let update = build_host_update(&host);
                let db_event = outcome
                    .record_state_event
                    .then(|| build_state_event(now, &host.host_id, None, prev_state.as_code(), host.state.as_code(), host.state_type, source, &host.summary));
                Some((update, db_event, outcome.event, outcome.became_hard_down))
            };

            if let Some((update, db_event, event, became_hard_down)) = persist_payload {
                update_host_live_state(&self.inner.pool, &update).await?;
                if let Some(ev) = db_event {
                    insert_state_event(&self.inner.pool, &ev).await?;
                }
                if let Some(ev) = event {
                    self.emit_event(ev);
                }
                if became_hard_down {
                    self.cascade_unreachable_to_descendants(&host_id, source, now)
                        .await?;
                }
            }
        }

        // 3. Prune flapping windows on services with active flapping flags.
        let flapping_svc_keys: Vec<(String, String)> = self
            .inner
            .services
            .iter()
            .filter(|entry| entry.value().is_flapping)
            .map(|entry| entry.key().clone())
            .collect();

        for key in flapping_svc_keys {
            let db_upsert = {
                let Some(mut svc) = self.inner.services.get_mut(&key) else {
                    continue;
                };
                prune_history(&mut svc.change_history, now);
                let still_flapping = svc.change_history.len() >= FLAPPING_THRESHOLD;
                if svc.is_flapping != still_flapping {
                    svc.is_flapping = still_flapping;
                    Some(build_service_upsert(&svc)?)
                } else {
                    None
                }
            };
            if let Some(upsert) = db_upsert {
                upsert_service_current(&self.inner.pool, &upsert).await?;
            }
        }

        // 4. Snapshot host suppression info AFTER host stale transitions.
        let host_meta: HashMap<String, (Option<String>, bool, u32, bool)> = self
            .inner
            .hosts
            .iter()
            .map(|entry| {
                let h = entry.value();
                let suppressed = h.state_type == StateType::Hard
                    && matches!(h.state, HostState::Down | HostState::Unreachable);
                (
                    h.host_id.clone(),
                    (h.branch_id.clone(), suppressed, h.max_check_attempts, h.is_enabled),
                )
            })
            .collect();

        let stale_services: Vec<((String, String), u64, CheckSource)> = self
            .inner
            .services
            .iter()
            .filter_map(|entry| {
                let svc = entry.value();
                let (_, suppressed, _, is_enabled) = host_meta.get(&svc.host_id)?;
                if !*is_enabled || *suppressed {
                    return None;
                }
                if svc.state_type == StateType::Hard && svc.state == ServiceState::Unknown {
                    return None;
                }
                let ttl = svc.ttl_sec?;
                if (now - svc.last_check_utc).num_seconds() > ttl as i64 {
                    Some((
                        entry.key().clone(),
                        ttl,
                        svc.last_source.unwrap_or(CheckSource::AgentPush),
                    ))
                } else {
                    None
                }
            })
            .collect();

        for (key, ttl, source) in stale_services {
            let Some((branch_id, suppressed, max_attempts, _)) = host_meta.get(&key.0).cloned()
            else {
                continue;
            };
            let summary = format!("Service check stale: no update within {ttl}s TTL");

            let persist_payload = {
                let Some(mut svc) = self.inner.services.get_mut(&key) else {
                    continue;
                };
                if let Some(curr_ttl) = svc.ttl_sec
                    && (now - svc.last_check_utc).num_seconds() <= curr_ttl as i64
                {
                    continue;
                }
                let prev_state = svc.state;
                let existing_metrics = svc.metrics.clone();
                let outcome = apply_service_transition(
                    &mut svc,
                    branch_id,
                    suppressed,
                    max_attempts,
                    ServiceState::Unknown,
                    source,
                    summary,
                    existing_metrics,
                    now,
                    None,
                    false,
                );
                let upsert = build_service_upsert(&svc)?;
                let db_event = outcome.record_state_event.then(|| {
                    build_state_event(
                        now,
                        &svc.host_id,
                        Some(&svc.service_name),
                        prev_state.as_code(),
                        svc.state.as_code(),
                        svc.state_type,
                        source,
                        &svc.summary,
                    )
                });
                Some((upsert, db_event, outcome.event))
            };

            if let Some((upsert, db_event, event)) = persist_payload {
                upsert_service_current(&self.inner.pool, &upsert).await?;
                if let Some(ev) = db_event {
                    insert_state_event(&self.inner.pool, &ev).await?;
                }
                if let Some(ev) = event {
                    self.emit_event(ev);
                }
            }
        }

        // 5. Evaluate Branch Hybrid Failover TTLs (Mode 2 -> Mode 1 auto-failover).
        let branch_ids: Vec<String> = self
            .inner
            .branches
            .iter()
            .map(|entry| entry.key().clone())
            .collect();

        for branch_id in branch_ids {
            let persist_branch = {
                let Some(mut branch) = self.inner.branches.get_mut(&branch_id) else {
                    continue;
                };
                let outcome = evaluate_proxy_ttl(&mut branch, now);
                if outcome.changed {
                    Some((build_branch_update(&branch), outcome.proxy_health_action))
                } else {
                    None
                }
            };

            if let Some((update, action)) = persist_branch {
                update_branch_failover_state(&self.inner.pool, &update).await?;
                if let Some(act) = action {
                    self.handle_proxy_health_action(act, now).await?;
                }
            }
        }

        Ok(())
    }

    /// Walks up `parent_host_id` pointers without holding concurrent `DashMap` guards or looping on cycles.
    pub fn has_hard_down_ancestor(&self, host_id: &str) -> Option<String> {
        let mut visited = HashSet::new();
        visited.insert(host_id.to_string());

        let mut curr = self
            .inner
            .hosts
            .get(host_id)
            .and_then(|h| h.parent_host_id.clone());

        for _ in 0..MAX_PARENT_DEPTH {
            let Some(parent_id) = curr else {
                break;
            };
            if !visited.insert(parent_id.clone()) {
                warn!(host_id = %host_id, cycle_at = %parent_id, "circular parent_host_id detected");
                break;
            }
            let parent_info = self.inner.hosts.get(&parent_id).map(|p| {
                (
                    p.state_type == StateType::Hard && p.state == HostState::Down,
                    p.parent_host_id.clone(),
                )
            });
            match parent_info {
                Some((true, _)) => return Some(parent_id),
                Some((false, next_parent)) => curr = next_parent,
                None => break,
            }
        }

        None
    }

    fn host_depth(&self, host_id: &str) -> usize {
        let mut visited = HashSet::new();
        visited.insert(host_id.to_string());
        let mut depth = 0usize;
        let mut curr = self
            .inner
            .hosts
            .get(host_id)
            .and_then(|h| h.parent_host_id.clone());

        for _ in 0..MAX_PARENT_DEPTH {
            let Some(parent_id) = curr else {
                break;
            };
            if !visited.insert(parent_id.clone()) {
                break;
            }
            depth += 1;
            curr = self
                .inner
                .hosts
                .get(&parent_id)
                .and_then(|p| p.parent_host_id.clone());
        }

        depth
    }

    /// Snapshots `(id, parent_host_id)` and collects all non-cyclic descendants via BFS.
    fn collect_descendants(&self, root_parent_id: &str) -> Vec<String> {
        let pairs: Vec<(String, Option<String>)> = self
            .inner
            .hosts
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().parent_host_id.clone()))
            .collect();

        let mut children_by_parent: HashMap<String, Vec<String>> = HashMap::new();
        for (id, parent_opt) in pairs {
            if let Some(parent_id) = parent_opt {
                children_by_parent.entry(parent_id).or_default().push(id);
            }
        }

        let mut visited = HashSet::new();
        visited.insert(root_parent_id.to_string());

        let mut queue = VecDeque::new();
        queue.push_back(root_parent_id.to_string());

        let mut descendants = Vec::new();
        while let Some(curr) = queue.pop_front() {
            if let Some(children) = children_by_parent.get(&curr) {
                for child_id in children {
                    if visited.insert(child_id.clone()) {
                        descendants.push(child_id.clone());
                        queue.push_back(child_id.clone());
                    }
                }
            }
        }

        descendants
    }

    async fn cascade_unreachable_to_descendants(
        &self,
        down_parent_id: &str,
        source: CheckSource,
        now: DateTime<Utc>,
    ) -> Result<(), StateEngineError> {
        let descendants = self.collect_descendants(down_parent_id);
        let summary = format!("Parent host '{down_parent_id}' is DOWN (HARD)");

        for child_id in descendants {
            let persist_payload = {
                let Some(mut child) = self.inner.hosts.get_mut(&child_id) else {
                    continue;
                };
                if !child.is_enabled
                    || (child.state == HostState::Unreachable && child.state_type == StateType::Hard)
                {
                    continue;
                }
                let prev_state = child.state;
                let outcome = apply_host_transition(
                    &mut child,
                    HostState::Down,
                    true,
                    source,
                    summary.clone(),
                    now,
                    false,
                );
                let update = build_host_update(&child);
                let db_event = outcome.record_state_event.then(|| {
                    build_state_event(
                        now,
                        &child.host_id,
                        None,
                        prev_state.as_code(),
                        child.state.as_code(),
                        child.state_type,
                        source,
                        &child.summary,
                    )
                });
                Some((update, db_event, outcome.event))
            };

            if let Some((update, db_event, event)) = persist_payload {
                update_host_live_state(&self.inner.pool, &update).await?;
                if let Some(ev) = db_event {
                    insert_state_event(&self.inner.pool, &ev).await?;
                }
                if let Some(ev) = event {
                    self.emit_event(ev);
                }
            }
        }

        Ok(())
    }

    async fn process_host_result(
        &self,
        source: CheckSource,
        result: CheckResult,
    ) -> Result<(), StateEngineError> {
        if !self.ensure_host_loaded(&result.host_id).await? {
            warn!(host_id = %result.host_id, "skipping check result for unregistered host");
            return Ok(());
        }

        let parent_hard_down = self.has_hard_down_ancestor(&result.host_id).is_some();
        let incoming = HostState::from_code(result.state);
        let now = result.timestamp_utc;

        let persist_payload = {
            let Some(mut host) = self.inner.hosts.get_mut(&result.host_id) else {
                return Ok(());
            };
            if !host.is_enabled {
                return Ok(());
            }
            if host.state != HostState::Pending
                && host.last_seen_utc.is_some_and(|seen| now <= seen)
            {
                debug!(host_id = %result.host_id, ts = %now, "skipping non-monotonic host check");
                return Ok(());
            }
            if let Some(ttl) = result.ttl_sec {
                host.ttl_sec = ttl;
            }
            let prev_state = host.state;
            let outcome = apply_host_transition(
                &mut host,
                incoming,
                parent_hard_down,
                source,
                result.summary,
                now,
                true,
            );
            let update = build_host_update(&host);
            let db_event = outcome.record_state_event.then(|| {
                build_state_event(
                    now,
                    &host.host_id,
                    None,
                    prev_state.as_code(),
                    host.state.as_code(),
                    host.state_type,
                    source,
                    &host.summary,
                )
            });
            (update, db_event, outcome.event, outcome.became_hard_down)
        };

        let (update, db_event, event, became_hard_down) = persist_payload;
        update_host_live_state(&self.inner.pool, &update).await?;
        if let Some(ev) = db_event {
            insert_state_event(&self.inner.pool, &ev).await?;
        }
        if let Some(ev) = event {
            self.emit_event(ev);
        }
        if became_hard_down {
            self.cascade_unreachable_to_descendants(&result.host_id, source, now)
                .await?;
        }

        Ok(())
    }

    async fn process_service_result(
        &self,
        source: CheckSource,
        result: CheckResult,
    ) -> Result<(), StateEngineError> {
        let Some(service_name) = result.service_name else {
            return Ok(());
        };
        if !self.ensure_host_loaded(&result.host_id).await? {
            warn!(
                host_id = %result.host_id,
                service = %service_name,
                "skipping service result for unregistered host"
            );
            return Ok(());
        }

        let parent_hard_down = self.has_hard_down_ancestor(&result.host_id).is_some();
        let Some(host_snap) = self.get_host(&result.host_id) else {
            return Ok(());
        };
        if !host_snap.is_enabled {
            return Ok(());
        }

        let host_suppressed = parent_hard_down
            || (host_snap.state_type == StateType::Hard
                && matches!(host_snap.state, HostState::Down | HostState::Unreachable));
        let incoming = ServiceState::from_code(result.state);
        let now = result.timestamp_utc;
        let key = (result.host_id.clone(), service_name.clone());

        let persist_payload = {
            let mut entry = self.inner.services.entry(key).or_insert_with(|| ServiceLiveState {
                host_id: result.host_id.clone(),
                service_name: service_name.clone(),
                state: ServiceState::Pending,
                state_type: StateType::Hard,
                current_attempt: 1,
                is_flapping: false,
                is_acknowledged: false,
                ack_by: None,
                ack_comment: None,
                summary: String::new(),
                metrics: Vec::new(),
                last_source: None,
                last_check_utc: now,
                last_state_change: now,
                ttl_sec: result.ttl_sec,
                change_history: VecDeque::new(),
            });

            if entry.state != ServiceState::Pending && now <= entry.last_check_utc {
                debug!(
                    host_id = %result.host_id,
                    service = %service_name,
                    ts = %now,
                    "skipping non-monotonic service check"
                );
                return Ok(());
            }

            let prev_state = entry.state;
            let outcome = apply_service_transition(
                &mut entry,
                host_snap.branch_id.clone(),
                host_suppressed,
                host_snap.max_check_attempts,
                incoming,
                source,
                result.summary,
                result.metrics,
                now,
                result.ttl_sec,
                true,
            );
            let upsert = build_service_upsert(&entry)?;
            let db_event = outcome.record_state_event.then(|| {
                build_state_event(
                    now,
                    &entry.host_id,
                    Some(&entry.service_name),
                    prev_state.as_code(),
                    entry.state.as_code(),
                    entry.state_type,
                    source,
                    &entry.summary,
                )
            });
            (upsert, db_event, outcome.event)
        };

        let (upsert, db_event, event) = persist_payload;
        upsert_service_current(&self.inner.pool, &upsert).await?;
        if let Some(ev) = db_event {
            insert_state_event(&self.inner.pool, &ev).await?;
        }
        if let Some(ev) = event {
            self.emit_event(ev);
        }

        Ok(())
    }

    async fn handle_proxy_batch_heartbeat(
        &self,
        branch_id: &str,
        batch_ts: DateTime<Utc>,
        is_historical_replay: bool,
    ) -> Result<(), StateEngineError> {
        if !self.ensure_branch_loaded(branch_id).await? {
            return Ok(());
        }

        let persist_branch = {
            let Some(mut branch) = self.inner.branches.get_mut(branch_id) else {
                return Ok(());
            };
            let outcome = on_proxy_batch_received(&mut branch, batch_ts, is_historical_replay);
            if outcome.changed {
                Some((build_branch_update(&branch), outcome.proxy_health_action))
            } else {
                None
            }
        };

        if let Some((update, action)) = persist_branch {
            update_branch_failover_state(&self.inner.pool, &update).await?;
            if let Some(act) = action {
                self.handle_proxy_health_action(act, batch_ts).await?;
            }
        }

        Ok(())
    }

    async fn handle_proxy_health_action(
        &self,
        action: ProxyHealthAction,
        now: DateTime<Utc>,
    ) -> Result<(), StateEngineError> {
        let (branch_id, proxy_host_id, target_state, source, is_recovery, summary) = match action {
            ProxyHealthAction::FailoverToDirect {
                branch_id,
                proxy_host_id,
                summary,
            } => (
                branch_id,
                proxy_host_id,
                ServiceState::Crit,
                CheckSource::CentralFallback,
                false,
                summary,
            ),
            ProxyHealthAction::RecoveredToProxy {
                branch_id,
                proxy_host_id,
                summary,
            } => (
                branch_id,
                proxy_host_id,
                ServiceState::Ok,
                CheckSource::SatelliteProxy,
                true,
                summary,
            ),
        };

        let host_registered = if let Some(ref hid) = proxy_host_id {
            self.ensure_host_loaded(hid).await?
        } else {
            false
        };

        let target_host_id = if host_registered {
            proxy_host_id.unwrap_or_else(|| branch_id.clone())
        } else {
            branch_id.clone()
        };

        let mut prev_state = if is_recovery {
            ServiceState::Crit
        } else {
            ServiceState::Ok
        };

        if host_registered {
            let key = (target_host_id.clone(), PROXY_HEALTH_SERVICE_NAME.to_string());
            let upsert = {
                let mut svc = self.inner.services.entry(key).or_insert_with(|| ServiceLiveState {
                    host_id: target_host_id.clone(),
                    service_name: PROXY_HEALTH_SERVICE_NAME.to_string(),
                    state: prev_state,
                    state_type: StateType::Hard,
                    current_attempt: 1,
                    is_flapping: false,
                    is_acknowledged: false,
                    ack_by: None,
                    ack_comment: None,
                    summary: String::new(),
                    metrics: Vec::new(),
                    last_source: None,
                    last_check_utc: now,
                    last_state_change: now,
                    ttl_sec: None,
                    change_history: VecDeque::new(),
                });
                prev_state = svc.state;
                svc.state = target_state;
                svc.state_type = StateType::Hard;
                svc.current_attempt = 1;
                if target_state == ServiceState::Ok {
                    svc.is_acknowledged = false;
                    svc.ack_by = None;
                    svc.ack_comment = None;
                }
                svc.summary = summary.clone();
                svc.last_source = Some(source);
                svc.last_check_utc = now;
                svc.last_state_change = now;
                build_service_upsert(&svc)?
            };
            upsert_service_current(&self.inner.pool, &upsert).await?;
        }

        let db_event = build_state_event(
            now,
            &target_host_id,
            Some(PROXY_HEALTH_SERVICE_NAME),
            prev_state.as_code(),
            target_state.as_code(),
            StateType::Hard,
            source,
            &summary,
        );
        insert_state_event(&self.inner.pool, &db_event).await?;

        self.emit_event(StateTransitionEvent {
            occurred_utc: now,
            host_id: target_host_id,
            branch_id: Some(branch_id),
            service_name: Some(PROXY_HEALTH_SERVICE_NAME.to_string()),
            prev_state: prev_state.as_code(),
            new_state: target_state.as_code(),
            state_type: StateType::Hard,
            source,
            summary,
            is_flapping: false,
            suppressed_by_parent: false,
            is_recovery,
            should_notify: true,
        });

        Ok(())
    }

    async fn ensure_branch_loaded(&self, branch_id: &str) -> Result<bool, StateEngineError> {
        if self.inner.branches.contains_key(branch_id) {
            return Ok(true);
        }
        self.reload_branch_from_db(branch_id).await
    }

    async fn ensure_host_loaded(&self, host_id: &str) -> Result<bool, StateEngineError> {
        if self.inner.hosts.contains_key(host_id) {
            return Ok(true);
        }
        self.reload_host_from_db(host_id).await
    }

    fn emit_event(&self, event: StateTransitionEvent) {
        if let Some(ref tx) = self.inner.event_tx
            && let Err(err) = tx.try_send(event)
        {
            warn!(error = %err, "state transition event dropped: outgoing channel full or closed");
        }
    }
}

fn host_from_record(row: &HostRecord, change_history: VecDeque<DateTime<Utc>>) -> HostLiveState {
    HostLiveState {
        host_id: row.id.clone(),
        branch_id: row.branch_id.clone(),
        parent_host_id: row.parent_host_id.clone(),
        ttl_sec: u64::try_from(row.ttl_sec).unwrap_or(180),
        max_check_attempts: u32::try_from(row.max_check_attempts).unwrap_or(3).max(1),
        is_enabled: row.is_enabled != 0,
        state: HostState::from_code(u8::try_from(row.state).unwrap_or(4)),
        state_type: parse_state_type(&row.state_type),
        current_attempt: u32::try_from(row.current_attempt).unwrap_or(1).max(1),
        is_flapping: row.is_flapping != 0,
        is_acknowledged: row.is_acknowledged != 0,
        ack_by: row.ack_by.clone(),
        ack_comment: row.ack_comment.clone(),
        last_source: parse_check_source(row.last_source.as_deref()),
        last_seen_utc: row.last_seen_utc.as_deref().and_then(parse_utc_timestamp),
        last_state_change: row
            .last_state_change
            .as_deref()
            .and_then(parse_utc_timestamp),
        summary: row.summary.clone(),
        change_history,
    }
}

fn service_from_record(row: &ServiceCurrentRecord) -> ServiceLiveState {
    let now = Utc::now();
    let metrics: Vec<MetricPoint> = serde_json::from_str(&row.metrics_json).unwrap_or_default();
    ServiceLiveState {
        host_id: row.host_id.clone(),
        service_name: row.service_name.clone(),
        state: ServiceState::from_code(u8::try_from(row.state).unwrap_or(3)),
        state_type: parse_state_type(&row.state_type),
        current_attempt: u32::try_from(row.current_attempt).unwrap_or(1).max(1),
        is_flapping: row.is_flapping != 0,
        is_acknowledged: row.is_acknowledged != 0,
        ack_by: row.ack_by.clone(),
        ack_comment: row.ack_comment.clone(),
        summary: row.summary.clone(),
        metrics,
        last_source: parse_check_source(row.last_source.as_deref()),
        last_check_utc: parse_utc_timestamp(&row.last_check_utc).unwrap_or(now),
        last_state_change: parse_utc_timestamp(&row.last_state_change).unwrap_or(now),
        ttl_sec: None,
        change_history: VecDeque::new(),
    }
}

fn build_host_update(host: &HostLiveState) -> HostLiveStateUpdate {
    HostLiveStateUpdate {
        host_id: host.host_id.clone(),
        state: i64::from(host.state.as_code()),
        state_type: host.state_type.as_str().to_string(),
        current_attempt: i64::from(host.current_attempt),
        is_flapping: host.is_flapping,
        is_acknowledged: host.is_acknowledged,
        ack_by: host.ack_by.clone(),
        ack_comment: host.ack_comment.clone(),
        last_source: host.last_source.map(|s| s.as_str().to_string()),
        last_seen_utc: host.last_seen_utc.map(|dt| dt.to_rfc3339()),
        last_state_change: host.last_state_change.map(|dt| dt.to_rfc3339()),
        summary: host.summary.clone(),
    }
}

fn build_service_upsert(svc: &ServiceLiveState) -> Result<UpsertServiceCurrent, StateEngineError> {
    Ok(UpsertServiceCurrent {
        host_id: svc.host_id.clone(),
        service_name: svc.service_name.clone(),
        state: i64::from(svc.state.as_code()),
        state_type: svc.state_type.as_str().to_string(),
        current_attempt: i64::from(svc.current_attempt),
        is_flapping: svc.is_flapping,
        is_acknowledged: svc.is_acknowledged,
        ack_by: svc.ack_by.clone(),
        ack_comment: svc.ack_comment.clone(),
        summary: svc.summary.clone(),
        metrics_json: serde_json::to_string(&svc.metrics)?,
        last_source: svc.last_source.map(|s| s.as_str().to_string()),
        last_check_utc: svc.last_check_utc.to_rfc3339(),
        last_state_change: svc.last_state_change.to_rfc3339(),
    })
}

fn branch_from_record(row: &BranchRecord) -> BranchLiveState {
    BranchLiveState {
        branch_id: row.id.clone(),
        name: row.name.clone(),
        polling_strategy: parse_polling_strategy(&row.polling_strategy),
        vpn_fallback_enabled: row.vpn_fallback_enabled != 0,
        proxy_host_id: row.proxy_host_id.clone(),
        proxy_ttl_sec: u64::try_from(row.proxy_ttl_sec).unwrap_or(90),
        recovery_confirm_count: u32::try_from(row.recovery_confirm_count).unwrap_or(2).max(1),
        current_mode: parse_branch_mode(&row.current_mode),
        consecutive_proxy_ok: u32::try_from(row.consecutive_proxy_ok).unwrap_or(0),
        last_proxy_seen_utc: row
            .last_proxy_seen_utc
            .as_deref()
            .and_then(parse_utc_timestamp),
        last_mode_change_utc: row
            .last_mode_change_utc
            .as_deref()
            .and_then(parse_utc_timestamp),
    }
}

fn build_branch_update(branch: &BranchLiveState) -> BranchFailoverUpdate {
    BranchFailoverUpdate {
        branch_id: branch.branch_id.clone(),
        current_mode: branch_mode_str(branch.current_mode).to_string(),
        consecutive_proxy_ok: i64::from(branch.consecutive_proxy_ok),
        last_proxy_seen_utc: branch.last_proxy_seen_utc.map(|dt| dt.to_rfc3339()),
        last_mode_change_utc: branch.last_mode_change_utc.map(|dt| dt.to_rfc3339()),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_state_event(
    occurred_utc: DateTime<Utc>,
    host_id: &str,
    service_name: Option<&str>,
    prev_state: u8,
    new_state: u8,
    state_type: StateType,
    source: CheckSource,
    summary: &str,
) -> NewStateEvent {
    NewStateEvent {
        occurred_utc: occurred_utc.to_rfc3339(),
        host_id: host_id.to_string(),
        service_name: service_name.map(ToOwned::to_owned),
        prev_state: i64::from(prev_state),
        new_state: i64::from(new_state),
        state_type: state_type.as_str().to_string(),
        source: source.as_str().to_string(),
        summary: summary.to_string(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;
    use storage::db::init_in_memory_pool;
    use storage::repo::{UpsertHost, list_state_events_for_host, upsert_host};

    async fn seed_host(
        pool: &SqlitePool,
        id: &str,
        parent_host_id: Option<&str>,
        ttl_sec: i64,
        max_check_attempts: i64,
    ) {
        upsert_host(
            pool,
            &UpsertHost {
                id: id.to_string(),
                display_name: id.to_string(),
                folder_id: "root".to_string(),
                branch_id: None,
                parent_host_id: parent_host_id.map(ToOwned::to_owned),
                host_type: "snmp_device".to_string(),
                ip_address: Some("10.0.0.1".to_string()),
                os_or_vendor: Some("mikrotik".to_string()),
                snmp_template: None,
                credential_id: None,
                check_interval_sec: 60,
                ttl_sec,
                max_check_attempts,
                tags_json: "{}".to_string(),
                is_enabled: true,
            },
        )
        .await
        .expect("seed host");
    }

    fn make_batch(source: CheckSource, results: Vec<CheckResult>) -> CheckBatch {
        CheckBatch {
            batch_id: "b-test".to_string(),
            source,
            branch_id: None,
            proxy_host_id: None,
            sent_at_utc: Utc::now(),
            is_historical_replay: false,
            results,
        }
    }

    fn svc_check(
        host_id: &str,
        svc: &str,
        state: ServiceState,
        ts: DateTime<Utc>,
        ttl_sec: Option<u64>,
    ) -> CheckResult {
        CheckResult {
            host_id: host_id.to_string(),
            service_name: Some(svc.to_string()),
            state: state.as_code(),
            summary: format!("{svc} {:?}", state),
            metrics: vec![MetricPoint {
                key: "val".to_string(),
                value: f64::from(state.as_code()),
                unit: None,
                warn: None,
                crit: None,
                min: None,
                max: None,
            }],
            timestamp_utc: ts,
            ttl_sec,
        }
    }

    fn host_check(host_id: &str, state: HostState, ts: DateTime<Utc>) -> CheckResult {
        CheckResult {
            host_id: host_id.to_string(),
            service_name: None,
            state: state.as_code(),
            summary: format!("Host {:?}", state),
            metrics: vec![],
            timestamp_utc: ts,
            ttl_sec: None,
        }
    }

    #[tokio::test]
    async fn soft_hard_transitions_and_recovery_persist_correctly() {
        let pool = init_in_memory_pool().await.unwrap();
        seed_host(&pool, "h1", None, 180, 3).await;

        let (ev_tx, mut ev_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let engine = StateEngine::load_from_db(pool.clone(), Some(ev_tx))
            .await
            .unwrap();
        let t0 = Utc::now();

        // 1. Pending -> OK (initial hydration, no alert)
        engine
            .process_batch(make_batch(
                CheckSource::AgentPush,
                vec![svc_check("h1", "CPU", ServiceState::Ok, t0, None)],
            ))
            .await
            .unwrap();
        let ev1 = ev_rx.recv().await.unwrap();
        assert!(!ev1.should_notify);
        assert_eq!(ev1.new_state, ServiceState::Ok.as_code());

        // 2. SOFT CRIT attempt 1/3 -> 2/3 (no alert) -> HARD CRIT 3/3 (alert!)
        engine
            .process_batch(make_batch(
                CheckSource::AgentPush,
                vec![svc_check(
                    "h1",
                    "CPU",
                    ServiceState::Crit,
                    t0 + ChronoDuration::seconds(10),
                    None,
                )],
            ))
            .await
            .unwrap();
        let ev2 = ev_rx.recv().await.unwrap();
        assert_eq!(ev2.state_type, StateType::Soft);
        assert!(!ev2.should_notify);

        engine
            .process_batch(make_batch(
                CheckSource::AgentPush,
                vec![svc_check(
                    "h1",
                    "CPU",
                    ServiceState::Crit,
                    t0 + ChronoDuration::seconds(20),
                    None,
                )],
            ))
            .await
            .unwrap();
        assert!(ev_rx.try_recv().is_err());

        engine
            .process_batch(make_batch(
                CheckSource::AgentPush,
                vec![svc_check(
                    "h1",
                    "CPU",
                    ServiceState::Crit,
                    t0 + ChronoDuration::seconds(30),
                    None,
                )],
            ))
            .await
            .unwrap();
        let ev3 = ev_rx.recv().await.unwrap();
        assert_eq!(ev3.state_type, StateType::Hard);
        assert!(ev3.should_notify);

        // 3. Repeated HARD CRIT emits no duplicate notification
        engine
            .process_batch(make_batch(
                CheckSource::AgentPush,
                vec![svc_check(
                    "h1",
                    "CPU",
                    ServiceState::Crit,
                    t0 + ChronoDuration::seconds(40),
                    None,
                )],
            ))
            .await
            .unwrap();
        assert!(ev_rx.try_recv().is_err());

        // 4. HARD CRIT -> OK sends recovery notification
        engine
            .process_batch(make_batch(
                CheckSource::AgentPush,
                vec![svc_check(
                    "h1",
                    "CPU",
                    ServiceState::Ok,
                    t0 + ChronoDuration::seconds(50),
                    None,
                )],
            ))
            .await
            .unwrap();
        let ev4 = ev_rx.recv().await.unwrap();
        assert!(ev4.is_recovery);
        assert!(ev4.should_notify);
        assert_eq!(ev4.state_type, StateType::Hard);

        // 5. SOFT WARN -> OK sends NO recovery alert
        engine
            .process_batch(make_batch(
                CheckSource::AgentPush,
                vec![svc_check(
                    "h1",
                    "CPU",
                    ServiceState::Warn,
                    t0 + ChronoDuration::seconds(60),
                    None,
                )],
            ))
            .await
            .unwrap();
        let _ = ev_rx.recv().await.unwrap();
        engine
            .process_batch(make_batch(
                CheckSource::AgentPush,
                vec![svc_check(
                    "h1",
                    "CPU",
                    ServiceState::Ok,
                    t0 + ChronoDuration::seconds(70),
                    None,
                )],
            ))
            .await
            .unwrap();
        let ev_soft_rec = ev_rx.recv().await.unwrap();
        assert!(!ev_soft_rec.is_recovery);
        assert!(!ev_soft_rec.should_notify);

        // 6. Verify HARD WARN -> HARD CRIT triggers a new notification
        seed_host(&pool, "h_fast", None, 180, 1).await;
        engine.reload_host_from_db("h_fast").await.unwrap();
        engine
            .process_batch(make_batch(
                CheckSource::AgentPush,
                vec![svc_check(
                    "h_fast",
                    "Disk",
                    ServiceState::Warn,
                    t0 + ChronoDuration::seconds(80),
                    None,
                )],
            ))
            .await
            .unwrap();
        let ev_warn = ev_rx.recv().await.unwrap();
        assert!(ev_warn.should_notify);

        engine
            .process_batch(make_batch(
                CheckSource::AgentPush,
                vec![svc_check(
                    "h_fast",
                    "Disk",
                    ServiceState::Crit,
                    t0 + ChronoDuration::seconds(90),
                    None,
                )],
            ))
            .await
            .unwrap();
        let ev_escalate = ev_rx.recv().await.unwrap();
        assert!(ev_escalate.should_notify);
        assert_eq!(ev_escalate.state_type, StateType::Hard);

        // Verify SQLite persistence in services_current and state_events
        let svcs = list_services_current(&pool).await.unwrap();
        assert_eq!(svcs.len(), 2);
        let events = list_state_events_for_host(&pool, "h1").await.unwrap();
        assert_eq!(events.len(), 6);
    }

    #[tokio::test]
    async fn flapping_detector_triggers_and_recovers_after_window() {
        let pool = init_in_memory_pool().await.unwrap();
        seed_host(&pool, "h_flap", None, 180, 1).await;

        let (ev_tx, mut ev_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let engine = StateEngine::load_from_db(pool, Some(ev_tx)).await.unwrap();
        let t0 = Utc::now();

        // Initial Pending -> OK (does not count toward flapping)
        engine
            .process_batch(make_batch(
                CheckSource::AgentPush,
                vec![svc_check("h_flap", "Ping", ServiceState::Ok, t0, None)],
            ))
            .await
            .unwrap();
        let _ = ev_rx.recv().await.unwrap();

        // 4 rapid transitions within 20 minutes: OK->CRIT (1), CRIT->OK (2), OK->CRIT (3), CRIT->OK (4 -> FLAPPING)
        let states = [
            ServiceState::Crit,
            ServiceState::Ok,
            ServiceState::Crit,
            ServiceState::Ok,
        ];
        let mut last_ev = None;
        for (i, st) in states.iter().enumerate() {
            let ts = t0 + ChronoDuration::seconds((i as i64 + 1) * 30);
            engine
                .process_batch(make_batch(
                    CheckSource::AgentPush,
                    vec![svc_check("h_flap", "Ping", *st, ts, None)],
                ))
                .await
                .unwrap();
            last_ev = Some(ev_rx.recv().await.unwrap());
        }

        let fourth = last_ev.unwrap();
        assert!(fourth.is_flapping);
        assert!(!fourth.should_notify);
        assert!(engine.get_service("h_flap", "Ping").unwrap().is_flapping);

        // Advance > 20 minutes and run stale check: flapping flag must clear automatically
        engine
            .run_stale_check_at(t0 + ChronoDuration::seconds(1400))
            .await
            .unwrap();
        assert!(!engine.get_service("h_flap", "Ping").unwrap().is_flapping);
    }

    #[tokio::test]
    async fn parent_child_suppression_and_circular_parent_safety() {
        let pool = init_in_memory_pool().await.unwrap();
        seed_host(&pool, "router", None, 180, 1).await;
        seed_host(&pool, "switch", Some("router"), 180, 1).await;
        seed_host(&pool, "ap", Some("switch"), 180, 1).await;

        // Circular & self-referential hosts to verify cycle protection
        seed_host(&pool, "cycle_a", None, 180, 1).await;
        seed_host(&pool, "cycle_b", Some("cycle_a"), 180, 1).await;
        sqlx::query("UPDATE hosts SET parent_host_id = 'cycle_b' WHERE id = 'cycle_a'")
            .execute(&pool)
            .await
            .unwrap();
        seed_host(&pool, "self_x", None, 180, 1).await;
        sqlx::query("UPDATE hosts SET parent_host_id = 'self_x' WHERE id = 'self_x'")
            .execute(&pool)
            .await
            .unwrap();

        let (ev_tx, mut ev_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let engine = StateEngine::load_from_db(pool, Some(ev_tx)).await.unwrap();
        let t0 = Utc::now();

        // Hydrate router, switch, ap as UP
        engine
            .process_batch(make_batch(
                CheckSource::SatelliteProxy,
                vec![
                    host_check("router", HostState::Up, t0),
                    host_check("switch", HostState::Up, t0),
                    host_check("ap", HostState::Up, t0),
                ],
            ))
            .await
            .unwrap();
        while ev_rx.try_recv().is_ok() {}

        // Router goes HARD DOWN -> cascades HARD UNREACHABLE to switch & ap without alerting
        engine
            .process_batch(make_batch(
                CheckSource::SatelliteProxy,
                vec![host_check(
                    "router",
                    HostState::Down,
                    t0 + ChronoDuration::seconds(10),
                )],
            ))
            .await
            .unwrap();

        let mut events = Vec::new();
        while let Ok(ev) = ev_rx.try_recv() {
            events.push(ev);
        }
        assert_eq!(events.len(), 3);

        let router_ev = events.iter().find(|e| e.host_id == "router").unwrap();
        assert!(router_ev.should_notify);
        assert!(!router_ev.suppressed_by_parent);

        for child_id in ["switch", "ap"] {
            let ev = events.iter().find(|e| e.host_id == child_id).unwrap();
            assert_eq!(ev.new_state, HostState::Unreachable.as_code());
            assert!(ev.suppressed_by_parent);
            assert!(!ev.should_notify);
            assert_eq!(
                engine.get_host(child_id).unwrap().state,
                HostState::Unreachable
            );
        }

        // Subsequent DOWN host check and CRIT service check on switch/ap stay suppressed
        engine
            .process_batch(make_batch(
                CheckSource::SatelliteProxy,
                vec![
                    host_check("switch", HostState::Down, t0 + ChronoDuration::seconds(20)),
                    svc_check(
                        "ap",
                        "Radio",
                        ServiceState::Crit,
                        t0 + ChronoDuration::seconds(20),
                        None,
                    ),
                ],
            ))
            .await
            .unwrap();

        while let Ok(ev) = ev_rx.try_recv() {
            assert!(
                !ev.should_notify,
                "suppressed descendant must not emit alert: {ev:?}"
            );
        }

        // Circular topology must complete cleanly with zero deadlock/infinite loop
        engine
            .process_batch(make_batch(
                CheckSource::CentralFallback,
                vec![host_check(
                    "cycle_a",
                    HostState::Down,
                    t0 + ChronoDuration::seconds(30),
                )],
            ))
            .await
            .unwrap();
        engine
            .process_batch(make_batch(
                CheckSource::CentralFallback,
                vec![host_check(
                    "self_x",
                    HostState::Down,
                    t0 + ChronoDuration::seconds(30),
                )],
            ))
            .await
            .unwrap();
        assert_eq!(engine.get_host("cycle_a").unwrap().state, HostState::Down);
        assert_eq!(
            engine.get_host("cycle_b").unwrap().state,
            HostState::Unreachable
        );
    }

    #[tokio::test]
    async fn stale_ttl_checker_transitions_hosts_and_services_without_touching_last_seen() {
        let pool = init_in_memory_pool().await.unwrap();
        seed_host(&pool, "parent_gw", None, 60, 2).await;
        seed_host(&pool, "child_sw", Some("parent_gw"), 60, 2).await;
        seed_host(&pool, "svc_host", None, 300, 1).await;

        let (ev_tx, mut ev_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let engine = StateEngine::load_from_db(pool, Some(ev_tx)).await.unwrap();
        let t0 = Utc::now();

        engine
            .process_batch(make_batch(
                CheckSource::AgentPush,
                vec![
                    host_check("parent_gw", HostState::Up, t0),
                    host_check("child_sw", HostState::Up, t0),
                    host_check("svc_host", HostState::Up, t0),
                    svc_check("svc_host", "Temp", ServiceState::Ok, t0, Some(45)),
                ],
            ))
            .await
            .unwrap();
        while ev_rx.try_recv().is_ok() {}

        // At T0 + 30s: parent_gw still within 60s TTL
        engine
            .run_stale_check_at(t0 + ChronoDuration::seconds(30))
            .await
            .unwrap();
        assert_eq!(engine.get_host("parent_gw").unwrap().state, HostState::Up);

        // At T0 + 50s: service Temp (ttl=45s) goes UNKNOWN; host svc_host (ttl=300s) stays UP
        engine
            .run_stale_check_at(t0 + ChronoDuration::seconds(50))
            .await
            .unwrap();
        let temp_svc = engine.get_service("svc_host", "Temp").unwrap();
        assert_eq!(temp_svc.state, ServiceState::Unknown);
        assert_eq!(temp_svc.last_check_utc, t0);

        // At T0 + 61s: parent_gw & child_sw enter SOFT DOWN (1/2) without changing last_seen_utc
        engine
            .run_stale_check_at(t0 + ChronoDuration::seconds(61))
            .await
            .unwrap();
        let p_soft = engine.get_host("parent_gw").unwrap();
        assert_eq!(p_soft.state, HostState::Down);
        assert_eq!(p_soft.state_type, StateType::Soft);
        assert_eq!(p_soft.last_seen_utc, Some(t0));

        // Drain events so we check the next tick cleanly
        while ev_rx.try_recv().is_ok() {}

        // At T0 + 76s: parent_gw reaches attempt 2/2 -> HARD DOWN (notifies) & cascades UNREACHABLE to child_sw (no notify)
        engine
            .run_stale_check_at(t0 + ChronoDuration::seconds(76))
            .await
            .unwrap();
        let p_hard = engine.get_host("parent_gw").unwrap();
        assert_eq!(p_hard.state, HostState::Down);
        assert_eq!(p_hard.state_type, StateType::Hard);
        assert_eq!(p_hard.last_seen_utc, Some(t0));

        let c_unreach = engine.get_host("child_sw").unwrap();
        assert_eq!(c_unreach.state, HostState::Unreachable);
        assert_eq!(c_unreach.state_type, StateType::Hard);

        let mut saw_parent_notify = false;
        while let Ok(ev) = ev_rx.try_recv() {
            if ev.host_id == "parent_gw" {
                assert!(ev.should_notify);
                saw_parent_notify = true;
            }
            if ev.host_id == "child_sw" {
                assert!(!ev.should_notify);
            }
        }
        assert!(saw_parent_notify);
    }

    #[tokio::test]
    async fn bounded_mpsc_pipeline_processes_and_shuts_down_gracefully() {
        let pool = init_in_memory_pool().await.unwrap();
        seed_host(&pool, "pipe_host", None, 180, 1).await;

        let (ev_tx, mut ev_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let engine = StateEngine::load_from_db(pool.clone(), Some(ev_tx))
            .await
            .unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let (handle, worker) = engine.spawn(shutdown_rx, Duration::from_secs(60));
        let t0 = Utc::now();

        handle
            .send(make_batch(
                CheckSource::AgentPush,
                vec![
                    host_check("pipe_host", HostState::Up, t0),
                    svc_check(
                        "pipe_host",
                        "Memory",
                        ServiceState::Crit,
                        t0 + ChronoDuration::seconds(1),
                        None,
                    ),
                ],
            ))
            .await
            .unwrap();

        let _ = ev_rx.recv().await.unwrap();
        let svc_ev = ev_rx.recv().await.unwrap();
        assert_eq!(svc_ev.service_name.as_deref(), Some("Memory"));
        assert!(svc_ev.should_notify);

        let _ = shutdown_tx.send(true);
        drop(handle);
        worker.await.unwrap();

        let db_host = db_get_host(&pool, "pipe_host").await.unwrap().unwrap();
        assert_eq!(db_host.state, i64::from(HostState::Up.as_code()));
        let db_svcs = list_services_current(&pool).await.unwrap();
        assert_eq!(db_svcs.len(), 1);
        assert_eq!(db_svcs[0].state, i64::from(ServiceState::Crit.as_code()));
    }

    #[tokio::test]
    async fn branch_hybrid_failover_mode2_to_mode1_and_recovery_hysteresis() {
        use shared_proto::BranchMode;
        use storage::repo::{NewBranch, upsert_branch};

        let pool = init_in_memory_pool().await.unwrap();
        upsert_branch(
            &pool,
            &NewBranch {
                id: "depo-sby".to_string(),
                name: "Depo Surabaya".to_string(),
                polling_strategy: "HYBRID_PROXY_FIRST".to_string(),
                vpn_fallback_enabled: true,
                proxy_host_id: Some("proxy-sby-01".to_string()),
                proxy_ttl_sec: 90,
                recovery_confirm_count: 2,
            },
        )
        .await
        .unwrap();
        seed_host(&pool, "proxy-sby-01", None, 600, 1).await;
        seed_host(&pool, "sw-sby-01", None, 600, 1).await;
        sqlx::query("UPDATE hosts SET branch_id = 'depo-sby' WHERE id IN ('proxy-sby-01', 'sw-sby-01')")
            .execute(&pool)
            .await
            .unwrap();

        let (ev_tx, mut ev_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let engine = StateEngine::load_from_db(pool.clone(), Some(ev_tx))
            .await
            .unwrap();

        let t0 = Utc::now();
        // 1. Initial SatelliteProxy batch keeps ACTIVE_PROXY and central polling paused
        let mut init_batch = make_batch(
            CheckSource::SatelliteProxy,
            vec![host_check("sw-sby-01", HostState::Up, t0)],
        );
        init_batch.branch_id = Some("depo-sby".to_string());
        init_batch.sent_at_utc = t0;
        engine.process_batch(init_batch).await.unwrap();
        assert_eq!(
            engine.get_branch("depo-sby").unwrap().current_mode,
            BranchMode::ActiveProxy
        );
        assert!(!engine.is_central_polling_active("depo-sby"));
        while ev_rx.try_recv().is_ok() {}

        // 2. No proxy heartbeat for > 90s -> FALLBACK_DIRECT + Branch_Proxy_Health = CRIT
        engine
            .run_stale_check_at(t0 + ChronoDuration::seconds(95))
            .await
            .unwrap();
        assert_eq!(
            engine.get_branch("depo-sby").unwrap().current_mode,
            BranchMode::FallbackDirect
        );
        assert!(engine.is_central_polling_active("depo-sby"));
        assert_eq!(engine.list_central_poll_branches(), vec!["depo-sby".to_string()]);

        let failover_ev = ev_rx.recv().await.unwrap();
        assert_eq!(
            failover_ev.service_name.as_deref(),
            Some(PROXY_HEALTH_SERVICE_NAME)
        );
        assert_eq!(failover_ev.new_state, ServiceState::Crit.as_code());
        assert!(failover_ev.should_notify);
        assert_eq!(
            engine
                .get_service("proxy-sby-01", PROXY_HEALTH_SERVICE_NAME)
                .unwrap()
                .state,
            ServiceState::Crit
        );

        // CentralFallback batch works while FALLBACK_DIRECT is active
        let mut fallback_batch = make_batch(
            CheckSource::CentralFallback,
            vec![svc_check(
                "sw-sby-01",
                "CPU",
                ServiceState::Ok,
                t0 + ChronoDuration::seconds(100),
                None,
            )],
        );
        fallback_batch.branch_id = Some("depo-sby".to_string());
        fallback_batch.sent_at_utc = t0 + ChronoDuration::seconds(100);
        engine.process_batch(fallback_batch).await.unwrap();
        assert_eq!(
            engine.get_service("sw-sby-01", "CPU").unwrap().state,
            ServiceState::Ok
        );
        while ev_rx.try_recv().is_ok() {}

        // Historical replay batch from proxy must NOT trigger recovery
        let mut replay_batch = make_batch(CheckSource::SatelliteProxy, vec![]);
        replay_batch.branch_id = Some("depo-sby".to_string());
        replay_batch.sent_at_utc = t0 + ChronoDuration::seconds(110);
        replay_batch.is_historical_replay = true;
        engine.process_batch(replay_batch).await.unwrap();
        assert_eq!(
            engine.get_branch("depo-sby").unwrap().current_mode,
            BranchMode::FallbackDirect
        );

        // 3. Proxy sends 1st live healthy batch -> RECOVERY_STABILIZING (central still active)
        let t_rec1 = t0 + ChronoDuration::seconds(120);
        let mut rec_batch_1 = make_batch(CheckSource::SatelliteProxy, vec![]);
        rec_batch_1.branch_id = Some("depo-sby".to_string());
        rec_batch_1.sent_at_utc = t_rec1;
        engine.process_batch(rec_batch_1).await.unwrap();
        let b1 = engine.get_branch("depo-sby").unwrap();
        assert_eq!(b1.current_mode, BranchMode::RecoveryStabilizing);
        assert_eq!(b1.consecutive_proxy_ok, 1);
        assert!(engine.is_central_polling_active("depo-sby"));
        assert!(ev_rx.try_recv().is_err());

        // If proxy drops again during RECOVERY_STABILIZING (>90s silent), revert without duplicate alert
        engine
            .run_stale_check_at(t_rec1 + ChronoDuration::seconds(95))
            .await
            .unwrap();
        assert_eq!(
            engine.get_branch("depo-sby").unwrap().current_mode,
            BranchMode::FallbackDirect
        );
        assert!(ev_rx.try_recv().is_err());

        // Re-stabilize: 1st healthy batch -> RECOVERY_STABILIZING, 2nd healthy batch -> ACTIVE_PROXY + OK recovery
        let t_rec2a = t_rec1 + ChronoDuration::seconds(110);
        let mut rec_2a = make_batch(CheckSource::SatelliteProxy, vec![]);
        rec_2a.branch_id = Some("depo-sby".to_string());
        rec_2a.sent_at_utc = t_rec2a;
        engine.process_batch(rec_2a).await.unwrap();
        assert_eq!(
            engine.get_branch("depo-sby").unwrap().current_mode,
            BranchMode::RecoveryStabilizing
        );

        let t_rec2b = t_rec2a + ChronoDuration::seconds(30);
        let mut rec_2b = make_batch(CheckSource::SatelliteProxy, vec![]);
        rec_2b.branch_id = Some("depo-sby".to_string());
        rec_2b.sent_at_utc = t_rec2b;
        engine.process_batch(rec_2b).await.unwrap();

        let b_final = engine.get_branch("depo-sby").unwrap();
        assert_eq!(b_final.current_mode, BranchMode::ActiveProxy);
        assert!(!engine.is_central_polling_active("depo-sby"));

        let rec_ev = ev_rx.recv().await.unwrap();
        assert_eq!(rec_ev.service_name.as_deref(), Some(PROXY_HEALTH_SERVICE_NAME));
        assert_eq!(rec_ev.new_state, ServiceState::Ok.as_code());
        assert!(rec_ev.is_recovery);
        assert!(rec_ev.should_notify);

        // Late CentralFallback batch arriving after recovery must be ignored
        let mut late_fb = make_batch(
            CheckSource::CentralFallback,
            vec![svc_check(
                "sw-sby-01",
                "CPU",
                ServiceState::Crit,
                t_rec2b + ChronoDuration::seconds(5),
                None,
            )],
        );
        late_fb.branch_id = Some("depo-sby".to_string());
        late_fb.sent_at_utc = t_rec2b + ChronoDuration::seconds(5);
        engine.process_batch(late_fb).await.unwrap();
        assert_eq!(
            engine.get_service("sw-sby-01", "CPU").unwrap().state,
            ServiceState::Ok
        );

        // Verify persisted branch mode in SQLite
        let db_b = db_get_branch(&pool, "depo-sby").await.unwrap().unwrap();
        assert_eq!(db_b.current_mode, "ACTIVE_PROXY");
    }

    #[tokio::test]
    async fn branch_proxy_only_never_enters_fallback_direct() {
        use shared_proto::BranchMode;
        use storage::repo::{NewBranch, upsert_branch};

        let pool = init_in_memory_pool().await.unwrap();
        upsert_branch(
            &pool,
            &NewBranch {
                id: "depo-novpn".to_string(),
                name: "Depo No VPN".to_string(),
                polling_strategy: "PROXY_ONLY".to_string(),
                vpn_fallback_enabled: false,
                proxy_host_id: None,
                proxy_ttl_sec: 90,
                recovery_confirm_count: 2,
            },
        )
        .await
        .unwrap();

        let engine = StateEngine::load_from_db(pool, None).await.unwrap();
        let t0 = Utc::now();
        let mut b = make_batch(CheckSource::SatelliteProxy, vec![]);
        b.branch_id = Some("depo-novpn".to_string());
        b.sent_at_utc = t0;
        engine.process_batch(b).await.unwrap();

        engine
            .run_stale_check_at(t0 + ChronoDuration::seconds(200))
            .await
            .unwrap();
        assert_eq!(
            engine.get_branch("depo-novpn").unwrap().current_mode,
            BranchMode::ActiveProxy
        );
        assert!(!engine.is_central_polling_active("depo-novpn"));
    }
}
