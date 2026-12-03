//! Checkmk-parity Monitor REST API endpoints:
//! Tactical Overview, filtered Hosts/Services lists, Raw/Hourly time-series Metrics,
//! Acknowledge, Scheduled Downtimes, Force Check, Branch Failover view, and State Events.

use crate::WebApiError;
use crate::rbac::{AuthUser, DataScopeFilter, WebApiState};
use crate::sse::emit_sse;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use shared_proto::MetricPoint;
use state_engine::branch_failover::branch_mode_str;
use std::collections::{HashMap, HashSet};
use storage::repo::{
    BranchRecord, HostRecord, get_host, list_branches, list_folders, list_hosts,
    list_services_current,
};
use storage::repo_m3::{acknowledge_target, resolve_folder_contact_groups};
use storage::repo_m4::{
    DowntimeRecord, NewDowntime, compute_active_downtimes, delete_downtime, insert_audit_log,
    insert_downtime, list_downtimes, list_recent_state_events, merge_host_tags, query_timeseries,
    resolve_effective_folders,
};

#[derive(Debug, Serialize)]
pub struct TacticalOverviewResponse {
    pub hosts_total: usize,
    pub hosts_problems: usize,
    pub hosts_unhandled: usize,
    pub hosts_stale: usize,
    pub services_total: usize,
    pub services_problems: usize,
    pub services_unhandled: usize,
    pub services_stale: usize,
}

#[derive(Debug, Deserialize)]
pub struct MonitorListQuery {
    pub unhandled_only: Option<bool>,
    pub state: Option<u8>,
    pub branch_id: Option<String>,
    pub folder_id: Option<String>,
    pub host_id: Option<String>,
    pub q: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct HostMonitorDto {
    pub id: String,
    pub display_name: String,
    pub folder_id: String,
    pub folder_path: String,
    pub branch_id: Option<String>,
    pub parent_host_id: Option<String>,
    pub host_type: String,
    pub ip_address: Option<String>,
    pub os_or_vendor: Option<String>,
    pub snmp_template: Option<String>,
    pub check_interval_sec: i64,
    pub ttl_sec: i64,
    pub is_enabled: bool,
    pub tls_registered: bool,
    pub state: i64,
    pub state_type: String,
    pub current_attempt: i64,
    pub is_flapping: bool,
    pub is_acknowledged: bool,
    pub ack_by: Option<String>,
    pub ack_comment: Option<String>,
    pub in_downtime: bool,
    pub mode_badge: String,
    pub last_source: Option<String>,
    pub last_seen_utc: Option<String>,
    pub last_state_change: Option<String>,
    pub summary: String,
    pub tags: HashMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct ServiceMonitorDto {
    pub host_id: String,
    pub host_display_name: String,
    pub branch_id: Option<String>,
    pub service_name: String,
    pub state: i64,
    pub state_type: String,
    pub current_attempt: i64,
    pub is_flapping: bool,
    pub is_acknowledged: bool,
    pub ack_by: Option<String>,
    pub ack_comment: Option<String>,
    pub in_downtime: bool,
    pub mode_badge: String,
    pub summary: String,
    pub metrics: Vec<MetricPoint>,
    pub last_source: Option<String>,
    pub last_check_utc: String,
    pub last_state_change: String,
}

#[derive(Debug, Deserialize)]
pub struct MetricsQuery {
    pub host_id: String,
    pub service_name: String,
    pub metric_key: String,
    pub range: Option<String>,
    pub from: Option<i64>,
    pub to: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct MetricsResponse {
    pub resolution: &'static str,
    pub points: Vec<storage::repo_m4::TimeSeriesPoint>,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub avg: Option<f64>,
    pub last: Option<f64>,
    pub unit: Option<String>,
    pub warn: Option<f64>,
    pub crit: Option<f64>,
}

#[derive(Debug, Deserialize)]
pub struct AckMonitorRequest {
    pub host_id: String,
    pub service_name: Option<String>,
    pub comment: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateDowntimeRequest {
    pub scope_type: String,
    pub target_id: String,
    pub service_name: Option<String>,
    pub start_utc: String,
    pub end_utc: String,
    pub comment: String,
}

#[derive(Debug, Deserialize)]
pub struct ForceCheckRequest {
    pub host_id: String,
}

#[derive(Debug, Deserialize)]
pub struct EventsQuery {
    pub host_id: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct BranchFailoverDto {
    pub id: String,
    pub name: String,
    pub polling_strategy: String,
    pub vpn_fallback_enabled: bool,
    pub proxy_host_id: Option<String>,
    pub proxy_ttl_sec: i64,
    pub recovery_confirm_count: i64,
    pub current_mode: String,
    pub consecutive_proxy_ok: i64,
    pub last_proxy_seen_utc: Option<String>,
    pub last_mode_change_utc: Option<String>,
    pub central_polling_active: bool,
}

struct EffectiveBranchView {
    polling_strategy: String,
    current_mode: String,
}

fn build_branch_view_map(
    state: &WebApiState,
    branches: &[BranchRecord],
) -> HashMap<String, EffectiveBranchView> {
    branches
        .iter()
        .map(|b| {
            let live = state
                .state_engine
                .as_ref()
                .and_then(|e| e.get_branch(&b.id));
            let view = if let Some(lb) = live {
                EffectiveBranchView {
                    polling_strategy: b.polling_strategy.clone(),
                    current_mode: branch_mode_str(lb.current_mode).to_string(),
                }
            } else {
                EffectiveBranchView {
                    polling_strategy: b.polling_strategy.clone(),
                    current_mode: b.current_mode.clone(),
                }
            };
            (b.id.clone(), view)
        })
        .collect()
}

fn resolve_mode_badge(
    host_type: &str,
    branch_id: Option<&str>,
    branches: &HashMap<String, EffectiveBranchView>,
) -> String {
    if host_type == "push_agent" {
        return "PUSH".to_string();
    }
    if let Some(bid) = branch_id
        && let Some(b) = branches.get(bid)
    {
        if b.current_mode == "FALLBACK_DIRECT" || b.current_mode == "RECOVERY_STABILIZING" {
            return "FALLBACK VPN".to_string();
        }
        if b.polling_strategy == "DIRECT_ONLY" {
            return "DIRECT".to_string();
        }
        return "PROXY".to_string();
    }
    if host_type == "cmk_agent_pull" {
        return "PULL".to_string();
    }
    "DIRECT".to_string()
}

fn parse_rfc3339_utc(raw: Option<&str>) -> Option<DateTime<Utc>> {
    raw.and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

struct HostLiveView {
    state: i64,
    state_type: String,
    current_attempt: i64,
    is_flapping: bool,
    is_acknowledged: bool,
    ack_by: Option<String>,
    ack_comment: Option<String>,
    last_source: Option<String>,
    last_seen_utc: Option<String>,
    last_state_change: Option<String>,
    summary: String,
}

fn overlay_host_live(state: &WebApiState, h: &HostRecord) -> HostLiveView {
    if let Some(live) = state.state_engine.as_ref().and_then(|e| e.get_host(&h.id)) {
        return HostLiveView {
            state: i64::from(live.state.as_code()),
            state_type: live.state_type.as_str().to_string(),
            current_attempt: i64::from(live.current_attempt),
            is_flapping: live.is_flapping,
            is_acknowledged: live.is_acknowledged,
            ack_by: live.ack_by,
            ack_comment: live.ack_comment,
            last_source: live.last_source.map(|s| s.as_str().to_string()),
            last_seen_utc: live.last_seen_utc.map(|dt| dt.to_rfc3339()),
            last_state_change: live.last_state_change.map(|dt| dt.to_rfc3339()),
            summary: live.summary,
        };
    }
    HostLiveView {
        state: h.state,
        state_type: h.state_type.clone(),
        current_attempt: h.current_attempt,
        is_flapping: h.is_flapping != 0,
        is_acknowledged: h.is_acknowledged != 0,
        ack_by: h.ack_by.clone(),
        ack_comment: h.ack_comment.clone(),
        last_source: h.last_source.clone(),
        last_seen_utc: h.last_seen_utc.clone(),
        last_state_change: h.last_state_change.clone(),
        summary: h.summary.clone(),
    }
}

/// `GET /api/v1/monitor/tactical-overview`
pub async fn handle_tactical_overview(
    auth: AuthUser,
    State(state): State<WebApiState>,
) -> Result<Json<TacticalOverviewResponse>, WebApiError> {
    let scope = DataScopeFilter::load_for_user(&state.pool, &auth).await?;
    let hosts = list_hosts(&state.pool).await?;
    let services = list_services_current(&state.pool).await?;
    let folders = list_folders(&state.pool).await?;
    let folder_cgs = resolve_folder_contact_groups(&state.pool).await?;
    let downtimes = list_downtimes(&state.pool).await?;

    let now = Utc::now();
    let now_iso = now.to_rfc3339();
    let (hosts_in_dt, svcs_in_dt) = compute_active_downtimes(&downtimes, &hosts, &folders, &now_iso);

    let mut allowed_hosts: HashMap<String, (bool, i64)> = HashMap::new();
    let mut hosts_total = 0usize;
    let mut hosts_problems = 0usize;
    let mut hosts_unhandled = 0usize;
    let mut hosts_stale = 0usize;

    for h in &hosts {
        if !scope.allows_host(h, &folder_cgs) {
            continue;
        }
        allowed_hosts.insert(h.id.clone(), (h.is_enabled != 0, h.ttl_sec.max(1)));
        hosts_total += 1;

        let live_view = overlay_host_live(&state, h);
        let in_dt = hosts_in_dt.contains(&h.id);
        let is_prob = live_view.state != 0 && live_view.state != 4;
        if is_prob {
            hosts_problems += 1;
            if !live_view.is_acknowledged && !in_dt {
                hosts_unhandled += 1;
            }
        }
        if h.is_enabled != 0
            && let Some(seen_dt) = parse_rfc3339_utc(live_view.last_seen_utc.as_deref())
            && (now - seen_dt).num_seconds() > h.ttl_sec.max(1)
        {
            hosts_stale += 1;
        }
    }

    let mut services_total = 0usize;
    let mut services_problems = 0usize;
    let mut services_unhandled = 0usize;
    let mut services_stale = 0usize;

    for s in &services {
        let Some(&(host_enabled, host_ttl)) = allowed_hosts.get(&s.host_id) else {
            continue;
        };
        services_total += 1;

        let (st, is_ack, last_chk) = if let Some(live) = state
            .state_engine
            .as_ref()
            .and_then(|e| e.get_service(&s.host_id, &s.service_name))
        {
            (
                i64::from(live.state.as_code()),
                live.is_acknowledged,
                Some(live.last_check_utc),
            )
        } else {
            (
                s.state,
                s.is_acknowledged != 0,
                parse_rfc3339_utc(Some(&s.last_check_utc)),
            )
        };

        let in_dt = hosts_in_dt.contains(&s.host_id)
            || svcs_in_dt.contains(&(s.host_id.clone(), s.service_name.clone()));
        let is_prob = st != 0 && st != 4;
        if is_prob {
            services_problems += 1;
            if !is_ack && !in_dt {
                services_unhandled += 1;
            }
        }
        if host_enabled
            && let Some(chk_dt) = last_chk
            && (now - chk_dt).num_seconds() > host_ttl
        {
            services_stale += 1;
        }
    }

    Ok(Json(TacticalOverviewResponse {
        hosts_total,
        hosts_problems,
        hosts_unhandled,
        hosts_stale,
        services_total,
        services_problems,
        services_unhandled,
        services_stale,
    }))
}

/// `GET /api/v1/monitor/hosts`
pub async fn handle_monitor_hosts(
    auth: AuthUser,
    Query(q): Query<MonitorListQuery>,
    State(state): State<WebApiState>,
) -> Result<Json<Vec<HostMonitorDto>>, WebApiError> {
    let scope = DataScopeFilter::load_for_user(&state.pool, &auth).await?;
    let hosts = list_hosts(&state.pool).await?;
    let folders = list_folders(&state.pool).await?;
    let branches = list_branches(&state.pool).await?;
    let folder_cgs = resolve_folder_contact_groups(&state.pool).await?;
    let downtimes = list_downtimes(&state.pool).await?;

    let eff_folders = resolve_effective_folders(&folders);
    let branch_views = build_branch_view_map(&state, &branches);
    let now_iso = Utc::now().to_rfc3339();
    let (hosts_in_dt, _) = compute_active_downtimes(&downtimes, &hosts, &folders, &now_iso);

    let search_lc = q
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    let branch_filter = q
        .branch_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let folder_filter = q
        .folder_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let unhandled_only = q.unhandled_only.unwrap_or(false);

    let mut out = Vec::new();
    for h in hosts {
        if !scope.allows_host(&h, &folder_cgs) {
            continue;
        }
        let eff = eff_folders.get(&h.folder_id);
        let eff_branch = h
            .branch_id
            .clone()
            .or_else(|| eff.and_then(|e| e.branch_id.clone()));
        let eff_parent = h
            .parent_host_id
            .clone()
            .or_else(|| eff.and_then(|e| e.parent_host_id.clone()));

        if let Some(bf) = branch_filter
            && eff_branch.as_deref() != Some(bf)
        {
            continue;
        }
        if let Some(ff) = folder_filter
            && h.folder_id != ff
        {
            continue;
        }

        let live = overlay_host_live(&state, &h);

        if let Some(st_filter) = q.state
            && live.state != i64::from(st_filter)
        {
            continue;
        }

        let in_downtime = hosts_in_dt.contains(&h.id);
        if unhandled_only
            && (live.state == 0 || live.state == 4 || live.is_acknowledged || in_downtime)
        {
            continue;
        }

        if let Some(ref needle) = search_lc {
            let matched = h.id.to_lowercase().contains(needle)
                || h.display_name.to_lowercase().contains(needle)
                || h.ip_address
                    .as_deref()
                    .is_some_and(|ip| ip.to_lowercase().contains(needle))
                || live.summary.to_lowercase().contains(needle);
            if !matched {
                continue;
            }
        }

        let folder_path = eff
            .map(|e| e.path_names.join(" / "))
            .unwrap_or_else(|| h.folder_id.clone());
        let empty_tags = HashMap::new();
        let tags = merge_host_tags(eff.map_or(&empty_tags, |e| &e.tags), &h.tags_json);
        let mode_badge = resolve_mode_badge(&h.host_type, eff_branch.as_deref(), &branch_views);

        let tls_registered = h
            .agent_tls_uuid
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty());

        out.push(HostMonitorDto {
            id: h.id,
            display_name: h.display_name,
            folder_id: h.folder_id,
            folder_path,
            branch_id: eff_branch,
            parent_host_id: eff_parent,
            host_type: h.host_type,
            ip_address: h.ip_address,
            os_or_vendor: h.os_or_vendor,
            snmp_template: h.snmp_template,
            check_interval_sec: h.check_interval_sec,
            ttl_sec: h.ttl_sec,
            is_enabled: h.is_enabled != 0,
            tls_registered,
            state: live.state,
            state_type: live.state_type,
            current_attempt: live.current_attempt,
            is_flapping: live.is_flapping,
            is_acknowledged: live.is_acknowledged,
            ack_by: live.ack_by,
            ack_comment: live.ack_comment,
            in_downtime,
            mode_badge,
            last_source: live.last_source,
            last_seen_utc: live.last_seen_utc,
            last_state_change: live.last_state_change,
            summary: live.summary,
            tags,
        });
    }

    Ok(Json(out))
}

#[derive(Debug, Serialize)]
pub struct HostInventoryResponseDto {
    pub host_id: String,
    pub display_name: String,
    pub total_entries: i64,
    pub updated_at_utc: Option<String>,
    pub inventory: shared_proto::inventory::HostInventorySnapshot,
}

/// `GET /api/v1/monitor/hosts/:id/inventory`
pub async fn handle_host_inventory(
    auth: AuthUser,
    Path(id): Path<String>,
    State(state): State<WebApiState>,
) -> Result<Json<HostInventoryResponseDto>, WebApiError> {
    let scope = DataScopeFilter::load_for_user(&state.pool, &auth).await?;
    let host = get_host(&state.pool, &id)
        .await?
        .ok_or_else(|| WebApiError::NotFound(format!("host '{id}' not found")))?;
    let folder_cgs = resolve_folder_contact_groups(&state.pool).await?;
    if !scope.allows_host(&host, &folder_cgs) {
        return Err(WebApiError::Forbidden(
            "host outside user access scope".to_string(),
        ));
    }

    let inv_opt = storage::repo_tls::get_host_inventory(&state.pool, &id).await?;
    Ok(Json(match inv_opt {
        Some(rec) => HostInventoryResponseDto {
            host_id: host.id,
            display_name: host.display_name,
            total_entries: rec.total_entries,
            updated_at_utc: Some(rec.updated_at_utc),
            inventory: rec.inventory,
        },
        None => HostInventoryResponseDto {
            host_id: host.id,
            display_name: host.display_name,
            total_entries: 0,
            updated_at_utc: None,
            inventory: shared_proto::inventory::HostInventorySnapshot::default(),
        },
    }))
}

/// `GET /api/v1/monitor/services`
pub async fn handle_monitor_services(
    auth: AuthUser,
    Query(q): Query<MonitorListQuery>,
    State(state): State<WebApiState>,
) -> Result<Json<Vec<ServiceMonitorDto>>, WebApiError> {
    let scope = DataScopeFilter::load_for_user(&state.pool, &auth).await?;
    let hosts = list_hosts(&state.pool).await?;
    let services = list_services_current(&state.pool).await?;
    let folders = list_folders(&state.pool).await?;
    let branches = list_branches(&state.pool).await?;
    let folder_cgs = resolve_folder_contact_groups(&state.pool).await?;
    let downtimes = list_downtimes(&state.pool).await?;

    let eff_folders = resolve_effective_folders(&folders);
    let branch_views = build_branch_view_map(&state, &branches);
    let now_iso = Utc::now().to_rfc3339();
    let (hosts_in_dt, svcs_in_dt) = compute_active_downtimes(&downtimes, &hosts, &folders, &now_iso);

    let mut host_meta: HashMap<String, (String, Option<String>, String)> = HashMap::new();
    for h in &hosts {
        if !scope.allows_host(h, &folder_cgs) {
            continue;
        }
        let eff_branch = h
            .branch_id
            .clone()
            .or_else(|| eff_folders.get(&h.folder_id).and_then(|e| e.branch_id.clone()));
        let badge = resolve_mode_badge(&h.host_type, eff_branch.as_deref(), &branch_views);
        host_meta.insert(h.id.clone(), (h.display_name.clone(), eff_branch, badge));
    }

    let search_lc = q
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    let host_filter = q.host_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let branch_filter = q
        .branch_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let unhandled_only = q.unhandled_only.unwrap_or(false);

    let mut out = Vec::new();
    for s in services {
        let Some((host_display_name, eff_branch, mode_badge)) = host_meta.get(&s.host_id) else {
            continue;
        };
        if let Some(hf) = host_filter
            && s.host_id != hf
        {
            continue;
        }
        if let Some(bf) = branch_filter
            && eff_branch.as_deref() != Some(bf)
        {
            continue;
        }

        let (
            st,
            state_type,
            current_attempt,
            is_flapping,
            is_acknowledged,
            ack_by,
            ack_comment,
            summary,
            metrics,
            last_source,
            last_check_utc,
            last_state_change,
        ) = if let Some(live) = state
            .state_engine
            .as_ref()
            .and_then(|e| e.get_service(&s.host_id, &s.service_name))
        {
            (
                i64::from(live.state.as_code()),
                live.state_type.as_str().to_string(),
                i64::from(live.current_attempt),
                live.is_flapping,
                live.is_acknowledged,
                live.ack_by,
                live.ack_comment,
                live.summary,
                live.metrics,
                live.last_source.map(|src| src.as_str().to_string()),
                live.last_check_utc.to_rfc3339(),
                live.last_state_change.to_rfc3339(),
            )
        } else {
            let parsed_metrics: Vec<MetricPoint> =
                serde_json::from_str(&s.metrics_json).unwrap_or_default();
            (
                s.state,
                s.state_type,
                s.current_attempt,
                s.is_flapping != 0,
                s.is_acknowledged != 0,
                s.ack_by,
                s.ack_comment,
                s.summary,
                parsed_metrics,
                s.last_source,
                s.last_check_utc,
                s.last_state_change,
            )
        };

        if let Some(st_filter) = q.state
            && st != i64::from(st_filter)
        {
            continue;
        }

        let in_downtime = hosts_in_dt.contains(&s.host_id)
            || svcs_in_dt.contains(&(s.host_id.clone(), s.service_name.clone()));
        if unhandled_only && (st == 0 || st == 4 || is_acknowledged || in_downtime) {
            continue;
        }

        if let Some(ref needle) = search_lc {
            let matched = s.host_id.to_lowercase().contains(needle)
                || host_display_name.to_lowercase().contains(needle)
                || s.service_name.to_lowercase().contains(needle)
                || summary.to_lowercase().contains(needle);
            if !matched {
                continue;
            }
        }

        out.push(ServiceMonitorDto {
            host_id: s.host_id,
            host_display_name: host_display_name.clone(),
            branch_id: eff_branch.clone(),
            service_name: s.service_name,
            state: st,
            state_type,
            current_attempt,
            is_flapping,
            is_acknowledged,
            ack_by,
            ack_comment,
            in_downtime,
            mode_badge: mode_badge.clone(),
            summary,
            metrics,
            last_source,
            last_check_utc,
            last_state_change,
        });
    }

    Ok(Json(out))
}

fn parse_range_secs(raw: &str) -> Result<i64, WebApiError> {
    match raw {
        "1h" => Ok(3600),
        "4h" => Ok(4 * 3600),
        "24h" => Ok(86_400),
        "7d" => Ok(7 * 86_400),
        "30d" => Ok(30 * 86_400),
        "180d" => Ok(180 * 86_400),
        "365d" => Ok(365 * 86_400),
        other => Err(WebApiError::BadRequest(format!(
            "unsupported metrics range '{other}'"
        ))),
    }
}

/// `GET /api/v1/monitor/metrics`
pub async fn handle_monitor_metrics(
    auth: AuthUser,
    Query(q): Query<MetricsQuery>,
    State(state): State<WebApiState>,
) -> Result<Json<MetricsResponse>, WebApiError> {
    let host = get_host(&state.pool, &q.host_id)
        .await?
        .ok_or_else(|| WebApiError::NotFound(format!("host '{}' not found", q.host_id)))?;

    let scope = DataScopeFilter::load_for_user(&state.pool, &auth).await?;
    let folder_cgs = resolve_folder_contact_groups(&state.pool).await?;
    if !scope.allows_host(&host, &folder_cgs) {
        return Err(WebApiError::Forbidden("host outside user scope".to_string()));
    }

    let (from_epoch, to_epoch) = match (q.from, q.to) {
        (Some(f), Some(t)) => {
            if t < f {
                return Err(WebApiError::BadRequest(
                    "'to' must be greater than or equal to 'from'".to_string(),
                ));
            }
            (f, t)
        }
        _ => {
            let span = parse_range_secs(q.range.as_deref().unwrap_or("1h"))?;
            let now = Utc::now().timestamp();
            (now.saturating_sub(span), now)
        }
    };

    let ts = query_timeseries(
        &state.pool,
        &q.host_id,
        &q.service_name,
        &q.metric_key,
        from_epoch,
        to_epoch,
    )
    .await?;

    let metrics = if let Some(live) = state
        .state_engine
        .as_ref()
        .and_then(|e| e.get_service(&q.host_id, &q.service_name))
    {
        live.metrics
    } else {
        list_services_current(&state.pool)
            .await?
            .into_iter()
            .find(|s| s.host_id == q.host_id && s.service_name == q.service_name)
            .and_then(|s| serde_json::from_str::<Vec<MetricPoint>>(&s.metrics_json).ok())
            .unwrap_or_default()
    };

    let matched_thresh = metrics.into_iter().find(|m| m.key == q.metric_key);
    let warn = matched_thresh.as_ref().and_then(|m| m.warn);
    let crit = matched_thresh.and_then(|m| m.crit);

    Ok(Json(MetricsResponse {
        resolution: ts.resolution,
        points: ts.points,
        min: ts.min,
        max: ts.max,
        avg: ts.avg,
        last: ts.last,
        unit: ts.unit,
        warn,
        crit,
    }))
}

/// `POST /api/v1/monitor/acknowledge`
pub async fn handle_monitor_acknowledge(
    auth: AuthUser,
    State(state): State<WebApiState>,
    Json(req): Json<AckMonitorRequest>,
) -> Result<Json<serde_json::Value>, WebApiError> {
    if !auth.role.can_ack_or_downtime() {
        return Err(WebApiError::Forbidden(
            "role cannot acknowledge problems".to_string(),
        ));
    }
    if req.comment.trim().is_empty() {
        return Err(WebApiError::BadRequest(
            "acknowledgement comment cannot be empty".to_string(),
        ));
    }

    let host = get_host(&state.pool, &req.host_id)
        .await?
        .ok_or_else(|| WebApiError::NotFound(format!("host '{}' not found", req.host_id)))?;

    let scope = DataScopeFilter::load_for_user(&state.pool, &auth).await?;
    let folder_cgs = resolve_folder_contact_groups(&state.pool).await?;
    if !scope.allows_host(&host, &folder_cgs) {
        return Err(WebApiError::Forbidden(
            "host outside user scope".to_string(),
        ));
    }

    let updated = acknowledge_target(
        &state.pool,
        &req.host_id,
        req.service_name.as_deref(),
        &auth.username,
        req.comment.trim(),
    )
    .await?;
    if updated == 0 {
        return Err(WebApiError::NotFound("target not found".to_string()));
    }

    if let Some(ref engine) = state.state_engine {
        engine.set_acknowledged(
            &req.host_id,
            req.service_name.as_deref(),
            &auth.username,
            req.comment.trim(),
        );
    }

    let target = match req.service_name.as_deref() {
        Some(svc) => format!("{}/{}", req.host_id, svc),
        None => req.host_id.clone(),
    };
    insert_audit_log(
        &state.pool,
        &auth.username,
        "ACKNOWLEDGE",
        &target,
        Some(&serde_json::json!({ "comment": req.comment.trim() }).to_string()),
    )
    .await?;

    emit_sse(
        &state.sse_tx,
        "state_change",
        serde_json::json!({
            "kind": "ack",
            "host_id": req.host_id,
            "service_name": req.service_name,
            "ack_by": auth.username,
        }),
    );

    Ok(Json(serde_json::json!({
        "status": "acknowledged",
        "ack_by": auth.username,
    })))
}

/// `GET /api/v1/monitor/downtimes`
pub async fn handle_list_downtimes(
    auth: AuthUser,
    State(state): State<WebApiState>,
) -> Result<Json<Vec<DowntimeRecord>>, WebApiError> {
    let scope = DataScopeFilter::load_for_user(&state.pool, &auth).await?;
    let all = list_downtimes(&state.pool).await?;
    if matches!(scope, DataScopeFilter::All) {
        return Ok(Json(all));
    }

    let hosts = list_hosts(&state.pool).await?;
    let folder_cgs = resolve_folder_contact_groups(&state.pool).await?;
    let allowed_hosts: HashSet<String> = hosts
        .iter()
        .filter(|h| scope.allows_host(h, &folder_cgs))
        .map(|h| h.id.clone())
        .collect();
    let allowed_folders: HashSet<String> = hosts
        .iter()
        .filter(|h| scope.allows_host(h, &folder_cgs))
        .map(|h| h.folder_id.clone())
        .collect();
    let allowed_branches: HashSet<String> = hosts
        .iter()
        .filter(|h| scope.allows_host(h, &folder_cgs))
        .filter_map(|h| h.branch_id.clone())
        .collect();

    let filtered = all
        .into_iter()
        .filter(|dt| match dt.scope_type.as_str() {
            "host" | "service" => allowed_hosts.contains(&dt.target_id),
            "folder" => allowed_folders.contains(&dt.target_id),
            "branch" => allowed_branches.contains(&dt.target_id),
            _ => false,
        })
        .collect();

    Ok(Json(filtered))
}

fn generate_id(prefix: &str) -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(prefix.len() + 17);
    hex.push_str(prefix);
    hex.push('-');
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// `POST /api/v1/monitor/downtimes`
pub async fn handle_create_downtime(
    auth: AuthUser,
    State(state): State<WebApiState>,
    Json(req): Json<CreateDowntimeRequest>,
) -> Result<(StatusCode, Json<DowntimeRecord>), WebApiError> {
    if !auth.role.can_ack_or_downtime() {
        return Err(WebApiError::Forbidden(
            "role cannot schedule downtimes".to_string(),
        ));
    }
    if req.comment.trim().is_empty() || req.target_id.trim().is_empty() {
        return Err(WebApiError::BadRequest(
            "target_id and comment are required".to_string(),
        ));
    }
    if !matches!(
        req.scope_type.as_str(),
        "host" | "service" | "folder" | "branch"
    ) {
        return Err(WebApiError::BadRequest(
            "scope_type must be host, service, folder, or branch".to_string(),
        ));
    }

    let service_name = req
        .service_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    if req.scope_type == "service" && service_name.is_none() {
        return Err(WebApiError::BadRequest(
            "service_name is required when scope_type is 'service'".to_string(),
        ));
    }

    let start = DateTime::parse_from_rfc3339(req.start_utc.trim())
        .map_err(|e| WebApiError::BadRequest(format!("invalid start_utc: {e}")))?
        .with_timezone(&Utc);
    let end = DateTime::parse_from_rfc3339(req.end_utc.trim())
        .map_err(|e| WebApiError::BadRequest(format!("invalid end_utc: {e}")))?
        .with_timezone(&Utc);
    if end <= start {
        return Err(WebApiError::BadRequest(
            "end_utc must be strictly after start_utc".to_string(),
        ));
    }

    let scope = DataScopeFilter::load_for_user(&state.pool, &auth).await?;
    let folder_cgs = resolve_folder_contact_groups(&state.pool).await?;
    match req.scope_type.as_str() {
        "host" | "service" => {
            let host = get_host(&state.pool, req.target_id.trim())
                .await?
                .ok_or_else(|| WebApiError::NotFound("target host not found".to_string()))?;
            if !scope.allows_host(&host, &folder_cgs) {
                return Err(WebApiError::Forbidden(
                    "host outside user scope".to_string(),
                ));
            }
        }
        "folder" => {
            if let DataScopeFilter::Folders(ref allowed) = scope
                && !allowed.contains(req.target_id.trim())
            {
                return Err(WebApiError::Forbidden(
                    "folder outside user scope".to_string(),
                ));
            }
        }
        "branch" if !auth.role.can_edit_global_setup() => {
            let hosts = list_hosts(&state.pool).await?;
            let has_branch_access = hosts.iter().any(|h| {
                h.branch_id.as_deref() == Some(req.target_id.trim())
                    && scope.allows_host(h, &folder_cgs)
            });
            if !has_branch_access {
                return Err(WebApiError::Forbidden(
                    "branch outside user scope".to_string(),
                ));
            }
        }
        _ => {}
    }

    let dt = NewDowntime {
        id: generate_id("dt"),
        scope_type: req.scope_type.clone(),
        target_id: req.target_id.trim().to_string(),
        service_name: service_name.clone(),
        start_utc: start.to_rfc3339(),
        end_utc: end.to_rfc3339(),
        comment: req.comment.trim().to_string(),
        created_by: auth.username.clone(),
    };
    insert_downtime(&state.pool, &dt).await?;

    insert_audit_log(
        &state.pool,
        &auth.username,
        "SCHEDULE_DOWNTIME",
        &dt.target_id,
        Some(&serde_json::json!({ "id": dt.id, "scope_type": dt.scope_type }).to_string()),
    )
    .await?;

    emit_sse(
        &state.sse_tx,
        "state_change",
        serde_json::json!({ "kind": "downtime_created", "id": dt.id }),
    );

    let created = DowntimeRecord {
        id: dt.id,
        scope_type: dt.scope_type,
        target_id: dt.target_id,
        service_name: dt.service_name,
        start_utc: dt.start_utc,
        end_utc: dt.end_utc,
        comment: dt.comment,
        created_by: dt.created_by,
        created_at: Utc::now().to_rfc3339(),
    };
    Ok((StatusCode::CREATED, Json(created)))
}

/// `DELETE /api/v1/monitor/downtimes/:id`
pub async fn handle_delete_downtime(
    auth: AuthUser,
    Path(id): Path<String>,
    State(state): State<WebApiState>,
) -> Result<StatusCode, WebApiError> {
    if !auth.role.can_ack_or_downtime() {
        return Err(WebApiError::Forbidden(
            "role cannot remove downtimes".to_string(),
        ));
    }
    let deleted = delete_downtime(&state.pool, &id).await?;
    if deleted == 0 {
        return Err(WebApiError::NotFound("downtime not found".to_string()));
    }
    insert_audit_log(
        &state.pool,
        &auth.username,
        "DELETE_DOWNTIME",
        &id,
        None,
    )
    .await?;
    emit_sse(
        &state.sse_tx,
        "state_change",
        serde_json::json!({ "kind": "downtime_deleted", "id": id }),
    );
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/monitor/force-check`
pub async fn handle_force_check(
    auth: AuthUser,
    State(state): State<WebApiState>,
    Json(req): Json<ForceCheckRequest>,
) -> Result<Json<serde_json::Value>, WebApiError> {
    if !auth.role.can_ack_or_downtime() {
        return Err(WebApiError::Forbidden(
            "role cannot trigger force check".to_string(),
        ));
    }
    let host = get_host(&state.pool, &req.host_id)
        .await?
        .ok_or_else(|| WebApiError::NotFound(format!("host '{}' not found", req.host_id)))?;
    let scope = DataScopeFilter::load_for_user(&state.pool, &auth).await?;
    let folder_cgs = resolve_folder_contact_groups(&state.pool).await?;
    if !scope.allows_host(&host, &folder_cgs) {
        return Err(WebApiError::Forbidden(
            "host outside user scope".to_string(),
        ));
    }

    let dispatched = state
        .force_check_tx
        .as_ref()
        .is_some_and(|tx| tx.try_send(req.host_id.clone()).is_ok());

    insert_audit_log(
        &state.pool,
        &auth.username,
        "FORCE_CHECK",
        &req.host_id,
        Some(&serde_json::json!({ "dispatched": dispatched }).to_string()),
    )
    .await?;

    Ok(Json(serde_json::json!({
        "status": "queued",
        "host_id": req.host_id,
        "dispatched": dispatched,
    })))
}

/// `GET /api/v1/monitor/branches/failover`
pub async fn handle_branches_failover(
    auth: AuthUser,
    State(state): State<WebApiState>,
) -> Result<Json<Vec<BranchFailoverDto>>, WebApiError> {
    let scope = DataScopeFilter::load_for_user(&state.pool, &auth).await?;
    let branches = list_branches(&state.pool).await?;

    let allowed_branches: Option<HashSet<String>> = if matches!(scope, DataScopeFilter::All) {
        None
    } else {
        let hosts = list_hosts(&state.pool).await?;
        let folder_cgs = resolve_folder_contact_groups(&state.pool).await?;
        Some(
            hosts
                .iter()
                .filter(|h| scope.allows_host(h, &folder_cgs))
                .filter_map(|h| h.branch_id.clone())
                .collect(),
        )
    };

    let out = branches
        .into_iter()
        .filter(|b| {
            allowed_branches
                .as_ref()
                .is_none_or(|set| set.contains(&b.id))
        })
        .map(|b| {
            let live = state.state_engine.as_ref().and_then(|e| e.get_branch(&b.id));
            if let Some(lb) = live {
                let central_polling_active = lb.is_central_polling_active();
                BranchFailoverDto {
                    id: b.id,
                    name: lb.name,
                    polling_strategy: b.polling_strategy,
                    vpn_fallback_enabled: lb.vpn_fallback_enabled,
                    proxy_host_id: lb.proxy_host_id,
                    proxy_ttl_sec: i64::try_from(lb.proxy_ttl_sec).unwrap_or(b.proxy_ttl_sec),
                    recovery_confirm_count: i64::from(lb.recovery_confirm_count),
                    current_mode: branch_mode_str(lb.current_mode).to_string(),
                    consecutive_proxy_ok: i64::from(lb.consecutive_proxy_ok),
                    last_proxy_seen_utc: lb.last_proxy_seen_utc.map(|dt| dt.to_rfc3339()),
                    last_mode_change_utc: lb.last_mode_change_utc.map(|dt| dt.to_rfc3339()),
                    central_polling_active,
                }
            } else {
                let central_polling_active = match b.polling_strategy.as_str() {
                    "DIRECT_ONLY" => true,
                    "PROXY_ONLY" => false,
                    _ => matches!(
                        b.current_mode.as_str(),
                        "FALLBACK_DIRECT" | "RECOVERY_STABILIZING"
                    ),
                };
                BranchFailoverDto {
                    id: b.id,
                    name: b.name,
                    polling_strategy: b.polling_strategy,
                    vpn_fallback_enabled: b.vpn_fallback_enabled != 0,
                    proxy_host_id: b.proxy_host_id,
                    proxy_ttl_sec: b.proxy_ttl_sec,
                    recovery_confirm_count: b.recovery_confirm_count,
                    current_mode: b.current_mode,
                    consecutive_proxy_ok: b.consecutive_proxy_ok,
                    last_proxy_seen_utc: b.last_proxy_seen_utc,
                    last_mode_change_utc: b.last_mode_change_utc,
                    central_polling_active,
                }
            }
        })
        .collect();

    Ok(Json(out))
}

#[derive(Debug, Serialize)]
pub struct StateEventDto {
    pub id: i64,
    pub occurred_utc: String,
    pub host_id: String,
    pub service_name: Option<String>,
    pub prev_state: i64,
    pub new_state: i64,
    pub state_type: String,
    pub source: String,
    pub summary: String,
}

/// `GET /api/v1/monitor/events`
pub async fn handle_monitor_events(
    auth: AuthUser,
    Query(q): Query<EventsQuery>,
    State(state): State<WebApiState>,
) -> Result<Json<Vec<StateEventDto>>, WebApiError> {
    let scope = DataScopeFilter::load_for_user(&state.pool, &auth).await?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let host_filter = q
        .host_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let events = list_recent_state_events(&state.pool, host_filter, limit).await?;
    let allowed_hosts: Option<HashSet<String>> = if matches!(scope, DataScopeFilter::All) {
        None
    } else {
        let hosts = list_hosts(&state.pool).await?;
        let folder_cgs = resolve_folder_contact_groups(&state.pool).await?;
        Some(
            hosts
                .iter()
                .filter(|h| scope.allows_host(h, &folder_cgs))
                .map(|h| h.id.clone())
                .collect(),
        )
    };

    let out = events
        .into_iter()
        .filter(|ev| {
            allowed_hosts
                .as_ref()
                .is_none_or(|set| set.contains(&ev.host_id))
        })
        .map(|ev| StateEventDto {
            id: ev.id,
            occurred_utc: ev.occurred_utc,
            host_id: ev.host_id,
            service_name: ev.service_name,
            prev_state: ev.prev_state,
            new_state: ev.new_state,
            state_type: ev.state_type,
            source: ev.source,
            summary: ev.summary,
        })
        .collect();

    Ok(Json(out))
}
