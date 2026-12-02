//! Milestone 4 repositories: folder inheritance, scheduled downtimes, time-series queries,
//! WATO staging (`pending_changes`), audit logs, and management CRUD helpers.

use crate::StorageError;
use crate::repo::{FolderRecord, HostRecord, StateEventRecord};
use crate::repo_m3::{ContactGroupRecord, NotificationRuleRecord};
use serde::Serialize;
use sqlx::{FromRow, SqlitePool};
use std::collections::{HashMap, HashSet, VecDeque};

const MAX_FOLDER_DEPTH: usize = 32;

/// Effective attributes inherited down the folder hierarchy from `root` (`Main`).
#[derive(Debug, Clone, Serialize)]
pub struct EffectiveFolderAttrs {
    pub folder_id: String,
    pub path_names: Vec<String>,
    pub branch_id: Option<String>,
    pub parent_host_id: Option<String>,
    pub check_interval_sec: i64,
    pub contact_group_id: Option<String>,
    pub snmp_cred_id: Option<String>,
    pub tags: HashMap<String, String>,
}

/// Resolves inherited folder attributes (`branch_id`, `parent_host_id`, `check_interval`,
/// `contact_group`, `snmp_cred`, and merged `tags_json`) for every folder without looping on cycles.
pub fn resolve_effective_folders(
    folders: &[FolderRecord],
) -> HashMap<String, EffectiveFolderAttrs> {
    let by_id: HashMap<&str, &FolderRecord> =
        folders.iter().map(|f| (f.id.as_str(), f)).collect();
    let mut resolved = HashMap::with_capacity(folders.len());

    for folder in folders {
        let mut chain: Vec<&FolderRecord> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        let mut curr: Option<&FolderRecord> = Some(folder);

        for _ in 0..MAX_FOLDER_DEPTH {
            let Some(node) = curr else {
                break;
            };
            if !seen.insert(node.id.as_str()) {
                break;
            }
            chain.push(node);
            curr = node
                .parent_folder_id
                .as_deref()
                .and_then(|pid| by_id.get(pid).copied());
        }
        chain.reverse();

        let mut path_names = Vec::with_capacity(chain.len());
        let mut branch_id: Option<String> = None;
        let mut parent_host_id: Option<String> = None;
        let mut check_interval_sec: i64 = 60;
        let mut contact_group_id: Option<String> = None;
        let mut snmp_cred_id: Option<String> = None;
        let mut tags: HashMap<String, String> = HashMap::new();

        for node in chain {
            path_names.push(node.name.clone());
            if node.branch_id.is_some() {
                branch_id = node.branch_id.clone();
            }
            if node.default_parent_host_id.is_some() {
                parent_host_id = node.default_parent_host_id.clone();
            }
            if let Some(iv) = node.default_check_interval {
                check_interval_sec = iv.max(5);
            }
            if node.default_contact_group_id.is_some() {
                contact_group_id = node.default_contact_group_id.clone();
            }
            if node.default_snmp_cred_id.is_some() {
                snmp_cred_id = node.default_snmp_cred_id.clone();
            }
            if let Ok(parsed) = serde_json::from_str::<HashMap<String, String>>(&node.tags_json) {
                for (k, v) in parsed {
                    tags.insert(k, v);
                }
            }
        }

        resolved.insert(
            folder.id.clone(),
            EffectiveFolderAttrs {
                folder_id: folder.id.clone(),
                path_names,
                branch_id,
                parent_host_id,
                check_interval_sec,
                contact_group_id,
                snmp_cred_id,
                tags,
            },
        );
    }

    resolved
}

/// Merges folder-inherited tags with host-specific `tags_json` (host overrides folder).
pub fn merge_host_tags(
    folder_tags: &HashMap<String, String>,
    host_tags_json: &str,
) -> HashMap<String, String> {
    let mut merged = folder_tags.clone();
    if let Ok(parsed) = serde_json::from_str::<HashMap<String, String>>(host_tags_json) {
        for (k, v) in parsed {
            merged.insert(k, v);
        }
    }
    merged
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct DowntimeRecord {
    pub id: String,
    pub scope_type: String,
    pub target_id: String,
    pub service_name: Option<String>,
    pub start_utc: String,
    pub end_utc: String,
    pub comment: String,
    pub created_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct NewDowntime {
    pub id: String,
    pub scope_type: String,
    pub target_id: String,
    pub service_name: Option<String>,
    pub start_utc: String,
    pub end_utc: String,
    pub comment: String,
    pub created_by: String,
}

pub async fn insert_downtime(pool: &SqlitePool, d: &NewDowntime) -> Result<(), StorageError> {
    sqlx::query(
        r#"
        INSERT INTO scheduled_downtimes (
            id, scope_type, target_id, service_name, start_utc, end_utc, comment, created_by
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
        "#,
    )
    .bind(&d.id)
    .bind(&d.scope_type)
    .bind(&d.target_id)
    .bind(&d.service_name)
    .bind(&d.start_utc)
    .bind(&d.end_utc)
    .bind(&d.comment)
    .bind(&d.created_by)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn delete_downtime(pool: &SqlitePool, id: &str) -> Result<u64, StorageError> {
    let res = sqlx::query("DELETE FROM scheduled_downtimes WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

pub async fn list_downtimes(pool: &SqlitePool) -> Result<Vec<DowntimeRecord>, StorageError> {
    let rows = sqlx::query_as::<_, DowntimeRecord>(
        r#"
        SELECT id, scope_type, target_id, service_name, start_utc, end_utc,
               comment, created_by, created_at
        FROM scheduled_downtimes
        ORDER BY start_utc DESC
        "#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Computes active host-level and `(host_id, service_name)` downtimes at `now_utc`.
pub fn compute_active_downtimes(
    downtimes: &[DowntimeRecord],
    hosts: &[HostRecord],
    folders: &[FolderRecord],
    now_utc: &str,
) -> (HashSet<String>, HashSet<(String, String)>) {
    let mut children_by_parent: HashMap<&str, Vec<&str>> = HashMap::new();
    for f in folders {
        if let Some(ref pid) = f.parent_folder_id {
            children_by_parent
                .entry(pid.as_str())
                .or_default()
                .push(f.id.as_str());
        }
    }

    let mut hosts_in_dt = HashSet::new();
    let mut svcs_in_dt = HashSet::new();

    for dt in downtimes {
        if dt.start_utc.as_str() > now_utc || now_utc > dt.end_utc.as_str() {
            continue;
        }
        match dt.scope_type.as_str() {
            "host" => {
                hosts_in_dt.insert(dt.target_id.clone());
            }
            "service" => {
                if let Some(ref svc) = dt.service_name {
                    svcs_in_dt.insert((dt.target_id.clone(), svc.clone()));
                }
            }
            "branch" => {
                for h in hosts {
                    if h.branch_id.as_deref() == Some(dt.target_id.as_str()) {
                        hosts_in_dt.insert(h.id.clone());
                    }
                }
            }
            "folder" => {
                let mut folder_set = HashSet::new();
                let mut queue = VecDeque::new();
                if folder_set.insert(dt.target_id.as_str()) {
                    queue.push_back(dt.target_id.as_str());
                }
                while let Some(curr) = queue.pop_front() {
                    if let Some(kids) = children_by_parent.get(curr) {
                        for k in kids {
                            if folder_set.insert(*k) {
                                queue.push_back(*k);
                            }
                        }
                    }
                }
                for h in hosts {
                    if folder_set.contains(h.folder_id.as_str()) {
                        hosts_in_dt.insert(h.id.clone());
                    }
                }
            }
            _ => {}
        }
    }

    (hosts_in_dt, svcs_in_dt)
}

#[derive(Debug, Clone, Serialize)]
pub struct TimeSeriesPoint {
    pub ts: i64,
    pub val: f64,
    pub min: f64,
    pub max: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimeSeriesResult {
    pub resolution: &'static str,
    pub points: Vec<TimeSeriesPoint>,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub avg: Option<f64>,
    pub last: Option<f64>,
    pub unit: Option<String>,
}

/// Queries time-series points, automatically choosing `metrics_raw` (<= 7d) or `metrics_hourly` (> 7d).
pub async fn query_timeseries(
    pool: &SqlitePool,
    host_id: &str,
    service_name: &str,
    metric_key: &str,
    from_epoch: i64,
    to_epoch: i64,
) -> Result<TimeSeriesResult, StorageError> {
    let span = to_epoch.saturating_sub(from_epoch);
    let use_raw = span <= 7 * 86_400;

    let mut points = Vec::new();
    let mut unit: Option<String> = None;

    if use_raw {
        let rows: Vec<(i64, f64, Option<String>)> = sqlx::query_as(
            r#"
            SELECT ts_epoch, value, unit
            FROM metrics_raw
            WHERE host_id = ?1 AND service_name = ?2 AND metric_key = ?3
              AND ts_epoch >= ?4 AND ts_epoch <= ?5
            ORDER BY ts_epoch ASC
            LIMIT 5000
            "#,
        )
        .bind(host_id)
        .bind(service_name)
        .bind(metric_key)
        .bind(from_epoch)
        .bind(to_epoch)
        .fetch_all(pool)
        .await?;

        for (ts, val, u) in rows {
            if unit.is_none() {
                unit = u;
            }
            points.push(TimeSeriesPoint {
                ts,
                val,
                min: val,
                max: val,
            });
        }
    } else {
        let rows: Vec<(i64, f64, f64, f64, Option<String>)> = sqlx::query_as(
            r#"
            SELECT hour_epoch, min_val, max_val, avg_val, unit
            FROM metrics_hourly
            WHERE host_id = ?1 AND service_name = ?2 AND metric_key = ?3
              AND hour_epoch >= ?4 AND hour_epoch <= ?5
            ORDER BY hour_epoch ASC
            LIMIT 5000
            "#,
        )
        .bind(host_id)
        .bind(service_name)
        .bind(metric_key)
        .bind(from_epoch - from_epoch.rem_euclid(3600))
        .bind(to_epoch)
        .fetch_all(pool)
        .await?;

        for (ts, min_v, max_v, avg_v, u) in rows {
            if unit.is_none() {
                unit = u;
            }
            points.push(TimeSeriesPoint {
                ts,
                val: avg_v,
                min: min_v,
                max: max_v,
            });
        }
    }

    let (min_all, max_all, avg_all, last_val) = if points.is_empty() {
        (None, None, None, None)
    } else {
        let mut mn = f64::INFINITY;
        let mut mx = f64::NEG_INFINITY;
        let mut sum = 0.0;
        for p in &points {
            if p.min < mn {
                mn = p.min;
            }
            if p.max > mx {
                mx = p.max;
            }
            sum += p.val;
        }
        let avg = sum / (points.len() as f64);
        let last = points.last().map(|p| p.val);
        (Some(mn), Some(mx), Some(avg), last)
    };

    Ok(TimeSeriesResult {
        resolution: if use_raw { "raw" } else { "hourly" },
        points,
        min: min_all,
        max: max_all,
        avg: avg_all,
        last: last_val,
        unit,
    })
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct PendingChangeRecord {
    pub id: i64,
    pub actor: String,
    pub entity_type: String,
    pub entity_id: String,
    pub action: String,
    pub summary: String,
    pub diff_json: Option<String>,
    pub is_activated: i64,
    pub created_at: String,
    pub activated_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewPendingChange {
    pub actor: String,
    pub entity_type: String,
    pub entity_id: String,
    pub action: String,
    pub summary: String,
    pub diff_json: Option<String>,
}

pub async fn insert_pending_change(
    pool: &SqlitePool,
    c: &NewPendingChange,
) -> Result<i64, StorageError> {
    let res = sqlx::query(
        r#"
        INSERT INTO pending_changes (actor, entity_type, entity_id, action, summary, diff_json)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6)
        "#,
    )
    .bind(&c.actor)
    .bind(&c.entity_type)
    .bind(&c.entity_id)
    .bind(&c.action)
    .bind(&c.summary)
    .bind(&c.diff_json)
    .execute(pool)
    .await?;
    Ok(res.last_insert_rowid())
}

pub async fn list_pending_changes(
    pool: &SqlitePool,
) -> Result<Vec<PendingChangeRecord>, StorageError> {
    let rows = sqlx::query_as::<_, PendingChangeRecord>(
        r#"
        SELECT id, actor, entity_type, entity_id, action, summary, diff_json,
               is_activated, created_at, activated_at
        FROM pending_changes
        WHERE is_activated = 0
        ORDER BY id ASC
        "#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn count_pending_changes(pool: &SqlitePool) -> Result<i64, StorageError> {
    let (cnt,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM pending_changes WHERE is_activated = 0")
            .fetch_one(pool)
            .await?;
    Ok(cnt)
}

/// Atomically marks pending changes `<= max_id` as activated and logs the activation in `audit_log`.
pub async fn activate_pending_changes_up_to(
    pool: &SqlitePool,
    max_id: i64,
    actor: &str,
    now_utc: &str,
) -> Result<u64, StorageError> {
    let mut tx = pool.begin().await?;
    let res = sqlx::query(
        r#"
        UPDATE pending_changes
        SET is_activated = 1, activated_at = ?1
        WHERE is_activated = 0 AND id <= ?2
        "#,
    )
    .bind(now_utc)
    .bind(max_id)
    .execute(&mut *tx)
    .await?;

    let count = res.rows_affected();
    let detail = serde_json::json!({ "activated_count": count, "up_to_id": max_id }).to_string();
    sqlx::query(
        r#"
        INSERT INTO audit_log (occurred_utc, actor, action, target, detail_json)
        VALUES (?1, ?2, 'ACTIVATE_CHANGES', 'workspace', ?3)
        "#,
    )
    .bind(now_utc)
    .bind(actor)
    .bind(detail)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(count)
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct AuditLogRecord {
    pub id: i64,
    pub occurred_utc: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail_json: Option<String>,
}

pub async fn insert_audit_log(
    pool: &SqlitePool,
    actor: &str,
    action: &str,
    target: &str,
    detail_json: Option<&str>,
) -> Result<(), StorageError> {
    sqlx::query(
        "INSERT INTO audit_log (actor, action, target, detail_json) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(actor)
    .bind(action)
    .bind(target)
    .bind(detail_json)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn list_audit_logs(
    pool: &SqlitePool,
    limit: i64,
) -> Result<Vec<AuditLogRecord>, StorageError> {
    let rows = sqlx::query_as::<_, AuditLogRecord>(
        r#"
        SELECT id, occurred_utc, actor, action, target, detail_json
        FROM audit_log
        ORDER BY id DESC
        LIMIT ?1
        "#,
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn delete_folder(pool: &SqlitePool, id: &str) -> Result<u64, StorageError> {
    if id == "root" {
        return Ok(0);
    }
    let res = sqlx::query("DELETE FROM folders WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

pub async fn delete_branch(pool: &SqlitePool, id: &str) -> Result<u64, StorageError> {
    let res = sqlx::query("DELETE FROM branches WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

pub async fn list_all_notification_rules(
    pool: &SqlitePool,
) -> Result<Vec<NotificationRuleRecord>, StorageError> {
    let rows = sqlx::query_as::<_, NotificationRuleRecord>(
        r#"
        SELECT id, priority, name, is_enabled, match_json, timeperiod_id,
               channel_id, contact_group_id, escalate_after_min, bulk_window_sec
        FROM notification_rules
        ORDER BY priority ASC, id ASC
        "#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn delete_notification_rule(pool: &SqlitePool, id: &str) -> Result<u64, StorageError> {
    let res = sqlx::query("DELETE FROM notification_rules WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

pub async fn list_contact_groups(
    pool: &SqlitePool,
) -> Result<Vec<ContactGroupRecord>, StorageError> {
    let rows = sqlx::query_as::<_, ContactGroupRecord>(
        "SELECT id, name, description FROM contact_groups ORDER BY name ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn list_contact_group_member_ids(
    pool: &SqlitePool,
    group_id: &str,
) -> Result<Vec<String>, StorageError> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT user_id FROM contact_group_members WHERE group_id = ?1")
            .bind(group_id)
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

pub async fn set_contact_group_members(
    pool: &SqlitePool,
    group_id: &str,
    user_ids: &[String],
) -> Result<(), StorageError> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM contact_group_members WHERE group_id = ?1")
        .bind(group_id)
        .execute(&mut *tx)
        .await?;
    for uid in user_ids {
        sqlx::query("INSERT INTO contact_group_members (group_id, user_id) VALUES (?1, ?2)")
            .bind(group_id)
            .bind(uid)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct ApiTokenSummary {
    pub id: String,
    pub name: String,
    pub scope: String,
    pub branch_id: Option<String>,
    pub bound_host_id: Option<String>,
    pub is_active: i64,
    pub last_used_utc: Option<String>,
    pub created_at: String,
}

/// Lists API token metadata without exposing `token_hash`.
pub async fn list_api_tokens_masked(
    pool: &SqlitePool,
) -> Result<Vec<ApiTokenSummary>, StorageError> {
    let rows = sqlx::query_as::<_, ApiTokenSummary>(
        r#"
        SELECT id, name, scope, branch_id, bound_host_id, is_active, last_used_utc, created_at
        FROM api_tokens
        ORDER BY created_at DESC
        "#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn delete_api_token(pool: &SqlitePool, id: &str) -> Result<u64, StorageError> {
    let res = sqlx::query("DELETE FROM api_tokens WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

pub async fn list_recent_state_events(
    pool: &SqlitePool,
    host_filter: Option<&str>,
    limit: i64,
) -> Result<Vec<StateEventRecord>, StorageError> {
    if let Some(hid) = host_filter {
        let rows = sqlx::query_as::<_, StateEventRecord>(
            r#"
            SELECT id, occurred_utc, host_id, service_name, prev_state,
                   new_state, state_type, source, summary
            FROM state_events
            WHERE host_id = ?1
            ORDER BY id DESC
            LIMIT ?2
            "#,
        )
        .bind(hid)
        .bind(limit)
        .fetch_all(pool)
        .await?;
        Ok(rows)
    } else {
        let rows = sqlx::query_as::<_, StateEventRecord>(
            r#"
            SELECT id, occurred_utc, host_id, service_name, prev_state,
                   new_state, state_type, source, summary
            FROM state_events
            ORDER BY id DESC
            LIMIT ?1
            "#,
        )
        .bind(limit)
        .fetch_all(pool)
        .await?;
        Ok(rows)
    }
}
