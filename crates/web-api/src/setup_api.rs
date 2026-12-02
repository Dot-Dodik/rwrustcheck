//! Checkmk WATO-equivalent Setup REST API endpoints:
//! Folders (+ inheritance), Hosts, Branches, SNMP YAML Template Editor (syntax + schema validated),
//! Notification Rules, Contact Groups, Timeperiods, Users (SuperAdmin), API Tokens,
//! Pending Changes, Atomic `Activate Changes` hot-reload, and Audit Logs.

use crate::WebApiError;
use crate::auth::{Role, hash_password};
use crate::rbac::{AuthUser, DataScopeFilter, WebApiState};
use crate::sse::emit_sse;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::Utc;
use poller_snmp::template::parse_template_yaml;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use state_engine::ReconcileStats;
use std::fmt::Write as _;
use storage::repo::{
    BranchRecord, FolderRecord, NewBranch, NewFolder, UpsertHost, delete_host, get_host,
    insert_api_token, list_branches, list_folders, upsert_branch, upsert_folder, upsert_host,
};
use storage::repo_m3::{
    NotificationRuleRecord, TimeperiodRecord, UpsertNotificationRule, UpsertUser, get_user_by_id,
    list_timeperiods, list_users, set_user_folder_scopes, upsert_contact_group,
    upsert_notification_rule, upsert_timeperiod, upsert_user,
};
use storage::repo_m4::{
    ApiTokenSummary, AuditLogRecord, EffectiveFolderAttrs, NewPendingChange, PendingChangeRecord,
    activate_pending_changes_up_to, delete_api_token, delete_branch, delete_folder,
    delete_notification_rule, list_all_notification_rules, list_api_tokens_masked, list_audit_logs,
    list_contact_group_member_ids, list_contact_groups, list_pending_changes,
    insert_pending_change, resolve_effective_folders, set_contact_group_members,
};

#[derive(Debug, Serialize)]
pub struct FolderSetupDto {
    pub id: String,
    pub parent_folder_id: Option<String>,
    pub name: String,
    pub branch_id: Option<String>,
    pub default_parent_host_id: Option<String>,
    pub default_check_interval: Option<i64>,
    pub default_contact_group_id: Option<String>,
    pub default_snmp_cred_id: Option<String>,
    pub tags_json: String,
    pub effective: EffectiveFolderAttrs,
}

#[derive(Debug, Deserialize)]
pub struct UpsertFolderRequest {
    pub id: String,
    pub parent_folder_id: Option<String>,
    pub name: String,
    pub branch_id: Option<String>,
    pub default_parent_host_id: Option<String>,
    pub default_check_interval: Option<i64>,
    pub default_contact_group_id: Option<String>,
    pub default_snmp_cred_id: Option<String>,
    pub tags_json: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpsertHostRequest {
    pub id: Option<String>,
    pub display_name: String,
    pub folder_id: String,
    pub branch_id: Option<String>,
    pub parent_host_id: Option<String>,
    pub host_type: String,
    pub ip_address: Option<String>,
    pub os_or_vendor: Option<String>,
    pub snmp_template: Option<String>,
    pub credential_id: Option<String>,
    pub check_interval_sec: Option<i64>,
    pub ttl_sec: Option<i64>,
    pub max_check_attempts: Option<i64>,
    pub tags_json: Option<String>,
    pub is_enabled: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct BranchSetupDto {
    pub id: String,
    pub name: String,
    pub polling_strategy: String,
    pub vpn_fallback_enabled: bool,
    pub proxy_host_id: Option<String>,
    pub proxy_ttl_sec: i64,
    pub recovery_confirm_count: i64,
    pub current_mode: String,
}

#[derive(Debug, Deserialize)]
pub struct UpsertBranchRequest {
    pub id: String,
    pub name: String,
    pub polling_strategy: String,
    pub vpn_fallback_enabled: bool,
    pub proxy_host_id: Option<String>,
    pub proxy_ttl_sec: Option<i64>,
    pub recovery_confirm_count: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct SnmpTemplateDto {
    pub id: String,
    pub filename: String,
    pub name: String,
    pub vendor: String,
    pub checks_count: usize,
    pub yaml: String,
}

#[derive(Debug, Deserialize)]
pub struct YamlPayloadRequest {
    pub yaml: String,
}

#[derive(Debug, Serialize)]
pub struct YamlValidateResponse {
    pub valid: bool,
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub checks_count: usize,
}

#[derive(Debug, Deserialize)]
pub struct UpsertNotificationRuleRequest {
    pub id: String,
    pub priority: i64,
    pub name: String,
    pub is_enabled: Option<bool>,
    pub match_json: String,
    pub timeperiod_id: String,
    pub channel_id: String,
    pub contact_group_id: String,
    pub escalate_after_min: Option<i64>,
    pub bulk_window_sec: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct ContactGroupDto {
    pub id: String,
    pub name: String,
    pub description: String,
    pub member_user_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpsertContactGroupRequest {
    pub id: String,
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub member_user_ids: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct TimeperiodDto {
    pub id: String,
    pub name: String,
    pub rules_json: String,
}

#[derive(Debug, Deserialize)]
pub struct UpsertTimeperiodRequest {
    pub id: String,
    pub name: String,
    pub rules_json: String,
}

#[derive(Debug, Serialize)]
pub struct UserSummaryDto {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: String,
    pub is_active: bool,
    pub email: Option<String>,
    pub telegram_chat_id: Option<String>,
    pub whatsapp_target: Option<String>,
    pub personal_timeperiod: String,
    pub notify_telegram: bool,
    pub notify_whatsapp: bool,
    pub notify_email: bool,
}

#[derive(Debug, Deserialize)]
pub struct UpsertUserRequest {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub password: Option<String>,
    pub role: String,
    pub is_active: Option<bool>,
    pub email: Option<String>,
    pub telegram_chat_id: Option<String>,
    pub whatsapp_target: Option<String>,
    pub personal_timeperiod: Option<String>,
    pub notify_telegram: Option<bool>,
    pub notify_whatsapp: Option<bool>,
    pub notify_email: Option<bool>,
    pub folder_scopes: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub struct CreateTokenRequest {
    pub name: String,
    pub scope: String,
    pub branch_id: Option<String>,
    pub bound_host_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CreateTokenResponse {
    pub id: String,
    pub name: String,
    pub scope: String,
    pub branch_id: Option<String>,
    pub bound_host_id: Option<String>,
    pub raw_token: String,
}

#[derive(Debug, Serialize)]
pub struct PendingChangesResponse {
    pub count: usize,
    pub items: Vec<PendingChangeRecord>,
}

#[derive(Debug, Serialize)]
pub struct ReconcileSummaryDto {
    pub hosts_synced: usize,
    pub hosts_removed: usize,
    pub branches_synced: usize,
    pub branches_removed: usize,
}

#[derive(Debug, Serialize)]
pub struct ActivateChangesResponse {
    pub activated_count: u64,
    pub reload_generation: u64,
    pub reconcile: ReconcileSummaryDto,
}

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    pub limit: Option<i64>,
}

async fn stage_change(
    state: &WebApiState,
    actor: &str,
    entity_type: &str,
    entity_id: &str,
    action: &str,
    summary: &str,
    diff_json: Option<String>,
) -> Result<(), WebApiError> {
    let id = insert_pending_change(
        &state.pool,
        &NewPendingChange {
            actor: actor.to_string(),
            entity_type: entity_type.to_string(),
            entity_id: entity_id.to_string(),
            action: action.to_string(),
            summary: summary.to_string(),
            diff_json,
        },
    )
    .await?;

    emit_sse(
        &state.sse_tx,
        "pending_changed",
        serde_json::json!({ "pending_id": id, "entity_type": entity_type, "entity_id": entity_id }),
    );
    Ok(())
}

fn validate_json_string(raw: &str, field: &str) -> Result<String, WebApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("{}".to_string());
    }
    serde_json::from_str::<serde_json::Value>(trimmed)
        .map_err(|e| WebApiError::BadRequest(format!("invalid JSON in '{field}': {e}")))?;
    Ok(trimmed.to_string())
}

fn generate_prefixed_hex(prefix: &str, num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    let mut out = String::with_capacity(prefix.len() + num_bytes * 2);
    out.push_str(prefix);
    for b in buf {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// `GET /api/v1/setup/folders`
pub async fn handle_list_folders(
    auth: AuthUser,
    State(state): State<WebApiState>,
) -> Result<Json<Vec<FolderSetupDto>>, WebApiError> {
    if !auth.role.can_edit_scoped_hosts() {
        return Err(WebApiError::Forbidden(
            "role cannot access setup folders".to_string(),
        ));
    }
    let folders: Vec<FolderRecord> = list_folders(&state.pool).await?;
    let eff_map = resolve_effective_folders(&folders);
    let scope = DataScopeFilter::load_for_user(&state.pool, &auth).await?;

    let mut out = Vec::new();
    for f in folders {
        if let DataScopeFilter::Folders(ref allowed) = scope
            && !allowed.contains(&f.id)
        {
            continue;
        }
        let eff = eff_map.get(&f.id).cloned().unwrap_or(EffectiveFolderAttrs {
            folder_id: f.id.clone(),
            path_names: vec![f.name.clone()],
            branch_id: f.branch_id.clone(),
            parent_host_id: f.default_parent_host_id.clone(),
            check_interval_sec: f.default_check_interval.unwrap_or(60),
            contact_group_id: f.default_contact_group_id.clone(),
            snmp_cred_id: f.default_snmp_cred_id.clone(),
            tags: std::collections::HashMap::new(),
        });
        out.push(FolderSetupDto {
            id: f.id,
            parent_folder_id: f.parent_folder_id,
            name: f.name,
            branch_id: f.branch_id,
            default_parent_host_id: f.default_parent_host_id,
            default_check_interval: f.default_check_interval,
            default_contact_group_id: f.default_contact_group_id,
            default_snmp_cred_id: f.default_snmp_cred_id,
            tags_json: f.tags_json,
            effective: eff,
        });
    }
    out.sort_by(|a, b| a.effective.path_names.cmp(&b.effective.path_names));
    Ok(Json(out))
}

/// `POST /api/v1/setup/folders`
pub async fn handle_upsert_folder(
    auth: AuthUser,
    State(state): State<WebApiState>,
    Json(req): Json<UpsertFolderRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can modify folders".to_string(),
        ));
    }
    if req.id.trim().is_empty() || req.name.trim().is_empty() {
        return Err(WebApiError::BadRequest(
            "folder id and name are required".to_string(),
        ));
    }
    let tags_json = validate_json_string(req.tags_json.as_deref().unwrap_or("{}"), "tags_json")?;
    let parent_folder_id = req
        .parent_folder_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if parent_folder_id.as_deref() == Some(req.id.trim()) {
        return Err(WebApiError::BadRequest(
            "folder cannot be its own parent".to_string(),
        ));
    }

    upsert_folder(
        &state.pool,
        &NewFolder {
            id: req.id.trim().to_string(),
            parent_folder_id,
            name: req.name.trim().to_string(),
            branch_id: req.branch_id.filter(|s| !s.trim().is_empty()),
            default_parent_host_id: req.default_parent_host_id.filter(|s| !s.trim().is_empty()),
            default_check_interval: req.default_check_interval,
            default_contact_group_id: req
                .default_contact_group_id
                .filter(|s| !s.trim().is_empty()),
            default_snmp_cred_id: req.default_snmp_cred_id.filter(|s| !s.trim().is_empty()),
            tags_json,
        },
    )
    .await?;

    stage_change(
        &state,
        &auth.username,
        "folder",
        req.id.trim(),
        "UPSERT",
        &format!("Folder '{}' saved", req.name.trim()),
        None,
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "status": "staged", "id": req.id.trim() })),
    ))
}

/// `DELETE /api/v1/setup/folders/:id`
pub async fn handle_delete_folder(
    auth: AuthUser,
    Path(id): Path<String>,
    State(state): State<WebApiState>,
) -> Result<StatusCode, WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can delete folders".to_string(),
        ));
    }
    if id == "root" {
        return Err(WebApiError::BadRequest(
            "root folder cannot be deleted".to_string(),
        ));
    }
    let deleted = delete_folder(&state.pool, &id).await?;
    if deleted == 0 {
        return Err(WebApiError::NotFound("folder not found".to_string()));
    }
    stage_change(
        &state,
        &auth.username,
        "folder",
        &id,
        "DELETE",
        &format!("Folder '{id}' deleted"),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn validate_host_type(ht: &str) -> Result<(), WebApiError> {
    if matches!(
        ht,
        "cmk_agent_pull"
            | "push_agent"
            | "snmp_device"
            | "unifi_ap"
            | "icmp_only"
            | "satellite_proxy"
    ) {
        Ok(())
    } else {
        Err(WebApiError::BadRequest(format!(
            "unsupported host_type '{ht}'"
        )))
    }
}

/// `POST /api/v1/setup/hosts`
pub async fn handle_create_host(
    auth: AuthUser,
    State(state): State<WebApiState>,
    Json(req): Json<UpsertHostRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), WebApiError> {
    let host_id = req
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| WebApiError::BadRequest("host id is required".to_string()))?
        .to_string();
    upsert_host_inner(&auth, &state, host_id, req, false).await
}

/// `PUT /api/v1/setup/hosts/:id`
pub async fn handle_update_host(
    auth: AuthUser,
    Path(id): Path<String>,
    State(state): State<WebApiState>,
    Json(req): Json<UpsertHostRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), WebApiError> {
    upsert_host_inner(&auth, &state, id, req, true).await
}

async fn upsert_host_inner(
    auth: &AuthUser,
    state: &WebApiState,
    host_id: String,
    req: UpsertHostRequest,
    require_existing: bool,
) -> Result<(StatusCode, Json<serde_json::Value>), WebApiError> {
    if !auth.role.can_edit_scoped_hosts() {
        return Err(WebApiError::Forbidden(
            "role cannot modify hosts".to_string(),
        ));
    }
    if req.display_name.trim().is_empty() || req.folder_id.trim().is_empty() {
        return Err(WebApiError::BadRequest(
            "display_name and folder_id are required".to_string(),
        ));
    }
    validate_host_type(req.host_type.trim())?;
    let tags_json = validate_json_string(req.tags_json.as_deref().unwrap_or("{}"), "tags_json")?;

    let scope = DataScopeFilter::load_for_user(&state.pool, auth).await?;
    if let DataScopeFilter::Folders(ref allowed) = scope
        && !allowed.contains(req.folder_id.trim())
    {
        return Err(WebApiError::Forbidden(
            "target folder outside BranchAdmin scope".to_string(),
        ));
    }

    if require_existing {
        let existing = get_host(&state.pool, &host_id)
            .await?
            .ok_or_else(|| WebApiError::NotFound(format!("host '{host_id}' not found")))?;
        if let DataScopeFilter::Folders(ref allowed) = scope
            && !allowed.contains(&existing.folder_id)
        {
            return Err(WebApiError::Forbidden(
                "existing host outside BranchAdmin scope".to_string(),
            ));
        }
    }

    let payload = UpsertHost {
        id: host_id.clone(),
        display_name: req.display_name.trim().to_string(),
        folder_id: req.folder_id.trim().to_string(),
        branch_id: req.branch_id.filter(|s| !s.trim().is_empty()),
        parent_host_id: req.parent_host_id.filter(|s| !s.trim().is_empty()),
        host_type: req.host_type.trim().to_string(),
        ip_address: req.ip_address.filter(|s| !s.trim().is_empty()),
        os_or_vendor: req.os_or_vendor.filter(|s| !s.trim().is_empty()),
        snmp_template: req.snmp_template.filter(|s| !s.trim().is_empty()),
        credential_id: req.credential_id.filter(|s| !s.trim().is_empty()),
        check_interval_sec: req.check_interval_sec.unwrap_or(60).max(5),
        ttl_sec: req.ttl_sec.unwrap_or(180).max(15),
        max_check_attempts: req.max_check_attempts.unwrap_or(3).clamp(1, 20),
        tags_json,
        is_enabled: req.is_enabled.unwrap_or(true),
    };
    upsert_host(&state.pool, &payload).await?;

    stage_change(
        state,
        &auth.username,
        "host",
        &host_id,
        "UPSERT",
        &format!("Host '{}' ({}) staged", payload.display_name, host_id),
        Some(
            serde_json::json!({
                "folder_id": payload.folder_id,
                "branch_id": payload.branch_id,
                "host_type": payload.host_type,
                "snmp_template": payload.snmp_template,
            })
            .to_string(),
        ),
    )
    .await?;

    Ok((
        if require_existing {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        },
        Json(serde_json::json!({ "status": "staged", "id": host_id })),
    ))
}

/// `DELETE /api/v1/setup/hosts/:id`
pub async fn handle_delete_host(
    auth: AuthUser,
    Path(id): Path<String>,
    State(state): State<WebApiState>,
) -> Result<StatusCode, WebApiError> {
    if !auth.role.can_edit_scoped_hosts() {
        return Err(WebApiError::Forbidden(
            "role cannot delete hosts".to_string(),
        ));
    }
    let existing = get_host(&state.pool, &id)
        .await?
        .ok_or_else(|| WebApiError::NotFound(format!("host '{id}' not found")))?;

    let scope = DataScopeFilter::load_for_user(&state.pool, &auth).await?;
    if let DataScopeFilter::Folders(ref allowed) = scope
        && !allowed.contains(&existing.folder_id)
    {
        return Err(WebApiError::Forbidden(
            "host outside BranchAdmin scope".to_string(),
        ));
    }

    delete_host(&state.pool, &id).await?;
    stage_change(
        &state,
        &auth.username,
        "host",
        &id,
        "DELETE",
        &format!("Host '{id}' removed"),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/setup/branches`
pub async fn handle_list_branches_setup(
    auth: AuthUser,
    State(state): State<WebApiState>,
) -> Result<Json<Vec<BranchSetupDto>>, WebApiError> {
    if !auth.role.can_edit_scoped_hosts() {
        return Err(WebApiError::Forbidden(
            "role cannot access branch setup".to_string(),
        ));
    }
    let rows: Vec<BranchRecord> = list_branches(&state.pool).await?;
    Ok(Json(
        rows.into_iter()
            .map(|b| BranchSetupDto {
                id: b.id,
                name: b.name,
                polling_strategy: b.polling_strategy,
                vpn_fallback_enabled: b.vpn_fallback_enabled != 0,
                proxy_host_id: b.proxy_host_id,
                proxy_ttl_sec: b.proxy_ttl_sec,
                recovery_confirm_count: b.recovery_confirm_count,
                current_mode: b.current_mode,
            })
            .collect(),
    ))
}

/// `POST /api/v1/setup/branches`
pub async fn handle_upsert_branch(
    auth: AuthUser,
    State(state): State<WebApiState>,
    Json(req): Json<UpsertBranchRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can modify branches".to_string(),
        ));
    }
    if req.id.trim().is_empty() || req.name.trim().is_empty() {
        return Err(WebApiError::BadRequest(
            "branch id and name are required".to_string(),
        ));
    }
    if !matches!(
        req.polling_strategy.as_str(),
        "HYBRID_PROXY_FIRST" | "PROXY_ONLY" | "DIRECT_ONLY"
    ) {
        return Err(WebApiError::BadRequest(
            "invalid polling_strategy".to_string(),
        ));
    }

    upsert_branch(
        &state.pool,
        &NewBranch {
            id: req.id.trim().to_string(),
            name: req.name.trim().to_string(),
            polling_strategy: req.polling_strategy.clone(),
            vpn_fallback_enabled: req.vpn_fallback_enabled,
            proxy_host_id: req.proxy_host_id.filter(|s| !s.trim().is_empty()),
            proxy_ttl_sec: req.proxy_ttl_sec.unwrap_or(90).max(15),
            recovery_confirm_count: req.recovery_confirm_count.unwrap_or(2).max(1),
        },
    )
    .await?;

    stage_change(
        &state,
        &auth.username,
        "branch",
        req.id.trim(),
        "UPSERT",
        &format!("Branch '{}' ({}) staged", req.name.trim(), req.polling_strategy),
        None,
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "status": "staged", "id": req.id.trim() })),
    ))
}

/// `DELETE /api/v1/setup/branches/:id`
pub async fn handle_delete_branch(
    auth: AuthUser,
    Path(id): Path<String>,
    State(state): State<WebApiState>,
) -> Result<StatusCode, WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can delete branches".to_string(),
        ));
    }
    let deleted = delete_branch(&state.pool, &id).await?;
    if deleted == 0 {
        return Err(WebApiError::NotFound("branch not found".to_string()));
    }
    stage_change(
        &state,
        &auth.username,
        "branch",
        &id,
        "DELETE",
        &format!("Branch '{id}' deleted"),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn sanitize_template_id(raw: &str) -> Result<String, WebApiError> {
    let trimmed = raw
        .trim()
        .strip_suffix(".yaml")
        .or_else(|| raw.trim().strip_suffix(".yml"))
        .unwrap_or(raw.trim());
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(WebApiError::BadRequest(
            "template id must be 1..64 ASCII alphanumeric, '-', or '_' characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// `GET /api/v1/setup/snmp-templates`
pub async fn handle_list_snmp_templates(
    auth: AuthUser,
    State(state): State<WebApiState>,
) -> Result<Json<Vec<SnmpTemplateDto>>, WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can inspect SNMP templates".to_string(),
        ));
    }
    let dir = state.templates_dir.clone();
    let templates = tokio::task::spawn_blocking(move || -> Result<Vec<SnmpTemplateDto>, WebApiError> {
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let entries = std::fs::read_dir(&dir)
            .map_err(|e| WebApiError::Internal(format!("failed to read templates dir: {e}")))?;
        for entry_res in entries {
            let entry = entry_res
                .map_err(|e| WebApiError::Internal(format!("dir entry error: {e}")))?;
            let path = entry.path();
            let is_yaml = path.extension().and_then(|s| s.to_str()).is_some_and(|ext| {
                ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml")
            });
            if !is_yaml {
                continue;
            }
            let filename = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string();
            let yaml = std::fs::read_to_string(&path)
                .map_err(|e| WebApiError::Internal(format!("failed to read {filename}: {e}")))?;
            let (id, name, vendor, checks_count) = match parse_template_yaml(&yaml) {
                Ok(parsed) => (parsed.id, parsed.name, parsed.vendor, parsed.checks.len()),
                Err(_) => {
                    let stem = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("invalid")
                        .to_string();
                    (stem.clone(), stem, "unknown".to_string(), 0)
                }
            };
            out.push(SnmpTemplateDto {
                id,
                filename,
                name,
                vendor,
                checks_count,
                yaml,
            });
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    })
    .await
    .map_err(|e| WebApiError::Internal(e.to_string()))??;

    Ok(Json(templates))
}

/// `POST /api/v1/setup/snmp-templates/validate`
pub async fn handle_validate_snmp_template(
    auth: AuthUser,
    Json(req): Json<YamlPayloadRequest>,
) -> Result<Json<YamlValidateResponse>, WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can validate SNMP templates".to_string(),
        ));
    }
    let parsed = parse_template_yaml(&req.yaml)
        .map_err(|e| WebApiError::BadRequest(format!("invalid SNMP template YAML: {e}")))?;
    Ok(Json(YamlValidateResponse {
        valid: true,
        id: parsed.id,
        name: parsed.name,
        vendor: parsed.vendor,
        checks_count: parsed.checks.len(),
    }))
}

/// `PUT /api/v1/setup/snmp-templates/:id`
pub async fn handle_save_snmp_template(
    auth: AuthUser,
    Path(id): Path<String>,
    State(state): State<WebApiState>,
    Json(req): Json<YamlPayloadRequest>,
) -> Result<Json<YamlValidateResponse>, WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can modify SNMP templates".to_string(),
        ));
    }
    let safe_id = sanitize_template_id(&id)?;
    let parsed = parse_template_yaml(&req.yaml)
        .map_err(|e| WebApiError::BadRequest(format!("invalid SNMP template YAML: {e}")))?;

    let dir = state.templates_dir.clone();
    let yaml_content = req.yaml.clone();
    let target_name = format!("{safe_id}.yaml");
    tokio::task::spawn_blocking(move || -> Result<(), WebApiError> {
        std::fs::create_dir_all(&dir)
            .map_err(|e| WebApiError::Internal(format!("failed to create templates dir: {e}")))?;
        let final_path = dir.join(&target_name);
        let tmp_path = dir.join(format!(".{target_name}.tmp"));
        std::fs::write(&tmp_path, yaml_content.as_bytes())
            .map_err(|e| WebApiError::Internal(format!("failed to write temp yaml: {e}")))?;
        std::fs::rename(&tmp_path, &final_path)
            .map_err(|e| WebApiError::Internal(format!("failed to commit yaml file: {e}")))?;
        Ok(())
    })
    .await
    .map_err(|e| WebApiError::Internal(e.to_string()))??;

    stage_change(
        &state,
        &auth.username,
        "snmp_template",
        &safe_id,
        "UPSERT",
        &format!(
            "SNMP template '{}' ({} checks) saved",
            parsed.name,
            parsed.checks.len()
        ),
        None,
    )
    .await?;

    Ok(Json(YamlValidateResponse {
        valid: true,
        id: parsed.id,
        name: parsed.name,
        vendor: parsed.vendor,
        checks_count: parsed.checks.len(),
    }))
}

#[derive(Debug, Serialize)]
pub struct NotificationRuleDto {
    pub id: String,
    pub priority: i64,
    pub name: String,
    pub is_enabled: bool,
    pub match_json: String,
    pub timeperiod_id: String,
    pub channel_id: String,
    pub contact_group_id: String,
    pub escalate_after_min: i64,
    pub bulk_window_sec: i64,
}

/// `GET /api/v1/setup/notification-rules`
pub async fn handle_list_notification_rules(
    auth: AuthUser,
    State(state): State<WebApiState>,
) -> Result<Json<Vec<NotificationRuleDto>>, WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can manage notification rules".to_string(),
        ));
    }
    let rows: Vec<NotificationRuleRecord> = list_all_notification_rules(&state.pool).await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| NotificationRuleDto {
                id: r.id,
                priority: r.priority,
                name: r.name,
                is_enabled: r.is_enabled != 0,
                match_json: r.match_json,
                timeperiod_id: r.timeperiod_id,
                channel_id: r.channel_id,
                contact_group_id: r.contact_group_id,
                escalate_after_min: r.escalate_after_min,
                bulk_window_sec: r.bulk_window_sec,
            })
            .collect(),
    ))
}

/// `POST /api/v1/setup/notification-rules`
pub async fn handle_upsert_notification_rule(
    auth: AuthUser,
    State(state): State<WebApiState>,
    Json(req): Json<UpsertNotificationRuleRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can modify notification rules".to_string(),
        ));
    }
    if req.id.trim().is_empty() || req.name.trim().is_empty() {
        return Err(WebApiError::BadRequest(
            "rule id and name are required".to_string(),
        ));
    }
    let match_json = validate_json_string(&req.match_json, "match_json")?;
    upsert_notification_rule(
        &state.pool,
        &UpsertNotificationRule {
            id: req.id.trim().to_string(),
            priority: req.priority,
            name: req.name.trim().to_string(),
            is_enabled: req.is_enabled.unwrap_or(true),
            match_json,
            timeperiod_id: req.timeperiod_id.trim().to_string(),
            channel_id: req.channel_id.trim().to_string(),
            contact_group_id: req.contact_group_id.trim().to_string(),
            escalate_after_min: req.escalate_after_min.unwrap_or(0).max(0),
            bulk_window_sec: req.bulk_window_sec.unwrap_or(10).max(0),
        },
    )
    .await?;

    stage_change(
        &state,
        &auth.username,
        "notification_rule",
        req.id.trim(),
        "UPSERT",
        &format!("Notification rule '{}' saved", req.name.trim()),
        None,
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "status": "staged", "id": req.id.trim() })),
    ))
}

/// `DELETE /api/v1/setup/notification-rules/:id`
pub async fn handle_delete_notification_rule(
    auth: AuthUser,
    Path(id): Path<String>,
    State(state): State<WebApiState>,
) -> Result<StatusCode, WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can delete notification rules".to_string(),
        ));
    }
    let deleted = delete_notification_rule(&state.pool, &id).await?;
    if deleted == 0 {
        return Err(WebApiError::NotFound(
            "notification rule not found".to_string(),
        ));
    }
    stage_change(
        &state,
        &auth.username,
        "notification_rule",
        &id,
        "DELETE",
        &format!("Notification rule '{id}' deleted"),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/setup/contact-groups`
pub async fn handle_list_contact_groups(
    auth: AuthUser,
    State(state): State<WebApiState>,
) -> Result<Json<Vec<ContactGroupDto>>, WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can view contact groups".to_string(),
        ));
    }
    let groups = list_contact_groups(&state.pool).await?;
    let mut out = Vec::with_capacity(groups.len());
    for g in groups {
        let member_user_ids = list_contact_group_member_ids(&state.pool, &g.id).await?;
        out.push(ContactGroupDto {
            id: g.id,
            name: g.name,
            description: g.description,
            member_user_ids,
        });
    }
    Ok(Json(out))
}

/// `POST /api/v1/setup/contact-groups`
pub async fn handle_upsert_contact_group(
    auth: AuthUser,
    State(state): State<WebApiState>,
    Json(req): Json<UpsertContactGroupRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can modify contact groups".to_string(),
        ));
    }
    if req.id.trim().is_empty() || req.name.trim().is_empty() {
        return Err(WebApiError::BadRequest(
            "contact group id and name are required".to_string(),
        ));
    }
    upsert_contact_group(
        &state.pool,
        req.id.trim(),
        req.name.trim(),
        req.description.trim(),
    )
    .await?;
    set_contact_group_members(&state.pool, req.id.trim(), &req.member_user_ids).await?;

    stage_change(
        &state,
        &auth.username,
        "contact_group",
        req.id.trim(),
        "UPSERT",
        &format!("Contact group '{}' saved", req.name.trim()),
        None,
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "status": "staged", "id": req.id.trim() })),
    ))
}

/// `GET /api/v1/setup/timeperiods`
pub async fn handle_list_timeperiods(
    auth: AuthUser,
    State(state): State<WebApiState>,
) -> Result<Json<Vec<TimeperiodDto>>, WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can view timeperiods".to_string(),
        ));
    }
    let rows: Vec<TimeperiodRecord> = list_timeperiods(&state.pool).await?;
    Ok(Json(
        rows.into_iter()
            .map(|t| TimeperiodDto {
                id: t.id,
                name: t.name,
                rules_json: t.rules_json,
            })
            .collect(),
    ))
}

/// `POST /api/v1/setup/timeperiods`
pub async fn handle_upsert_timeperiod(
    auth: AuthUser,
    State(state): State<WebApiState>,
    Json(req): Json<UpsertTimeperiodRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can modify timeperiods".to_string(),
        ));
    }
    if req.id.trim().is_empty() || req.name.trim().is_empty() {
        return Err(WebApiError::BadRequest(
            "timeperiod id and name are required".to_string(),
        ));
    }
    let rules_json = validate_json_string(&req.rules_json, "rules_json")?;
    upsert_timeperiod(&state.pool, req.id.trim(), req.name.trim(), &rules_json).await?;

    stage_change(
        &state,
        &auth.username,
        "timeperiod",
        req.id.trim(),
        "UPSERT",
        &format!("Timeperiod '{}' saved", req.name.trim()),
        None,
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "status": "staged", "id": req.id.trim() })),
    ))
}

/// `GET /api/v1/setup/users` (`SuperAdmin` only; never exposes `password_hash`).
pub async fn handle_list_users_setup(
    auth: AuthUser,
    State(state): State<WebApiState>,
) -> Result<Json<Vec<UserSummaryDto>>, WebApiError> {
    if !auth.role.can_manage_system() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin can view user management".to_string(),
        ));
    }
    let users = list_users(&state.pool).await?;
    Ok(Json(
        users
            .into_iter()
            .map(|u| UserSummaryDto {
                id: u.id,
                username: u.username,
                display_name: u.display_name,
                role: u.role,
                is_active: u.is_active != 0,
                email: u.email,
                telegram_chat_id: u.telegram_chat_id,
                whatsapp_target: u.whatsapp_target,
                personal_timeperiod: u.personal_timeperiod,
                notify_telegram: u.notify_telegram != 0,
                notify_whatsapp: u.notify_whatsapp != 0,
                notify_email: u.notify_email != 0,
            })
            .collect(),
    ))
}

/// `POST /api/v1/setup/users` (`SuperAdmin` only).
pub async fn handle_upsert_user_setup(
    auth: AuthUser,
    State(state): State<WebApiState>,
    Json(req): Json<UpsertUserRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), WebApiError> {
    if !auth.role.can_manage_system() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin can manage users".to_string(),
        ));
    }
    if req.id.trim().is_empty() || req.username.trim().is_empty() || req.display_name.trim().is_empty() {
        return Err(WebApiError::BadRequest(
            "id, username, and display_name are required".to_string(),
        ));
    }
    let role = Role::from_db(req.role.trim())
        .ok_or_else(|| WebApiError::BadRequest(format!("invalid role '{}'", req.role)))?;

    let existing = get_user_by_id(&state.pool, req.id.trim()).await?;
    let password_hash = match req.password.as_deref().filter(|p| !p.is_empty()) {
        Some(raw_pw) => hash_password(raw_pw.to_string()).await?,
        None => existing
            .map(|u| u.password_hash)
            .ok_or_else(|| WebApiError::BadRequest("password is required for new users".to_string()))?,
    };

    upsert_user(
        &state.pool,
        &UpsertUser {
            id: req.id.trim().to_string(),
            username: req.username.trim().to_string(),
            display_name: req.display_name.trim().to_string(),
            password_hash,
            role: role.as_str().to_string(),
            is_active: req.is_active.unwrap_or(true),
            email: req.email.filter(|s| !s.trim().is_empty()),
            telegram_chat_id: req.telegram_chat_id.filter(|s| !s.trim().is_empty()),
            whatsapp_target: req.whatsapp_target.filter(|s| !s.trim().is_empty()),
            personal_timeperiod: req
                .personal_timeperiod
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "24x7".to_string()),
            notify_telegram: req.notify_telegram.unwrap_or(true),
            notify_whatsapp: req.notify_whatsapp.unwrap_or(false),
            notify_email: req.notify_email.unwrap_or(false),
        },
    )
    .await?;

    if let Some(scopes) = req.folder_scopes {
        set_user_folder_scopes(&state.pool, req.id.trim(), &scopes).await?;
    }

    stage_change(
        &state,
        &auth.username,
        "user",
        req.id.trim(),
        "UPSERT",
        &format!("User '{}' ({}) saved", req.username.trim(), role.as_str()),
        None,
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "status": "staged", "id": req.id.trim() })),
    ))
}

/// `GET /api/v1/setup/tokens`
pub async fn handle_list_tokens(
    auth: AuthUser,
    State(state): State<WebApiState>,
) -> Result<Json<Vec<ApiTokenSummary>>, WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can manage bearer tokens".to_string(),
        ));
    }
    let tokens = list_api_tokens_masked(&state.pool).await?;
    Ok(Json(tokens))
}

/// `POST /api/v1/setup/tokens`
pub async fn handle_create_token(
    auth: AuthUser,
    State(state): State<WebApiState>,
    Json(req): Json<CreateTokenRequest>,
) -> Result<(StatusCode, Json<CreateTokenResponse>), WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can generate bearer tokens".to_string(),
        ));
    }
    if req.name.trim().is_empty() {
        return Err(WebApiError::BadRequest(
            "token name is required".to_string(),
        ));
    }
    if !matches!(
        req.scope.as_str(),
        "agent_push" | "satellite_proxy" | "enrollment"
    ) {
        return Err(WebApiError::BadRequest(
            "scope must be agent_push, satellite_proxy, or enrollment".to_string(),
        ));
    }

    let id = generate_prefixed_hex("tok-", 8);
    let raw_token = generate_prefixed_hex("rm_live_", 24);
    let branch_id = req.branch_id.filter(|s| !s.trim().is_empty());
    let bound_host_id = req.bound_host_id.filter(|s| !s.trim().is_empty());

    insert_api_token(
        &state.pool,
        &id,
        req.name.trim(),
        &raw_token,
        &req.scope,
        branch_id.as_deref(),
        bound_host_id.as_deref(),
    )
    .await?;

    stage_change(
        &state,
        &auth.username,
        "api_token",
        &id,
        "CREATE",
        &format!("Bearer token '{}' ({}) created", req.name.trim(), req.scope),
        None,
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(CreateTokenResponse {
            id,
            name: req.name.trim().to_string(),
            scope: req.scope,
            branch_id,
            bound_host_id,
            raw_token,
        }),
    ))
}

/// `DELETE /api/v1/setup/tokens/:id`
pub async fn handle_delete_token(
    auth: AuthUser,
    Path(id): Path<String>,
    State(state): State<WebApiState>,
) -> Result<StatusCode, WebApiError> {
    if !auth.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin/SysAdmin can revoke bearer tokens".to_string(),
        ));
    }
    let deleted = delete_api_token(&state.pool, &id).await?;
    if deleted == 0 {
        return Err(WebApiError::NotFound("token not found".to_string()));
    }
    stage_change(
        &state,
        &auth.username,
        "api_token",
        &id,
        "REVOKE",
        &format!("Bearer token '{id}' revoked"),
        None,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/setup/pending-changes`
pub async fn handle_list_pending_changes(
    auth: AuthUser,
    State(state): State<WebApiState>,
) -> Result<Json<PendingChangesResponse>, WebApiError> {
    if !auth.role.can_edit_scoped_hosts() {
        return Err(WebApiError::Forbidden(
            "role cannot inspect pending changes".to_string(),
        ));
    }
    let items = list_pending_changes(&state.pool).await?;
    Ok(Json(PendingChangesResponse {
        count: items.len(),
        items,
    }))
}

/// `POST /api/v1/setup/activate-changes`: serialized atomic hot-reload without restarting server.
pub async fn handle_activate_changes(
    auth: AuthUser,
    State(state): State<WebApiState>,
) -> Result<Json<ActivateChangesResponse>, WebApiError> {
    if !auth.role.can_edit_scoped_hosts() {
        return Err(WebApiError::Forbidden(
            "role cannot activate changes".to_string(),
        ));
    }

    let _guard = state.activate_lock.lock().await;
    let pending = list_pending_changes(&state.pool).await?;
    let max_id = pending.iter().map(|p| p.id).max().unwrap_or(0);

    let stats: ReconcileStats = if let Some(ref engine) = state.state_engine {
        engine
            .reconcile_from_db()
            .await
            .map_err(|e| WebApiError::Internal(format!("state-engine reconcile failed: {e}")))?
    } else {
        ReconcileStats::default()
    };

    let now_utc = Utc::now().to_rfc3339();
    let activated_count =
        activate_pending_changes_up_to(&state.pool, max_id, &auth.username, &now_utc).await?;

    let next_ver = state.reload_tx.borrow().wrapping_add(1);
    let _ = state.reload_tx.send(next_ver);

    emit_sse(
        &state.sse_tx,
        "activated",
        serde_json::json!({
            "activated_count": activated_count,
            "reload_generation": next_ver,
            "actor": auth.username,
        }),
    );

    Ok(Json(ActivateChangesResponse {
        activated_count,
        reload_generation: next_ver,
        reconcile: ReconcileSummaryDto {
            hosts_synced: stats.hosts_synced,
            hosts_removed: stats.hosts_removed,
            branches_synced: stats.branches_synced,
            branches_removed: stats.branches_removed,
        },
    }))
}

/// `GET /api/v1/setup/audit-log`
pub async fn handle_list_audit_log(
    auth: AuthUser,
    Query(q): Query<AuditQuery>,
    State(state): State<WebApiState>,
) -> Result<Json<Vec<AuditLogRecord>>, WebApiError> {
    if !auth.role.can_edit_scoped_hosts() {
        return Err(WebApiError::Forbidden(
            "role cannot view audit log".to_string(),
        ));
    }
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let rows = list_audit_logs(&state.pool, limit).await?;
    Ok(Json(rows))
}
