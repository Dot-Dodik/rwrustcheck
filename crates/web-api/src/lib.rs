//! Web API router: Argon2id + JWT HttpOnly Auth, 5-role RBAC enforcement,
//! folder/contact-group data isolation, and AES-256-GCM encrypted credential/channel management.

pub mod auth;
pub mod embedded_ui;
pub mod monitor_api;
pub mod rbac;
pub mod setup_api;
pub mod sse;

use crate::auth::{build_clear_cookie, build_session_cookie, issue_jwt, verify_password};
use crate::rbac::{AuthUser, DataScopeFilter, WebApiState};
use axum::extract::{Path, State};
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use storage::StorageError;
use storage::repo::{get_host, list_hosts, upsert_encrypted_credential};
use storage::repo_m3::{
    UpsertNotificationChannel, acknowledge_target, get_user_by_username,
    list_encrypted_credentials_masked, list_notification_channels, resolve_folder_contact_groups,
    upsert_notification_channel,
};
use thiserror::Error;

const SECRET_MASK: &str = "********";

#[derive(Debug, Error)]
pub enum WebApiError {
    #[error("unauthorized")]
    Unauthorized,

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("internal error: {0}")]
    Internal(String),
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

impl IntoResponse for WebApiError {
    fn into_response(self) -> Response {
        let status = match &self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Storage(_) | Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, Json(ErrorBody { error: self.to_string() })).into_response()
    }
}

/// Builds the Axum router with Auth, RBAC-scoped Host views, Ack, and Masked Encrypted Setup APIs.
pub fn router(state: WebApiState) -> Router {
    Router::new()
        // Auth & Milestone 3 endpoints
        .route("/api/v1/auth/login", post(handle_login))
        .route("/api/v1/auth/logout", post(handle_logout))
        .route("/api/v1/auth/me", get(handle_me))
        .route("/api/v1/hosts", get(handle_list_hosts))
        .route("/api/v1/hosts/:id/ack", post(handle_ack_host))
        .route(
            "/api/v1/setup/credentials",
            get(handle_list_credentials).post(handle_upsert_credential),
        )
        .route(
            "/api/v1/setup/channels",
            get(handle_list_channels).post(handle_upsert_channel),
        )
        // Live SSE event stream
        .route("/api/v1/events/stream", get(sse::handle_sse_stream))
        // Checkmk-parity Monitor endpoints
        .route(
            "/api/v1/monitor/tactical-overview",
            get(monitor_api::handle_tactical_overview),
        )
        .route("/api/v1/monitor/hosts", get(monitor_api::handle_monitor_hosts))
        .route(
            "/api/v1/monitor/hosts/:id/inventory",
            get(monitor_api::handle_host_inventory),
        )
        .route(
            "/:site/check_mk/api/1.0/domain-types/internal/actions/discover-receiver/invoke",
            get(handle_discover_receiver),
        )
        .route(
            "/api/v1/monitor/services",
            get(monitor_api::handle_monitor_services),
        )
        .route(
            "/api/v1/monitor/metrics",
            get(monitor_api::handle_monitor_metrics),
        )
        .route(
            "/api/v1/monitor/acknowledge",
            post(monitor_api::handle_monitor_acknowledge),
        )
        .route(
            "/api/v1/monitor/downtimes",
            get(monitor_api::handle_list_downtimes).post(monitor_api::handle_create_downtime),
        )
        .route(
            "/api/v1/monitor/downtimes/:id",
            delete(monitor_api::handle_delete_downtime),
        )
        .route(
            "/api/v1/monitor/force-check",
            post(monitor_api::handle_force_check),
        )
        .route(
            "/api/v1/monitor/branches/failover",
            get(monitor_api::handle_branches_failover),
        )
        .route("/api/v1/monitor/events", get(monitor_api::handle_monitor_events))
        // Checkmk WATO-equivalent Setup endpoints
        .route(
            "/api/v1/setup/folders",
            get(setup_api::handle_list_folders).post(setup_api::handle_upsert_folder),
        )
        .route(
            "/api/v1/setup/folders/:id",
            delete(setup_api::handle_delete_folder),
        )
        .route("/api/v1/setup/hosts", post(setup_api::handle_create_host))
        .route(
            "/api/v1/setup/hosts/:id",
            put(setup_api::handle_update_host).delete(setup_api::handle_delete_host),
        )
        .route(
            "/api/v1/setup/branches",
            get(setup_api::handle_list_branches_setup).post(setup_api::handle_upsert_branch),
        )
        .route(
            "/api/v1/setup/branches/:id",
            delete(setup_api::handle_delete_branch),
        )
        .route(
            "/api/v1/setup/snmp-templates",
            get(setup_api::handle_list_snmp_templates),
        )
        .route(
            "/api/v1/setup/snmp-templates/validate",
            post(setup_api::handle_validate_snmp_template),
        )
        .route(
            "/api/v1/setup/snmp-templates/:id",
            put(setup_api::handle_save_snmp_template),
        )
        .route(
            "/api/v1/setup/notification-rules",
            get(setup_api::handle_list_notification_rules)
                .post(setup_api::handle_upsert_notification_rule),
        )
        .route(
            "/api/v1/setup/notification-rules/:id",
            delete(setup_api::handle_delete_notification_rule),
        )
        .route(
            "/api/v1/setup/contact-groups",
            get(setup_api::handle_list_contact_groups)
                .post(setup_api::handle_upsert_contact_group),
        )
        .route(
            "/api/v1/setup/timeperiods",
            get(setup_api::handle_list_timeperiods).post(setup_api::handle_upsert_timeperiod),
        )
        .route(
            "/api/v1/setup/users",
            get(setup_api::handle_list_users_setup).post(setup_api::handle_upsert_user_setup),
        )
        .route(
            "/api/v1/setup/tokens",
            get(setup_api::handle_list_tokens).post(setup_api::handle_create_token),
        )
        .route(
            "/api/v1/setup/tokens/:id",
            delete(setup_api::handle_delete_token),
        )
        .route(
            "/api/v1/setup/pending-changes",
            get(setup_api::handle_list_pending_changes),
        )
        .route(
            "/api/v1/setup/activate-changes",
            post(setup_api::handle_activate_changes),
        )
        .route(
            "/api/v1/setup/audit-log",
            get(setup_api::handle_list_audit_log),
        )
        // Embedded Web UI (SPA fallback + JSON 404 on unknown /api/*)
        .fallback(embedded_ui::serve_embedded_ui)
        .with_state(state)
}

async fn handle_discover_receiver(
    Path(_site): Path<String>,
    State(state): State<WebApiState>,
) -> String {
    state.receiver_port.to_string()
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct UserProfileResponse {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: String,
}

async fn handle_login(
    State(state): State<WebApiState>,
    Json(req): Json<LoginRequest>,
) -> Result<(HeaderMap, Json<UserProfileResponse>), WebApiError> {
    let user = get_user_by_username(&state.pool, req.username.trim())
        .await?
        .ok_or(WebApiError::Unauthorized)?;

    if user.is_active == 0 {
        return Err(WebApiError::Unauthorized);
    }

    let ok = verify_password(req.password, user.password_hash).await?;
    if !ok {
        return Err(WebApiError::Unauthorized);
    }

    let role = auth::Role::from_db(&user.role).ok_or(WebApiError::Unauthorized)?;
    let token = issue_jwt(
        &state.jwt_secret,
        &user.id,
        &user.username,
        role,
        state.session_ttl_secs,
    )?;

    let cookie = build_session_cookie(&token, state.session_ttl_secs, state.cookie_secure);
    let mut headers = HeaderMap::new();
    if let Ok(val) = cookie.parse() {
        headers.insert(SET_COOKIE, val);
    }

    Ok((
        headers,
        Json(UserProfileResponse {
            id: user.id,
            username: user.username,
            display_name: user.display_name,
            role: role.as_str().to_string(),
        }),
    ))
}

async fn handle_logout(State(state): State<WebApiState>) -> (HeaderMap, StatusCode) {
    let cookie = build_clear_cookie(state.cookie_secure);
    let mut headers = HeaderMap::new();
    if let Ok(val) = cookie.parse() {
        headers.insert(SET_COOKIE, val);
    }
    (headers, StatusCode::NO_CONTENT)
}

async fn handle_me(user: AuthUser) -> Json<UserProfileResponse> {
    Json(UserProfileResponse {
        id: user.user_id,
        username: user.username,
        display_name: user.display_name,
        role: user.role.as_str().to_string(),
    })
}

#[derive(Serialize)]
pub struct HostViewDto {
    pub id: String,
    pub display_name: String,
    pub folder_id: String,
    pub branch_id: Option<String>,
    pub state: i64,
    pub state_type: String,
    pub is_acknowledged: bool,
    pub summary: String,
}

async fn handle_list_hosts(
    State(state): State<WebApiState>,
    user: AuthUser,
) -> Result<Json<Vec<HostViewDto>>, WebApiError> {
    let scope = DataScopeFilter::load_for_user(&state.pool, &user).await?;
    let folder_cgs = resolve_folder_contact_groups(&state.pool).await?;
    let hosts = list_hosts(&state.pool).await?;

    let filtered = hosts
        .into_iter()
        .filter(|h| scope.allows_host(h, &folder_cgs))
        .map(|h| HostViewDto {
            id: h.id,
            display_name: h.display_name,
            folder_id: h.folder_id,
            branch_id: h.branch_id,
            state: h.state,
            state_type: h.state_type,
            is_acknowledged: h.is_acknowledged != 0,
            summary: h.summary,
        })
        .collect();

    Ok(Json(filtered))
}

#[derive(Deserialize)]
pub struct AckRequest {
    pub comment: String,
    #[serde(default)]
    pub service_name: Option<String>,
}

async fn handle_ack_host(
    State(state): State<WebApiState>,
    user: AuthUser,
    Path(host_id): Path<String>,
    Json(req): Json<AckRequest>,
) -> Result<StatusCode, WebApiError> {
    if !user.role.can_ack_or_downtime() {
        return Err(WebApiError::Forbidden(
            "read-only User role cannot acknowledge problems".to_string(),
        ));
    }

    let host = get_host(&state.pool, &host_id)
        .await?
        .ok_or_else(|| WebApiError::NotFound(format!("host '{host_id}'")))?;

    let scope = DataScopeFilter::load_for_user(&state.pool, &user).await?;
    let folder_cgs = resolve_folder_contact_groups(&state.pool).await?;
    if !scope.allows_host(&host, &folder_cgs) {
        return Err(WebApiError::Forbidden(format!(
            "host '{host_id}' is outside your assigned branch/folder scope"
        )));
    }

    acknowledge_target(
        &state.pool,
        &host_id,
        req.service_name.as_deref(),
        &user.username,
        req.comment.trim(),
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub struct MaskedCredentialDto {
    pub id: String,
    pub name: String,
    pub cred_type: String,
    pub secret_masked: &'static str,
    pub has_secret: bool,
    pub updated_at: String,
}

#[derive(Deserialize)]
pub struct UpsertCredentialRequest {
    pub id: String,
    pub name: String,
    pub cred_type: String,
    pub secret_json: String,
}

async fn handle_list_credentials(
    State(state): State<WebApiState>,
    user: AuthUser,
) -> Result<Json<Vec<MaskedCredentialDto>>, WebApiError> {
    if !user.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin or SysAdmin can view credentials".to_string(),
        ));
    }

    let rows = list_encrypted_credentials_masked(&state.pool).await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| MaskedCredentialDto {
                id: r.id,
                name: r.name,
                cred_type: r.cred_type,
                secret_masked: SECRET_MASK,
                has_secret: true,
                updated_at: r.updated_at,
            })
            .collect(),
    ))
}

async fn handle_upsert_credential(
    State(state): State<WebApiState>,
    user: AuthUser,
    Json(req): Json<UpsertCredentialRequest>,
) -> Result<StatusCode, WebApiError> {
    if !user.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin or SysAdmin can manage credentials".to_string(),
        ));
    }
    if req.secret_json.trim().is_empty() {
        return Err(WebApiError::BadRequest(
            "secret_json cannot be empty".to_string(),
        ));
    }

    upsert_encrypted_credential(
        &state.pool,
        &state.cipher,
        req.id.trim(),
        req.name.trim(),
        req.cred_type.trim(),
        &req.secret_json,
    )
    .await?;

    Ok(StatusCode::CREATED)
}

#[derive(Serialize)]
pub struct MaskedChannelDto {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub config_json: String,
    pub secret_masked: &'static str,
    pub has_secret: bool,
    pub is_enabled: bool,
}

#[derive(Deserialize)]
pub struct UpsertChannelRequest {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub config_json: String,
    pub secret: String,
    pub is_enabled: bool,
}

async fn handle_list_channels(
    State(state): State<WebApiState>,
    user: AuthUser,
) -> Result<Json<Vec<MaskedChannelDto>>, WebApiError> {
    if !user.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin or SysAdmin can view notification channels".to_string(),
        ));
    }

    let rows = list_notification_channels(&state.pool).await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| MaskedChannelDto {
                id: r.id,
                name: r.name,
                provider: r.provider,
                config_json: r.config_json,
                secret_masked: SECRET_MASK,
                has_secret: !r.secret_b64.is_empty(),
                is_enabled: r.is_enabled != 0,
            })
            .collect(),
    ))
}

async fn handle_upsert_channel(
    State(state): State<WebApiState>,
    user: AuthUser,
    Json(req): Json<UpsertChannelRequest>,
) -> Result<StatusCode, WebApiError> {
    if !user.role.can_edit_global_setup() {
        return Err(WebApiError::Forbidden(
            "only SuperAdmin or SysAdmin can configure notification channels".to_string(),
        ));
    }
    if req.secret.trim().is_empty() {
        return Err(WebApiError::BadRequest("secret cannot be empty".to_string()));
    }

    upsert_notification_channel(
        &state.pool,
        &state.cipher,
        &UpsertNotificationChannel {
            id: req.id.trim().to_string(),
            name: req.name.trim().to_string(),
            provider: req.provider.trim().to_string(),
            config_json: req.config_json,
            plaintext_secret: req.secret,
            is_enabled: req.is_enabled,
        },
    )
    .await?;

    Ok(StatusCode::CREATED)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::auth::{Role, hash_password};
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use axum::http::header::COOKIE;
    use storage::crypto::CredentialCipher;
    use storage::db::init_in_memory_pool;
    use storage::repo::{
        NewFolder, UpsertHost, get_decrypted_credential, upsert_folder, upsert_host,
    };
    use storage::repo_m3::{
        UpsertUser, add_contact_group_member, set_user_folder_scopes, upsert_contact_group,
        upsert_user,
    };
    use tower::ServiceExt;

    async fn setup_rbac_app() -> (Router, WebApiState) {
        let pool = init_in_memory_pool().await.unwrap();
        let cipher = CredentialCipher::from_bytes([11u8; 32]);
        let state = WebApiState::new(
            pool.clone(),
            cipher,
            b"super-test-jwt-secret-key-at-least-32-bytes".to_vec(),
            std::env::temp_dir().join("rustmon_test_templates"),
        )
        .with_cookie_settings(false, 3600);

        // Folder hierarchy: root -> f-sby -> f-sby-net ; root -> f-mlg
        upsert_contact_group(&pool, "cg-printer-sby", "Printer SBY Users", "")
            .await
            .unwrap();
        upsert_folder(
            &pool,
            &NewFolder {
                id: "f-sby".to_string(),
                parent_folder_id: Some("root".to_string()),
                name: "Cabang_Surabaya".to_string(),
                branch_id: None,
                default_parent_host_id: None,
                default_check_interval: None,
                default_contact_group_id: Some("cg-printer-sby".to_string()),
                default_snmp_cred_id: None,
                tags_json: "{}".to_string(),
            },
        )
        .await
        .unwrap();
        upsert_folder(
            &pool,
            &NewFolder {
                id: "f-sby-net".to_string(),
                parent_folder_id: Some("f-sby".to_string()),
                name: "Network".to_string(),
                branch_id: None,
                default_parent_host_id: None,
                default_check_interval: None,
                default_contact_group_id: None, // inherits cg-printer-sby
                default_snmp_cred_id: None,
                tags_json: "{}".to_string(),
            },
        )
        .await
        .unwrap();
        upsert_folder(
            &pool,
            &NewFolder {
                id: "f-mlg".to_string(),
                parent_folder_id: Some("root".to_string()),
                name: "Depo_Malang".to_string(),
                branch_id: None,
                default_parent_host_id: None,
                default_check_interval: None,
                default_contact_group_id: None,
                default_snmp_cred_id: None,
                tags_json: "{}".to_string(),
            },
        )
        .await
        .unwrap();

        for (hid, fid) in [("sby-sw-01", "f-sby-net"), ("mlg-gw-01", "f-mlg")] {
            upsert_host(
                &pool,
                &UpsertHost {
                    id: hid.to_string(),
                    display_name: hid.to_string(),
                    folder_id: fid.to_string(),
                    branch_id: None,
                    parent_host_id: None,
                    host_type: "snmp_device".to_string(),
                    ip_address: None,
                    os_or_vendor: None,
                    snmp_template: None,
                    credential_id: None,
                    check_interval_sec: 60,
                    ttl_sec: 180,
                    max_check_attempts: 3,
                    tags_json: "{}".to_string(),
                    is_enabled: true,
                },
            )
            .await
            .unwrap();
        }

        let pw_hash = hash_password("Pass1234!".to_string()).await.unwrap();
        for (uid, uname, role) in [
            ("u-super", "super", Role::SuperAdmin),
            ("u-sys", "sys", Role::SysAdmin),
            ("u-sby", "admin_sby", Role::BranchAdmin),
            ("u-noc", "noc", Role::Operator),
            ("u-staf", "staf", Role::User),
        ] {
            upsert_user(
                &pool,
                &UpsertUser {
                    id: uid.to_string(),
                    username: uname.to_string(),
                    display_name: uname.to_string(),
                    password_hash: pw_hash.clone(),
                    role: role.as_str().to_string(),
                    is_active: true,
                    email: None,
                    telegram_chat_id: None,
                    whatsapp_target: None,
                    personal_timeperiod: "24x7".to_string(),
                    notify_telegram: false,
                    notify_whatsapp: false,
                    notify_email: false,
                },
            )
            .await
            .unwrap();
        }

        // BranchAdmin SBY assigned to parent folder f-sby -> inherits f-sby-net automatically
        set_user_folder_scopes(&pool, "u-sby", &["f-sby".to_string()])
            .await
            .unwrap();
        // Read-only User belongs to cg-printer-sby -> inherits access to f-sby-net
        add_contact_group_member(&pool, "cg-printer-sby", "u-staf")
            .await
            .unwrap();

        (router(state.clone()), state)
    }

    async fn login_cookie(app: &Router, username: &str, password: &str) -> String {
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({ "username": username, "password": password }).to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let set_cookie = resp
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("HttpOnly"));
        set_cookie.split(';').next().unwrap().to_string()
    }

    #[tokio::test]
    async fn argon2_login_cookie_and_five_role_isolation() {
        let (app, state) = setup_rbac_app().await;

        // Wrong password -> 401
        let bad_req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"username":"super","password":"wrong"}"#))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(bad_req).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );

        let super_cookie = login_cookie(&app, "super", "Pass1234!").await;
        let sby_cookie = login_cookie(&app, "admin_sby", "Pass1234!").await;
        let noc_cookie = login_cookie(&app, "noc", "Pass1234!").await;
        let user_cookie = login_cookie(&app, "staf", "Pass1234!").await;

        // 1. BranchAdmin SBY sees only sby-sw-01 (via inherited f-sby -> f-sby-net), NOT mlg-gw-01
        let resp_sby = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/hosts")
                    .header(COOKIE, &sby_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_sby.status(), StatusCode::OK);
        let sby_hosts: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp_sby.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(sby_hosts.as_array().unwrap().len(), 1);
        assert_eq!(sby_hosts[0]["id"], "sby-sw-01");

        // BranchAdmin SBY can ack sby-sw-01, gets 403 on mlg-gw-01
        let ack_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/hosts/sby-sw-01/ack")
                    .header(COOKIE, &sby_cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"comment":"on it"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ack_ok.status(), StatusCode::NO_CONTENT);

        let ack_cross = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/hosts/mlg-gw-01/ack")
                    .header(COOKIE, &sby_cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"comment":"forbidden"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ack_cross.status(), StatusCode::FORBIDDEN);

        // 2. Read-only User sees sby-sw-01 via contact group inheritance, but gets 403 on ack & setup
        let resp_user = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/hosts")
                    .header(COOKIE, &user_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let user_hosts: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp_user.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(user_hosts.as_array().unwrap().len(), 1);

        let user_ack = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/hosts/sby-sw-01/ack")
                    .header(COOKIE, &user_cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"comment":"nope"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(user_ack.status(), StatusCode::FORBIDDEN);

        // 3. Operator sees all hosts (2) and can ack, gets 403 on setup/credentials
        let resp_noc = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/hosts")
                    .header(COOKIE, &noc_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let noc_hosts: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp_noc.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(noc_hosts.as_array().unwrap().len(), 2);

        let noc_setup = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/setup/credentials")
                    .header(COOKIE, &noc_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(noc_setup.status(), StatusCode::FORBIDDEN);

        // 4. SuperAdmin encrypts credentials & channels at rest and API masks them completely
        let cred_create = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/setup/credentials")
                    .header(COOKIE, &super_cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "cred-1",
                            "name": "SNMP Branch",
                            "cred_type": "snmp_v2c",
                            "secret_json": r#"{"community":"super-secret-community"}"#
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cred_create.status(), StatusCode::CREATED);

        let cred_list = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/setup/credentials")
                    .header(COOKIE, &super_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let cred_body = String::from_utf8(
            axum::body::to_bytes(cred_list.into_body(), 64 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(!cred_body.contains("super-secret-community"));
        assert!(cred_body.contains("********"));

        let dec = get_decrypted_credential(&state.pool, &state.cipher, "cred-1")
            .await
            .unwrap()
            .unwrap();
        assert!(dec.1.contains("super-secret-community"));

        // Channel secret encrypted & masked
        let ch_create = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/setup/channels")
                    .header(COOKIE, &super_cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "tg-1",
                            "name": "Telegram Core",
                            "provider": "telegram",
                            "config_json": "{}",
                            "secret": "123456:BOT_SECRET_TOKEN",
                            "is_enabled": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ch_create.status(), StatusCode::CREATED);

        let ch_list = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/setup/channels")
                    .header(COOKIE, &super_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let ch_body = String::from_utf8(
            axum::body::to_bytes(ch_list.into_body(), 64 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(!ch_body.contains("BOT_SECRET_TOKEN"));
        assert!(ch_body.contains("********"));
    }
}
