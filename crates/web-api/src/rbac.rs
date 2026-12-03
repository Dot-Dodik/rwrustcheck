//! Axum RBAC extractor (`AuthUser`) and folder/contact-group data scope isolation.

use crate::WebApiError;
use crate::auth::{Role, SESSION_COOKIE_NAME, verify_jwt};
use crate::sse::SseEvent;
use axum::async_trait;
use axum::extract::FromRequestParts;
use axum::http::HeaderMap;
use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::request::Parts;
use sqlx::SqlitePool;
use state_engine::StateEngine;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use storage::crypto::CredentialCipher;
use storage::repo::HostRecord;
use storage::repo_m3::{
    get_user_by_id, list_contact_group_ids_for_user, resolve_accessible_folder_ids,
};
use tokio::sync::{Mutex, broadcast, mpsc, watch};

/// Shared application state for `web-api` handlers.
#[derive(Clone)]
pub struct WebApiState {
    pub pool: SqlitePool,
    pub cipher: CredentialCipher,
    pub jwt_secret: Vec<u8>,
    pub cookie_secure: bool,
    pub session_ttl_secs: i64,
    pub state_engine: Option<StateEngine>,
    pub templates_dir: PathBuf,
    pub sse_tx: broadcast::Sender<SseEvent>,
    pub reload_tx: watch::Sender<u64>,
    pub force_check_tx: Option<mpsc::Sender<String>>,
    pub activate_lock: Arc<Mutex<()>>,
    pub receiver_port: u16,
}

impl WebApiState {
    /// Creates a `WebApiState` with embedded SSE/reload channels and secure defaults.
    pub fn new(
        pool: SqlitePool,
        cipher: CredentialCipher,
        jwt_secret: Vec<u8>,
        templates_dir: PathBuf,
    ) -> Self {
        let (sse_tx, _) = broadcast::channel(512);
        let (reload_tx, _) = watch::channel(0u64);
        Self {
            pool,
            cipher,
            jwt_secret,
            cookie_secure: false,
            session_ttl_secs: 8 * 3600,
            state_engine: None,
            templates_dir,
            sse_tx,
            reload_tx,
            force_check_tx: None,
            activate_lock: Arc::new(Mutex::new(())),
            receiver_port: 8000,
        }
    }

    pub fn with_receiver_port(mut self, port: u16) -> Self {
        self.receiver_port = port;
        self
    }

    pub fn with_state_engine(mut self, engine: StateEngine) -> Self {
        self.state_engine = Some(engine);
        self
    }

    pub fn with_force_check_tx(mut self, tx: mpsc::Sender<String>) -> Self {
        self.force_check_tx = Some(tx);
        self
    }

    pub fn with_cookie_settings(mut self, cookie_secure: bool, session_ttl_secs: i64) -> Self {
        self.cookie_secure = cookie_secure;
        self.session_ttl_secs = session_ttl_secs;
        self
    }

    pub fn subscribe_reload(&self) -> watch::Receiver<u64> {
        self.reload_tx.subscribe()
    }
}

/// Authenticated user resolved from `HttpOnly` JWT cookie or Bearer header.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: String,
    pub username: String,
    pub display_name: String,
    pub role: Role,
}

#[async_trait]
impl FromRequestParts<WebApiState> for AuthUser {
    type Rejection = WebApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &WebApiState,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_token_from_headers(&parts.headers).ok_or(WebApiError::Unauthorized)?;
        let claims = verify_jwt(&state.jwt_secret, &token)?;
        let user = get_user_by_id(&state.pool, &claims.sub)
            .await?
            .ok_or(WebApiError::Unauthorized)?;

        if user.is_active == 0 {
            return Err(WebApiError::Unauthorized);
        }

        let role = Role::from_db(&user.role).ok_or(WebApiError::Unauthorized)?;
        Ok(Self {
            user_id: user.id,
            username: user.username,
            display_name: user.display_name,
            role,
        })
    }
}

fn extract_token_from_headers(headers: &HeaderMap) -> Option<String> {
    if let Some(cookie_hdr) = headers.get(COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie_hdr.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == SESSION_COOKIE_NAME
                && !v.trim().is_empty()
            {
                return Some(v.trim().to_string());
            }
        }
    }

    if let Some(auth_hdr) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok())
        && let Some(tok) = auth_hdr
            .strip_prefix("Bearer ")
            .or_else(|| auth_hdr.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
    {
        return Some(tok.to_string());
    }

    None
}

/// Data visibility scope enforced per RBAC role.
#[derive(Debug, Clone)]
pub enum DataScopeFilter {
    All,
    Folders(HashSet<String>),
    UserScoped {
        folder_ids: HashSet<String>,
        contact_group_ids: HashSet<String>,
    },
}

impl DataScopeFilter {
    /// Resolves the authorized folder & contact-group scope for `user`.
    pub async fn load_for_user(
        pool: &SqlitePool,
        user: &AuthUser,
    ) -> Result<Self, WebApiError> {
        match user.role {
            Role::SuperAdmin | Role::SysAdmin | Role::Operator => Ok(Self::All),
            Role::BranchAdmin => {
                let folders = resolve_accessible_folder_ids(pool, &user.user_id).await?;
                Ok(Self::Folders(folders))
            }
            Role::User => {
                let folder_ids = resolve_accessible_folder_ids(pool, &user.user_id).await?;
                let contact_group_ids =
                    list_contact_group_ids_for_user(pool, &user.user_id).await?;
                Ok(Self::UserScoped {
                    folder_ids,
                    contact_group_ids,
                })
            }
        }
    }

    /// Returns `true` if `host` is visible under this scope.
    pub fn allows_host(
        &self,
        host: &HostRecord,
        folder_contact_groups: &HashMap<String, Option<String>>,
    ) -> bool {
        match self {
            Self::All => true,
            Self::Folders(allowed) => allowed.contains(&host.folder_id),
            Self::UserScoped {
                folder_ids,
                contact_group_ids,
            } => {
                if folder_ids.contains(&host.folder_id) {
                    return true;
                }
                if let Some(Some(cg)) = folder_contact_groups.get(&host.folder_id) {
                    return contact_group_ids.contains(cg);
                }
                false
            }
        }
    }
}
