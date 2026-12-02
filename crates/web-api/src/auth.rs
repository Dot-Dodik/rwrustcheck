//! Argon2id password hashing, JWT issuance/verification, HttpOnly session cookies, and RBAC roles.

use crate::WebApiError;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Argon2, Params};
use chrono::Utc;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use rand::RngCore;
use serde::{Deserialize, Serialize};

pub const SESSION_COOKIE_NAME: &str = "rustmon_session";

/// Five RBAC roles defined in `0001_init.sql` and PRD Section 5.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    SuperAdmin,
    SysAdmin,
    BranchAdmin,
    Operator,
    User,
}

impl Role {
    pub fn from_db(raw: &str) -> Option<Self> {
        match raw {
            "SuperAdmin" => Some(Self::SuperAdmin),
            "SysAdmin" => Some(Self::SysAdmin),
            "BranchAdmin" => Some(Self::BranchAdmin),
            "Operator" => Some(Self::Operator),
            "User" => Some(Self::User),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SuperAdmin => "SuperAdmin",
            Self::SysAdmin => "SysAdmin",
            Self::BranchAdmin => "BranchAdmin",
            Self::Operator => "Operator",
            Self::User => "User",
        }
    }

    pub fn can_manage_system(self) -> bool {
        matches!(self, Self::SuperAdmin)
    }

    pub fn can_edit_global_setup(self) -> bool {
        matches!(self, Self::SuperAdmin | Self::SysAdmin)
    }

    pub fn can_edit_scoped_hosts(self) -> bool {
        matches!(self, Self::SuperAdmin | Self::SysAdmin | Self::BranchAdmin)
    }

    pub fn can_ack_or_downtime(self) -> bool {
        matches!(
            self,
            Self::SuperAdmin | Self::SysAdmin | Self::BranchAdmin | Self::Operator
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtClaims {
    pub sub: String,
    pub username: String,
    pub role: String,
    pub iat: usize,
    pub exp: usize,
}

/// Hashes a plaintext password with Argon2id on a blocking worker thread.
pub async fn hash_password(password: String) -> Result<String, WebApiError> {
    tokio::task::spawn_blocking(move || {
        let mut salt_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt_bytes);
        let salt = SaltString::encode_b64(&salt_bytes)
            .map_err(|e| WebApiError::Internal(format!("salt generation failed: {e}")))?;
        let params = Params::new(19456, 2, 1, None)
            .map_err(|e| WebApiError::Internal(format!("argon2 params error: {e}")))?;
        let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let hash = argon2
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| WebApiError::Internal(format!("password hash failed: {e}")))?;
        Ok(hash.to_string())
    })
    .await
    .map_err(|e| WebApiError::Internal(e.to_string()))?
}

/// Verifies a plaintext password against a stored Argon2id PHC string on a blocking worker thread.
pub async fn verify_password(password: String, phc_hash: String) -> Result<bool, WebApiError> {
    tokio::task::spawn_blocking(move || {
        let Ok(parsed) = PasswordHash::new(&phc_hash) else {
            return Ok(false);
        };
        Ok(Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok())
    })
    .await
    .map_err(|e| WebApiError::Internal(e.to_string()))?
}

pub fn issue_jwt(
    secret: &[u8],
    user_id: &str,
    username: &str,
    role: Role,
    ttl_secs: i64,
) -> Result<String, WebApiError> {
    let now = Utc::now().timestamp().max(0) as usize;
    let exp = now.saturating_add(usize::try_from(ttl_secs.max(60)).unwrap_or(3600));
    let claims = JwtClaims {
        sub: user_id.to_string(),
        username: username.to_string(),
        role: role.as_str().to_string(),
        iat: now,
        exp,
    };
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret),
    )
    .map_err(|e| WebApiError::Internal(format!("JWT encode error: {e}")))
}

pub fn verify_jwt(secret: &[u8], token: &str) -> Result<JwtClaims, WebApiError> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = true;
    decode::<JwtClaims>(token, &DecodingKey::from_secret(secret), &validation)
        .map(|data| data.claims)
        .map_err(|_| WebApiError::Unauthorized)
}

pub fn build_session_cookie(token: &str, max_age_secs: i64, secure: bool) -> String {
    let sec_flag = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; Path=/; SameSite=Lax; Max-Age={max_age_secs}{sec_flag}"
    )
}

pub fn build_clear_cookie(secure: bool) -> String {
    let sec_flag = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE_NAME}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0{sec_flag}")
}
