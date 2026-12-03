//! Basic CRUD repositories for branches, folders, hosts, encrypted credentials, and API tokens.

use crate::StorageError;
use crate::crypto::{CredentialCipher, sha256_hex};
use chrono::{DateTime, Utc};
use sqlx::{FromRow, SqlitePool};

#[derive(Debug, Clone, FromRow)]
pub struct BranchRecord {
    pub id: String,
    pub name: String,
    pub polling_strategy: String,
    pub vpn_fallback_enabled: i64,
    pub proxy_host_id: Option<String>,
    pub proxy_ttl_sec: i64,
    pub recovery_confirm_count: i64,
    pub current_mode: String,
    pub consecutive_proxy_ok: i64,
    pub last_proxy_seen_utc: Option<String>,
    pub last_mode_change_utc: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewBranch {
    pub id: String,
    pub name: String,
    pub polling_strategy: String,
    pub vpn_fallback_enabled: bool,
    pub proxy_host_id: Option<String>,
    pub proxy_ttl_sec: i64,
    pub recovery_confirm_count: i64,
}

#[derive(Debug, Clone, FromRow)]
pub struct FolderRecord {
    pub id: String,
    pub parent_folder_id: Option<String>,
    pub name: String,
    pub branch_id: Option<String>,
    pub default_parent_host_id: Option<String>,
    pub default_check_interval: Option<i64>,
    pub default_contact_group_id: Option<String>,
    pub default_snmp_cred_id: Option<String>,
    pub tags_json: String,
}

#[derive(Debug, Clone)]
pub struct NewFolder {
    pub id: String,
    pub parent_folder_id: Option<String>,
    pub name: String,
    pub branch_id: Option<String>,
    pub default_parent_host_id: Option<String>,
    pub default_check_interval: Option<i64>,
    pub default_contact_group_id: Option<String>,
    pub default_snmp_cred_id: Option<String>,
    pub tags_json: String,
}

#[derive(Debug, Clone, FromRow)]
pub struct HostRecord {
    pub id: String,
    pub display_name: String,
    pub folder_id: String,
    pub branch_id: Option<String>,
    pub parent_host_id: Option<String>,
    pub host_type: String,
    pub ip_address: Option<String>,
    pub os_or_vendor: Option<String>,
    pub snmp_template: Option<String>,
    pub credential_id: Option<String>,
    pub check_interval_sec: i64,
    pub ttl_sec: i64,
    pub max_check_attempts: i64,
    pub tags_json: String,
    pub state: i64,
    pub state_type: String,
    pub current_attempt: i64,
    pub is_flapping: i64,
    pub is_acknowledged: i64,
    pub ack_by: Option<String>,
    pub ack_comment: Option<String>,
    pub last_source: Option<String>,
    pub last_seen_utc: Option<String>,
    pub last_state_change: Option<String>,
    pub summary: String,
    pub is_enabled: i64,
    pub agent_tls_uuid: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpsertHost {
    pub id: String,
    pub display_name: String,
    pub folder_id: String,
    pub branch_id: Option<String>,
    pub parent_host_id: Option<String>,
    pub host_type: String,
    pub ip_address: Option<String>,
    pub os_or_vendor: Option<String>,
    pub snmp_template: Option<String>,
    pub credential_id: Option<String>,
    pub check_interval_sec: i64,
    pub ttl_sec: i64,
    pub max_check_attempts: i64,
    pub tags_json: String,
    pub is_enabled: bool,
}

#[derive(Debug, Clone, FromRow)]
pub struct ApiTokenRecord {
    pub id: String,
    pub name: String,
    pub scope: String,
    pub branch_id: Option<String>,
    pub bound_host_id: Option<String>,
    pub is_active: i64,
    pub last_used_utc: Option<String>,
}

/// Inserts or updates a branch configuration.
pub async fn upsert_branch(pool: &SqlitePool, b: &NewBranch) -> Result<(), StorageError> {
    sqlx::query(
        r#"
        INSERT INTO branches (
            id, name, polling_strategy, vpn_fallback_enabled,
            proxy_host_id, proxy_ttl_sec, recovery_confirm_count
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            polling_strategy = excluded.polling_strategy,
            vpn_fallback_enabled = excluded.vpn_fallback_enabled,
            proxy_host_id = excluded.proxy_host_id,
            proxy_ttl_sec = excluded.proxy_ttl_sec,
            recovery_confirm_count = excluded.recovery_confirm_count
        "#,
    )
    .bind(&b.id)
    .bind(&b.name)
    .bind(&b.polling_strategy)
    .bind(i64::from(b.vpn_fallback_enabled))
    .bind(&b.proxy_host_id)
    .bind(b.proxy_ttl_sec)
    .bind(b.recovery_confirm_count)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get_branch(pool: &SqlitePool, id: &str) -> Result<Option<BranchRecord>, StorageError> {
    let row = sqlx::query_as::<_, BranchRecord>(
        r#"
        SELECT id, name, polling_strategy, vpn_fallback_enabled, proxy_host_id,
               proxy_ttl_sec, recovery_confirm_count, current_mode,
               consecutive_proxy_ok, last_proxy_seen_utc, last_mode_change_utc
        FROM branches WHERE id = ?1
        "#,
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn list_branches(pool: &SqlitePool) -> Result<Vec<BranchRecord>, StorageError> {
    let rows = sqlx::query_as::<_, BranchRecord>(
        r#"
        SELECT id, name, polling_strategy, vpn_fallback_enabled, proxy_host_id,
               proxy_ttl_sec, recovery_confirm_count, current_mode,
               consecutive_proxy_ok, last_proxy_seen_utc, last_mode_change_utc
        FROM branches ORDER BY name ASC
        "#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Runtime failover update payload persisted by `state-engine` onto `branches`.
#[derive(Debug, Clone)]
pub struct BranchFailoverUpdate {
    pub branch_id: String,
    pub current_mode: String,
    pub consecutive_proxy_ok: i64,
    pub last_proxy_seen_utc: Option<String>,
    pub last_mode_change_utc: Option<String>,
}

/// Updates the runtime hybrid failover state for a branch in `branches`.
pub async fn update_branch_failover_state(
    pool: &SqlitePool,
    u: &BranchFailoverUpdate,
) -> Result<(), StorageError> {
    sqlx::query(
        r#"
        UPDATE branches SET
            current_mode = ?1,
            consecutive_proxy_ok = ?2,
            last_proxy_seen_utc = ?3,
            last_mode_change_utc = ?4
        WHERE id = ?5
        "#,
    )
    .bind(&u.current_mode)
    .bind(u.consecutive_proxy_ok)
    .bind(&u.last_proxy_seen_utc)
    .bind(&u.last_mode_change_utc)
    .bind(&u.branch_id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn upsert_folder(pool: &SqlitePool, f: &NewFolder) -> Result<(), StorageError> {
    sqlx::query(
        r#"
        INSERT INTO folders (
            id, parent_folder_id, name, branch_id, default_parent_host_id,
            default_check_interval, default_contact_group_id, default_snmp_cred_id, tags_json
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
        ON CONFLICT(id) DO UPDATE SET
            parent_folder_id = excluded.parent_folder_id,
            name = excluded.name,
            branch_id = excluded.branch_id,
            default_parent_host_id = excluded.default_parent_host_id,
            default_check_interval = excluded.default_check_interval,
            default_contact_group_id = excluded.default_contact_group_id,
            default_snmp_cred_id = excluded.default_snmp_cred_id,
            tags_json = excluded.tags_json
        "#,
    )
    .bind(&f.id)
    .bind(&f.parent_folder_id)
    .bind(&f.name)
    .bind(&f.branch_id)
    .bind(&f.default_parent_host_id)
    .bind(f.default_check_interval)
    .bind(&f.default_contact_group_id)
    .bind(&f.default_snmp_cred_id)
    .bind(&f.tags_json)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn list_folders(pool: &SqlitePool) -> Result<Vec<FolderRecord>, StorageError> {
    let rows = sqlx::query_as::<_, FolderRecord>(
        r#"
        SELECT id, parent_folder_id, name, branch_id, default_parent_host_id,
               default_check_interval, default_contact_group_id, default_snmp_cred_id, tags_json
        FROM folders ORDER BY name ASC
        "#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn upsert_host(pool: &SqlitePool, h: &UpsertHost) -> Result<(), StorageError> {
    sqlx::query(
        r#"
        INSERT INTO hosts (
            id, display_name, folder_id, branch_id, parent_host_id, host_type,
            ip_address, os_or_vendor, snmp_template, credential_id,
            check_interval_sec, ttl_sec, max_check_attempts, tags_json, is_enabled
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
        ON CONFLICT(id) DO UPDATE SET
            display_name = excluded.display_name,
            folder_id = excluded.folder_id,
            branch_id = excluded.branch_id,
            parent_host_id = excluded.parent_host_id,
            host_type = excluded.host_type,
            ip_address = excluded.ip_address,
            os_or_vendor = excluded.os_or_vendor,
            snmp_template = excluded.snmp_template,
            credential_id = excluded.credential_id,
            check_interval_sec = excluded.check_interval_sec,
            ttl_sec = excluded.ttl_sec,
            max_check_attempts = excluded.max_check_attempts,
            tags_json = excluded.tags_json,
            is_enabled = excluded.is_enabled
        "#,
    )
    .bind(&h.id)
    .bind(&h.display_name)
    .bind(&h.folder_id)
    .bind(&h.branch_id)
    .bind(&h.parent_host_id)
    .bind(&h.host_type)
    .bind(&h.ip_address)
    .bind(&h.os_or_vendor)
    .bind(&h.snmp_template)
    .bind(&h.credential_id)
    .bind(h.check_interval_sec)
    .bind(h.ttl_sec)
    .bind(h.max_check_attempts)
    .bind(&h.tags_json)
    .bind(i64::from(h.is_enabled))
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get_host(pool: &SqlitePool, id: &str) -> Result<Option<HostRecord>, StorageError> {
    let row = sqlx::query_as::<_, HostRecord>(
        r#"
        SELECT id, display_name, folder_id, branch_id, parent_host_id, host_type,
               ip_address, os_or_vendor, snmp_template, credential_id,
               check_interval_sec, ttl_sec, max_check_attempts, tags_json,
               state, state_type, current_attempt, is_flapping, is_acknowledged,
               ack_by, ack_comment, last_source, last_seen_utc, last_state_change,
               summary, is_enabled, agent_tls_uuid
        FROM hosts WHERE id = ?1
        "#,
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn list_hosts(pool: &SqlitePool) -> Result<Vec<HostRecord>, StorageError> {
    let rows = sqlx::query_as::<_, HostRecord>(
        r#"
        SELECT id, display_name, folder_id, branch_id, parent_host_id, host_type,
               ip_address, os_or_vendor, snmp_template, credential_id,
               check_interval_sec, ttl_sec, max_check_attempts, tags_json,
               state, state_type, current_attempt, is_flapping, is_acknowledged,
               ack_by, ack_comment, last_source, last_seen_utc, last_state_change,
               summary, is_enabled, agent_tls_uuid
        FROM hosts ORDER BY id ASC
        "#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn delete_host(pool: &SqlitePool, id: &str) -> Result<u64, StorageError> {
    let res = sqlx::query("DELETE FROM hosts WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

/// Returns the parsed `last_seen_utc` for a host, used to guard against historical buffer replays.
pub async fn get_host_last_seen_utc(
    pool: &SqlitePool,
    host_id: &str,
) -> Result<Option<DateTime<Utc>>, StorageError> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT last_seen_utc FROM hosts WHERE id = ?1")
            .bind(host_id)
            .fetch_optional(pool)
            .await?;

    let Some((Some(ts_str),)) = row else {
        return Ok(None);
    };

    Ok(DateTime::parse_from_rfc3339(&ts_str)
        .ok()
        .map(|dt| dt.with_timezone(&Utc)))
}

/// Encrypts a secret JSON/text payload via AES-256-GCM and stores it in `encrypted_credentials`.
pub async fn upsert_encrypted_credential(
    pool: &SqlitePool,
    cipher: &CredentialCipher,
    id: &str,
    name: &str,
    cred_type: &str,
    plaintext_secret: &str,
) -> Result<(), StorageError> {
    let ciphertext_b64 = cipher.encrypt_str(plaintext_secret)?;
    sqlx::query(
        r#"
        INSERT INTO encrypted_credentials (id, name, cred_type, ciphertext_b64)
        VALUES (?1, ?2, ?3, ?4)
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            cred_type = excluded.cred_type,
            ciphertext_b64 = excluded.ciphertext_b64,
            updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
        "#,
    )
    .bind(id)
    .bind(name)
    .bind(cred_type)
    .bind(ciphertext_b64)
    .execute(pool)
    .await?;
    Ok(())
}

/// Fetches and decrypts a credential payload from `encrypted_credentials`.
pub async fn get_decrypted_credential(
    pool: &SqlitePool,
    cipher: &CredentialCipher,
    id: &str,
) -> Result<Option<(String, String)>, StorageError> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT cred_type, ciphertext_b64 FROM encrypted_credentials WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;

    match row {
        Some((cred_type, ciphertext_b64)) => {
            let plain = cipher.decrypt_str(&ciphertext_b64)?;
            Ok(Some((cred_type, plain)))
        }
        None => Ok(None),
    }
}

/// Registers a new push/proxy/enrollment API token storing only its SHA-256 hash.
pub async fn insert_api_token(
    pool: &SqlitePool,
    id: &str,
    name: &str,
    raw_token: &str,
    scope: &str,
    branch_id: Option<&str>,
    bound_host_id: Option<&str>,
) -> Result<(), StorageError> {
    let token_hash = sha256_hex(raw_token);
    sqlx::query(
        r#"
        INSERT INTO api_tokens (id, name, token_hash, scope, branch_id, bound_host_id, is_active)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)
        "#,
    )
    .bind(id)
    .bind(name)
    .bind(token_hash)
    .bind(scope)
    .bind(branch_id)
    .bind(bound_host_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Validates a raw bearer token against active SHA-256 hashes in `api_tokens`.
pub async fn verify_api_token(
    pool: &SqlitePool,
    raw_token: &str,
) -> Result<Option<ApiTokenRecord>, StorageError> {
    let token_hash = sha256_hex(raw_token);
    let mut record = sqlx::query_as::<_, ApiTokenRecord>(
        r#"
        SELECT id, name, scope, branch_id, bound_host_id, is_active, last_used_utc
        FROM api_tokens
        WHERE token_hash = ?1 AND is_active = 1
        "#,
    )
    .bind(&token_hash)
    .fetch_optional(pool)
    .await?;

    if let Some(ref mut tok) = record {
        let now_str = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        sqlx::query("UPDATE api_tokens SET last_used_utc = ?1 WHERE id = ?2")
            .bind(&now_str)
            .bind(&tok.id)
            .execute(pool)
            .await?;
        tok.last_used_utc = Some(now_str);
    }

    Ok(record)
}

/// Live host state payload persisted by `state-engine`.
#[derive(Debug, Clone)]
pub struct HostLiveStateUpdate {
    pub host_id: String,
    pub state: i64,
    pub state_type: String,
    pub current_attempt: i64,
    pub is_flapping: bool,
    pub is_acknowledged: bool,
    pub ack_by: Option<String>,
    pub ack_comment: Option<String>,
    pub last_source: Option<String>,
    pub last_seen_utc: Option<String>,
    pub last_state_change: Option<String>,
    pub summary: String,
}

/// Updates only the runtime monitoring state columns on `hosts`.
pub async fn update_host_live_state(
    pool: &SqlitePool,
    u: &HostLiveStateUpdate,
) -> Result<(), StorageError> {
    sqlx::query(
        r#"
        UPDATE hosts SET
            state = ?1,
            state_type = ?2,
            current_attempt = ?3,
            is_flapping = ?4,
            is_acknowledged = ?5,
            ack_by = ?6,
            ack_comment = ?7,
            last_source = ?8,
            last_seen_utc = ?9,
            last_state_change = ?10,
            summary = ?11
        WHERE id = ?12
        "#,
    )
    .bind(u.state)
    .bind(&u.state_type)
    .bind(u.current_attempt)
    .bind(i64::from(u.is_flapping))
    .bind(i64::from(u.is_acknowledged))
    .bind(&u.ack_by)
    .bind(&u.ack_comment)
    .bind(&u.last_source)
    .bind(&u.last_seen_utc)
    .bind(&u.last_state_change)
    .bind(&u.summary)
    .bind(&u.host_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Persisted live service row in `services_current`.
#[derive(Debug, Clone, FromRow)]
pub struct ServiceCurrentRecord {
    pub host_id: String,
    pub service_name: String,
    pub state: i64,
    pub state_type: String,
    pub current_attempt: i64,
    pub is_flapping: i64,
    pub is_acknowledged: i64,
    pub ack_by: Option<String>,
    pub ack_comment: Option<String>,
    pub summary: String,
    pub metrics_json: String,
    pub last_source: Option<String>,
    pub last_check_utc: String,
    pub last_state_change: String,
}

/// Live service state payload upserted by `state-engine`.
#[derive(Debug, Clone)]
pub struct UpsertServiceCurrent {
    pub host_id: String,
    pub service_name: String,
    pub state: i64,
    pub state_type: String,
    pub current_attempt: i64,
    pub is_flapping: bool,
    pub is_acknowledged: bool,
    pub ack_by: Option<String>,
    pub ack_comment: Option<String>,
    pub summary: String,
    pub metrics_json: String,
    pub last_source: Option<String>,
    pub last_check_utc: String,
    pub last_state_change: String,
}

/// Inserts or updates a live service entry in `services_current`.
pub async fn upsert_service_current(
    pool: &SqlitePool,
    s: &UpsertServiceCurrent,
) -> Result<(), StorageError> {
    sqlx::query(
        r#"
        INSERT INTO services_current (
            host_id, service_name, state, state_type, current_attempt,
            is_flapping, is_acknowledged, ack_by, ack_comment, summary,
            metrics_json, last_source, last_check_utc, last_state_change
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
        ON CONFLICT(host_id, service_name) DO UPDATE SET
            state = excluded.state,
            state_type = excluded.state_type,
            current_attempt = excluded.current_attempt,
            is_flapping = excluded.is_flapping,
            is_acknowledged = excluded.is_acknowledged,
            ack_by = excluded.ack_by,
            ack_comment = excluded.ack_comment,
            summary = excluded.summary,
            metrics_json = excluded.metrics_json,
            last_source = excluded.last_source,
            last_check_utc = excluded.last_check_utc,
            last_state_change = excluded.last_state_change
        "#,
    )
    .bind(&s.host_id)
    .bind(&s.service_name)
    .bind(s.state)
    .bind(&s.state_type)
    .bind(s.current_attempt)
    .bind(i64::from(s.is_flapping))
    .bind(i64::from(s.is_acknowledged))
    .bind(&s.ack_by)
    .bind(&s.ack_comment)
    .bind(&s.summary)
    .bind(&s.metrics_json)
    .bind(&s.last_source)
    .bind(&s.last_check_utc)
    .bind(&s.last_state_change)
    .execute(pool)
    .await?;
    Ok(())
}

/// Fetches all rows from `services_current` for initial `state-engine` hydration.
pub async fn list_services_current(
    pool: &SqlitePool,
) -> Result<Vec<ServiceCurrentRecord>, StorageError> {
    let rows = sqlx::query_as::<_, ServiceCurrentRecord>(
        r#"
        SELECT host_id, service_name, state, state_type, current_attempt,
               is_flapping, is_acknowledged, ack_by, ack_comment, summary,
               metrics_json, last_source, last_check_utc, last_state_change
        FROM services_current
        ORDER BY host_id ASC, service_name ASC
        "#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Historical state transition record stored in `state_events`.
#[derive(Debug, Clone, FromRow)]
pub struct StateEventRecord {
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

/// New state transition event payload inserted into `state_events`.
#[derive(Debug, Clone)]
pub struct NewStateEvent {
    pub occurred_utc: String,
    pub host_id: String,
    pub service_name: Option<String>,
    pub prev_state: i64,
    pub new_state: i64,
    pub state_type: String,
    pub source: String,
    pub summary: String,
}

/// Appends a state transition record into `state_events`.
pub async fn insert_state_event(pool: &SqlitePool, ev: &NewStateEvent) -> Result<(), StorageError> {
    sqlx::query(
        r#"
        INSERT INTO state_events (
            occurred_utc, host_id, service_name, prev_state,
            new_state, state_type, source, summary
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
        "#,
    )
    .bind(&ev.occurred_utc)
    .bind(&ev.host_id)
    .bind(&ev.service_name)
    .bind(ev.prev_state)
    .bind(ev.new_state)
    .bind(&ev.state_type)
    .bind(&ev.source)
    .bind(&ev.summary)
    .execute(pool)
    .await?;
    Ok(())
}

/// Lists state events for a host ordered newest-first.
pub async fn list_state_events_for_host(
    pool: &SqlitePool,
    host_id: &str,
) -> Result<Vec<StateEventRecord>, StorageError> {
    let rows = sqlx::query_as::<_, StateEventRecord>(
        r#"
        SELECT id, occurred_utc, host_id, service_name, prev_state,
               new_state, state_type, source, summary
        FROM state_events
        WHERE host_id = ?1
        ORDER BY id DESC
        "#,
    )
    .bind(host_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::db::init_in_memory_pool;

    #[tokio::test]
    async fn crud_branch_folder_host_and_encrypted_credential() {
        let pool = init_in_memory_pool().await.expect("pool");
        let cipher = CredentialCipher::from_bytes([7u8; 32]);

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
        .expect("branch");

        upsert_folder(
            &pool,
            &NewFolder {
                id: "f-sby".to_string(),
                parent_folder_id: Some("root".to_string()),
                name: "Surabaya".to_string(),
                branch_id: Some("depo-sby".to_string()),
                default_parent_host_id: None,
                default_check_interval: Some(60),
                default_contact_group_id: None,
                default_snmp_cred_id: None,
                tags_json: r#"{"tier":"branch"}"#.to_string(),
            },
        )
        .await
        .expect("folder");

        upsert_encrypted_credential(
            &pool,
            &cipher,
            "cred-snmp-1",
            "SBY SNMP",
            "snmp_v2c",
            r#"{"community":"private_sby"}"#,
        )
        .await
        .expect("cred");

        let decrypted = get_decrypted_credential(&pool, &cipher, "cred-snmp-1")
            .await
            .expect("get cred")
            .expect("exists");
        assert_eq!(decrypted.0, "snmp_v2c");
        assert!(decrypted.1.contains("private_sby"));

        upsert_host(
            &pool,
            &UpsertHost {
                id: "sby-gw-01".to_string(),
                display_name: "Router SBY".to_string(),
                folder_id: "f-sby".to_string(),
                branch_id: Some("depo-sby".to_string()),
                parent_host_id: None,
                host_type: "snmp_device".to_string(),
                ip_address: Some("10.10.1.1".to_string()),
                os_or_vendor: Some("mikrotik".to_string()),
                snmp_template: Some("mikrotik".to_string()),
                credential_id: Some("cred-snmp-1".to_string()),
                check_interval_sec: 60,
                ttl_sec: 180,
                max_check_attempts: 3,
                tags_json: "{}".to_string(),
                is_enabled: true,
            },
        )
        .await
        .expect("host");

        let host = get_host(&pool, "sby-gw-01").await.expect("get").expect("some");
        assert_eq!(host.display_name, "Router SBY");
        assert_eq!(list_hosts(&pool).await.expect("list").len(), 1);
        assert_eq!(delete_host(&pool, "sby-gw-01").await.expect("delete"), 1);
    }

    #[tokio::test]
    async fn api_token_verification_uses_sha256_hash() {
        let pool = init_in_memory_pool().await.expect("pool");
        insert_api_token(
            &pool,
            "tok-1",
            "Agent Kasir",
            "secret-raw-token",
            "agent_push",
            None,
            Some("kasir-01"),
        )
        .await
        .expect("insert token");

        let wrong = verify_api_token(&pool, "wrong-token").await.expect("verify");
        assert!(wrong.is_none());

        let valid = verify_api_token(&pool, "secret-raw-token")
            .await
            .expect("verify")
            .expect("token found");
        assert_eq!(valid.scope, "agent_push");
        assert_eq!(valid.bound_host_id.as_deref(), Some("kasir-01"));
        assert!(valid.last_used_utc.is_some());
    }
}
