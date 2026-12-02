//! Repositories for Users/RBAC, Contact Groups, Timeperiods, Notification Channels/Rules/Spooler,
//! folder scope isolation, and masked credential metadata.

use crate::StorageError;
use crate::crypto::CredentialCipher;
use crate::repo::list_folders;
use sqlx::{FromRow, SqlitePool};
use std::collections::{HashMap, HashSet, VecDeque};

#[derive(Debug, Clone, FromRow)]
pub struct UserRecord {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub password_hash: String,
    pub role: String,
    pub is_active: i64,
    pub email: Option<String>,
    pub telegram_chat_id: Option<String>,
    pub whatsapp_target: Option<String>,
    pub personal_timeperiod: String,
    pub notify_telegram: i64,
    pub notify_whatsapp: i64,
    pub notify_email: i64,
}

#[derive(Debug, Clone)]
pub struct UpsertUser {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub password_hash: String,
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

pub async fn upsert_user(pool: &SqlitePool, u: &UpsertUser) -> Result<(), StorageError> {
    sqlx::query(
        r#"
        INSERT INTO users (
            id, username, display_name, password_hash, role, is_active,
            email, telegram_chat_id, whatsapp_target, personal_timeperiod,
            notify_telegram, notify_whatsapp, notify_email
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
        ON CONFLICT(id) DO UPDATE SET
            username = excluded.username,
            display_name = excluded.display_name,
            password_hash = excluded.password_hash,
            role = excluded.role,
            is_active = excluded.is_active,
            email = excluded.email,
            telegram_chat_id = excluded.telegram_chat_id,
            whatsapp_target = excluded.whatsapp_target,
            personal_timeperiod = excluded.personal_timeperiod,
            notify_telegram = excluded.notify_telegram,
            notify_whatsapp = excluded.notify_whatsapp,
            notify_email = excluded.notify_email,
            updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
        "#,
    )
    .bind(&u.id)
    .bind(&u.username)
    .bind(&u.display_name)
    .bind(&u.password_hash)
    .bind(&u.role)
    .bind(i64::from(u.is_active))
    .bind(&u.email)
    .bind(&u.telegram_chat_id)
    .bind(&u.whatsapp_target)
    .bind(&u.personal_timeperiod)
    .bind(i64::from(u.notify_telegram))
    .bind(i64::from(u.notify_whatsapp))
    .bind(i64::from(u.notify_email))
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get_user_by_username(
    pool: &SqlitePool,
    username: &str,
) -> Result<Option<UserRecord>, StorageError> {
    let row = sqlx::query_as::<_, UserRecord>(
        r#"
        SELECT id, username, display_name, password_hash, role, is_active,
               email, telegram_chat_id, whatsapp_target, personal_timeperiod,
               notify_telegram, notify_whatsapp, notify_email
        FROM users WHERE username = ?1
        "#,
    )
    .bind(username)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn get_user_by_id(
    pool: &SqlitePool,
    user_id: &str,
) -> Result<Option<UserRecord>, StorageError> {
    let row = sqlx::query_as::<_, UserRecord>(
        r#"
        SELECT id, username, display_name, password_hash, role, is_active,
               email, telegram_chat_id, whatsapp_target, personal_timeperiod,
               notify_telegram, notify_whatsapp, notify_email
        FROM users WHERE id = ?1
        "#,
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn list_users(pool: &SqlitePool) -> Result<Vec<UserRecord>, StorageError> {
    let rows = sqlx::query_as::<_, UserRecord>(
        r#"
        SELECT id, username, display_name, password_hash, role, is_active,
               email, telegram_chat_id, whatsapp_target, personal_timeperiod,
               notify_telegram, notify_whatsapp, notify_email
        FROM users ORDER BY username ASC
        "#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn set_user_folder_scopes(
    pool: &SqlitePool,
    user_id: &str,
    folder_ids: &[String],
) -> Result<(), StorageError> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM user_folder_scopes WHERE user_id = ?1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    for fid in folder_ids {
        sqlx::query("INSERT INTO user_folder_scopes (user_id, folder_id) VALUES (?1, ?2)")
            .bind(user_id)
            .bind(fid)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn list_user_folder_scopes(
    pool: &SqlitePool,
    user_id: &str,
) -> Result<Vec<String>, StorageError> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT folder_id FROM user_folder_scopes WHERE user_id = ?1")
            .bind(user_id)
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

/// Expands directly assigned `user_folder_scopes` to include all descendant subfolders.
pub async fn resolve_accessible_folder_ids(
    pool: &SqlitePool,
    user_id: &str,
) -> Result<HashSet<String>, StorageError> {
    let direct = list_user_folder_scopes(pool, user_id).await?;
    if direct.is_empty() {
        return Ok(HashSet::new());
    }
    let all_folders = list_folders(pool).await?;
    let mut children: HashMap<String, Vec<String>> = HashMap::new();
    for f in all_folders {
        if let Some(pid) = f.parent_folder_id {
            children.entry(pid).or_default().push(f.id);
        }
    }

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    for fid in direct {
        if visited.insert(fid.clone()) {
            queue.push_back(fid);
        }
    }
    while let Some(curr) = queue.pop_front() {
        if let Some(kids) = children.get(&curr) {
            for k in kids {
                if visited.insert(k.clone()) {
                    queue.push_back(k.clone());
                }
            }
        }
    }
    Ok(visited)
}

#[derive(Debug, Clone, FromRow)]
pub struct ContactGroupRecord {
    pub id: String,
    pub name: String,
    pub description: String,
}

pub async fn upsert_contact_group(
    pool: &SqlitePool,
    id: &str,
    name: &str,
    description: &str,
) -> Result<(), StorageError> {
    sqlx::query(
        r#"
        INSERT INTO contact_groups (id, name, description)
        VALUES (?1, ?2, ?3)
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            description = excluded.description
        "#,
    )
    .bind(id)
    .bind(name)
    .bind(description)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn add_contact_group_member(
    pool: &SqlitePool,
    group_id: &str,
    user_id: &str,
) -> Result<(), StorageError> {
    sqlx::query(
        "INSERT OR IGNORE INTO contact_group_members (group_id, user_id) VALUES (?1, ?2)",
    )
    .bind(group_id)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn list_users_in_contact_group(
    pool: &SqlitePool,
    group_id: &str,
) -> Result<Vec<UserRecord>, StorageError> {
    let rows = sqlx::query_as::<_, UserRecord>(
        r#"
        SELECT u.id, u.username, u.display_name, u.password_hash, u.role, u.is_active,
               u.email, u.telegram_chat_id, u.whatsapp_target, u.personal_timeperiod,
               u.notify_telegram, u.notify_whatsapp, u.notify_email
        FROM users u
        INNER JOIN contact_group_members m ON m.user_id = u.id
        WHERE m.group_id = ?1 AND u.is_active = 1
        ORDER BY u.username ASC
        "#,
    )
    .bind(group_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn list_contact_group_ids_for_user(
    pool: &SqlitePool,
    user_id: &str,
) -> Result<HashSet<String>, StorageError> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT group_id FROM contact_group_members WHERE user_id = ?1")
            .bind(user_id)
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

/// Resolves the effective inherited `default_contact_group_id` for every folder ID in `folders`.
pub async fn resolve_folder_contact_groups(
    pool: &SqlitePool,
) -> Result<HashMap<String, Option<String>>, StorageError> {
    let folders = list_folders(pool).await?;
    let by_id: HashMap<String, (Option<String>, Option<String>)> = folders
        .into_iter()
        .map(|f| (f.id, (f.parent_folder_id, f.default_contact_group_id)))
        .collect();

    let mut resolved = HashMap::with_capacity(by_id.len());
    for fid in by_id.keys() {
        let mut curr = Some(fid.clone());
        let mut seen = HashSet::new();
        let mut found = None;
        while let Some(id) = curr {
            if !seen.insert(id.clone()) {
                break;
            }
            if let Some((parent, cg)) = by_id.get(&id) {
                if cg.is_some() {
                    found = cg.clone();
                    break;
                }
                curr = parent.clone();
            } else {
                break;
            }
        }
        resolved.insert(fid.clone(), found);
    }
    Ok(resolved)
}

#[derive(Debug, Clone, FromRow)]
pub struct TimeperiodRecord {
    pub id: String,
    pub name: String,
    pub rules_json: String,
}

pub async fn upsert_timeperiod(
    pool: &SqlitePool,
    id: &str,
    name: &str,
    rules_json: &str,
) -> Result<(), StorageError> {
    sqlx::query(
        r#"
        INSERT INTO timeperiods (id, name, rules_json)
        VALUES (?1, ?2, ?3)
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            rules_json = excluded.rules_json
        "#,
    )
    .bind(id)
    .bind(name)
    .bind(rules_json)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get_timeperiod(
    pool: &SqlitePool,
    id: &str,
) -> Result<Option<TimeperiodRecord>, StorageError> {
    let row = sqlx::query_as::<_, TimeperiodRecord>(
        "SELECT id, name, rules_json FROM timeperiods WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn list_timeperiods(pool: &SqlitePool) -> Result<Vec<TimeperiodRecord>, StorageError> {
    let rows = sqlx::query_as::<_, TimeperiodRecord>(
        "SELECT id, name, rules_json FROM timeperiods ORDER BY id ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

#[derive(Debug, Clone, FromRow)]
pub struct NotificationChannelRecord {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub config_json: String,
    pub secret_b64: String,
    pub is_enabled: i64,
}

#[derive(Debug, Clone)]
pub struct UpsertNotificationChannel {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub config_json: String,
    pub plaintext_secret: String,
    pub is_enabled: bool,
}

pub async fn upsert_notification_channel(
    pool: &SqlitePool,
    cipher: &CredentialCipher,
    c: &UpsertNotificationChannel,
) -> Result<(), StorageError> {
    let secret_b64 = cipher.encrypt_str(&c.plaintext_secret)?;
    sqlx::query(
        r#"
        INSERT INTO notification_channels (id, name, provider, config_json, secret_b64, is_enabled)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6)
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            provider = excluded.provider,
            config_json = excluded.config_json,
            secret_b64 = excluded.secret_b64,
            is_enabled = excluded.is_enabled
        "#,
    )
    .bind(&c.id)
    .bind(&c.name)
    .bind(&c.provider)
    .bind(&c.config_json)
    .bind(secret_b64)
    .bind(i64::from(c.is_enabled))
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get_notification_channel(
    pool: &SqlitePool,
    id: &str,
) -> Result<Option<NotificationChannelRecord>, StorageError> {
    let row = sqlx::query_as::<_, NotificationChannelRecord>(
        r#"
        SELECT id, name, provider, config_json, secret_b64, is_enabled
        FROM notification_channels WHERE id = ?1
        "#,
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn list_notification_channels(
    pool: &SqlitePool,
) -> Result<Vec<NotificationChannelRecord>, StorageError> {
    let rows = sqlx::query_as::<_, NotificationChannelRecord>(
        r#"
        SELECT id, name, provider, config_json, secret_b64, is_enabled
        FROM notification_channels ORDER BY name ASC
        "#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

#[derive(Debug, Clone, FromRow)]
pub struct NotificationRuleRecord {
    pub id: String,
    pub priority: i64,
    pub name: String,
    pub is_enabled: i64,
    pub match_json: String,
    pub timeperiod_id: String,
    pub channel_id: String,
    pub contact_group_id: String,
    pub escalate_after_min: i64,
    pub bulk_window_sec: i64,
}

#[derive(Debug, Clone)]
pub struct UpsertNotificationRule {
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

pub async fn upsert_notification_rule(
    pool: &SqlitePool,
    r: &UpsertNotificationRule,
) -> Result<(), StorageError> {
    sqlx::query(
        r#"
        INSERT INTO notification_rules (
            id, priority, name, is_enabled, match_json, timeperiod_id,
            channel_id, contact_group_id, escalate_after_min, bulk_window_sec
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
        ON CONFLICT(id) DO UPDATE SET
            priority = excluded.priority,
            name = excluded.name,
            is_enabled = excluded.is_enabled,
            match_json = excluded.match_json,
            timeperiod_id = excluded.timeperiod_id,
            channel_id = excluded.channel_id,
            contact_group_id = excluded.contact_group_id,
            escalate_after_min = excluded.escalate_after_min,
            bulk_window_sec = excluded.bulk_window_sec
        "#,
    )
    .bind(&r.id)
    .bind(r.priority)
    .bind(&r.name)
    .bind(i64::from(r.is_enabled))
    .bind(&r.match_json)
    .bind(&r.timeperiod_id)
    .bind(&r.channel_id)
    .bind(&r.contact_group_id)
    .bind(r.escalate_after_min)
    .bind(r.bulk_window_sec)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn list_enabled_notification_rules(
    pool: &SqlitePool,
) -> Result<Vec<NotificationRuleRecord>, StorageError> {
    let rows = sqlx::query_as::<_, NotificationRuleRecord>(
        r#"
        SELECT id, priority, name, is_enabled, match_json, timeperiod_id,
               channel_id, contact_group_id, escalate_after_min, bulk_window_sec
        FROM notification_rules
        WHERE is_enabled = 1
        ORDER BY priority ASC, id ASC
        "#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

#[derive(Debug, Clone, FromRow)]
pub struct SpoolerRecord {
    pub id: i64,
    pub rule_id: String,
    pub channel_id: String,
    pub recipient: String,
    pub subject: String,
    pub body_text: String,
    pub body_html: Option<String>,
    pub status: String,
    pub retry_count: i64,
    pub next_retry_utc: String,
    pub last_error: Option<String>,
    pub sent_at_utc: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewSpoolerItem {
    pub rule_id: String,
    pub channel_id: String,
    pub recipient: String,
    pub subject: String,
    pub body_text: String,
    pub body_html: Option<String>,
    pub next_retry_utc: String,
}

pub async fn enqueue_spooler_item(
    pool: &SqlitePool,
    item: &NewSpoolerItem,
) -> Result<i64, StorageError> {
    let res = sqlx::query(
        r#"
        INSERT INTO notification_spooler (
            rule_id, channel_id, recipient, subject, body_text, body_html,
            status, retry_count, next_retry_utc
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'PENDING', 0, ?7)
        "#,
    )
    .bind(&item.rule_id)
    .bind(&item.channel_id)
    .bind(&item.recipient)
    .bind(&item.subject)
    .bind(&item.body_text)
    .bind(&item.body_html)
    .bind(&item.next_retry_utc)
    .execute(pool)
    .await?;
    Ok(res.last_insert_rowid())
}

pub async fn fetch_due_spooler_items(
    pool: &SqlitePool,
    now_utc: &str,
    limit: i64,
) -> Result<Vec<SpoolerRecord>, StorageError> {
    let rows = sqlx::query_as::<_, SpoolerRecord>(
        r#"
        SELECT id, rule_id, channel_id, recipient, subject, body_text, body_html,
               status, retry_count, next_retry_utc, last_error, sent_at_utc
        FROM notification_spooler
        WHERE status = 'PENDING' AND next_retry_utc <= ?1
        ORDER BY id ASC
        LIMIT ?2
        "#,
    )
    .bind(now_utc)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn mark_spooler_sent(
    pool: &SqlitePool,
    id: i64,
    sent_at_utc: &str,
) -> Result<(), StorageError> {
    sqlx::query(
        "UPDATE notification_spooler SET status = 'SENT', sent_at_utc = ?1, last_error = NULL WHERE id = ?2",
    )
    .bind(sent_at_utc)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn mark_spooler_retry_or_failed(
    pool: &SqlitePool,
    id: i64,
    new_retry_count: i64,
    next_retry_utc: &str,
    last_error: &str,
    max_retries: i64,
) -> Result<(), StorageError> {
    let status = if new_retry_count >= max_retries {
        "FAILED"
    } else {
        "PENDING"
    };
    sqlx::query(
        r#"
        UPDATE notification_spooler
        SET status = ?1, retry_count = ?2, next_retry_utc = ?3, last_error = ?4
        WHERE id = ?5
        "#,
    )
    .bind(status)
    .bind(new_retry_count)
    .bind(next_retry_utc)
    .bind(last_error)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn list_spooler_logs(
    pool: &SqlitePool,
    limit: i64,
) -> Result<Vec<SpoolerRecord>, StorageError> {
    let rows = sqlx::query_as::<_, SpoolerRecord>(
        r#"
        SELECT id, rule_id, channel_id, recipient, subject, body_text, body_html,
               status, retry_count, next_retry_utc, last_error, sent_at_utc
        FROM notification_spooler
        ORDER BY id DESC
        LIMIT ?1
        "#,
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

#[derive(Debug, Clone, FromRow)]
pub struct EncryptedCredentialSummary {
    pub id: String,
    pub name: String,
    pub cred_type: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Lists encrypted credential metadata without ever fetching or returning `ciphertext_b64`.
pub async fn list_encrypted_credentials_masked(
    pool: &SqlitePool,
) -> Result<Vec<EncryptedCredentialSummary>, StorageError> {
    let rows = sqlx::query_as::<_, EncryptedCredentialSummary>(
        "SELECT id, name, cred_type, created_at, updated_at FROM encrypted_credentials ORDER BY name ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Marks a host (or specific service) as acknowledged in SQLite.
pub async fn acknowledge_target(
    pool: &SqlitePool,
    host_id: &str,
    service_name: Option<&str>,
    ack_by: &str,
    comment: &str,
) -> Result<u64, StorageError> {
    let res = match service_name {
        Some(svc) => {
            sqlx::query(
                r#"
                UPDATE services_current
                SET is_acknowledged = 1, ack_by = ?1, ack_comment = ?2
                WHERE host_id = ?3 AND service_name = ?4
                "#,
            )
            .bind(ack_by)
            .bind(comment)
            .bind(host_id)
            .bind(svc)
            .execute(pool)
            .await?
        }
        None => {
            sqlx::query(
                r#"
                UPDATE hosts
                SET is_acknowledged = 1, ack_by = ?1, ack_comment = ?2
                WHERE id = ?3
                "#,
            )
            .bind(ack_by)
            .bind(comment)
            .bind(host_id)
            .execute(pool)
            .await?
        }
    };
    Ok(res.rows_affected())
}

/// Returns `(still_in_problem, is_acknowledged)` for escalation checks.
pub async fn check_escalation_target_status(
    pool: &SqlitePool,
    host_id: &str,
    service_name: Option<&str>,
) -> Result<(bool, bool), StorageError> {
    match service_name {
        Some(svc) => {
            let row: Option<(i64, i64)> = sqlx::query_as(
                "SELECT state, is_acknowledged FROM services_current WHERE host_id = ?1 AND service_name = ?2",
            )
            .bind(host_id)
            .bind(svc)
            .fetch_optional(pool)
            .await?;
            Ok(match row {
                Some((state, ack)) => (state != 0 && state != 4, ack != 0),
                None => (false, false),
            })
        }
        None => {
            let row: Option<(i64, i64)> =
                sqlx::query_as("SELECT state, is_acknowledged FROM hosts WHERE id = ?1")
                    .bind(host_id)
                    .fetch_optional(pool)
                    .await?;
            Ok(match row {
                Some((state, ack)) => (state != 0 && state != 4, ack != 0),
                None => (false, false),
            })
        }
    }
}
