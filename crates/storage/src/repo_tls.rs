//! Repositories for Checkmk agent mTLS PKI state, host registrations, and HW/SW inventory.

use crate::StorageError;
use crate::crypto::CredentialCipher;
use chrono::{DateTime, Utc};
use shared_proto::inventory::HostInventorySnapshot;
use sqlx::{FromRow, SqlitePool};

const CA_KEY_AAD: &[u8] = b"agent_ca_key";
const SITE_KEY_AAD: &[u8] = b"agent_site_key";

#[derive(Debug, Clone)]
pub struct AgentCaStateRecord {
    pub ca_cert_pem: String,
    pub ca_key_pkcs8_der: Vec<u8>,
    pub site_cert_pem: String,
    pub site_key_pkcs8_der: Vec<u8>,
}

#[derive(Debug, Clone, FromRow)]
struct RawCaStateRow {
    ca_cert_pem: String,
    ca_key_encrypted: Vec<u8>,
    site_cert_pem: String,
    site_key_encrypted: Vec<u8>,
}

#[derive(Debug, Clone, FromRow)]
pub struct AgentTlsRegistration {
    pub uuid: String,
    pub host_id: String,
    pub agent_cert_pem: String,
    pub registered_at: String,
    pub renewed_at: String,
}

#[derive(Debug, Clone)]
pub struct HostInventoryRecord {
    pub host_id: String,
    pub total_entries: i64,
    pub inventory: HostInventorySnapshot,
    pub updated_at_utc: String,
}

#[derive(Debug, Clone, FromRow)]
struct RawInventoryRow {
    host_id: String,
    total_entries: i64,
    inventory_json: String,
    updated_at_utc: String,
}

/// Loads and decrypts the singleton internal CA and site certificate/keypair, if initialized.
pub async fn load_agent_ca_state(
    pool: &SqlitePool,
    cipher: &CredentialCipher,
) -> Result<Option<AgentCaStateRecord>, StorageError> {
    let row = sqlx::query_as::<_, RawCaStateRow>(
        r#"
        SELECT ca_cert_pem, ca_key_encrypted, site_cert_pem, site_key_encrypted
        FROM agent_ca_state WHERE id = 1
        "#,
    )
    .fetch_optional(pool)
    .await?;

    let Some(r) = row else {
        return Ok(None);
    };

    let ca_key_pkcs8_der = cipher.decrypt_bytes_with_aad(&r.ca_key_encrypted, CA_KEY_AAD)?;
    let site_key_pkcs8_der = cipher.decrypt_bytes_with_aad(&r.site_key_encrypted, SITE_KEY_AAD)?;

    Ok(Some(AgentCaStateRecord {
        ca_cert_pem: r.ca_cert_pem,
        ca_key_pkcs8_der,
        site_cert_pem: r.site_cert_pem,
        site_key_pkcs8_der,
    }))
}

/// Encrypts and persists the singleton internal CA and site certificate/keypair.
pub async fn save_agent_ca_state(
    pool: &SqlitePool,
    cipher: &CredentialCipher,
    ca_cert_pem: &str,
    ca_key_pkcs8_der: &[u8],
    site_cert_pem: &str,
    site_key_pkcs8_der: &[u8],
) -> Result<(), StorageError> {
    let ca_key_enc = cipher.encrypt_bytes_with_aad(ca_key_pkcs8_der, CA_KEY_AAD)?;
    let site_key_enc = cipher.encrypt_bytes_with_aad(site_key_pkcs8_der, SITE_KEY_AAD)?;

    sqlx::query(
        r#"
        INSERT INTO agent_ca_state (id, ca_cert_pem, ca_key_encrypted, site_cert_pem, site_key_encrypted)
        VALUES (1, ?1, ?2, ?3, ?4)
        ON CONFLICT(id) DO UPDATE SET
            ca_cert_pem = excluded.ca_cert_pem,
            ca_key_encrypted = excluded.ca_key_encrypted,
            site_cert_pem = excluded.site_cert_pem,
            site_key_encrypted = excluded.site_key_encrypted
        "#,
    )
    .bind(ca_cert_pem)
    .bind(ca_key_enc)
    .bind(site_cert_pem)
    .bind(site_key_enc)
    .execute(pool)
    .await?;
    Ok(())
}

/// Binds an agent mTLS registration UUID and certificate to a matching host (`id` or `display_name`).
/// Returns `Ok(Some(matched_host_id))` on success, or `Ok(None)` if no host matches.
pub async fn bind_host_tls_registration(
    pool: &SqlitePool,
    host_name_or_id: &str,
    uuid: &str,
    agent_cert_pem: &str,
) -> Result<Option<String>, StorageError> {
    let clean_name = host_name_or_id.trim();
    let clean_uuid = uuid.trim().to_ascii_lowercase();
    if clean_name.is_empty() || clean_uuid.is_empty() {
        return Ok(None);
    }

    let host_id: Option<String> = sqlx::query_scalar(
        r#"
        SELECT id FROM hosts
        WHERE LOWER(id) = LOWER(?1) OR LOWER(display_name) = LOWER(?1)
        ORDER BY CASE
            WHEN id = ?1 THEN 0
            WHEN LOWER(id) = LOWER(?1) THEN 1
            ELSE 2
        END
        LIMIT 1
        "#,
    )
    .bind(clean_name)
    .fetch_optional(pool)
    .await?;

    let Some(matched_id) = host_id else {
        return Ok(None);
    };

    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM agent_tls_registrations WHERE host_id = ?1 AND uuid != ?2")
        .bind(&matched_id)
        .bind(&clean_uuid)
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        r#"
        INSERT INTO agent_tls_registrations (uuid, host_id, agent_cert_pem)
        VALUES (?1, ?2, ?3)
        ON CONFLICT(uuid) DO UPDATE SET
            host_id = excluded.host_id,
            agent_cert_pem = excluded.agent_cert_pem,
            renewed_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
        "#,
    )
    .bind(&clean_uuid)
    .bind(&matched_id)
    .bind(agent_cert_pem)
    .execute(&mut *tx)
    .await?;

    sqlx::query("UPDATE hosts SET agent_tls_uuid = ?1 WHERE id = ?2")
        .bind(&clean_uuid)
        .bind(&matched_id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;
    Ok(Some(matched_id))
}

/// Updates the signed certificate PEM after an agent renews its mTLS client/server certificate.
pub async fn update_renewed_agent_cert(
    pool: &SqlitePool,
    uuid: &str,
    agent_cert_pem: &str,
) -> Result<bool, StorageError> {
    let clean_uuid = uuid.trim().to_ascii_lowercase();
    let res = sqlx::query(
        r#"
        UPDATE agent_tls_registrations
        SET agent_cert_pem = ?1,
            renewed_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
        WHERE LOWER(uuid) = ?2
        "#,
    )
    .bind(agent_cert_pem)
    .bind(&clean_uuid)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Retrieves an active agent mTLS registration by UUID.
pub async fn get_agent_tls_registration(
    pool: &SqlitePool,
    uuid: &str,
) -> Result<Option<AgentTlsRegistration>, StorageError> {
    let row = sqlx::query_as::<_, AgentTlsRegistration>(
        r#"
        SELECT uuid, host_id, agent_cert_pem, registered_at, renewed_at
        FROM agent_tls_registrations
        WHERE LOWER(uuid) = LOWER(?1)
        "#,
    )
    .bind(uuid.trim())
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Persists the latest HW/SW inventory snapshot for a host.
pub async fn upsert_host_inventory(
    pool: &SqlitePool,
    host_id: &str,
    snapshot: &HostInventorySnapshot,
    updated_at: DateTime<Utc>,
) -> Result<(), StorageError> {
    let json = serde_json::to_string(snapshot)?;
    let entries = i64::try_from(snapshot.total_entries).unwrap_or(i64::MAX);
    let ts_iso = updated_at.to_rfc3339();

    sqlx::query(
        r#"
        INSERT INTO host_inventory (host_id, total_entries, inventory_json, updated_at_utc)
        VALUES (?1, ?2, ?3, ?4)
        ON CONFLICT(host_id) DO UPDATE SET
            total_entries = excluded.total_entries,
            inventory_json = excluded.inventory_json,
            updated_at_utc = excluded.updated_at_utc
        "#,
    )
    .bind(host_id)
    .bind(entries)
    .bind(json)
    .bind(ts_iso)
    .execute(pool)
    .await?;
    Ok(())
}

/// Fetches the latest HW/SW inventory snapshot stored for a host.
pub async fn get_host_inventory(
    pool: &SqlitePool,
    host_id: &str,
) -> Result<Option<HostInventoryRecord>, StorageError> {
    let row = sqlx::query_as::<_, RawInventoryRow>(
        r#"
        SELECT host_id, total_entries, inventory_json, updated_at_utc
        FROM host_inventory
        WHERE host_id = ?1
        "#,
    )
    .bind(host_id)
    .fetch_optional(pool)
    .await?;

    let Some(r) = row else {
        return Ok(None);
    };
    let inventory: HostInventorySnapshot = serde_json::from_str(&r.inventory_json)?;
    Ok(Some(HostInventoryRecord {
        host_id: r.host_id,
        total_entries: r.total_entries,
        inventory,
        updated_at_utc: r.updated_at_utc,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::db::init_in_memory_pool;
    use crate::repo::{UpsertHost, get_host, upsert_host};
    use shared_proto::inventory::SoftwarePackageEntry;

    #[tokio::test]
    async fn ca_state_host_tls_binding_and_inventory_roundtrip() {
        let pool = init_in_memory_pool().await.unwrap();
        let cipher = CredentialCipher::from_hex(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();

        assert!(load_agent_ca_state(&pool, &cipher).await.unwrap().is_none());
        save_agent_ca_state(
            &pool,
            &cipher,
            "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n",
            b"ca-der-secret",
            "-----BEGIN CERTIFICATE-----\nSITE\n-----END CERTIFICATE-----\n",
            b"site-der-secret",
        )
        .await
        .unwrap();

        let loaded = load_agent_ca_state(&pool, &cipher)
            .await
            .unwrap()
            .expect("ca state");
        assert_eq!(loaded.ca_key_pkcs8_der, b"ca-der-secret");
        assert_eq!(loaded.site_key_pkcs8_der, b"site-der-secret");

        upsert_host(
            &pool,
            &UpsertHost {
                id: "win-srv-01".to_string(),
                display_name: "WINTESTHOST".to_string(),
                folder_id: "root".to_string(),
                branch_id: None,
                parent_host_id: None,
                host_type: "cmk_agent_pull".to_string(),
                ip_address: Some("192.0.2.212".to_string()),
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

        // Bind by display_name (case-insensitive)
        let matched = bind_host_tls_registration(
            &pool,
            "wintesthost",
            "550E8400-E29B-41D4-A716-446655440000",
            "CERT_V1",
        )
        .await
        .unwrap();
        assert_eq!(matched.as_deref(), Some("win-srv-01"));

        let h = get_host(&pool, "win-srv-01").await.unwrap().unwrap();
        assert_eq!(
            h.agent_tls_uuid.as_deref(),
            Some("550e8400-e29b-41d4-a716-446655440000")
        );

        // UpsertHost must preserve existing agent_tls_uuid
        upsert_host(
            &pool,
            &UpsertHost {
                id: "win-srv-01".to_string(),
                display_name: "WINTESTHOST-EDITED".to_string(),
                folder_id: "root".to_string(),
                branch_id: None,
                parent_host_id: None,
                host_type: "cmk_agent_pull".to_string(),
                ip_address: Some("192.0.2.212".to_string()),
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
        let h_after = get_host(&pool, "win-srv-01").await.unwrap().unwrap();
        assert_eq!(
            h_after.agent_tls_uuid.as_deref(),
            Some("550e8400-e29b-41d4-a716-446655440000")
        );

        assert!(
            update_renewed_agent_cert(&pool, "550e8400-e29b-41d4-a716-446655440000", "CERT_V2")
                .await
                .unwrap()
        );
        let reg = get_agent_tls_registration(&pool, "550e8400-e29b-41d4-a716-446655440000")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reg.agent_cert_pem, "CERT_V2");

        let mut inv = HostInventorySnapshot::default();
        inv.system.insert("Model".to_string(), "Vostro 3400".to_string());
        inv.software_packages.push(SoftwarePackageEntry {
            name: "7-Zip".to_string(),
            version: "24.09".to_string(),
            ..Default::default()
        });
        inv.recompute_total_entries();

        upsert_host_inventory(&pool, "win-srv-01", &inv, Utc::now())
            .await
            .unwrap();
        let stored_inv = get_host_inventory(&pool, "win-srv-01")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored_inv.total_entries, 2);
        assert_eq!(stored_inv.inventory.software_packages[0].name, "7-Zip");
    }
}
