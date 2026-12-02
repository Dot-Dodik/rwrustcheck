//! SQLite WAL pool initialization and embedded schema migrations.

use crate::StorageError;
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

/// Opens a configured SQLite WAL connection pool and executes embedded migrations.
///
/// Pragmas applied on every connection:
/// - `journal_mode = WAL`
/// - `synchronous = NORMAL`
/// - `foreign_keys = ON`
/// - `busy_timeout = 5000`
/// - `cache_size = -16000` (16 MB page cache)
pub async fn init_sqlite_pool(db_path: &Path) -> Result<SqlitePool, StorageError> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(sqlx::Error::Io)?;
    }

    let path_str = db_path.to_string_lossy();
    let base_options = SqliteConnectOptions::from_str(&format!("sqlite://{path_str}"))?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_millis(5000))
        .pragma("cache_size", "-16000");

    // SQLx's SQLite migrator always wraps each migration in a transaction, where SQLite ignores
    // `PRAGMA foreign_keys = OFF`. Run table-rebuild migrations on a dedicated connection with
    // foreign_keys disabled first, then reopen the runtime pool with foreign_keys enforced.
    let migration_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(base_options.clone().foreign_keys(false))
        .await?;
    sqlx::migrate!("./migrations").run(&migration_pool).await?;
    migration_pool.close().await;

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(base_options.foreign_keys(true))
        .await?;

    Ok(pool)
}

/// Opens an isolated in-memory SQLite pool (for unit/integration tests) with pragmas & migrations.
pub async fn init_in_memory_pool() -> Result<SqlitePool, StorageError> {
    let options = SqliteConnectOptions::from_str("sqlite::memory:")?
        .foreign_keys(false)
        .busy_timeout(Duration::from_millis(5000))
        .pragma("cache_size", "-16000");

    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;
    sqlx::query("PRAGMA foreign_keys = ON;")
        .execute(&pool)
        .await?;
    Ok(pool)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use rand::RngCore;

    #[tokio::test]
    async fn sqlite_wal_pragmas_and_migrations_applied() {
        let suffix: u64 = rand::thread_rng().next_u64();
        let dir = std::env::temp_dir().join(format!("rwrustcheck_test_{suffix}"));
        tokio::fs::create_dir_all(&dir).await.expect("mkdir");
        let db_path = dir.join("rustmon_test.db");
        let pool = init_sqlite_pool(&db_path).await.expect("init pool");

        let (journal_mode,): (String,) = sqlx::query_as("PRAGMA journal_mode;")
            .fetch_one(&pool)
            .await
            .expect("journal_mode");
        assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

        let (fk,): (i64,) = sqlx::query_as("PRAGMA foreign_keys;")
            .fetch_one(&pool)
            .await
            .expect("foreign_keys");
        assert_eq!(fk, 1);

        let (cache_size,): (i64,) = sqlx::query_as("PRAGMA cache_size;")
            .fetch_one(&pool)
            .await
            .expect("cache_size");
        assert_eq!(cache_size, -16000);

        let (root_exists,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM folders WHERE id = 'root'")
                .fetch_one(&pool)
                .await
                .expect("root folder");
        assert_eq!(root_exists, 1);

        sqlx::query(
            "INSERT INTO hosts (id, display_name, folder_id, host_type, ip_address) VALUES ('cmk-pull-01', 'CMK Pull Host', 'root', 'cmk_agent_pull', '192.0.2.10')",
        )
        .execute(&pool)
        .await
        .expect("insert cmk_agent_pull host");

        let (fk_after,): (i64,) = sqlx::query_as("PRAGMA foreign_keys;")
            .fetch_one(&pool)
            .await
            .expect("foreign_keys after insert");
        assert_eq!(fk_after, 1);

        pool.close().await;
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
