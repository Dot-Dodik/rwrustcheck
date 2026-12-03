//! SQLite WAL persistence, AES-256-GCM credential cipher, CRUD repositories,
//! async metric batch writer, and hourly compaction jobs.

pub mod crypto;
pub mod db;
pub mod metrics;
pub mod repo;
pub mod repo_m3;
pub mod repo_m4;
pub mod repo_tls;

use thiserror::Error;

/// Errors returned by the `storage` crate.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),

    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),

    #[error("invalid master key (expected 64 hex chars / 32 bytes): {0}")]
    InvalidMasterKey(String),

    #[error("encryption failed")]
    Encryption,

    #[error("decryption failed")]
    Decryption,

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("metric pipeline closed")]
    ChannelClosed,
}
