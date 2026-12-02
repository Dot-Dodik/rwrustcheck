//! Bounded persistent local FIFO ring buffer (up to 500 batches) for branch internet outages.

use crate::ProxyError;
use shared_proto::CheckBatch;
use std::path::{Path, PathBuf};
use tracing::warn;

/// File-backed ordered ring buffer persisting unsent `CheckBatch` payloads during WAN outages.
#[derive(Debug, Clone)]
pub struct OfflineRingBuffer {
    dir: PathBuf,
    max_batches: usize,
}

impl OfflineRingBuffer {
    pub fn new(dir: PathBuf, max_batches: usize) -> Self {
        Self {
            dir,
            max_batches: max_batches.max(1),
        }
    }

    /// Persists a `CheckBatch` atomically (`tmp` -> `rename`), evicting oldest files beyond `max_batches`.
    pub async fn enqueue(&self, batch: &CheckBatch) -> Result<usize, ProxyError> {
        let dir = self.dir.clone();
        let max_batches = self.max_batches;
        let payload = serde_json::to_vec(batch)?;

        tokio::task::spawn_blocking(move || -> Result<usize, ProxyError> {
            std::fs::create_dir_all(&dir)?;
            let mut entries = sorted_batch_files(&dir)?;

            let next_seq = entries
                .last()
                .and_then(|p| parse_seq(p))
                .unwrap_or(0)
                .saturating_add(1);

            let final_path = dir.join(format!("{next_seq:020}.batch.json"));
            let tmp_path = dir.join(format!(".{next_seq:020}.tmp"));
            std::fs::write(&tmp_path, &payload)?;
            std::fs::rename(&tmp_path, &final_path)?;
            entries.push(final_path);

            // Evict oldest buffered batches if ring buffer capacity exceeded.
            while entries.len() > max_batches {
                let oldest = entries.remove(0);
                if let Err(err) = std::fs::remove_file(&oldest) {
                    warn!(file = %oldest.display(), error = %err, "failed removing evicted ring buffer batch");
                }
            }

            Ok(entries.len())
        })
        .await
        .map_err(|e| ProxyError::Io(std::io::Error::other(e.to_string())))?
    }

    /// Reads the oldest buffered batch without removing it so recovery preserves strict FIFO order.
    pub async fn peek_oldest(&self) -> Result<Option<(PathBuf, CheckBatch)>, ProxyError> {
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || -> Result<Option<(PathBuf, CheckBatch)>, ProxyError> {
            if !dir.is_dir() {
                return Ok(None);
            }
            let entries = sorted_batch_files(&dir)?;
            for path in entries {
                match std::fs::read(&path) {
                    Ok(bytes) => match serde_json::from_slice::<CheckBatch>(&bytes) {
                        Ok(batch) => return Ok(Some((path, batch))),
                        Err(err) => {
                            warn!(file = %path.display(), error = %err, "discarding corrupt ring buffer file");
                            let _ = std::fs::remove_file(&path);
                        }
                    },
                    Err(err) => return Err(ProxyError::Io(err)),
                }
            }
            Ok(None)
        })
        .await
        .map_err(|e| ProxyError::Io(std::io::Error::other(e.to_string())))?
    }

    /// Deletes a successfully delivered batch file from the ring buffer.
    pub async fn acknowledge(&self, path: &Path) -> Result<(), ProxyError> {
        let p = path.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<(), ProxyError> {
            match std::fs::remove_file(&p) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(ProxyError::Io(e)),
            }
        })
        .await
        .map_err(|e| ProxyError::Io(std::io::Error::other(e.to_string())))?
    }

    /// Returns the number of currently buffered batches waiting on disk.
    pub async fn len(&self) -> Result<usize, ProxyError> {
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || -> Result<usize, ProxyError> {
            if !dir.is_dir() {
                return Ok(0);
            }
            Ok(sorted_batch_files(&dir)?.len())
        })
        .await
        .map_err(|e| ProxyError::Io(std::io::Error::other(e.to_string())))?
    }

    /// Returns `true` if no batches are currently buffered on disk.
    pub async fn is_empty(&self) -> Result<bool, ProxyError> {
        Ok(self.len().await? == 0)
    }
}

fn parse_seq(path: &Path) -> Option<u64> {
    let fname = path.file_name()?.to_str()?;
    let prefix = fname.strip_suffix(".batch.json")?;
    prefix.parse::<u64>().ok()
}

fn sorted_batch_files(dir: &Path) -> Result<Vec<PathBuf>, ProxyError> {
    let mut files = Vec::new();
    for entry_res in std::fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        if path.is_file() && parse_seq(&path).is_some() {
            files.push(path);
        }
    }
    files.sort_by_key(|p| parse_seq(p).unwrap_or(0));
    Ok(files)
}
