//! Async metric batch writer (flush every 5s or 100 metrics) and hourly compaction job.

use crate::StorageError;
use shared_proto::CheckResult;
use sqlx::SqlitePool;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

/// Default flush threshold: 100 metrics per SQLite transaction.
pub const DEFAULT_BATCH_SIZE: usize = 100;
/// Default flush interval: 5 seconds.
pub const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_secs(5);
/// Default bounded channel capacity for metric samples.
pub const METRIC_CHANNEL_CAPACITY: usize = 8192;

/// Single raw time-series metric sample destined for `metrics_raw`.
#[derive(Debug, Clone)]
pub struct RawMetricSample {
    pub ts_epoch: i64,
    pub host_id: String,
    pub service_name: String,
    pub metric_key: String,
    pub value: f64,
    pub unit: Option<String>,
}

impl RawMetricSample {
    /// Expands all `MetricPoint` entries on a `CheckResult` into `RawMetricSample` rows.
    pub fn from_check_result(res: &CheckResult) -> Vec<Self> {
        let svc = res.service_name.as_deref().unwrap_or("_HOST_");
        let ts = res.timestamp_utc.timestamp();
        res.metrics
            .iter()
            .filter(|m| m.value.is_finite())
            .map(|m| Self {
                ts_epoch: ts,
                host_id: res.host_id.clone(),
                service_name: svc.to_string(),
                metric_key: m.key.clone(),
                value: m.value,
                unit: m.unit.clone(),
            })
            .collect()
    }
}

/// Handle to submit raw metrics to the background SQLite batch writer.
#[derive(Clone)]
pub struct MetricBatchWriter {
    tx: mpsc::Sender<RawMetricSample>,
}

/// Background worker handle that must be awaited on graceful shutdown to flush buffered metrics.
pub struct MetricBatchWorker {
    join_handle: JoinHandle<()>,
}

impl MetricBatchWriter {
    /// Spawns the background batch writer with a bounded `mpsc` channel.
    pub fn spawn(
        pool: SqlitePool,
        channel_capacity: usize,
        batch_size: usize,
        flush_interval: Duration,
    ) -> (Self, MetricBatchWorker) {
        let (tx, rx) = mpsc::channel(channel_capacity.max(1));
        let join_handle = tokio::spawn(run_batch_writer(
            pool,
            rx,
            batch_size.max(1),
            flush_interval,
        ));
        (Self { tx }, MetricBatchWorker { join_handle })
    }

    /// Spawns the batch writer with default production settings (8192 cap, 100 batch, 5s interval).
    pub fn spawn_default(pool: SqlitePool) -> (Self, MetricBatchWorker) {
        Self::spawn(
            pool,
            METRIC_CHANNEL_CAPACITY,
            DEFAULT_BATCH_SIZE,
            DEFAULT_FLUSH_INTERVAL,
        )
    }

    /// Enqueues a single metric sample, applying backpressure if the bounded channel is full.
    pub async fn push(&self, sample: RawMetricSample) -> Result<(), StorageError> {
        self.tx
            .send(sample)
            .await
            .map_err(|_| StorageError::ChannelClosed)
    }

    /// Enqueues all metrics from a `CheckResult`.
    pub async fn push_check_result(&self, res: &CheckResult) -> Result<usize, StorageError> {
        let samples = RawMetricSample::from_check_result(res);
        let count = samples.len();
        for sample in samples {
            self.push(sample).await?;
        }
        Ok(count)
    }
}

impl MetricBatchWorker {
    /// Waits for the background writer to drain and flush all remaining samples after writers drop.
    pub async fn join(self) {
        if let Err(err) = self.join_handle.await {
            error!(error = %err, "metric batch writer task panicked or aborted");
        }
    }
}

async fn run_batch_writer(
    pool: SqlitePool,
    mut rx: mpsc::Receiver<RawMetricSample>,
    batch_size: usize,
    flush_interval: Duration,
) {
    let mut buffer: Vec<RawMetricSample> = Vec::with_capacity(batch_size);
    let mut ticker = tokio::time::interval(flush_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate initial tick so we wait a full interval before first timer flush.
    ticker.tick().await;

    loop {
        tokio::select! {
            maybe_sample = rx.recv() => {
                match maybe_sample {
                    Some(sample) => {
                        buffer.push(sample);
                        if buffer.len() >= batch_size {
                            flush_buffer(&pool, &mut buffer).await;
                        }
                    }
                    None => {
                        // All senders dropped (graceful shutdown): flush remaining samples and exit.
                        if !buffer.is_empty() {
                            flush_buffer(&pool, &mut buffer).await;
                        }
                        break;
                    }
                }
            }
            _ = ticker.tick() => {
                if !buffer.is_empty() {
                    flush_buffer(&pool, &mut buffer).await;
                }
            }
        }
    }
}

async fn flush_buffer(pool: &SqlitePool, buffer: &mut Vec<RawMetricSample>) {
    if buffer.is_empty() {
        return;
    }

    let drained: Vec<RawMetricSample> = std::mem::take(buffer);
    if let Err(err) = write_metrics_tx(pool, &drained).await {
        warn!(
            count = drained.len(),
            error = %err,
            "failed to flush metric batch to SQLite"
        );
    }
}

async fn write_metrics_tx(
    pool: &SqlitePool,
    samples: &[RawMetricSample],
) -> Result<(), StorageError> {
    let mut tx = pool.begin().await?;
    for s in samples {
        sqlx::query(
            r#"
            INSERT INTO metrics_raw (ts_epoch, host_id, service_name, metric_key, value, unit)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            "#,
        )
        .bind(s.ts_epoch)
        .bind(&s.host_id)
        .bind(&s.service_name)
        .bind(&s.metric_key)
        .bind(s.value)
        .bind(&s.unit)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Summary of an hourly compaction & retention pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionStats {
    pub hours_upserted: u64,
    pub raw_rows_deleted: u64,
    pub hourly_rows_deleted: u64,
}

/// Aggregates completed hours from `metrics_raw` into `metrics_hourly` and prunes expired rows.
///
/// - Only hours strictly before the current UTC hour (`ts_epoch < current_hour_epoch`) are
///   compacted so partial in-flight hours are not prematurely finalized.
/// - `metrics_raw` older than `raw_retention_days` (default 7) are deleted.
/// - `metrics_hourly` older than `hourly_retention_days` (default 180) are deleted.
pub async fn compact_metrics_hourly(
    pool: &SqlitePool,
    now_epoch: i64,
    raw_retention_days: i64,
    hourly_retention_days: i64,
) -> Result<CompactionStats, StorageError> {
    let current_hour_epoch = now_epoch - now_epoch.rem_euclid(3600);
    let raw_cutoff = now_epoch - raw_retention_days.max(1) * 86_400;
    let hourly_cutoff = now_epoch - hourly_retention_days.max(1) * 86_400;

    let mut tx = pool.begin().await?;

    let upsert_res = sqlx::query(
        r#"
        INSERT INTO metrics_hourly (
            hour_epoch, host_id, service_name, metric_key,
            min_val, max_val, avg_val, samples, unit
        )
        SELECT
            (ts_epoch - (ts_epoch % 3600)) AS hour_epoch,
            host_id,
            service_name,
            metric_key,
            MIN(value) AS min_val,
            MAX(value) AS max_val,
            AVG(value) AS avg_val,
            COUNT(*)   AS samples,
            MAX(unit)  AS unit
        FROM metrics_raw
        WHERE ts_epoch < ?1
        GROUP BY hour_epoch, host_id, service_name, metric_key
        ON CONFLICT(host_id, service_name, metric_key, hour_epoch) DO UPDATE SET
            min_val = excluded.min_val,
            max_val = excluded.max_val,
            avg_val = excluded.avg_val,
            samples = excluded.samples,
            unit    = excluded.unit
        "#,
    )
    .bind(current_hour_epoch)
    .execute(&mut *tx)
    .await?;

    let raw_del = sqlx::query("DELETE FROM metrics_raw WHERE ts_epoch < ?1")
        .bind(raw_cutoff)
        .execute(&mut *tx)
        .await?;

    let hourly_del = sqlx::query("DELETE FROM metrics_hourly WHERE hour_epoch < ?1")
        .bind(hourly_cutoff)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    Ok(CompactionStats {
        hours_upserted: upsert_res.rows_affected(),
        raw_rows_deleted: raw_del.rows_affected(),
        hourly_rows_deleted: hourly_del.rows_affected(),
    })
}

/// Spawns the hourly background compaction job (7-day raw retention, 180-day hourly retention).
pub fn spawn_hourly_compaction_task(
    pool: SqlitePool,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(3600));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let now_epoch = chrono::Utc::now().timestamp();
                    match compact_metrics_hourly(&pool, now_epoch, 7, 180).await {
                        Ok(stats) => info!(
                            hours_upserted = stats.hours_upserted,
                            raw_deleted = stats.raw_rows_deleted,
                            hourly_deleted = stats.hourly_rows_deleted,
                            "hourly metric compaction completed"
                        ),
                        Err(err) => warn!(error = %err, "hourly metric compaction failed"),
                    }
                }
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::db::init_in_memory_pool;

    #[tokio::test]
    async fn batch_writer_flushes_at_threshold_and_on_shutdown() {
        let pool = init_in_memory_pool().await.expect("pool");
        let (writer, worker) = MetricBatchWriter::spawn(
            pool.clone(),
            512,
            5,
            Duration::from_secs(60),
        );

        for i in 0..7 {
            writer
                .push(RawMetricSample {
                    ts_epoch: 1_700_000_000 + i,
                    host_id: "h1".to_string(),
                    service_name: "CPU".to_string(),
                    metric_key: "pct".to_string(),
                    value: 10.0 + i as f64,
                    unit: Some("%".to_string()),
                })
                .await
                .expect("push");
        }

        drop(writer);
        worker.join().await;

        let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM metrics_raw")
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(count, 7);
    }

    #[tokio::test]
    async fn hourly_compaction_aggregates_and_enforces_retention() {
        let pool = init_in_memory_pool().await.expect("pool");

        // Align base hour on a clean 3600s boundary.
        let now_epoch: i64 = 1_760_004_000;
        let current_hour = now_epoch - (now_epoch % 3600);
        let prev_hour = current_hour - 3600;
        let old_raw_ts = now_epoch - 8 * 86_400; // 8 days ago (past 7-day retention)

        let samples = vec![
            RawMetricSample {
                ts_epoch: prev_hour + 60,
                host_id: "rtr-1".to_string(),
                service_name: "CPU".to_string(),
                metric_key: "cpu_pct".to_string(),
                value: 20.0,
                unit: Some("%".to_string()),
            },
            RawMetricSample {
                ts_epoch: prev_hour + 120,
                host_id: "rtr-1".to_string(),
                service_name: "CPU".to_string(),
                metric_key: "cpu_pct".to_string(),
                value: 60.0,
                unit: Some("%".to_string()),
            },
            RawMetricSample {
                ts_epoch: old_raw_ts,
                host_id: "rtr-1".to_string(),
                service_name: "CPU".to_string(),
                metric_key: "cpu_pct".to_string(),
                value: 5.0,
                unit: Some("%".to_string()),
            },
        ];
        write_metrics_tx(&pool, &samples).await.expect("seed raw");

        let stats = compact_metrics_hourly(&pool, now_epoch, 7, 180)
            .await
            .expect("compact");
        assert_eq!(stats.raw_rows_deleted, 1);

        let row: (f64, f64, f64, i64) = sqlx::query_as(
            "SELECT min_val, max_val, avg_val, samples FROM metrics_hourly WHERE host_id = 'rtr-1' AND hour_epoch = ?1",
        )
        .bind(prev_hour)
        .fetch_one(&pool)
        .await
        .expect("hourly row");

        assert_eq!(row.0, 20.0);
        assert_eq!(row.1, 60.0);
        assert_eq!(row.2, 40.0);
        assert_eq!(row.3, 2);
    }
}
