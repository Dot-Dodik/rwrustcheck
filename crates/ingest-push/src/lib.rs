//! Axum HTTP push ingestion endpoints (`/api/v1/push/agent` and `/api/v1/push/batch`).

pub mod gzip;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::Serialize;
use shared_proto::checkmk_text::{AgentTextHeaders, parse_checkmk_push_bundle};
use shared_proto::{AgentPushPayload, CheckBatch, CheckResult, CheckSource, PushAckResponse};
use sqlx::SqlitePool;
use state_engine::StateIngestHandle;
use std::collections::HashMap;
use storage::StorageError;
use storage::metrics::MetricBatchWriter;
use storage::repo::{ApiTokenRecord, get_host_last_seen_utc, verify_api_token};
use storage::repo_tls::upsert_host_inventory;
use thiserror::Error;
use tracing::{debug, warn};

/// 512 KB hard body limit for `POST /api/v1/push/agent`.
pub const AGENT_BODY_LIMIT_BYTES: usize = 512 * 1024;
/// 4 MB hard body limit for `POST /api/v1/push/batch`.
pub const BATCH_BODY_LIMIT_BYTES: usize = 4 * 1024 * 1024;
/// 16 MB cap after gzip decompression to prevent zip-bomb memory exhaustion.
const MAX_DECOMPRESSED_BATCH_BYTES: usize = 16 * 1024 * 1024;

/// Shared Axum state for push ingestion endpoints.
#[derive(Clone)]
pub struct IngestState {
    pub pool: SqlitePool,
    pub metric_writer: MetricBatchWriter,
    pub state_tx: StateIngestHandle,
}

#[derive(Debug, Serialize)]
struct ErrorEnvelope {
    error: String,
}

/// Errors produced during HTTP push ingestion.
#[derive(Debug, Error)]
pub enum IngestError {
    #[error("missing or invalid bearer token")]
    Unauthorized,

    #[error("token forbidden for requested scope or target: {0}")]
    Forbidden(String),

    #[error("invalid payload: {0}")]
    BadRequest(String),

    #[error("payload exceeds maximum allowed size")]
    PayloadTooLarge,

    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("state pipeline unavailable")]
    PipelineUnavailable,
}

impl IntoResponse for IngestError {
    fn into_response(self) -> Response {
        let status = match &self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Storage(_) | Self::PipelineUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        };
        (status, Json(ErrorEnvelope { error: self.to_string() })).into_response()
    }
}

/// Builds the Axum router containing `/api/v1/push/agent` and `/api/v1/push/batch`.
pub fn router(state: IngestState) -> Router {
    let agent_route = Router::new()
        .route("/api/v1/push/agent", post(handle_push_agent))
        .layer(DefaultBodyLimit::max(AGENT_BODY_LIMIT_BYTES));

    let batch_route = Router::new()
        .route("/api/v1/push/batch", post(handle_push_batch))
        .layer(DefaultBodyLimit::max(BATCH_BODY_LIMIT_BYTES));

    agent_route.merge(batch_route).with_state(state)
}

fn new_batch_id() -> String {
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

async fn authenticate_bearer(
    pool: &SqlitePool,
    headers: &HeaderMap,
) -> Result<ApiTokenRecord, IngestError> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(IngestError::Unauthorized)?;

    let raw_token = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or(IngestError::Unauthorized)?;

    verify_api_token(pool, raw_token)
        .await?
        .ok_or(IngestError::Unauthorized)
}

async fn handle_push_agent(
    State(state): State<IngestState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<PushAckResponse>), IngestError> {
    if body.len() > AGENT_BODY_LIMIT_BYTES {
        return Err(IngestError::PayloadTooLarge);
    }

    let token = authenticate_bearer(&state.pool, &headers).await?;
    if !matches!(token.scope.as_str(), "agent_push" | "satellite_proxy") {
        return Err(IngestError::Forbidden(
            "token scope not allowed on /push/agent".to_string(),
        ));
    }

    let batch_id = new_batch_id();
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("text/plain")
        .to_ascii_lowercase();

    let mut push_inventory = None;
    let mut batch = if content_type.contains("application/json") {
        let payload: AgentPushPayload = serde_json::from_slice(&body)
            .map_err(|e| IngestError::BadRequest(format!("invalid JSON payload: {e}")))?;
        payload
            .into_check_batch(batch_id.clone())
            .map_err(|e| IngestError::BadRequest(e.to_string()))?
    } else {
        let text = std::str::from_utf8(&body)
            .map_err(|_| IngestError::BadRequest("agent payload must be valid UTF-8".to_string()))?;
        let text_headers = AgentTextHeaders {
            hostname: header_str(&headers, "x-cmk-hostname"),
            agent_version: header_str(&headers, "x-cmk-agent-version"),
            branch_id: token
                .branch_id
                .clone()
                .or_else(|| header_str(&headers, "x-rustmon-branch")),
            default_ttl_sec: None,
        };
        let (parsed_batch, inv_opt) =
            parse_checkmk_push_bundle(text, &text_headers, batch_id.clone(), Utc::now())
                .map_err(|e| IngestError::BadRequest(e.to_string()))?;
        push_inventory = inv_opt;
        parsed_batch
    };

    if batch.branch_id.is_none() {
        batch.branch_id = token.branch_id.clone();
    }

    let host_id = batch
        .results
        .first()
        .map(|r| r.host_id.clone())
        .ok_or_else(|| IngestError::BadRequest("empty agent check batch".to_string()))?;

    if let Some(ref bound_host) = token.bound_host_id
        && bound_host != &host_id
    {
        return Err(IngestError::Forbidden(format!(
            "token bound to host '{bound_host}', got '{host_id}'"
        )));
    }

    let (accepted_results, historical_metrics_only) =
        ingest_batch_with_history_guard(&state, batch).await?;

    if let Some(ref inv) = push_inventory
        && let Err(err) = upsert_host_inventory(&state.pool, &host_id, inv, Utc::now()).await
    {
        warn!(host_id = %host_id, error = %err, "failed persisting pushed host HW/SW inventory");
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(PushAckResponse {
            status: "accepted".to_string(),
            batch_id: Some(batch_id),
            host_id: Some(host_id),
            branch_id: token.branch_id,
            accepted_results,
            historical_metrics_only,
        }),
    ))
}

async fn handle_push_batch(
    State(state): State<IngestState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<PushAckResponse>), IngestError> {
    if body.len() > BATCH_BODY_LIMIT_BYTES {
        return Err(IngestError::PayloadTooLarge);
    }

    let token = authenticate_bearer(&state.pool, &headers).await?;
    if token.scope != "satellite_proxy" {
        return Err(IngestError::Forbidden(
            "token scope 'satellite_proxy' required".to_string(),
        ));
    }

    let is_gzip = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("gzip"));

    let json_bytes: Vec<u8> = if is_gzip {
        tokio::task::spawn_blocking(move || {
            gzip::decompress_gzip(&body, MAX_DECOMPRESSED_BATCH_BYTES)
        })
        .await
        .map_err(|_| IngestError::BadRequest("gzip worker aborted".to_string()))??
    } else {
        body.to_vec()
    };

    let mut batch: CheckBatch = serde_json::from_slice(&json_bytes)
        .map_err(|e| IngestError::BadRequest(format!("invalid CheckBatch JSON: {e}")))?;

    if let Some(ref token_branch) = token.branch_id {
        match &batch.branch_id {
            Some(b) if b != token_branch => {
                return Err(IngestError::Forbidden(format!(
                    "token restricted to branch '{token_branch}', got '{b}'"
                )));
            }
            None => batch.branch_id = Some(token_branch.clone()),
            _ => {}
        }
    }

    batch.source = CheckSource::SatelliteProxy;
    let batch_id = batch.batch_id.clone();
    let branch_id = batch.branch_id.clone();

    let (accepted_results, historical_metrics_only) =
        ingest_batch_with_history_guard(&state, batch).await?;

    Ok((
        StatusCode::ACCEPTED,
        Json(PushAckResponse {
            status: "accepted".to_string(),
            batch_id: Some(batch_id),
            host_id: None,
            branch_id,
            accepted_results,
            historical_metrics_only,
        }),
    ))
}

async fn ingest_batch_with_history_guard(
    state: &IngestState,
    mut batch: CheckBatch,
) -> Result<(usize, usize), IngestError> {
    let total = batch.results.len();
    let mut last_seen_cache: HashMap<String, Option<DateTime<Utc>>> = HashMap::new();
    let mut live_results: Vec<CheckResult> = Vec::with_capacity(total);
    let mut historical_only = 0usize;

    for result in batch.results {
        // Always persist metrics so offline replay gaps are filled in time-series graphs.
        state.metric_writer.push_check_result(&result).await?;

        let last_seen = if let Some(cached) = last_seen_cache.get(&result.host_id) {
            *cached
        } else {
            let fetched = get_host_last_seen_utc(&state.pool, &result.host_id).await?;
            last_seen_cache.insert(result.host_id.clone(), fetched);
            fetched
        };

        let is_historical = last_seen.is_some_and(|seen| result.timestamp_utc <= seen);
        if is_historical {
            historical_only += 1;
            debug!(
                host_id = %result.host_id,
                ts = %result.timestamp_utc,
                "buffered historical check skipped from live state evaluation"
            );
        } else {
            live_results.push(result);
        }
    }

    if !live_results.is_empty() {
        batch.results = live_results;
        state.state_tx.send(batch).await.map_err(|e| {
            warn!(error = %e, "state-engine ingest channel closed");
            IngestError::PipelineUnavailable
        })?;
    }

    Ok((total, historical_only))
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use chrono::Duration as ChronoDuration;
    use crc::{CRC_32_ISO_HDLC, Crc};
    use shared_proto::{AgentServiceItem, MetricPoint, ServiceState};
    use state_engine::INGEST_CHANNEL_CAPACITY;
    use std::time::Duration;
    use storage::db::init_in_memory_pool;
    use storage::metrics::MetricBatchWriter;
    use storage::repo::{UpsertHost, insert_api_token, upsert_branch, upsert_host};
    use tokio::sync::mpsc;
    use tower::ServiceExt;

    fn encode_gzip_stored(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 24);
        // GZIP header: ID1, ID2, CM=8, FLG=0, MTIME=0, XFL=0, OS=255
        out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[]]
        } else {
            data.chunks(65535).collect()
        };
        for (idx, chunk) in chunks.iter().enumerate() {
            let is_last = idx + 1 == chunks.len();
            out.push(u8::from(is_last)); // BFINAL | BTYPE=00
            let len = chunk.len() as u16;
            let nlen = !len;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&nlen.to_le_bytes());
            out.extend_from_slice(chunk);
        }
        let crc32 = Crc::<u32>::new(&CRC_32_ISO_HDLC).checksum(data);
        out.extend_from_slice(&crc32.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out
    }

    async fn setup_test_app() -> (
        Router,
        SqlitePool,
        mpsc::Receiver<CheckBatch>,
        MetricBatchWriter,
        storage::metrics::MetricBatchWorker,
    ) {
        let pool = init_in_memory_pool().await.expect("pool");
        let (metric_writer, worker) =
            MetricBatchWriter::spawn(pool.clone(), 512, 10, Duration::from_millis(50));
        let (tx, rx) = mpsc::channel(INGEST_CHANNEL_CAPACITY);
        let state = IngestState {
            pool: pool.clone(),
            metric_writer: metric_writer.clone(),
            state_tx: StateIngestHandle::new(tx),
        };
        (router(state), pool, rx, metric_writer, worker)
    }

    #[tokio::test]
    async fn rejects_missing_or_invalid_token_with_401() {
        let (app, _pool, _rx, writer, worker) = setup_test_app().await;

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/push/agent")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let req2 = Request::builder()
            .method("POST")
            .uri("/api/v1/push/agent")
            .header("authorization", "Bearer wrong-tok")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let resp2 = app.oneshot(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::UNAUTHORIZED);

        drop(writer);
        worker.join().await;
    }

    #[tokio::test]
    async fn accepts_cmkagent_text_payload_and_checks_bound_host() {
        let (app, pool, mut rx, writer, worker) = setup_test_app().await;
        insert_api_token(
            &pool,
            "tok-agent",
            "Desktop",
            "agent-secret",
            "agent_push",
            None,
            Some("KASIR-01"),
        )
        .await
        .unwrap();

        let cmk_body = concat!(
            "<<<check_mk>>>\n",
            "Version: Agen BMS : 1.0.2\n",
            "AgentOS: windows\n",
            "Hostname: KASIR-01\n",
            "<<<local:sep(0)>>>\n",
            "0 \"CPU\" load=22%;80;95 CPU normal\n"
        );

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/push/agent")
            .header("authorization", "Bearer agent-secret")
            .header("content-type", "text/plain; charset=utf-8")
            .body(Body::from(cmk_body))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);

        let batch = rx.recv().await.expect("batch received");
        assert_eq!(batch.source, CheckSource::AgentPush);
        assert_eq!(batch.results.len(), 2);

        // Wrong host_id against bound token must fail with 403
        let wrong_body = "<<<check_mk>>>\nHostname: OTHER-HOST\n<<<local:sep(0)>>>\n0 \"CPU\" - OK\n";
        let req_forbidden = Request::builder()
            .method("POST")
            .uri("/api/v1/push/agent")
            .header("authorization", "Bearer agent-secret")
            .header("content-type", "text/plain")
            .body(Body::from(wrong_body))
            .unwrap();
        let resp_forbidden = app.oneshot(req_forbidden).await.unwrap();
        assert_eq!(resp_forbidden.status(), StatusCode::FORBIDDEN);

        drop(writer);
        worker.join().await;
    }

    #[tokio::test]
    async fn accepts_gzip_batch_and_protects_offline_historical_buffer() {
        let (app, pool, mut rx, writer, worker) = setup_test_app().await;

        upsert_branch(
            &pool,
            &storage::repo::NewBranch {
                id: "depo-sby".to_string(),
                name: "Depo SBY".to_string(),
                polling_strategy: "HYBRID_PROXY_FIRST".to_string(),
                vpn_fallback_enabled: true,
                proxy_host_id: None,
                proxy_ttl_sec: 90,
                recovery_confirm_count: 2,
            },
        )
        .await
        .unwrap();

        upsert_host(
            &pool,
            &UpsertHost {
                id: "sw-sby-01".to_string(),
                display_name: "Switch SBY".to_string(),
                folder_id: "root".to_string(),
                branch_id: Some("depo-sby".to_string()),
                parent_host_id: None,
                host_type: "snmp_device".to_string(),
                ip_address: Some("10.10.1.2".to_string()),
                os_or_vendor: Some("ruijie".to_string()),
                snmp_template: Some("ruijie-switch-poe".to_string()),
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

        let now = Utc::now();
        let seen_str = now.to_rfc3339();
        sqlx::query("UPDATE hosts SET last_seen_utc = ?1 WHERE id = 'sw-sby-01'")
            .bind(&seen_str)
            .execute(&pool)
            .await
            .unwrap();

        insert_api_token(
            &pool,
            "tok-proxy",
            "Proxy SBY",
            "proxy-secret",
            "satellite_proxy",
            Some("depo-sby"),
            None,
        )
        .await
        .unwrap();

        let old_ts = now - ChronoDuration::minutes(10);
        let new_ts = now + ChronoDuration::seconds(30);
        let batch = CheckBatch {
            batch_id: "b-gzip-1".to_string(),
            source: CheckSource::SatelliteProxy,
            branch_id: Some("depo-sby".to_string()),
            proxy_host_id: Some("proxy-sby-01".to_string()),
            sent_at_utc: now,
            is_historical_replay: true,
            results: vec![
                CheckResult {
                    host_id: "sw-sby-01".to_string(),
                    service_name: Some("CPU".to_string()),
                    state: ServiceState::Crit.as_code(),
                    summary: "Historical spike during outage".to_string(),
                    metrics: vec![MetricPoint {
                        key: "cpu_pct".to_string(),
                        value: 99.0,
                        unit: Some("%".to_string()),
                        warn: Some(80.0),
                        crit: Some(95.0),
                        min: None,
                        max: None,
                    }],
                    timestamp_utc: old_ts,
                    ttl_sec: Some(90),
                },
                CheckResult {
                    host_id: "sw-sby-01".to_string(),
                    service_name: Some("CPU".to_string()),
                    state: ServiceState::Ok.as_code(),
                    summary: "Live CPU OK".to_string(),
                    metrics: vec![MetricPoint {
                        key: "cpu_pct".to_string(),
                        value: 25.0,
                        unit: Some("%".to_string()),
                        warn: Some(80.0),
                        crit: Some(95.0),
                        min: None,
                        max: None,
                    }],
                    timestamp_utc: new_ts,
                    ttl_sec: Some(90),
                },
            ],
        };

        let raw_json = serde_json::to_vec(&batch).unwrap();
        let gzipped = encode_gzip_stored(&raw_json);

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/push/batch")
            .header("authorization", "Bearer proxy-secret")
            .header("content-encoding", "gzip")
            .header("content-type", "application/json")
            .body(Body::from(gzipped))
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let resp_bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let ack: PushAckResponse = serde_json::from_slice(&resp_bytes).unwrap();
        assert_eq!(ack.accepted_results, 2);
        assert_eq!(ack.historical_metrics_only, 1);

        // Only the live check should reach state-engine!
        let forwarded = rx.recv().await.expect("live batch forwarded");
        assert_eq!(forwarded.results.len(), 1);
        assert_eq!(forwarded.results[0].summary, "Live CPU OK");

        drop(rx);
        drop(writer);
        worker.join().await;

        let (metric_rows,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM metrics_raw")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(metric_rows, 2);
    }

    #[tokio::test]
    async fn enforces_512kb_body_limit_on_push_agent() {
        let (app, pool, _rx, writer, worker) = setup_test_app().await;
        insert_api_token(
            &pool,
            "tok-lim",
            "Limit",
            "lim-secret",
            "agent_push",
            None,
            None,
        )
        .await
        .unwrap();

        let oversized = vec![b'a'; AGENT_BODY_LIMIT_BYTES + 10];
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/push/agent")
            .header("authorization", "Bearer lim-secret")
            .header("content-type", "application/json")
            .body(Body::from(oversized))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

        drop(writer);
        worker.join().await;
    }

    #[tokio::test]
    async fn accepts_json_agent_push_payload() {
        let (app, pool, mut rx, writer, worker) = setup_test_app().await;
        insert_api_token(
            &pool,
            "tok-json",
            "JsonAgent",
            "json-secret",
            "agent_push",
            None,
            None,
        )
        .await
        .unwrap();

        let payload = AgentPushPayload {
            host_id: "linux-01".to_string(),
            hostname: Some("linux-01".to_string()),
            agent_os: Some("linux".to_string()),
            agent_version: Some("1.0.2".to_string()),
            branch_id: None,
            timestamp_utc: Utc::now(),
            ttl_sec: Some(180),
            services: vec![AgentServiceItem {
                service_name: "Memory".to_string(),
                state: 0,
                summary: "RAM 40%".to_string(),
                metrics: vec![],
                timestamp_utc: None,
                ttl_sec: None,
            }],
        };

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/push/agent")
            .header("authorization", "Bearer json-secret")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let batch = rx.recv().await.expect("batch");
        assert_eq!(batch.results.len(), 2);

        drop(writer);
        worker.join().await;
    }
}
