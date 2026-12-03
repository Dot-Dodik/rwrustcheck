//! `rustmon-server` library assembly: wires storage, state-engine, pollers, notifier,
//! ingest-push, web-api, `/healthz`, and deterministic graceful shutdown draining.

pub mod agent_receiver;
pub mod central_poller;
pub mod config;

use crate::agent_receiver::{SitePkiRuntime, run_agent_receiver_loop};
use crate::central_poller::run_central_poller_loop;
use crate::config::ServerConfig;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use ingest_push::IngestState;
use notifier::providers::RealNotificationTransport;
use notifier::rules::NotificationContext;
use notifier::spooler::NotifierEngine;
use sqlx::SqlitePool;
use state_engine::{DEFAULT_STALE_CHECK_INTERVAL, EVENT_CHANNEL_CAPACITY, StateEngine, TransitionEvent};
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use storage::db::init_sqlite_pool;
use storage::metrics::{MetricBatchWriter, spawn_hourly_compaction_task};
use storage::repo::{list_branches, list_folders, list_hosts};
use storage::repo_m3::{UpsertUser, list_users, upsert_user};
use storage::repo_m4::{merge_host_tags, resolve_effective_folders};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};
use web_api::auth::{Role, hash_password};
use web_api::rbac::WebApiState;
use web_api::sse::{SseEvent, emit_sse};

/// Errors emitted during server startup or runtime lifecycle.
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("storage error: {0}")]
    Storage(#[from] storage::StorageError),

    #[error("state-engine error: {0}")]
    StateEngine(#[from] state_engine::EngineError),

    #[error("notifier error: {0}")]
    Notifier(#[from] notifier::NotifierError),

    #[error("web-api error: {0}")]
    WebApi(#[from] web_api::WebApiError),

    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Shared state for `/healthz` probes.
#[derive(Clone)]
pub struct HealthState {
    pub pool: SqlitePool,
    pub engine: StateEngine,
}

async fn handle_healthz(State(state): State<HealthState>) -> impl IntoResponse {
    let db_ok = sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(&state.pool)
        .await
        .is_ok();

    if db_ok {
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ok",
                "service": "rustmon-server",
                "sqlite": "ok"
            })),
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "status": "degraded",
                "service": "rustmon-server",
                "sqlite": "error"
            })),
        )
    }
}

/// Builds the unified `rustmon-server` Axum router combining `/healthz`, `ingest-push`, and `web-api` (+ embedded UI).
pub fn build_server_router(
    health: HealthState,
    ingest: IngestState,
    web: WebApiState,
) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        .with_state(health)
        .merge(ingest_push::router(ingest))
        .merge(web_api::router(web))
}

async fn bootstrap_initial_admin(pool: &SqlitePool, cfg: &ServerConfig) -> Result<(), ServerError> {
    let existing = list_users(pool).await?;
    if !existing.is_empty() {
        return Ok(());
    }
    let Some(ref raw_pw) = cfg.bootstrap_admin_password else {
        return Ok(());
    };
    let pw_hash = hash_password(raw_pw.clone()).await?;
    upsert_user(
        pool,
        &UpsertUser {
            id: "u-admin".to_string(),
            username: cfg.bootstrap_admin_user.clone(),
            display_name: "Administrator".to_string(),
            password_hash: pw_hash,
            role: Role::SuperAdmin.as_str().to_string(),
            is_active: true,
            email: None,
            telegram_chat_id: None,
            whatsapp_target: None,
            personal_timeperiod: "24x7".to_string(),
            notify_telegram: true,
            notify_whatsapp: true,
            notify_email: true,
        },
    )
    .await?;
    tracing::info!(username = %cfg.bootstrap_admin_user, "bootstrapped initial SuperAdmin account");
    Ok(())
}

async fn build_notification_context(pool: &SqlitePool, ev: TransitionEvent) -> NotificationContext {
    let hosts = list_hosts(pool).await.unwrap_or_default();
    let host_opt = hosts.into_iter().find(|h| h.id == ev.host_id);
    let folders = list_folders(pool).await.unwrap_or_default();
    let eff_folders = resolve_effective_folders(&folders);

    let (folder_id, host_tags) = if let Some(ref h) = host_opt {
        let empty = HashMap::new();
        let f_tags = eff_folders
            .get(&h.folder_id)
            .map_or(&empty, |e| &e.tags);
        (h.folder_id.clone(), merge_host_tags(f_tags, &h.tags_json))
    } else {
        ("root".to_string(), HashMap::new())
    };

    let branch_name = if let Some(ref bid) = ev.branch_id {
        list_branches(pool)
            .await
            .ok()
            .and_then(|rows| rows.into_iter().find(|b| b.id == *bid))
            .map(|b| b.name)
    } else {
        None
    };

    NotificationContext {
        event: ev,
        branch_name,
        folder_id,
        host_tags,
    }
}

fn emit_transition_sse(sse_tx: &broadcast::Sender<SseEvent>, ev: &TransitionEvent) {
    emit_sse(
        sse_tx,
        "state_change",
        serde_json::json!({
            "occurred_utc": ev.occurred_utc.to_rfc3339(),
            "host_id": ev.host_id,
            "branch_id": ev.branch_id,
            "service_name": ev.service_name,
            "prev_state": ev.prev_state,
            "new_state": ev.new_state,
            "state_type": ev.state_type.as_str(),
            "source": ev.source.as_str(),
            "summary": ev.summary,
            "is_flapping": ev.is_flapping,
            "is_recovery": ev.is_recovery,
        }),
    );
}

/// Runs `rustmon-server` until `shutdown_signal` resolves, then drains metrics, events, and notifications cleanly.
pub async fn run_with_shutdown<F>(config: ServerConfig, shutdown_signal: F) -> Result<(), ServerError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let pool = init_sqlite_pool(&config.db_path).await?;
    run_with_pool_and_shutdown(pool, config, shutdown_signal).await
}

/// Inner server runner binding `config.bind_addr` and delegating to `serve_with_listener`.
pub async fn run_with_pool_and_shutdown<F>(
    pool: SqlitePool,
    config: ServerConfig,
    shutdown_signal: F,
) -> Result<(), ServerError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(&config.bind_addr).await?;
    serve_with_listener(pool, config, listener, shutdown_signal).await
}

/// Runs `rustmon-server` on an explicit pre-bound `TcpListener` with ordered graceful shutdown.
pub async fn serve_with_listener<F>(
    pool: SqlitePool,
    config: ServerConfig,
    listener: TcpListener,
    shutdown_signal: F,
) -> Result<(), ServerError>
where
    F: Future<Output = ()> + Send + 'static,
{
    bootstrap_initial_admin(&pool, &config).await?;
    let cipher = config.cipher();

    // 1. Metric Batch Writer + Hourly Compaction
    let (metric_writer, metric_worker) = MetricBatchWriter::spawn_default(pool.clone());
    let (compact_shutdown_tx, compact_shutdown_rx) = watch::channel(false);
    let compact_handle = spawn_hourly_compaction_task(pool.clone(), compact_shutdown_rx);

    // 2. State Engine + Transition Event Channel
    let (ev_tx, mut ev_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
    let engine = StateEngine::load_from_db(pool.clone(), Some(ev_tx)).await?;
    let (engine_shutdown_tx, engine_shutdown_rx) = watch::channel(false);
    let (state_tx, engine_handle) = engine.spawn(engine_shutdown_rx, DEFAULT_STALE_CHECK_INTERVAL);

    // 3. Notifier Engine + Background Spooler Worker
    let transport = Arc::new(RealNotificationTransport::new()?);
    let notifier_engine = Arc::new(NotifierEngine::new(
        pool.clone(),
        cipher.clone(),
        transport,
        None,
        config.ui_base_url.clone(),
    ));
    let (notif_tx, notif_rx) = mpsc::channel::<NotificationContext>(1024);
    let (notif_shutdown_tx, notif_shutdown_rx) = watch::channel(false);
    let notif_handle = notifier_engine.spawn(notif_rx, notif_shutdown_rx);

    // 4. Web API + Ingest Push + Checkmk Agent Receiver PKI
    let pki = SitePkiRuntime::load_or_init(&pool, &cipher)
        .await
        .map_err(std::io::Error::other)?;
    let receiver_listener = if let Some(ref recv_addr) = config.receiver_bind_addr {
        Some(TcpListener::bind(recv_addr).await?)
    } else {
        None
    };
    let receiver_port = receiver_listener
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
        .unwrap_or(8000);

    let (force_check_tx, force_check_rx) = mpsc::channel::<String>(256);
    let web_state = WebApiState::new(
        pool.clone(),
        cipher.clone(),
        config.jwt_secret.clone(),
        config.templates_dir.clone(),
    )
    .with_cookie_settings(config.cookie_secure, config.session_ttl_secs)
    .with_state_engine(engine.clone())
    .with_force_check_tx(force_check_tx.clone())
    .with_receiver_port(receiver_port);
    let reload_tx = web_state.reload_tx.clone();
    let reload_rx = web_state.subscribe_reload();
    let sse_tx = web_state.sse_tx.clone();

    // 5. Event Router bridging StateTransitionEvent -> Web UI SSE + Notifier
    let (ev_router_shutdown_tx, mut ev_router_shutdown_rx) = watch::channel(false);
    let pool_ev = pool.clone();
    let ev_router_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                maybe_ev = ev_rx.recv() => {
                    match maybe_ev {
                        Some(ev) => {
                            emit_transition_sse(&sse_tx, &ev);
                            if ev.should_notify {
                                let ctx = build_notification_context(&pool_ev, ev).await;
                                if let Err(err) = notif_tx.try_send(ctx) {
                                    tracing::warn!(error = %err, "dropped alert because notifier channel is full");
                                }
                            }
                        }
                        None => break,
                    }
                }
                res = ev_router_shutdown_rx.changed() => {
                    if res.is_err() || *ev_router_shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
        ev_rx.close();
        while let Some(ev) = ev_rx.recv().await {
            emit_transition_sse(&sse_tx, &ev);
            if ev.should_notify {
                let ctx = build_notification_context(&pool_ev, ev).await;
                let _ = notif_tx.send(ctx).await;
            }
        }
    });

    // 6. Central Fallback / Direct Poller Loop + Optional Agent Receiver HTTPS Port 8000
    let (poller_shutdown_tx, poller_shutdown_rx) = watch::channel(false);
    let poller_handle = tokio::spawn(run_central_poller_loop(
        pool.clone(),
        cipher.clone(),
        pki.clone(),
        engine.clone(),
        config.templates_dir.clone(),
        config.snmp_concurrency,
        config.icmp_concurrency,
        Duration::from_millis(config.ping_timeout_ms),
        metric_writer.clone(),
        state_tx.clone(),
        reload_rx,
        force_check_rx,
        poller_shutdown_rx,
    ));

    let (receiver_shutdown_tx, receiver_shutdown_rx) = watch::channel(false);
    let receiver_handle = receiver_listener.map(|recv_listener| {
        tokio::spawn(run_agent_receiver_loop(
            recv_listener,
            pool.clone(),
            pki,
            reload_tx,
            force_check_tx,
            receiver_shutdown_rx,
        ))
    });

    // 7. HTTP Server (`/healthz`, `ingest-push`, `web-api`)
    if let Ok(local_addr) = listener.local_addr() {
        tracing::info!(bind_addr = %local_addr, "rustmon-server listening");
    }

    let app = build_server_router(
        HealthState {
            pool: pool.clone(),
            engine: engine.clone(),
        },
        IngestState {
            pool: pool.clone(),
            metric_writer: metric_writer.clone(),
            state_tx: state_tx.clone(),
        },
        web_state,
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal)
        .await?;

    tracing::info!("shutdown signal received; starting ordered graceful drain");

    // Step A: Stop agent receiver & active pollers first so no new checks arrive
    let _ = receiver_shutdown_tx.send(true);
    if let Some(rh) = receiver_handle {
        let _ = rh.await;
    }
    let _ = poller_shutdown_tx.send(true);
    let _ = poller_handle.await;

    // Step B: Drop main producers of state_tx and drain StateEngine mpsc(4096)
    drop(state_tx);
    let _ = engine_shutdown_tx.send(true);
    let _ = engine_handle.await;

    // Step C: Drain remaining transition events -> Notifier, then flush Notification Spooler
    let _ = ev_router_shutdown_tx.send(true);
    let _ = ev_router_handle.await;
    let _ = notif_shutdown_tx.send(true);
    let _ = notif_handle.await;

    // Step D: Drop MetricBatchWriter and flush buffered metrics in SQLite transaction
    drop(metric_writer);
    metric_worker.join().await;

    // Step E: Stop hourly compaction & close SQLite WAL cleanly
    let _ = compact_shutdown_tx.send(true);
    let _ = compact_handle.await;
    pool.close().await;

    tracing::info!("rustmon-server shutdown complete");
    Ok(())
}

/// Cross-platform OS `SIGINT` (`Ctrl+C`) / Unix `SIGTERM` future.
pub async fn os_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term_stream = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut sig) = term_stream {
                    sig.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
