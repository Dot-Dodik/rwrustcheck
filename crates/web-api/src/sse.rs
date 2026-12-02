//! Real-time Server-Sent Events (`/api/v1/events/stream`) broadcaster for state transitions
//! and WATO change activations.

use crate::rbac::{AuthUser, WebApiState};
use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::stream::{self, Stream};
use serde::Serialize;
use state_engine::TransitionEvent;
use std::convert::Infallible;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;

/// Event envelope pushed to live dashboard SSE subscribers.
#[derive(Debug, Clone, Serialize)]
pub struct SseEvent {
    pub event_type: String,
    pub payload: serde_json::Value,
}

/// Publishes a best-effort SSE event without failing if no browsers are connected.
pub fn emit_sse(tx: &broadcast::Sender<SseEvent>, event_type: &str, payload: serde_json::Value) {
    let _ = tx.send(SseEvent {
        event_type: event_type.to_string(),
        payload,
    });
}

/// Bridges `state-engine` transition events into the `web-api` SSE broadcast channel.
pub fn spawn_sse_bridge(
    mut event_rx: mpsc::Receiver<TransitionEvent>,
    sse_tx: broadcast::Sender<SseEvent>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(ev) = event_rx.recv().await {
            let payload = serde_json::json!({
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
            });
            emit_sse(&sse_tx, "state_change", payload);
        }
    })
}

/// Authenticated `GET /api/v1/events/stream` endpoint with 15s keep-alive heartbeats.
pub async fn handle_sse_stream(
    _auth: AuthUser,
    State(state): State<WebApiState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.sse_tx.subscribe();
    let stream = stream::unfold(rx, |mut rx| async move {
        match rx.recv().await {
            Ok(ev) => {
                let sse_ev = Event::default()
                    .event(ev.event_type)
                    .data(ev.payload.to_string());
                Some((Ok::<Event, Infallible>(sse_ev), rx))
            }
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                let data = serde_json::json!({ "lagged": skipped }).to_string();
                let sse_ev = Event::default().event("state_change").data(data);
                Some((Ok::<Event, Infallible>(sse_ev), rx))
            }
            Err(broadcast::error::RecvError::Closed) => None,
        }
    });

    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}
