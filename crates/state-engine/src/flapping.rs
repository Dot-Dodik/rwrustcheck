//! Sliding-window flapping detector (>= 4 state changes within 20 minutes).

use chrono::{DateTime, Utc};
use std::collections::VecDeque;

/// Flapping evaluation window: 20 minutes (1,200 seconds).
pub const FLAPPING_WINDOW_SECS: i64 = 1200;
/// Minimum state changes inside the window that trigger `FLAPPING`.
pub const FLAPPING_THRESHOLD: usize = 4;
/// Upper bound on tracked change timestamps per entity to bound memory usage.
const MAX_HISTORY_ENTRIES: usize = 64;

/// Drops recorded state-change timestamps older than the 20-minute sliding window.
pub fn prune_history(history: &mut VecDeque<DateTime<Utc>>, now: DateTime<Utc>) {
    while let Some(&front) = history.front() {
        if (now - front).num_seconds() > FLAPPING_WINDOW_SECS {
            history.pop_front();
        } else {
            break;
        }
    }
}

/// Records a state transition (ignoring initial `Pending -> ...` hydration) and evaluates flapping.
pub fn record_and_evaluate_flapping(
    history: &mut VecDeque<DateTime<Utc>>,
    state_changed: bool,
    was_pending: bool,
    now: DateTime<Utc>,
) -> bool {
    prune_history(history, now);
    if state_changed && !was_pending {
        if history.len() >= MAX_HISTORY_ENTRIES {
            history.pop_front();
        }
        history.push_back(now);
    }
    history.len() >= FLAPPING_THRESHOLD
}
