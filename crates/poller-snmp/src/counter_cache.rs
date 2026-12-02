//! 32-bit and 64-bit counter rate cache resilient to counter wrap and device reboots.

use chrono::{DateTime, Utc};
use dashmap::DashMap;

#[derive(Debug, Clone, Copy)]
struct CounterSample {
    value: u64,
    ts: DateTime<Utc>,
}

/// Thread-safe cache storing previous SNMP counter observations per `(host_id, service_name, metric_key)`.
#[derive(Debug, Default)]
pub struct CounterCache {
    samples: DashMap<(String, String, String), CounterSample>,
}

impl CounterCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes `(delta / elapsed_secs) * multiplier` while detecting 32/64-bit wraps and reboots.
    ///
    /// Returns `None` on the initial baseline observation, non-positive time delta, or reboot reset.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_rate(
        &self,
        host_id: &str,
        service_name: &str,
        metric_key: &str,
        current_val: u64,
        now: DateTime<Utc>,
        is_64bit: bool,
        multiplier: f64,
    ) -> Option<f64> {
        let key = (
            host_id.to_string(),
            service_name.to_string(),
            metric_key.to_string(),
        );
        let prev = self.samples.insert(
            key,
            CounterSample {
                value: current_val,
                ts: now,
            },
        )?;

        let dt_ms = (now - prev.ts).num_milliseconds();
        if dt_ms <= 0 {
            return None;
        }
        let dt_sec = dt_ms as f64 / 1000.0;

        let delta = if current_val >= prev.value {
            current_val - prev.value
        } else if !is_64bit && prev.value >= 0x8000_0000 && current_val < 0x8000_0000 && prev.value <= u64::from(u32::MAX) {
            (u64::from(u32::MAX) - prev.value) + 1 + current_val
        } else if is_64bit && prev.value >= (u64::MAX / 2) && current_val < (u64::MAX / 2) {
            (u64::MAX - prev.value).saturating_add(1).saturating_add(current_val)
        } else {
            // Device reboot or manual counter clear: baseline updated above, skip bogus spike.
            return None;
        };

        Some((delta as f64 / dt_sec) * multiplier)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;

    #[test]
    fn handles_64bit_bps_wrap_32bit_wrap_and_reboot_reset() {
        let cache = CounterCache::new();
        let t0 = Utc::now();

        // 1. First poll establishes baseline -> None
        assert_eq!(
            cache.compute_rate("r1", "If1", "in_bps", 1_000, t0, true, 8.0),
            None
        );
        // 2. Normal 64-bit delta: +10,000 bytes in 10s * 8 = 8,000 bps
        let rate = cache
            .compute_rate(
                "r1",
                "If1",
                "in_bps",
                11_000,
                t0 + ChronoDuration::seconds(10),
                true,
                8.0,
            )
            .unwrap();
        assert!((rate - 8000.0).abs() < 1e-6);

        // 3. 64-bit counter wrap near u64::MAX
        let near_max = u64::MAX - 99;
        let _ = cache.compute_rate("r1", "IfWrap", "in_bps", near_max, t0, true, 8.0);
        let wrap_rate = cache
            .compute_rate(
                "r1",
                "IfWrap",
                "in_bps",
                100,
                t0 + ChronoDuration::seconds(10),
                true,
                8.0,
            )
            .unwrap();
        // (99 + 1 + 100) * 8 / 10 = 160 bps
        assert!((wrap_rate - 160.0).abs() < 1e-6);

        // 4. 32-bit wrap
        let _ = cache.compute_rate(
            "r1",
            "If32",
            "err",
            u64::from(u32::MAX) - 4,
            t0,
            false,
            1.0,
        );
        let rate32 = cache
            .compute_rate("r1", "If32", "err", 5, t0 + ChronoDuration::seconds(10), false, 1.0)
            .unwrap();
        assert!((rate32 - 1.0).abs() < 1e-6);

        // 5. Device reboot (non-wrap counter drop from 500_000 to 120) -> None, no negative spike
        let _ = cache.compute_rate("r1", "IfReboot", "in_bps", 500_000, t0, true, 8.0);
        assert_eq!(
            cache.compute_rate(
                "r1",
                "IfReboot",
                "in_bps",
                120,
                t0 + ChronoDuration::seconds(10),
                true,
                8.0
            ),
            None
        );
    }
}
