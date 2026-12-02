//! Timeperiod schedule evaluator (`mon`..`sun` HH:MM-HH:MM windows with timezone offset).

use crate::NotifierError;
use chrono::{DateTime, Datelike, FixedOffset, Timelike, Utc, Weekday};
use std::collections::HashMap;

/// Default local offset (+07:00 Asia/Jakarta) when evaluating branch schedules.
pub const DEFAULT_TZ_OFFSET_SECS: i32 = 7 * 3600;

/// Evaluates whether `now` falls inside any configured window in `rules_json` for the given offset.
pub fn is_in_timeperiod(
    rules_json: &str,
    now: DateTime<Utc>,
    tz_offset_secs: i32,
) -> Result<bool, NotifierError> {
    let map: HashMap<String, Vec<String>> = serde_json::from_str(rules_json)?;
    let offset = FixedOffset::east_opt(tz_offset_secs)
        .unwrap_or_else(|| FixedOffset::east_opt(0).unwrap_or(FixedOffset::west_opt(0).unwrap_or(now.fixed_offset().timezone())));
    let local = now.with_timezone(&offset);

    let day_key = match local.weekday() {
        Weekday::Mon => "mon",
        Weekday::Tue => "tue",
        Weekday::Wed => "wed",
        Weekday::Thu => "thu",
        Weekday::Fri => "fri",
        Weekday::Sat => "sat",
        Weekday::Sun => "sun",
    };

    let Some(windows) = map.get(day_key) else {
        return Ok(false);
    };

    let current_min = local.hour() * 60 + local.minute();
    for range_str in windows {
        if let Some((start_min, end_min)) = parse_hhmm_range(range_str)
            && current_min >= start_min
            && current_min < end_min
        {
            return Ok(true);
        }
    }

    Ok(false)
}

fn parse_hhmm_range(raw: &str) -> Option<(u32, u32)> {
    let (start_s, end_s) = raw.trim().split_once('-')?;
    let start = parse_hhmm(start_s.trim(), false)?;
    let end = parse_hhmm(end_s.trim(), true)?;
    (start < end).then_some((start, end))
}

fn parse_hhmm(raw: &str, allow_2400: bool) -> Option<u32> {
    let (h_s, m_s) = raw.split_once(':')?;
    let h = h_s.parse::<u32>().ok()?;
    let m = m_s.parse::<u32>().ok()?;
    if allow_2400 && h == 24 && m == 0 {
        return Some(1440);
    }
    if h < 24 && m < 60 {
        Some(h * 60 + m)
    } else {
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn evaluates_24x7_and_jam_kerja_with_wib_offset() {
        let jam_kerja = r#"{"mon":["08:00-17:00"],"tue":["08:00-17:00"],"wed":["08:00-17:00"],"thu":["08:00-17:00"],"fri":["08:00-17:00"],"sat":["08:00-15:00"],"sun":[]}"#;
        // 2026-12-02 is Wednesday. 09:30 WIB == 02:30 UTC
        let wed_work = Utc.with_ymd_and_hms(2026, 12, 2, 2, 30, 0).unwrap();
        assert!(is_in_timeperiod(jam_kerja, wed_work, DEFAULT_TZ_OFFSET_SECS).unwrap());

        // 17:00 WIB == 10:00 UTC (half-open end boundary -> outside)
        let wed_after = Utc.with_ymd_and_hms(2026, 12, 2, 10, 0, 0).unwrap();
        assert!(!is_in_timeperiod(jam_kerja, wed_after, DEFAULT_TZ_OFFSET_SECS).unwrap());

        // 2026-12-06 is Sunday -> empty array
        let sun = Utc.with_ymd_and_hms(2026, 12, 6, 3, 0, 0).unwrap();
        assert!(!is_in_timeperiod(jam_kerja, sun, DEFAULT_TZ_OFFSET_SECS).unwrap());

        let always = r#"{"mon":["00:00-24:00"],"tue":["00:00-24:00"],"wed":["00:00-24:00"],"thu":["00:00-24:00"],"fri":["00:00-24:00"],"sat":["00:00-24:00"],"sun":["00:00-24:00"]}"#;
        assert!(is_in_timeperiod(always, sun, DEFAULT_TZ_OFFSET_SECS).unwrap());
    }
}
