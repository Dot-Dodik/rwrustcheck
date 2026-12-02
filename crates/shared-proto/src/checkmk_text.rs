//! Parser for Checkmk-compatible plain-text push payloads emitted by `cmkagent-rust`.

use crate::{CheckBatch, CheckResult, CheckSource, HostState, MetricPoint, ProtoError, ServiceState};
use chrono::{DateTime, TimeZone, Utc};

/// Optional HTTP header metadata sent by `cmkagent-rust`.
#[derive(Debug, Clone, Default)]
pub struct AgentTextHeaders {
    pub hostname: Option<String>,
    pub agent_version: Option<String>,
    pub branch_id: Option<String>,
    pub default_ttl_sec: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveSection {
    None,
    CheckMk,
    Local {
        timestamp_utc: Option<DateTime<Utc>>,
        ttl_sec: Option<u64>,
    },
    Uptime,
    Cpu,
}

#[derive(Default)]
struct ParsedAgentSections {
    hostname: Option<String>,
    agent_os: Option<String>,
    agent_version: Option<String>,
    uptime_secs: Option<f64>,
    cpu_loads: Option<(f64, f64, f64)>,
    raw_local_lines: Vec<(Option<DateTime<Utc>>, Option<u64>, String)>,
}

fn scan_agent_sections(body: &str) -> ParsedAgentSections {
    let mut section = ActiveSection::None;
    let mut out = ParsedAgentSections::default();

    for raw_line in body.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if trimmed.starts_with("<<<") && trimmed.ends_with(">>>") {
            section = parse_section_header(trimmed);
            continue;
        }

        match section {
            ActiveSection::CheckMk => {
                if let Some((k, v)) = trimmed.split_once(':') {
                    let val = v.trim();
                    match k.trim().to_ascii_lowercase().as_str() {
                        "hostname" if !val.is_empty() => out.hostname = Some(val.to_string()),
                        "agentos" if !val.is_empty() => out.agent_os = Some(val.to_string()),
                        "version" if !val.is_empty() => out.agent_version = Some(val.to_string()),
                        _ => {}
                    }
                }
            }
            ActiveSection::Local {
                timestamp_utc,
                ttl_sec,
            } => {
                out.raw_local_lines
                    .push((timestamp_utc, ttl_sec, line.to_string()));
            }
            ActiveSection::Uptime => {
                if out.uptime_secs.is_none()
                    && let Some(first_token) = trimmed.split_whitespace().next()
                    && let Ok(secs) = first_token.parse::<f64>()
                    && secs.is_finite()
                    && secs >= 0.0
                {
                    out.uptime_secs = Some(secs);
                }
            }
            ActiveSection::Cpu => {
                if out.cpu_loads.is_none() {
                    let mut nums = trimmed
                        .split_whitespace()
                        .take(3)
                        .filter_map(|t| t.parse::<f64>().ok())
                        .filter(|v| v.is_finite() && *v >= 0.0);
                    if let (Some(l1), Some(l5), Some(l15)) =
                        (nums.next(), nums.next(), nums.next())
                    {
                        out.cpu_loads = Some((l1, l5, l15));
                    }
                }
            }
            ActiveSection::None => {}
        }
    }

    out
}

fn build_host_and_section_results(
    sections: ParsedAgentSections,
    host_id: &str,
    mode_label: &str,
    default_ttl_sec: Option<u64>,
    received_at: DateTime<Utc>,
    preserve_cached_ts: bool,
) -> Vec<CheckResult> {
    let mut results = Vec::with_capacity(sections.raw_local_lines.len() + 3);
    let host_summary = match (&sections.agent_os, &sections.agent_version) {
        (Some(os), Some(ver)) => format!("Agent {mode_label} OK ({os}, {ver})"),
        (Some(os), None) => format!("Agent {mode_label} OK ({os})"),
        (None, Some(ver)) => format!("Agent {mode_label} OK ({ver})"),
        (None, None) => format!("Agent {mode_label} OK"),
    };

    results.push(CheckResult {
        host_id: host_id.to_string(),
        service_name: None,
        state: HostState::Up.as_code(),
        summary: host_summary,
        metrics: Vec::new(),
        timestamp_utc: received_at,
        ttl_sec: default_ttl_sec,
    });

    if let Some(secs) = sections.uptime_secs {
        results.push(CheckResult {
            host_id: host_id.to_string(),
            service_name: Some("Uptime".to_string()),
            state: ServiceState::Ok.as_code(),
            summary: format!("Up since {:.0}s", secs),
            metrics: vec![MetricPoint {
                key: "uptime_sec".to_string(),
                value: secs,
                unit: Some("s".to_string()),
                warn: None,
                crit: None,
                min: Some(0.0),
                max: None,
            }],
            timestamp_utc: received_at,
            ttl_sec: default_ttl_sec,
        });
    }

    if let Some((load1, load5, load15)) = sections.cpu_loads {
        results.push(CheckResult {
            host_id: host_id.to_string(),
            service_name: Some("CPU_Load".to_string()),
            state: ServiceState::Ok.as_code(),
            summary: format!("Load 1m={load1:.2}, 5m={load5:.2}, 15m={load15:.2}"),
            metrics: vec![
                MetricPoint {
                    key: "load1".to_string(),
                    value: load1,
                    unit: None,
                    warn: None,
                    crit: None,
                    min: Some(0.0),
                    max: None,
                },
                MetricPoint {
                    key: "load5".to_string(),
                    value: load5,
                    unit: None,
                    warn: None,
                    crit: None,
                    min: Some(0.0),
                    max: None,
                },
                MetricPoint {
                    key: "load15".to_string(),
                    value: load15,
                    unit: None,
                    warn: None,
                    crit: None,
                    min: Some(0.0),
                    max: None,
                },
            ],
            timestamp_utc: received_at,
            ttl_sec: default_ttl_sec,
        });
    }

    for (ts_opt, ttl_opt, line) in sections.raw_local_lines {
        let ts = if preserve_cached_ts {
            ts_opt.unwrap_or(received_at)
        } else {
            received_at
        };
        if let Some(parsed) = parse_local_line(host_id, &line, ts, ttl_opt.or(default_ttl_sec)) {
            results.push(parsed);
        }
    }

    results
}

/// Parses a `text/plain` Checkmk agent output payload into a `CheckBatch`.
pub fn parse_checkmk_agent_payload(
    body: &str,
    headers: &AgentTextHeaders,
    batch_id: String,
    received_at: DateTime<Utc>,
) -> Result<CheckBatch, ProtoError> {
    let sections = scan_agent_sections(body);
    let host_id = sections
        .hostname
        .as_deref()
        .or(headers.hostname.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ProtoError::MissingField("Hostname / X-CMK-Hostname"))?
        .to_string();

    let mut sections_with_hdr = sections;
    if sections_with_hdr.agent_version.is_none() {
        sections_with_hdr.agent_version = headers
            .agent_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
    }

    let results = build_host_and_section_results(
        sections_with_hdr,
        &host_id,
        "push",
        headers.default_ttl_sec,
        received_at,
        true,
    );

    Ok(CheckBatch {
        batch_id,
        source: CheckSource::AgentPush,
        branch_id: headers.branch_id.clone(),
        proxy_host_id: None,
        sent_at_utc: received_at,
        is_historical_replay: false,
        results,
    })
}

/// Parses raw Checkmk / `cmkagent-rust` TCP 6556 pull output bound explicitly to `host_id`.
pub fn parse_checkmk_pull_payload(
    body: &str,
    host_id: &str,
    default_ttl_sec: Option<u64>,
    received_at: DateTime<Utc>,
) -> Result<Vec<CheckResult>, ProtoError> {
    let clean_host_id = host_id.trim();
    if clean_host_id.is_empty() {
        return Err(ProtoError::MissingField("host_id"));
    }
    let sections = scan_agent_sections(body);
    let has_content = sections.hostname.is_some()
        || sections.agent_os.is_some()
        || sections.agent_version.is_some()
        || sections.uptime_secs.is_some()
        || sections.cpu_loads.is_some()
        || !sections.raw_local_lines.is_empty();
    if !has_content {
        return Err(ProtoError::InvalidCheckmkPayload(
            "empty or unrecognized Checkmk agent output".to_string(),
        ));
    }

    Ok(build_host_and_section_results(
        sections,
        clean_host_id,
        "pull",
        default_ttl_sec,
        received_at,
        false,
    ))
}

fn parse_section_header(header: &str) -> ActiveSection {
    let inner = header.trim_start_matches("<<<").trim_end_matches(">>>");
    let mut parts = inner.split(':');
    let name = parts.next().unwrap_or_default().trim();

    match name {
        "check_mk" => ActiveSection::CheckMk,
        "uptime" => ActiveSection::Uptime,
        "cpu" => ActiveSection::Cpu,
        "local" => {
            let mut timestamp_utc = None;
            let mut ttl_sec = None;
            for part in parts {
                if let Some(cached_args) = part.strip_prefix("cached(").and_then(|s| s.strip_suffix(')'))
                    && let Some((epoch_str, ttl_str)) = cached_args.split_once(',')
                {
                    if let Ok(epoch) = epoch_str.trim().parse::<i64>() {
                        timestamp_utc = Utc.timestamp_opt(epoch, 0).single();
                    }
                    if let Ok(ttl) = ttl_str.trim().parse::<u64>() {
                        ttl_sec = Some(ttl);
                    }
                }
            }
            ActiveSection::Local {
                timestamp_utc,
                ttl_sec,
            }
        }
        _ => ActiveSection::None,
    }
}

fn parse_local_line(
    host_id: &str,
    line: &str,
    timestamp_utc: DateTime<Utc>,
    ttl_sec: Option<u64>,
) -> Option<CheckResult> {
    let trimmed = line.trim_start();
    let (state_tok, rest) = split_ws_token(trimmed)?;
    let raw_state = state_tok.parse::<u8>().ok()?;
    let state = ServiceState::from_code(raw_state).as_code();

    let rest = rest.trim_start();
    let (service_name, after_name) = if let Some(after_open) = rest.strip_prefix('"') {
        let close_idx = after_open.find('"')?;
        let name = after_open[..close_idx].trim();
        (name.to_string(), &after_open[close_idx + 1..])
    } else {
        let (tok, rem) = split_ws_token(rest)?;
        (tok.to_string(), rem)
    };

    if service_name.is_empty() {
        return None;
    }

    let after_name = after_name.trim_start();
    let (perf_tok, summary_raw) = match split_ws_token(after_name) {
        Some((tok, rem)) => (tok, rem.trim_start()),
        None => ("-", ""),
    };

    let metrics = if perf_tok == "-" {
        Vec::new()
    } else {
        parse_perfdata_token(perf_tok)
    };

    let summary = summary_raw.replace("\\n", "\n");

    Some(CheckResult {
        host_id: host_id.to_string(),
        service_name: Some(service_name),
        state,
        summary,
        metrics,
        timestamp_utc,
        ttl_sec,
    })
}

fn split_ws_token(input: &str) -> Option<(&str, &str)> {
    let s = input.trim_start();
    if s.is_empty() {
        return None;
    }
    match s.find(char::is_whitespace) {
        Some(idx) => Some((&s[..idx], &s[idx..])),
        None => Some((s, "")),
    }
}

fn parse_perfdata_token(perf_tok: &str) -> Vec<MetricPoint> {
    perf_tok
        .split('|')
        .filter_map(|item| {
            let item = item.trim();
            let (key, rhs) = item.split_once('=')?;
            let key = key.trim();
            if key.is_empty() {
                return None;
            }
            let mut fields = rhs.split(';');
            let val_with_unit = fields.next()?.trim();
            let (value, unit) = parse_numeric_and_unit(val_with_unit)?;
            let warn = fields.next().and_then(parse_opt_f64);
            let crit = fields.next().and_then(parse_opt_f64);
            let min = fields.next().and_then(parse_opt_f64);
            let max = fields.next().and_then(parse_opt_f64);

            Some(MetricPoint {
                key: key.to_string(),
                value,
                unit,
                warn,
                crit,
                min,
                max,
            })
        })
        .collect()
}

fn parse_numeric_and_unit(raw: &str) -> Option<(f64, Option<String>)> {
    let split_at = raw
        .find(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | '-' | '+' | 'e' | 'E')))
        .unwrap_or(raw.len());
    let num_part = &raw[..split_at];
    let unit_part = raw[split_at..].trim();
    let val = num_part.parse::<f64>().ok()?;
    if !val.is_finite() {
        return None;
    }
    let unit = if unit_part.is_empty() {
        None
    } else {
        Some(unit_part.to_string())
    };
    Some((val, unit))
}

fn parse_opt_f64(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val = trimmed.parse::<f64>().ok()?;
    val.is_finite().then_some(val)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_cmkagent_rust_payload_with_cached_and_pipe_metrics() {
        let payload = concat!(
            "<<<check_mk>>>\n",
            "Version: Agen BMS : 1.0.2\n",
            "AgentOS: linux\n",
            "Hostname: BCPKDR-TEST\n",
            "<<<uptime>>>\n",
            "12345.00 98765.00\n",
            "<<<local:sep(0)>>>\n",
            "0 \"Info_CPU\" load=10%;85;95;0;100 Spesifikasi : i3-14100\\nBaris 2\n",
            "1 \"Transport_Status\" push_success=5|push_failure=2 Status : WARNING\n",
            "<<<local:cached(1794500000,86400):sep(0)>>>\n",
            "0 \"Info_OS\" - OK - OS: Linux Mint 22.3\n",
        );

        let now = Utc.with_ymd_and_hms(2026, 12, 2, 3, 0, 0).unwrap();
        let headers = AgentTextHeaders {
            branch_id: Some("depo-kediri".to_string()),
            default_ttl_sec: Some(180),
            ..Default::default()
        };

        let batch = parse_checkmk_agent_payload(payload, &headers, "b-cmk".to_string(), now)
            .expect("parse payload");

        assert_eq!(batch.source, CheckSource::AgentPush);
        assert_eq!(batch.branch_id.as_deref(), Some("depo-kediri"));
        // Host + Uptime + 3 local checks = 5 results
        assert_eq!(batch.results.len(), 5);

        let host_res = &batch.results[0];
        assert_eq!(host_res.host_id, "BCPKDR-TEST");
        assert_eq!(host_res.service_name, None);
        assert_eq!(host_res.state, HostState::Up.as_code());

        let uptime_res = &batch.results[1];
        assert_eq!(uptime_res.service_name.as_deref(), Some("Uptime"));
        assert_eq!(uptime_res.metrics[0].value, 12345.0);

        let cpu_res = &batch.results[2];
        assert_eq!(cpu_res.service_name.as_deref(), Some("Info_CPU"));
        assert_eq!(cpu_res.metrics[0].key, "load");
        assert_eq!(cpu_res.metrics[0].value, 10.0);
        assert_eq!(cpu_res.metrics[0].unit.as_deref(), Some("%"));
        assert_eq!(cpu_res.metrics[0].warn, Some(85.0));
        assert_eq!(cpu_res.metrics[0].crit, Some(95.0));
        assert_eq!(cpu_res.summary, "Spesifikasi : i3-14100\nBaris 2");

        let transport_res = &batch.results[3];
        assert_eq!(transport_res.state, ServiceState::Warn.as_code());
        assert_eq!(transport_res.metrics.len(), 2);
        assert_eq!(transport_res.metrics[0].key, "push_success");
        assert_eq!(transport_res.metrics[1].key, "push_failure");

        let cached_res = &batch.results[4];
        assert_eq!(cached_res.service_name.as_deref(), Some("Info_OS"));
        assert_eq!(cached_res.ttl_sec, Some(86400));
        assert_eq!(cached_res.timestamp_utc.timestamp(), 1794500000);
    }

    #[test]
    fn falls_back_to_header_hostname_or_errors_when_missing() {
        let now = Utc::now();
        let err = parse_checkmk_agent_payload(
            "<<<local:sep(0)>>>\n0 \"Svc\" - OK\n",
            &AgentTextHeaders::default(),
            "b-1".to_string(),
            now,
        )
        .unwrap_err();
        assert!(matches!(err, ProtoError::MissingField(_)));

        let ok = parse_checkmk_agent_payload(
            "<<<local:sep(0)>>>\n0 \"Svc\" - OK\n",
            &AgentTextHeaders {
                hostname: Some("HDR-HOST".to_string()),
                ..Default::default()
            },
            "b-2".to_string(),
            now,
        )
        .expect("header hostname fallback");
        assert_eq!(ok.results[0].host_id, "HDR-HOST");
    }

    #[test]
    fn parses_cmkagent_pull_payload_and_preserves_registered_host_id() {
        let payload = concat!(
            "<<<check_mk>>>\n",
            "Version: Agen BMS : 1.0.2\n",
            "AgentOS: windows\n",
            "Hostname: RAW-HOST-FROM-AGENT\n",
            "<<<uptime>>>\n",
            "54321.00 100.00\n",
            "<<<cpu>>>\n",
            "0.42 0.31 0.25 1/240 9981\n",
            "<<<local:sep(0)>>>\n",
            "0 \"Agent_Status\" connections=12|rejected=0 Status : OK | Version : 1.0.2 | Collection : Pull primary\n",
            "<<<local:cached(1700000000,86400):sep(0)>>>\n",
            "0 \"Storage_Usage_C\" used=42%;80;90;0;100 Free 58%\n",
        );

        let now = Utc.with_ymd_and_hms(2026, 12, 2, 8, 0, 0).unwrap();
        let results = parse_checkmk_pull_payload(payload, "win-kasir-01", Some(180), now)
            .expect("pull parse");

        // Host + Uptime + CPU_Load + Agent_Status + Storage_Usage_C = 5
        assert_eq!(results.len(), 5);
        for res in &results {
            assert_eq!(res.host_id, "win-kasir-01");
            assert_eq!(res.timestamp_utc, now);
        }
        assert!(results[0].summary.contains("Agent pull OK (windows, Agen BMS : 1.0.2)"));
        assert_eq!(results[2].service_name.as_deref(), Some("CPU_Load"));
        assert_eq!(results[2].metrics[0].key, "load1");
        assert!((results[2].metrics[0].value - 0.42).abs() < 1e-9);
        assert_eq!(results[3].service_name.as_deref(), Some("Agent_Status"));
        assert_eq!(results[3].metrics.len(), 2);
        assert_eq!(results[4].service_name.as_deref(), Some("Storage_Usage_C"));
        assert_eq!(results[4].ttl_sec, Some(86400));
    }
}
