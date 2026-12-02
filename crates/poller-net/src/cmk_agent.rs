//! Async Checkmk / `cmkagent-rust` TCP 6556 pull client.

use chrono::{DateTime, Utc};
use shared_proto::checkmk_text::parse_checkmk_pull_payload;
use shared_proto::{CheckResult, HostState, MetricPoint, ServiceState};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

/// Default Checkmk / `cmkagent-rust` passive pull TCP port.
pub const DEFAULT_CMK_AGENT_PORT: u16 = 6556;

/// Upper bound on plain agent output per pull to prevent memory exhaustion on malformed streams.
const MAX_AGENT_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;

/// Checkmk 2.x agent-controller mTLS banner prefix emitted when agent TLS is active.
const CHECKMK_TLS_WIRE_PREFIX: &[u8; 2] = b"16";

/// Parses an IP or `IP:port` string into a `SocketAddr`, falling back to `default_port`.
pub fn parse_agent_socket_addr(raw: &str, default_port: u16) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(addr) = SocketAddr::from_str(trimmed) {
        return Some(addr);
    }
    let ip_candidate = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    IpAddr::from_str(ip_candidate)
        .ok()
        .map(|ip| SocketAddr::new(ip, default_port))
}

/// Pulls raw Checkmk text output from TCP `addr` and converts it into host/service `CheckResult`s.
pub async fn pull_cmk_agent(
    host_id: &str,
    addr: SocketAddr,
    timeout: Duration,
    default_ttl_sec: Option<u64>,
    now: DateTime<Utc>,
) -> Vec<CheckResult> {
    let started = Instant::now();
    let io_outcome = tokio::time::timeout(timeout, read_agent_stream(addr)).await;

    match io_outcome {
        Ok(Ok(bytes)) => {
            let rtt_ms = started.elapsed().as_secs_f64() * 1000.0;
            interpret_agent_bytes(host_id, addr, &bytes, rtt_ms, default_ttl_sec, now)
        }
        Ok(Err(err)) => vec![host_down_result(
            host_id,
            format!("CMK agent pull {addr} failed: {err}"),
            default_ttl_sec,
            now,
        )],
        Err(_) => vec![host_down_result(
            host_id,
            format!("CMK agent pull {addr} timed out after {}ms", timeout.as_millis()),
            default_ttl_sec,
            now,
        )],
    }
}

async fn read_agent_stream(addr: SocketAddr) -> Result<Vec<u8>, std::io::Error> {
    let mut stream = TcpStream::connect(addr).await?;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 1024];

    // Checkmk 2.x mTLS agents write the 2-byte "16" header and then wait for a TLS
    // ClientHello without closing the socket. Inspect the first >=2 bytes immediately so we
    // surface the TLS diagnostic without waiting for the full pull timeout.
    while buf.len() < CHECKMK_TLS_WIRE_PREFIX.len() {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(buf);
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    if buf.starts_with(CHECKMK_TLS_WIRE_PREFIX) {
        return Ok(buf);
    }

    let remaining = (MAX_AGENT_PAYLOAD_BYTES + 1).saturating_sub(buf.len());
    if remaining > 0 {
        let mut limited = stream.take(remaining as u64);
        limited.read_to_end(&mut buf).await?;
    }
    Ok(buf)
}

fn interpret_agent_bytes(
    host_id: &str,
    addr: SocketAddr,
    bytes: &[u8],
    rtt_ms: f64,
    default_ttl_sec: Option<u64>,
    now: DateTime<Utc>,
) -> Vec<CheckResult> {
    if bytes.len() > MAX_AGENT_PAYLOAD_BYTES {
        return vec![
            host_up_result(host_id, addr, rtt_ms, default_ttl_sec, now),
            agent_crit_service(
                host_id,
                format!("Checkmk agent payload from {addr} exceeded 2 MiB limit"),
                default_ttl_sec,
                now,
            ),
        ];
    }

    if bytes.starts_with(CHECKMK_TLS_WIRE_PREFIX) {
        return vec![
            host_up_result(host_id, addr, rtt_ms, default_ttl_sec, now),
            agent_crit_service(
                host_id,
                format!(
                    "Agent at {addr} requires Checkmk TLS ('16' banner); set [tls] mode = \"disabled\" or unregister TLS for plain TCP pull"
                ),
                default_ttl_sec,
                now,
            ),
        ];
    }

    let text = String::from_utf8_lossy(bytes);
    match parse_checkmk_pull_payload(&text, host_id, default_ttl_sec, now) {
        Ok(results) => results,
        Err(err) => vec![
            host_up_result(host_id, addr, rtt_ms, default_ttl_sec, now),
            agent_crit_service(
                host_id,
                format!("Invalid Checkmk agent payload from {addr}: {err}"),
                default_ttl_sec,
                now,
            ),
        ],
    }
}

fn host_up_result(
    host_id: &str,
    addr: SocketAddr,
    rtt_ms: f64,
    ttl_sec: Option<u64>,
    now: DateTime<Utc>,
) -> CheckResult {
    CheckResult {
        host_id: host_id.to_string(),
        service_name: None,
        state: HostState::Up.as_code(),
        summary: format!("CMK agent TCP {addr} reachable ({rtt_ms:.2}ms)"),
        metrics: vec![MetricPoint {
            key: "tcp_rtt_ms".to_string(),
            value: rtt_ms,
            unit: Some("ms".to_string()),
            warn: None,
            crit: None,
            min: Some(0.0),
            max: None,
        }],
        timestamp_utc: now,
        ttl_sec,
    }
}

fn host_down_result(
    host_id: &str,
    summary: String,
    ttl_sec: Option<u64>,
    now: DateTime<Utc>,
) -> CheckResult {
    CheckResult {
        host_id: host_id.to_string(),
        service_name: None,
        state: HostState::Down.as_code(),
        summary,
        metrics: Vec::new(),
        timestamp_utc: now,
        ttl_sec,
    }
}

fn agent_crit_service(
    host_id: &str,
    summary: String,
    ttl_sec: Option<u64>,
    now: DateTime<Utc>,
) -> CheckResult {
    CheckResult {
        host_id: host_id.to_string(),
        service_name: Some("Check_MK_Agent".to_string()),
        state: ServiceState::Crit.as_code(),
        summary,
        metrics: Vec::new(),
        timestamp_utc: now,
        ttl_sec,
    }
}
