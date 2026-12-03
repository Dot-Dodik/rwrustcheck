//! Async Checkmk / `cmkagent-rust` TCP 6556 pull client with Checkmk 2.x mTLS + zlib support.

use crate::mtls_pki::build_mtls_pull_client_config;
use chrono::{DateTime, Utc};
use rustls::pki_types::ServerName;
use shared_proto::checkmk_text::parse_checkmk_pull_bundle;
use shared_proto::inventory::HostInventorySnapshot;
use shared_proto::zlib_inflate::decode_checkmk_tls_framed;
use shared_proto::{CheckResult, HostState, MetricPoint, ServiceState};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Default Checkmk / `cmkagent-rust` passive pull TCP port.
pub const DEFAULT_CMK_AGENT_PORT: u16 = 6556;

/// Upper bound on uncompressed Checkmk text output per pull (8 MiB for large software inventories).
const MAX_AGENT_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
/// Upper bound on compressed TLS frame read before zlib inflation (2 MiB).
const MAX_COMPRESSED_TLS_BYTES: usize = 2 * 1024 * 1024;

/// Checkmk 2.x agent-controller mTLS banner prefix emitted when agent TLS is active.
pub const CHECKMK_TLS_WIRE_PREFIX: &[u8; 2] = b"16";

/// mTLS pull identity and root trust used when pulling an agent registered to RustMon.
#[derive(Debug, Clone, Copy)]
pub struct AgentMtlsPullCredentials<'a> {
    pub ca_cert_der: &'a [u8],
    pub client_cert_der: &'a [u8],
    pub client_key_pkcs8_der: &'a [u8],
    pub agent_uuid: &'a str,
}

/// Result bundle returned by [`pull_cmk_agent_full`].
#[derive(Debug, Clone, Default)]
pub struct PulledAgentData {
    pub results: Vec<CheckResult>,
    pub inventory: Option<HostInventorySnapshot>,
}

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

/// Pulls Checkmk agent output (plain TCP or Checkmk 2.x mTLS) returning checks and optional HW/SW inventory.
pub async fn pull_cmk_agent_full(
    host_id: &str,
    addr: SocketAddr,
    timeout: Duration,
    default_ttl_sec: Option<u64>,
    mtls: Option<&AgentMtlsPullCredentials<'_>>,
    now: DateTime<Utc>,
) -> PulledAgentData {
    let started = Instant::now();
    let io_outcome = tokio::time::timeout(timeout, read_agent_payload(addr, mtls)).await;

    match io_outcome {
        Ok(Ok(StreamReadOutcome::Text(text))) => {
            let rtt_ms = started.elapsed().as_secs_f64() * 1000.0;
            interpret_agent_text(host_id, addr, &text, rtt_ms, default_ttl_sec, now)
        }
        Ok(Ok(StreamReadOutcome::TlsRequiredBanner)) => {
            let rtt_ms = started.elapsed().as_secs_f64() * 1000.0;
            PulledAgentData {
                results: vec![
                    host_up_result(host_id, addr, rtt_ms, default_ttl_sec, now),
                    agent_crit_service(
                        host_id,
                        format!(
                            "Agent at {addr} requires Checkmk TLS ('16' banner); register this host with `cmkagent register --server <SERVER>:8000 --site rustmon --user admin --hostname {host_id} --trust-cert` or set [tls] mode = \"disabled\""
                        ),
                        default_ttl_sec,
                        now,
                    ),
                ],
                inventory: None,
            }
        }
        Ok(Err(msg)) => PulledAgentData {
            results: vec![host_down_result(
                host_id,
                format!("CMK agent pull {addr} failed: {msg}"),
                default_ttl_sec,
                now,
            )],
            inventory: None,
        },
        Err(_) => PulledAgentData {
            results: vec![host_down_result(
                host_id,
                format!("CMK agent pull {addr} timed out after {}ms", timeout.as_millis()),
                default_ttl_sec,
                now,
            )],
            inventory: None,
        },
    }
}

/// Pulls raw Checkmk text output from TCP `addr` returning only `CheckResult` rows.
pub async fn pull_cmk_agent(
    host_id: &str,
    addr: SocketAddr,
    timeout: Duration,
    default_ttl_sec: Option<u64>,
    now: DateTime<Utc>,
) -> Vec<CheckResult> {
    pull_cmk_agent_full(host_id, addr, timeout, default_ttl_sec, None, now)
        .await
        .results
}

enum StreamReadOutcome {
    Text(String),
    TlsRequiredBanner,
}

async fn read_agent_payload(
    addr: SocketAddr,
    mtls: Option<&AgentMtlsPullCredentials<'_>>,
) -> Result<StreamReadOutcome, String> {
    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("TCP connect: {e}"))?;

    let mut prefix = [0u8; 2];
    match stream.read_exact(&mut prefix).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err("agent closed connection before sending output".to_string());
        }
        Err(e) => return Err(format!("TCP read header: {e}")),
    }

    if &prefix == CHECKMK_TLS_WIRE_PREFIX {
        let Some(creds) = mtls else {
            return Ok(StreamReadOutcome::TlsRequiredBanner);
        };
        let client_cfg = build_mtls_pull_client_config(
            creds.ca_cert_der,
            creds.client_cert_der,
            creds.client_key_pkcs8_der,
            creds.agent_uuid,
        )?;
        let uuid_lower = creds.agent_uuid.trim().to_ascii_lowercase();
        let server_name = ServerName::try_from(uuid_lower)
            .map_err(|e| format!("invalid agent UUID SNI '{}': {e}", creds.agent_uuid))?;

        let connector = TlsConnector::from(client_cfg);
        let tls_stream = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| format!("mTLS handshake failed: {e}"))?;

        let mut framed = Vec::with_capacity(16 * 1024);
        let mut limited = tls_stream.take((MAX_COMPRESSED_TLS_BYTES + 1) as u64);
        limited
            .read_to_end(&mut framed)
            .await
            .map_err(|e| format!("mTLS payload read failed: {e}"))?;

        if framed.len() > MAX_COMPRESSED_TLS_BYTES {
            return Err("compressed Checkmk mTLS frame exceeds 2 MiB limit".to_string());
        }
        let plain_bytes = decode_checkmk_tls_framed(&framed, MAX_AGENT_PAYLOAD_BYTES)
            .map_err(|e| format!("Checkmk mTLS frame decode: {e}"))?;
        return Ok(StreamReadOutcome::Text(
            String::from_utf8_lossy(&plain_bytes).into_owned(),
        ));
    }

    let mut raw = Vec::with_capacity(8192);
    raw.extend_from_slice(&prefix);
    let remaining = (MAX_AGENT_PAYLOAD_BYTES + 1).saturating_sub(raw.len());
    let mut limited = stream.take(remaining as u64);
    limited
        .read_to_end(&mut raw)
        .await
        .map_err(|e| format!("plain payload read: {e}"))?;

    if raw.len() > MAX_AGENT_PAYLOAD_BYTES {
        return Err("plain Checkmk agent payload exceeded 8 MiB limit".to_string());
    }
    Ok(StreamReadOutcome::Text(
        String::from_utf8_lossy(&raw).into_owned(),
    ))
}

fn interpret_agent_text(
    host_id: &str,
    addr: SocketAddr,
    text: &str,
    rtt_ms: f64,
    default_ttl_sec: Option<u64>,
    now: DateTime<Utc>,
) -> PulledAgentData {
    match parse_checkmk_pull_bundle(text, host_id, default_ttl_sec, now) {
        Ok(bundle) => PulledAgentData {
            results: bundle.results,
            inventory: bundle.inventory,
        },
        Err(err) => PulledAgentData {
            results: vec![
                host_up_result(host_id, addr, rtt_ms, default_ttl_sec, now),
                agent_crit_service(
                    host_id,
                    format!("Invalid Checkmk agent payload from {addr}: {err}"),
                    default_ttl_sec,
                    now,
                ),
            ],
            inventory: None,
        },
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
