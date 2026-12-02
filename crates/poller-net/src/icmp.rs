//! Async ICMPv4 Ping (RFC 792) with RTT min/avg/max, packet loss, and jitter metrics.

use crate::NetPollerError;
use chrono::{DateTime, Utc};
use rand::RngCore;
use shared_proto::{CheckResult, MetricPoint, ServiceState};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

const ICMP_TYPE_ECHO_REPLY: u8 = 0;
const ICMP_TYPE_ECHO_REQUEST: u8 = 8;

/// Aggregated ICMP probe statistics for a single host poll.
#[derive(Debug, Clone, PartialEq)]
pub struct PingStats {
    pub transmitted: u32,
    pub received: u32,
    pub packet_loss_pct: f64,
    pub rtt_min_ms: Option<f64>,
    pub rtt_avg_ms: Option<f64>,
    pub rtt_max_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
}

/// Computes RFC 1889/3550-style mean consecutive RTT jitter, min/avg/max RTT, and packet loss %.
pub fn compute_ping_stats(transmitted: u32, rtts_ms: &[f64]) -> PingStats {
    let tx = transmitted.max(1);
    let rx = u32::try_from(rtts_ms.len()).unwrap_or(tx).min(tx);
    let loss_pct = ((f64::from(tx - rx)) / f64::from(tx)) * 100.0;

    if rtts_ms.is_empty() {
        return PingStats {
            transmitted: tx,
            received: 0,
            packet_loss_pct: 100.0,
            rtt_min_ms: None,
            rtt_avg_ms: None,
            rtt_max_ms: None,
            jitter_ms: None,
        };
    }

    let mut min_v = f64::INFINITY;
    let mut max_v = f64::NEG_INFINITY;
    let mut sum = 0.0;
    for &r in rtts_ms {
        if r < min_v {
            min_v = r;
        }
        if r > max_v {
            max_v = r;
        }
        sum += r;
    }
    let avg_v = sum / (rtts_ms.len() as f64);

    let jitter_ms = if rtts_ms.len() < 2 {
        0.0
    } else {
        let mut diff_sum = 0.0;
        for w in rtts_ms.windows(2) {
            diff_sum += (w[1] - w[0]).abs();
        }
        diff_sum / ((rtts_ms.len() - 1) as f64)
    };

    PingStats {
        transmitted: tx,
        received: rx,
        packet_loss_pct: loss_pct,
        rtt_min_ms: Some(min_v),
        rtt_avg_ms: Some(avg_v),
        rtt_max_ms: Some(max_v),
        jitter_ms: Some(jitter_ms),
    }
}

/// Converts `PingStats` into a `CheckResult` (service `PING` or host check if `service_name` is `None`).
#[allow(clippy::too_many_arguments)]
pub fn ping_stats_to_check_result(
    host_id: &str,
    service_name: Option<&str>,
    stats: &PingStats,
    warn_loss_pct: f64,
    crit_loss_pct: f64,
    warn_rtt_ms: f64,
    crit_rtt_ms: f64,
    now: DateTime<Utc>,
) -> CheckResult {
    let mut state = ServiceState::Ok;
    if stats.packet_loss_pct >= crit_loss_pct
        || stats.rtt_avg_ms.is_some_and(|avg| avg > crit_rtt_ms)
    {
        state = ServiceState::Crit;
    } else if stats.packet_loss_pct >= warn_loss_pct
        || stats.rtt_avg_ms.is_some_and(|avg| avg > warn_rtt_ms)
    {
        state = ServiceState::Warn;
    }

    let mut metrics = vec![MetricPoint {
        key: "packet_loss_pct".to_string(),
        value: stats.packet_loss_pct,
        unit: Some("%".to_string()),
        warn: Some(warn_loss_pct),
        crit: Some(crit_loss_pct),
        min: Some(0.0),
        max: Some(100.0),
    }];

    if let (Some(min), Some(avg), Some(max), Some(jitter)) = (
        stats.rtt_min_ms,
        stats.rtt_avg_ms,
        stats.rtt_max_ms,
        stats.jitter_ms,
    ) {
        metrics.push(MetricPoint {
            key: "rtt_min_ms".to_string(),
            value: min,
            unit: Some("ms".to_string()),
            warn: None,
            crit: None,
            min: Some(0.0),
            max: None,
        });
        metrics.push(MetricPoint {
            key: "rtt_avg_ms".to_string(),
            value: avg,
            unit: Some("ms".to_string()),
            warn: Some(warn_rtt_ms),
            crit: Some(crit_rtt_ms),
            min: Some(0.0),
            max: None,
        });
        metrics.push(MetricPoint {
            key: "rtt_max_ms".to_string(),
            value: max,
            unit: Some("ms".to_string()),
            warn: None,
            crit: None,
            min: Some(0.0),
            max: None,
        });
        metrics.push(MetricPoint {
            key: "jitter_ms".to_string(),
            value: jitter,
            unit: Some("ms".to_string()),
            warn: None,
            crit: None,
            min: Some(0.0),
            max: None,
        });
    }

    let summary = match stats.rtt_avg_ms {
        Some(avg) => format!(
            "PING {state:?}: loss={:.0}%, rta={:.2}ms (min={:.2}/max={:.2}, jitter={:.2}ms)",
            stats.packet_loss_pct,
            avg,
            stats.rtt_min_ms.unwrap_or(avg),
            stats.rtt_max_ms.unwrap_or(avg),
            stats.jitter_ms.unwrap_or(0.0)
        ),
        None => format!("PING CRIT: 100% packet loss ({}/{} lost)", stats.transmitted, stats.transmitted),
    };

    CheckResult {
        host_id: host_id.to_string(),
        service_name: service_name.map(ToOwned::to_owned),
        state: state.as_code(),
        summary,
        metrics,
        timestamp_utc: now,
        ttl_sec: None,
    }
}

/// Computes RFC 1071 16-bit one's-complement internet checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for pair in chunks {
        let word = u16::from_be_bytes(*pair);
        sum = sum.wrapping_add(u32::from(word));
    }
    if let Some(&rem_byte) = rem.first() {
        sum = sum.wrapping_add(u32::from(rem_byte) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Encodes an RFC 792 ICMPv4 Echo Request packet.
pub fn encode_echo_request(ident: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(8 + payload.len());
    pkt.push(ICMP_TYPE_ECHO_REQUEST);
    pkt.push(0); // code
    pkt.extend_from_slice(&[0, 0]); // checksum placeholder
    pkt.extend_from_slice(&ident.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(payload);

    let cksum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&cksum.to_be_bytes());
    pkt
}

/// Parses an ICMPv4 Echo Reply (handling both raw IPv4+ICMP and unprivileged ICMP-only buffers).
/// Returns `Some(seq)` if the packet is a valid Echo Reply matching `expected_ident`.
pub fn parse_echo_reply(buf: &[u8], expected_ident: u16) -> Option<u16> {
    let icmp_slice = if !buf.is_empty() && (buf[0] >> 4) == 4 && buf.len() >= 28 {
        let ihl = usize::from(buf[0] & 0x0f) * 4;
        if ihl < 20 || ihl + 8 > buf.len() || buf[9] != 1 {
            return None;
        }
        &buf[ihl..]
    } else {
        buf
    };

    if icmp_slice.len() < 8 || icmp_slice[0] != ICMP_TYPE_ECHO_REPLY || icmp_slice[1] != 0 {
        return None;
    }
    let ident = u16::from_be_bytes([icmp_slice[4], icmp_slice[5]]);
    if ident != expected_ident {
        return None;
    }
    let seq = u16::from_be_bytes([icmp_slice[6], icmp_slice[7]]);
    Some(seq)
}

/// Sends `count` ICMPv4 Echo Requests to `target` without blocking Tokio worker threads.
pub async fn ping_ipv4(
    target: Ipv4Addr,
    count: u32,
    timeout: Duration,
) -> Result<PingStats, NetPollerError> {
    tokio::task::spawn_blocking(move || ping_ipv4_blocking(target, count, timeout))
        .await
        .map_err(|e| NetPollerError::Io(std::io::Error::other(e.to_string())))?
}

fn ping_ipv4_blocking(
    target: Ipv4Addr,
    count: u32,
    timeout: Duration,
) -> Result<PingStats, NetPollerError> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))
        .or_else(|_| Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)))?;

    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;

    let dest: socket2::SockAddr = SocketAddrV4::new(target, 0).into();
    let ident = (rand::thread_rng().next_u32() & 0xffff) as u16;
    let payload = b"RustMonICMP";
    let probes = count.max(1);
    let mut rtts = Vec::with_capacity(probes as usize);
    let mut recv_buf = [std::mem::MaybeUninit::<u8>::uninit(); 1500];

    for seq in 1..=probes {
        let seq_u16 = (seq & 0xffff) as u16;
        let req = encode_echo_request(ident, seq_u16, payload);
        let started = Instant::now();
        if socket.send_to(&req, &dest).is_err() {
            continue;
        }

        let deadline = started + timeout;
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let _ = socket.set_read_timeout(Some(remaining));
            match socket.recv_from(&mut recv_buf) {
                Ok((n, _)) => {
                    // Safety: `recv_from` initialized the first `n` bytes of `recv_buf`.
                    let bytes: Vec<u8> = recv_buf[..n]
                        .iter()
                        .map(|m| unsafe { m.assume_init() })
                        .collect();
                    if parse_echo_reply(&bytes, ident) == Some(seq_u16) {
                        rtts.push(started.elapsed().as_secs_f64() * 1000.0);
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    Ok(compute_ping_stats(probes, &rtts))
}
