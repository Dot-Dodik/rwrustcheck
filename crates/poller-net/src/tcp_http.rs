//! Async TCP connect and HTTP(S) availability probes.

use chrono::{DateTime, Utc};
use shared_proto::{CheckResult, MetricPoint, ServiceState};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// Probes a TCP port with timeout and returns a `CheckResult` with `tcp_rtt_ms`.
pub async fn probe_tcp(
    host_id: &str,
    service_name: &str,
    addr: SocketAddr,
    timeout: Duration,
    now: DateTime<Utc>,
) -> CheckResult {
    let started = Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => {
            let rtt_ms = started.elapsed().as_secs_f64() * 1000.0;
            CheckResult {
                host_id: host_id.to_string(),
                service_name: Some(service_name.to_string()),
                state: ServiceState::Ok.as_code(),
                summary: format!("TCP {addr} open ({rtt_ms:.2}ms)"),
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
                ttl_sec: None,
            }
        }
        Ok(Err(err)) => CheckResult {
            host_id: host_id.to_string(),
            service_name: Some(service_name.to_string()),
            state: ServiceState::Crit.as_code(),
            summary: format!("TCP {addr} connection failed: {err}"),
            metrics: Vec::new(),
            timestamp_utc: now,
            ttl_sec: None,
        },
        Err(_) => CheckResult {
            host_id: host_id.to_string(),
            service_name: Some(service_name.to_string()),
            state: ServiceState::Crit.as_code(),
            summary: format!("TCP {addr} timed out after {}ms", timeout.as_millis()),
            metrics: Vec::new(),
            timestamp_utc: now,
            ttl_sec: None,
        },
    }
}

/// Probes an HTTP/HTTPS URL and checks status code (`0` accepts `200..=399`).
pub async fn probe_http(
    client: &reqwest::Client,
    host_id: &str,
    service_name: &str,
    url: &str,
    expected_status: u16,
    timeout: Duration,
    now: DateTime<Utc>,
) -> CheckResult {
    let started = Instant::now();
    match client.get(url).timeout(timeout).send().await {
        Ok(resp) => {
            let rtt_ms = started.elapsed().as_secs_f64() * 1000.0;
            let code = resp.status().as_u16();
            let ok = if expected_status == 0 {
                (200..=399).contains(&code)
            } else {
                code == expected_status
            };
            let state = if ok {
                ServiceState::Ok
            } else {
                ServiceState::Crit
            };
            CheckResult {
                host_id: host_id.to_string(),
                service_name: Some(service_name.to_string()),
                state: state.as_code(),
                summary: format!("HTTP {code} ({rtt_ms:.2}ms)"),
                metrics: vec![
                    MetricPoint {
                        key: "http_rtt_ms".to_string(),
                        value: rtt_ms,
                        unit: Some("ms".to_string()),
                        warn: None,
                        crit: None,
                        min: Some(0.0),
                        max: None,
                    },
                    MetricPoint {
                        key: "http_status".to_string(),
                        value: f64::from(code),
                        unit: None,
                        warn: None,
                        crit: None,
                        min: None,
                        max: None,
                    },
                ],
                timestamp_utc: now,
                ttl_sec: None,
            }
        }
        Err(err) => CheckResult {
            host_id: host_id.to_string(),
            service_name: Some(service_name.to_string()),
            state: ServiceState::Crit.as_code(),
            summary: format!("HTTP request failed: {err}"),
            metrics: Vec::new(),
            timestamp_utc: now,
            ttl_sec: None,
        },
    }
}
