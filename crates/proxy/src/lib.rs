//! Satellite Proxy library: async SNMP + Network/UniFi LAN pollers, GZIP uploader,
//! and FIFO offline ring buffer recovery.

pub mod config;
pub mod ring_buffer;

use crate::config::{ProxyConfig, ProxyTarget};
use crate::ring_buffer::OfflineRingBuffer;
use chrono::Utc;
use poller_net::cmk_agent::{DEFAULT_CMK_AGENT_PORT, parse_agent_socket_addr, pull_cmk_agent};
use poller_net::icmp::ping_ipv4;
use poller_net::tcp_http::{probe_http, probe_tcp};
use poller_net::unifi::{UniFiClient, UniFiConfig, unifi_device_to_check_results};
use poller_snmp::SnmpPoller;
use poller_snmp::client::{SnmpCredentials, SnmpTarget, UdpSnmpTransport};
use poller_snmp::pdu::{SnmpAuthProtocol, SnmpPrivProtocol};
use poller_snmp::template::{SnmpTemplate, load_templates_from_dir};
use reqwest::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE};
use shared_proto::gzip_enc::compress_gzip;
use shared_proto::{CheckBatch, CheckResult, CheckSource, HostState, MetricPoint, ServiceState};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};

/// Errors returned by `rustmon-proxy`.
#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("central rejected batch with HTTP {status}: {body}")]
    RemoteRejected { status: u16, body: String },

    #[error("central error HTTP {status}: {body}")]
    RemoteTransient { status: u16, body: String },
}

/// Coordinates periodic LAN target polling, GZIP batch push, and offline recovery.
pub struct ProxyRunner {
    config: ProxyConfig,
    http: reqwest::Client,
    snmp_poller: Arc<SnmpPoller<UdpSnmpTransport>>,
    icmp_sem: Arc<Semaphore>,
    templates: HashMap<String, SnmpTemplate>,
    ring_buffer: OfflineRingBuffer,
    seq: AtomicU64,
}

impl ProxyRunner {
    pub async fn new(config: ProxyConfig) -> Result<Self, ProxyError> {
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.request_timeout_sec.max(3)))
            .danger_accept_invalid_certs(config.accept_invalid_certs);
        if config.bypass_env_proxy {
            builder = builder.no_proxy();
        }
        let http = builder.build()?;

        let templates = if config.templates_dir.is_dir() {
            load_templates_from_dir(&config.templates_dir)
                .await
                .unwrap_or_else(|e| {
                    warn!(error = %e, "proxy failed loading SNMP templates");
                    HashMap::new()
                })
        } else {
            HashMap::new()
        };

        let snmp_poller = Arc::new(SnmpPoller::new(
            Arc::new(UdpSnmpTransport::new()),
            config.snmp_concurrency.max(1),
        ));
        let icmp_sem = Arc::new(Semaphore::new(config.icmp_concurrency.max(1)));
        let ring_buffer =
            OfflineRingBuffer::new(config.buffer_dir.clone(), config.max_buffer_batches);

        Ok(Self {
            config,
            http,
            snmp_poller,
            icmp_sem,
            templates,
            ring_buffer,
            seq: AtomicU64::new(1),
        })
    }

    pub fn ring_buffer(&self) -> &OfflineRingBuffer {
        &self.ring_buffer
    }

    /// Executes one full poll cycle across all configured LAN targets, then uploads or buffers the batch.
    pub async fn run_once(&self) -> Result<(), ProxyError> {
        let batch = self.collect_cycle_batch().await;
        self.push_or_buffer(batch).await
    }

    /// Runs continuous polling cycles until `shutdown` signals `true`.
    pub async fn run_until_shutdown(&self, mut shutdown: watch::Receiver<bool>) {
        let interval = Duration::from_secs(self.config.poll_interval_sec.max(5));
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if let Err(err) = self.run_once().await {
                        warn!(error = %err, "proxy cycle completed with transient failure");
                    }
                }
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
        info!("rustmon-proxy shut down cleanly");
    }

    /// Collects check results from all LAN targets concurrently into a single `CheckBatch`.
    pub async fn collect_cycle_batch(&self) -> CheckBatch {
        let mut join_set = JoinSet::new();
        let now = Utc::now();

        for target in &self.config.targets {
            let target = target.clone();
            let http = self.http.clone();
            let snmp_poller = self.snmp_poller.clone();
            let icmp_sem = self.icmp_sem.clone();
            let tpl_opt = match &target {
                ProxyTarget::Snmp { template_id, .. } => self.templates.get(template_id).cloned(),
                _ => None,
            };
            join_set.spawn(async move {
                poll_single_target(&http, &snmp_poller, &icmp_sem, tpl_opt, &target, now).await
            });
        }

        let mut results = Vec::new();
        while let Some(res) = join_set.join_next().await {
            if let Ok(mut items) = res {
                results.append(&mut items);
            }
        }

        if let Some(ref proxy_hid) = self.config.proxy_host_id {
            results.push(CheckResult {
                host_id: proxy_hid.clone(),
                service_name: None,
                state: HostState::Up.as_code(),
                summary: format!(
                    "Satellite proxy healthy (branch={}, targets={})",
                    self.config.branch_id,
                    self.config.targets.len()
                ),
                metrics: Vec::new(),
                timestamp_utc: now,
                ttl_sec: Some(self.config.poll_interval_sec.saturating_mul(3).max(90)),
            });
        }

        let seq_num = self.seq.fetch_add(1, Ordering::Relaxed);
        CheckBatch {
            batch_id: format!("proxy-{}-{seq_num}", self.config.branch_id),
            source: CheckSource::SatelliteProxy,
            branch_id: Some(self.config.branch_id.clone()),
            proxy_host_id: self.config.proxy_host_id.clone(),
            sent_at_utc: now,
            is_historical_replay: false,
            results,
        }
    }

    /// Drains any buffered offline batches in strict FIFO order first, then pushes the live batch.
    pub async fn push_or_buffer(&self, batch: CheckBatch) -> Result<(), ProxyError> {
        while let Some((path, mut queued)) = self.ring_buffer.peek_oldest().await? {
            queued.is_historical_replay = true;
            match self.send_batch_gzip(&queued).await {
                Ok(()) => {
                    self.ring_buffer.acknowledge(&path).await?;
                    debug!(batch_id = %queued.batch_id, "replayed offline buffered batch");
                }
                Err(ProxyError::RemoteRejected { status, body }) => {
                    error!(status, body = %body, batch_id = %queued.batch_id, "dropping rejected buffered batch");
                    self.ring_buffer.acknowledge(&path).await?;
                }
                Err(err) => {
                    let count = self.ring_buffer.enqueue(&batch).await?;
                    warn!(
                        buffered = count,
                        error = %err,
                        "central unreachable during replay; queued live batch into ring buffer"
                    );
                    return Ok(());
                }
            }
        }

        match self.send_batch_gzip(&batch).await {
            Ok(()) => Ok(()),
            Err(ProxyError::RemoteRejected { status, body }) => {
                Err(ProxyError::RemoteRejected { status, body })
            }
            Err(err) => {
                let count = self.ring_buffer.enqueue(&batch).await?;
                warn!(
                    buffered = count,
                    error = %err,
                    "central push failed; stored batch in offline ring buffer"
                );
                Ok(())
            }
        }
    }

    /// GZIP-compresses `batch` and posts it to `{central_url}/api/v1/push/batch`.
    pub async fn send_batch_gzip(&self, batch: &CheckBatch) -> Result<(), ProxyError> {
        let json_bytes = serde_json::to_vec(batch)?;
        let gz_bytes = compress_gzip(&json_bytes);
        let url = format!(
            "{}/api/v1/push/batch",
            self.config.central_url.trim_end_matches('/')
        );

        let resp = self
            .http
            .post(url)
            .header(
                AUTHORIZATION,
                format!("Bearer {}", self.config.bearer_token.trim()),
            )
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_ENCODING, "gzip")
            .body(gz_bytes)
            .send()
            .await?;

        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(());
        }
        let body = resp.text().await.unwrap_or_default();
        if status == 400 || status == 413 || status == 422 {
            return Err(ProxyError::RemoteRejected { status, body });
        }
        Err(ProxyError::RemoteTransient { status, body })
    }
}

fn parse_auth_proto(raw: &str) -> SnmpAuthProtocol {
    match raw.trim().to_ascii_lowercase().as_str() {
        "md5" => SnmpAuthProtocol::Md5,
        "sha1" | "sha" => SnmpAuthProtocol::Sha1,
        "sha256" => SnmpAuthProtocol::Sha256,
        _ => SnmpAuthProtocol::None,
    }
}

fn parse_priv_proto(raw: &str) -> SnmpPrivProtocol {
    match raw.trim().to_ascii_lowercase().as_str() {
        "aes" | "aes128" | "aes-128" => SnmpPrivProtocol::Aes128,
        _ => SnmpPrivProtocol::None,
    }
}

async fn poll_single_target(
    http: &reqwest::Client,
    snmp_poller: &SnmpPoller<UdpSnmpTransport>,
    icmp_sem: &Semaphore,
    tpl_opt: Option<SnmpTemplate>,
    target: &ProxyTarget,
    now: chrono::DateTime<Utc>,
) -> Vec<CheckResult> {
    match target {
        ProxyTarget::Snmp {
            host_id,
            ip,
            port,
            template_id,
            version,
            community,
            username,
            auth_protocol,
            auth_password,
            priv_protocol,
            priv_password,
            timeout_ms,
        } => {
            let Some(tpl) = tpl_opt else {
                return vec![CheckResult {
                    host_id: host_id.clone(),
                    service_name: Some("SNMP_Template".to_string()),
                    state: ServiceState::Unknown.as_code(),
                    summary: format!("SNMP template '{template_id}' not loaded on proxy"),
                    metrics: Vec::new(),
                    timestamp_utc: now,
                    ttl_sec: None,
                }];
            };
            let Ok(ip_addr) = IpAddr::from_str(ip.trim()) else {
                return vec![CheckResult {
                    host_id: host_id.clone(),
                    service_name: None,
                    state: HostState::Down.as_code(),
                    summary: format!("Invalid SNMP target IP '{ip}'"),
                    metrics: Vec::new(),
                    timestamp_utc: now,
                    ttl_sec: None,
                }];
            };
            let credentials = if version.trim() == "3" {
                SnmpCredentials::V3 {
                    username: username.clone(),
                    auth_protocol: parse_auth_proto(auth_protocol),
                    auth_password: auth_password.clone(),
                    priv_protocol: parse_priv_proto(priv_protocol),
                    priv_password: priv_password.clone(),
                }
            } else {
                SnmpCredentials::V2c {
                    community: community.clone(),
                }
            };
            let snmp_target = SnmpTarget {
                addr: SocketAddr::new(ip_addr, (*port).max(1)),
                credentials,
                timeout: Duration::from_millis((*timeout_ms).max(500)),
                max_repetitions: 16,
            };
            match snmp_poller.poll_host(host_id, &snmp_target, &tpl, now).await {
                Ok(res) => res,
                Err(err) => vec![CheckResult {
                    host_id: host_id.clone(),
                    service_name: Some("SNMP_Poll".to_string()),
                    state: ServiceState::Crit.as_code(),
                    summary: format!("SNMP poll error: {err}"),
                    metrics: Vec::new(),
                    timestamp_utc: now,
                    ttl_sec: None,
                }],
            }
        }
        ProxyTarget::Icmp {
            host_id,
            ip,
            service_name,
            count,
            timeout_ms,
        } => {
            let Ok(ipv4) = Ipv4Addr::from_str(ip.trim()) else {
                return vec![CheckResult {
                    host_id: host_id.clone(),
                    service_name: service_name.clone(),
                    state: HostState::Down.as_code(),
                    summary: format!("Invalid IPv4 '{ip}'"),
                    metrics: Vec::new(),
                    timestamp_utc: now,
                    ttl_sec: None,
                }];
            };
            let _permit = match icmp_sem.acquire().await {
                Ok(p) => p,
                Err(_) => return Vec::new(),
            };
            match ping_ipv4(ipv4, *count, Duration::from_millis((*timeout_ms).max(200))).await {
                Ok(stats) => {
                    let is_up = stats.received > 0;
                    let mut metrics = vec![MetricPoint {
                        key: "pl".to_string(),
                        value: stats.packet_loss_pct,
                        unit: Some("%".to_string()),
                        warn: Some(20.0),
                        crit: Some(50.0),
                        min: Some(0.0),
                        max: Some(100.0),
                    }];
                    if let Some(avg) = stats.rtt_avg_ms {
                        metrics.push(MetricPoint {
                            key: "rta".to_string(),
                            value: avg,
                            unit: Some("ms".to_string()),
                            warn: Some(100.0),
                            crit: Some(250.0),
                            min: Some(0.0),
                            max: None,
                        });
                    }
                    let state = if service_name.is_some() {
                        if is_up {
                            ServiceState::Ok.as_code()
                        } else {
                            ServiceState::Crit.as_code()
                        }
                    } else if is_up {
                        HostState::Up.as_code()
                    } else {
                        HostState::Down.as_code()
                    };
                    vec![CheckResult {
                        host_id: host_id.clone(),
                        service_name: service_name.clone(),
                        state,
                        summary: format!("ICMP rx={}/{}", stats.received, stats.transmitted),
                        metrics,
                        timestamp_utc: now,
                        ttl_sec: None,
                    }]
                }
                Err(err) => vec![CheckResult {
                    host_id: host_id.clone(),
                    service_name: service_name.clone(),
                    state: ServiceState::Unknown.as_code(),
                    summary: format!("ICMP socket unavailable: {err}"),
                    metrics: Vec::new(),
                    timestamp_utc: now,
                    ttl_sec: None,
                }],
            }
        }
        ProxyTarget::Tcp {
            host_id,
            service_name,
            addr,
            timeout_ms,
        } => {
            if let Ok(sock) = SocketAddr::from_str(addr.trim()) {
                vec![
                    probe_tcp(
                        host_id,
                        service_name,
                        sock,
                        Duration::from_millis((*timeout_ms).max(200)),
                        now,
                    )
                    .await,
                ]
            } else {
                vec![CheckResult {
                    host_id: host_id.clone(),
                    service_name: Some(service_name.clone()),
                    state: ServiceState::Unknown.as_code(),
                    summary: format!("Invalid TCP addr '{addr}'"),
                    metrics: Vec::new(),
                    timestamp_utc: now,
                    ttl_sec: None,
                }]
            }
        }
        ProxyTarget::CmkAgent {
            host_id,
            addr,
            timeout_ms,
        } => {
            if let Some(sock) = parse_agent_socket_addr(addr, DEFAULT_CMK_AGENT_PORT) {
                pull_cmk_agent(
                    host_id,
                    sock,
                    Duration::from_millis((*timeout_ms).max(500)),
                    None,
                    now,
                )
                .await
            } else {
                vec![CheckResult {
                    host_id: host_id.clone(),
                    service_name: None,
                    state: HostState::Down.as_code(),
                    summary: format!("Invalid CMK agent addr '{addr}'"),
                    metrics: Vec::new(),
                    timestamp_utc: now,
                    ttl_sec: None,
                }]
            }
        }
        ProxyTarget::Http {
            host_id,
            service_name,
            url,
            expected_status,
            timeout_ms,
        } => {
            vec![
                probe_http(
                    http,
                    host_id,
                    service_name,
                    url,
                    *expected_status,
                    Duration::from_millis((*timeout_ms).max(200)),
                    now,
                )
                .await,
            ]
        }
        ProxyTarget::Unifi {
            host_id,
            base_url,
            site,
            username,
            password,
            is_unifi_os,
            accept_invalid_certs,
            device_match,
            timeout_ms,
        } => {
            let Ok(client) = UniFiClient::new(UniFiConfig {
                base_url: base_url.clone(),
                site: site.clone(),
                username: username.clone(),
                password: password.clone(),
                is_unifi_os: *is_unifi_os,
                accept_invalid_certs: *accept_invalid_certs,
                timeout: Duration::from_millis((*timeout_ms).max(1000)),
            }) else {
                return Vec::new();
            };
            match client.fetch_devices().await {
                Ok(devs) => {
                    let matched = devs.iter().find(|d| {
                        device_match.as_deref().is_none_or(|m| {
                            d.mac.eq_ignore_ascii_case(m)
                                || d.ip == m
                                || d.name.eq_ignore_ascii_case(m)
                        })
                    });
                    match matched {
                        Some(dev) => unifi_device_to_check_results(host_id, dev, now),
                        None => vec![CheckResult {
                            host_id: host_id.clone(),
                            service_name: Some("UniFi_Status".to_string()),
                            state: ServiceState::Unknown.as_code(),
                            summary: "Matching UniFi AP not found in controller".to_string(),
                            metrics: Vec::new(),
                            timestamp_utc: now,
                            ttl_sec: None,
                        }],
                    }
                }
                Err(err) => vec![CheckResult {
                    host_id: host_id.clone(),
                    service_name: Some("UniFi_Status".to_string()),
                    state: ServiceState::Crit.as_code(),
                    summary: format!("UniFi API error: {err}"),
                    metrics: Vec::new(),
                    timestamp_utc: now,
                    ttl_sec: None,
                }],
            }
        }
    }
}
