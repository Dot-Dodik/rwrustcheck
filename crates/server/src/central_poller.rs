//! Central async polling scheduler for Mode 1 (`DIRECT_ONLY`) and active Mode 2->1
//! (`FALLBACK_DIRECT` / `RECOVERY_STABILIZING`) hosts, supporting ICMP, SNMPv2c/v3, and UniFi APs.

use crate::agent_receiver::SitePkiRuntime;
use chrono::Utc;
use poller_net::cmk_agent::{
    AgentMtlsPullCredentials, DEFAULT_CMK_AGENT_PORT, parse_agent_socket_addr, pull_cmk_agent_full,
};
use poller_net::icmp::ping_ipv4;
use poller_net::unifi::{UniFiClient, UniFiConfig, unifi_device_to_check_results};
use poller_snmp::SnmpPoller;
use poller_snmp::client::{SnmpCredentials, SnmpTarget, UdpSnmpTransport};
use poller_snmp::pdu::{SnmpAuthProtocol, SnmpPrivProtocol};
use poller_snmp::template::{SnmpTemplate, load_templates_from_dir};
use serde::Deserialize;
use shared_proto::{CheckBatch, CheckResult, CheckSource, HostState, MetricPoint};
use sqlx::SqlitePool;
use state_engine::{StateEngine, StateIngestHandle};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use storage::crypto::CredentialCipher;
use storage::metrics::MetricBatchWriter;
use storage::repo::{
    BranchRecord, HostRecord, get_decrypted_credential, list_branches, list_folders, list_hosts,
};
use storage::repo_m4::resolve_effective_folders;
use storage::repo_tls::upsert_host_inventory;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

#[derive(Debug, Deserialize)]
#[serde(default)]
struct SnmpCredJson {
    community: String,
    port: u16,
    username: String,
    auth_protocol: String,
    auth_password: String,
    priv_protocol: String,
    priv_password: String,
}

impl Default for SnmpCredJson {
    fn default() -> Self {
        Self {
            community: "public".to_string(),
            port: 161,
            username: String::new(),
            auth_protocol: "none".to_string(),
            auth_password: String::new(),
            priv_protocol: "none".to_string(),
            priv_password: String::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct UniFiCredJson {
    base_url: String,
    site: String,
    username: String,
    password: String,
    is_unifi_os: bool,
    accept_invalid_certs: bool,
}

impl Default for UniFiCredJson {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            site: "default".to_string(),
            username: String::new(),
            password: String::new(),
            is_unifi_os: true,
            accept_invalid_certs: true,
        }
    }
}

#[derive(Clone)]
struct PollHostItem {
    record: HostRecord,
    effective_branch_id: Option<String>,
    effective_interval_sec: u64,
}

struct PollerCatalog {
    hosts: Vec<PollHostItem>,
    strategies: HashMap<String, String>,
    templates: HashMap<String, SnmpTemplate>,
}

async fn load_catalog(pool: &SqlitePool, templates_dir: &Path) -> PollerCatalog {
    let hosts_raw = list_hosts(pool).await.unwrap_or_default();
    let folders_raw = list_folders(pool).await.unwrap_or_default();
    let branches_raw = list_branches(pool).await.unwrap_or_default();
    let eff_folders = resolve_effective_folders(&folders_raw);

    let templates = if templates_dir.is_dir() {
        load_templates_from_dir(templates_dir)
            .await
            .unwrap_or_else(|e| {
                warn!(error = %e, "failed to load SNMP YAML templates");
                HashMap::new()
            })
    } else {
        HashMap::new()
    };

    let strategies: HashMap<String, String> = branches_raw
        .into_iter()
        .map(|b: BranchRecord| (b.id, b.polling_strategy))
        .collect();

    let hosts = hosts_raw
        .into_iter()
        .filter(|h| h.is_enabled != 0)
        .filter(|h| {
            matches!(
                h.host_type.as_str(),
                "cmk_agent_pull" | "snmp_device" | "unifi_ap" | "icmp_only"
            )
        })
        .map(|h| {
            let eff = eff_folders.get(&h.folder_id);
            let effective_branch_id = h
                .branch_id
                .clone()
                .or_else(|| eff.and_then(|e| e.branch_id.clone()));
            let fallback_iv = eff.map_or(60, |e| e.check_interval_sec.max(5)) as u64;
            let effective_interval_sec = if h.check_interval_sec > 0 {
                u64::try_from(h.check_interval_sec).unwrap_or(fallback_iv)
            } else {
                fallback_iv
            };
            PollHostItem {
                record: h,
                effective_branch_id,
                effective_interval_sec,
            }
        })
        .collect();

    PollerCatalog {
        hosts,
        strategies,
        templates,
    }
}

fn should_central_poll(
    engine: &StateEngine,
    strategies: &HashMap<String, String>,
    branch_id: Option<&str>,
) -> bool {
    let Some(bid) = branch_id else {
        return true;
    };
    if let Some(strategy) = strategies.get(bid) {
        if strategy == "PROXY_ONLY" {
            return false;
        }
        if strategy == "DIRECT_ONLY" {
            return true;
        }
    }
    engine.is_central_polling_active(bid)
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

async fn resolve_snmp_target(
    pool: &SqlitePool,
    cipher: &CredentialCipher,
    host: &HostRecord,
    ip: Ipv4Addr,
    timeout: Duration,
) -> SnmpTarget {
    let mut cred = SnmpCredJson::default();
    let mut is_v3 = false;

    if let Some(ref cid) = host.credential_id
        && let Ok(Some((cred_type, plaintext))) = get_decrypted_credential(pool, cipher, cid).await
    {
        is_v3 = cred_type.eq_ignore_ascii_case("snmp_v3");
        if let Ok(parsed) = serde_json::from_str::<SnmpCredJson>(&plaintext) {
            cred = parsed;
        }
    }

    let credentials = if is_v3 && !cred.username.is_empty() {
        SnmpCredentials::V3 {
            username: cred.username,
            auth_protocol: parse_auth_proto(&cred.auth_protocol),
            auth_password: cred.auth_password,
            priv_protocol: parse_priv_proto(&cred.priv_protocol),
            priv_password: cred.priv_password,
        }
    } else {
        SnmpCredentials::V2c {
            community: if cred.community.is_empty() {
                "public".to_string()
            } else {
                cred.community
            },
        }
    };

    SnmpTarget {
        addr: SocketAddr::new(IpAddr::V4(ip), cred.port.max(1)),
        credentials,
        timeout,
        max_repetitions: 16,
    }
}

#[allow(clippy::too_many_arguments)]
async fn poll_single_host(
    pool: SqlitePool,
    cipher: CredentialCipher,
    pki: Arc<SitePkiRuntime>,
    snmp_poller: Arc<SnmpPoller<UdpSnmpTransport>>,
    icmp_sem: Arc<Semaphore>,
    templates: Arc<HashMap<String, SnmpTemplate>>,
    ping_timeout: Duration,
    item: PollHostItem,
    metric_writer: MetricBatchWriter,
    state_tx: StateIngestHandle,
) {
    let now = Utc::now();
    let mut results = Vec::new();
    let host_id = &item.record.id;
    let ttl_sec = Some(u64::try_from(item.record.ttl_sec).unwrap_or(180));

    let Some(ip_str) = item.record.ip_address.as_deref() else {
        return;
    };

    if item.record.host_type == "cmk_agent_pull" {
        let pulled = match parse_agent_socket_addr(ip_str, DEFAULT_CMK_AGENT_PORT) {
            Some(addr) => {
                let Ok(_permit) = icmp_sem.acquire().await else {
                    return;
                };
                let pull_timeout = ping_timeout.max(Duration::from_secs(15));
                let mtls = item
                    .record
                    .agent_tls_uuid
                    .as_deref()
                    .map(str::trim)
                    .filter(|u| !u.is_empty())
                    .map(|uuid| AgentMtlsPullCredentials {
                        ca_cert_der: &pki.ca_cert_der,
                        client_cert_der: &pki.site_cert_der,
                        client_key_pkcs8_der: &pki.site_key_pkcs8_der,
                        agent_uuid: uuid,
                    });
                pull_cmk_agent_full(host_id, addr, pull_timeout, ttl_sec, mtls.as_ref(), now).await
            }
            None => poller_net::cmk_agent::PulledAgentData {
                results: vec![CheckResult {
                    host_id: host_id.clone(),
                    service_name: None,
                    state: HostState::Down.as_code(),
                    summary: format!("invalid CMK agent address '{ip_str}'"),
                    metrics: Vec::new(),
                    timestamp_utc: now,
                    ttl_sec,
                }],
                inventory: None,
            },
        };
        if let Some(ref inv) = pulled.inventory
            && let Err(err) = upsert_host_inventory(&pool, host_id, inv, now).await
        {
            warn!(host_id = %host_id, error = %err, "failed persisting pulled HW/SW inventory");
        }
        if !pulled.results.is_empty() {
            dispatch_batch(
                item.effective_branch_id,
                pulled.results,
                &metric_writer,
                &state_tx,
            )
            .await;
        }
        return;
    }

    let Ok(ipv4) = Ipv4Addr::from_str(ip_str.trim()) else {
        results.push(CheckResult {
            host_id: host_id.clone(),
            service_name: None,
            state: HostState::Down.as_code(),
            summary: format!("invalid IPv4 address '{ip_str}'"),
            metrics: Vec::new(),
            timestamp_utc: now,
            ttl_sec: Some(u64::try_from(item.record.ttl_sec).unwrap_or(180)),
        });
        dispatch_batch(
            item.effective_branch_id,
            results,
            &metric_writer,
            &state_tx,
        )
        .await;
        return;
    };

    // 1. Host availability check via bounded async ICMP ping
    let host_up = if let Ok(_permit) = icmp_sem.acquire().await {
        match ping_ipv4(ipv4, 3, ping_timeout).await {
            Ok(stats) => {
                let is_up = stats.received > 0;
                let state = if is_up {
                    HostState::Up
                } else {
                    HostState::Down
                };
                let summary = match stats.rtt_avg_ms {
                    Some(avg) => format!(
                        "PING OK: loss={:.0}%, rta={avg:.2}ms",
                        stats.packet_loss_pct
                    ),
                    None => "PING CRIT: 100% packet loss".to_string(),
                };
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
                results.push(CheckResult {
                    host_id: host_id.clone(),
                    service_name: None,
                    state: state.as_code(),
                    summary,
                    metrics,
                    timestamp_utc: now,
                    ttl_sec: Some(u64::try_from(item.record.ttl_sec).unwrap_or(180)),
                });
                is_up
            }
            Err(err) => {
                debug!(host_id = %host_id, error = %err, "ICMP probe unavailable");
                true
            }
        }
    } else {
        true
    };

    // 2. SNMP / UniFi service polls (only if host responded or ICMP skipped)
    if host_up {
        if item.record.host_type == "snmp_device"
            && let Some(ref tpl_id) = item.record.snmp_template
            && let Some(tpl) = templates.get(tpl_id)
        {
            let target = resolve_snmp_target(
                &pool,
                &cipher,
                &item.record,
                ipv4,
                Duration::from_millis(tpl.poll_timeout_ms.max(500)),
            )
            .await;
            match snmp_poller.poll_host(host_id, &target, tpl, now).await {
                Ok(mut svcs) => results.append(&mut svcs),
                Err(err) => {
                    warn!(host_id = %host_id, template = %tpl_id, error = %err, "central SNMP poll failed");
                }
            }
        } else if item.record.host_type == "unifi_ap"
            && let Some(ref cid) = item.record.credential_id
            && let Ok(Some((_, plaintext))) = get_decrypted_credential(&pool, &cipher, cid).await
            && let Ok(u_cfg) = serde_json::from_str::<UniFiCredJson>(&plaintext)
            && !u_cfg.base_url.is_empty()
            && let Ok(client) = UniFiClient::new(UniFiConfig {
                base_url: u_cfg.base_url,
                site: u_cfg.site,
                username: u_cfg.username,
                password: u_cfg.password,
                is_unifi_os: u_cfg.is_unifi_os,
                accept_invalid_certs: u_cfg.accept_invalid_certs,
                timeout: Duration::from_secs(5),
            })
        {
            match client.fetch_devices().await {
                Ok(devices) => {
                    if let Some(dev) = devices
                        .iter()
                        .find(|d| d.ip == ip_str || d.name.eq_ignore_ascii_case(&item.record.display_name))
                    {
                        let mut svcs = unifi_device_to_check_results(host_id, dev, now);
                        results.append(&mut svcs);
                    }
                }
                Err(err) => {
                    warn!(host_id = %host_id, error = %err, "UniFi API fallback poll failed");
                }
            }
        }
    }

    if !results.is_empty() {
        dispatch_batch(
            item.effective_branch_id,
            results,
            &metric_writer,
            &state_tx,
        )
        .await;
    }
}

async fn dispatch_batch(
    branch_id: Option<String>,
    results: Vec<CheckResult>,
    metric_writer: &MetricBatchWriter,
    state_tx: &StateIngestHandle,
) {
    for r in &results {
        let _ = metric_writer.push_check_result(r).await;
    }
    let batch = CheckBatch {
        batch_id: format!("central-{}", Utc::now().timestamp_nanos_opt().unwrap_or(0)),
        source: CheckSource::CentralFallback,
        branch_id,
        proxy_host_id: None,
        sent_at_utc: Utc::now(),
        is_historical_replay: false,
        results,
    };
    let _ = state_tx.send(batch).await;
}

/// Runs the central fallback/direct polling scheduler until `shutdown` becomes `true`.
#[allow(clippy::too_many_arguments)]
pub async fn run_central_poller_loop(
    pool: SqlitePool,
    cipher: CredentialCipher,
    pki: SitePkiRuntime,
    engine: StateEngine,
    templates_dir: PathBuf,
    snmp_concurrency: usize,
    icmp_concurrency: usize,
    ping_timeout: Duration,
    metric_writer: MetricBatchWriter,
    state_tx: StateIngestHandle,
    mut reload_rx: watch::Receiver<u64>,
    mut force_check_rx: mpsc::Receiver<String>,
    mut shutdown: watch::Receiver<bool>,
) {
    let pki = Arc::new(pki);
    let snmp_poller = Arc::new(SnmpPoller::new(
        Arc::new(UdpSnmpTransport::new()),
        snmp_concurrency,
    ));
    let icmp_sem = Arc::new(Semaphore::new(icmp_concurrency.max(1)));

    let mut catalog = load_catalog(&pool, &templates_dir).await;
    let mut templates_arc = Arc::new(catalog.templates.clone());
    let mut last_run: HashMap<String, Instant> = HashMap::new();
    let mut in_flight: JoinSet<()> = JoinSet::new();
    let max_in_flight = snmp_concurrency.saturating_add(icmp_concurrency).max(16);

    let mut schedule_tick = tokio::time::interval(Duration::from_secs(1));
    schedule_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut refresh_tick = tokio::time::interval(Duration::from_secs(60));
    refresh_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    refresh_tick.tick().await;

    info!(
        hosts = catalog.hosts.len(),
        templates = templates_arc.len(),
        "central poller started"
    );

    loop {
        tokio::select! {
            _ = schedule_tick.tick() => {
                while in_flight.try_join_next().is_some() {}
                let now = Instant::now();
                for item in &catalog.hosts {
                    if in_flight.len() >= max_in_flight {
                        break;
                    }
                    if !should_central_poll(&engine, &catalog.strategies, item.effective_branch_id.as_deref()) {
                        continue;
                    }
                    let due = last_run
                        .get(&item.record.id)
                        .is_none_or(|prev| now.duration_since(*prev) >= Duration::from_secs(item.effective_interval_sec));
                    if !due {
                        continue;
                    }
                    last_run.insert(item.record.id.clone(), now);
                    in_flight.spawn(poll_single_host(
                        pool.clone(),
                        cipher.clone(),
                        pki.clone(),
                        snmp_poller.clone(),
                        icmp_sem.clone(),
                        templates_arc.clone(),
                        ping_timeout,
                        item.clone(),
                        metric_writer.clone(),
                        state_tx.clone(),
                    ));
                }
            }
            Some(forced_host) = force_check_rx.recv() => {
                if reload_rx.has_changed().unwrap_or(false) {
                    reload_rx.mark_unchanged();
                    catalog = load_catalog(&pool, &templates_dir).await;
                    templates_arc = Arc::new(catalog.templates.clone());
                }
                if let Some(item) = catalog.hosts.iter().find(|h| h.record.id == forced_host).cloned() {
                    last_run.insert(item.record.id.clone(), Instant::now());
                    in_flight.spawn(poll_single_host(
                        pool.clone(),
                        cipher.clone(),
                        pki.clone(),
                        snmp_poller.clone(),
                        icmp_sem.clone(),
                        templates_arc.clone(),
                        ping_timeout,
                        item,
                        metric_writer.clone(),
                        state_tx.clone(),
                    ));
                }
            }
            _ = refresh_tick.tick() => {
                catalog = load_catalog(&pool, &templates_dir).await;
                templates_arc = Arc::new(catalog.templates.clone());
            }
            changed = reload_rx.changed() => {
                if changed.is_ok() {
                    catalog = load_catalog(&pool, &templates_dir).await;
                    templates_arc = Arc::new(catalog.templates.clone());
                    info!(hosts = catalog.hosts.len(), "central poller hot-reloaded config");
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }

    // Drain any active polls cleanly before returning.
    while in_flight.join_next().await.is_some() {}
    info!("central poller drained and stopped cleanly");
}
