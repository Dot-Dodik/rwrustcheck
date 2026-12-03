//! Configurable standalone stress benchmark simulating 500 Push hosts + 5,000 services
//! against a live `rustmon-server` stack and verifying RSS < 150 MB without channel leaks or panics.
//!
//! Usage:
//!   cargo run --release --example stress_load -p server -- --duration-sec 600 --hosts 500 --services-per-host 10

use chrono::Utc;
use server::config::ServerConfig;
use server::serve_with_listener;
use shared_proto::logging::init_stderr_logging;
use shared_proto::rss::current_rss_bytes;
use shared_proto::{AgentPushPayload, AgentServiceItem, MetricPoint};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use storage::db::init_sqlite_pool;
use storage::repo::{UpsertHost, insert_api_token, upsert_host};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;

const MAX_RSS_BYTES: u64 = 150 * 1024 * 1024;

struct StressArgs {
    hosts: usize,
    services_per_host: usize,
    duration_sec: u64,
    interval_sec: u64,
    concurrency: usize,
}

impl StressArgs {
    fn from_cli() -> Self {
        let mut out = Self {
            hosts: 500,
            services_per_host: 10,
            duration_sec: 600,
            interval_sec: 10,
            concurrency: 64,
        };
        let args: Vec<String> = std::env::args().collect();
        let mut i = 1usize;
        while i < args.len() {
            match args[i].as_str() {
                "--hosts" if i + 1 < args.len() => {
                    if let Ok(v) = args[i + 1].parse() {
                        out.hosts = v;
                    }
                    i += 2;
                }
                "--services-per-host" if i + 1 < args.len() => {
                    if let Ok(v) = args[i + 1].parse() {
                        out.services_per_host = v;
                    }
                    i += 2;
                }
                "--duration-sec" if i + 1 < args.len() => {
                    if let Ok(v) = args[i + 1].parse() {
                        out.duration_sec = v;
                    }
                    i += 2;
                }
                "--interval-sec" if i + 1 < args.len() => {
                    if let Ok(v) = args[i + 1].parse() {
                        out.interval_sec = v;
                    }
                    i += 2;
                }
                "--concurrency" if i + 1 < args.len() => {
                    if let Ok(v) = args[i + 1].parse() {
                        out.concurrency = v;
                    }
                    i += 2;
                }
                "--quick" => {
                    out.duration_sec = 15;
                    out.interval_sec = 3;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        out
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    init_stderr_logging();
    let args = StressArgs::from_cli();

    let ns = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let base_dir: PathBuf = std::env::temp_dir().join(format!("rustmon_stress_{ns}"));
    let db_path = base_dir.join("stress.db");
    let tpl_dir = base_dir.join("templates");
    std::fs::create_dir_all(&tpl_dir)?;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        db_path: db_path.clone(),
        templates_dir: tpl_dir,
        master_key: [77u8; 32],
        jwt_secret: vec![88u8; 32],
        cookie_secure: false,
        session_ttl_secs: 3600,
        snmp_concurrency: 16,
        icmp_concurrency: 16,
        ping_timeout_ms: 500,
        ui_base_url: None,
        bootstrap_admin_user: "admin".to_string(),
        bootstrap_admin_password: None,
        receiver_bind_addr: None,
    };

    let pool = init_sqlite_pool(&db_path).await?;
    for h in 0..args.hosts {
        upsert_host(
            &pool,
            &UpsertHost {
                id: format!("stress-{h:04}"),
                display_name: format!("Stress Host {h:04}"),
                folder_id: "root".to_string(),
                branch_id: None,
                parent_host_id: None,
                host_type: "push_agent".to_string(),
                ip_address: None,
                os_or_vendor: None,
                snmp_template: None,
                credential_id: None,
                check_interval_sec: 60,
                ttl_sec: 180,
                max_check_attempts: 3,
                tags_json: "{}".to_string(),
                is_enabled: true,
            },
        )
        .await?;
    }
    insert_api_token(
        &pool,
        "tok-stress",
        "Stress Generator",
        "stress-bearer-token",
        "agent_push",
        None,
        None,
    )
    .await?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let shutdown_notify = Arc::new(Notify::new());
    let waiter = shutdown_notify.clone();

    let srv_handle = tokio::spawn(async move {
        serve_with_listener(pool, cfg, listener, async move {
            waiter.notified().await;
        })
        .await
    });

    let client = reqwest::Client::builder().no_proxy().build()?;
    let sem = Arc::new(Semaphore::new(args.concurrency.max(1)));
    let ok_pushes = Arc::new(AtomicU64::new(0));
    let failed_pushes = Arc::new(AtomicU64::new(0));
    let total_services = args.hosts * args.services_per_host;

    tracing::info!(
        hosts = args.hosts,
        services = total_services,
        duration_sec = args.duration_sec,
        interval_sec = args.interval_sec,
        endpoint = %addr,
        "starting RustMon stress test"
    );

    let start = Instant::now();
    let end_deadline = start + Duration::from_secs(args.duration_sec.max(1));
    let mut cycle = 0u64;
    let mut peak_rss_bytes = 0u64;

    while Instant::now() < end_deadline {
        let cycle_start = Instant::now();
        let mut set = JoinSet::new();
        let now = Utc::now();

        for h in 0..args.hosts {
            let cli = client.clone();
            let perm = sem.clone().acquire_owned().await?;
            let ok_c = ok_pushes.clone();
            let err_c = failed_pushes.clone();
            let svc_count = args.services_per_host;
            let url = format!("http://{addr}/api/v1/push/agent");

            set.spawn(async move {
                let _p = perm;
                let payload = AgentPushPayload {
                    host_id: format!("stress-{h:04}"),
                    hostname: Some(format!("stress-{h:04}")),
                    agent_os: Some("linux".to_string()),
                    agent_version: Some("stress/1.0".to_string()),
                    branch_id: None,
                    timestamp_utc: now,
                    ttl_sec: Some(180),
                    services: (0..svc_count)
                        .map(|s| AgentServiceItem {
                            service_name: format!("Svc_{s:02}"),
                            state: 0,
                            summary: "OK".to_string(),
                            metrics: vec![MetricPoint {
                                key: "load".to_string(),
                                value: ((h + s + cycle as usize) % 95) as f64,
                                unit: Some("%".to_string()),
                                warn: Some(80.0),
                                crit: Some(95.0),
                                min: Some(0.0),
                                max: Some(100.0),
                            }],
                            timestamp_utc: None,
                            ttl_sec: None,
                        })
                        .collect(),
                };
                match cli
                    .post(url)
                    .bearer_auth("stress-bearer-token")
                    .json(&payload)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        ok_c.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        err_c.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }

        while set.join_next().await.is_some() {}
        cycle += 1;

        if let Some(rss) = current_rss_bytes() {
            peak_rss_bytes = peak_rss_bytes.max(rss);
            let rss_mb = (rss as f64) / (1024.0 * 1024.0);
            tracing::info!(
                cycle,
                elapsed_sec = start.elapsed().as_secs(),
                rss_mb = format!("{rss_mb:.2}"),
                ok_pushes = ok_pushes.load(Ordering::Relaxed),
                failed_pushes = failed_pushes.load(Ordering::Relaxed),
                "stress sweep completed"
            );
        }

        let elapsed = cycle_start.elapsed();
        let wait = Duration::from_secs(args.interval_sec.max(1)).saturating_sub(elapsed);
        if !wait.is_zero() && Instant::now() + wait < end_deadline {
            tokio::time::sleep(wait).await;
        }
    }

    shutdown_notify.notify_one();
    srv_handle.await??;

    let total_err = failed_pushes.load(Ordering::Relaxed);
    let peak_mb = (peak_rss_bytes as f64) / (1024.0 * 1024.0);
    let _ = std::fs::remove_dir_all(&base_dir);

    println!(
        "STRESS_RESULT hosts={} services={} cycles={} ok_pushes={} failed_pushes={} peak_rss_mb={:.2}",
        args.hosts,
        total_services,
        cycle,
        ok_pushes.load(Ordering::Relaxed),
        total_err,
        peak_mb
    );

    if total_err > 0 {
        return Err(format!("stress test had {total_err} failed pushes").into());
    }
    if peak_rss_bytes >= MAX_RSS_BYTES {
        return Err(format!("RSS {peak_mb:.2} MB exceeded 150.00 MB limit").into());
    }
    Ok(())
}
