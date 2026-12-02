//! `rustmon-proxy` binary entry point (branch satellite poller + offline ring buffer).

use proxy::ProxyRunner;
use proxy::config::ProxyConfig;
use shared_proto::logging::init_stderr_logging;
use tokio::sync::watch;

#[tokio::main]
async fn main() {
    init_stderr_logging();

    let cfg = match ProxyConfig::load().await {
        Ok(c) => c,
        Err(err) => {
            tracing::error!(error = %err, "failed to load rustmon-proxy configuration");
            std::process::exit(1);
        }
    };

    let runner = match ProxyRunner::new(cfg).await {
        Ok(r) => r,
        Err(err) => {
            tracing::error!(error = %err, "failed to initialize rustmon-proxy");
            std::process::exit(1);
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_task = tokio::spawn(async move {
        wait_for_signal().await;
        let _ = shutdown_tx.send(true);
    });

    runner.run_until_shutdown(shutdown_rx).await;
    signal_task.abort();
}

async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = term {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
