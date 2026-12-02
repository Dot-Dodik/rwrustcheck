//! `rustmon-server` binary entry point (OMV central monitoring server).

use server::config::ServerConfig;
use server::{os_shutdown_signal, run_with_shutdown};
use shared_proto::logging::init_stderr_logging;

#[tokio::main]
async fn main() {
    init_stderr_logging();
    let config = ServerConfig::from_env();
    if let Err(err) = run_with_shutdown(config, os_shutdown_signal()).await {
        tracing::error!(error = %err, "rustmon-server exited with error");
        std::process::exit(1);
    }
}
