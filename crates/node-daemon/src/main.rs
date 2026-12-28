use clap::Parser;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tracing::{info, warn};

use node_daemon::{serve_http, DaemonConfig, DaemonState};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cfg = DaemonConfig::parse();
    let state = DaemonState::from_config(&cfg)?;

    if cfg.dry_run_fw4 {
        let (ruleset, teardown) = state.fw4_preview().await;
        println!("{ruleset}");
        println!("# Teardown:\n# {teardown}");
        return Ok(());
    }

    let udp_sock = UdpSocket::bind(cfg.listen_udp).await?;
    info!(udp_addr = %udp_sock.local_addr()?, so_mark = format!("0x{:x}", cfg.so_mark), "ObfUDP socket bound");

    let api_listener = TcpListener::bind(cfg.api_listen).await?;
    info!(api_addr = %api_listener.local_addr()?, "VeilMesh API server listening");

    if let Some(dir) = &cfg.panel_dir {
        if dir.is_dir() {
            info!(panel_dir = %dir.display(), "Serving static Panel Web UI");
        } else {
            warn!(panel_dir = %dir.display(), "Configured --panel-dir does not exist");
        }
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let http_task = tokio::spawn(serve_http(api_listener, state, shutdown_rx));

    tokio::signal::ctrl_c().await?;
    info!("Shutdown signal received, stopping VeilMesh daemon");
    let _ = shutdown_tx.send(true);
    let _ = http_task.await;
    drop(udp_sock);
    Ok(())
}
