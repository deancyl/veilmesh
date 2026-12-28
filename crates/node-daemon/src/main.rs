use std::sync::Arc;

use clap::Parser;
use core_tun::{create_marked_udp_socket, mock_tun_pair, MockTun, TunConfig};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};

use node_daemon::{
    run_openwrt_doctor, serve_http, CliTunMode, DaemonConfig, DaemonRuntime, DaemonState,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cfg = DaemonConfig::parse();

    if cfg.doctor_openwrt {
        let report = run_openwrt_doctor(&cfg.tun_name, cfg.so_mark, cfg.dry_run_fw4);
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    let state = DaemonState::from_config(&cfg)?;

    if cfg.dry_run_fw4 {
        let (ruleset, teardown) = state.fw4_preview().await;
        println!("{ruleset}");
        println!("# Teardown:\n# {teardown}");
        return Ok(());
    }

    let udp_sock = Arc::new(create_marked_udp_socket(cfg.listen_udp, Some(cfg.so_mark))?);
    info!(
        udp_addr = %udp_sock.local_addr()?,
        so_mark = format!("0x{:x}", cfg.so_mark),
        "Marked ObfUDP socket bound"
    );

    let (local_node_id, _network_id, virtual_addrs) = state.runtime_bootstrap_info().await;
    let mesh_cidr_v4 = state.mesh_cidr_v4().await;
    let plane = state.data_plane().await;
    let mut mock_app_tun: Option<MockTun> = None;
    let mut runtime: Option<DaemonRuntime> = None;

    match cfg.tun_mode {
        CliTunMode::ApiOnly => {
            state.set_tun_status("api-only".into(), false).await;
            info!(tun_mode = "api-only", "Running in API-only mode (no TUN runtime started)");
        }
        CliTunMode::Mock => {
            let tun_cfg_app = TunConfig::with_dual_stack(
                format!("{}-app", cfg.tun_name),
                virtual_addrs.ipv4,
                mesh_cidr_v4.prefix_len,
                virtual_addrs.ipv6,
                64,
            );
            let tun_cfg_rt = TunConfig::with_dual_stack(
                cfg.tun_name.clone(),
                virtual_addrs.ipv4,
                mesh_cidr_v4.prefix_len,
                virtual_addrs.ipv6,
                64,
            );
            let (app_end, rt_end) = mock_tun_pair(tun_cfg_app, tun_cfg_rt, 64)?;

            let rt = DaemonRuntime::start(
                rt_end,
                Arc::clone(&udp_sock),
                local_node_id,
                plane.clone(),
            );
            mock_app_tun = Some(app_end);
            runtime = Some(rt);
            state.set_tun_status("mock".into(), true).await;
            info!(tun_mode = "mock", tun_name = %cfg.tun_name, "DaemonRuntime started with MockTun");
        }
        CliTunMode::Auto => {
            let mut tun_cfg = TunConfig::with_dual_stack(
                cfg.tun_name.clone(),
                virtual_addrs.ipv4,
                mesh_cidr_v4.prefix_len,
                virtual_addrs.ipv6,
                64,
            );
            tun_cfg.so_mark = Some(cfg.so_mark);

            #[cfg(target_os = "windows")]
            let real_tun_res = core_tun::open_wintun(&tun_cfg);
            #[cfg(target_os = "linux")]
            let real_tun_res = core_tun::open_linux_tun(&tun_cfg);
            #[cfg(not(any(target_os = "windows", target_os = "linux")))]
            let real_tun_res: Result<MockTun, core_tun::TunError> =
                Err(core_tun::TunError::UnsupportedPlatform { adapter: "auto" });

            match real_tun_res {
                Ok(real_tun) => {
                    #[cfg(target_os = "windows")]
                    let cfg_res = core_tun::apply_windows_adapter_config(&tun_cfg);
                    #[cfg(target_os = "linux")]
                    let cfg_res = core_tun::apply_linux_adapter_config(&tun_cfg);
                    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
                    let cfg_res: Result<(), core_tun::TunError> = Ok(());

                    match cfg_res {
                        Ok(()) => {
                            let rt = DaemonRuntime::start(
                                real_tun,
                                Arc::clone(&udp_sock),
                                local_node_id,
                                plane.clone(),
                            );
                            runtime = Some(rt);
                            state.set_tun_status("auto".into(), true).await;
                            info!(
                                tun_mode = "auto",
                                tun_name = %cfg.tun_name,
                                ipv4 = %virtual_addrs.ipv4,
                                prefix_len = mesh_cidr_v4.prefix_len,
                                "DaemonRuntime started with OS TUN"
                            );
                        }
                        Err(err) => {
                            state.set_tun_status("api-only".into(), false).await;
                            warn!(
                                error = %err,
                                tun_name = %cfg.tun_name,
                                "OS TUN opened but adapter IP/MTU configuration failed; falling back honestly to api-only"
                            );
                        }
                    }
                }
                Err(err) => {
                    state.set_tun_status("api-only".into(), false).await;
                    warn!(
                        error = %err,
                        tun_name = %cfg.tun_name,
                        "OS TUN unavailable in --tun-mode auto; falling back honestly to api-only"
                    );
                }
            }
        }
    }

    let api_listener = TcpListener::bind(cfg.api_listen).await?;
    info!(api_addr = %api_listener.local_addr()?, "VeilMesh API server listening");

    if let Some(dir) = &cfg.panel_dir {
        if dir.is_dir() {
            info!(panel_dir = %dir.display(), "Serving static Panel Web UI");
        } else {
            warn!(panel_dir = %dir.display(), "Configured --panel-dir does not exist");
        }
    }

    if let Some(dir) = &cfg.client_dir {
        if dir.is_dir() {
            info!(client_dir = %dir.display(), "Serving static Client Web UI under /client/");
        } else {
            warn!(client_dir = %dir.display(), "Configured --client-dir does not exist");
        }
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let http_task = tokio::spawn(serve_http(api_listener, state, shutdown_rx));

    tokio::signal::ctrl_c().await?;
    info!("Shutdown signal received, stopping VeilMesh daemon");
    let _ = shutdown_tx.send(true);
    let _ = http_task.await;
    if let Some(mut rt) = runtime {
        rt.shutdown().await;
    }
    drop(mock_app_tun);
    drop(udp_sock);
    Ok(())
}
