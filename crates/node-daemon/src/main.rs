use std::sync::Arc;

use clap::Parser;
use core_tun::{create_marked_udp_socket, mock_tun_pair, MockTun, TunConfig};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};

use node_daemon::{
    run_openwrt_doctor, serve_http, spawn_lan_discovery_loop, spawn_punch_coordinator_loop,
    spawn_rendezvous_loop, CliTunMode, DaemonConfig, DaemonRuntime, DaemonState,
    RendezvousClientConfig,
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
    let policy_bridge_task = state.spawn_policy_sync_bridge(shutdown_rx.clone()).await;

    // Permanent punch coordinator loop runs whenever data plane is active (even with zero rendezvous).
    let punch_coord_task = if runtime.is_some() {
        info!("Starting permanent decoupled punch coordinator loop");
        Some(spawn_punch_coordinator_loop(
            local_node_id,
            Arc::clone(&udp_sock),
            plane.clone(),
            shutdown_rx.clone(),
        ))
    } else {
        None
    };

    // Independent encrypted LAN discovery loop (zero rendezvous required).
    let local_x25519_pub = *plane.local_x25519_pub.read().await;
    let lan_disc_task = if runtime.is_some() && !cfg.disable_lan_discovery {
        info!(
            lan_discovery_port = cfg.lan_discovery_port,
            "Starting encrypted LAN peer discovery loop"
        );
        Some(spawn_lan_discovery_loop(
            cfg.lan_discovery_port,
            local_node_id,
            local_x25519_pub,
            Arc::clone(&udp_sock),
            plane.clone(),
            shutdown_rx.clone(),
        ))
    } else {
        None
    };

    // Background NAT-PMP / UPnP IGD port mapping discovery.
    let portmap_task = if runtime.is_some() && !cfg.disable_portmap {
        let pm_plane = plane.clone();
        let internal_port = udp_sock.local_addr().map(|a| a.port()).unwrap_or(0);
        if internal_port > 0 {
            Some(tokio::spawn(async move {
                if let Some(mapping) =
                    core_nat::portmap::try_discover_and_map(None, internal_port, 3600).await
                {
                    info!(
                        protocol = %mapping.protocol,
                        external_addr = %mapping.external_addr,
                        internal_port = mapping.internal_port,
                        "Automatic NAT port mapping succeeded"
                    );
                    *pm_plane.port_mapping.write().await = Some(mapping);
                }
            }))
        } else {
            None
        }
    } else {
        None
    };

    let rdv_bootstrap = state.rendezvous_bootstrap(&cfg).await?;

    #[cfg(target_os = "windows")]
    if cfg.apply_exit_routes && cfg.exit_peer.is_some() && cfg.tun_mode == CliTunMode::Auto {
        let mut bypass_ips = Vec::new();
        if let Some(ref b) = rdv_bootstrap {
            if let std::net::IpAddr::V4(v4) = b.rendezvous_addr.ip() {
                bypass_ips.push(v4);
            }
        }
        {
            let known = plane.known_peers.read().await;
            for peer in known.values() {
                if let std::net::IpAddr::V4(v4) = peer.addr.ip() {
                    if !bypass_ips.contains(&v4) {
                        bypass_ips.push(v4);
                    }
                }
            }
        }
        if runtime.is_some() {
            match core_tun::WindowsExitRouteGuard::enable_exit_routes(
                &cfg.tun_name,
                None,
                &bypass_ips,
            ) {
                Ok(guard) => {
                    info!(
                        tun_name = %cfg.tun_name,
                        bypass_count = bypass_ips.len(),
                        "Windows split exit routes enabled (0.0.0.0/1, 128.0.0.0/1)"
                    );
                    *plane.exit_route_guard.lock().await = Some(guard);
                }
                Err(err) => {
                    warn!(error = %err, "Failed to install Windows exit routes");
                }
            }
        }
    }

    let rdv_task = if let Some(boot) = rdv_bootstrap {
        let rdv_cfg = RendezvousClientConfig {
            rendezvous_addr: boot.rendezvous_addr,
            server_pubkey: boot.server_pubkey,
            sni: boot.sni,
            short_id: boot.short_id,
            reflector_ports: boot.reflector_ports,
            so_mark: Some(boot.so_mark),
            network_key: boot.network_key,
        };
        info!(
            rendezvous = %rdv_cfg.rendezvous_addr,
            sni = %rdv_cfg.sni,
            reflector_ports = ?rdv_cfg.reflector_ports,
            "Starting rendezvous auto-discovery & obf-punch loop"
        );
        Some(spawn_rendezvous_loop(
            rdv_cfg,
            boot.node_keys,
            boot.network_id,
            Arc::clone(&udp_sock),
            plane.clone(),
            shutdown_rx.clone(),
        ))
    } else {
        None
    };

    let http_task = tokio::spawn(serve_http(api_listener, state, shutdown_rx));

    tokio::signal::ctrl_c().await?;
    info!("Shutdown signal received, stopping VeilMesh daemon");
    let _ = shutdown_tx.send(true);
    let _ = http_task.await;
    if let Some(task) = rdv_task {
        let _ = task.await;
    }
    if let Some(task) = lan_disc_task {
        let _ = task.await;
    }
    if let Some(task) = punch_coord_task {
        let _ = task.await;
    }
    if let Some(task) = portmap_task {
        let _ = task.await;
    }
    let _ = policy_bridge_task.await;
    if let Some(mut guard) = plane.exit_route_guard.lock().await.take() {
        guard.teardown();
    }
    if let Some(mut rt) = runtime {
        rt.shutdown().await;
    }
    drop(mock_app_tun);
    drop(udp_sock);
    Ok(())
}
