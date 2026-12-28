use core_stealthtls::{AcceptOutcome, StealthServerConfig, StealthStream, StealthWriter};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::protocol::{
    current_unix_sec, encode_frame, verify_policy_put, verify_registration_with_bucket,
    ClientMessage, FrameBuffer, ServerMessage,
};
use crate::state::RendezvousState;

const OUTBOUND_QUEUE_CAP: usize = 64;

#[derive(Clone)]
pub struct RendezvousConfig {
    pub stealth: StealthServerConfig,
    /// Disabled by default: overseas rendezvous node only assists hole-punching & E2EE policy mailbox.
    pub allow_mesh_relay: bool,
    /// Disabled by default: opt-in split-outbound envelope handling.
    pub enable_split_outbound: bool,
}

pub async fn run_server(listener: TcpListener, config: RendezvousConfig) -> std::io::Result<()> {
    let state = RendezvousState::new();
    loop {
        let (tcp, peer_addr) = listener.accept().await?;
        let cfg = config.clone();
        let st = state.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_connection(tcp, cfg, st).await {
                debug!(%peer_addr, ?err, "connection closed with error");
            }
        });
    }
}

async fn handle_connection(
    tcp: TcpStream,
    config: RendezvousConfig,
    state: RendezvousState,
) -> Result<(), String> {
    let outcome = StealthStream::accept_or_fallback(tcp, &config.stealth)
        .await
        .map_err(|e| e.to_string())?;

    let stream = match outcome {
        AcceptOutcome::Authenticated(s) => s,
        AcceptOutcome::FallbackCompleted => return Ok(()),
    };

    // Split into independent cancel-safe reader and writer tasks.
    // Never race push_rx.recv() against recv_data() inside tokio::select!.
    let (mut reader, writer) = stream.into_split();
    let (out_tx, out_rx) = mpsc::channel::<ServerMessage>(OUTBOUND_QUEUE_CAP);

    let writer_handle = tokio::spawn(run_writer(writer, out_rx));

    let mut registered_node_id: Option<String> = None;
    let mut registered_network_bucket: Option<String> = None;
    let mut frame_buf = FrameBuffer::default();
    let mut read_err: Option<String> = None;

    loop {
        let raw = match reader.recv_data().await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => break,
            Err(e) => {
                read_err = Some(e.to_string());
                break;
            }
        };

        frame_buf.push(&raw);
        loop {
            let req = match frame_buf.try_pop::<ClientMessage>() {
                Ok(Some(msg)) => msg,
                Ok(None) => break,
                Err(e) => {
                    if out_tx.send(ServerMessage::Error { message: e }).await.is_err() {
                        read_err = Some("outbound writer closed".into());
                    }
                    break;
                }
            };

            let resp = match req {
                ClientMessage::RegisterEndpoints {
                    node_id,
                    e2ee_endpoints_blob,
                    ttl_sec,
                    timestamp_sec,
                    signature_hex,
                    network_bucket,
                } => match verify_registration_with_bucket(
                    &node_id,
                    &e2ee_endpoints_blob,
                    timestamp_sec,
                    &signature_hex,
                    network_bucket.as_deref(),
                    current_unix_sec(),
                ) {
                    Ok(()) => {
                        registered_node_id = Some(node_id.clone());
                        registered_network_bucket = network_bucket.clone();
                        state
                            .register_endpoints(
                                node_id,
                                e2ee_endpoints_blob,
                                ttl_sec,
                                network_bucket,
                                out_tx.clone(),
                            )
                            .await;
                        ServerMessage::Ack
                    }
                    Err(message) => ServerMessage::Error { message },
                },
                ClientMessage::QueryPeer { target_node_id } => {
                    match state.query_peer(&target_node_id).await {
                        Some(e2ee_endpoints_blob) => ServerMessage::PeerEndpoints {
                            node_id: target_node_id,
                            e2ee_endpoints_blob,
                        },
                        None => ServerMessage::NotFound,
                    }
                }
                ClientMessage::ListNetworkPeers { network_bucket } => {
                    match (
                        registered_node_id.as_deref(),
                        registered_network_bucket.as_deref(),
                    ) {
                        (Some(caller_id), Some(reg_bucket))
                            if reg_bucket == network_bucket.as_str() =>
                        {
                            let peers = state
                                .list_network_peers(&network_bucket, caller_id)
                                .await;
                            ServerMessage::NetworkPeers { peers }
                        }
                        _ => ServerMessage::Error {
                            message: "caller is not registered in requested network_bucket".into(),
                        },
                    }
                }
                ClientMessage::PunchSync {
                    from_node_id,
                    target_node_id,
                    e2ee_envelope,
                } => {
                    if registered_node_id.as_deref() != Some(from_node_id.as_str()) {
                        ServerMessage::Error {
                            message: "from_node_id does not match registered peer".into(),
                        }
                    } else if state
                        .deliver_punch_sync(&target_node_id, from_node_id, e2ee_envelope)
                        .await
                    {
                        ServerMessage::Ack
                    } else {
                        ServerMessage::NotFound
                    }
                }
                ClientMessage::PutPolicySnapshot {
                    network_id,
                    epoch,
                    signed_e2ee_blob,
                    root_pubkey_hex,
                    signature_hex,
                } => match verify_policy_put(
                    &network_id,
                    epoch,
                    &signed_e2ee_blob,
                    &root_pubkey_hex,
                    &signature_hex,
                ) {
                    Ok(()) => {
                        match state
                            .put_policy_snapshot(network_id, epoch, signed_e2ee_blob)
                            .await
                        {
                            Ok(()) => ServerMessage::Ack,
                            Err(current_epoch) => ServerMessage::StaleEpoch { current_epoch },
                        }
                    }
                    Err(message) => ServerMessage::Error { message },
                },
                ClientMessage::GetPolicySnapshot { network_id } => {
                    match state.get_policy_snapshot(&network_id).await {
                        Some((epoch, signed_e2ee_blob)) => ServerMessage::PolicySnapshot {
                            network_id,
                            epoch,
                            signed_e2ee_blob,
                        },
                        None => ServerMessage::NotFound,
                    }
                }
                ClientMessage::MeshRelayRequest { .. } => {
                    if !config.allow_mesh_relay {
                        ServerMessage::RelayDisabled
                    } else {
                        warn!("mesh relay enabled requested, not implemented in Phase 1");
                        ServerMessage::Error {
                            message: "relay not implemented in phase 1".into(),
                        }
                    }
                }
                ClientMessage::SplitOutboundRequest { .. } => {
                    if !config.enable_split_outbound {
                        ServerMessage::SplitOutboundDisabled
                    } else {
                        ServerMessage::Error {
                            message: "split outbound execution not yet wired".into(),
                        }
                    }
                }
            };

            if out_tx.send(resp).await.is_err() {
                read_err = Some("outbound writer closed".into());
                break;
            }
        }

        if read_err.is_some() {
            break;
        }
    }

    if let Some(node_id) = registered_node_id {
        state.unregister_peer(&node_id, &out_tx).await;
    }

    // Drop sender so writer task exits cleanly after draining queued messages.
    drop(out_tx);
    let _ = writer_handle.await;

    match read_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

async fn run_writer(mut writer: StealthWriter, mut out_rx: mpsc::Receiver<ServerMessage>) {
    while let Some(msg) = out_rx.recv().await {
        let encoded = match encode_frame(&msg) {
            Ok(bytes) => bytes,
            Err(err) => {
                warn!(?err, "failed to encode server message");
                continue;
            }
        };
        if let Err(err) = writer.send_data(&encoded).await {
            debug!(?err, "stealth writer send failed");
            break;
        }
    }
    let _ = writer.send_close().await;
}
