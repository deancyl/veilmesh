use core_stealthtls::{AcceptOutcome, StealthServerConfig, StealthStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::protocol::{encode_frame, ClientMessage, FrameBuffer, ServerMessage};
use crate::state::RendezvousState;

#[derive(Clone)]
pub struct RendezvousConfig {
    pub stealth: StealthServerConfig,
    /// Disabled by default: overseas rendezvous node only assists hole-punching & E2EE policy mailbox.
    pub allow_mesh_relay: bool,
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

    let mut stream = match outcome {
        AcceptOutcome::Authenticated(s) => s,
        AcceptOutcome::FallbackCompleted => return Ok(()),
    };

    let (push_tx, mut push_rx) = mpsc::channel::<ServerMessage>(32);
    let mut registered_node_id: Option<String> = None;
    let mut frame_buf = FrameBuffer::default();

    loop {
        tokio::select! {
            pushed = push_rx.recv() => {
                if let Some(msg) = pushed {
                    send_msg(&mut stream, &msg).await?;
                }
            }
            incoming = stream.recv_data() => {
                let raw = match incoming.map_err(|e| e.to_string())? {
                    Some(bytes) => bytes,
                    None => break,
                };
                frame_buf.push(&raw);
                while let Some(req) = match frame_buf.try_pop::<ClientMessage>() {
                    Ok(opt) => opt,
                    Err(e) => {
                        send_msg(&mut stream, &ServerMessage::Error { message: e }).await?;
                        None
                    }
                } {
                    let resp = match req {
                        ClientMessage::RegisterEndpoints { node_id, e2ee_endpoints_blob, ttl_sec } => {
                            registered_node_id = Some(node_id.clone());
                            state.register_endpoints(node_id, e2ee_endpoints_blob, ttl_sec, push_tx.clone()).await;
                            ServerMessage::Ack
                        }
                        ClientMessage::QueryPeer { target_node_id } => {
                            match state.query_peer(&target_node_id).await {
                                Some(e2ee_endpoints_blob) => ServerMessage::PeerEndpoints {
                                    node_id: target_node_id,
                                    e2ee_endpoints_blob,
                                },
                                None => ServerMessage::NotFound,
                            }
                        }
                        ClientMessage::PunchSync { from_node_id, target_node_id, e2ee_envelope } => {
                            if state.deliver_punch_sync(&target_node_id, from_node_id, e2ee_envelope).await {
                                ServerMessage::Ack
                            } else {
                                ServerMessage::NotFound
                            }
                        }
                        ClientMessage::PutPolicySnapshot { network_id, epoch, signed_e2ee_blob } => {
                            match state.put_policy_snapshot(network_id, epoch, signed_e2ee_blob).await {
                                Ok(()) => ServerMessage::Ack,
                                Err(current_epoch) => ServerMessage::StaleEpoch { current_epoch },
                            }
                        }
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
                                ServerMessage::Error { message: "relay not implemented in phase 1".into() }
                            }
                        }
                    };

                    send_msg(&mut stream, &resp).await?;
                }
            }
        }
    }

    if let Some(node_id) = registered_node_id {
        state.unregister_peer(&node_id).await;
    }
    Ok(())
}

async fn send_msg(stream: &mut StealthStream, msg: &ServerMessage) -> Result<(), String> {
    let encoded = encode_frame(msg).map_err(|e| e.to_string())?;
    stream.send_data(&encoded).await.map_err(|e| e.to_string())
}
