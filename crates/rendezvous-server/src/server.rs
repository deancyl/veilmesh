use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use core_stealthtls::{AcceptOutcome, StealthServerConfig, StealthStream, StealthWriter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::protocol::{
    current_unix_sec, encode_frame, verify_policy_put, verify_registration_with_bucket,
    ClientMessage, FrameBuffer, ServerMessage, SplitOutboundPayload,
    MAX_SPLIT_OUTBOUND_RESPONSE_BYTES, MAX_SPLIT_STREAMS_PER_CONN, MAX_SPLIT_STREAM_CHUNK_BYTES,
};
use crate::state::RendezvousState;

const OUTBOUND_QUEUE_CAP: usize = 64;
const SPLIT_OUTBOUND_TIMEOUT: Duration = Duration::from_secs(5);
const SPLIT_STREAM_WRITE_QUEUE_CAP: usize = 32;

struct SplitStreamHandle {
    tx: mpsc::Sender<Vec<u8>>,
    reader_task: JoinHandle<()>,
    writer_task: JoinHandle<()>,
}

impl SplitStreamHandle {
    fn is_closed(&self) -> bool {
        self.tx.is_closed() || self.reader_task.is_finished() || self.writer_task.is_finished()
    }

    fn abort(self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

#[derive(Clone)]
pub struct RendezvousConfig {
    pub stealth: StealthServerConfig,
    /// Disabled by default: overseas rendezvous node only assists hole-punching & E2EE policy mailbox.
    pub allow_mesh_relay: bool,
    /// Disabled by default: opt-in split-outbound envelope handling.
    pub enable_split_outbound: bool,
}

pub async fn run_server(listener: TcpListener, config: RendezvousConfig) -> std::io::Result<()> {
    run_server_with_options(listener, config, false).await
}

pub async fn run_server_with_options(
    listener: TcpListener,
    config: RendezvousConfig,
    allow_loopback_for_test: bool,
) -> std::io::Result<()> {
    let state = RendezvousState::new();
    loop {
        let (tcp, peer_addr) = listener.accept().await?;
        let cfg = config.clone();
        let st = state.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_connection(tcp, cfg, st, allow_loopback_for_test).await {
                debug!(%peer_addr, ?err, "connection closed with error");
            }
        });
    }
}

async fn handle_connection(
    tcp: TcpStream,
    config: RendezvousConfig,
    state: RendezvousState,
    allow_loopback_for_test: bool,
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
    let mut split_streams: HashMap<u32, SplitStreamHandle> = HashMap::new();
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
                ClientMessage::MeshRelayRequest {
                    target_node_id,
                    payload,
                } => {
                    if !config.allow_mesh_relay {
                        let rejected_total = state.record_mesh_relay_rejected();
                        warn!(
                            from_node_id = registered_node_id.as_deref().unwrap_or("unregistered"),
                            %target_node_id,
                            payload_bytes = payload.len(),
                            rejected_total,
                            "rejected MeshRelayRequest because --allow-mesh-relay=false"
                        );
                        ServerMessage::RelayDisabled
                    } else {
                        warn!("mesh relay enabled requested, not implemented in Phase 1");
                        ServerMessage::Error {
                            message: "relay not implemented in phase 1".into(),
                        }
                    }
                }
                ClientMessage::SplitOutboundRequest {
                    request_id,
                    e2ee_envelope,
                } => {
                    if !config.enable_split_outbound {
                        ServerMessage::SplitOutboundDisabled
                    } else {
                        handle_split_outbound(
                            &request_id,
                            &e2ee_envelope,
                            allow_loopback_for_test,
                        )
                        .await
                    }
                }
                ClientMessage::SplitStreamOpen {
                    stream_id,
                    host,
                    port,
                } => {
                    if !config.enable_split_outbound {
                        ServerMessage::SplitOutboundDisabled
                    } else {
                        split_streams.retain(|_, h| !h.is_closed());
                        if split_streams.contains_key(&stream_id) {
                            ServerMessage::Error {
                                message: format!("split stream {stream_id} is already open"),
                            }
                        } else if split_streams.len() >= MAX_SPLIT_STREAMS_PER_CONN {
                            ServerMessage::SplitStreamClosed {
                                stream_id,
                                reason: Some("max split streams per connection exceeded".into()),
                            }
                        } else {
                            match resolve_and_connect_split_target(
                                &host,
                                port,
                                allow_loopback_for_test,
                            )
                            .await
                            {
                                Ok(outbound) => {
                                    // Notify client before spawning reader so SplitStreamOpened
                                    // is strictly ordered before any SplitStreamData/Closed.
                                    if out_tx
                                        .send(ServerMessage::SplitStreamOpened { stream_id })
                                        .await
                                        .is_err()
                                    {
                                        read_err = Some("outbound writer closed".into());
                                        break;
                                    }
                                    let handle = spawn_split_stream_tasks(
                                        stream_id,
                                        outbound,
                                        out_tx.clone(),
                                    );
                                    split_streams.insert(stream_id, handle);
                                    continue;
                                }
                                Err(reason) => ServerMessage::SplitStreamClosed {
                                    stream_id,
                                    reason: Some(reason),
                                },
                            }
                        }
                    }
                }
                ClientMessage::SplitStreamData {
                    stream_id,
                    data_hex,
                } => {
                    if !config.enable_split_outbound {
                        ServerMessage::SplitOutboundDisabled
                    } else {
                        let bytes = match hex::decode(&data_hex) {
                            Ok(b) => b,
                            Err(err) => {
                                if let Some(h) = split_streams.remove(&stream_id) {
                                    h.abort();
                                }
                                let msg = ServerMessage::SplitStreamClosed {
                                    stream_id,
                                    reason: Some(format!("invalid split stream data_hex: {err}")),
                                };
                                if out_tx.send(msg).await.is_err() {
                                    read_err = Some("outbound writer closed".into());
                                    break;
                                }
                                continue;
                            }
                        };
                        if bytes.len() > MAX_SPLIT_STREAM_CHUNK_BYTES {
                            if let Some(h) = split_streams.remove(&stream_id) {
                                h.abort();
                            }
                            let msg = ServerMessage::SplitStreamClosed {
                                stream_id,
                                reason: Some(format!(
                                    "split stream chunk exceeds {MAX_SPLIT_STREAM_CHUNK_BYTES} bytes"
                                )),
                            };
                            if out_tx.send(msg).await.is_err() {
                                read_err = Some("outbound writer closed".into());
                                break;
                            }
                            continue;
                        }
                        if let Some(handle) = split_streams.get(&stream_id) {
                            if !bytes.is_empty() && handle.tx.send(bytes).await.is_err() {
                                if let Some(h) = split_streams.remove(&stream_id) {
                                    h.abort();
                                }
                                let msg = ServerMessage::SplitStreamClosed {
                                    stream_id,
                                    reason: Some("split stream upstream writer closed".into()),
                                };
                                if out_tx.send(msg).await.is_err() {
                                    read_err = Some("outbound writer closed".into());
                                    break;
                                }
                            }
                        } else {
                            let msg = ServerMessage::SplitStreamClosed {
                                stream_id,
                                reason: Some("split stream not found or closed".into()),
                            };
                            if out_tx.send(msg).await.is_err() {
                                read_err = Some("outbound writer closed".into());
                                break;
                            }
                        }
                        continue;
                    }
                }
                ClientMessage::SplitStreamClose { stream_id } => {
                    if !config.enable_split_outbound {
                        ServerMessage::SplitOutboundDisabled
                    } else {
                        if let Some(handle) = split_streams.remove(&stream_id) {
                            handle.abort();
                        }
                        continue;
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

    for (_, handle) in split_streams.drain() {
        handle.abort();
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

pub fn is_forbidden_ip(ip: IpAddr, allow_loopback_for_test: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if v4.is_loopback() {
                return !allow_loopback_for_test;
            }
            v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
                || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(v4), allow_loopback_for_test);
            }
            if v6.is_loopback() {
                return !allow_loopback_for_test;
            }
            v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
        }
    }
}

async fn resolve_and_connect_split_target(
    host: &str,
    port: u16,
    allow_loopback_for_test: bool,
) -> Result<TcpStream, String> {
    let host = host.trim();
    if host.is_empty() || port == 0 {
        return Err("split outbound target host and non-zero port are required".into());
    }

    let target_addr: SocketAddr = if let Ok(ip) = host.parse::<IpAddr>() {
        if is_forbidden_ip(ip, allow_loopback_for_test) {
            return Err(format!("SSRF blocked: destination IP {ip} is not allowed"));
        }
        SocketAddr::new(ip, port)
    } else {
        let resolved = match tokio::time::timeout(
            SPLIT_OUTBOUND_TIMEOUT,
            lookup_host((host, port)),
        )
        .await
        {
            Ok(Ok(iter)) => iter.collect::<Vec<_>>(),
            Ok(Err(err)) => {
                return Err(format!("split outbound DNS lookup failed: {err}"));
            }
            Err(_) => {
                return Err("split outbound DNS lookup timed out".into());
            }
        };

        if resolved.is_empty() {
            return Err("split outbound DNS lookup returned no addresses".into());
        }
        if let Some(bad) = resolved
            .iter()
            .find(|addr| is_forbidden_ip(addr.ip(), allow_loopback_for_test))
        {
            return Err(format!("SSRF blocked: resolved IP {} is not allowed", bad.ip()));
        }
        resolved[0]
    };

    match tokio::time::timeout(SPLIT_OUTBOUND_TIMEOUT, TcpStream::connect(target_addr)).await {
        Ok(Ok(sock)) => Ok(sock),
        Ok(Err(err)) => Err(format!("split outbound connect failed: {err}")),
        Err(_) => Err("split outbound connect timed out".into()),
    }
}

fn spawn_split_stream_tasks(
    stream_id: u32,
    outbound: TcpStream,
    out_tx: mpsc::Sender<ServerMessage>,
) -> SplitStreamHandle {
    let (mut read_half, mut write_half) = tokio::io::split(outbound);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(SPLIT_STREAM_WRITE_QUEUE_CAP);

    let writer_task = tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            if write_half.write_all(&chunk).await.is_err() {
                break;
            }
            if write_half.flush().await.is_err() {
                break;
            }
        }
        let _ = write_half.shutdown().await;
    });

    let reader_task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_SPLIT_STREAM_CHUNK_BYTES];
        let reason = loop {
            match read_half.read(&mut buf).await {
                Ok(0) => break None,
                Ok(n) => {
                    let msg = ServerMessage::SplitStreamData {
                        stream_id,
                        data_hex: hex::encode(&buf[..n]),
                    };
                    if out_tx.send(msg).await.is_err() {
                        return;
                    }
                }
                Err(err) => break Some(format!("split stream read failed: {err}")),
            }
        };
        let _ = out_tx
            .send(ServerMessage::SplitStreamClosed { stream_id, reason })
            .await;
    });

    SplitStreamHandle {
        tx,
        reader_task,
        writer_task,
    }
}

async fn handle_split_outbound(
    request_id: &str,
    e2ee_envelope: &str,
    allow_loopback_for_test: bool,
) -> ServerMessage {
    let payload: SplitOutboundPayload = match serde_json::from_str(e2ee_envelope) {
        Ok(p) => p,
        Err(err) => {
            return ServerMessage::Error {
                message: format!("invalid split outbound payload: {err}"),
            };
        }
    };

    let req_bytes = match hex::decode(&payload.request_hex) {
        Ok(b) => b,
        Err(err) => {
            return ServerMessage::Error {
                message: format!("invalid split outbound request_hex: {err}"),
            };
        }
    };

    let mut outbound = match resolve_and_connect_split_target(
        &payload.host,
        payload.port,
        allow_loopback_for_test,
    )
    .await
    {
        Ok(sock) => sock,
        Err(message) => return ServerMessage::Error { message },
    };

    if !req_bytes.is_empty() {
        let write_res = tokio::time::timeout(SPLIT_OUTBOUND_TIMEOUT, async {
            outbound.write_all(&req_bytes).await?;
            outbound.flush().await
        })
        .await;
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                return ServerMessage::Error {
                    message: format!("split outbound write failed: {err}"),
                };
            }
            Err(_) => {
                return ServerMessage::Error {
                    message: "split outbound write timed out".into(),
                };
            }
        }
    }

    let mut resp_bytes = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        if resp_bytes.len() >= MAX_SPLIT_OUTBOUND_RESPONSE_BYTES {
            truncated = true;
            break;
        }
        let remaining = MAX_SPLIT_OUTBOUND_RESPONSE_BYTES - resp_bytes.len();
        let read_len = buf.len().min(remaining);
        match tokio::time::timeout(SPLIT_OUTBOUND_TIMEOUT, outbound.read(&mut buf[..read_len]))
            .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => resp_bytes.extend_from_slice(&buf[..n]),
            Ok(Err(err)) => {
                return ServerMessage::Error {
                    message: format!("split outbound read failed: {err}"),
                };
            }
            Err(_) => {
                return ServerMessage::Error {
                    message: "split outbound read timed out".into(),
                };
            }
        }
    }

    ServerMessage::SplitOutboundResponse {
        request_id: request_id.to_string(),
        response_hex: hex::encode(&resp_bytes),
        truncated,
    }
}
