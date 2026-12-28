use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rand::RngCore;
use tokio::net::UdpSocket;
use tokio::sync::watch;

use crate::stun::{
    decode_stun_message, encode_binding_request, encode_binding_response, infer_port_stride,
    NatType, MSG_BINDING_REQUEST,
};
use crate::NatError;

/// Decoupled dual-port UDP reflector that helps peers measure external mapping and
/// port allocation stride completely independently from TCP:443 signaling.
pub struct DualPortReflector {
    primary: Arc<UdpSocket>,
    secondary: Arc<UdpSocket>,
    primary_addr: SocketAddr,
    secondary_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
}

impl DualPortReflector {
    pub async fn bind(bind_primary: SocketAddr, bind_secondary: SocketAddr) -> Result<Self, NatError> {
        let primary = Arc::new(UdpSocket::bind(bind_primary).await?);
        let secondary = Arc::new(UdpSocket::bind(bind_secondary).await?);
        let primary_addr = primary.local_addr()?;
        let secondary_addr = secondary.local_addr()?;
        let (shutdown_tx, _) = watch::channel(false);
        Ok(Self {
            primary,
            secondary,
            primary_addr,
            secondary_addr,
            shutdown_tx,
        })
    }

    pub fn primary_addr(&self) -> SocketAddr {
        self.primary_addr
    }

    pub fn secondary_addr(&self) -> SocketAddr {
        self.secondary_addr
    }

    /// Spawns background serve tasks for both UDP reflection sockets.
    pub fn spawn_serve(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let rx1 = self.shutdown_tx.subscribe();
        let rx2 = self.shutdown_tx.subscribe();
        let p = self.primary.clone();
        let s = self.secondary.clone();
        let p_addr = self.primary_addr;
        let s_addr = self.secondary_addr;

        vec![
            tokio::spawn(serve_socket(p, p_addr, s_addr, rx1)),
            tokio::spawn(serve_socket(s, s_addr, p_addr, rx2)),
        ]
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn serve_socket(
    sock: Arc<UdpSocket>,
    self_addr: SocketAddr,
    other_addr: SocketAddr,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut buf = [0u8; 1500];
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = sock.recv_from(&mut buf) => {
                let Ok((n, peer)) = res else { continue };
                let Ok(msg) = decode_stun_message(&buf[..n]) else { continue };
                if msg.msg_type != MSG_BINDING_REQUEST {
                    continue;
                }
                let resp = encode_binding_response(
                    msg.tx_id,
                    peer,
                    Some(other_addr),
                    Some(self_addr),
                );
                let _ = sock.send_to(&resp, peer).await;
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReflectionResult {
    pub local_addr: SocketAddr,
    pub primary_mapped: SocketAddr,
    pub secondary_mapped: SocketAddr,
    pub same_mapping: bool,
    pub stride: Option<i32>,
    pub nat_hint: NatType,
}

async fn send_and_recv_probe(
    sock: &UdpSocket,
    target: SocketAddr,
    timeout: Duration,
) -> Result<SocketAddr, NatError> {
    let mut tx_id = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut tx_id);
    let req = encode_binding_request(tx_id, false, false);
    sock.send_to(&req, target).await?;

    let mut buf = [0u8; 1500];
    let recv_res = tokio::time::timeout(timeout, sock.recv_from(&mut buf)).await;
    let (n, _) = recv_res.map_err(|_| NatError::Timeout(timeout))??;
    let msg = decode_stun_message(&buf[..n])?;
    if msg.tx_id != tx_id {
        return Err(NatError::TxIdMismatch);
    }
    msg.effective_mapped_addr()
        .ok_or(NatError::MissingMappedAddress)
}

fn classify_nat_hint(
    local_addr: SocketAddr,
    primary_mapped: SocketAddr,
    secondary_mapped: SocketAddr,
    same_mapping: bool,
    stride: Option<i32>,
) -> NatType {
    if primary_mapped.port() == local_addr.port()
        && secondary_mapped.port() == local_addr.port()
        && primary_mapped.ip() == secondary_mapped.ip()
    {
        if primary_mapped == local_addr {
            NatType::Open
        } else {
            NatType::PortRestricted
        }
    } else if same_mapping {
        if primary_mapped == local_addr {
            NatType::Open
        } else {
            NatType::PortRestricted
        }
    } else if let Some(s) = stride {
        NatType::SymmetricIncremental { stride: s }
    } else {
        NatType::SymmetricRandom
    }
}

/// Probes both UDP ports of a `DualPortReflector` from a single ephemeral socket
/// to compute external mapping, mapping stability, and port stride.
pub async fn probe_dual_port_reflector(
    primary: SocketAddr,
    secondary: SocketAddr,
    timeout: Duration,
) -> Result<ReflectionResult, NatError> {
    let bind_addr: SocketAddr = match primary {
        SocketAddr::V6(v6) if v6.ip().is_loopback() => "[::1]:0".parse().expect("valid ipv6 loopback bind"),
        SocketAddr::V6(_) => "[::]:0".parse().expect("valid ipv6 bind"),
        SocketAddr::V4(v4) if v4.ip().is_loopback() => "127.0.0.1:0".parse().expect("valid ipv4 loopback bind"),
        SocketAddr::V4(_) => "0.0.0.0:0".parse().expect("valid ipv4 bind"),
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    let local_addr = sock.local_addr()?;

    let primary_mapped = send_and_recv_probe(&sock, primary, timeout).await?;
    let secondary_mapped = send_and_recv_probe(&sock, secondary, timeout).await?;
    let same_mapping = primary_mapped == secondary_mapped;
    let stride = if same_mapping {
        None
    } else {
        infer_port_stride(&[primary_mapped.port(), secondary_mapped.port()])
    };

    let nat_hint = classify_nat_hint(
        local_addr,
        primary_mapped,
        secondary_mapped,
        same_mapping,
        stride,
    );

    Ok(ReflectionResult {
        local_addr,
        primary_mapped,
        secondary_mapped,
        same_mapping,
        stride,
        nat_hint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_nat_hint_port_rewriting_cone_is_port_restricted() {
        let local: SocketAddr = "192.168.1.10:50000".parse().unwrap();
        let mapped: SocketAddr = "203.0.113.5:61234".parse().unwrap();
        assert_eq!(
            classify_nat_hint(local, mapped, mapped, true, None),
            NatType::PortRestricted
        );
    }

    #[test]
    fn classify_nat_hint_open_and_symmetric_variants() {
        let open_addr: SocketAddr = "203.0.113.5:50000".parse().unwrap();
        assert_eq!(
            classify_nat_hint(open_addr, open_addr, open_addr, true, None),
            NatType::Open
        );

        let local: SocketAddr = "192.168.1.10:50000".parse().unwrap();
        let m1: SocketAddr = "203.0.113.5:60000".parse().unwrap();
        let m2: SocketAddr = "203.0.113.5:60002".parse().unwrap();
        assert_eq!(
            classify_nat_hint(local, m1, m2, false, Some(2)),
            NatType::SymmetricIncremental { stride: 2 }
        );
        assert_eq!(
            classify_nat_hint(local, m1, m2, false, None),
            NatType::SymmetricRandom
        );
    }
}
