use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::sync::{mpsc, Notify};

use crate::{TunConfig, TunDevice, TunError};

/// Default bounded packet queue depth for [`mock_tun_pair`].
pub const DEFAULT_MOCK_QUEUE_CAPACITY: usize = 64;

/// Deterministic in-memory virtual TUN device for closed-loop E2E testing.
pub struct MockTun {
    config: TunConfig,
    tx: Option<mpsc::Sender<Vec<u8>>>,
    rx: mpsc::Receiver<Vec<u8>>,
    closed: Arc<AtomicBool>,
    peer_closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
}

impl MockTun {
    pub fn config(&self) -> &TunConfig {
        &self.config
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.peer_closed.load(Ordering::Acquire)
    }
}

/// Creates a connected bidirectional pair of in-memory [`MockTun`] devices.
pub fn mock_tun_pair(
    cfg_a: TunConfig,
    cfg_b: TunConfig,
    queue_capacity: usize,
) -> Result<(MockTun, MockTun), TunError> {
    cfg_a.validate()?;
    cfg_b.validate()?;
    let cap = queue_capacity.max(1);
    let (a_to_b_tx, a_to_b_rx) = mpsc::channel(cap);
    let (b_to_a_tx, b_to_a_rx) = mpsc::channel(cap);
    let a_closed = Arc::new(AtomicBool::new(false));
    let b_closed = Arc::new(AtomicBool::new(false));
    let a_notify = Arc::new(Notify::new());
    let b_notify = Arc::new(Notify::new());

    let dev_a = MockTun {
        config: cfg_a,
        tx: Some(a_to_b_tx),
        rx: b_to_a_rx,
        closed: a_closed.clone(),
        peer_closed: b_closed.clone(),
        close_notify: a_notify.clone(),
    };
    let dev_b = MockTun {
        config: cfg_b,
        tx: Some(b_to_a_tx),
        rx: a_to_b_rx,
        closed: b_closed,
        peer_closed: a_closed,
        close_notify: b_notify,
    };
    Ok((dev_a, dev_b))
}

impl TunDevice for MockTun {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn mtu(&self) -> usize {
        self.config.mtu
    }

    async fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, TunError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TunError::Closed);
        }
        let pkt = tokio::select! {
            biased;
            _ = self.close_notify.notified() => return Err(TunError::Closed),
            res = self.rx.recv() => match res {
                Some(p) => p,
                None => return Err(TunError::Closed),
            },
        };
        if pkt.len() > buf.len() {
            return Err(TunError::BufferTooSmall {
                needed: pkt.len(),
                available: buf.len(),
            });
        }
        buf[..pkt.len()].copy_from_slice(&pkt);
        Ok(pkt.len())
    }

    async fn write_packet(&mut self, packet: &[u8]) -> Result<(), TunError> {
        if self.is_closed() {
            return Err(TunError::Closed);
        }
        if packet.len() > self.config.mtu {
            return Err(TunError::PacketTooLarge {
                len: packet.len(),
                mtu: self.config.mtu,
            });
        }
        let tx = self.tx.as_ref().ok_or(TunError::Closed)?;
        tx.send(packet.to_vec()).await.map_err(|_| TunError::Closed)
    }

    async fn shutdown(&mut self) -> Result<(), TunError> {
        self.closed.store(true, Ordering::Release);
        self.tx.take();
        self.rx.close();
        self.close_notify.notify_waiters();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bidirectional_packet_exchange() {
        let cfg_a = TunConfig {
            name: "mock-a".into(),
            ..TunConfig::default()
        };
        let cfg_b = TunConfig {
            name: "mock-b".into(),
            ..TunConfig::default()
        };
        let (mut a, mut b) = mock_tun_pair(cfg_a, cfg_b, DEFAULT_MOCK_QUEUE_CAPACITY).unwrap();
        assert_eq!(a.name(), "mock-a");
        assert_eq!(b.mtu(), 1420);

        a.write_packet(b"ping-from-a").await.unwrap();
        let mut buf = [0u8; 2048];
        let n = b.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping-from-a");

        b.write_packet(b"pong-from-b").await.unwrap();
        let n = a.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong-from-b");
    }

    #[tokio::test]
    async fn enforces_mtu_and_receive_buffer_size() {
        let mut cfg_a = TunConfig::default();
        cfg_a.mtu = 576;
        let mut cfg_b = TunConfig::default();
        cfg_b.mtu = 576;
        let (mut a, mut b) = mock_tun_pair(cfg_a, cfg_b, 4).unwrap();

        let oversized = vec![0x45u8; 577];
        assert_eq!(
            a.write_packet(&oversized).await.unwrap_err(),
            TunError::PacketTooLarge { len: 577, mtu: 576 }
        );

        a.write_packet(&vec![0x45u8; 100]).await.unwrap();
        let mut tiny = [0u8; 32];
        assert_eq!(
            b.read_packet(&mut tiny).await.unwrap_err(),
            TunError::BufferTooSmall {
                needed: 100,
                available: 32
            }
        );
    }

    #[tokio::test]
    async fn shutdown_closes_both_directions_cleanly() {
        let (mut a, mut b) =
            mock_tun_pair(TunConfig::default(), TunConfig::default(), 4).unwrap();
        a.shutdown().await.unwrap();
        assert!(a.is_closed());
        assert!(b.is_closed());

        let mut buf = [0u8; 1500];
        assert_eq!(a.write_packet(b"x").await.unwrap_err(), TunError::Closed);
        assert_eq!(a.read_packet(&mut buf).await.unwrap_err(), TunError::Closed);
        assert_eq!(b.write_packet(b"x").await.unwrap_err(), TunError::Closed);
        assert_eq!(b.read_packet(&mut buf).await.unwrap_err(), TunError::Closed);
        // Shutdown is idempotent.
        a.shutdown().await.unwrap();
    }
}
