use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use tokio::sync::{mpsc, Mutex};

use crate::NetstackError;

/// Fixed binary header size for multiplexed L4 frames carried over `StealthStream`:
/// `stream_id (4B BE) || kind (1B) || proto (1B) || payload_len (2B BE)`.
pub const MUX_HEADER_LEN: usize = 8;
/// Maximum payload per mux frame so each fits inside a single TLS AppData record.
pub const MAX_MUX_PAYLOAD: usize = 65_000;
/// Default bounded per-stream receive queue depth.
pub const DEFAULT_STREAM_QUEUE_DEPTH: usize = 32;
/// Default maximum concurrent multiplexed streams per bridge.
pub const DEFAULT_MAX_STREAMS: usize = 256;

/// Logical L4 protocol carried by a multiplexed stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MuxProto {
    Tcp = 0x01,
    Udp = 0x02,
}

impl TryFrom<u8> for MuxProto {
    type Error = NetstackError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Tcp),
            0x02 => Ok(Self::Udp),
            _ => Err(NetstackError::InvalidMuxFrame("unknown mux protocol")),
        }
    }
}

/// Control/data frame kind within a multiplexed L4 stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MuxFrameKind {
    Open = 0x01,
    Data = 0x02,
    Close = 0x03,
    Reset = 0x04,
}

impl TryFrom<u8> for MuxFrameKind {
    type Error = NetstackError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Open),
            0x02 => Ok(Self::Data),
            0x03 => Ok(Self::Close),
            0x04 => Ok(Self::Reset),
            _ => Err(NetstackError::InvalidMuxFrame("unknown mux frame kind")),
        }
    }
}

/// Single L4 multiplexed frame designed to ride inside `core-stealthtls::StealthStream`
/// without encapsulating an inner TCP stack (avoiding TCP-over-TCP avalanche).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxFrame {
    pub stream_id: u32,
    pub kind: MuxFrameKind,
    pub proto: MuxProto,
    pub payload: Vec<u8>,
}

impl MuxFrame {
    pub fn open(stream_id: u32, proto: MuxProto, target: &str) -> Self {
        Self {
            stream_id,
            kind: MuxFrameKind::Open,
            proto,
            payload: target.as_bytes().to_vec(),
        }
    }

    pub fn data(stream_id: u32, proto: MuxProto, payload: Vec<u8>) -> Self {
        Self {
            stream_id,
            kind: MuxFrameKind::Data,
            proto,
            payload,
        }
    }

    pub fn close(stream_id: u32, proto: MuxProto) -> Self {
        Self {
            stream_id,
            kind: MuxFrameKind::Close,
            proto,
            payload: Vec::new(),
        }
    }

    pub fn reset(stream_id: u32, proto: MuxProto, reason: &str) -> Self {
        Self {
            stream_id,
            kind: MuxFrameKind::Reset,
            proto,
            payload: reason.as_bytes().to_vec(),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, NetstackError> {
        if self.payload.len() > MAX_MUX_PAYLOAD {
            return Err(NetstackError::MuxPayloadTooLarge {
                len: self.payload.len(),
                max: MAX_MUX_PAYLOAD,
            });
        }
        let mut out = Vec::with_capacity(MUX_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&self.stream_id.to_be_bytes());
        out.push(self.kind as u8);
        out.push(self.proto as u8);
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, NetstackError> {
        if bytes.len() < MUX_HEADER_LEN {
            return Err(NetstackError::InvalidMuxFrame("frame shorter than header"));
        }
        let stream_id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let kind = MuxFrameKind::try_from(bytes[4])?;
        let proto = MuxProto::try_from(bytes[5])?;
        let payload_len = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;
        if payload_len > MAX_MUX_PAYLOAD {
            return Err(NetstackError::MuxPayloadTooLarge {
                len: payload_len,
                max: MAX_MUX_PAYLOAD,
            });
        }
        if bytes.len() != MUX_HEADER_LEN + payload_len {
            return Err(NetstackError::InvalidMuxFrame("payload length mismatch"));
        }
        Ok(Self {
            stream_id,
            kind,
            proto,
            payload: bytes[MUX_HEADER_LEN..].to_vec(),
        })
    }
}

/// Abstract record transport matching `core_stealthtls::StealthStream` (`send_data`/`recv_data`/`send_close`).
///
/// Keeping this trait decoupled allows `core-netstack` to build standalone while bridging directly
/// onto `core_stealthtls::StealthStream` in the unified workspace.
pub trait StealthRecordTransport: Send {
    fn send_data(&mut self, data: &[u8]) -> impl Future<Output = Result<(), NetstackError>> + Send;
    fn recv_data(&mut self) -> impl Future<Output = Result<Option<Vec<u8>>, NetstackError>> + Send;
    fn send_close(&mut self) -> impl Future<Output = Result<(), NetstackError>> + Send;
}

/// Async L4 outbound multiplexer / demux bridge trait.
pub trait OutboundMux: Send + Sync {
    fn open_stream(
        &self,
        proto: MuxProto,
        target: &str,
    ) -> impl Future<Output = Result<(u32, mpsc::Receiver<MuxFrame>), NetstackError>> + Send;
    fn send_stream_data(
        &self,
        stream_id: u32,
        proto: MuxProto,
        payload: Vec<u8>,
    ) -> impl Future<Output = Result<(), NetstackError>> + Send;
    fn close_stream(
        &self,
        stream_id: u32,
        proto: MuxProto,
    ) -> impl Future<Output = Result<(), NetstackError>> + Send;
    fn pump_once(&self) -> impl Future<Output = Result<Option<MuxFrame>, NetstackError>> + Send;
    fn shutdown(&self) -> impl Future<Output = Result<(), NetstackError>> + Send;
}

/// Multiplexes multiple logical TCP/UDP streams over a single framed `StealthRecordTransport`.
///
/// Bounded stream count and per-stream queues keep memory usage strictly capped for mobile hosts.
pub struct StealthOutboundBridge<T: StealthRecordTransport> {
    transport: Arc<Mutex<T>>,
    next_stream_id: AtomicU32,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<MuxFrame>>>>,
    max_streams: usize,
    queue_depth: usize,
}

impl<T: StealthRecordTransport> StealthOutboundBridge<T> {
    pub fn new(transport: T) -> Self {
        Self::with_limits(transport, DEFAULT_MAX_STREAMS, DEFAULT_STREAM_QUEUE_DEPTH)
    }

    pub fn with_limits(transport: T, max_streams: usize, queue_depth: usize) -> Self {
        Self {
            transport: Arc::new(Mutex::new(transport)),
            next_stream_id: AtomicU32::new(1),
            streams: Arc::new(Mutex::new(HashMap::new())),
            max_streams: max_streams.max(1),
            queue_depth: queue_depth.max(1),
        }
    }

    pub async fn active_stream_count(&self) -> usize {
        self.streams.lock().await.len()
    }

    /// Registers an externally opened stream ID (e.g. server-side demux accepting a client `Open`).
    pub async fn register_inbound_stream(
        &self,
        stream_id: u32,
    ) -> Result<mpsc::Receiver<MuxFrame>, NetstackError> {
        let mut streams = self.streams.lock().await;
        if streams.len() >= self.max_streams {
            return Err(NetstackError::MuxStreamLimitReached(self.max_streams));
        }
        let (tx, rx) = mpsc::channel(self.queue_depth);
        streams.insert(stream_id, tx);
        Ok(rx)
    }

    fn alloc_stream_id(&self) -> u32 {
        loop {
            let id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }
}

impl<T: StealthRecordTransport> OutboundMux for StealthOutboundBridge<T> {
    async fn open_stream(
        &self,
        proto: MuxProto,
        target: &str,
    ) -> Result<(u32, mpsc::Receiver<MuxFrame>), NetstackError> {
        let stream_id = self.alloc_stream_id();
        let (tx, rx) = mpsc::channel(self.queue_depth);

        {
            let mut streams = self.streams.lock().await;
            if streams.len() >= self.max_streams {
                return Err(NetstackError::MuxStreamLimitReached(self.max_streams));
            }
            streams.insert(stream_id, tx);
        }

        let frame = MuxFrame::open(stream_id, proto, target);
        let encoded = match frame.encode() {
            Ok(bytes) => bytes,
            Err(e) => {
                self.streams.lock().await.remove(&stream_id);
                return Err(e);
            }
        };

        let send_res = self.transport.lock().await.send_data(&encoded).await;
        if let Err(e) = send_res {
            self.streams.lock().await.remove(&stream_id);
            return Err(e);
        }

        Ok((stream_id, rx))
    }

    async fn send_stream_data(
        &self,
        stream_id: u32,
        proto: MuxProto,
        payload: Vec<u8>,
    ) -> Result<(), NetstackError> {
        if !self.streams.lock().await.contains_key(&stream_id) {
            return Err(NetstackError::MuxStreamClosed(stream_id));
        }
        let encoded = MuxFrame::data(stream_id, proto, payload).encode()?;
        self.transport.lock().await.send_data(&encoded).await
    }

    async fn close_stream(&self, stream_id: u32, proto: MuxProto) -> Result<(), NetstackError> {
        self.streams.lock().await.remove(&stream_id);
        let encoded = MuxFrame::close(stream_id, proto).encode()?;
        self.transport.lock().await.send_data(&encoded).await
    }

    async fn pump_once(&self) -> Result<Option<MuxFrame>, NetstackError> {
        let raw = self.transport.lock().await.recv_data().await?;
        let Some(bytes) = raw else {
            self.streams.lock().await.clear();
            return Ok(None);
        };
        let frame = MuxFrame::decode(&bytes)?;
        let tx = {
            let mut streams = self.streams.lock().await;
            match frame.kind {
                MuxFrameKind::Close | MuxFrameKind::Reset => streams.remove(&frame.stream_id),
                MuxFrameKind::Open | MuxFrameKind::Data => streams.get(&frame.stream_id).cloned(),
            }
        };
        if let Some(sender) = tx {
            let _ = sender.send(frame.clone()).await;
        }
        Ok(Some(frame))
    }

    async fn shutdown(&self) -> Result<(), NetstackError> {
        self.streams.lock().await.clear();
        self.transport.lock().await.send_close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemoryStealthTransport {
        tx: mpsc::Sender<Vec<u8>>,
        rx: mpsc::Receiver<Vec<u8>>,
    }

    impl StealthRecordTransport for MemoryStealthTransport {
        async fn send_data(&mut self, data: &[u8]) -> Result<(), NetstackError> {
            self.tx
                .send(data.to_vec())
                .await
                .map_err(|_| NetstackError::Io("peer closed".to_string()))
        }

        async fn recv_data(&mut self) -> Result<Option<Vec<u8>>, NetstackError> {
            Ok(self.rx.recv().await)
        }

        async fn send_close(&mut self) -> Result<(), NetstackError> {
            Ok(())
        }
    }

    fn memory_pair() -> (MemoryStealthTransport, MemoryStealthTransport) {
        let (a_tx, a_rx) = mpsc::channel(32);
        let (b_tx, b_rx) = mpsc::channel(32);
        (
            MemoryStealthTransport { tx: a_tx, rx: b_rx },
            MemoryStealthTransport { tx: b_tx, rx: a_rx },
        )
    }

    #[test]
    fn mux_frame_codec_round_trip_and_errors() {
        let frame = MuxFrame::data(42, MuxProto::Tcp, b"hello-mux".to_vec());
        let encoded = frame.encode().unwrap();
        let decoded = MuxFrame::decode(&encoded).unwrap();
        assert_eq!(decoded, frame);

        assert!(MuxFrame::decode(&[0, 1, 2]).is_err());
        let mut bad_proto = encoded.clone();
        bad_proto[5] = 0xff;
        assert!(MuxFrame::decode(&bad_proto).is_err());
    }

    #[tokio::test]
    async fn multiplexed_tcp_and_udp_streams_round_trip() {
        let (client_t, server_t) = memory_pair();
        let client = StealthOutboundBridge::with_limits(client_t, 4, 8);
        let server = StealthOutboundBridge::with_limits(server_t, 4, 8);

        let (tcp_id, mut tcp_rx) = client.open_stream(MuxProto::Tcp, "example.com:443").await.unwrap();
        let (udp_id, mut udp_rx) = client.open_stream(MuxProto::Udp, "1.1.1.1:53").await.unwrap();
        assert_ne!(tcp_id, udp_id);
        assert_eq!(client.active_stream_count().await, 2);

        client
            .send_stream_data(tcp_id, MuxProto::Tcp, b"GET /".to_vec())
            .await
            .unwrap();
        client
            .send_stream_data(udp_id, MuxProto::Udp, b"dns-q".to_vec())
            .await
            .unwrap();

        // Server receives both Open frames and registers them.
        let s_open_tcp = server.pump_once().await.unwrap().unwrap();
        assert_eq!(s_open_tcp.kind, MuxFrameKind::Open);
        assert_eq!(s_open_tcp.proto, MuxProto::Tcp);
        assert_eq!(s_open_tcp.payload, b"example.com:443");
        let mut s_tcp_rx = server.register_inbound_stream(s_open_tcp.stream_id).await.unwrap();

        let s_open_udp = server.pump_once().await.unwrap().unwrap();
        assert_eq!(s_open_udp.kind, MuxFrameKind::Open);
        assert_eq!(s_open_udp.proto, MuxProto::Udp);
        let mut s_udp_rx = server.register_inbound_stream(s_open_udp.stream_id).await.unwrap();

        // Server pumps Data frames into their respective logical streams.
        server.pump_once().await.unwrap().unwrap();
        server.pump_once().await.unwrap().unwrap();
        assert_eq!(s_tcp_rx.recv().await.unwrap().payload, b"GET /");
        assert_eq!(s_udp_rx.recv().await.unwrap().payload, b"dns-q");

        // Server responds on both logical streams and closes TCP.
        server
            .send_stream_data(tcp_id, MuxProto::Tcp, b"200 OK".to_vec())
            .await
            .unwrap();
        server
            .send_stream_data(udp_id, MuxProto::Udp, b"dns-a".to_vec())
            .await
            .unwrap();
        server.close_stream(tcp_id, MuxProto::Tcp).await.unwrap();

        client.pump_once().await.unwrap().unwrap();
        client.pump_once().await.unwrap().unwrap();
        client.pump_once().await.unwrap().unwrap();

        assert_eq!(tcp_rx.recv().await.unwrap().payload, b"200 OK");
        assert_eq!(tcp_rx.recv().await.unwrap().kind, MuxFrameKind::Close);
        assert_eq!(udp_rx.recv().await.unwrap().payload, b"dns-a");
        assert_eq!(client.active_stream_count().await, 1);

        client.shutdown().await.unwrap();
        assert_eq!(client.active_stream_count().await, 0);
    }

    #[tokio::test]
    async fn enforces_max_stream_limit() {
        let (client_t, _server_t) = memory_pair();
        let client = StealthOutboundBridge::with_limits(client_t, 1, 4);
        client.open_stream(MuxProto::Tcp, "a.example:443").await.unwrap();
        let err = client.open_stream(MuxProto::Tcp, "b.example:443").await.unwrap_err();
        assert_eq!(err, NetstackError::MuxStreamLimitReached(1));
    }
}
