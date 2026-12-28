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

/// Abstract inbound record reader matching `core_stealthtls::StealthReader` from `into_split()`.
pub trait StealthRecordReader: Send {
    fn recv_data(&mut self) -> impl Future<Output = Result<Option<Vec<u8>>, NetstackError>> + Send;
}

/// Abstract outbound record writer matching `core_stealthtls::StealthWriter` from `into_split()`.
pub trait StealthRecordWriter: Send {
    fn send_data(&mut self, data: &[u8]) -> impl Future<Output = Result<(), NetstackError>> + Send;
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

/// Full-duplex multiplexer bridging logical TCP/UDP streams over split `StealthRecordReader`
/// and `StealthRecordWriter` halves.
///
/// Inbound reads and outbound writes use completely separate mutexes so a blocked `recv_data`
/// can never deadlock or stall concurrent writes. Slow streams whose bounded queues fill up
/// are reset individually (`try_send` + `MuxFrameKind::Reset`) instead of blocking siblings.
pub struct StealthOutboundBridge<R: StealthRecordReader, W: StealthRecordWriter> {
    reader: Arc<Mutex<R>>,
    writer: Arc<Mutex<W>>,
    next_stream_id: AtomicU32,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<MuxFrame>>>>,
    max_streams: usize,
    queue_depth: usize,
}

impl<R: StealthRecordReader, W: StealthRecordWriter> StealthOutboundBridge<R, W> {
    pub fn new(reader: R, writer: W) -> Self {
        Self::with_limits(
            reader,
            writer,
            DEFAULT_MAX_STREAMS,
            DEFAULT_STREAM_QUEUE_DEPTH,
        )
    }

    pub fn with_limits(reader: R, writer: W, max_streams: usize, queue_depth: usize) -> Self {
        Self {
            reader: Arc::new(Mutex::new(reader)),
            writer: Arc::new(Mutex::new(writer)),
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

impl<R: StealthRecordReader, W: StealthRecordWriter> OutboundMux
    for StealthOutboundBridge<R, W>
{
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

        let send_res = self.writer.lock().await.send_data(&encoded).await;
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
        self.writer.lock().await.send_data(&encoded).await
    }

    async fn close_stream(&self, stream_id: u32, proto: MuxProto) -> Result<(), NetstackError> {
        self.streams.lock().await.remove(&stream_id);
        let encoded = MuxFrame::close(stream_id, proto).encode()?;
        self.writer.lock().await.send_data(&encoded).await
    }

    async fn pump_once(&self) -> Result<Option<MuxFrame>, NetstackError> {
        // Hold only the reader lock while waiting for inbound bytes.
        let raw = {
            let mut reader = self.reader.lock().await;
            reader.recv_data().await?
        };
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
            match sender.try_send(frame.clone()) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Isolate slow stream: evict and send Reset without stalling sibling streams.
                    self.streams.lock().await.remove(&frame.stream_id);
                    let reset = MuxFrame::reset(
                        frame.stream_id,
                        frame.proto,
                        "stream receive queue full",
                    );
                    if let Ok(encoded) = reset.encode() {
                        let _ = self.writer.lock().await.send_data(&encoded).await;
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.streams.lock().await.remove(&frame.stream_id);
                }
            }
        }
        Ok(Some(frame))
    }

    async fn shutdown(&self) -> Result<(), NetstackError> {
        self.streams.lock().await.clear();
        self.writer.lock().await.send_close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct MemoryReader {
        rx: mpsc::Receiver<Vec<u8>>,
    }

    struct MemoryWriter {
        tx: mpsc::Sender<Vec<u8>>,
    }

    impl StealthRecordReader for MemoryReader {
        async fn recv_data(&mut self) -> Result<Option<Vec<u8>>, NetstackError> {
            Ok(self.rx.recv().await)
        }
    }

    impl StealthRecordWriter for MemoryWriter {
        async fn send_data(&mut self, data: &[u8]) -> Result<(), NetstackError> {
            self.tx
                .send(data.to_vec())
                .await
                .map_err(|_| NetstackError::Io("peer closed".to_string()))
        }

        async fn send_close(&mut self) -> Result<(), NetstackError> {
            Ok(())
        }
    }

    fn memory_pair() -> ((MemoryReader, MemoryWriter), (MemoryReader, MemoryWriter)) {
        let (a_tx, a_rx) = mpsc::channel(128);
        let (b_tx, b_rx) = mpsc::channel(128);
        (
            (MemoryReader { rx: b_rx }, MemoryWriter { tx: a_tx }),
            (MemoryReader { rx: a_rx }, MemoryWriter { tx: b_tx }),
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
        let ((c_r, c_w), (s_r, s_w)) = memory_pair();
        let client = StealthOutboundBridge::with_limits(c_r, c_w, 4, 8);
        let server = StealthOutboundBridge::with_limits(s_r, s_w, 4, 8);

        let (tcp_id, mut tcp_rx) = client
            .open_stream(MuxProto::Tcp, "example.com:443")
            .await
            .unwrap();
        let (udp_id, mut udp_rx) = client
            .open_stream(MuxProto::Udp, "1.1.1.1:53")
            .await
            .unwrap();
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

        let s_open_tcp = server.pump_once().await.unwrap().unwrap();
        assert_eq!(s_open_tcp.kind, MuxFrameKind::Open);
        assert_eq!(s_open_tcp.proto, MuxProto::Tcp);
        assert_eq!(s_open_tcp.payload, b"example.com:443");
        let mut s_tcp_rx = server
            .register_inbound_stream(s_open_tcp.stream_id)
            .await
            .unwrap();

        let s_open_udp = server.pump_once().await.unwrap().unwrap();
        assert_eq!(s_open_udp.kind, MuxFrameKind::Open);
        assert_eq!(s_open_udp.proto, MuxProto::Udp);
        let mut s_udp_rx = server
            .register_inbound_stream(s_open_udp.stream_id)
            .await
            .unwrap();

        server.pump_once().await.unwrap().unwrap();
        server.pump_once().await.unwrap().unwrap();
        assert_eq!(s_tcp_rx.recv().await.unwrap().payload, b"GET /");
        assert_eq!(s_udp_rx.recv().await.unwrap().payload, b"dns-q");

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
        let ((c_r, c_w), _server) = memory_pair();
        let client = StealthOutboundBridge::with_limits(c_r, c_w, 1, 4);
        client
            .open_stream(MuxProto::Tcp, "a.example:443")
            .await
            .unwrap();
        let err = client
            .open_stream(MuxProto::Tcp, "b.example:443")
            .await
            .unwrap_err();
        assert_eq!(err, NetstackError::MuxStreamLimitReached(1));
    }

    #[tokio::test]
    async fn concurrent_full_duplex_does_not_deadlock() {
        let ((c_r, c_w), (s_r, s_w)) = memory_pair();
        let client = Arc::new(StealthOutboundBridge::with_limits(c_r, c_w, 16, 64));
        let server = Arc::new(StealthOutboundBridge::with_limits(s_r, s_w, 16, 64));

        let (stream_id, mut c_rx) = client
            .open_stream(MuxProto::Tcp, "duplex.local:443")
            .await
            .unwrap();
        let _s_open = server.pump_once().await.unwrap().unwrap();
        let mut s_rx = server.register_inbound_stream(stream_id).await.unwrap();

        // Start a blocked reader pump on the client while concurrently writing from client.
        let c_pump_bridge = Arc::clone(&client);
        let c_pump = tokio::spawn(async move {
            for _ in 0..32 {
                c_pump_bridge.pump_once().await.unwrap().unwrap();
            }
        });

        let s_pump_bridge = Arc::clone(&server);
        let s_pump = tokio::spawn(async move {
            for _ in 0..32 {
                s_pump_bridge.pump_once().await.unwrap().unwrap();
            }
        });

        let c_send_bridge = Arc::clone(&client);
        let c_send = tokio::spawn(async move {
            for i in 0u32..32 {
                c_send_bridge
                    .send_stream_data(stream_id, MuxProto::Tcp, i.to_be_bytes().to_vec())
                    .await
                    .unwrap();
            }
        });

        let s_send_bridge = Arc::clone(&server);
        let s_send = tokio::spawn(async move {
            for i in 0u32..32 {
                s_send_bridge
                    .send_stream_data(stream_id, MuxProto::Tcp, (i + 1000).to_be_bytes().to_vec())
                    .await
                    .unwrap();
            }
        });

        tokio::time::timeout(Duration::from_secs(3), async {
            c_send.await.unwrap();
            s_send.await.unwrap();
            c_pump.await.unwrap();
            s_pump.await.unwrap();
        })
        .await
        .expect("full-duplex mux must not deadlock");

        for i in 0u32..32 {
            assert_eq!(s_rx.recv().await.unwrap().payload, i.to_be_bytes());
            assert_eq!(c_rx.recv().await.unwrap().payload, (i + 1000).to_be_bytes());
        }
    }

    #[tokio::test]
    async fn slow_stream_is_isolated_with_reset_without_blocking_sibling() {
        let ((c_r, c_w), (s_r, s_w)) = memory_pair();
        // Queue depth of 2 so the slow stream overflows immediately on its 3rd frame.
        let client = StealthOutboundBridge::with_limits(c_r, c_w, 8, 2);
        let server = StealthOutboundBridge::with_limits(s_r, s_w, 8, 2);

        let (slow_id, _slow_rx) = client
            .open_stream(MuxProto::Tcp, "slow.local:443")
            .await
            .unwrap();
        let (fast_id, mut fast_rx) = client
            .open_stream(MuxProto::Tcp, "fast.local:443")
            .await
            .unwrap();

        let _ = server.pump_once().await.unwrap().unwrap();
        let _ = server.pump_once().await.unwrap().unwrap();
        let _s_slow_rx = server.register_inbound_stream(slow_id).await.unwrap();
        let _s_fast_rx = server.register_inbound_stream(fast_id).await.unwrap();

        // Overflow slow stream (3 frames into queue_depth=2) then send healthy sibling frame.
        for i in 0..3 {
            server
                .send_stream_data(slow_id, MuxProto::Tcp, vec![i])
                .await
                .unwrap();
        }
        server
            .send_stream_data(fast_id, MuxProto::Tcp, b"healthy".to_vec())
            .await
            .unwrap();

        // Pump all 4 frames without blocking; slow stream gets evicted and Reset is emitted.
        tokio::time::timeout(Duration::from_secs(2), async {
            for _ in 0..4 {
                client.pump_once().await.unwrap().unwrap();
            }
        })
        .await
        .expect("slow stream must not stall reader pump");

        let fast_frame = fast_rx.recv().await.unwrap();
        assert_eq!(fast_frame.stream_id, fast_id);
        assert_eq!(fast_frame.payload, b"healthy");
        assert_eq!(client.active_stream_count().await, 1);

        // Server receives the Reset frame for the slow stream.
        let reset_frame = server.pump_once().await.unwrap().unwrap();
        assert_eq!(reset_frame.stream_id, slow_id);
        assert_eq!(reset_frame.kind, MuxFrameKind::Reset);
        assert_eq!(server.active_stream_count().await, 1);
    }
}
