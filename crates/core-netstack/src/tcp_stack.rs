use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint};

use crate::packet::{inspect_ip, L4Protocol};
use crate::NetstackError;

const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_ACK: u8 = 0x10;

/// Configuration for the bounded user-space L3->L4 `smoltcp` stack.
#[derive(Debug, Clone)]
pub struct UserNetstackConfig {
    pub mtu: usize,
    pub max_queue_packets: usize,
    pub tcp_buffer_bytes: usize,
    pub udp_buffer_bytes: usize,
    pub max_tcp_sockets: usize,
    pub max_udp_sockets: usize,
}

impl Default for UserNetstackConfig {
    fn default() -> Self {
        Self {
            mtu: 1500,
            max_queue_packets: 128,
            tcp_buffer_bytes: 16 * 1024,
            udp_buffer_bytes: 4 * 1024,
            max_tcp_sockets: 32,
            max_udp_sockets: 16,
        }
    }
}

/// Terminated L4 event emitted by [`UserNetstack::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L4Event {
    TcpSyn {
        local: SocketAddr,
        remote: SocketAddr,
    },
    TcpData {
        local: SocketAddr,
        remote: SocketAddr,
        data: Vec<u8>,
    },
    TcpClosed {
        local: SocketAddr,
        remote: SocketAddr,
    },
    UdpDatagram {
        local: SocketAddr,
        remote: SocketAddr,
        data: Vec<u8>,
    },
}

struct BoundedIpDevice {
    mtu: usize,
    max_queue_packets: usize,
    in_queue: VecDeque<Vec<u8>>,
    out_queue: VecDeque<Vec<u8>>,
}

impl BoundedIpDevice {
    fn new(mtu: usize, max_queue_packets: usize) -> Self {
        Self {
            mtu: mtu.max(576),
            max_queue_packets: max_queue_packets.max(4),
            in_queue: VecDeque::new(),
            out_queue: VecDeque::new(),
        }
    }

    fn push_inbound(&mut self, packet: Vec<u8>) -> Result<(), NetstackError> {
        if self.in_queue.len() >= self.max_queue_packets {
            return Err(NetstackError::QueueFull(self.max_queue_packets));
        }
        self.in_queue.push_back(packet);
        Ok(())
    }

    fn pop_outbound(&mut self) -> Option<Vec<u8>> {
        self.out_queue.pop_front()
    }
}

struct BoundedRxToken {
    packet: Vec<u8>,
}

impl phy::RxToken for BoundedRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.packet)
    }
}

struct BoundedTxToken<'a> {
    out_queue: &'a mut VecDeque<Vec<u8>>,
    max_queue_packets: usize,
}

impl<'a> phy::TxToken for BoundedTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        if self.out_queue.len() < self.max_queue_packets {
            self.out_queue.push_back(buf);
        }
        result
    }
}

impl Device for BoundedIpDevice {
    type RxToken<'a> = BoundedRxToken;
    type TxToken<'a> = BoundedTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.in_queue.pop_front()?;
        let rx = BoundedRxToken { packet };
        let tx = BoundedTxToken {
            out_queue: &mut self.out_queue,
            max_queue_packets: self.max_queue_packets,
        };
        Some((rx, tx))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        if self.out_queue.len() >= self.max_queue_packets {
            return None;
        }
        Some(BoundedTxToken {
            out_queue: &mut self.out_queue,
            max_queue_packets: self.max_queue_packets,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct TrackedTcpSocket {
    handle: SocketHandle,
    local: SocketAddr,
    remote: SocketAddr,
}

struct TrackedUdpSocket {
    handle: SocketHandle,
    port: u16,
}

fn to_smoltcp_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => {
            IpAddress::v4(v4.octets()[0], v4.octets()[1], v4.octets()[2], v4.octets()[3])
        }
        IpAddr::V6(v6) => IpAddress::Ipv6(v6.into()),
    }
}

fn from_smoltcp_endpoint(ep: IpEndpoint) -> SocketAddr {
    let ip = match ep.addr {
        IpAddress::Ipv4(v4) => IpAddr::V4(Ipv4Addr::from(v4.0)),
        IpAddress::Ipv6(v6) => IpAddr::V6(v6.into()),
    };
    SocketAddr::new(ip, ep.port)
}

/// Bounded user-space L3->L4 TCP/IP stack backed by `smoltcp` (`Medium::Ip`).
///
/// Terminates raw IPv4/IPv6 packets from a TUN device without root privileges and produces
/// structured [`L4Event`] items suitable for forwarding over [`crate::StealthOutboundBridge`].
pub struct UserNetstack {
    config: UserNetstackConfig,
    device: BoundedIpDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp_sockets: Vec<TrackedTcpSocket>,
    udp_sockets: Vec<TrackedUdpSocket>,
    pending_events: VecDeque<L4Event>,
}

impl UserNetstack {
    pub fn new(config: UserNetstackConfig) -> Self {
        let mut device = BoundedIpDevice::new(config.mtu, config.max_queue_packets);
        let iface_cfg = Config::new(HardwareAddress::Ip);
        let mut iface = Interface::new(iface_cfg, &mut device, Instant::from_millis(0));
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 15));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(smoltcp::wire::Ipv4Address::new(198, 18, 0, 1));

        Self {
            config,
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            tcp_sockets: Vec::new(),
            udp_sockets: Vec::new(),
            pending_events: VecDeque::new(),
        }
    }

    pub fn with_default_config() -> Self {
        Self::new(UserNetstackConfig::default())
    }

    /// Feeds a raw L3 IP packet into the bounded inbound queue.
    ///
    /// Automatically provisions bounded listening sockets for new TCP SYN packets and
    /// destination UDP ports before `poll()` processes the packet.
    pub fn push_inbound_packet(&mut self, packet: Vec<u8>) -> Result<(), NetstackError> {
        let info = inspect_ip(&packet)?;
        if let (Some(src_port), Some(dst_port)) = (info.src_port, info.dst_port) {
            let remote = SocketAddr::new(info.src_ip, src_port);
            let local = SocketAddr::new(info.dst_ip, dst_port);
            match info.protocol {
                L4Protocol::Tcp => {
                    if let Some(flags) = info.tcp_flags {
                        if (flags & TCP_FLAG_SYN) != 0 && (flags & TCP_FLAG_ACK) == 0 {
                            self.ensure_tcp_listener(local, remote);
                        }
                    }
                }
                L4Protocol::Udp => {
                    self.ensure_udp_socket(dst_port);
                }
                L4Protocol::Icmp | L4Protocol::Icmpv6 | L4Protocol::Other(_) => {}
            }
        }
        self.device.push_inbound(packet)
    }

    /// Advances `smoltcp` state machines at `now_ms` and returns any terminated L4 events.
    pub fn poll(&mut self, now_ms: i64) -> Vec<L4Event> {
        let now = Instant::from_millis(now_ms);
        self.iface.poll(now, &mut self.device, &mut self.sockets);

        let mut events: Vec<L4Event> = self.pending_events.drain(..).collect();

        // Drain TCP sockets.
        let mut closed_indices = Vec::new();
        let mut scratch = [0u8; 2048];
        for (idx, tracked) in self.tcp_sockets.iter().enumerate() {
            let sock = self.sockets.get_mut::<tcp::Socket>(tracked.handle);
            while sock.can_recv() {
                match sock.recv_slice(&mut scratch) {
                    Ok(n) if n > 0 => {
                        events.push(L4Event::TcpData {
                            local: tracked.local,
                            remote: tracked.remote,
                            data: scratch[..n].to_vec(),
                        });
                    }
                    _ => break,
                }
            }
            if !sock.is_active() && !sock.is_listening() && sock.state() == tcp::State::Closed {
                events.push(L4Event::TcpClosed {
                    local: tracked.local,
                    remote: tracked.remote,
                });
                closed_indices.push(idx);
            }
        }
        for idx in closed_indices.into_iter().rev() {
            let removed = self.tcp_sockets.remove(idx);
            self.sockets.remove(removed.handle);
        }

        // Drain UDP sockets.
        for tracked in &self.udp_sockets {
            let sock = self.sockets.get_mut::<udp::Socket>(tracked.handle);
            while let Ok((payload, meta)) = sock.recv() {
                let remote = from_smoltcp_endpoint(meta.endpoint);
                let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), tracked.port);
                events.push(L4Event::UdpDatagram {
                    local,
                    remote,
                    data: payload.to_vec(),
                });
            }
        }

        events
    }

    /// Pops the next generated outbound L3 packet (e.g. SYN-ACK, ACK, FIN, payload segments).
    pub fn pop_outbound_packet(&mut self) -> Option<Vec<u8>> {
        self.device.pop_outbound()
    }

    /// Drains all currently queued outbound L3 packets.
    pub fn drain_outbound_packets(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(pkt) = self.device.pop_outbound() {
            out.push(pkt);
        }
        out
    }

    pub fn active_tcp_sockets(&self) -> usize {
        self.tcp_sockets.len()
    }

    pub fn active_udp_sockets(&self) -> usize {
        self.udp_sockets.len()
    }

    fn ensure_tcp_listener(&mut self, local: SocketAddr, remote: SocketAddr) {
        let exists = self
            .tcp_sockets
            .iter()
            .any(|s| s.local == local && s.remote == remote);
        if exists || self.tcp_sockets.len() >= self.config.max_tcp_sockets {
            return;
        }

        let rx_buf = tcp::SocketBuffer::new(vec![0u8; self.config.tcp_buffer_bytes]);
        let tx_buf = tcp::SocketBuffer::new(vec![0u8; self.config.tcp_buffer_bytes]);
        let mut socket = tcp::Socket::new(rx_buf, tx_buf);
        let listen_ep = IpListenEndpoint {
            addr: Some(to_smoltcp_ip(local.ip())),
            port: local.port(),
        };
        if socket.listen(listen_ep).is_ok() {
            let handle = self.sockets.add(socket);
            self.tcp_sockets.push(TrackedTcpSocket {
                handle,
                local,
                remote,
            });
            self.pending_events.push_back(L4Event::TcpSyn { local, remote });
        }
    }

    fn ensure_udp_socket(&mut self, port: u16) {
        if self.udp_sockets.iter().any(|s| s.port == port)
            || self.udp_sockets.len() >= self.config.max_udp_sockets
        {
            return;
        }
        let rx_buf = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; 8],
            vec![0u8; self.config.udp_buffer_bytes],
        );
        let tx_buf = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; 8],
            vec![0u8; self.config.udp_buffer_bytes],
        );
        let mut socket = udp::Socket::new(rx_buf, tx_buf);
        if socket.bind(port).is_ok() {
            let handle = self.sockets.add(socket);
            self.udp_sockets.push(TrackedUdpSocket { handle, port });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::{
        IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
    };

    fn build_ipv4_tcp_syn(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
    ) -> Vec<u8> {
        let tcp_repr = TcpRepr {
            src_port,
            dst_port,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(1000),
            ack_number: None,
            window_len: 65535,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            payload: &[],
        };
        let ip_repr = Ipv4Repr {
            src_addr: Ipv4Address::from_bytes(&src_ip.octets()),
            dst_addr: Ipv4Address::from_bytes(&dst_ip.octets()),
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
        let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
        ip_repr.emit(&mut ip_pkt, &smoltcp::phy::ChecksumCapabilities::default());
        let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
        tcp_repr.emit(
            &mut tcp_pkt,
            &ip_repr.src_addr.into(),
            &ip_repr.dst_addr.into(),
            &smoltcp::phy::ChecksumCapabilities::default(),
        );
        buf
    }

    #[test]
    fn terminates_raw_ipv4_tcp_syn_and_emits_syn_ack() {
        let mut stack = UserNetstack::with_default_config();
        let src_ip = Ipv4Addr::new(100, 64, 0, 10);
        let dst_ip = Ipv4Addr::new(198, 18, 0, 42);
        let syn_pkt = build_ipv4_tcp_syn(src_ip, dst_ip, 51234, 443);

        stack.push_inbound_packet(syn_pkt).unwrap();
        let events = stack.poll(10);
        assert_eq!(
            events,
            vec![L4Event::TcpSyn {
                local: SocketAddr::new(IpAddr::V4(dst_ip), 443),
                remote: SocketAddr::new(IpAddr::V4(src_ip), 51234),
            }]
        );

        let outbound = stack.drain_outbound_packets();
        assert_eq!(outbound.len(), 1, "expected exactly one SYN-ACK reply");

        let info = inspect_ip(&outbound[0]).unwrap();
        assert_eq!(info.version, 4);
        assert_eq!(info.protocol, L4Protocol::Tcp);
        assert_eq!(info.src_ip, IpAddr::V4(dst_ip));
        assert_eq!(info.dst_ip, IpAddr::V4(src_ip));
        assert_eq!(info.src_port, Some(443));
        assert_eq!(info.dst_port, Some(51234));
        let flags = info.tcp_flags.unwrap();
        assert_eq!(flags & (TCP_FLAG_SYN | TCP_FLAG_ACK), TCP_FLAG_SYN | TCP_FLAG_ACK);
    }

    #[test]
    fn bounded_inbound_queue_rejects_overflow() {
        let cfg = UserNetstackConfig {
            max_queue_packets: 4,
            ..Default::default()
        };
        let mut stack = UserNetstack::new(cfg);
        let syn = build_ipv4_tcp_syn(
            Ipv4Addr::new(100, 64, 0, 10),
            Ipv4Addr::new(198, 18, 0, 42),
            50000,
            443,
        );
        for _ in 0..4 {
            stack.push_inbound_packet(syn.clone()).unwrap();
        }
        assert_eq!(
            stack.push_inbound_packet(syn).unwrap_err(),
            NetstackError::QueueFull(4)
        );
    }
}
