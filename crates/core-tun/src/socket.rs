use std::net::SocketAddr;

use socket2::{Domain, Protocol, Socket, Type};

use crate::TunError;

/// Creates a non-blocking Tokio UDP socket bound to `bind_addr`, applying `SO_REUSEADDR` and
/// (on Linux) `SO_MARK` so encrypted overlay packets bypass TPROXY/REDIRECT loops.
///
/// On Windows and macOS, `so_mark` is logged at debug level and treated as a safe no-op.
pub fn create_marked_udp_socket(
    bind_addr: SocketAddr,
    so_mark: Option<u32>,
) -> Result<tokio::net::UdpSocket, TunError> {
    let domain = Domain::for_address(bind_addr);
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| TunError::Io(format!("failed to create UDP socket: {e}")))?;

    socket
        .set_reuse_address(true)
        .map_err(|e| TunError::Io(format!("failed to set SO_REUSEADDR on UDP socket: {e}")))?;

    apply_so_mark(&socket, so_mark, "UDP")?;

    socket
        .set_nonblocking(true)
        .map_err(|e| TunError::Io(format!("failed to set UDP socket non-blocking: {e}")))?;

    socket
        .bind(&bind_addr.into())
        .map_err(|e| TunError::Io(format!("failed to bind UDP socket to {bind_addr}: {e}")))?;

    let std_socket: std::net::UdpSocket = socket.into();
    tokio::net::UdpSocket::from_std(std_socket)
        .map_err(|e| TunError::Io(format!("failed to register UDP socket with Tokio: {e}")))
}

/// Creates an unbound, non-blocking Tokio TCP socket for IPv4 or IPv6, applying `SO_REUSEADDR` and
/// (on Linux) `SO_MARK` so encrypted overlay packets bypass TPROXY/REDIRECT loops.
///
/// On Windows and macOS, `so_mark` is logged at debug level and treated as a safe no-op.
pub fn create_marked_tcp_socket(
    so_mark: Option<u32>,
    ipv6: bool,
) -> Result<tokio::net::TcpSocket, TunError> {
    let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| TunError::Io(format!("failed to create TCP socket: {e}")))?;

    socket
        .set_reuse_address(true)
        .map_err(|e| TunError::Io(format!("failed to set SO_REUSEADDR on TCP socket: {e}")))?;

    apply_so_mark(&socket, so_mark, "TCP")?;

    socket
        .set_nonblocking(true)
        .map_err(|e| TunError::Io(format!("failed to set TCP socket non-blocking: {e}")))?;

    let std_stream: std::net::TcpStream = socket.into();
    Ok(tokio::net::TcpSocket::from_std_stream(std_stream))
}

fn apply_so_mark(socket: &Socket, so_mark: Option<u32>, proto: &str) -> Result<(), TunError> {
    let Some(mark) = so_mark else {
        return Ok(());
    };

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;

        let fd = socket.as_raw_fd();
        let ret = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const u32).cast::<libc::c_void>(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if ret != 0 {
            let e = std::io::Error::last_os_error();
            return Err(TunError::Io(format!(
                "failed to set SO_MARK {mark:#x} on {proto} socket (requires CAP_NET_ADMIN): {e}"
            )));
        }
        tracing::debug!(proto, mark = format!("{mark:#x}"), "applied SO_MARK");
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        tracing::debug!(
            proto,
            mark = format!("{mark:#x}"),
            "SO_MARK is not supported on this platform; continuing as no-op"
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_SO_MARK;

    #[cfg(target_os = "linux")]
    fn assert_unprivileged_so_mark_err(err: TunError) {
        match err {
            TunError::Io(ref msg)
                if msg.contains("Operation not permitted") || msg.contains("CAP_NET_ADMIN") =>
            {
                assert!(
                    msg.contains("SO_MARK"),
                    "expected SO_MARK context in error: {msg}"
                );
            }
            other => panic!("unexpected SO_MARK error on Linux: {other:?}"),
        }
    }

    async fn assert_udp_roundtrip(a: tokio::net::UdpSocket, b: tokio::net::UdpSocket) {
        let b_addr = b.local_addr().unwrap();
        let payload = b"veilmesh-so-mark-probe";
        let sent = a.send_to(payload, b_addr).await.unwrap();
        assert_eq!(sent, payload.len());

        let mut buf = [0u8; 128];
        let (n, from) = b.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], payload);
        assert_eq!(from, a.local_addr().unwrap());
    }

    #[tokio::test]
    async fn udp_loopback_roundtrip_with_and_without_so_mark() {
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();

        // Unmarked (None) UDP loopback must always succeed strictly on every platform.
        let a_plain = create_marked_udp_socket(bind_addr, None).unwrap();
        let b_plain = create_marked_udp_socket(bind_addr, None).unwrap();
        assert_udp_roundtrip(a_plain, b_plain).await;

        // Marked (Some(DEFAULT_SO_MARK)) UDP loopback:
        // - Windows/macOS and privileged Linux (CAP_NET_ADMIN): assert Ok & full roundtrip.
        // - Unprivileged Linux containers (e.g. GitHub Actions ubuntu-latest): assert honest EPERM error.
        #[cfg(target_os = "linux")]
        {
            match create_marked_udp_socket(bind_addr, Some(DEFAULT_SO_MARK)) {
                Ok(a_marked) => {
                    let b_marked =
                        create_marked_udp_socket(bind_addr, Some(DEFAULT_SO_MARK)).unwrap();
                    assert_udp_roundtrip(a_marked, b_marked).await;
                }
                Err(err) => assert_unprivileged_so_mark_err(err),
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            let a_marked = create_marked_udp_socket(bind_addr, Some(DEFAULT_SO_MARK)).unwrap();
            let b_marked = create_marked_udp_socket(bind_addr, Some(DEFAULT_SO_MARK)).unwrap();
            assert_udp_roundtrip(a_marked, b_marked).await;
        }
    }

    #[tokio::test]
    async fn tcp_marked_socket_creation_and_loopback() {
        // Unmarked (None) TCP loopback must always succeed strictly on every platform.
        let plain_listener_sock = create_marked_tcp_socket(None, false).unwrap();
        plain_listener_sock
            .bind("127.0.0.1:0".parse().unwrap())
            .unwrap();
        let plain_listener = plain_listener_sock.listen(8).unwrap();
        let plain_addr = plain_listener.local_addr().unwrap();

        let plain_client_sock = create_marked_tcp_socket(None, false).unwrap();
        let (plain_client_res, plain_accept_res) =
            tokio::join!(plain_client_sock.connect(plain_addr), plain_listener.accept());
        assert!(plain_client_res.is_ok());
        assert!(plain_accept_res.is_ok());

        // Marked (Some(DEFAULT_SO_MARK)) TCP loopback + IPv6 socket creation:
        #[cfg(target_os = "linux")]
        {
            match create_marked_tcp_socket(Some(DEFAULT_SO_MARK), false) {
                Ok(listener_sock) => {
                    listener_sock
                        .bind("127.0.0.1:0".parse().unwrap())
                        .unwrap();
                    let listener = listener_sock.listen(8).unwrap();
                    let addr = listener.local_addr().unwrap();

                    let client_sock = create_marked_tcp_socket(None, false).unwrap();
                    let (client_res, accept_res) =
                        tokio::join!(client_sock.connect(addr), listener.accept());
                    assert!(client_res.is_ok());
                    assert!(accept_res.is_ok());

                    // Verify IPv6 TCP socket creation works as well.
                    let v6_sock = create_marked_tcp_socket(Some(DEFAULT_SO_MARK), true).unwrap();
                    drop(v6_sock);
                }
                Err(err) => {
                    assert_unprivileged_so_mark_err(err);
                    if let Err(v6_err) = create_marked_tcp_socket(Some(DEFAULT_SO_MARK), true) {
                        assert_unprivileged_so_mark_err(v6_err);
                    }
                }
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            let listener_sock = create_marked_tcp_socket(Some(DEFAULT_SO_MARK), false).unwrap();
            listener_sock
                .bind("127.0.0.1:0".parse().unwrap())
                .unwrap();
            let listener = listener_sock.listen(8).unwrap();
            let addr = listener.local_addr().unwrap();

            let client_sock = create_marked_tcp_socket(None, false).unwrap();
            let (client_res, accept_res) =
                tokio::join!(client_sock.connect(addr), listener.accept());
            assert!(client_res.is_ok());
            assert!(accept_res.is_ok());

            // Verify IPv6 TCP socket creation works as well.
            let v6_sock = create_marked_tcp_socket(Some(DEFAULT_SO_MARK), true).unwrap();
            drop(v6_sock);
        }
    }
}
