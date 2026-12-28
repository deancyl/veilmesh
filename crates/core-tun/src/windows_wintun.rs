use std::net::{IpAddr, Ipv4Addr};

use crate::TunConfig;

/// Builds safe, argument-array `netsh` commands to configure a Wintun adapter's IPv4/IPv6
/// addresses, MTU, and host bypass routes (anti-loop). Never invokes a shell.
pub fn configure_windows_adapter_plan(
    config: &TunConfig,
    bypass_ips: &[IpAddr],
) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    let name = config.name.as_str();

    if let Some(ipv4) = config.ipv4 {
        let mask = ipv4_prefix_to_mask(config.ipv4_prefix);
        cmds.push(vec![
            "netsh".into(),
            "interface".into(),
            "ipv4".into(),
            "set".into(),
            "address".into(),
            format!("name={name}"),
            "source=static".into(),
            format!("address={ipv4}"),
            format!("mask={mask}"),
            "store=active".into(),
        ]);
        cmds.push(vec![
            "netsh".into(),
            "interface".into(),
            "ipv4".into(),
            "set".into(),
            "subinterface".into(),
            name.into(),
            format!("mtu={}", config.mtu),
            "store=active".into(),
        ]);
    }

    if let Some(ipv6) = config.ipv6 {
        cmds.push(vec![
            "netsh".into(),
            "interface".into(),
            "ipv6".into(),
            "set".into(),
            "address".into(),
            format!("interface={name}"),
            format!("address={ipv6}/{}", config.ipv6_prefix),
            "store=active".into(),
        ]);
        cmds.push(vec![
            "netsh".into(),
            "interface".into(),
            "ipv6".into(),
            "set".into(),
            "subinterface".into(),
            name.into(),
            format!("mtu={}", config.mtu),
            "store=active".into(),
        ]);
    }

    for ip in bypass_ips {
        match ip {
            IpAddr::V4(v4) => cmds.push(vec![
                "netsh".into(),
                "interface".into(),
                "ipv4".into(),
                "add".into(),
                "route".into(),
                format!("{v4}/32"),
                name.into(),
                "metric=1".into(),
                "store=active".into(),
            ]),
            IpAddr::V6(v6) => cmds.push(vec![
                "netsh".into(),
                "interface".into(),
                "ipv6".into(),
                "add".into(),
                "route".into(),
                format!("{v6}/128"),
                name.into(),
                "metric=1".into(),
                "store=active".into(),
            ]),
        }
    }

    cmds
}

fn ipv4_prefix_to_mask(prefix: u8) -> Ipv4Addr {
    let shift = prefix.min(32);
    let bits = if shift == 0 {
        0u32
    } else {
        u32::MAX << (32 - shift)
    };
    Ipv4Addr::from(bits)
}

#[cfg(target_os = "windows")]
mod imp {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use libloading::Library;

    use crate::{TunConfig, TunDevice, TunError};

    type WintunAdapterHandle = *mut c_void;
    type WintunSessionHandle = *mut c_void;
    type WintunLoggerCallback =
        Option<unsafe extern "system" fn(level: u32, timestamp: u64, message: *const u16)>;

    type FnCreateAdapter = unsafe extern "system" fn(
        name: *const u16,
        tunnel_type: *const u16,
        requested_guid: *const [u8; 16],
    ) -> WintunAdapterHandle;
    type FnCloseAdapter = unsafe extern "system" fn(adapter: WintunAdapterHandle);
    type FnStartSession =
        unsafe extern "system" fn(adapter: WintunAdapterHandle, capacity: u32) -> WintunSessionHandle;
    type FnEndSession = unsafe extern "system" fn(session: WintunSessionHandle);
    type FnGetReadWaitEvent =
        unsafe extern "system" fn(session: WintunSessionHandle) -> *mut c_void;
    type FnReceivePacket =
        unsafe extern "system" fn(session: WintunSessionHandle, packet_size: *mut u32) -> *mut u8;
    type FnReleaseReceivePacket =
        unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);
    type FnAllocateSendPacket =
        unsafe extern "system" fn(session: WintunSessionHandle, packet_size: u32) -> *mut u8;
    type FnSendPacket = unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);
    type FnSetLogger = unsafe extern "system" fn(new_logger: WintunLoggerCallback);

    #[link(name = "kernel32")]
    extern "system" {
        fn WaitForSingleObject(handle: *mut c_void, dw_milliseconds: u32) -> u32;
    }

    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const ERROR_NO_MORE_ITEMS: i32 = 259;
    /// Default Wintun ring buffer capacity (4 MiB; must be power of two in 128 KiB..=64 MiB).
    const WINTUN_RING_CAPACITY: u32 = 0x0040_0000;

    unsafe extern "system" fn wintun_logger(level: u32, _timestamp: u64, message: *const u16) {
        if message.is_null() {
            return;
        }
        let mut len = 0usize;
        while *message.add(len) != 0 {
            len += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(message, len));
        match level {
            0 => tracing::info!(target: "wintun", "{text}"),
            1 => tracing::warn!(target: "wintun", "{text}"),
            _ => tracing::error!(target: "wintun", "{text}"),
        }
    }

    struct WintunApi {
        _lib: Library,
        create_adapter: FnCreateAdapter,
        close_adapter: FnCloseAdapter,
        start_session: FnStartSession,
        end_session: FnEndSession,
        get_read_wait_event: FnGetReadWaitEvent,
        receive_packet: FnReceivePacket,
        release_receive_packet: FnReleaseReceivePacket,
        allocate_send_packet: FnAllocateSendPacket,
        send_packet: FnSendPacket,
        set_logger: FnSetLogger,
    }

    impl WintunApi {
        unsafe fn load() -> Result<Self, TunError> {
            let lib = Library::new("wintun.dll").map_err(|e| TunError::DriverUnavailable {
                platform: "windows-wintun",
                reason: format!(
                    "failed to load wintun.dll (place it alongside the executable or in system PATH): {e}"
                ),
            })?;

            let load_sym = |name: &[u8]| -> Result<*const c_void, TunError> {
                lib.get::<*const c_void>(name)
                    .map(|s| *s)
                    .map_err(|e| TunError::DriverUnavailable {
                        platform: "windows-wintun",
                        reason: format!(
                            "wintun.dll missing symbol {}: {e}",
                            String::from_utf8_lossy(name).trim_end_matches('\0')
                        ),
                    })
            };

            let create_adapter: FnCreateAdapter =
                std::mem::transmute(load_sym(b"WintunCreateAdapter\0")?);
            let close_adapter: FnCloseAdapter =
                std::mem::transmute(load_sym(b"WintunCloseAdapter\0")?);
            let start_session: FnStartSession =
                std::mem::transmute(load_sym(b"WintunStartSession\0")?);
            let end_session: FnEndSession = std::mem::transmute(load_sym(b"WintunEndSession\0")?);
            let get_read_wait_event: FnGetReadWaitEvent =
                std::mem::transmute(load_sym(b"WintunGetReadWaitEvent\0")?);
            let receive_packet: FnReceivePacket =
                std::mem::transmute(load_sym(b"WintunReceivePacket\0")?);
            let release_receive_packet: FnReleaseReceivePacket =
                std::mem::transmute(load_sym(b"WintunReleaseReceivePacket\0")?);
            let allocate_send_packet: FnAllocateSendPacket =
                std::mem::transmute(load_sym(b"WintunAllocateSendPacket\0")?);
            let send_packet: FnSendPacket = std::mem::transmute(load_sym(b"WintunSendPacket\0")?);
            let set_logger: FnSetLogger = std::mem::transmute(load_sym(b"WintunSetLogger\0")?);

            Ok(Self {
                _lib: lib,
                create_adapter,
                close_adapter,
                start_session,
                end_session,
                get_read_wait_event,
                receive_packet,
                release_receive_packet,
                allocate_send_packet,
                send_packet,
                set_logger,
            })
        }
    }

    // Wintun DLL entrypoints are safe to call across threads once loaded.
    unsafe impl Send for WintunApi {}
    unsafe impl Sync for WintunApi {}

    struct WintunHandles {
        api: WintunApi,
        adapter: WintunAdapterHandle,
        session: WintunSessionHandle,
        read_event: *mut c_void,
    }

    unsafe impl Send for WintunHandles {}
    unsafe impl Sync for WintunHandles {}

    impl Drop for WintunHandles {
        fn drop(&mut self) {
            unsafe {
                if !self.session.is_null() {
                    (self.api.end_session)(self.session);
                    self.session = ptr::null_mut();
                }
                if !self.adapter.is_null() {
                    (self.api.close_adapter)(self.adapter);
                    self.adapter = ptr::null_mut();
                }
            }
        }
    }

    /// Windows Wintun adapter backed by dynamically loaded `wintun.dll`.
    ///
    /// Requires `wintun.dll` in the application directory (or system search path) and
    /// Administrator privileges to create a virtual network adapter.
    pub struct WintunAdapter {
        pub config: TunConfig,
        handles: Arc<WintunHandles>,
        closed: Arc<AtomicBool>,
    }

    impl std::fmt::Debug for WintunAdapter {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("WintunAdapter")
                .field("config", &self.config)
                .field("closed", &self.closed.load(Ordering::Acquire))
                .finish()
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn open_wintun(config: &TunConfig) -> Result<WintunAdapter, TunError> {
        config.validate()?;
        unsafe {
            let api = WintunApi::load()?;
            (api.set_logger)(Some(wintun_logger));

            let name_w = to_wide_null(&config.name);
            let tunnel_type_w = to_wide_null("VeilMesh");
            let adapter =
                (api.create_adapter)(name_w.as_ptr(), tunnel_type_w.as_ptr(), ptr::null());
            if adapter.is_null() {
                let err = std::io::Error::last_os_error();
                return Err(TunError::DriverUnavailable {
                    platform: "windows-wintun",
                    reason: format!(
                        "WintunCreateAdapter failed (Administrator privilege required): {err}"
                    ),
                });
            }

            let session = (api.start_session)(adapter, WINTUN_RING_CAPACITY);
            if session.is_null() {
                let err = std::io::Error::last_os_error();
                (api.close_adapter)(adapter);
                return Err(TunError::DriverUnavailable {
                    platform: "windows-wintun",
                    reason: format!("WintunStartSession failed: {err}"),
                });
            }

            let read_event = (api.get_read_wait_event)(session);
            let handles = Arc::new(WintunHandles {
                api,
                adapter,
                session,
                read_event,
            });

            Ok(WintunAdapter {
                config: config.clone(),
                handles,
                closed: Arc::new(AtomicBool::new(false)),
            })
        }
    }

    impl TunDevice for WintunAdapter {
        fn name(&self) -> &str {
            &self.config.name
        }

        fn mtu(&self) -> usize {
            self.config.mtu
        }

        async fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, TunError> {
            loop {
                if self.closed.load(Ordering::Acquire) {
                    return Err(TunError::Closed);
                }

                let mut packet_size: u32 = 0;
                let pkt_ptr = unsafe {
                    (self.handles.api.receive_packet)(self.handles.session, &mut packet_size)
                };

                if !pkt_ptr.is_null() {
                    let needed = packet_size as usize;
                    if needed > buf.len() {
                        unsafe {
                            (self.handles.api.release_receive_packet)(
                                self.handles.session,
                                pkt_ptr,
                            );
                        }
                        return Err(TunError::BufferTooSmall {
                            needed,
                            available: buf.len(),
                        });
                    }
                    unsafe {
                        ptr::copy_nonoverlapping(pkt_ptr, buf.as_mut_ptr(), needed);
                        (self.handles.api.release_receive_packet)(self.handles.session, pkt_ptr);
                    }
                    return Ok(needed);
                }

                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(ERROR_NO_MORE_ITEMS) {
                    return Err(TunError::Io(format!("WintunReceivePacket failed: {err}")));
                }

                let handles = Arc::clone(&self.handles);
                let wait_res = tokio::task::spawn_blocking(move || unsafe {
                    WaitForSingleObject(handles.read_event, 100)
                })
                .await
                .map_err(|e| TunError::Io(format!("wintun wait task failed: {e}")))?;

                if wait_res == WAIT_TIMEOUT {
                    continue;
                }
            }
        }

        async fn write_packet(&mut self, packet: &[u8]) -> Result<(), TunError> {
            if self.closed.load(Ordering::Acquire) {
                return Err(TunError::Closed);
            }
            if packet.len() > self.config.mtu {
                return Err(TunError::PacketTooLarge {
                    len: packet.len(),
                    mtu: self.config.mtu,
                });
            }
            let len = u32::try_from(packet.len()).map_err(|_| TunError::PacketTooLarge {
                len: packet.len(),
                mtu: self.config.mtu,
            })?;
            unsafe {
                let dst = (self.handles.api.allocate_send_packet)(self.handles.session, len);
                if dst.is_null() {
                    let err = std::io::Error::last_os_error();
                    return Err(TunError::Io(format!(
                        "WintunAllocateSendPacket failed: {err}"
                    )));
                }
                ptr::copy_nonoverlapping(packet.as_ptr(), dst, packet.len());
                (self.handles.api.send_packet)(self.handles.session, dst);
            }
            Ok(())
        }

        async fn shutdown(&mut self) -> Result<(), TunError> {
            self.closed.store(true, Ordering::Release);
            Ok(())
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use crate::{TunConfig, TunDevice, TunError};

    /// Stub descriptor on non-Windows platforms.
    #[derive(Debug, Clone)]
    pub struct WintunAdapter {
        pub config: TunConfig,
    }

    pub fn open_wintun(_config: &TunConfig) -> Result<WintunAdapter, TunError> {
        Err(TunError::UnsupportedPlatform {
            adapter: "windows-wintun",
        })
    }

    impl TunDevice for WintunAdapter {
        fn name(&self) -> &str {
            &self.config.name
        }

        fn mtu(&self) -> usize {
            self.config.mtu
        }

        async fn read_packet(&mut self, _buf: &mut [u8]) -> Result<usize, TunError> {
            Err(TunError::UnsupportedPlatform {
                adapter: "windows-wintun",
            })
        }

        async fn write_packet(&mut self, _packet: &[u8]) -> Result<(), TunError> {
            Err(TunError::UnsupportedPlatform {
                adapter: "windows-wintun",
            })
        }

        async fn shutdown(&mut self) -> Result<(), TunError> {
            Ok(())
        }
    }
}

pub use imp::{open_wintun, WintunAdapter};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TunError;

    #[test]
    fn honest_error_without_wintun_driver() {
        let err = open_wintun(&TunConfig::default()).unwrap_err();
        #[cfg(target_os = "windows")]
        assert!(matches!(err, TunError::DriverUnavailable { .. }));
        #[cfg(not(target_os = "windows"))]
        assert!(matches!(err, TunError::UnsupportedPlatform { .. }));
    }

    #[test]
    fn configure_windows_adapter_plan_builds_safe_netsh_args() {
        let cfg = TunConfig::with_dual_stack(
            "veilmesh0",
            Ipv4Addr::new(100, 64, 0, 1),
            10,
            "fd00:564d::1".parse().unwrap(),
            64,
        );
        let bypass = vec![
            "203.0.113.10".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];
        let plan = configure_windows_adapter_plan(&cfg, &bypass);
        assert_eq!(plan.len(), 6);
        assert_eq!(plan[0][0], "netsh");
        assert!(plan[0].contains(&"mask=255.192.0.0".to_string()));
        assert!(plan[1].contains(&format!("mtu={}", cfg.mtu)));
        assert!(plan[2].contains(&"address=fd00:564d::1/64".to_string()));
        assert!(plan[4].contains(&"203.0.113.10/32".to_string()));
        assert!(plan[5].contains(&"2001:db8::1/128".to_string()));
        // Never wrap in cmd.exe /c.
        for cmd in &plan {
            assert_ne!(cmd[0].to_ascii_lowercase(), "cmd.exe");
            assert_ne!(cmd[0].to_ascii_lowercase(), "cmd");
        }
    }
}
