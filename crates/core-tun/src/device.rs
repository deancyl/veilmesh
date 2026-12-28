use std::future::Future;

use crate::TunError;

/// Cross-platform asynchronous L3 TUN device interface.
pub trait TunDevice: Send {
    fn name(&self) -> &str;
    fn mtu(&self) -> usize;
    fn read_packet(
        &mut self,
        buf: &mut [u8],
    ) -> impl Future<Output = Result<usize, TunError>> + Send;
    fn write_packet(
        &mut self,
        packet: &[u8],
    ) -> impl Future<Output = Result<(), TunError>> + Send;
    fn shutdown(&mut self) -> impl Future<Output = Result<(), TunError>> + Send;
}
