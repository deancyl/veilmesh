# iOS NetworkExtension Memory Budget

iOS enforces a strict **50 MiB Jetsam RSS limit** on `NEPacketTunnelProvider` extensions.
VeilMesh targets **< 20 MiB RSS** so packet bursts, TLS handshakes, and policy sync never trigger termination.

## Budget Allocation

| Component | Budget | Notes |
| :--- | ---: | :--- |
| Rust `core-ffi` static runtime + crypto state | ~3.0 MiB | Ed25519/X25519/ChaCha20-Poly1305/BLAKE3 |
| Bounded packet pool (default 256 × 2 KiB) | 0.5 MiB | Hard cap: 1024 × 2 KiB = 2.0 MiB |
| SwiftUI / NetworkExtension framework overhead | ~8–10 MiB | System-managed extension baseline |
| Session/replay cache + JSON scratch | ~1.5 MiB | Released on `vm_engine_stop()` |
| Headroom below target | ~5.0 MiB | Below 20 MiB target; >30 MiB below 50 MiB Jetsam |

## Invariants

1. `BoundedPacketPool` clamps `packet_pool_capacity` to `[1, 1024]` slots (`2048` bytes per slot).
2. `vm_engine_stop()` calls `release_all()` (`clear()` + `shrink_to_fit()`) to return pool memory immediately.
3. Host extension inspects `vm_engine_memory_stats()` before applying tunnel settings.
4. No unbounded per-packet heap queues are permitted in `PacketTunnelProvider`.
