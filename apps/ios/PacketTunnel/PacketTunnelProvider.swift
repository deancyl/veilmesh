import Foundation
import NetworkExtension

/// NEPacketTunnelProvider skeleton embedding VeilMesh `core-ffi` via C ABI.
/// Target memory footprint: <20 MiB RSS (well below iOS 50 MiB Jetsam limit).
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var engineHandle: OpaquePointer?

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let proto = protocolConfiguration as? NETunnelProviderProtocol
        let cfg = proto?.providerConfiguration ?? [:]
        let exitNodeHex = cfg["exit_node_hex"] as? String

        var initConfig: [String: Any] = [
            "node_name": "veilmesh-ios",
            "packet_pool_capacity": 256
        ]
        if let networkIdHex = cfg["network_id_hex"] as? String, !networkIdHex.isEmpty {
            initConfig["network_id_hex"] = networkIdHex
        }
        if let rendezvous = cfg["rendezvous_addr"] as? String, !rendezvous.isEmpty {
            initConfig["rendezvous_addr"] = rendezvous
        }

        let cfgJson: String? = (try? JSONSerialization.data(withJSONObject: initConfig))
            .flatMap { String(data: $0, encoding: .utf8) }

        let handle: OpaquePointer? = cfgJson.withOptionalCString { vm_engine_create($0) }
        guard let handle = handle else {
            completionHandler(NSError(domain: "dev.veilmesh.ffi", code: Int(VM_ERR_INTERNAL), userInfo: [
                NSLocalizedDescriptionKey: "vm_engine_create failed"
            ]))
            return
        }
        self.engineHandle = handle

        if let exitHex = exitNodeHex, !exitHex.isEmpty {
            let rc = exitHex.withCString { vm_engine_set_exit_node(handle, $0) }
            if rc != VM_OK {
                cleanupEngine()
                completionHandler(NSError(domain: "dev.veilmesh.ffi", code: Int(rc), userInfo: [
                    NSLocalizedDescriptionKey: "vm_engine_set_exit_node failed (\(rc))"
                ]))
                return
            }
        }

        let startRc = vm_engine_start(handle)
        guard startRc == VM_OK else {
            cleanupEngine()
            completionHandler(NSError(domain: "dev.veilmesh.ffi", code: Int(startRc), userInfo: [
                NSLocalizedDescriptionKey: "vm_engine_start failed (\(startRc))"
            ]))
            return
        }

        // Verify bounded memory pool fits well within iOS Jetsam ceiling.
        var stats = VmMemoryStats()
        if vm_engine_memory_stats(handle, &stats) == VM_OK {
            assert(stats.pool_budget_bytes < stats.target_rss_limit_bytes)
        }

        let status = readStatusJson(handle)
        let ipv4 = (status?["virtual_ipv4"] as? String) ?? "100.64.0.2"
        let ipv6 = (status?["virtual_ipv6"] as? String) ?? "fd00::2"

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let v4 = NEIPv4Settings(addresses: [ipv4], subnetMasks: ["255.192.0.0"])
        v4.includedRoutes = [NEIPv4Route(destinationAddress: "100.64.0.0", subnetMask: "255.192.0.0")]
        settings.ipv4Settings = v4

        let v6 = NEIPv6Settings(addresses: [ipv6], networkPrefixLengths: [64])
        v6.includedRoutes = [NEIPv6Route(destinationAddress: "fd00::", networkPrefixLength: 8)]
        settings.ipv6Settings = v6
        settings.mtu = 1420

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error = error {
                self?.cleanupEngine()
            }
            completionHandler(error)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        cleanupEngine()
        completionHandler()
    }

    private func readStatusJson(_ handle: OpaquePointer) -> [String: Any]? {
        guard let ptr = vm_engine_status_json(handle) else { return nil }
        defer { vm_string_free(ptr) }
        let jsonString = String(cString: ptr)
        guard let data = jsonString.data(using: .utf8) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    private func cleanupEngine() {
        guard let handle = engineHandle else { return }
        engineHandle = nil
        _ = vm_engine_stop(handle)
        vm_engine_free(handle)
    }
}

private extension Optional where Wrapped == String {
    func withOptionalCString<R>(_ body: (UnsafePointer<CChar>?) -> R) -> R {
        switch self {
        case .some(let str):
            return str.withCString { body($0) }
        case .none:
            return body(nil)
        }
    }
}
