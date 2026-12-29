import Foundation
import NetworkExtension
import OSLog

/// NEPacketTunnelProvider embedding VeilMesh `core-ffi` via C ABI.
/// Target memory footprint: <20 MiB RSS (well below iOS 50 MiB Jetsam limit).
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private static let logger = Logger(subsystem: "dev.veilmesh.app", category: "PacketTunnel")
    private static let defaultMtu: NSNumber = 1420
    private static let defaultExitDnsIPv4 = "100.64.0.1"
    private static let defaultExitDnsIPv6 = "fd00::1"

    private var engineHandle: OpaquePointer?
    private let stateLock = NSLock()
    private var isShuttingDown = false

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let proto = protocolConfiguration as? NETunnelProviderProtocol
        let cfg = proto?.providerConfiguration ?? [:]
        let joinUri = (cfg["join_uri"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let exitNodeHex = (cfg["exit_node_hex"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let fullExitEnabled = (cfg["full_exit_enabled"] as? Bool) ?? !(exitNodeHex?.isEmpty ?? true)
        let exitDnsIPv4 = (cfg["exit_dns_ipv4"] as? String)?.nilIfBlank ?? Self.defaultExitDnsIPv4
        let exitDnsIPv6 = (cfg["exit_dns_ipv6"] as? String)?.nilIfBlank ?? Self.defaultExitDnsIPv6
        let policyJson = (cfg["policy_json"] as? String)?.nilIfBlank
        let rootPubkeyHex = (cfg["root_pubkey_hex"] as? String)?.nilIfBlank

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

        stateLock.lock()
        isShuttingDown = false
        self.engineHandle = handle
        stateLock.unlock()

        // Register outbound packet callback -> NEPacketTunnelFlow.writePackets.
        let context = Unmanaged.passUnretained(self).toOpaque()
        let callbackRc = vm_engine_set_packet_flow_callback(handle, { data, len, userData in
            guard let userData = userData, let data = data, len > 0 else { return }
            let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(userData).takeUnretainedValue()
            let packet = Data(bytes: data, count: len)
            provider.writeOutboundPacket(packet)
        }, context)
        if callbackRc != VM_OK {
            cleanupEngine()
            completionHandler(NSError(domain: "dev.veilmesh.ffi", code: Int(callbackRc), userInfo: [
                NSLocalizedDescriptionKey: "vm_engine_set_packet_flow_callback failed (\(callbackRc))"
            ]))
            return
        }

        if let joinUri = joinUri, !joinUri.isEmpty {
            let joinRc = joinUri.withCString { vm_engine_set_join_uri(handle, $0) }
            if joinRc != VM_OK {
                cleanupEngine()
                completionHandler(NSError(domain: "dev.veilmesh.ffi", code: Int(joinRc), userInfo: [
                    NSLocalizedDescriptionKey: "vm_engine_set_join_uri failed (\(joinRc))"
                ]))
                return
            }
        }

        if let policyJson = policyJson, let rootPubkeyHex = rootPubkeyHex {
            let policyRc = policyJson.withCString { policyPtr in
                rootPubkeyHex.withCString { keyPtr in
                    vm_engine_apply_policy_json(handle, policyPtr, keyPtr)
                }
            }
            if policyRc != VM_OK {
                cleanupEngine()
                completionHandler(NSError(domain: "dev.veilmesh.ffi", code: Int(policyRc), userInfo: [
                    NSLocalizedDescriptionKey: "vm_engine_apply_policy_json failed (\(policyRc))"
                ]))
                return
            }
        }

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

        logMemoryStats(handle)

        let status = readStatusJson(handle)
        let ipv4 = (status?["virtual_ipv4"] as? String)?.nilIfBlank ?? "100.64.0.2"
        let ipv6 = (status?["virtual_ipv6"] as? String)?.nilIfBlank ?? "fd00::2"

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let v4 = NEIPv4Settings(addresses: [ipv4], subnetMasks: ["255.192.0.0"])
        var v4Routes = [NEIPv4Route(destinationAddress: "100.64.0.0", subnetMask: "255.192.0.0")]
        if fullExitEnabled {
            v4Routes.append(NEIPv4Route.default())
        }
        v4.includedRoutes = v4Routes
        settings.ipv4Settings = v4

        let v6 = NEIPv6Settings(addresses: [ipv6], networkPrefixLengths: [64])
        var v6Routes = [NEIPv6Route(destinationAddress: "fd00::", networkPrefixLength: 8)]
        if fullExitEnabled {
            v6Routes.append(NEIPv6Route.default())
        }
        v6.includedRoutes = v6Routes
        settings.ipv6Settings = v6
        settings.mtu = Self.defaultMtu

        if fullExitEnabled {
            let dns = NEDNSSettings(servers: [exitDnsIPv4, exitDnsIPv6])
            dns.matchDomains = [""]
            settings.dnsSettings = dns
        }

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else {
                completionHandler(error)
                return
            }
            if let error = error {
                self.cleanupEngine()
                completionHandler(error)
                return
            }
            self.startInboundPacketPump()
            completionHandler(nil)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        Self.logger.info("Stopping VeilMesh tunnel (reason=\(reason.rawValue))")
        cleanupEngine()
        completionHandler()
    }

    private func startInboundPacketPump() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self = self else { return }

            self.stateLock.lock()
            let handle = self.engineHandle
            let shuttingDown = self.isShuttingDown
            self.stateLock.unlock()

            guard let handle = handle, !shuttingDown else { return }

            for packet in packets {
                let rc = packet.withUnsafeBytes { rawBuffer -> Int32 in
                    guard let base = rawBuffer.bindMemory(to: UInt8.self).baseAddress else {
                        return VM_ERR_INVALID_ARG
                    }
                    return vm_engine_push_inbound_packet(handle, base, rawBuffer.count)
                }
                if rc != VM_OK {
                    Self.logger.debug("vm_engine_push_inbound_packet dropped packet (rc=\(rc))")
                }
            }

            self.startInboundPacketPump()
        }
    }

    private func writeOutboundPacket(_ packet: Data) {
        stateLock.lock()
        let shuttingDown = isShuttingDown
        stateLock.unlock()
        guard !shuttingDown, !packet.isEmpty else { return }

        let version = packet[packet.startIndex] >> 4
        let protoFamily: NSNumber = (version == 6) ? NSNumber(value: AF_INET6) : NSNumber(value: AF_INET)
        packetFlow.writePackets([packet], withProtocols: [protoFamily])
    }

    private func logMemoryStats(_ handle: OpaquePointer) {
        var stats = VmMemoryStats()
        if vm_engine_memory_stats(handle, &stats) == VM_OK {
            let poolMiB = Double(stats.pool_budget_bytes) / (1024.0 * 1024.0)
            let targetMiB = Double(stats.target_rss_limit_bytes) / (1024.0 * 1024.0)
            let jetsamMiB = Double(stats.ios_jetsam_limit_bytes) / (1024.0 * 1024.0)
            Self.logger.info(
                "Memory budget: pool=\(String(format: "%.2f", poolMiB)) MiB, target=<\(String(format: "%.0f", targetMiB)) MiB RSS, jetsam=\(String(format: "%.0f", jetsamMiB)) MiB"
            )
            assert(stats.pool_budget_bytes < stats.target_rss_limit_bytes)
        }
    }

    private func readStatusJson(_ handle: OpaquePointer) -> [String: Any]? {
        guard let ptr = vm_engine_status_json(handle) else { return nil }
        defer { vm_string_free(ptr) }
        let jsonString = String(cString: ptr)
        guard let data = jsonString.data(using: .utf8) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    private func cleanupEngine() {
        stateLock.lock()
        isShuttingDown = true
        let handle = engineHandle
        engineHandle = nil
        stateLock.unlock()

        guard let handle = handle else { return }
        _ = vm_engine_set_packet_flow_callback(handle, nil, nil)
        _ = vm_engine_stop(handle)
        vm_engine_free(handle)
    }
}

private extension String {
    var nilIfBlank: String? {
        let trimmed = trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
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
