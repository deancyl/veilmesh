import SwiftUI
import NetworkExtension

@main
struct VeilMeshApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}

struct ContentView: View {
    @State private var statusText: String = "Disconnected"
    @State private var joinUri: String = ""
    @State private var exitNodeHex: String = ""
    @State private var fullExitEnabled: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("VeilMesh")
                .font(.largeTitle)
                .fontWeight(.semibold)

            VStack(alignment: .leading, spacing: 6) {
                Text("Status: \(statusText)")
                    .font(.headline)
                Text("Mode: \(fullExitEnabled ? "Full Exit (0.0.0.0/0 & ::/0 + DNS)" : "Mesh Split Tunnel")")
                    .font(.caption)
                    .foregroundColor(.secondary)
                Text("Memory Target: <20 MiB RSS (iOS Jetsam limit: 50 MiB)")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12)
            .background(Color(.secondarySystemBackground))
            .cornerRadius(10)

            TextField("Join URI (veilmesh://join?...)", text: $joinUri)
                .textFieldStyle(.roundedBorder)
                .autocapitalization(.none)
                .disableAutocorrection(true)

            TextField("Optional Exit Node ID (64-char hex)", text: $exitNodeHex)
                .textFieldStyle(.roundedBorder)
                .autocapitalization(.none)
                .disableAutocorrection(true)

            Toggle("Route all traffic via exit node", isOn: $fullExitEnabled)

            HStack(spacing: 12) {
                Button("Connect") {
                    connectTunnel()
                }
                .buttonStyle(.borderedProminent)

                Button("Disconnect") {
                    disconnectTunnel()
                }
                .buttonStyle(.bordered)
            }
        }
        .padding(24)
    }

    private func connectTunnel() {
        let trimmedJoin = joinUri.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedJoin.isEmpty && !trimmedJoin.hasPrefix("veilmesh://join?") {
            statusText = "Invalid join URI (expected veilmesh://join?...)"
            return
        }

        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if let error = error {
                statusText = "Error: \(error.localizedDescription)"
                return
            }
            let manager = managers?.first ?? NETunnelProviderManager()
            let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = "dev.veilmesh.app.PacketTunnel"
            proto.serverAddress = "veilmesh.local"

            var providerCfg: [String: Any] = [
                "full_exit_enabled": fullExitEnabled
            ]
            if !trimmedJoin.isEmpty {
                providerCfg["join_uri"] = trimmedJoin
            }
            let trimmedExit = exitNodeHex.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedExit.isEmpty {
                providerCfg["exit_node_hex"] = trimmedExit
            }
            proto.providerConfiguration = providerCfg

            manager.protocolConfiguration = proto
            manager.localizedDescription = "VeilMesh"
            manager.isEnabled = true

            manager.saveToPreferences { saveError in
                if let saveError = saveError {
                    statusText = "Save failed: \(saveError.localizedDescription)"
                    return
                }
                do {
                    try manager.connection.startVPNTunnel()
                    statusText = "Connecting..."
                } catch {
                    statusText = "Start failed: \(error.localizedDescription)"
                }
            }
        }
    }

    private func disconnectTunnel() {
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            managers?.first?.connection.stopVPNTunnel()
            statusText = "Disconnected"
        }
    }
}
