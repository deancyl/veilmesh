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
    @State private var exitNodeHex: String = ""

    var body: some View {
        VStack(spacing: 16) {
            Text("VeilMesh")
                .font(.largeTitle)
                .fontWeight(.semibold)

            Text("Status: \(statusText)")
                .font(.subheadline)
                .foregroundColor(.secondary)

            TextField("Optional Exit Node ID (64-char hex)", text: $exitNodeHex)
                .textFieldStyle(.roundedBorder)
                .autocapitalization(.none)
                .disableAutocorrection(true)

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

            Text("Memory Target: <20 MiB RSS (iOS Jetsam limit: 50 MiB)")
                .font(.caption)
                .foregroundColor(.secondary)
        }
        .padding(24)
    }

    private func connectTunnel() {
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if let error = error {
                statusText = "Error: \(error.localizedDescription)"
                return
            }
            let manager = managers?.first ?? NETunnelProviderManager()
            let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = "dev.veilmesh.app.PacketTunnel"
            proto.serverAddress = "veilmesh.local"
            if !exitNodeHex.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                proto.providerConfiguration = ["exit_node_hex": exitNodeHex.trimmingCharacters(in: .whitespacesAndNewlines)]
            }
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
