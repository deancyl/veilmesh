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
    @State private var statusText: String = "未连接"
    @State private var joinUri: String = ""
    @State private var exitNodeHex: String = ""
    @State private var fullExitEnabled: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("VeilMesh")
                .font(.largeTitle)
                .fontWeight(.semibold)

            Text("移动端实验版（底层数据面引擎接入中）")
                .font(.footnote)
                .fontWeight(.medium)
                .foregroundColor(.orange)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(10)
                .background(Color.orange.opacity(0.12))
                .cornerRadius(8)

            VStack(alignment: .leading, spacing: 6) {
                Text("当前状态：\(statusText)")
                    .font(.headline)
                Text("当前模式：\(fullExitEnabled ? "全局出口模式（所有上网流量走家里路由器）" : "内网分流模式（仅访问家里内网，其他正常上网）")")
                    .font(.caption)
                    .foregroundColor(.secondary)
                Text("内存预算目标：<20 MiB 常驻内存（iOS 扩展上限 50 MiB）")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12)
            .background(Color(.secondarySystemBackground))
            .cornerRadius(10)

            VStack(alignment: .leading, spacing: 6) {
                Text("入网邀请码（从管理面板复制粘贴 veilmesh://join?...）")
                    .font(.subheadline)
                    .fontWeight(.medium)
                TextField("入网邀请码（从管理面板复制粘贴 veilmesh://join?...）", text: $joinUri)
                    .textFieldStyle(.roundedBorder)
                    .autocapitalization(.none)
                    .disableAutocorrection(true)
            }

            VStack(alignment: .leading, spacing: 4) {
                Toggle("所有上网流量走家里路由器（出口模式）", isOn: $fullExitEnabled)
                Text("开启后，手机全部上网流量将经家里的 OpenWrt 路由器转发出去；关闭后立即恢复正常本地上网，仅访问家里内网设备。")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("高级可选：手动指定出口节点 ID（留空则自动跟随管理员设置）")
                    .font(.caption)
                    .foregroundColor(.secondary)
                TextField("高级可选：手动指定出口节点 ID（留空则自动跟随管理员设置）", text: $exitNodeHex)
                    .textFieldStyle(.roundedBorder)
                    .autocapitalization(.none)
                    .disableAutocorrection(true)
            }

            HStack(spacing: 12) {
                Button("一键连接") {
                    connectTunnel()
                }
                .buttonStyle(.borderedProminent)

                Button("断开连接") {
                    disconnectTunnel()
                }
                .buttonStyle(.bordered)

                Button("刷新状态") {
                    refreshStatus()
                }
                .buttonStyle(.bordered)
            }
        }
        .padding(24)
        .onAppear {
            refreshStatus()
        }
    }

    private func connectTunnel() {
        let trimmedJoin = joinUri.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedJoin.isEmpty && !trimmedJoin.hasPrefix("veilmesh://join?") {
            statusText = "邀请码格式无效（请粘贴以 veilmesh://join? 开头的邀请码）"
            return
        }

        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if let error = error {
                statusText = "读取系统 VPN 配置失败：\(error.localizedDescription)"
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
                    statusText = "保存 VPN 配置失败：\(saveError.localizedDescription)"
                    return
                }
                do {
                    try manager.connection.startVPNTunnel()
                    statusText = "正在连接..."
                } catch {
                    statusText = "启动隧道失败：\(error.localizedDescription)"
                }
            }
        }
    }

    private func disconnectTunnel() {
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            managers?.first?.connection.stopVPNTunnel()
            statusText = "已断开连接"
        }
    }

    private func refreshStatus() {
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if let error = error {
                statusText = "读取状态失败：\(error.localizedDescription)"
                return
            }
            guard let status = managers?.first?.connection.status else {
                statusText = "未连接"
                return
            }
            switch status {
            case .connected:
                statusText = "已连接"
            case .connecting:
                statusText = "正在连接..."
            case .reasserting:
                statusText = "正在重连..."
            case .disconnecting:
                statusText = "正在断开..."
            case .disconnected, .invalid:
                statusText = "未连接"
            @unknown default:
                statusText = "未连接"
            }
        }
    }
}
