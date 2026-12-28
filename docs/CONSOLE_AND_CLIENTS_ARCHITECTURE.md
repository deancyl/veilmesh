# VeilMesh 管理控制台与多端客户端架构设计

> 本文档严格区分 **管理控制台（Admin Console）** 与 **终端客户端面板/应用（Client Panels & Apps）** 的职责边界、路由控制流以及诚实环境验证口径。验证矩阵详见 [VERIFICATION_MATRIX.md](./VERIFICATION_MATRIX.md)。

---

## 1. 总体分层与职责隔离

VeilMesh 采用「**零信任策略面 + 去中心化数据面**」架构。管理控制台与终端客户端在 UI、权限与密钥生命周期上完全分离：

```mermaid
flowchart LR
  subgraph Admin["管理控制台 (Admin Console)"]
    PW["apps/panel-web (纯静态 ES Modules)"]
    ZK["未来: Zero-Knowledge 公网云信箱"]
    PW -->|"Ed25519 内存签名 PolicyDocument"| ZK
  end

  subgraph Daemon["本地节点守护进程 (node-daemon)"]
    API["HTTP API (127.0.0.1:18920)"]
    RT["DaemonRuntime (TUN / NAT / Mesh)"]
    API --- RT
  end

  subgraph Clients["终端客户端 (Client Panels & Apps)"]
    CW["apps/client-web (/client/)"]
    WIN["apps/desktop-win (Windows 托盘/独立窗)"]
    LNX["Linux CLI / Panel"]
    WRT["OpenWrt / iStoreOS (luci-app-veilmesh)"]
    AND["Android (VpnService + JNI)"]
    IOS["iOS (NEPacketTunnelProvider)"]
  end

  PW -->|"GET /api/status · /api/routes · /api/doctor\nPOST /api/policy"| API
  CW -->|"POST /api/client/join\nGET /api/status"| API
  WIN -->|"--panel-dir / --client-dir"| API
  WRT -->|"rpcd / ubus -> 127.0.0.1:18920"| API
  AND -->|"core-ffi C-ABI / JNI"| RT
  IOS -->|"core-ffi C-ABI / XCFramework"| RT
```

---

## 2. 管理控制台（Admin Console）

### 2.1 当前实现：`apps/panel-web/`

- **技术栈**：零 npm 构建、纯静态 HTML/CSS/ES Modules（`index.html`、`styles.css`、`crypto.mjs`、`app.mjs`），深色优先简体中文界面。
- **密钥安全边界**：Ed25519 Root 私钥**仅驻留浏览器内存**，严禁写入 `localStorage`、Cookie 或上传任何服务端。
- **核心能力**：
  1. **拓扑与节点管理**：双栈派生 IP（`100.64.x.x` / `fd..`）、角色、NAT 类型、RTT/中继跳数、单节点出口覆写、一键授权/吊销。
  2. **路由表与分流规则管控**：
     - `subnet_routes`: `[{ cidr, via_node_id, comment }]`（支持 IPv4/IPv6 CIDR 校验与 upsert/删除）
     - `split_rules`: `[{ match_type, pattern, action, priority }]`（`match_type`: `exact_domain` / `domain_suffix` / `keyword` / `cidr`；`action`: `direct` / `openwrt_exit` / `stealth_outbound` / `block`）
     - 支持从 `GET /api/routes` 同步，并与 Rust `PolicyDocument` 保持规范 JSON + `BLAKE3-256` + `Ed25519` 签名字节级一致。
  3. **OpenWrt 出口节点控制**：支持 `openwrt_passthrough`（透明直通，兼容 OpenClash/PassWall）与 `builtin_split`（内置分流），以及 `follow_exit_dns`。
  4. **一键入网邀请码**：签发/验证 `veilmesh://join?...` URI。
  5. **OpenWrt 共存自检视图**：通过 `刷新自检` 按钮调用 `GET /api/doctor`，在无后端时显式回退并标注 `演示示例`。
  6. **AES-256-GCM 零知识快照**：为未来公网信箱同步提供端到端加密信封。

### 2.2 未来演进：Zero-Knowledge 公网控制台

- 仅托管静态面板与不透明 AES-256-GCM 密文快照（Mailbox），服务端无法解密拓扑、路由或策略，亦不持有 Root 私钥。
- 依赖严格递增的 `epoch` 防止信箱回滚攻击。

---

## 3. 终端客户端矩阵（Client Panels & Apps）

| 端/平台 | 目录/组件 | 形态与定位 | 核心接入方式 | 当前验证状态 |
|---|---|---|---|---|
| **Windows 客户端面板** | `apps/client-web/` | 极简用户端 Web UI（`/client/`）：一键入网、连接状态卡片、出口切换 | `POST /api/client/join`、`GET /api/status` | 单元测试已通过；UI 真机联调待完成 |
| **Windows 桌面宿主** | `apps/desktop-win/` | `run-gui.vbs` 无黑框脱钩启动 + `run.ps1 -Mode admin\|client` 独立 Edge/Chrome 应用窗 | `/api/health` 探测、私有 `--user-data-dir`、`SW_SHOWNORMAL` | 脚本解析与 `-DryRun` 已通过；真实 `wintun.dll` 转发标为 **实验性 / 待真机验证** |
| **Linux CLI / Panel** | `crates/node-daemon` + 可选 `client-web` | 无头守护进程 + 本地 HTTP API/面板 | `/dev/net/tun`、`so_mark`、CLI 参数 | 单元/回环与 WSL2 内核沙箱测试（见验证矩阵） |
| **OpenWrt / iStoreOS** | `openwrt/luci-app-veilmesh/` | LuCI 客户端 JS 视图（概览、配置、路由、OpenClash 共存） | `rpcd` / `ubus` -> `127.0.0.1:18920` + `veilmesh-fw4.sh` | **实验性 / 待真机验证**（未在物理路由器运行前严禁标为生产就绪） |
| **Android** | `apps/android/` | Kotlin `VpnService` + `VeilMeshNative` JNI | `core-ffi` (`setTunFd`、`protectSocket`、入网 URI、策略下发) | 编译/契约对齐完成；**实验性 / 待真机验证** |
| **iOS** | `apps/ios/` | SwiftUI + `NEPacketTunnelProvider`（`<20 MiB` RSS 目标 / `50 MiB` Jetsam 红线） | `core-ffi` (`packetFlow.readPackets` / `writePackets`) | 契约对齐完成；**实验性 / 待真机验证** |

---

## 4. 路由与策略协同工作流

1. **管理员签发策略**：在 `apps/panel-web/` 修改出口节点、`subnet_routes`、`split_rules` 或吊销节点 -> 递增 `epoch` -> 内存 Ed25519 私钥签名 `PolicyDocument`（`BLAKE3("veilmesh-policy-v1" || canonical_json)`）。
2. **下发与校验**：提交至本地 `POST /api/policy`（或未来加密上传 Zero-Knowledge 公网信箱）；各节点仅在签名有效且 `epoch` 严格高于本地记录时应用，拒绝任何回滚。
3. **路由执行分层**：
   - `subnet_routes`：按目标 CIDR 导向指定 `via_node_id` 节点（如家庭 `192.168.10.0/24` 经 OpenWrt 出口转发）。
   - `split_rules`：按 `priority` 升序匹配 `exact_domain` / `domain_suffix` / `keyword` / `cidr`，执行 `direct`、`openwrt_exit`、`stealth_outbound` 或 `block`。
   - **OpenWrt 共存**：`openwrt_passthrough` 模式下经 `so_mark` 绕过 OpenClash/PassWall 避免循环路由。
4. **终端一键入网**：管理员在控制台生成 `veilmesh://join?...` URI -> 终端用户在 `apps/client-web/`（或 Android/iOS）粘贴 -> 客户端校验格式后提交 `POST /api/client/join` -> 守护进程验签并持久化。

---

## 5. 诚实验证与准入原则

- 所有未在目标物理设备/真实网络抓包验证的能力，必须在 UI 徽章与文档中明确标注为 **`实验性 / 待真机验证`**。
- 详细分级验证证据（内核沙箱 / 回环仿真 / 待真机验证项）请参见 [VERIFICATION_MATRIX.md](./VERIFICATION_MATRIX.md)。
