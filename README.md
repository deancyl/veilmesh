# VeilMesh

**100% 洁净室 Rust 自研的去中心化、高隐蔽抗审查 Mesh 组网软件。**

- **当前已发布版本：** [`v0.1.10`](https://github.com/deancyl/veilmesh/releases/tag/v0.1.10)（Pre-Release，含 Windows / Linux musl / OpenWrt `.ipk` 安装包）
- **核心能力：** 已完成 Windows PySide6 原生客户端 Beta、子 CA 授权与组级 ACL、OpenWrt `wan-recheck`/体检、StealthTLS 首帧微抖动及 WSL2 4 项极端对抗混沌测试
- **核心原则：** 境外节点**仅协助打洞、绝不中转国内流量**；未经真机与长期实网验证的能力，严禁标注为「生产就绪」。

---

## 核心特性与架构亮点

### 1. 去中心化 P2P 组网与「境外节点仅协助打洞」
- **零中心控制面**：无中心账号、无 SaaS 依赖；节点凭 Ed25519/X25519 身份与 `veilmesh://join?...`（或短邀请码 `VM1-...`）入网。
- **境外节点零中转双端硬锁**：`rendezvous-server` 默认 `--allow-mesh-relay=false`（记录 `mesh_relay_rejected` 审计日志）；`node-daemon` 新增 `--node-class domestic-peer|domestic-relay|overseas-rendezvous`，对 `overseas-rendezvous` 在 `RelayForward` 与 `VMPCH1` 转发入口硬拦截并计入 `relay_refused`。
- **Syncthing 式离线局域网加密自发现**：`core-nat::lan_discovery` 使用 `BLAKE3` 派生密钥与 `ChaCha20-Poly1305` 加密 UDP 广播/子网定向广播（无明文特征与 `node_id` 泄漏，`±60s` 防重放）。即使不配或断掉境外 VPS，同局域网设备 1 秒内自动直连。
- **纯 Rust 主动端口映射**：`core-nat::portmap` 支持 RFC 6886 NAT-PMP 与 UPnP-IGD（SSDP + SOAP），总超时 `<=2.5s`，失败静默降级不阻塞启动。
- **分级穿透 + 真实多跳国内动态中继（`VMTOP1`）**：
  - 支持 IPv6 优先、双端口 STUN、Low-TTL（`IP_TTL=2`）Opener、`SymmetricIncremental` 步长预测与 `SymmetricRandom` Birthday Paradox 多 Socket 碰撞；
  - 双向 9B Ping/Pong 测算真实 RTT（`LinkStats::has_rtt_sample()` 防未测 RTT 误晋升）+ `relay_opt_out` 排除；
  - 常驻打洞协调器与 `VMTOP1` 拓扑链路状态泛洪（防伪校验、邻居上限 `32`、去重/防环/`45s` 过期）实现双硬随机对称 NAT 自动借道健康国内普通节点（**境外 VPS 数据面增量实测 `0B`**）；
  - `15s` 死边原子清理（同步清理 `router`、`SessionTable`、`peer_endpoints`、`known_peers`）+ `RelayForward` TTL 钳制（`MAX_RELAY_TTL = 4`）。
- **离线 VPS 下「快连后升」（`VMPCH1`）与切网漫游**：
  - 直连受阻时先经健康国内中继秒通；后台经国内中继发送 `VMPCH1` 协同打洞，即使境外 VPS 已 `kill -9` 断线，直连恢复后也能无感升回直连；
  - 认证帧漫游（`pkt.roamed`）无条件更新 `peer_endpoints`，根治 LAN→4G / 换 IP 回程黑洞。

### 2. 高隐蔽抗审查与后量子安全（PQC）
- **国内数据面 `ObfUDP v3`**（`crates/core-obfudp`）：
  - **16B 包头加密隐身（零额外开销）**：以 `BLAKE3_keyed(header_mask_key, ct[0..16])` 异或掩码传输包头，消除明文固定头与递增 counter 聚簇；
  - **动态范围魔数 + `2048-bit` 防重放**：`h1_range..h4_range` 非重叠范围与 `[u64; 32]` 滑动位图（耐高丢包乱序）；
  - **USENIX'23 合规低熵拟态前导包**：`PreambleMode`（`MimicQuic` / `MimicStun` / `MimicDns` / `AdaptiveLowEntropy`），放弃纯随机高熵首包垃圾包；
  - **无状态 `h4` DoS Cookie**：时间片轮转 `BLAKE3` 绑定源 IP；
  - **受限动作树 Pareto 演化（`ActionTree` + `ParetoEvolutionEngine`）**：借鉴 Geneva 理论，同时权衡隐蔽性、延迟与可靠性，硬性锁死 `MAX_TREE_DEPTH=3`、`MAX_TREE_NODES=6`、`MAX_TOTAL_AMPLIFICATION=4`；
  - **keyed-BLAKE3 `udphop` 时间片端口跳跃**：含切换边界宽限期重叠窗口，可通过 `--udp-hop-range` / `--udp-hop-interval` 启用。
- **跨境信令与内置分流 `StealthTLS v2`**（`crates/core-stealthtls`）：
  - **真实 FIPS 203 `ML-KEM-768 + X25519` 混合后量子握手**（纯 Rust `fips203 = "0.5"`，抵御 HNDL 录包解密）；
  - **主动探测透明回落**：非法/探测连接透明转发真实 HTTPS `fallback_addr` 并动态校准飞行包长分布；
  - **首 6 帧有界 IAT 微抖动**：`iat_jitter_ms`（`0..=40ms`，默认 `0` 向后兼容），稳态大流量零损耗；
  - **全双工多路流式 `builtin_split`**：`SplitStreamOpen/Data/Close`（默认关闭，单连接 `32` 流、`16 KiB` 分片、连接前与 DNS 后双重 SSRF 拦截）。

### 3. 境内管理面板、子 CA 委托与组级 ACL
- **统一 Web 控制台（`apps/panel-web` + `apps/client-web`，纯原生零构建）**：
  - 顶层一键切换「客户端连接与诊断」(`#client`) 与「管理员控制台与路由」(`#admin`)；
  - 零依赖 **ISO/IEC 18004 QR SVG 二维码**生成器 + 可逆 **`VM1-<base64url>-<crc16>` 短邀请码**（与 Python 客户端逐比特互操作）；
  - 浏览器端纯 WebCrypto `BLAKE3-256 + Ed25519` 零知识签名，`PolicyDocument` 支持单调 `epoch` 防回滚、`subnet_routes` CIDR 冲突重映射、MagicDNS（`*.vm.local`）与 `split_rules`；
  - `v0.1.10-dev` 新增 **`SubCaCert` 子 CA 签发/验签/过期/吊销** 与 **`GroupAclRule` 设备分组及端口级 ACL**（空字段省略，100% 兼容旧版策略签名摘要）。

### 4. Windows 原生 Python + Qt（PySide6）桌面客户端（Beta）
- 位于 `apps/desktop-win/`，独立 `.venv`（Python 3.11 + `PySide6`），日常使用**无需打开浏览器**：
  - 桌面快捷方式 `VeilMesh.lnk` 经纯 ASCII `run-gui.vbs` 无黑框启动，支持系统托盘常驻、单实例唤醒与右上角红色 **「彻底退出」**（兜底回收后台 `veilmesh-daemon.exe`）；
  - **一键 UAC 提权重启**（「启用虚拟网卡（提权重启）」）、原子持久化 `data/ui_settings.json` 与自动还原窗口/出口偏好；
  - **可视化「拓扑与监控」页**：原生 `QPainter` 径向拓扑图（绿实线直连 / 黄虚线国内中继 / 灰虚线境外打洞服）+ 60 点 RTT/速率双折线图；
  - 纯 Python 零依赖 QR 码渲染、`*.vm.local` 域名复制、异步一键 Ping 测速、竞争代理 TUN（Clash/Mihomo/sing-box）和平共存横幅与一键脱敏诊断包导出。

### 5. OpenWrt / iStoreOS 透明出口管控
- 位于 `openwrt/`：适配 OpenWrt 23.05/24.10 及 iStoreOS 现代 JS LuCI 界面（`luci-app-veilmesh`）；
- 解密出口流量透传至 OpenWrt 正常 LAN/FORWARD 流程，配合 `SO_MARK`（默认 `0x564D`）与 `openclash-bypass-hook.sh`，与 OpenClash / PassWall / Tailscale / EasyTier 零回归和平共存；
- `veilmesh-fw4.sh` 支持幂等 **`wan-recheck`**（WAN 重拨后缺失即补，不碰无关链）与 **`--exclude-lan-cidr`** 自定义局域网绕过；
- LuCI 概览页展示 `node_class`、`peer_relay`、`lan_discovered_peers`、`relay_refused`、`port_mapping`、`action_tree`、`udp_hop`、`acl_denied_packets` 及 **「一键体检 fw4 / OpenClash 共存」** 按钮。

---

## 仓库目录结构

### Rust 工作区（10 个 Crate）
| 目录 | 职责 |
| :--- | :--- |
| `crates/core-identity` | Ed25519/X25519 身份、双栈虚拟 IP 派生、`PolicyDocument`、`InviteUri`、`SubCaCert` 与 `GroupAclRule` |
| `crates/core-obfudp` | `ObfUDP v3` 掩码包头、`2048-bit` 防重放、`PreambleMode`、`h4` Cookie、`ActionTree` Pareto 基因引擎与 `udphop` |
| `crates/core-stealthtls` | `StealthTLS v2`（FIPS 203 `ML-KEM-768 + X25519`）、首 6 帧 IAT 微抖动、主动探测透明回落与包长校准 |
| `crates/core-nat` | IPv6 优先、双端口 STUN、Low-TTL Opener、Birthday Paradox、加密 LAN 自发现 (`lan_discovery.rs`) 与 NAT-PMP/UPnP (`portmap.rs`) |
| `crates/core-mesh` | `PolicySyncState` Gossip、Dijkstra SPF、动态国内 Peer Relay、`relay_opt_out`、`TopologyLsa` 与 CIDR 双向重映射 |
| `crates/core-netstack` | `FakeIpPool`、`MagicDnsRegistry` (`*.vm.local`)、RFC 1035 联合 DNS 解析与 `smoltcp` 用户态网络栈 |
| `crates/core-tun` | `TunDevice` 抽象、Windows `wintun.dll` 加载与竞争代理 TUN 三态检测、Linux `/dev/net/tun`、`SO_MARK` |
| `crates/core-ffi` | 统一自动发现/STUN/混淆打洞的轻量嵌入式运行时、C-ABI (`include/veilmesh.h`) 与 Android JNI（`<20 MiB` 内存预算） |
| `crates/rendezvous-server` | 零知识信令服务、双端口反射、默认禁用中继与 `mesh_relay_rejected` 审计、全双工流式 `builtin_split` |
| `crates/node-daemon` | 主守护进程、常驻打洞协调器、`VMTOP1`/`VMPCH1`、ACL 执行、本地 HTTP API 与静态托管、`closed_loop_e2e.rs` |

### 客户端、管理台、OpenWrt 与沙箱
- `apps/desktop-win`：Windows 原生 Python 3.11 + PySide6 Beta 桌面客户端（含 `install-shortcut.ps1`、`run-gui.vbs`、`stop.ps1`）
- `apps/panel-web`：统一 Web 控制台（管理端 + 客户端双标签、零依赖 `qrcode.mjs`、分组/ACL/子 CA 吊销）
- `apps/client-web`：独立轻量终端 Web 页面（`/client/`，兼容 `VM1-` 短码与路径诊断）
- `apps/android` / `apps/ios`：Android `VpnService` 与 iOS `NEPacketTunnelProvider` 工程（**待真机验证**）
- `openwrt`：`luci-app-veilmesh`、`veilmesh.init`、`veilmesh-fw4.sh`、`openclash-bypass-hook.sh`、静态 `musl`/`.ipk` 构建脚本
- `sandbox`：WSL2 `ip netns` 6 场景 P2P 矩阵、4 项对抗混沌测试、`AF_PACKET` DPI 审计、OpenClash 共存测试、Windows 活体探针
- `.github/workflows/{ci.yml, ios-xcframework.yml}`：多平台 CI 与串行 iOS XCFramework 构建

---

## 快速开始

### 1. Windows 原生桌面客户端（PySide6 Beta）
```powershell
# 1) 初始化隔离虚拟环境并安装 PySide6
py -3 -m venv apps\desktop-win\.venv
apps\desktop-win\.venv\Scripts\python.exe -m pip install -r apps\desktop-win\requirements.txt

# 2) 生成桌面快捷方式 VeilMesh.lnk（无黑框启动）
powershell -NoProfile -ExecutionPolicy Bypass -File apps\desktop-win\install-shortcut.ps1
```
双击桌面 **`VeilMesh`** 图标即可启动；如需创建虚拟网卡（WinTUN）与接管系统路由，点击窗口顶部 **「启用虚拟网卡（提权重启）」**（弹一次 UAC）。

### 2. OpenWrt / iStoreOS 路由器安装
从 [Releases](https://github.com/deancyl/veilmesh/releases) 下载 `veilmesh_<ver>_x86_64.ipk` 与 `luci-app-veilmesh_<ver>_all.ipk`：
```sh
opkg install --force-reinstall veilmesh_<ver>_x86_64.ipk luci-app-veilmesh_<ver>_all.ipk
/etc/init.d/veilmesh restart
```
安装后在 LuCI 界面配置共享邀请链接，并可点击 **「一键体检 fw4 / OpenClash 共存」** 核查规则状态。

### 3. 境外 VPS 打洞辅助节点（仅协助信令与 STUN，不扛数据流量）
```sh
./veilmesh-rendezvous \
  --listen 0.0.0.0:8443 \
  --fallback-addr www.microsoft.com:443 \
  --reflector-ports 3478,3479
# 默认 --allow-mesh-relay=false、--enable-split-outbound=false
```

### 4. 本地构建与测试
```powershell
# Rust 全量测试
cargo test --workspace

# Web 前端测试
node --test apps/panel-web/tests/panel.test.mjs apps/client-web/tests/client.test.mjs

# Windows PySide6 客户端测试（离屏模式）
$env:QT_QPA_PLATFORM='offscreen'
apps\desktop-win\.venv\Scripts\python.exe -m unittest discover -s apps\desktop-win\tests -v

# 隐私与密钥泄漏门禁
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/privacy-scan.ps1
```

```sh
# WSL2 隔离内核沙箱测试（不影响宿主机网络）
sh sandbox/test-decentralized-p2p-matrix.sh
sh sandbox/test-adversarial-p2p-dpi.sh
sh sandbox/test-dpi-stealth-audit.sh
sh sandbox/test-nftables-openclash.sh
```

---

## 验证状态总览（严格诚实分级）

完整证据与细节见 [VERIFICATION_MATRIX.md](docs/VERIFICATION_MATRIX.md)：

### 已实测通过（自动化 / WSL2 内核沙箱 / 局域网真机）
- **Rust Workspace (`10` crate)**：**186 passed, 0 failed, 1 ignored**（0 Rust warnings）
- **Web 前端 (`node --test`)**：**26/26 passed**
- **Windows PySide6 Beta 客户端 (`unittest`)**：**21/21 passed**（含与 JS `qrcode.mjs` 逐比特二维码互操作）
- **WSL2 6 场景去中心化 P2P 内核矩阵**（`sandbox/test-decentralized-p2p-matrix.sh`）：**PASS=6 FAIL=0**（离线 LAN、双 Cone 断 VPS 存活、步进对称 NAT、双硬随机对称 NAT 借道国内中继且境外 VPS 数据面增量 `0B`、离线 VPS `VMPCH1` 快连后升、WAN IP 切换漫游）
- **WSL2 4 项极端对抗与混沌测试**（`sandbox/test-adversarial-p2p-dpi.sh`）：**PASS=4 FAIL=0**（双中继 `kill -9` 故障切换、150ms/8%丢包/5%乱序弱网 128 KiB 逐字节一致、64 个伪造/重放 `LanBeacon` 拦截、DPI 审计）
- **WSL2 DPI 抓包审计**（`sandbox/test-dpi-stealth-audit.sh`）：**PASS=14 FAIL=0**（`TCP_HITS=0`、`UDP_HITS=0`、香农熵 `7.98+`）
- **WSL2 OpenWrt `nftables` / OpenClash 共存**（`sandbox/test-nftables-openclash.sh`）：**PASS=22 FAIL=0**
- **Windows 实进程探针**（`sandbox/test-windows-daemon-live.ps1`）：**PASS=12 FAIL=0**
- **真机联调**：物理 `iStoreOS 24.10.8` 已无损升级至 **`v0.1.9`**（OpenClash 共存零回归）；境外 VPS 已验证 `StealthTLS v2` 主动探测回落与 EasyTier 独立共存；Windows 管理员 `wintun.dll 0.14` 曾实测 ICMP 互通。
- **隐私门禁**（`scripts/privacy-scan.ps1`）：Git 追踪文件 **`PRIVACY_HITS=0`**。

### 实验性 / 待真机验证（严禁标为生产就绪）
- **Android / iOS 真机闭环**：`core-ffi` 已统一自动发现/STUN/混淆打洞并通过单测与 CI 交叉编译，但尚无物理手机签名、50 MiB Jetsam 与 Wi-Fi↔5G 切网实测。
- **长期真实 GFW 抓包对抗与跨运营商大样本穿透率**：尚缺 5G 热点 ↔ 多运营商宽带长期实网压测。
- **Windows 停用竞争代理 TUN 后的全流量出口长稳验证**：待实机专项验证。
- **物理 `iStoreOS 24.10.8` 升级 `v0.1.10` 及多插件（PassWall/HomeProxy）长稳回归**。

---

## 相关文档

- [更新日志（大白话 + 技术细节）](CHANGELOG.md)
- [验证矩阵（Verification Matrix）](docs/VERIFICATION_MATRIX.md)
- [弱点审计与演进蓝图](docs/WEAKNESS_AND_EVOLUTION_BLUEPRINT.md)
- [控制台与客户端架构设计](docs/CONSOLE_AND_CLIENTS_ARCHITECTURE.md)
- [线协议规范 v1](docs/wire-protocol-v1.md)
- [迭代日志](ITERATION_LOG.md)

## 许可证

[MIT](LICENSE)
