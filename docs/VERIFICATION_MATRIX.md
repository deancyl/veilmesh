# VeilMesh 验证矩阵（Verification Matrix）

> **核心铁律：未经实测验证的能力，严禁标注为「生产就绪（Production Ready）」。**  
> 本矩阵按证据等级严格分级：`已通过内核/系统沙箱验证`、`仅通过单元测试/回环仿真`、`实验性 / 待真机验证`。

最后更新：2026-12-29（`v0.1.10` Stage 3 隔离混沌与安全加固验收）

---

## 1. 已通过真机 / 内核沙箱 / CI 验证

| 组件 / 场景 | 验证环境 | 验证脚本 / 命令 | 实测结果 | 备注 / 发现 |
| :--- | :--- | :--- | :--- | :--- |
| **Stage 3 对抗与混沌验证矩阵（双中继故障切换 / 极端弱网 / 伪造信标 & 零中转 / DPI 审计）** | WSL2 Debian (`Linux 6.6.87.2-microsoft-standard-WSL2`), 隔离 `ip netns` + 静态 musl `veilmesh-daemon` (`6.9M`) + `rendezvous-server` (`4.1M`, `v0.1.10`) | `sh sandbox/test-adversarial-p2p-dpi.sh [all\|1..4]` | **PASS=4 FAIL=0**（Adv-2..4 首轮全绿，Adv-1 补 3s 收敛稳态窗复测 **10/10 0% 丢包**） | **Adv-1 (双中继故障切换混沌)**：双硬随机 SymNAT + 双 `--node-class domestic-peer`（端口转发 NAT），`kill -9` 在用活跃中继（首轮 `vm_r1` / 复测 `vm_r2`）后 `VMTOP1` 死链驱逐并自动切换至存活中继（`survivor relayed_packets delta=40`，中继切换期间持续 ping 收到 `8–9/20`；稳态复测 `10/10` ICMP `0%` 丢包 `avg=0.902ms`；首轮无稳态等待紧接测试曾为 `6/10`）；**Adv-2 (极端弱网)**：`tc netem delay 150ms 40ms loss 8% reorder 5%` 下 `ObfUDP v3`（2048-bit 防重放）存活，`128 KiB` TCP 双向校验精确一致 `BYTES=131072 FNV=d3549dc5`、`8/10` ICMP（`avg=115.813ms`）；**Adv-3 (伪造信标抗性 & 零中转硬约束)**：向 `vm_lan_a:21027` 注入 64 个篡改/截断/重放 UDP 包后 `lan_discovered_peers=0`、`active_sessions=0`、`health=200`；`rendezvous-server` 启动日志确认 `allow_mesh_relay=false`；**Adv-4 (DPI 审计)**：见下方 DPI 行。 |
| **GitHub Actions CI 多平台构建与测试** | GitHub Hosted (`ubuntu-latest` / `windows-latest` / `macos-latest`) | Run `52336588209` (`v0.1.4`) | **7/7 Job 全绿（`success`）** | 含 `Build iOS XCFramework (unsigned)`、`Build Android core-ffi (arm64-v8a)`、`Build OpenWrt Static musl & IPK`、`Rust Workspace Tests (ubuntu-latest)`、`Rust Workspace Tests (windows-latest)`、`Panel Web Tests`、`Privacy & Secret Leak Gate`。 |
| **DPI 抗审查抓包审计（`StealthTLS v2` 真 ML-KEM-768 + 无特征变长打洞包 + `ObfUDP v3` 掩码包头/低熵前导 + 新信标/控制帧）** | WSL2 Debian (`Linux 6.6.87.2-microsoft-standard-WSL2`), 3 隔离 `ip netns`, 静态 musl `veilmesh-rendezvous` (`4.1M`) + 双 `veilmesh-daemon` (`6.9M`, `v0.1.10`) | `sh sandbox/test-dpi-stealth-audit.sh`（内置零依赖 C `AF_PACKET` 抓包分析器） | **PASS=14 FAIL=0**（exit 0） | `v0.1.10` 新编译 musl 复测（Adv-4 / 独立直跑双一致）：独立直跑 **`TCP_HITS=0`** (`21 pkts / 10947B`)、**`UDP_HITS=0`** (`87 pkts / 24293B`)、香农熵 **`7.9871 bits/byte`**（`>= 7.2`）、`distinct=72`；Adv-4 内嵌复测 **`TCP_HITS=0`** (`32 pkts / 13920B`)、**`UDP_HITS=0`** (`105 pkts / 27045B`)、香农熵 **`7.9803 bits/byte`**、变长 `min=29 max=1008 mean=257.57 stdev=255.14 distinct=79`（`>= 30`）；主动探测（HTTPS curl、128B 随机垃圾、TLS 1.2）100% 透明回落或静默关闭。 |
| **去中心化 P2P 闭环 6 场景实进程内核矩阵** | WSL2 Debian (`Linux 6.6.87.2`), 2~7 隔离 `ip netns`, 真实 `/dev/net/tun`、`bridge`、`nftables v1.1.3`（零 `--peer`、零手工路由） | `sh sandbox/test-decentralized-p2p-matrix.sh [all\|1..6]` | **PASS=6 FAIL=0**（exit 0） | 已修复原 Case 4/Case 6 两处真实问题并复测全绿：**Case 1 (离线纯 LAN 加密信标发现)** PASS（无 VPS，`lan_discovered_peers=1/1`，`10/10` ICMP `0%` 丢包 `avg=0.637ms`）；**Case 2 (双 Cone NAT + `kill -9` 境外 VPS 存活)** PASS（`20/20` ICMP `0%` 丢包 `avg=0.620ms`）；**Case 3 (增量 Symmetric NAT C `+2` 步长转发器 + Cone NAT)** PASS（实测 `40000/40002/40004/40006`，`10/10` ICMP `0%` 丢包 `avg=0.777ms`）；**Case 4 (双硬随机 Symmetric NAT `masquerade fully-random` + 国内动态中继 `--node-class domestic-peer` + `dnat` 端口转发模拟 UPnP/公网家宽)** PASS（双方实测 `nat=SymmetricRandom`、`allow_mesh_relay=false`、`VMTOP1` 动态建链 `10/10` ICMP `avg=0.891ms`、256 KiB TCP `FNV=258c9dc5` 双向一致、`vm_r relayed_packets=331`、**境外 VPS 数据面增量 `0B` `< 8 KiB`**）；**Case 5 (VPS 离线 Connect-Fast-Then-Upgrade)** PASS（`kill -9` VPS + `nft` 丢弃直连 UDP 后 `via_relay=true` `8/8` ping，删规则后 `VMPCH1` 升回 `via_relay=false` `8/8` ping）；**Case 6 (WAN IP 切换漫游)** PASS（`198.51.100.2→198.51.100.3` 后经 `LOW_TTL_OPENER_DELAY=450ms` + 确定性 `FAILED_PUNCH_BACKOFF` 领航退避 + 死链驱逐清理 `EndpointSelector`/`known_peers` 成功重建会话，**`10/10` ICMP `0%` 丢包 `avg=0.551ms`**）。 |
| **全链路实进程双 NAT + 弱网 + 出口节点闭环** | WSL2 Debian (`Linux 6.6.87.2`), 5 隔离 `ip netns` (`vm_cli` ↔ `vm_nat_a` ↔ `vm_wan` ↔ `vm_nat_b` ↔ `vm_exit`), `tc netem delay 40ms 10ms loss 3%` | `sh sandbox/test-full-closed-loop-netns.sh`（原版未修改 `openwrt/veilmesh-fw4.sh` + `openclash-bypass-hook.sh`） | **PASS=16 FAIL=0**（exit 0） | 基于 `v0.1.6`（含 `ObfUDP v3` 掩码包头、`ObfGenome` 在线演化、真 FIPS 203 `ML-KEM-768`、`IP_TTL=2` Low-TTL Opener、`postrouting` 顺序修复）复测：零 `--peer` 自动建链、`15/15 ICMP`（0% 丢包, `avg=41.559ms`）、HTTP 经 `vm_exit` 访问 `vm_wan:8080` 返回 `VEILMESH_WAN_TARGET_OK src=203.0.113.2`、退场 `table inet veilmesh` 与 `vm0` 清理无残留。 |
| **启发式防抖多路径选路 + 竞争 TUN 检测 + 真实 `POST /api/client/exit`** | Windows 11 (`veilmesh-daemon.exe v0.1.3`) ↔ 境外 VPS ↔ `iStoreOS 24.10.8` (`v0.1.3`) | 22 秒零 `--peer` `--join-uri` 实网自闭环 + `POST /api/client/exit` + `scripts/vps-doctor.sh` | **PASS**（已实测） | 延迟由 `514ms` 降至 **`3–5ms`**（`lan_physical`, `score=994`），22s 内 **0 次抖动/0 次重复打洞**；自动检测出本机 `198.18.0.2` 竞争代理 TUN 并输出大白话提示；`POST /api/client/exit` 实调 `200 OK`；VPS `vps-doctor.sh` 输出 **`OK=11 WARN=0 FAIL=0`**（本轮因环境未注入 VPS 连接别名/IP，未重复直连 VPS）。 |
| **全自动零知识信令 + 真实公网 STUN + 打洞闭环（零 `--peer`）** | Windows 11 (`veilmesh-daemon.exe --tun-mode mock`) ↔ 境外 VPS (`Ubuntu 18.04`, `StealthTLS v2` TCP `8443` + `DualPortReflector` UDP `3478/3479`) ↔ `iStoreOS 24.10.8` (`--tun-mode auto`) | 双方**仅配共享 `--join-uri`**（含 `spk`/`sni`/`nk`，零手动 `--peer`） | **PASS**（已实测） | ① 公网 UDP `3478/3479` STUN 反射全通；② OpenWrt 出站带 `SO_MARK=0x564d` 绕过 OpenClash 经 `StealthTLS v2` 注册至零知识 `network_bucket`；③ 双端双向打洞约 **6s** 完成 `ObfUDP v2` Noise_IK 建链。 |
| **真机 OpenWrt 部署与零回归 (`iStoreOS 24.10.8`)** | `iStoreOS 24.10.8` / `Linux 6.6.144 x86_64`（局域网参考路由器） | `opkg install --force-reinstall veilmesh_0.1.2_x86_64.ipk luci-app-veilmesh_0.1.2_all.ipk` + UCI `join_uri` + `/etc/init.d/veilmesh restart` | **PASS**（已实测） | **`nft list table inet veilmesh`** 完整加载成功（TCP MSS `rt mtu` 钳制 + `iifname "vm0"` v4/v6 `masquerade`）；`vm0` (`10.196.42.139/16`)、`tun_active=true`、`meta mark 0x564d return` 置顶 `openclash_output` / `openclash_mangle_output`，OpenClash/Tailscale/EasyTier/`br-lan` 零回归。 |
| **Windows 真实 Wintun `0.14` ↔ OpenWrt 跨主机隧道** | Windows 11 (管理员, `veilmesh-daemon.exe --tun-mode auto`, `wintun.dll 0.14`) ↔ `iStoreOS 24.10.8` (`--tun-mode auto`) | 零 `--peer` `--join-uri` + `ping -n 4 10.196.42.139` | **PASS（ICMP Echo Reply 实通）** | 经境外 VPS 零 `--peer` 自动打洞后收到真实 `Reply from 10.196.42.139: bytes=32 TTL=64`；已加入启发式防抖选路 + `detect_competing_tun_proxy()` 提示本机竞争代理 TUN。 |
| **境外 VPS `StealthTLS v2` 跨国实网联调（与 EasyTier 独立共存）** | 境外 `Ubuntu 18.04.5 LTS` / `Linux 4.14.129 x86_64`（`veilmesh-rendezvous` 静态 musl，TCP `8443`） | `curl --noproxy '*' --resolve www.microsoft.com:8443:<VPS_IP>` + `e2e_rendezvous -- --ignored` | **PASS**（已实测） | 主动探测透明回落真实 `www.microsoft.com`；跨国 `StealthTLS v2` 握手与零知识信令通过（`stealthtls_hs_ms=668`, `register_rtt_ms=499`）；同机 `easytier-core`、`caddy`、`v2ray` PID 与端口 100% 未动。 |
| **双 NAT + WAN 弱网 + 策略路由 + `/dev/net/tun`** | WSL2 Debian (`Linux 6.6.87.2`, `uid=0`, `iproute2`, `nftables v1.1.3`, `tc`) | `sh sandbox/test-nat-netem-topology.sh` | **PASS=9 FAIL=0**（exit 0） | `/dev/net/tun` 可读写；5 个隔离 `ip netns` 经 `nftables masquerade` + `tc netem delay 40ms 10ms loss 3%` 实测 ICMP 8/8 连通（`rtt avg=42.939ms`），`ip rule add fwmark 0x564d lookup 100` 生效。 |
| **OpenClash 共存钩子 `openclash-bypass-hook.sh`** | WSL2 Debian (`Linux 6.6.87.2`, `nftables v1.1.3`, 隔离 `ip netns vm_openwrt_sim`) | `sh sandbox/test-nftables-openclash.sh` | **PASS=22 FAIL=0**（exit 0） | `v0.1.10`（含 `wan-recheck`、`--exclude-lan-cidr` 与 OpenClash 体检）复测全绿：`all.rp_filter=0`、`vm0.rp_filter=2`、6 条 OpenClash v4/v6 链均置顶单条 bypass、`--install-hook` 保留 Tailscale 与 `exit 0`。 |
| **Windows 实进程 Daemon 探针 (`veilmesh-daemon.exe`)** | Windows 11 PowerShell 5.1 | `powershell -NoProfile -ExecutionPolicy Bypass -File sandbox/test-windows-daemon-live.ps1` | **PASS=12 FAIL=0**（exit 0） | 实进程启动/健康探活 (`/api/health`、`status`、`doctor`、`routes`、`/index.html` 均 200)；3 种路径穿越 403；跨域 `Origin` 变更接口 403；退出 0 孤儿进程。 |

---

## 2. 仅通过单元测试/回环仿真

| 组件 / Crate | 验证方式 | 最近实测结果（`v0.1.7` `cargo test --workspace`） | 局限性说明 |
| :--- | :--- | :--- | :--- |
| `core-identity` | `cargo test` | **11 passed, 0 failed** | 签名/InviteUri/Policy 逻辑验证，不含真机时钟漂移测试。 |
| `core-mesh` (lib + `mesh_tests`) | `cargo test` | **2 + 5 = 7 passed, 0 failed** | 含 `SubnetRemapRule` 双向 CIDR 冲突重映射与 P1-5 动态国内 Peer Relay 升降级/境外排除单测。 |
| `core-nat` (lib + `nat_tests`) | `cargo test` | **2 + 10 = 12 passed, 0 failed** | 含无特征高熵打洞包（全运行期 0 明文 `VMP1`）与 `execute_birthday_paradox_punch` 多 socket 碰撞单测。 |
| `core-netstack` | `cargo test` | **20 passed, 0 failed** | 含 `MagicDnsRegistry` (`*.vm.local` A/AAAA) 与 `handle_combined_dns_query` 优先解析单测。 |
| `core-obfudp` | `cargo test` | **24 passed, 0 failed** | 含 ObfUDP v3 16B 包头掩码、`h1..h4` 动态范围、2048-bit 防重放、USENIX'23 低熵拟态前导、`h4` 无状态 Cookie、`ObfGenome`、`ActionTree` + Pareto 多目标演化（500 次变异/交叉越界 + 15 代模拟 DPI 收敛）与 keyed-BLAKE3 `udphop` 端口跳跃单测（v0.1.6 已在 WSL2 补真实 `AF_PACKET` 抓包验证）。 |
| `core-stealthtls` | `cargo test` | **10 passed, 0 failed** | 含真 FIPS 203 `ML-KEM-768` + X25519 混合握手、`ReplayCache` 定时清理与回落站点飞行包长校准单测（已在 WSL2 + VPS 补主动探测回落验证）。 |
| `core-tun` | `cargo test` | **16 passed, 0 failed** | Mock/抽象 TUN 接口与 Windows 竞争代理 TUN 三态检测单测，不含长期跨设备休眠/唤醒回归。 |
| `core-ffi` (`veilmesh_ffi`) | `cargo test` | **11 passed, 0 failed** | 已统一 P1-4 自动发现 / STUN / `core-nat` 混淆打洞 / `ObfUDP v3` 握手（零 C ABI 破坏，`pool_budget_bytes < 20 MiB`）；不含 Android/iOS 真机链接运行。 |
| `node-daemon` (lib + `closed_loop_e2e`) | `cargo test` | **18 + 21 = 39 passed, 0 failed** | 含 ObfUDP v3、`ObfGenome` 在线演化、`ActionTree`/Pareto 与 `udphop`、`p1_5_dynamic_domestic_peer_relay_bridges_double_hard_nat` 3 节点动态国内中继 E2E（严禁境外中转）、Birthday Paradox、MagicDNS/CIDR 重映射、全双工 `SplitTunnelStream` 与策略同步测试。 |
| `rendezvous-server` (`e2e_rendezvous`) | `cargo test` | **9 passed, 0 failed, 1 ignored** | 含全双工流式 `SplitStreamOpen/Data/Close`（128 KiB 逐字节核验 + 双重 SSRF 拦截 + 默认禁用）、双模 `verify_policy_put` 与 bucket 隔离单测；公网高并发压测待做。 |
| **Rust Workspace 合计** | `cargo test --workspace` | **186 passed, 0 failed, 1 ignored**（0 Rust warnings） | `v0.1.10` Stage 2（#211）含 `SubCaCert` / `GroupAclRule` / `VMTOP1` 防伪与邻居上限 / `RelayForward` TTL 钳制 / `acl_denied_packets` / `udphop` 活跃端口 / `core-stealthtls` 首包微抖动全量绿灯；WSL2 `test-adversarial-p2p-dpi.sh` **4/4 PASS**（Adv-1 稳态复测）。 |
| `apps/panel-web` + `apps/client-web` | `node --test` | **26 passed, 0 failed** | `v0.1.10` 复测通过（含 `node_groups`、`group_acls`、`revoked_sub_cas` CRUD、摘要兼容、QR SVG、可逆 `VM1-...` 短邀请码与双 Tab 控制台），不含真浏览器长期 E2E 交互回归。 |
| `apps/desktop-win` (原生 PySide6 Qt 客户端 Beta) | `unittest` (`QT_QPA_PLATFORM=offscreen`) | **21 passed, 0 failed** (`EXIT_CODE=0`) | `v0.1.10` 复测通过（含 `ui_settings.json` 原子持久化、纯 Python QR 与 `qrcode.mjs` 逐位互通、拓扑画布/折线图、脱敏诊断包、`relaunch_as_admin`、`*.vm.local` 域名复制）。 |
| `scripts/privacy-scan.ps1` | PowerShell 正则扫描 | **Git 追踪文件 `PRIVACY_HITS=0`** | 已清理 `apps/desktop-win/tests/test_qt_client.py` 中 3 处模拟用户路径；本地其余命中均位于 `.gitignore` 忽略目录（`apps/desktop-win/data/browser-profile/` 与 `config/keys/ss55500`）。 |

---

## 3. 实验性 / 待真机验证（严禁标为生产就绪）

以下项目**尚无物理真机或真实网络长期实测证据**，在所有文档、UI 与发布说明中均须标为 **Experimental / 待真机验证**：

1. **Android NDK APK 真机测试**：含 `aarch64-linux-android` 交叉编译产物打包 APK、`VpnService.protect()` 真机防回环、后台保活/切网（Wi-Fi ↔ 5G）与电量/内存占用实测。
2. **iOS Apple 签名 `NEPacketTunnelProvider` 真机测试**：含真机签名、Network Extension 50 MiB Jetsam 内存硬限压力实测、锁屏/唤醒与分流/DNS 行为验证。
3. **真实 GFW 长期抓包与高并发压测**：虽然已在 WSL2 `AF_PACKET` 与境外 VPS 完成首轮 `StealthTLS v2` / `ObfUDP v2` / 主动探测回落验证，但仍缺乏跨运营商 Symmetric NAT / CGNAT 大样本穿透率与真实 GFW 长期流量特征对抗压测。
4. **物理 OpenWrt 长期升级与多插件矩阵**：本轮已在 `iStoreOS 24.10.8` 完成基础部署与 `opkg` 验证，但需在后续将含 `postrouting` 顺序修复与 `IP_TTL=2` Opener 的新版本 `.ipk` 实装至路由器，补充 PassWall/HomeProxy 并存、WAN 重拨恢复与重启持久化长期回归。
