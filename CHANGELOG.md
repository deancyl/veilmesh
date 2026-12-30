# 更新日志（大白话版）

这里用通俗易懂的语言记录 VeilMesh 每个版本到底做了什么、修了什么坑、实测到了哪一步，以及哪些地方**还没在真机上跑过**（绝不虚标）。

---

## v0.1.10（2026-12-30）—— PySide6 原生客户端 Beta、子 CA/组级 ACL、OpenWrt 体检与对抗混沌验证

> **一句话总结**：Windows 原生 Python/Qt 客户端正式从 Alpha 雏形迈入 **Beta 实用版**（一键 UAC 提权、拓扑画布、延迟折线图、纯 Python QR 码、Ping 测速与脱敏排障包）；同步补齐 **子 CA 委托/吊销与组级 ACL**、**OpenWrt `wan-recheck` 与 LuCI 一键体检**、**StealthTLS 首 6 帧微抖动**、**`VMTOP1` 防伪与 TTL 钳制**，并通过 **WSL2 4 项极端对抗混沌测试（4/4 PASS）**，且完整重写了 `README.md`。

### 一、大白话解读：这版升级了什么？背后的技术怎么做？

1. **Windows PySide6 原生桌面客户端升级 Beta**
   - **白话**：不用再每次手动右键「以管理员身份运行」了——顶部直接给了 **「启用虚拟网卡（提权重启）」** 按钮（点一下弹 UAC 切管理员模式）；新增 **「拓扑与监控」** 页，直接看绿实线直连、黄虚线国内中继、灰虚线境外打洞服以及最近 60 个采样点的延迟/速率曲线；自动记住上次出口偏好和窗口位置，设备列表可一键复制 `*.vm.local` 或异步 Ping 测速，日志页支持一键导出自动脱敏的排障包。
   - **技术细节**：新增 `apps/desktop-win/{topology_widget.py, qr_widget.py}`，升级 `client_api.py` 与 `veilmesh_qt.py`（零新增第三方依赖）；原子持久化 `data/ui_settings.json`（`.tmp` + `fsync` + `os.replace` + `.corrupted` 保护）；纯 Python ISO/IEC 18004 QR 生成器与 `apps/panel-web/qrcode.mjs` 逐比特对齐；`export_sanitized_diagnostics` 自动抹除 `nk=`、`sig=`、`spk=`、Token 与用户路径。
2. **P2P 安全漏洞加固与运行时 `udphop` 目标端口**
   - **白话**：修掉了三个可能被恶意节点钻空子的口子：一是防止伪造拓扑广播欺骗路由或塞入海量假邻居，二是把中继转发的最大跳数锁死在 4 跳防放大成环，三是让组级 ACL 真的在收发包时生效拦下禁止访问的端口。
   - **技术细节**：`crates/node-daemon/src/{runtime.rs, state.rs}` 新增 `MAX_TOPOLOGY_NEIGHBORS = 32` 与 `VMTOP1` 源身份防伪（拒绝 `origin == local_node_id`、拒绝 1-hop `origin != sender_node`、拒绝覆盖已直连活跃邻居）；新增 `MAX_RELAY_TTL = 4`（超限丢弃并计入 `relay_refused`）；新增 `extract_ipv4_dst_port`、`current_policy` 同步与 `acl_denied_packets`（在 `handle_tun_outbound` 与 `handle_udp_inbound` 执行 `evaluate_group_acl`）；`resolve_peer_send_addr` 接入 `active_hop_target`。
3. **StealthTLS v2 首 6 帧有界 IAT 微抖动**
   - **白话**：在连接刚建立的前 6 个数据包里加一点随机微停顿，打乱固定发包时间间隔特征，稳态传大文件完全不减速。
   - **技术细节**：`crates/core-stealthtls/src/{padding.rs, stream.rs, lib.rs}` 新增 `MAX_IAT_JITTER_MS = 40`、`FIRST_FLIGHT_JITTER_FRAMES = 6` 与 `PaddingScheme::iat_jitter_ms`（默认 `0ms` 向后兼容）。
4. **境内管理面板：子 CA 授权/吊销与组级 ACL**
   - **白话**：管理员现在可以把设备分组（例如「家里」「手机」「办公」），按优先级设置哪组能访问哪组的哪些端口；同时支持签发带有效期的子 CA 和单独吊销子 CA，不用为了一个小权限变更重建根密钥。
   - **技术细节**：`crates/core-identity/src/{keys.rs, policy.rs, lib.rs}` 新增 `SubCaCert`（`issue_sub_ca` / `verify`，校验有效期与 `veilmesh-sub-ca-v1` 域签名）、`GroupAclRule` 与 `PolicyDocument::evaluate_group_acl`；新字段均采用 `skip_serializing_if` 空省略，100% 兼容旧版策略 Ed25519 签名摘要；`apps/panel-web/` 新增分组/ACL/子 CA 吊销管理卡片。
5. **OpenWrt 透明出口打磨与 LuCI 一键体检**
   - **白话**：宽带重拨（WAN 重连）后防火墙规则万一被冲掉，可以幂等自愈补回且绝不碰 OpenClash / Tailscale 的规则；LuCI 概览页现在也能直接看节点角色、中继转发、局域网自发现、拒转计数、UPnP 映射、基因动作树和端口跳跃状态，并点一下做共存体检。
   - **技术细节**：`openwrt/veilmesh-fw4.sh` 新增幂等 `wan-recheck`（支持 `--dry-run`）与 `--exclude-lan-cidr`；`openwrt/luci-app-veilmesh/root/www/luci-static/resources/view/veilmesh/overview.js` 补全 `v0.1.9+` 状态展示与「一键体检 fw4 / OpenClash 共存」RPC 按钮。
6. **完整重写 `README.md`**
   - 同步至最新架构、10 个 Rust Crate、PySide6 客户端、OpenWrt `.ipk` 安装、VPS 部署与诚实验证矩阵总览。

### 二、实测验证汇总

- **Rust Workspace (`cargo test --workspace`)**：**186 passed, 0 failed, 1 ignored**，0 Rust warnings（含 `core-identity` 13/13、`core-stealthtls` 13/13、`node-daemon` 19+28）。
- **Web 前端 (`node --test`)**：**26/26 passed, 0 failed**。
- **Windows PySide6 Beta 客户端 (`QT_QPA_PLATFORM=offscreen`)**：**21/21 passed, 0 failed**（含与 JS `qrcode.mjs` 逐比特二维码互操作）。
- **WSL2 4 项极端对抗与混沌测试 (`sandbox/test-adversarial-p2p-dpi.sh`)**：**PASS=4 FAIL=0**
  - Adv-1 双中继 `kill -9` 故障切换：自动切换至存活中继，稳态 `10/10` ICMP `0%` 丢包（`avg=0.902ms`）
  - Adv-2 极端弱网（`150ms ±40ms / 8% 丢包 / 5% 乱序`）：`128 KiB` TCP 校验一致（`FNV=d3549dc5`），`8/10` ICMP
  - Adv-3 伪造信标注入与零中转硬约束：64 个篡改/截断/重放 `LanBeacon` 全拒收（`lan_discovered_peers=0`、`health=200`）
  - Adv-4 严格统计 DPI 审计：**PASS=14 FAIL=0**（`TCP_HITS=0`、`UDP_HITS=0`、香农熵 `7.9803`、`distinct=79`）
- **WSL2 OpenWrt `nftables` / OpenClash 共存 (`sandbox/test-nftables-openclash.sh`)**：**PASS=22 FAIL=0**。
- **隐私脱敏门禁 (`scripts/privacy-scan.ps1`)**：已清理 `test_qt_client.py` 中 3 处模拟用户路径，干净暂存仓 **`PRIVACY_HITS=0`**。

---

## v0.1.9（2026-12-29）—— 去中心化 P2P 全角度闭环（离线局域网自发现、UPnP/NAT-PMP、真实多跳国内中继、快连后升与漫游根治）

> **一句话总结**：把「去中心化、境外节点仅协助打洞」从进程内单测彻底推进到 **WSL2 6 场景真实多进程内核沙箱 6/6 全绿**——断掉境外服务器同局域网也能 1 秒自发现直连、双硬随机对称 NAT 经 `VMTOP1` Gossip 自动借道国内普通节点（**境外 VPS 数据面增量 `0B`**）、离线 VPS 下直连恢复自动无感升回直连，并抓出且根治了 **4 个 Linux `nf_conntrack` / 切网漫游真 Bug**。

### 一、大白话解读：这版升级了什么？背后的技术怎么做？

1. **Syncthing 式离线局域网加密自发现**
   - **白话**：以前只要境外打洞服务器断了，哪怕两台设备就插在同一个路由器上也互不相认。现在用网络密钥加密的 UDP 广播/定向子网广播做零服务器局域网自发现，抓包看不到明文特征或设备编号，**断网/无 VPS 时 1 秒内就能自动直连**。
   - **技术细节**：新增 `crates/core-nat/src/lan_discovery.rs`（`LanBeacon`、`encode_lan_beacon`/`decode_lan_beacon`、`compute_broadcast_targets`，`net_tag (8B) || nonce (12B) || ChaCha20-Poly1305`，`±60s` 防重放）；`node-daemon` 新增 `--lan-discovery-port`（默认 `21027`）与 `--disable-lan-discovery`，独立于 Rendezvous 启动。
2. **纯 Rust 主动 NAT 端口映射（NAT-PMP + UPnP-IGD）**
   - **白话**：如果家里路由器支持 UPnP 或 NAT-PMP，启动时会主动请路由器开一个公网 UDP 映射端口，把难连的 NAT 直接变成直连可达节点；路由器不支持时 `2.5s` 内静默跳过，绝不卡启动。
   - **技术细节**：新增 `crates/core-nat/src/portmap.rs`（零新增外部 crate，先试 RFC 6886 NAT-PMP `<=1.0s`，回退 UPnP-IGD SSDP/SOAP `<=1.5s`），`node-daemon` 新增 `--disable-portmap` 并把映射结果注入候选地址与 `GET /api/status` 的 `port_mapping`。
3. **真实多跳拓扑 Gossip `VMTOP1` + 常驻打洞协调器 + 15s 死边清理**
   - **白话**：之前「国内动态 Peer Relay」只过了手工注入拓扑的单测；这版补上了真正的邻接可达性 Gossip（`VMTOP1`）、真实双向 Ping/Pong 延迟测算和常驻打洞协调器，让双硬 NAT 设备在真实多机环境里**零人工配置自动发现健康国内中继**，并在对端失联 `15s` 后干净剔除死边。
   - **技术细节**：`core-mesh` 新增 `LinkStats::has_rtt_sample()`、`relay_opt_out` 与 `TopologyLsa`/`NeighborLink`；`node-daemon` 将 `spawn_punch_coordinator_loop` 从 `rendezvous_client` 解耦常驻，启动及 `/api/join` 时同步写入 `punch_network_key`；新增 9B Ping/Pong `Keepalive`、`VMTOP1` 泛洪/去重/45s 过期、`evict_dead_links` 原子清理 `router` + `SessionTable` + `peer_endpoints` + `known_peers`。
4. **离线 VPS 下「快连后升」与带内协同打洞 `VMPCH1`**
   - **白话**：直连被挡住时先经国内中继秒通不断网；后台隔一会儿通过国内中继发 `VMPCH1` 协同探测，**哪怕境外打洞服务器已经离线，只要直连条件恢复就能无感热切回直连**。
   - **技术细节**：`crates/node-daemon/src/runtime.rs` 新增 `InbandPunchCoord`（前缀 `VMPCH1`）与退避升级循环（`VEILMESH_UPGRADE_BASE_SECS`），通过常驻打洞协调器与共享 `udp_sock` 收发解复用，严禁抢包。
5. **境外节点零中转双端硬锁**
   - **白话**：从信令服和守护进程两端把红线锁死：任何被标记为 `overseas-rendezvous` 的境外节点一律拒绝转发 `RelayForward` 与 `VMPCH1` 数据帧，并记录拒绝计数。
   - **技术细节**：`rendezvous-server` 新增 `mesh_relay_rejected` 计数与 `warn!` 审计日志；`node-daemon` 新增 `--node-class domestic-peer|domestic-relay|overseas-rendezvous` 并在转发入口硬拦截计入 `relay_refused`。
6. **真沙箱抓出并根治的 4 个 Linux `nf_conntrack`/漫游真 Bug**
   - **技术细节**：
     - `stun_refresh_tick`/`net_check_tick` 改用 `IP_TTL=2` opener 通知公网对端（避免普通 TTL 帧污染新 NAT 映射）；
     - `EndpointSelector::clear_incumbent()` + `pkt.roamed` 无条件刷新 `peer_endpoints`（根治 LAN→4G / 换 IP 回程黑洞）；
     - `evict_dead_links` 在信令在线时剔除死对端 `known_peers`，停止刷新已中毒的 `UNREPLIED` conntrack；
     - `PunchSync` 引入退避与双端 `local_node_id < peer_id` 选主，并将 `LOW_TTL_OPENER_DELAY` 由 `120ms` 调至 `450ms`（覆盖真实 `156ms` 跨网信令 RTT）。

### 二、实测验证汇总

- **WSL2 6 场景真实多进程内核沙箱（`sandbox/test-decentralized-p2p-matrix.sh`）**：**PASS=6 FAIL=0**
  - Case 1 离线纯 LAN 自发现：`10/10` ICMP `0%` 丢包（`avg=0.637ms`）
  - Case 2 双 Cone NAT + `kill -9` 境外 VPS 断联存活：`20/20` ICMP `0%` 丢包（`avg=0.620ms`）
  - Case 3 步进对称 NAT（C `+2` 转发器）+ Cone NAT：`10/10` ICMP `0%` 丢包（`avg=0.777ms`）
  - Case 4 双硬随机对称 NAT（`masquerade fully-random`）+ 国内普通节点 `vm_r`（`VMTOP1` 动态晋升）+ 境外 VPS：`10/10` ICMP（`avg=0.891ms`），**256 KiB TCP `FNV=258c9dc5` 一致**，`vm_r relayed_packets=331`，**境外 VPS 数据面增量 `0B`**
  - Case 5 离线 VPS 快连后升：`via_relay=true` `8/8` 通 → `VMPCH1` 升回 `via_relay=false` `8/8` 通
  - Case 6 内核原生 WAN IP 切换漫游（`198.51.100.2 → 198.51.100.3`）：零重启恢复，`10/10` ICMP `0%` 丢包（`avg=0.551ms`）
- **WSL2 DPI 抓包审计（`sandbox/test-dpi-stealth-audit.sh`）**：**PASS=14 FAIL=0**（`TCP_HITS=0`，`UDP_HITS=0`，香农熵 `7.9797`）。
- **Windows 全量单测 (`cargo test --workspace`)**：**0 failed, 0 Rust warnings**。
- **隐私脱敏门禁 (`scripts/privacy-scan.ps1`)**：干净暂存仓 **`PRIVACY_HITS=0`**。

---

## v0.1.8（2026-12-29）—— 原生 Python/Qt 桌面端、P2 动作树/udphop/扫码控制台与 P1-4/P1-5 闭环

> **一句话总结**：Windows 日常使用彻底告别浏览器，迎来零黑框 **Python 3.11 + PySide6 原生桌面客户端**（带系统托盘、单实例唤醒、红色「彻底退出」强杀后台与桌面快捷方式）；同步落地 **P2-1 受限动作树 Pareto 基因引擎**、**P2-2 `udphop` 端口跳跃**、**P2-4 零依赖二维码 SVG 与 `VM1-` 短码统一 Web 控制台**、**P1-4 `core-ffi` 自动发现/打洞统一**以及 **P1-5 国内动态 Peer Relay（绝不走境外节点）**。

### 一、大白话解读：这版新增了什么？背后的技术怎么做？

1. **Windows 原生 Python + Qt（PySide6）桌面客户端**
   - **白话**：以前双击图标会打开浏览器页面，日常用起来不如原生软件顺手。现在用独立的 Python 3.11 + PySide6 做了深色原生客户端，支持系统托盘后台常驻、重复双击唤醒已有窗口、右上角红色 **「彻底退出」** 一键停止/强杀后台服务；「连接与入网」可直接粘贴完整链接或 `VM1-...` 短码预览入网，遇 Clash/Mihomo/sing-box 代理 TUN 时会弹出和平共存横幅并支持一键切回仅组网。
   - **技术细节**：新增 `apps/desktop-win/{veilmesh_qt.py, client_api.py, requirements.txt, install-shortcut.ps1, .gitignore}` 与 `tests/test_qt_client.py`；`run-gui.vbs` 保持纯 ASCII 无 BOM，优先无窗口拉起 `.venv\Scripts\pythonw.exe veilmesh_qt.py`；`DaemonManager::stop_managed_daemon(force_all=True)` 兜底回收外部启动的 `veilmesh-daemon.exe`；`连接与入网` 采用 `QScrollArea` 防止低分辨率裁剪。
2. **P2-1：受限动作树 + Pareto 多目标基因演化引擎**
   - **白话**：基因引擎从“调几个数字参数”升级为像 Geneva 一样的**受限动作树**（前导拟态、变长填充、微抖动、控制帧冗余、前缀拆分），并且不再只盯单一分数，而是同时权衡**隐蔽性、延迟、可靠性**三条目标，在模拟 DPI 状态机下 15 代内就能自动收敛出可穿透组合，同时硬性锁死树深度/节点数/放大倍数防死循环或发包放大。
   - **技术细节**：`crates/core-obfudp/src/genome.rs` 新增 `ActionNode`、`ActionTree`（`MAX_TREE_DEPTH=3`、`MAX_TREE_NODES=6`、`MAX_TOTAL_AMPLIFICATION=4`）、`ParetoObjectives`、`evaluate_pareto` 与 `ParetoEvolutionEngine`（非支配前沿 + 拥挤度排序 + 精英保留）；保留原有 `ObfGenome`/`EvolutionaryEngine` 100% 向后兼容；`GET /api/status` 透出 `obf_genome.action_tree` 与 `obf_genome.pareto_front_size`。
3. **P2-2：BLAKE3 时间片 `udphop` 端口跳跃**
   - **白话**：针对单端口限速或特征聚簇，新增基于共享密钥的时间片端口跳跃表。双方不用额外协商就能在约定时间窗口里同步换端口，而且在切换边界留有宽限期重叠窗口，时钟差几秒或在途老包也不会丢。
   - **技术细节**：新增 `crates/core-obfudp/src/udphop.rs`（`UdpHopConfig`、`UdpHopSchedule`），使用 `BLAKE3_keyed(psk, "veilmesh-udphop-v1" || epoch_le)` 确定性派生端口与 `valid_ports_at` 边界重叠集；`node-daemon` 新增可选 `--udp-hop-range <START-END>`、`--udp-hop-interval <SECS>`，并在 `GET /api/status` 透出 `udp_hop` 状态。
4. **P2-4：统一 Web 控制台 + 零依赖二维码 SVG + `VM1-` 短码 + 实时路径诊断**
   - **白话**：网页端把「客户端连接与诊断」和「管理员控制台与路由」合二为一（顶部一键切换），管理员生成邀请码时会直接画出**可扫码的二维码**和更短的 **`VM1-...` 短邀请码**（带校验防抄错），普通用户粘贴就能看到大白话路径结论（局域网直连/公网直连/中继、流量是否出境）。
   - **技术细节**：新增纯原生零依赖 `apps/panel-web/qrcode.mjs`（ISO/IEC 18004 Byte-mode QR Version 1..20, ECC L + GF(256) Reed-Solomon + 8-mask 优选 + `VM1-<base64url>-<crc16>` 编解码）；`apps/client-web/client.mjs` 独立同步短码编解码与 `formatPathDiagnosticVerdict`；`apps/desktop-win/client_api.py` 已通过跨语言 Node.js 互操作向量校验。
5. **P1-4：`core-ffi` 内核统一自动发现、STUN 与无特征混淆打洞**
   - **白话**：把手机端底层引擎也接上了自动发现、STUN 探测和无特征混淆打洞，不再是一套缺少自动建链能力的精简壳子；Android/iOS 改为优先读取引擎动态分配的虚拟 IPv4/IPv6，并保持 `< 20 MiB` 内存预算与 C ABI 兼容。**注：手机真机签名、50 MiB Jetsam 实测与 Wi-Fi↔5G 切网仍待真机验证，严禁标为生产就绪。**
   - **技术细节**：`crates/core-ffi/Cargo.toml` 引入纯 Rust `core-nat`、`core-stealthtls`、`chacha20poly1305`；`crates/core-ffi/src/lib.rs` 在单线程 Tokio 运行时内接入 `run_auto_discovery_task`（支持 `VmProtectSocketFn`、零知识 `RegisterEndpoints`/`ListNetworkPeers`、0 明文 `VMP1` 的 `encode_obf_punch_probe`/`decode_obf_punch_probe` 并自动触发 `ObfUDP v3` 握手）；`EngineStatus` 新增 `rendezvous_connected`/`discovered_peers`/`auto_punch_active`/`nat_type`。
6. **P1-5：国内动态 Peer Relay 兜底双硬 NAT（严禁经过境外节点）**
   - **白话**：万一两台设备都在最难打通的双硬随机对称 NAT 后面，现在会自动挑一台延迟低、丢包少的**国内普通节点**临时帮忙加密转发（对方只能看到密文，劣化自动降级）。**红线锁死：境外打洞服务器绝不参与任何国内数据中转。**
   - **技术细节**：`crates/core-mesh/src/router.rs` 新增 `dynamic_peer_relay_enabled`（默认 `true`）、`promote_dynamic_relays(max_rtt_ms, max_loss_pct)` 与 `active_dynamic_relays`，严格过滤 `OverseasRendezvous` 与已吊销节点；`node-daemon` 新增 `--disable-peer-relay` 与 `--peer-relay-max-rtt-ms`（默认 `120`），维护周期自动升降级并在 `GET /api/status` 透出 `peer_relay`。

### 二、实测验证汇总

- **Rust Workspace (`cargo test --workspace`)**：**149 passed, 0 failed, 1 ignored**，0 Rust warnings（含 `core-ffi` 11/11、`core-mesh` 7/7、`core-obfudp` 24/24、`node-daemon` 39/39）。
- **Python PySide6 原生客户端 (`QT_QPA_PLATFORM=offscreen`)**：**10/10 OK**（含跨语言 `VM1-` 短码互通、主窗口渲染与「彻底退出」按钮断言）。
- **Web 前端 (`node --test`)**：**25/25 pass**（含 QR SVG、短码防篡改与双 Tab 诊断）。
- **Windows 实进程探针 (`sandbox/test-windows-daemon-live.ps1`)**：**PASS=12, FAIL=0**。
- **GitHub Actions CI**：`VeilMesh CI` **6/6 success** + 独立 `Build iOS XCFramework` Run `52441820497` **success**。
- **隐私脱敏门禁 (`scripts/privacy-scan.ps1`)**：干净暂存仓 **`PRIVACY_HITS=0`**。

---

## v0.1.7（2026-12-29）—— 局域网选路防抖滞回加固 & 清理残留 `VMP1` 日志文案

> **一句话总结**：在 `v0.1.6` 三端（Windows ↔ 境外 VPS ↔ 物理 OpenWrt）9 秒实网自动打通的基础上，顺手修掉了实测抓到的 2 个体验小细节：防止局域网路径在握手还没完成时被公网/CGNAT 候选抢走，并把日志里遗留的旧字样 `VMP1` 统一改成更贴合实际的 `obf-punch`。

### 一、大白话解读：修了什么？

1. **防止局域网好路被公网慢路“挤掉”**
   - **白话**：之前连路由器时，明明已经先找到了局域网路径（`157ms`），但还没等加密握手完成，下一轮探测就急着把这条路清掉了，导致后面回包的公网/CGNAT 慢路（`387–430ms`）反客为主。现在给刚选中的路径加了 **8 秒握手宽限期**，而且如果当前已经是物理局域网，想降级切换到公网/CGNAT 必须明显更好（高出 250 分，未建链期 150 分），不再轻易回迁慢路。
   - **技术细节**：`crates/node-daemon/src/rendezvous_client.rs` 新增 `LAN_DEMOTION_HYSTERESIS_MARGIN = 250`、`INCUMBENT_HANDSHAKE_GRACE = 8s` 与 `EndpointSelector::incumbent_adopted_at`，更新 `mark_explored` / `evaluate_candidate` 并补 2 条针对性单测。
2. **清理日志里残留的 `VMP1` 旧文案**
   - **白话**：线上的打洞包早在 `v0.1.5` 就已经没有任何明文 `VMP1` 了，但程序日志里还留着 `Heuristic VMP1 path selected` 这种老说法，容易让人误会。这次统一改成了 `obf-punch`，所见即所行。
   - **技术细节**：更新 `crates/node-daemon/src/{main.rs, rendezvous_client.rs}` 中的 4 条运行日志与相关注释。

### 二、实测验证汇总

- **Targeted Regression (`cargo test -p node-daemon`)**：全部通过（含新增 2 条滞回与握手宽限期单测），0 Rust warnings。
- **隐私脱敏门禁 (`scripts/privacy-scan.ps1`)**：暂存仓 **`PRIVACY_HITS=0`**。

---

## v0.1.6（2026-12-29）—— ObfUDP v3 包头加密隐身、真 ML-KEM-768 后量子握手、全双工流式分流与 Birthday Paradox 穿透

> **一句话总结**：这一版把 `docs/WEAKNESS_AND_EVOLUTION_BLUEPRINT.md` 里最硬核的 **P0-1 / P0-2 / P0-3 与 P1 主干能力**全部落地并完成 WSL2 4 套内核/抓包沙箱闭环验证：线上传输包头彻底加密隐身（零额外字节开销）、防重放窗口扩至 `2048-bit`、`ObfGenome` 真正接进线上打洞与握手演化、伪 ML-KEM-768 升级为**真 FIPS 203 `ML-KEM-768 + X25519` 混合后量子握手**、`builtin_split` 升级为真全双工多路流式隧道，同时补齐 **Birthday Paradox 多 Socket 对称 NAT 碰撞**、**CIDR 冲突重映射**与 **MagicDNS (`*.vm.local`)**。

### 一、大白话解读：这版升级了什么、背后的技术怎么做？

1. **ObfUDP v3 包头加密隐身 + `2048-bit` 防重放 + 无状态 `h4` DoS Cookie**
   - **白话**：以前数据包加密了正文，但开头 16 字节（固定暗号头、会话号、递增序号）还是明文，长期跑大流量容易被统计特征盯上；而且乱序容忍窗口只有 64 个包。现在用每包密文算出一次性的“面具”把包头盖住，**不增加 1 字节开销**，外面看连包头和序号都彻底随机化了；同时把防重放窗口扩大 32 倍到 `2048-bit`，弱网高乱序不误丢包。
   - **技术细节**：
     - `crates/core-obfudp/src/{config.rs, session.rs, table.rs}`：从 PSK 派生 `header_mask_key`，将 `h1..h4` 升级为非重叠动态范围 `h1_range..h4_range`（保留 `h1..h4` 兼容字段）；`encrypt_frame` 以明文 16B `aad` 作为 AEAD AAD 后，用 `BLAKE3_keyed(header_mask_key, ct[0..16])[0..16]` 异或掩码传输包头（0 额外字节开销）；`peek_receiver_index`、`decrypt_frame` 与 `SessionTable::decrypt_from_addr` 先解掩码再验 `matches_h3` 与 AEAD。
     - `crates/core-obfudp/src/replay.rs`：`ReplayWindow` 从 `u64` 升级为 `[u64; 32]`（`2048-bit` 滑动位图），覆盖 1500 包乱序通过、>2048 过期拒绝、重复包拒绝单测。
     - `crates/core-obfudp/src/handshake.rs`：新增 `CookieGenerator`（时间片轮转 `BLAKE3` 绑定 `src_ip`），提供 `issue_cookie_reply`（带 `h4` 范围头）与 `verify_cookie`。
2. **USENIX'23 合规低熵拟态前导包 + `ObfGenome` 在线演化闭环**
   - **白话**：纯随机高熵垃圾包在真实审查环境里反而容易被“全加密首包拦截规则”盯上。这版改成模仿真合法协议（QUIC / STUN / DNS）的低熵带可读字符前导包；并且把基因演化引擎真正接进日常打洞与握手循环，按真实延迟、丢包和失败信号自动挑更好用的参数，**演化期间不掉现有连接**。
   - **技术细节**：
     - `crates/core-obfudp/src/{config.rs, genome.rs}`：新增 `PreambleMode`（`MimicQuic` / `MimicStun` / `MimicDns` / `AdaptiveLowEntropy`），`generate_junk_packets()` 按模式生成避开 `h1..h4` 范围的低熵协议拟态前导包，完整消费 `iat_jitter_ms`、`burst_count` 与 `preamble_mode`。
     - `crates/node-daemon/src/{runtime.rs, rendezvous_client.rs, state.rs}`：`SharedDataPlane` 持有 `evolution_engine` 与 `active_genome`；仅在 `active_session_count() == 0` 时调用 `SessionTable::set_config`，有活跃会话时零断流应用到新握手；`spray_punch_syn_coordinated` 读取真实基因参数并将成功/失败构造 `FitnessSample` 回灌演化引擎；`GET /api/status` 透出 `obf_genome` 状态。
3. **清除遗留明文 `VMP1` + Birthday Paradox 对称 NAT 多 Socket 碰撞**
   - **白话**：把底层 `core-nat` 执行器里最后几条老的明文 `VMP1` 打洞路径也全部换成高熵无特征混淆包。遇到最棘手的“双随机对称 NAT”常规打洞失败时，自动打开多组 UDP 端口做“生日悖论”并行碰撞兜底，并修掉了本地回环测试中自己撞到自己的隐患。
   - **技术细节**：
     - `crates/core-nat/src/executor.rs`：`encode_punch_probe`/`decode_punch_probe` 标注 `#[deprecated]`；`PunchPlanContext` 新增 `probe_key`，运行期全部打洞路径切换至 `encode_obf_punch_probe`/`decode_obf_punch_probe`（0 明文 `VMP1`）。
     - 新增 `execute_birthday_paradox_punch`（钳制 `8..=64` 个 socket，记录 `self_ports` 并在喷洒与收包两侧过滤自身端口防自碰撞），`node-daemon` 对 `SymmetricRandom` 且常规失败的对端按 60s 冷却自动触发兜底。
4. **真 FIPS 203 `ML-KEM-768 + X25519` 混合后量子握手 + TLS 包长校准 + `ReplayCache` 定时清理**
   - **白话**：以前的“后量子公钥”只是长得像的随机占位符，现在换成了真正的 NIST FIPS 203 `ML-KEM-768` 算法和 `X25519` 做双保险混合密钥协商——即使今天流量被全量录下来，将来量子计算机也解不开；同时还能对照真实回落站点校准握手包长，并修复了重放缓存长期运行清理不及时的问题。
   - **技术细节**：
     - 根 `Cargo.toml` 与 `crates/core-stealthtls/Cargo.toml` 引入纯 Rust `fips203 = "0.5"`（`ml-kem-768`）。
     - `crates/core-stealthtls/src/{tls_frame.rs, stream.rs, auth.rs}`：实现真实 `try_keygen` / `try_encaps` / `try_decaps`，`build_server_hello` 支持 `GROUP_X25519_MLKEM768 (0x11EC)` + `TLS_AES_128_GCM_SHA256 (0x1301)`（兼容纯 `X25519`），`derive_session_keys_hybrid` 将 `pq_shared` 混入 HKDF。
     - `ReplayCache` 记录 `last_prune_sec`，超过 60s 或条目 `> 512` 自动回收过期项；`MimicProfile::calibrate_from_target` 支持从真实 TLS 回落目标采样校准首飞行记录长度。
5. **真全双工多路流式 `builtin_split` 隧道（保留旧协议兼容）**
   - **白话**：之前的内置分流只能发一次请求、收一次响应，长连接、WebSocket、SSH 或大文件下载会断。现在升级成真正的多路全双工流式隧道，同一条隐蔽 TLS 连接上可以同时跑 32 条双向长连接，大文件不断流，且继续默认关闭 + 严防 SSRF 扫内网。
   - **技术细节**：
     - `crates/rendezvous-server/src/{protocol.rs, server.rs}`：新增 `SplitStreamOpen/Data/Close` 与 `SplitStreamOpened/Data/Closed`（单连接上限 `32` 流、单帧 `16 KiB` 原始字节）；连接前与 DNS 解析后双重 `is_forbidden_ip` SSRF 拦截；`tokio::io::split` 独立上下行任务转发，断连自动 `abort` 清理。
     - `crates/node-daemon/src/split_outbound.rs`：新增 `SplitTunnelStream`（自动 16 KiB 分片），已通过多轮交互与 `128 KiB` 逐字节核验 E2E 测试。
6. **子网 CIDR 冲突重映射 + 轻量 MagicDNS (`*.vm.local`)**
   - **白话**：出门连酒店 Wi-Fi 如果和家里网段都是 `192.168.1.0/24` 会撞车，现在支持双向网段重映射（比如用 `10.50.1.x` 访问家里 `192.168.1.x`）；同时自带轻量内网域名 `*.vm.local`，不用再死记虚拟 IP。
   - **技术细节**：
     - `crates/core-mesh/src/exit.rs`：新增 `SubnetRemapRule`（校验同地址族与前缀长度）及 `ExitResolver::{add_subnet_remap, remap_outbound, remap_inbound}`。
     - `crates/core-netstack/src/dns.rs`：新增 `MagicDnsRegistry`（支持 `A`/`AAAA`，TTL=30）与 `handle_combined_dns_query`（MagicDNS 优先、未命中回退 FakeIP）；`node-daemon` 自动注册 `<short_id>.vm.local` 并在 `GET /api/status` 透出 `magic_dns_entries` 与 `subnet_remaps`。

### 二、实测验证汇总

- **Windows Rust Workspace (`cargo test --workspace`)**：**`136 passed / 0 failed / 1 ignored`**（0 Rust 编译 warnings；`nat_tests` 连续 5 次全绿）
- **Web 前端 (`node --test`)**：`panel.test.mjs` **`12/12`** + `client.test.mjs` **`9/9`**（合计 **`21/21`**）
- **WSL2 静态 musl 编译（含 `fips203 v0.5.0`）**：`veilmesh-daemon` (`2.7M`) 与 `veilmesh-rendezvous` (`2.0M`) 编译通过，0 错误
- **WSL2 四套内核/抓包沙箱（61/61 全绿）**：
  - `sandbox/test-dpi-stealth-audit.sh`：**`PASS=14 FAIL=0`**（`TCP_HITS=0`, `UDP_HITS=0`, `UDP_ENTROPY=7.9663`, `UDP_DISTINCT_LENS=82`, `min=29 max=1013`）
  - `sandbox/test-full-closed-loop-netns.sh`：**`PASS=16 FAIL=0`**（双 NAT + `tc netem 40ms/3% loss`, 15/15 ICMP `avg=41.559ms`, `VEILMESH_WAN_TARGET_OK src=203.0.113.2`）
  - `sandbox/test-nftables-openclash.sh`：**`PASS=22 FAIL=0`**
  - `sandbox/test-nat-netem-topology.sh`：**`PASS=9 FAIL=0`**
- **隐私脱敏门禁 (`scripts/privacy-scan.ps1`)**：暂存仓 / Git 跟踪代码与文档 **`0` 命中**。
- **生产实例零触碰**：本轮专注核心进化与沙箱闭环验证，未改动正在运行的物理 OpenWrt 路由器与境外 VPS 实例（二者维持 `v0.1.5` 稳定运行）。

### 三、诚实边界（尚未真机验证，绝不虚标）

- **Android / iOS 真机闭环**：尚无物理手机装包测试（Wi-Fi ↔ 5G 切网、保活、iOS 50 MiB Jetsam 内存硬限）。
- **Windows 全量走 OpenWrt 出口外网实测**：需在临时暂停本机竞争代理 TUN（`198.18.0.x`）后复测确认公网出口 IP 与 DNS/IPv6 防泄露。
- **真实 GFW 长期压测 & 跨运营商 5G 对称 NAT**：待后续公网长期观测与真机跨网实测。
- **物理 OpenWrt 升级至 `v0.1.6` `.ipk`**：待用户确认后无损升级并做重拨/重启回归。

---

## v0.1.5（2026-12-29）—— 抗审查明文特征归零、双 NAT 死锁与出口 Bug 根治、策略自动同步与演化引擎 v1

> **一句话总结**：这一版通过真实抓包审计和双 NAT 内核沙箱闭环检测，把 **3 个上线必踩的硬核 Bug**（明文 `VMP1` 打洞包指纹、Linux 双 NAT `nf_conntrack` 源端口改写死锁、OpenWrt `masquerade` 被提前 `return` 跳过）一次性彻底根治；同时补齐了全网策略自动同步、`builtin_split` 出站转发、移动端 `core-ffi` 真实数据泵，并落地首批「基因编程 + 启发式算法 + 人类视角」升级。

### 一、大白话解读：这版到底修掉了什么真坑、新增了什么能力？

1. **抗审查彻底根治：消除线上明文 `VMP1` 打洞包指纹（`UDP_HITS=0`）**
   - **白话**：首轮抓包审计抓出 12 个固定 21 字节、开头明文写着 `VMP1` 的 UDP 打洞包，审查规则一条就能认出来。这一版把打洞包改造成“每次长度随机、字节像纯随机噪声、没有固定暗号头”的高熵包，抓包零特征。
   - **技术细节**：
     - `crates/core-nat/src/executor.rs` 新增零依赖纯 Rust ARX 键控 PRF 编解码 `encode_obf_punch_probe` / `decode_obf_punch_probe`（线缆格式 `nonce[8] || masked(kind(1) || token[16] || pad[0..=40]) || mac[4]`，总长 `29..=69` 字节，常量时间 4B MAC 校验）。
     - `crates/node-daemon/src/{runtime.rs, rendezvous_client.rs}` 全面切换至 `derive_punch_probe_key` + `build_obf_punch_probe`，线上明文 `VMP1` 包归零。
     - 新增零依赖 C `AF_PACKET` 抓包审计脚本 `sandbox/test-dpi-stealth-audit.sh`：实测 **`PASS=14 FAIL=0`**（`TCP_HITS=0`、`UDP_HITS=0`、`ObfUDP` 香农熵 **`7.9362 bits/byte`**、变长 **`distinct=66`**, `min=33 max=1011`，三种主动探测 100% 透明回落或静默关闭）。
2. **双 NAT 弱网打洞死锁根治：从“怎么调延迟都撞车”到“一次自动打通”**
   - **白话**：两个普通家用/路由器 NAT 在弱网下同时打洞时，谁的包先到对方路由器，谁就会把对方路由器的连接记录弄脏，导致对方出口端口被偷偷改写，永远连不上。现在双方先发一个“只开自家门、不到达对方门口”的 `TTL=2` 探路包，等 120ms 再正式打洞，一次就稳稳连通。
   - **技术细节**：
     - `crates/node-daemon/src/rendezvous_client.rs` 新增 `OPENER_TTL_LOCK` 同步保护的 `send_low_ttl_openers`（无 `.await` 持锁、读取并无条件恢复 `orig_ttl`）：仅对公网 IPv4 候选发 `IP_TTL=2` 混淆 opener（穿过本端 NAT `masquerade` 建好源端口映射，在下一跳 WAN 路由器丢弃，绝不污染对端 `nf_conntrack`）。
     - 统一 `spray_punch_syn_coordinated`：`120ms` 后发 2 包 `30ms` 间隔 burst 抗 3% 丢包，连续失败 2 次后退避 `35s`（超过 Linux 默认 30s UDP conntrack 超时）。
3. **OpenWrt 出口转发内核级 Bug 修复（双 NAT HTTP 出口实测通包）**
   - **白话**：之前把流量送进 OpenWrt 的 `vm0` 隧道后访问外网会超时。二分排查发现防火墙脚本里有一句提前返回的规则，把地址伪装（`masquerade`）跳过了，私网 IP 直接裸奔出公网导致回包找不到路。调整两行顺序后立刻打通，真机路由器已同步升级验证。
   - **技术细节**：
     - 修复 `openwrt/veilmesh-fw4.sh` `chain postrouting`：将 `iifname "${tun}" ... masquerade`（v4/v6）移至 `meta pkttype { host, broadcast, multicast } return` 之前，保留 `meta mark ${mark} return` 在最顶跳过 daemon 自身带标流量。
     - 新增 `sandbox/test-full-closed-loop-netns.sh`（5 个隔离 `ip netns` + `tc netem delay 40ms 10ms loss 3%`）：使用原版未修改 `veilmesh-fw4.sh` 实测 **`PASS=16 FAIL=0`**，真实 HTTP 穿透出口返回 `HTTP/1.1 200 OK` / `VEILMESH_WAN_TARGET_OK src=203.0.113.2`，退出后 `table inet veilmesh` 与 `vm0` 原子清理无残留。
4. **三大核心功能缺口补齐（策略同步 / 分流转发 / 移动端数据面）**
   - **全网零知识策略自动同步**：`POST /api/policy` 后通过 `ObfUDP FrameType::Control`（`VMPOL1`）P2P gossip + `StealthTLS v2` 信令信箱（`PutPolicySnapshot` / `GetPolicySnapshot`）自动同步全网；`crates/rendezvous-server/src/protocol.rs` 升级 `verify_policy_put` 双模验签（保留 `veilmesh-rdv-pol-v1`，兼容 `SignedPolicyDocument` JSON `veilmesh-policy-v1` 域），拒绝篡改与 epoch 回滚；`POST /api/client/join` 切网时清理过期 `ip_to_node`。
   - **内置 `builtin_split` 分流实装**：替换 `crates/rendezvous-server/src/server.rs` 占位代码，保持 `--enable-split-outbound=false` 默认关闭；开启时执行严格 SSRF 防护（拦截私网/回环/链路本地/CGNAT/FakeIP 及防 DNS rebinding）、5s 超时与 64 KiB 响应上限；新增 `crates/node-daemon/src/split_outbound.rs` 对接 `core-netstack` 分流规则。
   - **移动端 `core-ffi` 真实数据面**：消除 `EngineRuntime::start()` 空转占位，接入真实 `core-obfudp::SessionTable` + `core-mesh::MeshRouter` + UDP Socket 双向数据泵、`VmProtectSocketFn`（Android `VpnService.protect` 防回环）与 `VmPacketOutputFn` 收包回调，保持 `<20 MiB` RSS 预算与有界包池（`<=256` slots）。
5. **基因编程 + 启发式算法 + 人类视角升级**
   - **演化混淆引擎 v1**：新建 `crates/core-obfudp/src/genome.rs`（纯 Rust clean-room 原创 `ObfGenome` + `FitnessSample` + `EvolutionaryEngine`），用确定性 `SplitMix64` 实现锦标赛选择、交叉变异与精英保留，25 代高丢包+阻断仿真验证单调收敛提升。
   - **对称 NAT 步进预测喷射**：`crates/node-daemon/src/rendezvous_client.rs` 接通 `core_nat::infer_port_stride` / `predict_next_ports`，遇到 `SymmetricIncremental { stride }` 自动预测 `8..=16` 个有界去重端口并复用 `IP_TTL=2` opener + 高熵无特征打洞包。
   - **Windows 竞争代理 TUN 和平共存 UX**：升级 `detect_competing_tun_proxy()` 精准采集 `/3`..`/10`、`198.18.0.0/15`、`100.64.0.0/10` 冲突路由，`GET /api/status`、`POST /api/client/exit`、`apps/client-web`、`apps/desktop-win/run.ps1` 明确区分「仅组网（与 Clash/代理和平共存）」与「全流量走出口节点」，并提供一键切回和平共存按钮。
   - **全网调研与演进蓝图**：新增 `docs/WEAKNESS_AND_EVOLUTION_BLUEPRINT.md`，客观剖析当前 6 大弱点并梳理 Geneva、AmneziaWG 2.0、USENIX'23 豁免规则、REALITY/XHTTP、Hysteria2/MASQUE、Rosenpass、Tailscale、EasyTier、ZeroTier、Iroh 等理论对照与 P0/P1/P2 演进路线。

### 二、实测验证汇总

- **Windows Rust Workspace (`cargo test --workspace`)**：**`127 passed / 0 failed / 1 ignored`**（0 Rust 编译 warnings）
- **Web 前端 (`node --test`)**：`panel.test.mjs` **`12/12`** + `client.test.mjs` **`9/9`**（合计 **`21/21`**）
- **WSL2 四套内核/抓包沙箱**：
  - `sandbox/test-dpi-stealth-audit.sh`：**`PASS=14 FAIL=0`**
  - `sandbox/test-full-closed-loop-netns.sh`：**`PASS=16 FAIL=0`**
  - `sandbox/test-nftables-openclash.sh`：**`PASS=22 FAIL=0`**
  - `sandbox/test-nat-netem-topology.sh`：**`PASS=9 FAIL=0`**
- **Windows 实进程探针 (`sandbox/test-windows-daemon-live.ps1`)**：**`PASS=12 FAIL=0`**
- **真机升级与零回归**：物理 `iStoreOS 24.10.8` 已升级至 `v0.1.5` `.ipk`（`vm0` 正常、`masquerade` 顺序正确、`openclash_output` 置顶 `0x564d`）；境外 VPS 已无损升级 `veilmesh-rendezvous`（`vps-doctor.sh` **`OK=11 WARN=0 FAIL=0`**，EasyTier / Caddy / v2ray PID 未变）。
- **GitHub Actions `v0.1.4`（Run `52336588209`）**：**`7/7 success`**（含 `Build iOS XCFramework (unsigned)`）。
- **隐私脱敏门禁 (`scripts/privacy-scan.ps1`)**：暂存仓 / Git 跟踪代码与文档 **`0` 命中**。

### 三、诚实边界（尚未真机验证，绝不虚标）

- **Windows 全量走 OpenWrt 出口外网实测**：需在临时暂停本机其他代理 TUN（如 `198.18.0.x`）后复测确认公网出口 IP 与 DNS/IPv6 防泄露。
- **Android / iOS 真机验证**：`core-ffi` 已接通真实 UDP 加密数据泵，但尚无物理手机装包测试（Wi-Fi ↔ 5G 切网、保活、iOS 50 MiB Jetsam 内存硬限）。
- **真实 GFW 长期压测 & 跨运营商对称 NAT**：待后续公网长期观测与 5G 热点 ↔ 家庭宽带实测。

---

## v0.1.4（2026-12-29）—— 首个完整正式预发布：三端实网自闭环 + GitHub CI 全绿 + 全平台大白话体验

> **一句话总结**：这一版把 VeilMesh 从“能跑单测的原型”推进到了**Windows + OpenWrt/iStoreOS + 境外 VPS 三端真机全自动打洞联调跑通、GitHub Actions 构建转绿、普通人看一眼就能上手**的首个正式预发布（Pre-release）里程碑。

### 一、大白话解读：这版到底解决了什么痛点？

1. **以前连上之后卡顿 500ms 还丢包、每 10 秒乱跳路线 → 现在秒选最优路径、3–5ms 稳如局域网**
   - **白话**：旧版每次发现设备都会无脑重新打洞，把最后收到的公网绕路地址顶掉原本更快的内网直连地址，导致延迟飙到 500ms 且每 10 秒抖动一次。现在改成“给每条路打分 + 稳住不乱切”，同局域网直走内网 3–5ms，跨公网自动挑最稳的直连地址，连稳后不再刷屏打洞。
   - **技术细节**：
     - 升级 `crates/node-daemon/src/rendezvous_client.rs` 的 `collect_local_lan_addrs()`：Linux 读 `/proc/net/fib_trie`（回退 `ip -4 -o addr show`），Windows 调 Win32 `GetIpAddrTable`，枚举全部物理网卡 IPv4 并过滤回环、`169.254.0.0/16`、`198.18.0.0/15` 及自身 `mesh_cidr_v4`。
     - 引入 `EndpointSelector` 启发式适应度评分模型：`score = tier_bonus - rtt_ms * 2 - loss_pct * 10`（`LanPhysical +1000` > `DirectIpv6 +700` > `DirectPublicIpv4 +500` > `OverlayCgnat +200`），记录每个 `(token, SocketAddr)` 的 `VMP1 SYN` 发包时间戳以实测真实 `rtt_ms`。
     - 已活跃会话 60 秒内（`HEALTHY_REEXPLORE_INTERVAL = 60s`）跳过重复 `PunchSync` / `VMP1` 喷射；仅当候选路径适应度领先滞回阈值（`PATH_HYSTERESIS_MARGIN >= 150`）时才平滑迁移并立即在目标端点发认证 `Keepalive`，同时联动 `WindowsExitRouteGuard::add_bypass_ip(v4)` 动态追加 `/32` 旁路。
2. **以前开了“走家里路由器出口”，查 IP 还是本机 → 现在自动识破本机其他代理 TUN 抢路由，并找回真实物理网关**
   - **白话**：如果电脑上同时开着其他代理软件的 TUN 网卡（常见 `198.18.0.x`），它会用更细的路由悄悄把流量抢走，让你以为 VeilMesh 出口没生效。现在 VeilMesh 启动和切换出口时会自动检测并弹出醒目大白话提醒，也不会把旁路路由加错到另一个代理网卡上。
   - **技术细节**：
     - `crates/core-tun/src/windows_wintun.rs` 新增 `is_competing_tun_ip()`（匹配 `198.18.0.0/15` 与 `100.64.0.0/10`）与 `detect_competing_tun_proxy()`。
     - `WindowsExitRouteGuard::enable_exit_routes()` 在 `GetBestRoute(8.8.8.8)` 命中竞争 TUN 时，自动回退扫描 Win32 `GetIpForwardTable` 定位真实 `0.0.0.0/0` 物理默认网关；退出或 `stop.ps1` 对称回收 `0.0.0.0/1`、`128.0.0.0/1` 与动态 `/32` 旁路。
3. **以前只有命令行参数，面板里还有“点了没反应的假按钮” → 现在全平台大白话、所见即所行**
   - **白话**：把满屏密码学黑话藏进「高级选项」，管理台首屏变成「3 步建网向导」；客户端「应用出口选择」接通真实后端，粘贴邀请码先给你翻译出网络名、VPS 地址和有效期再加入；OpenWrt LuCI 补齐虚拟网段与 NAT 探测端口配置，每一步都告诉你改完会发生什么、绝不碰原有的 OpenClash / Tailscale / EasyTier。
   - **技术细节**：
     - 后端 `crates/node-daemon/src/{api.rs, state.rs}` 新增受同源（`403`）+ 可选 `X-VeilMesh-Token`（`401`）保护的 **`POST /api/client/exit`**；`GET /api/status` 扩展 `rendezvous_connected`、`exit_routes_active`、`competing_tun_detected`、`competing_tun_hint`、`active_peer_endpoints` 字段。
     - 前端 `apps/panel-web/` 新增 `#quickWizard`、`<details id="advancedCryptoDetails">`、自动生成随机 32 字节真零知识 `nk` 及高危操作确认弹窗；`apps/client-web/` 接入真实 `POST /api/client/exit`、`formatInvitePreview()` 与 `#competingTunBanner`。
     - OpenWrt `luci-app-veilmesh`（4 个 JS 视图）补齐 `mesh_cidr_v4`（默认 `10.196.0.0/16`）与 `reflector_ports`（默认 `3478,3479`）UCI 配置与验证；`apps/desktop-win/run.ps1` 新增 `-TunMode auto` / `-MeshCidrV4` / `-JoinUri` / `-ExitPeer` / `-ApplyExitRoutes` 与管理员/竞争 TUN 前置检测；新增纯只读脱敏脚本 `scripts/vps-doctor.sh`；Android `MainActivity.kt` & iOS `VeilMeshApp.swift` 全面简体中文化。
4. **彻底修好 GitHub Actions 持续报红，补齐完整构建产物**
   - **白话**：之前每次推送代码到 GitHub，Linux 自动测试和 OpenWrt LuCI 打包都会报红。这一版把原因全部查清根治，CI 测试与打包全线转绿。
   - **技术细节**：
     - **非特权 Linux `SO_MARK` 根治**：`crates/core-tun/src/socket.rs` 与 `crates/node-daemon/tests/closed_loop_e2e.rs` 在无 `CAP_NET_ADMIN` 的 `ubuntu-latest` runner 上优雅降级/验错，保留无标记回环与特权环境（Windows / root / WSL2 / OpenWrt）严格断言；顺手加 `#[cfg(any(target_os = "windows", test))]` 清零 Linux 下 `core-tun` 3 条 `dead_code` 告警。
     - **`.gitignore` 锚定根治 LuCI 漏文件**：将 `.gitignore` 中未锚定的 `config/` 改为 `/config/`（同时锚定 `/target/`、`/data/`、`/logs/`），使 `openwrt/luci-app-veilmesh/root/etc/config/veilmesh` 正常入仓并通过 `build-openwrt-ipk.sh --include-luci` 打包，同时确保本地私钥目录 `/config/` 仍 100% 被忽略。
     - **CI 流程补完**：`.github/workflows/ci.yml` 增加按 `github.ref` 隔离的 `concurrency`（`cancel-in-progress: false`）、补跑 `apps/client-web/tests/client.test.mjs`、同步交叉编译 `x86_64` 与 `aarch64` 的 `veilmesh-rendezvous` 静态 `musl` 二进制并打包 `luci-app-veilmesh` `.ipk`。

### 二、实测证据汇总（全部基于真实运行日志）

- **GitHub Actions CI（`main@7af23be`，Run `52334668648`）**：`ubuntu-latest` Rust 全仓、`windows-latest` Rust 全仓、`Build OpenWrt Static musl & IPK`（含 `rendezvous-server` 与 `--include-luci`）、`Build Android core-ffi (arm64-v8a)`、`Panel & Client Web Tests`、`Privacy & Secret Leak Gate` 均 **`success`**（0 失败）。
- **本地与 WSL2 全量自动化回归**：
  - `cargo test --workspace`（默认并发多线程）：**`106/106` 通过**（1 个环境变量驱动的实网 VPS 探针默认 `ignored`）
  - WSL2 Debian 非特权 `nobody` 模拟：`core-tun` `16/16`、`closed_loop_e2e` 全部 `SO_MARK` 场景通过
  - 前端：`panel.test.mjs` **`12/12`**、`client.test.mjs` **`9/9`**
  - 内核沙箱：`test-nftables-openclash.sh` **`PASS=22 FAIL=0`**、`test-nat-netem-topology.sh` **`PASS=9 FAIL=0`**
  - 隐私脱敏门禁：`scripts/privacy-scan.ps1` **`PRIVACY_HITS=0`**，额外密钥/IP 扫描 `0` 命中
- **三端真机实网验证**：
  - **真机 `iStoreOS 24.10.8` (`Linux 6.6.144 x86_64`)**：静态 `musl` `.ipk` 无损部署，`vm0` (`10.196.42.139/16`)、`table inet veilmesh` 完整加载（TCP MSS `rt mtu` 钳制 + `iifname "vm0"` masquerade）、OpenClash 重载后 `meta mark 0x564d return` 自动置顶，OpenClash / Tailscale / EasyTier 零回归。
  - **境外 VPS (`Ubuntu 18.04.5 x86_64`)**：`veilmesh-rendezvous.service` 独立运行于 TCP `8443` + UDP `3478/3479`；无凭证主动探测返回真实 `www.microsoft.com` (`AkamaiGHost` `200 OK`)；跨国 `StealthTLS v2` 握手与 Ed25519 零知识信令实通；`vps-doctor.sh` 输出 **`OK=11 / WARN=0 / FAIL=0`**，同机 EasyTier / Caddy / v2ray 零冲突。
  - **Windows ↔ VPS ↔ OpenWrt 零 `--peer` 全自动打洞**：仅凭共享 `veilmesh://join?...` 自动完成 STUN 反射 → `StealthTLS v2` 注册 → `VMP1` 打洞 → `ObfUDP v2` Noise_IK 建链；启用启发式防抖选路后实测延迟由 `514ms` 降至 **`3–5ms`**、22 秒内 0 次抖动；真实 Wintun `0.14` 收到 `Reply from 10.196.42.139: bytes=32 TTL=64`；`POST /api/client/exit` 与竞争 TUN 自动告警均实测生效。

### 三、诚实边界（尚未完成的项，绝不虚标）

- **Windows 全量走 OpenWrt 出口浏览外网**：需在关闭本机其他代理软件 TUN 模式（如 `198.18.0.x`）后以管理员权限运行新版 `veilmesh-daemon.exe --tun-mode auto --apply-exit-routes` 复测确认出口 IP 与 DNS/IPv6 防泄露。
- **Phase 3（待推进）**：策略邮箱自动双向同步（`PutPolicySnapshot`/`GetPolicySnapshot` + P2P Gossip）与内置 `split-outbound`（`smoltcp` L4/L5 分流实线转发）。
- **Phase 4（待推进）**：Android / iOS 移动端 `core-ffi` 底层数据面引擎接入与真机测试、OpenWrt `aarch64` 真机测试、跨运营商（4G/5G 热点 ↔ 家庭宽带）对称 NAT 压力打洞测试。

---

## v0.1.3（2026-12-29）—— GitHub CI 全绿根治、启发式防抖选路、竞争代理检测与全平台大白话 UI

这一版把真机实测暴露出的**3 个实网根因**（10 秒重复打洞抖动、同局域网绕公网 500ms、本机其他代理 TUN 压过出口路由）和 **GitHub Actions 持续报红**一次性根治，并把管理台、客户端、OpenWrt LuCI、Windows 启动器、VPS 体检与移动端全部升级为「看一眼就知道自己在干什么」的大白话体验。

### 做了什么 & 修了什么

1. **彻底根治 GitHub Actions 报红并补齐产物**
   - 修复 `core-tun/src/socket.rs` 在无 `CAP_NET_ADMIN` 的 `ubuntu-latest` 容器上跑 `SO_MARK` 单测必然报 `EPERM` 的问题（无特权 runner 优雅验错、root/WSL2/Windows 继续严格断言）。
   - 升级 `.github/workflows/ci.yml`：补跑 `client-web` 单测、同步编译 `veilmesh-rendezvous` 静态包与 `--include-luci` LuCI `.ipk`、按分支/Tag 设独立 `concurrency` 防止取消 macOS iOS 构建。
2. **启发式适应度 + 基因演化多路径防抖选路（告别 500ms 绕路与 10s 抖动）**
   - 全面升级 `collect_local_lan_addrs()`：枚举本机全部物理网卡 IPv4（排除回环、`169.254/16`、`198.18/15` 代理 FakeIP 与自身网段），优先选出物理内网直连。
   - 引入 `EndpointSelector` 适应度评分器（物理局域网 `+1000` > 公网 IPv6 `+700` > 公网 IPv4 `+500` > 覆盖网 `+200`，扣减真实 `VMP1` 测得 RTT 与丢包）。
   - 已健康会话 60 秒内不再重复 `VMP1` 刷屏打洞，仅在候选路径明显更优（滞回阈值 `>= 150`）时平滑迁移，并联动 `WindowsExitRouteGuard::add_bypass_ip` 动态追加公网对端 `/32` 旁路。
3. **本机竞争代理 TUN 前置检测 + 真实物理网关回退**
   - Windows 下自动检测是否存在其他代理软件的 TUN 网卡（如 `198.18.0.0/15` 持有的 `/3~/5` 路由压过 VeilMesh `/1` 出口），用醒目大白话提示原因与处理方式，并回退扫描 `GetIpForwardTable` 找到真实物理默认网关，绝不把旁路路由加错到另一个代理 TUN 上。
4. **全平台大白话 UI/UX 与功能闭环**
   - **管理台 (`apps/panel-web`)**：新增顶部「3 步快速建网向导」，将 `canonical JSON` / `PKCS#8` / 密文信封默认折叠进「高级密码学与备份工具」，邀请码自动附带随机 32 字节真零知识 `nk`，高风险操作加白话确认弹窗。
   - **客户端 (`apps/client-web`) + 后端 API**：新增真实 **`POST /api/client/exit`**（彻底消灭假按钮），新增邀请码粘贴即预览、竞争 TUN 大白话告警条、路径类型（局域网直连/公网直连/覆盖网/国内中继）与真实出口状态显示。
   - **OpenWrt LuCI (`luci-app-veilmesh`)**：补齐 `mesh_cidr_v4`（默认 `10.196.0.0/16`）与 `reflector_ports`（默认 `3478,3479`）配置项，4 个页面全面大白话化，更新诚实分级状态徽章。
   - **Windows 启动器 / VPS / 移动端**：`run.ps1` 支持 `-TunMode auto` / `-MeshCidrV4` / `-JoinUri` / `-ExitPeer` / `-ApplyExitRoutes` 并前置检测管理员权限与竞争 TUN；新增纯只读脱敏 `scripts/vps-doctor.sh`；Android 与 iOS 主界面全面中文化并诚实标注移动端数据面开发中。

### 实测验证结果

- **Rust 全仓测试（默认并发多线程）**：`106/106` 通过（1 个环境变量驱动的实网 VPS 探针默认 `ignored`）
- **WSL2 非特权 `nobody` CI 模拟**：`core-tun` `16/16` 通过（与 GitHub `ubuntu-latest` 同构）
- **前端与脚本回归**：管理台 `12/12`、客户端 `9/9`、WSL2 `test-nftables-openclash.sh` `PASS=22 FAIL=0`、LuCI 4 文件 `node --check` 0 错、`run.ps1` `PARSE_ERRORS=0`、`privacy-scan.ps1` `PRIVACY_HITS=0`
- **真机与自闭环实测**：`iStoreOS 24.10.8` 升级 `v0.1.3` `.ipk` 零回归、境外 VPS `vps-doctor.sh` 零冲突、Windows 实测启发式选路不抖动 + 真实 `POST /api/client/exit` + 竞争 TUN 自动告警

---

## v0.1.2（2026-12-28）—— 真机 iStoreOS 静态包部署、避开 Tailscale 撞段与 Windows 跨机加密握手打通

这一版把代码真正推上了**物理 OpenWrt/iStoreOS 路由器（`24.10.8`）和 Windows 真实 Wintun 驱动**，不再只停留在虚拟机和单元测试里。

### 做了什么 & 修了什么

1. **虚拟网段改成可配置，避开真机 Tailscale 撞段**
   - 在真机路由器只读核查时发现，原有 `100.64.0.0/10` 大段里有节点直接占用 `100.120.0.0/14` 子段。
   - 新增 `--mesh-cidr-v4` 参数（推荐并默认于 OpenWrt 脚本中使用 **`10.196.0.0/16`**），彻底避开 Tailscale 与 EasyTier，且直接被 OpenClash 局域网分流表放行。
2. **打通 WSL2 Debian `x86_64-unknown-linux-musl` 静态编译与 `.ipk` 一键打包**
   - 修复了 Linux `musl` 下编译 `SO_MARK` 的缺陷（改用 `libc::setsockopt`），并将 `libloading` 限定为仅 Windows 依赖。
   - 成功产出零动态依赖的静态二进制（`veilmesh-daemon` 2.2 MB、`veilmesh-rendezvous` 1.7 MB）和可直接 `opkg install` 的 `.ipk` 安装包。
3. **补齐直连 `--peer` 实时握手、动态换网同步与真实网卡配置**
   - `node-daemon` 新增 `--peer`、`--exit-peer` 和持久化 `x25519_pubkey_hex`，实装 `ObfUDP v2` Noise_IK 双向实时握手、3s 自动发起、15s 定时保活以及双端路由表自动登记。
   - 修复 `POST /api/client/join` 切换网络后会话加密配置未同步的问题（`SessionTable::set_config`）。
   - 修复 Windows Wintun 旁路路由自环与 Linux 无网关非法路由，并在 `--tun-mode auto` 中真正执行网卡 IP/MTU/UP 配置。
4. **真机 `iStoreOS 24.10.8` 无损部署与 OpenClash 重载持久化**
   - 部署前完整备份原配置与防火墙规则；使用独立 `veilmesh` 网络接口与独立防火墙区域（已绑定 `device='vm0'`）。
   - 实测执行 `fw4 reload` 后，OpenClash 自动重建链且 `# BEGIN VEILMESH BYPASS` 钩子自动把 `meta mark 0x564d return` 重新置顶；原有的 OpenClash、Tailscale、EasyTier、`br-lan` **零回归、零中断**。

### 实测验证结果

- **Rust 全仓测试（默认并发多线程）**：`93/93` 通过（含双节点直连握手 E2E 与 `join` 会话刷新回归）
- **前端与隐私门禁**：管理面板 `11/11`、客户端面板 `5/5`、`scripts/privacy-scan.ps1` `PRIVACY_HITS=0`
- **WSL2 Linux 6.6 内核沙箱**：`test-nftables-openclash.sh` `PASS=22 FAIL=0`、`test-nat-netem-topology.sh` `PASS=9 FAIL=0`
- **真机 `iStoreOS 24.10.8`**：`vm0` 正常分配 `10.196.x.y/16`、`tun_active=true`、`ubus call luci.veilmesh status` 返回 `running: true`，OpenClash 重载后旁路规则自动恢复
- **Windows 真实 Wintun `0.14` ↔ OpenWrt**：**17–21 ms** 建立 `ObfUDP v2` 加密会话，`ping -n 4` 双向发包 **4/4 通包 0% 丢包**

### 仍然待真机验证（诚实标注，绝不虚标）

- 补上 OpenWrt `firewall.veilmesh_zone` 的 `device='vm0'` 后，待管理员权限重开 Windows 客户端复测 `ICMP Echo Reply` 与走 OpenWrt 出口访问外网；
- `veilmesh-fw4.sh` 在路由器开机自动执行时有一条非阻塞失败日志（手动 `--dry-run | nft -c -f -` 校验通过），待下轮排查返回码；
- 境外 VPS `rendezvous-server` 实网联调、跨运营商打洞、以及 Android/iOS 真机仍待实测。

---

## v0.1.1（2026-12-28）—— 修好 OpenWrt 共存安全坑与“改了策略不生效”的问题

这一版主要解决在对真实 OpenWrt/iStoreOS 环境做只读体检时抓出来的 **7 个关键隐患（N1–N7）**，核心目标是：**装到已经跑着 OpenClash 和 Tailscale 的路由器上，不破坏原有网络、不静默失效、改完策略立刻生效。**

### 修了什么

1. **修好 OpenClash 旁路规则静默失效的问题（N1）**
   - 之前脚本把 `inet fw4` 当成一个参数传给 `nft`，导致规则插不进去还把报错吞掉了。
   - 现在拆成正确参数，补齐了 IPv6 旁路链（`openclash_output_v6`、`openclash_mangle_output_v6`），并且支持在 OpenClash 自定义防火墙脚本的 `exit 0` **之前**安全插入/清理 VeilMesh 标记区块，不覆盖原有的 Tailscale 规则。
2. **避免误伤同机运行的 Tailscale，并兼容精简内核（N2）**
   - 之前 `postrouting` 转发伪装规则没有限定只作用于 VeilMesh 网卡，可能把同属 `100.64.0.0/10` 网段的 Tailscale 流量一起做了 NAT。
   - 现在强制限定 `iifname "<tun>"`；同时把依赖 `CONFIG_NFT_FIB_IPV6` 的 `fib daddr type` 换成更通用的 `meta pkttype`，在精简内核（包括 WSL2 6.6）上也能直接无错加载。
3. **不再把路由器原本的 `all.rp_filter=0` 改严（N3）**
   - 移除了强行修改全局 `net.ipv4.conf.all.rp_filter=2` 的动作，只设置 VeilMesh 自己那张虚拟网卡的 `rp_filter=2`，避免影响现有的 OpenClash/Tailscale/EasyTier 非对称路由。
4. **修好 `.ipk` 安装路径错位和漏打前端页面的问题（N4）**
   - 把 `veilmesh.init` 启动脚本里的路径统一对齐到 `/usr/libexec/veilmesh/`，补上 UCI 开关 `enabled='0'` 拦截与配置变更热重载（`service_triggers`），默认带 `--tun-mode auto`；同时让 `.ipk` 打包脚本把管理面板和客户端页面一起打进 `/usr/share/veilmesh/`。
5. **把“控制面”和“数据面”真正连成同一套状态（N5）**
   - 之前守护进程接口和实际转发引擎各自拿着一份路由表，导致面板里改出口或子网路由后数据面没反应。
   - 现在统一共享同一套 `SharedDataPlane`（会话表、路由器、出口解析器、节点 IP 映射、子网路由），并通过三级出口路由转发：**Mesh 节点直连/中继 → 子网路由 → 默认出口节点**，策略热更新立刻生效。
6. **加入网络后重启依然认得管理员的信任根（N6）**
   - 之前 `POST /api/client/join` 写入的 `join_root_pubkey_hex` 重启后没被用来初始化验签公钥。现在只要没显式用命令行覆盖，启动时和加入时都会优先用它来验签策略。
7. **状态接口不再“假装在线”（N7）**
   - 之前 `GET /api/status` 会把未吊销节点都写死成在线、0 ms。现在改为从实时会话表和路由器读出真实的在线状态、EWMA 延迟与跳数。
8. **顺手补齐的体验与稳定性**
   - **LuCI 可写路由控制**：在 `luci.veilmesh`（`ubus/rpcd`）与 `routing.js` 新增 `set_exit_mode` 和 `set_routes`，直接在 LuCI 内调整出口模式和路由，无需把管理端口暴露到局域网。
   - **修复多线程测试偶发撞端口**：隔离 `core-nat` 预测端口喷射测试的端口段，现在默认并行 `cargo test --workspace` 可以稳定全绿，不用再加 `--test-threads=1`。

### 实测验证结果

- **Rust 全仓测试（默认并发多线程）**：`88/88` 通过（含 `closed_loop_e2e` `11/11`）
- **WSL2 Linux 6.6 真实内核沙箱（直跑未修改的 `veilmesh-fw4.sh` 与 `openclash-bypass-hook.sh`）**：`PASS=22 FAIL=0`（确认保留 Tailscale 规则、`all.rp_filter` 保持 `0`、`iifname` 隔离与原子清理）
- **前端与隐私门禁**：管理面板 `11/11` 通过、客户端面板 `5/5` 通过、`scripts/privacy-scan.ps1` `PRIVACY_HITS=0`

### 仍然待真机验证（不能标为生产就绪）

- 物理 OpenWrt / iStoreOS 路由器上的实机部署与真实流量走 OpenClash 出口
- Windows 管理员模式下真实 `wintun.dll` 虚拟网卡转发
- 真实跨境 VPS 与公网跨运营商打洞、抓包和主动探测压测
- Android 真机 APK 与 Apple 开发者签名后的 iOS 真机运行

---

## v0.1.0（2026-12-28）—— 接通真实数据面、升级抗审查、补齐 LuCI 与沙箱测试

- 把 `ObfUDP v2`（带会话索引、验签后漫游、零丢包重协商密钥、国内多跳转发）和 `StealthTLS v2`（读写分离、TLS 1.3 后半程拟态、合法编码 `X25519MLKEM768` 指纹拟态、主动探测透明回落）落地到核心库。
- 在 `core-netstack` 接入 `smoltcp` 用户态协议栈、IPv6 解析与本地 FakeIP DNS 应答器，并修复并发死锁与慢流队头阻塞。
- 补齐 `core-nat` 打洞执行器与中继自动升级直连、加固 `rendezvous-server` 零知识验签与防流损坏。
- 新增 `veilmesh://join?...` 签名邀请链接、独立极简客户端面板（`apps/client-web`）、管理面板路由表 CRUD、OpenWrt/iStoreOS 现代 JS LuCI 应用（`openwrt/luci-app-veilmesh`）、GitHub Actions CI 与 WSL2 内核沙箱测试套件。

---

## v0.0.1（2026-12-28）—— 初始全栈架构原型

- 完成 10 个 Clean-room Rust Crate 骨架、双栈确定性虚拟 IP 派生、基础 `ObfUDP`/`StealthTLS`/信令服务、管理面板原型、Windows/Android/iOS 工程骨架与 5 环本地回环端到端测试。
