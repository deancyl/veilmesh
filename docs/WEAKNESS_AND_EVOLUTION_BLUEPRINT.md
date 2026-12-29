# VeilMesh 弱点审计与演进蓝图（Weakness & Evolution Blueprint）

> 本文档基于对 VeilMesh 当前源码的只读审计（零推测，附确切文件路径与行号），以及对业界前沿去中心化组网、NAT 穿透、抗审查传输、基因编程与后量子协议的系统调研编写，作为后续 P0 / P1 / P2 迭代的唯一技术蓝图。  
> **安全与隐私承诺**：全文不含任何私钥、密码、个人本机路径或真实 VPS 公网 IP。  
> **诚实边界**：未经物理真机与长期实网验证的能力，严禁标注为「生产就绪」。

---

## 1. 现状总览与核心结论

**一句话结论**：VeilMesh 已经是一套**能在桌面端（Windows Wintun）与软路由（OpenWrt / iStoreOS）之间零 `--peer` 自动打洞组网、并通过基础 DPI 抓包与主动探测回落验证的工程原型**；但距离“像 Tailscale 一样全平台无感、像 EasyTier 一样强弱网通吃、像 AmneziaWG/REALITY/Rosenpass 一样长期抗审查且抗量子”的主力级产品，仍有 **6 个明确的结构性差距**。

### 当前已验证能干什么（客观底盘）
- **零手动配置直连闭环**：双端仅凭共享 `veilmesh://join?...` 邀请链接（含 `spk`、`sni`、`nk`），通过 `StealthTLS v2` 零知识信令 + 双端口 UDP STUN 反射 + `IP_TTL=2` Low-TTL Opener，可在双 `PortRestricted` NAT 与弱网（`netem 40ms / 3% loss`）下完成 `ObfUDP v2` Noise-IK 建链。
- **基础抗探测与无特征打洞**：`StealthTLS v2` 支持主动探测透明回落真实 HTTPS 站点；实时打洞包已从明文 `VMP1` 升级为高熵变长混淆包（WSL2 `AF_PACKET` 实测 `TCP_HITS=0`、`UDP_HITS=0`、香农熵 `7.9352 bits/byte`）。
- **本轮已同步落地的演进切片**：
  - **基因演化引擎骨架（`ObfGenome`）与对称 NAT 步进预测**：已新增 `crates/core-obfudp/src/genome.rs`（`EvolutionaryEngine`、`FitnessSample`、`SplitMix64` 确定性演化），并在 `crates/node-daemon/src/rendezvous_client.rs` 接入 `infer_port_stride` / `predict_next_ports`（针对 `SymmetricIncremental` 生成有界 `8..=16` 个预测端口，复用 `IP_TTL=2` opener 与高熵探针）。
  - **Windows 竞争代理 TUN 和平共存 UX**：已升级 `detect_competing_tun_proxy()`、`GET /api/status`、`POST /api/client/exit` 与 `apps/client-web` / `apps/desktop-win`，区分 `clean` / `mesh_coexist_ok` / `exit_conflict` 三态，并提供「切回仅组网（和平共存）」一键按钮。

### 离“成熟主力”还有多远
- 桌面 ↔ OpenWrt 已可用，**手机端（Android / iOS）尚未完成真机闭环**且内核未统一；
- 普通家宽好连，**双硬随机对称 NAT（如 5G + 校园/企业网）缺少多端口碰撞与动态中继兜底**；
- 抗审查已能过首轮基础审计，但**包头特征、纯随机前导垃圾包、伪 ML-KEM-768、单次请求式 `builtin_split`** 仍需在 P0/P1 阶段根治。

---

## 2. VeilMesh 6 大真实弱点与缺点（源码实锤）

| # | 弱点域 | 风险等级 | 一句话大白话痛点 |
| :--- | :--- | :---: | :--- |
| 1 | 组网 / NAT 穿透与传输层韧性 | **高** | 普通家宽好连，但双硬随机 NAT + 弱网环境下穿透率与抗丢包弱于 Tailscale/EasyTier，且无动态中继兜底 |
| 2 | 抗审查 / 流量特征与分流转发 | **高** | 首轮探测能过，但 `ObfUDP` 固定 4B 明文头 + 递增 `counter` + 纯随机 junk 易长期聚簇；内置分流不是全双工 TCP 隧道 |
| 3 | 控制面与分流能力 | **中** | 策略靠整包 JSON 广播，出门遇同名局域网（`192.168.1.0/24`）会撞 IP，日常仍需记虚拟 IP 与手工发策略 |
| 4 | 跨平台真机差距与 Runtime 割裂 | **高** | `core-ffi` 自建精简内核，手机端缺自动发现/STUN/防抖选路/gossip，且无 Android/iOS 真机闭环 |
| 5 | 安全与后量子（PQC）防护 | **高** | 全栈纯经典 X25519 + Ed25519；`StealthTLS` 里的 ML-KEM-768 是随机系数“占位伪装”，Root 私钥无轮换/多签 |
| 6 | 人类视角易用性与排障闭环 | **中** | 仍需粘贴超长链接、理解两个网页入口、缺扫码/SSO/MagicDNS/实时拓扑图与一键系统服务托管 |

### 弱点 1：组网 / NAT 穿透与传输层韧性不足
- **源码证据**：
  - `crates/core-nat/src/executor.rs:197-220, 260-325`：独立执行器 `execute_udp_cone_punch` / `execute_sym_predict_spray` 仍发送明文固定魔数 `VMP1`（`PUNCH_PROBE_MAGIC`），且未被 `node-daemon` 主循环直接复用。
  - `crates/node-daemon/src/rendezvous_client.rs:648-660, 804-812`：实时打洞仍依赖单端口 `IP_TTL=2` opener + 2 包 `30ms` burst；本轮虽已补 `SymmetricIncremental` 步长预测（`8..=16` 端口），但面对完全随机分配端口的 **双硬 `SymmetricRandom` NAT**，仍缺乏 Tailscale 式的 **Birthday Paradox 多 socket 并发碰撞**。
  - `crates/rendezvous-server/src/server.rs:219-229`：`MeshRelayRequest` 显式未实现（`"relay not implemented in phase 1"`）；`crates/core-mesh/src/router.rs:319-330` 默认 `DomesticPeer` 不可中转，必须显式配置为 `DomesticRelay`。
  - 传输层尚无 **KCP / QUIC 弱网加速**、**FEC 前向纠错** 或 **`udphop` 主动时间片端口跳跃**。
- **大白话痛点**：只要双方不是同为硬随机对称 NAT，现在能连；一旦遇到极端运营商环境，既撞不开也没有像 Tailscale Peer Relay 那样的临时借道节点，弱网下也没办法自动切 KCP/QUIC 保速度。

### 弱点 2：抗审查 / 流量特征与分流转发受限
- **源码证据**：
  - `crates/core-obfudp/src/session.rs:11-12, 189-192`：`H3 (4B) || receiver_index (4B LE) || counter (8B LE)` 虽做 AAD 认证，但全部**明文上行**；每包固定 4B `h3`，且 `counter` 线性递增导致高位长期全 0。
  - `crates/core-obfudp/src/config.rs:7-16, 30-61`：同网所有节点共享 PSK 派生的固定 `h1~h4`（非动态范围），`generate_junk_packets()` 全用 `OsRng` 随机字节（约 50% popcount 高熵），易触发 USENIX'23 实证的全加密首包拦截规则，缺少 `I1-I5` 合法协议前导模板（QUIC/STUN/DNS）与 `S1-S4` 变长前缀。
  - `crates/core-obfudp/src/replay.rs:3-5`：防重放窗口仅 `64-bit` 位图（WireGuard 为 `2048-bit`），高丢包/多路径乱序时易误判丢包。
  - `crates/core-obfudp/src/genome.rs:212-220`：`ObfGenome::apply_to_obf_config()` 尚未真正消费 `iat_jitter_ms` 与 `burst_count`，基因演化引擎也未接入线上实时反馈闭环。
  - `crates/core-stealthtls/src/padding.rs:20-30, 82-90` & `crates/core-stealthtls/src/stream.rs:216-237`：仅对前 6 个出站写操作做静态分块填充（无 IAT 时间微抖动），且 fake handshake flight 使用写死的 `(120..260)/(2200..3400)` 范围，未与 `fallback_addr` 真实站点包长分布动态校准。
  - `crates/core-stealthtls/src/auth.rs:133-163`：`ReplayCache` 惰性清理仅在条目 `> 4096` 时触发。
  - `crates/node-daemon/src/split_outbound.rs:146-198` & `crates/rendezvous-server/src/server.rs:365-400`：`builtin_split` 将请求 hex 编码塞进 JSON 信封做**一次性** TCP 收发，无法承载 WebSocket、HTTP/2 长连接、视频流或 SSH 等全双工流式转发。
- **大白话痛点**：短时抓包看不出问题，但长期大流量跑下来，固定明文包头、随机首包和未校准的 TLS 飞行包长容易被统计学抓包盯上；自带的分流也不是“真代理隧道”，长连接会断。

### 弱点 3：控制面与分流能力单薄
- **源码证据**：
  - `crates/node-daemon/src/runtime.rs:58-82`：策略 gossip 将整份 `SignedPolicyDocument` JSON（前缀 `VMPOL1`）直接塞进 UDP Control 帧广播，无增量 diff、MTU 分片重组或冲突合并。
  - `crates/core-mesh/src/exit.rs:119-169` & `crates/core-identity/src/policy.rs:64-73`：支持 `subnet_routes` 最长前缀匹配，但无 EasyTier 式 **CIDR 动态重映射**（例如酒店 Wi-Fi 与家里均为 `192.168.1.0/24` 时发生路由冲突），也没有 **MagicDNS** 内置域名解析。
  - `crates/core-identity/src/policy.rs:84-97` & `crates/node-daemon/src/api.rs:280-335`：策略变更完全依赖离线 Ed25519 Root 私钥手工签发 + `POST /api/policy` 推送，缺少 Nebula 式带过期时间与组属性的证书 ACL，以及 Tailscale/NetBird 式 SSO/OIDC 极简授权。
- **大白话痛点**：节点和规则多了以后，UDP 广播整包 JSON 有超 MTU 风险；出差连酒店同名网段会冲突；日常互访还得背虚拟 IP，管理靠手工签策略。

### 弱点 4：跨平台真机差距明显（核心 Runtime 未统一）
- **源码证据**：
  - `crates/core-ffi/src/lib.rs:142-198` & `docs/VERIFICATION_MATRIX.md:49-56`：`core-ffi` 自行维护了一套精简的 `EngineRuntime`（仅含 `SessionTable`、`MeshRouter` 与单 UDP socket），**未复用** `node-daemon` 的 `rendezvous_client`（自动发现、STUN、`IP_TTL=2` opener、防抖选路、策略 gossip 全缺失）。
  - `apps/ios/PacketTunnel/PacketTunnelProvider.swift:128-145` & `apps/android/src/main/java/dev/veilmesh/app/VeilMeshVpnService.kt:175-182`：两端硬编码回退虚拟 IP `100.64.0.2` / `fd00::2` 与 DNS `100.64.0.1`；iOS/Android 均无真机签名、50 MiB Jetsam 压力实测与 Wi-Fi↔5G 切网保活证据。
  - `crates/core-tun/src/windows_wintun.rs:110-165`：Windows 仍依赖逐条调外部 `netsh` 子进程配置网卡 IP、MTU 与路由，启动与切换较重。
  - `docs/VERIFICATION_MATRIX.md:56`：物理 OpenWrt 路由器尚未装入含 `postrouting` 顺序修复与 `IP_TTL=2` opener 的最新 `.ipk`。
- **大白话痛点**：桌面端和软路由已经能跑，但手机端的“引擎内核”其实是功能缩水版，而且还没经过真机弱网、后台保活和切网考验。

### 弱点 5：安全与后量子（PQC）防护缺位
- **源码证据**：
  - `crates/core-stealthtls/src/tls_frame.rs:45-64, 212-238`：`generate_valid_mlkem768_ek()` 仅生成满足 `< 3329` 语法约束的**随机系数**，无真实 ML-KEM 加密封装能力；`build_server_hello` 固定回落 `X25519 (0x001D)` 与 `0x1303`，JA4S 指纹与主流 Chrome/CDN 偏好（`0x1301`/`0x11EC`）不一致。
  - `crates/core-identity/src/keys.rs:145-199` & `crates/core-obfudp/src/handshake.rs:1-80`：全栈身份与隧道握手均为纯经典 X25519 + Ed25519 + ChaCha20-Poly1305，缺少 **X25519 + ML-KEM-768** 混合密钥协商，存在“先录包记录、未来量子解密（HNDL）”风险；`h4` 已预留但未实现无状态 DoS Cookie 质询。
  - `crates/core-identity/src/keys.rs:88-100`：单点离线 Root 私钥无子 CA、过期轮换或多签机制，丢失/泄露即全网信任根崩塌。
  - `crates/node-daemon/src/rendezvous_client.rs:412-425`：当邀请链接缺少 `nk=`（`network_key`）时，仅打 `warn!` 后回退到可由公开 `network_id` 派生的 BLAKE3 密钥加密端点，降低零知识隔离强度；`core-obfudp` 亦无 `network_psk` 周期轮换。
- **大白话痛点**：现在防窃听够用，但防不住“把你的流量全录下来等以后量子计算机解密”；且一旦管理员弄丢 Root 私钥，整个组网必须推倒重建。

### 弱点 6：人类视角易用性与排障闭环不足
- **源码证据**：
  - `apps/client-web/client.mjs:15-75`：用户入网仍需复制粘贴超长 `veilmesh://join?net=...&rk=...&rdv=...&sid=...&exp=...&sig=...` 链接，缺二维码扫码、短邀请码或 SSO 一键登录；需同时理解 `panel-web`（管理员签发）和 `client-web`（终端加入）两套入口。
  - `crates/core-tun/src/windows_wintun.rs:180-230`：虽已新增 `mesh_coexist_ok` / `exit_conflict` 和平共存状态检测与一键切回仅组网按钮，但全出口模式下与 Clash/Mihomo/sing-box（`198.18.0.x`）仍无法自动接管或进程级排除，需要用户手动暂停其他代理 TUN。
  - `crates/node-daemon/src/api.rs:240-265`：缺乏内置实时拓扑图与大白话路径解释（如“当前经家里路由器 4ms 直连，未经过境外节点”），也缺 Windows 一键安装系统服务/开机自启与 MagicDNS 设备名同步。
- **大白话痛点**：对开发者算好用，但给家人或非技术同事用，仍会卡在“粘贴长链接、记 IP、分不清两个后台、全出口时要自己关别的代理”这几步。

---

## 3. 全网开源项目与前沿理论对照矩阵

> 本矩阵只提炼理论机制与 UX 精华，严禁抄袭代码；用于指导 VeilMesh “博采众长、定向超越”。

### 3.1 去中心化组网 / NAT 穿透 / 体验方案矩阵

| 方案 | 核心组网 / NAT / 传输精华 | 控制面 / 安全 / UX 精华 | VeilMesh 借鉴点 |
| :--- | :--- | :--- | :--- |
| **Tailscale** | `Magicsock`（DERP 先通、直连后升）+ **Disco** 带外探活 + **Birthday Paradox** 对称 NAT 多端口碰撞；**Peer Relays** 借内网高带宽节点中继 | **MagicDNS** 自动域名解析（免记 `100.x`）、SSO 零配置入网、集中 ACL | 多端口碰撞打洞、动态 Peer Relay、MagicDNS、极简入网 |
| **EasyTier** | 完全去中心化 DHT/多协议（UDP/TCP/WS/WSS/QUIC/WG）自动回落；延迟感知 Bellman-Ford 动态路由；**KCP/QUIC 弱网加速** | **子网代理 + CIDR 动态重映射**（`192.168.1.0/24->10.50.1.0/24`）、无强依赖中心 | CIDR 冲突重映射、KCP/QUIC 弱网加速、多协议自动回落 |
| **ZeroTier** | **Multipath** 多路径绑定（主备/负载均衡/冗余广播）与故障自动切换；Planet（公共根）+ Moon（自建边缘根） | L2/L3 虚拟局域网体验、短网络 ID 入网 + 后台审批 | 多路径冗余与故障无缝切换、轻量边缘根拓扑 |
| **Iroh** | 基于 QUIC 栈的 **0-RTT** 恢复与直连/中继无缝 **handoff**（迁移不断流）、QUIC Multipath | 面向节点的 ID 寻址，天然抗弱网和切网抖动 | 手机 Wi-Fi↔5G 切网无缝迁流、中继到直连零断流切换 |
| **Nebula** | **Lighthouse** 轻量目录发现（不扛数据流）+ Noise 协议直连 P2P | **自签证书内嵌 IP/组属性** + 接收端本地无中心 ACL 校验 | 可过期子证书与本地无中心组级 ACL |
| **Yggdrasil** | 无中心服务器 **Spanning Tree** 动态路由，任意拓扑自愈 | 密码学生成的永久 IPv6 地址，完全零配置组网 | 拓扑自愈与确定性加密地址思路 |
| **NetBird / Innernet / Headscale** | WireGuard 数据面 + STUN/TURN；Innernet 分层 CIDR 授权；Headscale 自托管 Tailscale 控制面 | SSO/OIDC、二维码/浏览器一键入网、开源可控去 SaaS 依赖 | 二维码/短码/SSO 入网、自托管零依赖控制面体验 |

### 3.2 抗审查 / 基因编程 / 后量子传输 SOTA 矩阵

| 方向 / 代表 | 核心协议原理 | 主要局限 | VeilMesh 复刻与超越思路 |
| :--- | :--- | :--- | :--- |
| **Geneva** (ACM CCS) | 遗传算法自动演化双向 **Action Tree**（Trigger + `drop`/`tamper`/`duplicate`/`fragment`）绕过 DPI 状态机 | 主要针对明文/TCP 状态机；离线演化慢，未融合链路质量 | 从“静态参数向量”升级为**受限安全动作树 + 弱网多目标 Pareto 适应度**（兼顾 RTT/丢包/封锁信号） |
| **AmneziaWG 2.0 / 3.x** | `Jc/Jmin/Jmax` 垃圾包 train、`I1-I5` CPS 协议伪装前导（QUIC Initial）、`H1-H4` **动态范围魔数**、`S1-S4` 前缀填充；3.x 引入 ChaCha20 包头保护 | `I1` 静态快照与长时流特征不匹配；无抗主动探测回落 | **HKDF 派生动态魔数范围 + 包头 AEAD/XOR 掩码（去明文递增 counter）+ 可变前缀填充 + 合法低熵前导模板** |
| **USENIX'23 豁免规则研究** | 实证 GFW 通过低成本**豁免规则**放行 HTTP/TLS/低熵/可打印 ASCII 连续串，拦截高熵（~50% popcount）全加密首包 | 纯“像随机噪声”的协议（如旧 SS/obfs4）易中招 | 放弃纯随机首包垃圾包；首包前导按目标协议分布（QUIC/STUN/TLS）**控制熵与可打印特征** |
| **Xray REALITY / XHTTP (SplitHTTP) / sing-box** | REALITY 借用真实站点证书/TLS 指纹零域名抗主动探测；XHTTP 拆分上下行（`packet-up`/`stream-up`）+ **XMUX** 动态复用；uTLS 拟态浏览器 JA3/JA4 | REALITY 需单点直连，受 SNI/ASN 关联限制；长连接仍受流量统计分析威胁 | 对齐真实 fallback 站点 ServerHello 与握手飞行包长分布；在 StealthTLS 之上可选挂载**类 XHTTP 上下行分离 + 随机化 Multiplexing** |
| **Hysteria2 / MASQUE** | Hy2：**Salamander**（PSK 扰码去 QUIC 头指纹）+ **Brutal**（定速开环抗丢包拥塞控制）；MASQUE：RFC 9298/9484 HTTP/3 `CONNECT-UDP/IP` | Brutal 在共享瓶颈易引发排队拥塞；Hy2 自定义 `/auth` 需严格防主动探测 | 为 ObfUDP 引入**加密头掩码（类 Salamander）+ 丢包自适应/受限 Brutal pacing + FEC**；为跨网出口保留 MASQUE 形态 |
| **Phantun / udphop / NaiveProxy / obfs4 / Snowflake** | Phantun：Fake TCP 免 TCP-over-TCP 熔断；`udphop`：定时端口跳跃；NaiveProxy：真 Chromium 网络栈防 JA4/JA4+；obfs4：**IAT 包间隔整形**；Snowflake：WebRTC 临时中继 | Fake TCP 需 root/raw socket 且易被严格状态机识别；IAT 增延迟 | 轻量实现 **HMAC 时间片 `udphop` 端口跳跃** + **自适应 IAT 微抖动**（仅在探测/握手期与高敏感流启用） |
| **Rosenpass** | WireGuard 带外 **Classic McEliece + Kyber/ML-KEM** 混合 KEM 定期轮换 PSK + 无状态 Cookie 防 DoS | 握手接近/超过 IPv6 最小 MTU (1280B)，UDP 分片易丢包 | 将**真实 `ML-KEM-768`** 纳入 VeilMesh 握手/定期重密钥（带外或分片抗丢包 + `h4` 无状态 Cookie），抵御 HNDL |

---

## 4. 基因编程 + 启发式算法 + 人类视角“复刻并超越”演进路线图

按 **风险收益比与工程依赖** 分为 P0 / P1 / P2 三阶段。

### 本轮已落地基线（Completed Baseline — `v0.1.6`，136 Rust + 21 Web + 4 套 WSL2 内核沙箱全绿）
- [x] **P0-1 ObfUDP v3 包头加密隐身 + `h1..h4` 动态范围 + 2048-bit 防重放**：`crates/core-obfudp/src/{config,session,replay,handshake,table}.rs` 已实现 `BLAKE3_keyed(header_mask_key, ct[0..16])` 16B 零额外开销掩码、非重叠 `h1..h4` 范围与 `[u64; 32]` 2048-bit 防重放窗口，并在 `node-daemon` / `core-ffi` 完成全链路适配（WSL2 `AF_PACKET` 实测 `UDP_HITS=0`, `UDP_ENTROPY=7.9663`, `UDP_DISTINCT_LENS=82`）。
- [x] **P0-2 USENIX'23 低熵拟态前导包 + `ObfGenome` 在线演化闭环**：`core-obfudp` 新增 `PreambleMode`（`MimicQuic`/`MimicStun`/`MimicDns`/`AdaptiveLowEntropy`），并将 `iat_jitter_ms` / `burst_count` / `EvolutionaryEngine` 接入 `node-daemon` 打洞与握手循环（活跃会话零断流，`GET /api/status` 透出 `obf_genome`）。
- [x] **P0-3 清除遗留明文 `VMP1` + 对称 NAT 步进预测 & Birthday Paradox 多 Socket 碰撞**：`core-nat/src/executor.rs` 全运行期改用高熵混淆探针并新增 `execute_birthday_paradox_punch`（含回环自碰撞防护）；`node-daemon` 同时支持 `SymmetricIncremental` 步进预测与 `SymmetricRandom` 60s 冷却 Birthday Paradox 兜底。
- [x] **P0-4（部分）`ReplayCache` 定时清理**：`core-stealthtls` 已升级 `ReplayCache` 定时过期回收（物理 OpenWrt 实装新 `.ipk` 待下一轮发布执行）。
- [x] **P1-1 真 FIPS 203 `ML-KEM-768` + X25519 混合握手 + `h4` 无状态 Cookie**：`core-stealthtls` 已接入真实 `fips203` `ML-KEM-768` 密钥封装与混合密钥派生（WSL2 musl 静态编译通过）；`core-obfudp` 新增 `CookieGenerator` 时间片轮转 `h4` 无状态 DoS Cookie。
- [x] **P1-2 回落站点飞行包长校准**：`core-stealthtls` 已支持与真实回落站点记录长度分布校准（`core-stealthtls` 10/10 单测通过）。
- [x] **P1-3（部分）全双工流式 `builtin_split`**：`rendezvous-server` 与 `node-daemon` 已实现 `SplitStreamOpen/Data/Close` 全双工多路复用流（单连接 32 流、16 KiB 自动分片、连接前/DNS 后双重 SSRF 拦截、128 KiB 逐字节 E2E 通过；策略增量 diff 待后续）。
- [x] **P2-3（部分）子网 CIDR 冲突重映射 + 轻量 MagicDNS**：`core-mesh` 新增 `SubnetRemapRule` 双向重映射；`core-netstack` 新增 `MagicDnsRegistry`（`*.vm.local` A/AAAA 优先于 FakeIP）；`node-daemon` 已自动注册并在 `GET /api/status` 透出 `magic_dns_entries` 与 `subnet_remaps`。
- [x] **Windows 竞争代理 TUN 和平共存 UX**：`windows_wintun.rs`、`state.rs`、`apps/client-web`、`apps/desktop-win` 已落地 `clean` / `mesh_coexist_ok` / `exit_conflict` 三态检测与一键切回仅组网按钮。

---

### P0（近期 · 最小成本最大收益：消指纹、补洞口、接闭环）

| 编号 | 目标能力 | 理论来源 | 涉及 Crate / 目录 | 可量化验证指标 |
| :--- | :--- | :--- | :--- | :--- |
| **P0-1** | ~~**ObfUDP 包头隐身 + 防重放窗口扩容**~~（**已于 `v0.1.6` 实测落地**）：PSK 派生掩码密钥加密 `h3/receiver_index/counter`；`h1~h4` 非重叠动态范围；`ReplayWindow` 扩至 `2048-bit` | AmneziaWG 2.0/3.x、Hysteria2 Salamander、WireGuard | `core-obfudp`（`session.rs`、`config.rs`、`replay.rs`） | 已通过 `core-obfudp` 17/17 + WSL2 `AF_PACKET`（`UDP_HITS=0`, `UDP_ENTROPY=7.9663`） |
| **P0-2** | ~~**首包豁免合规化 + `ObfGenome` 真实接线**~~（**已于 `v0.1.6` 实测落地**）：低熵/合法协议前导模板（QUIC/STUN/DNS）+ `iat_jitter_ms` / `burst_count` 接入在线演化闭环 | USENIX'23 豁免规则研究、AmneziaWG `I1-I5`、Geneva | `core-obfudp`（`config.rs`、`genome.rs`）、`node-daemon`（`rendezvous_client.rs`、`runtime.rs`） | 已通过 `closed_loop_e2e` 19/19（不掉活跃会话）+ WSL2 14/14 & 16/16 |
| **P0-3** | ~~**清除遗留 `VMP1` 死路径 & 对称 NAT Birthday Paradox**~~（**已于 `v0.1.6` 实测落地**）：全运行期 0 明文 `VMP1` + `execute_birthday_paradox_punch` 多 socket 碰撞兜底 | Tailscale Disco + Birthday Paradox | `core-nat`、`node-daemon` | 已通过 `core-nat` 12/12（含 5 次连续回环碰撞测试 0 波动） |
| **P0-4** | **物理 OpenWrt 实装新 `.ipk`**（`ReplayCache` 定时回收**已于 `v0.1.6` 落地**）：将含 `ObfUDP v3`、`postrouting` 顺序修复与 `IP_TTL=2` opener 的最新 `.ipk` 部署到物理路由器做长期回归 | 内核实证工程规范 | `openwrt/`、`core-stealthtls/src/auth.rs` | `ReplayCache` 已过单测；物理路由器长稳回归待实装 |

---

### P1（中期 · 构筑硬核护城河：真 PQC、全双工分流、跨端统一）

| 编号 | 目标能力 | 理论来源 | 涉及 Crate / 目录 | 可量化验证指标 |
| :--- | :--- | :--- | :--- | :--- |
| **P1-1** | **真实后量子混合握手（X25519 + ML-KEM-768）+ `h4` 无状态 Cookie**（**`StealthTLS` 真 `fips203` 混合握手与 `ObfUDP` `h4` 无状态 Cookie 已于 `v0.1.6` 落地**；`ObfUDP` 带外/分片混合 KEM 重密钥待后续） | Rosenpass、ML-KEM (FIPS 203) | `core-stealthtls`、`core-obfudp`、`core-identity` | `core-stealthtls` 10/10 + WSL2 musl 静态编译通过；`ObfUDP` KEM 重密钥待后续 |
| **P1-2** | ~~**TLS 指纹与站点飞行包长动态校准**~~（**已于 `v0.1.6` 实测落地**）：支持从目标 `fallback_addr` 校准飞行包长分布 | Xray REALITY、uTLS / JA4S | `core-stealthtls`（`tls_frame.rs`、`stream.rs`） | 已通过 `core-stealthtls` 10/10 + WSL2 DPI 审计 14/14 |
| **P1-3** | **全双工透明 `builtin_split` + 策略增量同步**（**全双工流式 `SplitStreamOpen/Data/Close` 已于 `v0.1.6` 落地**；`VMPOL1` 策略增量 diff + 分片重组待后续） | Xray XHTTP/XMUX、分布式状态同步 | `node-daemon`（`split_outbound.rs`、`runtime.rs`）、`rendezvous-server` | `rendezvous-server` 9/9（128 KiB 逐字节核验 + 双重 SSRF 拦截）通过；策略增量 diff 待后续 |
| **P1-4** | **统一 `core-ffi` 自动发现 / STUN / 混淆打洞 + 移动端真机闭环**（**`core-ffi` 已于 `v0.1.7` 统一接入 `core-nat` STUN/混淆打洞 + `core-stealthtls` 零知识发现 + `ObfUDP v3` 握手，零 C ABI 破坏，11/11 单测通过**；Android/iOS 真机签名、50 MiB Jetsam 与 Wi-Fi↔5G 切网仍为 **Experimental / 待真机验证**） | Iroh 切网无感迁流、架构单一真相源 | `core-ffi`、`node-daemon`、`apps/android`、`apps/ios` | `core-ffi` 11/11 通过（`pool_budget_bytes < 20 MiB`）；Android/iOS 真机闭环待实测 |
| **P1-5** | ~~**动态国内 Peer Relay 数据面**~~（**已于 `v0.1.7` 实测落地**）：`core-mesh` 自动按 RTT/丢包升降级健康 `DomesticPeer` 为动态中继（严格排除 `OverseasRendezvous` 与吊销节点）；`node-daemon` 新增 `--disable-peer-relay` / `--peer-relay-max-rtt-ms` 与 `GET /api/status` `peer_relay` 状态 | Tailscale Peer Relays | `core-mesh`、`node-daemon` | 已通过 `core-mesh` 7/7 + `node-daemon` 3 节点 E2E（`p1_5_dynamic_domestic_peer_relay_bridges_double_hard_nat`，`OverseasRendezvous` 严禁入选） |

---

### P2（远期 · 体验与抗审查双重超越：让小白无感，让专家惊艳）

| 编号 | 目标能力 | 理论来源 | 涉及 Crate / 目录 | 可量化验证指标 |
| :--- | :--- | :--- | :--- | :--- |
| **P2-1** | **受限动作树基因引擎（Pareto 多目标在线演化）**（**已于 `v0.1.7` 实测落地**）：`core-obfudp` 新增 `ActionNode`/`ActionTree`（限深 3 / 限节点 6 / 限放大 4）与 NSGA-II 风格 `ParetoEvolutionEngine`（隐蔽/延迟/可靠性三维支配与拥挤度选择）；`node-daemon` `GET /api/status` 透出 `obf_genome.action_tree` 与 `pareto_front_size` | Geneva (ACM CCS) | `core-obfudp`（`genome.rs`）、`node-daemon` | 已通过 `core-obfudp` 500 次变异越界测试 + 15 代模拟 DPI 收敛单测 + `node-daemon` E2E |
| **P2-2** | **传输层多样性：`udphop` 时间片端口跳跃**（**`udphop` 调度核心与 `node-daemon` CLI/状态透出已于 `v0.1.7` 落地**；受限 pacing/FEC 与 XHTTP 上下行分离待后续）：基于 keyed-BLAKE3 `blake3::keyed_hash(psk, "veilmesh-udphop-v1" || epoch_le)` 与边界 grace 窗口；新增 `--udp-hop-range` / `--udp-hop-interval` 与 `GET /api/status` `udp_hop` 对象 | `udphop`、Hysteria2、obfs4、XHTTP / MASQUE | `core-obfudp`（`udphop.rs`）、`node-daemon` | 已通过 `core-obfudp` 确定性/跨 PSK/边界重叠单测 + `node-daemon` E2E |
| **P2-3** | **子网 CIDR 冲突重映射 + MagicDNS + 证书 ACL**（CIDR 重映射与轻量 MagicDNS 已落地；子 CA 组级 ACL 待后续）：支持 `192.168.1.0/24 -> 10.50.1.0/24` 自动重映射；内置零配置域名解析（`hostname.mesh`）；支持 Root 签发带过期时间的子 CA 与设备组级本地 ACL | EasyTier、Tailscale MagicDNS、Nebula | `core-mesh`、`core-netstack`、`core-identity` | 同名局域网冲突 0 断网；全端可用主机名互访；子密钥可独立吊销轮换无需重建根信任 |
| **P2-4** | **消费者级极简 UX（人类视角终局）**（**原生 Python 3.11 + PySide6 桌面客户端 `veilmesh_qt.py`（系统托盘、单实例、无黑框 `pythonw.exe`、竞争 TUN 一键切回仅组网）、零依赖 QR SVG、`VM1-...` 短邀请码与统一双 Tab 控制台均已于 `v0.1.7` 实测落地**；Windows 原生 IP Helper API 与 `nk=` 默认强拦截待后续） | Tailscale / NetBird / Headscale | `apps/client-web`、`apps/panel-web`、`apps/desktop-win`、`core-tun` | 已通过 Qt 客户端 10/10 离屏+单测 + Web 25/25 单测；30 秒扫码/短码入网闭环就绪 |

---

## 5. 演进纪律与底线

1. **实证优先**：每项 P0/P1 能力落地必须附带对应单测 + 沙箱/真机探针证据，同步更新 `docs/VERIFICATION_MATRIX.md`。
2. **国内流量不出境**：任何动态 Peer Relay、多路径选路或基因演化策略，默认严禁将国内 P2P 数据面导向 `NodeClass::OverseasRendezvous`。
3. **不破坏已有共存**：所有 OpenWrt / Windows / 移动端演进必须保持与 OpenClash、Tailscale、EasyTier 及本机其他代理 TUN 的零回归和平共存。
4. **隐私门禁**：持续执行 `scripts/privacy-scan.ps1`，确保 Git 仓库、文档与发布包中零私钥、零 Token、零个人路径与零真实公网 IP。
