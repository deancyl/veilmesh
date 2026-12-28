# VeilMesh 验证矩阵（Verification Matrix）

> **核心铁律：未经实测验证的能力，严禁标注为「生产就绪（Production Ready）」。**  
> 本矩阵按证据等级严格分级：`已通过内核/系统沙箱验证`、`仅通过单元测试/回环仿真`、`实验性 / 待真机验证`。

最后更新：2026-12-29

---

## 1. 已通过真机 / 内核沙箱 / CI 验证

| 组件 / 场景 | 验证环境 | 验证脚本 / 命令 | 实测结果 | 备注 / 发现 |
| :--- | :--- | :--- | :--- | :--- |
| **GitHub Actions CI 多平台构建与测试** | GitHub Hosted (`ubuntu-latest` / `windows-latest`) | Run `52334668648` (`main@7af23be`) | **6/6 已完成 Job 全绿**（iOS 在 `macos-latest` 队列排队） | `Rust Workspace Tests (ubuntu-latest)`、`Rust Workspace Tests (windows-latest)`、`Build OpenWrt Static musl & IPK`（含 `x86_64`/`aarch64` `veilmesh-rendezvous` 与 `--include-luci`）、`Build Android core-ffi (arm64-v8a)`、`Panel & Client Web Tests`、`Privacy & Secret Leak Gate` 全部 `success`。 |
| **启发式防抖多路径选路 + 竞争 TUN 检测 + 真实 `POST /api/client/exit`** | Windows 11 (`veilmesh-daemon.exe v0.1.3`) ↔ 境外 VPS ↔ `iStoreOS 24.10.8` (`v0.1.3`) | 22 秒零 `--peer` `--join-uri` 实网自闭环 + `POST /api/client/exit` + `scripts/vps-doctor.sh` | **PASS**（已实测） | 延迟由 `514ms` 降至 **`3–5ms`**（`lan_physical`, `score=994`），22s 内 **0 次抖动/0 次重复打洞**；自动检测出本机 `198.18.0.2` 竞争代理 TUN 并输出大白话提示；`POST /api/client/exit` 实调 `200 OK`；VPS `vps-doctor.sh` 输出 `OK=11 WARN=0 FAIL=0`。 |
| **全自动零知识信令 + 真实公网 STUN + `VMP1` 打洞闭环（零 `--peer`）** | Windows 11 (`veilmesh-daemon.exe --tun-mode mock`) ↔ 境外 VPS (`Ubuntu 18.04`, `StealthTLS v2` TCP `8443` + `DualPortReflector` UDP `3478/3479`) ↔ `iStoreOS 24.10.8` (`--tun-mode auto`) | 双方**仅配共享 `--join-uri`**（含 `spk`/`sni`/`nk`，零手动 `--peer`） | **PASS**（已实测） | ① **公网 UDP `3478/3479` STUN 反射全通**，双端均正确识别为 `PortRestricted`（`mapped` 分别为公网 IPv4:端口）；② **OpenWrt 出站带 `SO_MARK=0x564d`** 绕过 OpenClash 经 `StealthTLS v2` 注册至真零知识 `network_bucket`；③ **双端 `VMP1` 打洞双向确认**（同时打通内网直连地址与公网反射地址），约 **6s** 内自动完成 `ObfUDP v2` Noise_IK 建链，双端 `/api/status` 均报告 `active_sessions=1`。 |
| **真机 OpenWrt 部署与零回归 (`iStoreOS 24.10.8`)** | `iStoreOS 24.10.8` / `Linux 6.6.144 x86_64`（局域网参考路由器） | `opkg install --force-reinstall veilmesh_0.1.2_x86_64.ipk luci-app-veilmesh_0.1.2_all.ipk` + UCI `join_uri` + `/etc/init.d/veilmesh restart` | **PASS**（已实测） | 已修复 `veilmesh-fw4.sh` BusyBox `mktemp` 后缀坑（改用 `nft -f -`），实测 **`nft list table inet veilmesh` 完整加载成功**（TCP MSS `rt mtu` 钳制 + `iifname "vm0"` v4/v6 `masquerade` 均生效，**零报错**）；`vm0` (`10.196.42.139/16`)、`tun_active=true`、`meta mark 0x564d return` 置顶 `openclash_output` / `openclash_mangle_output`，OpenClash/Tailscale/EasyTier/`br-lan` 零回归。 |
| **Windows 真实 Wintun `0.14` ↔ OpenWrt 跨主机隧道** | Windows 11 (管理员, `veilmesh-daemon.exe --tun-mode auto`, `wintun.dll 0.14`) ↔ `iStoreOS 24.10.8` (`--tun-mode auto`) | 零 `--peer` `--join-uri` + `ping -n 4 10.196.42.139` | **PASS（ICMP Echo Reply 实通；全量出口遇本机竞争 TUN 已加检测）** | 实测经境外 VPS 零 `--peer` 自动打洞后收到真实 **`Reply from 10.196.42.139: bytes=32 TTL=64`**（首次真机 Wintun ↔ OpenWrt ICMP 双向通包）；同时定位出本机运行中的竞争代理 TUN（`198.18.0.1` 的 `/3~/5` 路由）与旧版 10s 重复打洞抖动，已在 `v0.1.3` 用启发式防抖选路 + `detect_competing_tun_proxy()` 根治。 |
| **境外 VPS `StealthTLS v2` 跨国实网联调（与 EasyTier 独立共存）** | 境外 `Ubuntu 18.04.5 LTS` / `Linux 4.14.129 x86_64`（`veilmesh-rendezvous` 静态 musl，TCP `8443`） | `curl --noproxy '*' --resolve www.microsoft.com:8443:<VPS_IP>` + `cargo test -p rendezvous-server --test e2e_rendezvous live_vps_stealthtls_handshake_and_zero_knowledge_roundtrip -- --ignored` | **PASS**（已实测） | ① **主动探测透明回落**：无凭证直连 `8443` 返回真实 `www.microsoft.com` (`Server: AkamaiGHost`, `HTTP/1.1 200 OK`)；② **跨国 `StealthTLS v2` 握手与零知识信令**：Chrome 130+ ClientHello + REALITY SessionID 认证 + AnyTLS padding 实测通过（`stealthtls_hs_ms=668`, `register_rtt_ms=499`），Ed25519 `RegisterEndpoints` / `PutPolicySnapshot` / `GetPolicySnapshot` / `RelayDisabled` 全通过；③ **零回归**：同机 `easytier-core`、`caddy` (`80/443`)、`v2ray` 进程 PID 与端口 100% 未动（systemd `veilmesh-rendezvous.service` 独立隔离）。**未覆盖**：`DualPortReflector` 跨运营商打洞、`node-daemon` 信令客户端接入、以及真实 GFW 长期抓包分析。 |
| **WSL2 Debian `x86_64-unknown-linux-musl` 静态构建 & `.ipk` 打包** | WSL2 Debian 13 (`trixie`), `musl-tools 1.2.5`, `rustup 1.101.0` | `openwrt/build-openwrt-musl.sh` + `openwrt/build-openwrt-ipk.sh --version 0.1.1 --arch x86_64 --include-luci` | **PASS**（已实测） | 修复了 `core-tun/src/socket.rs` Linux `SO_MARK` 编译缺陷（改用 `libc::setsockopt`）并将 `libloading` 限定为 Windows 依赖；产出静态链接 `veilmesh-daemon` (`2.2M`)、`veilmesh-rendezvous` (`1.7M`)、`veilmesh_0.1.1_x86_64.ipk` (`1.1M`)、`luci-app-veilmesh_0.1.1_all.ipk` (`12K`)。 |
| **双 NAT + WAN 弱网 + 策略路由 + `/dev/net/tun`** | WSL2 Debian (`Linux 6.6.87.2-microsoft-standard-WSL2 x86_64`, `uid=0`, `iproute2`, `nftables v1.1.3`, `tc`) | `wsl -d Debian -- sh sandbox/test-nat-netem-topology.sh` | **PASS=9 FAIL=0**（exit 0） | `/dev/net/tun` 可读写 (`crw-rw-rw- 10, 200`)；5 个隔离 `ip netns` (`vm_a`/`vm_nat_a`/`vm_wan`/`vm_nat_b`/`vm_b`) 经 `nftables masquerade` + `tc netem delay 40ms 10ms loss 3%` 实测 ICMP 8/8 连通（`rtt avg=47.1ms`），NAT 计数器递增，`ip rule add fwmark 0x564d lookup 100` 生效。 |
| **OpenClash 共存钩子 `openclash-bypass-hook.sh`** | WSL2 Debian (`Linux 6.6.87.2`, `nftables v1.1.3`, 隔离 `ip netns vm_openwrt_sim`) | `wsl -d Debian -- sh sandbox/test-nftables-openclash.sh` | **PASS=22 FAIL=0** | 未修改脚本直跑（`meta pkttype` 替换 `fib daddr type`、`iifname` masquerade 守卫、`all.rp_filter` 保持 `0`、`openclash_output_v6` / `openclash_mangle_output_v6`、`--install-hook` 保留 Tailscale 与 `exit 0`）。 |
| **Windows 实进程 Daemon 探针 (`veilmesh-daemon.exe`)** | Windows 11 PowerShell 5.1 | `powershell -NoProfile -ExecutionPolicy Bypass -File sandbox/test-windows-daemon-live.ps1` | **PASS=12 FAIL=0**（exit 0） | 实进程启动/健康探活 (`/api/health`、`status`、`doctor`、`routes`、`/index.html` 均 200)；路径穿越 403；跨域 `Origin` 变更接口 403。 |

---

## 2. 仅通过单元测试/回环仿真

| 组件 / Crate | 验证方式 | 最近实测结果（来源：板消息 #42/#43） | 局限性说明 |
| :--- | :--- | :--- | :--- |
| `core-identity` | `cargo test` | 7/7 passed | 签名/InviteUri/Policy 逻辑验证，不含真机时钟漂移测试。 |
| `core-mesh` | `cargo test` | 4/4 passed | 内存路由/状态机单测。 |
| `core-nat` | `cargo test` | 8/8 passed | 回环/仿真打洞逻辑，非真实运营商 Symmetric NAT。 |
| `core-netstack` | `cargo test` | 19/19 passed | 用户态协议栈单测。 |
| `core-obfudp` | `cargo test` | 7/7 passed | 混淆编解码与帧校验单测，未在真实 DPI 环境抓包验证。 |
| `core-stealthtls` | `cargo test` | 6/6 passed | 回环 TLS 隧道与拆分单测，未对真实公网 VPS/GFW 验证。 |
| `core-tun` | `cargo test` | 12/12 passed | Mock/抽象 TUN 接口单测，不含真实 `wintun.dll` 驱动转发。 |
| `core-ffi` (`veilmesh_ffi`) | `cargo test` | 7/7 passed | C-ABI 生命周期、边界与有界包池单测；不含 Android/iOS 真机 JNI/Swift 链接运行。 |
| `node-daemon` | `cargo test` + `closed_loop_e2e.rs` | 5/5 lib + 7/7 e2e passed | 进程内/回环闭环，待本轮 `test-windows-daemon-live.ps1` 补实进程 HTTP 探针。 |
| `rendezvous-server` | `cargo test` (`e2e_rendezvous.rs`) | 1/1 passed | 回环信令测试，未做公网高并发压测。 |
| `apps/panel-web` | `node --test` | 10/10 passed | 单元与加解密一致性测试，不含真浏览器长期 E2E 交互回归。 |
| `openwrt/build-openwrt-ipk.sh` | `sh -n` + `--dry-run` | exit 0 | 仅语法与 dry-run 验证，未在真实 `opkg` 环境安装卸载。 |
| `scripts/privacy-scan.ps1` | PowerShell 正则扫描 | `PRIVACY_HITS=0` | 本地静态脱敏门禁。 |

---

## 3. 实验性 / 待真机验证（严禁标为生产就绪）

以下项目**尚无物理真机或真实网络环境实测证据**，在所有文档、UI 与发布说明中均须标为 **Experimental / 待真机验证**：

1. **物理 OpenWrt 23.05/24.10 / iStoreOS 路由器 + LuCI 运行时**：含 `opkg install` `.ipk`、`rpcd` `luci.veilmesh` 实际 ubus 调用、`fw4` 与真实 OpenClash（Fake-IP / Redir-Host / TUN）及 PassWall/HomeProxy 并存实测、重启持久化、WAN 重拨恢复。
2. **Windows 真实 `wintun.dll` 驱动转发**：含管理员权限下真实虚拟网卡创建、路由表接管、DNS 泄露检查、睡眠/唤醒与网卡重连恢复。
3. **真实 GFW / 公网 VPS 抓包验证**：含真实公网双端通信、运营商 Symmetric NAT / CGNAT 穿透成功率、丢包/抖动下实际吞吐与 `obfudp`/`stealthtls` 抓包特征分析。
4. **Android NDK APK 真机测试**：含 `aarch64-linux-android` 交叉编译产物打包 APK、`VpnService.protect()` 防回环、后台保活/切网（Wi-Fi ↔ 5G）与电量/内存占用实测。
5. **iOS Apple 签名 `NEPacketTunnelProvider` 真机测试**：含真机签名、Network Extension 50 MiB Jetsam 内存硬限压力实测、锁屏/唤醒与分流/DNS 行为验证。
