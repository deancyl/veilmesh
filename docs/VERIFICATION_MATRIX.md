# VeilMesh 验证矩阵（Verification Matrix）

> **核心铁律：未经实测验证的能力，严禁标注为「生产就绪（Production Ready）」。**  
> 本矩阵按证据等级严格分级：`已通过内核/系统沙箱验证`、`仅通过单元测试/回环仿真`、`实验性 / 待真机验证`。

最后更新：2026-12-28

---

## 1. 已通过真机 / 内核沙箱验证

| 组件 / 场景 | 验证环境 | 验证脚本 / 命令 | 实测结果 | 备注 / 发现 |
| :--- | :--- | :--- | :--- | :--- |
| **真机 OpenWrt 部署与零回归 (`iStoreOS 24.10.8`)** | `iStoreOS 24.10.8` / `Linux 6.6.144 x86_64`（局域网参考路由器） | `opkg install veilmesh_0.1.1_x86_64.ipk luci-app-veilmesh_0.1.1_all.ipk` + `/etc/init.d/veilmesh start` + `/etc/init.d/firewall reload` | **PASS**（已实测） | 先备份至 `/root/veilmesh-backup-*`；使用独立 `network.veilmesh` (`proto=none, device=vm0`) 与独立 `firewall.veilmesh_zone`（已补 `list device 'vm0'`）、`mesh_cidr_v4=10.196.0.0/16`（避开 `tailscale0` `table 52` 的 `100.123.203.63`）；`vm0` (`10.196.216.98/16`)、`tun_active=true`、`/api/health` 200 OK、`ubus call luci.veilmesh status` (`running: true`)；真实 `fw4 reload` 后 OpenClash 自动重建链且 `# BEGIN VEILMESH BYPASS` 钩子自动将 `meta mark 0x564d return` 重新置顶于 `openclash_output` / `openclash_mangle_output`，原 Tailscale Bypass、EasyTier (`tun0`)、`br-lan` 零回归。已知小项：`logread` 记录 `veilmesh-fw4.sh` 自动应用返回失败（手动 `--dry-run \| grep -v '^#' \| nft -c -f -` 校验通过）。 |
| **Windows 真实 Wintun `0.14` ↔ OpenWrt 跨主机隧道** | Windows 11 (管理员, `veilmesh-daemon.exe --tun-mode auto`, `wintun.dll 0.14`) ↔ `iStoreOS 24.10.8` (`--tun-mode auto`) | 互配 `--peer`、`--mesh-cidr-v4 10.196.0.0/16`、`ping -n 4 10.196.216.98` | **部分通过（双向包通，Echo Reply 待复测）** | 真实 Wintun `0.14` 建卡 (`10.196.66.247/16`) + 17ms 建立 `ObfUDP v2` Noise_IK 会话 + `ping -n 4 10.196.216.98` **4 发 4 收 0% 丢包**（`tx_packets=4, rx_packets=7`），但当时因 `firewall.veilmesh_zone` 缺少 `device='vm0'` 返回 `Destination port unreachable`；现已补上 `device='vm0'` 并完成 `fw4 reload`，待管理员进程重开后复测 `ICMP Echo Reply` 与出口外网流量。 |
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
