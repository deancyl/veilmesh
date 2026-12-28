# VeilMesh 验证矩阵（Verification Matrix）

> **核心铁律：未经实测验证的能力，严禁标注为「生产就绪（Production Ready）」。**  
> 本矩阵按证据等级严格分级：`已通过内核/系统沙箱验证`、`仅通过单元测试/回环仿真`、`实验性 / 待真机验证`。

最后更新：2026-12-28

---

## 1. 已通过内核/系统沙箱验证

| 组件 / 场景 | 验证环境 | 验证脚本 / 命令 | 实测结果 | 备注 / 发现 |
| :--- | :--- | :--- | :--- | :--- |
| **双 NAT + WAN 弱网 + 策略路由 + `/dev/net/tun`** | WSL2 Debian (`Linux 6.6.87.2-microsoft-standard-WSL2 x86_64`, `uid=0`, `iproute2`, `nftables v1.1.3`, `tc`) | `wsl -d Debian -- sh sandbox/test-nat-netem-topology.sh` | **PASS=9 FAIL=0**（exit 0） | `/dev/net/tun` 可读写 (`crw-rw-rw- 10, 200`)；5 个隔离 `ip netns` (`vm_a`/`vm_nat_a`/`vm_wan`/`vm_nat_b`/`vm_b`) 经 `nftables masquerade` + `tc netem delay 40ms 10ms loss 3%` 实测 ICMP 8/8 连通（`rtt avg=47.1ms`），NAT 计数器递增，`ip rule add fwmark 0x564d lookup 100` 生效。 |
| **OpenClash 共存钩子 `openclash-bypass-hook.sh`** | WSL2 Debian (`Linux 6.6.87.2`, `nftables v1.1.3`, 隔离 `ip netns vm_openwrt_sim`) | `wsl -d Debian -- sh sandbox/test-nftables-openclash.sh` | **PASS**（含幂等性） | 对 `table inet openclash` (`prerouting`/`output`) 与 `table inet fw4` (`openclash`) 注入 `meta mark 0x564d return`；连续执行两次仍保持单条规则，无重复注入。 |
| **`veilmesh-fw4.sh` 规则集 / `doctor` / 原子清理** | WSL2 Debian (`Linux 6.6.87.2`, `nftables v1.1.3`, 隔离 `ip netns vm_openwrt_sim`) | `wsl -d Debian -- sh sandbox/test-nftables-openclash.sh` | **部分通过（发现内核依赖坑）** | 未修改脚本在缺 `CONFIG_NFT_FIB_INET`/`CONFIG_NFT_FIB_IPV6` 的内核（如 WSL2）上因 `fib daddr type` 报错退出；将 `fib daddr type` 替换为 `meta pkttype { host, broadcast, multicast } return` 后，其余全部规则（`maxseg size set rt mtu`、`masquerade`、IPv6、`doctor`、`down` 原子删除 `table inet veilmesh` 且保留 `table inet openclash` 与 `table inet fw4`）**PASS=15 FAIL=0**。建议后续评估是否补充 `kmod-nft-fib` 检测或改用 `meta pkttype`。 |
| **Windows 实进程 Daemon 探针 (`veilmesh-daemon.exe`)** | Windows 11 PowerShell 5.1 (`veilmesh-target-routing\debug\veilmesh-daemon.exe`) | `powershell -NoProfile -ExecutionPolicy Bypass -File sandbox/test-windows-daemon-live.ps1` | **PASS=12 FAIL=0**（exit 0） | 实进程启动/健康探活 (`/api/health`、`status`、`doctor`、`routes`、`/index.html` 均 200)；路径穿越 (`/../Cargo.toml`、`/%2e%2e/Cargo.toml`、`/..\\Cargo.toml`) 均 403；跨域 `Origin: https://evil.example` 在 `POST /api/client/join` 返回 `403`，在只读 `GET /api/status` 返回 `200` 且**无 `Access-Control-Allow-Origin` 响应头**（仅变更型接口与 `OPTIONS` 强制返回 `403`）；终止后零孤儿进程。 |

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
