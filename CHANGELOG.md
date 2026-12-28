# 更新日志（大白话版）

这里用通俗易懂的语言记录 VeilMesh 每个版本到底做了什么、修了什么坑、实测到了哪一步，以及哪些地方**还没在真机上跑过**（绝不虚标）。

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
