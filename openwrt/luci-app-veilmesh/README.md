# luci-app-veilmesh

> **状态声明：未在物理路由器验证前标为 Experimental。**  
> 本包遵循 OpenWrt 23.05 / 24.10 与 iStoreOS 的现代客户端 JavaScript LuCI 规范，当前仅完成本地语法与打包演练校验，尚未在真实物理路由器固件上实机测试。

## 目录结构

```text
luci-app-veilmesh/
├── Makefile
├── README.md
└── root/
    ├── etc/
    │   ├── config/veilmesh
    │   └── uci-defaults/30_luci-app-veilmesh
    ├── usr/
    │   ├── libexec/rpcd/luci.veilmesh
    │   └── share/
    │       ├── luci/menu.d/luci-app-veilmesh.json
    │       └── rpcd/acl.d/luci-app-veilmesh.json
    └── www/luci-static/resources/view/veilmesh/
        ├── overview.js
        ├── config.js
        ├── routing.js
        └── openclash.js
```

## 适用环境

- OpenWrt 23.05 / 24.10（`fw4` / `nftables`）
- iStoreOS（基于 OpenWrt 的现代 JS LuCI）
- 依赖：`luci-base`、`veilmesh`

## 打包 `.ipk`

在仓库 `tools/veilmesh/` 目录下执行：

```sh
# 仅演练打包计划（无需已编译 musl 二进制）
sh openwrt/build-openwrt-ipk.sh --include-luci --dry-run

# 同时构建 veilmesh 与 luci-app-veilmesh 两个 .ipk
sh openwrt/build-openwrt-ipk.sh \
  --version 0.0.1 \
  --arch x86_64 \
  --bin dist/openwrt/veilmesh-daemon-x86_64-unknown-linux-musl \
  --include-luci
```

产物位于 `dist/openwrt/`：
- `veilmesh_<version>_<arch>.ipk`
- `luci-app-veilmesh_<version>_all.ipk`

## 安装步骤（iStoreOS / OpenWrt 23.05 & 24.10）

```sh
opkg update
opkg install ./veilmesh_<version>_<arch>.ipk
opkg install ./luci-app-veilmesh_<version>_all.ipk

# 若缓存未刷新，可手动重新加载 rpcd 与 uhttpd
/etc/init.d/rpcd reload
/etc/init.d/uhttpd reload
```

安装完成后，在 LuCI 后台进入 **服务 → VeilMesh**，包含以下 4 个子页面：
1. **概览 (`overview`)**：实时运行状态、双栈虚拟 IP、RTT、活跃会话、对等节点表与验证状态徽章。
2. **基础配置 (`config`)**：`enabled`、`join_uri`、`tun_name`、`api_port`、`listen_udp`、`so_mark`、`exit_mode`（`openwrt_passthrough` / `builtin_split`）、`openclash_compat`。
3. **路由与出口 (`routing`)**：只读展示子网路由、分流规则、默认与按节点出口策略（优先读取 `/api/routes`，未提供时回退 `/api/policy`），并提供跳转完整 Admin Console 的链接。
4. **OpenClash 共存 (`openclash`)**：OpenClash / PassWall / HomeProxy 旁路 Hook 检测、7 项 `veilmesh-fw4.sh doctor` 报告表，以及带二次确认的一键应用/卸载 `fw4` 规则按钮。

## OpenClash 共存说明

在 `nftables` 中，`table inet veilmesh` 内部的 `accept`/`return` **不能**绕过 `table inet openclash` 或 `inet fw4` 中 OpenClash 自有的 base chain。若已安装 OpenClash 且 `routing_mark` 与 VeilMesh `so_mark`（默认 `0x564D`）不一致，请将 `openclash-bypass-hook.sh` 安装或引入至：

```text
/etc/openclash/custom/openclash_custom_firewall_rules.sh
```

## 权限模型（最小权限 ACL）

`root/usr/share/rpcd/acl.d/luci-app-veilmesh.json` 仅授予：
- **读取**：UCI `veilmesh`、`ubus service.list`、`ubus luci.veilmesh.{status,doctor,routes}`
- **写入**：UCI `veilmesh`、`ubus luci.veilmesh.{fw4_apply,fw4_teardown}`
