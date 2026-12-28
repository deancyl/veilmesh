'use strict';
'require view';
'require form';
'require uci';

return view.extend({
	load: function () {
		return uci.load('veilmesh');
	},

	render: function () {
		var m, s, o;

		m = new form.Map(
			'veilmesh',
			'VeilMesh 基础配置',
			'新手三步上手：粘贴管理员给的邀请码 → 勾选「启用服务」→ 点击页面底部「保存并应用」，这台路由器会自动上线，外面的电脑/手机即可连回家并用它当出口。其余参数已针对 OpenWrt / iStoreOS 调优，通常保持默认即可。保存后写入 /etc/config/veilmesh。'
		);

		s = m.section(form.NamedSection, 'main', 'veilmesh', '节点基础设置');
		s.anonymous = false;
		s.addremove = false;

		o = s.option(form.Flag, 'enabled', '启用服务', '勾选后开机自动运行 VeilMesh；粘贴邀请码并勾选此处，点击「保存并应用」，这台路由器即自动上线入网。');
		o.rmempty = false;
		o.default = '0';

		o = s.option(form.Value, 'join_uri', '入网邀请码（Join URI）', '粘贴管理员给的邀请码 → 勾选启用 → 保存并应用，这台路由器会自动上线，外面的电脑/手机即可连回家并用它当出口。已入网设备留空将保持本地已有身份不变。');
		o.placeholder = 'veilmesh://join?...';
		o.rmempty = true;

		o = s.option(form.Value, 'mesh_cidr_v4', '虚拟内网网段（IPv4 CIDR）', '虚拟内网网段，默认 10.196.0.0/16 以避开 Tailscale (100.64 段) 和 EasyTier，通常无需修改。');
		o.default = '10.196.0.0/16';
		o.placeholder = '10.196.0.0/16';
		o.rmempty = false;
		o.validate = function (sectionId, value) {
			if (!value) {
				return '请输入有效的 IPv4 网段，例如 10.196.0.0/16（掩码范围 /8 到 /24）。';
			}
			var mCidr = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(String(value).trim());
			if (!mCidr) {
				return '格式错误，请输入 IPv4 CIDR（如 10.196.0.0/16，掩码范围 /8 到 /24）。';
			}
			for (var i = 1; i <= 4; i++) {
				var octet = parseInt(mCidr[i], 10);
				if (isNaN(octet) || octet < 0 || octet > 255) {
					return 'IPv4 地址每段必须在 0 到 255 之间。';
				}
			}
			var prefix = parseInt(mCidr[5], 10);
			if (isNaN(prefix) || prefix < 8 || prefix > 24) {
				return '子网掩码长度必须在 8 到 24 之间（推荐 /16）。';
			}
			return true;
		};

		o = s.option(form.Value, 'reflector_ports', 'NAT 检测双端口（Reflector Ports）', '协助检测公网 NAT 类型的双 UDP 端口，保持默认即可。');
		o.default = '3478,3479';
		o.placeholder = '3478,3479';
		o.rmempty = false;
		o.validate = function (sectionId, value) {
			if (!value) {
				return '请输入两个英文逗号分隔的 UDP 端口号，例如 3478,3479。';
			}
			var mPorts = /^(\d{1,5})\s*,\s*(\d{1,5})$/.exec(String(value).trim());
			if (!mPorts) {
				return '格式错误，请输入 P1,P2 形式的双 UDP 端口（例如 3478,3479）。';
			}
			var p1 = parseInt(mPorts[1], 10);
			var p2 = parseInt(mPorts[2], 10);
			if (p1 < 1 || p1 > 65535 || p2 < 1 || p2 > 65535) {
				return '端口号必须在 1 到 65535 之间。';
			}
			if (p1 === p2) {
				return '两个 NAT 检测端口不能相同（例如 3478,3479）。';
			}
			return true;
		};

		o = s.option(form.Value, 'tun_name', '虚拟网卡名称（TUN）', '路由器上自动创建的虚拟内网网卡名（默认 vm0），用于承载加密内网流量并与独立防火墙规则对应，通常无需修改。');
		o.default = 'vm0';
		o.rmempty = false;
		o.validate = function (sectionId, value) {
			if (!value || !/^[a-zA-Z0-9_-]{1,15}$/.test(value)) {
				return '接口名需为 1-15 位字母、数字、下划线或连字符。';
			}
			return true;
		};

		o = s.option(form.Value, 'api_port', '本地管理接口端口（API）', '守护进程仅在本机 127.0.0.1 监听的内部端口（默认 18920），供 LuCI 页面读取运行状态，不会对外网暴露。');
		o.datatype = 'port';
		o.default = '18920';
		o.rmempty = false;

		o = s.option(form.Value, 'listen_udp', 'P2P 加密通信地址（UDP）', '与外部设备直连打洞、加密收发流量的监听地址与端口（默认 0.0.0.0:45821），除非端口冲突否则保持默认。');
		o.default = '0.0.0.0:45821';
		o.rmempty = false;

		o = s.option(form.Value, 'so_mark', '防回环流量标记（SO_MARK）', '给 VeilMesh 自身加密外发流量打上专属标记（默认 0x564D），让 OpenClash / PassWall / HomeProxy 自动放行，防止流量死循环断网。');
		o.default = '0x564D';
		o.rmempty = false;
		o.validate = function (sectionId, value) {
			if (!value || !/^(0x[0-9a-fA-F]+|[0-9]+)$/.test(value)) {
				return '请输入有效的十六进制（如 0x564D）或十进制标记值。';
			}
			return true;
		};

		o = s.option(form.ListValue, 'exit_mode', '出口转发模式', '决定外面的电脑/手机把这台路由器当出口时如何转发：若路由器装了 OpenClash / PassWall 等代理工具，强烈推荐「OpenWrt 透传」，互不冲突。');
		o.value('openwrt_passthrough', 'OpenWrt 透传 (openwrt_passthrough) — 推荐，与现有代理和平共存');
		o.value('builtin_split', '内置分流 (builtin_split) — 由 VeilMesh 自行处理分流规则');
		o.default = 'openwrt_passthrough';
		o.rmempty = false;

		o = s.option(form.Flag, 'openclash_compat', 'OpenClash 共存保护', '推荐保持开启：自动配合旁路脚本放行 VeilMesh 流量，绝不改动您原有的 OpenClash 节点与分流规则。');
		o.rmempty = false;
		o.default = '1';

		return m.render();
	}
});
