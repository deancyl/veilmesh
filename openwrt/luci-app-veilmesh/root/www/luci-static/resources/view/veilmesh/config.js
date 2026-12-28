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
			'配置 VeilMesh 守护进程、TUN 接口、本地 API 端口、SO_MARK 防回环标记及出口模式。保存并应用后将写入 /etc/config/veilmesh。'
		);

		s = m.section(form.NamedSection, 'main', 'veilmesh', '节点参数');
		s.anonymous = false;
		s.addremove = false;

		o = s.option(form.Flag, 'enabled', '启用服务', '开机自启并运行 veilmesh-daemon。');
		o.rmempty = false;
		o.default = '0';

		o = s.option(form.Value, 'join_uri', '加入凭证 / URI', '用于加入私有 Mesh 网络的 Join URI（留空表示保持本地已有身份）。');
		o.placeholder = 'veilmesh://join?...';
		o.rmempty = true;

		o = s.option(form.Value, 'tun_name', 'TUN 接口名', 'Mesh 虚拟网卡名称，需与防火墙区域配置一致。');
		o.default = 'vm0';
		o.rmempty = false;
		o.validate = function (sectionId, value) {
			if (!value || !/^[a-zA-Z0-9_-]{1,15}$/.test(value)) {
				return '接口名需为 1-15 位字母、数字、下划线或连字符。';
			}
			return true;
		};

		o = s.option(form.Value, 'api_port', '本地 API 端口', '守护进程本地 HTTP 管理接口端口（仅监听 127.0.0.1）。');
		o.datatype = 'port';
		o.default = '18920';
		o.rmempty = false;

		o = s.option(form.Value, 'listen_udp', 'UDP 监听地址', 'P2P 加密传输监听地址与端口，格式为 IP:PORT。');
		o.default = '0.0.0.0:45821';
		o.rmempty = false;

		o = s.option(form.Value, 'so_mark', 'SO_MARK 防回环标记', '为 VeilMesh 传输套接字打标，用于绕过 OpenClash / PassWall / HomeProxy 重定向。');
		o.default = '0x564D';
		o.rmempty = false;
		o.validate = function (sectionId, value) {
			if (!value || !/^(0x[0-9a-fA-F]+|[0-9]+)$/.test(value)) {
				return '请输入有效的十六进制（如 0x564D）或十进制标记值。';
			}
			return true;
		};

		o = s.option(form.ListValue, 'exit_mode', '出口模式', '与软路由现有透明代理共存时推荐使用「OpenWrt 透传」。');
		o.value('openwrt_passthrough', 'OpenWrt 透传 (openwrt_passthrough) — 推荐');
		o.value('builtin_split', '内置分流 (builtin_split)');
		o.default = 'openwrt_passthrough';
		o.rmempty = false;

		o = s.option(form.Flag, 'openclash_compat', 'OpenClash 共存模式', '启用后自动注入 SO_MARK 旁路提示并配合 openclash-bypass-hook.sh 工作。');
		o.rmempty = false;
		o.default = '1';

		return m.render();
	}
});
