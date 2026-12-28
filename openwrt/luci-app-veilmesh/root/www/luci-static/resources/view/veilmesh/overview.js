'use strict';
'require view';
'require rpc';
'require poll';
'require ui';

var callStatus = rpc.declare({
	object: 'luci.veilmesh',
	method: 'status',
	expect: {}
});

function formatBadge(text, bg, color) {
	return E('span', {
		'style': 'display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600;background:' + bg + ';color:' + color + ';'
	}, text);
}

function formatMetricLabel(title, hint) {
	return E('div', {}, [
		E('div', { 'style': 'font-weight:600;' }, title),
		hint ? E('div', { 'style': 'font-size:11px;font-weight:400;color:#666;margin-top:2px;' }, hint) : ''
	]);
}

function renderStatsTable(rows) {
	return E('table', { 'class': 'table' },
		rows.map(function (row) {
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'style': 'width:38%;vertical-align:top;' }, row[0]),
				E('td', { 'class': 'td left', 'style': 'vertical-align:top;' }, row[1])
			]);
		})
	);
}

function renderPeersTable(peers) {
	var list = Array.isArray(peers) ? peers : [];
	if (list.length === 0) {
		return E('div', { 'class': 'cbi-section-descr' }, '暂无其他对等设备在线。请在外部电脑或手机端粘贴同一份入网邀请码加入网络。');
	}

	var rows = [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, '设备名称'),
			E('th', { 'class': 'th' }, '节点 ID'),
			E('th', { 'class': 'th' }, '虚拟内网 IP（IPv4 / IPv6）'),
			E('th', { 'class': 'th' }, 'NAT 类型'),
			E('th', { 'class': 'th' }, '实时延迟 (RTT)'),
			E('th', { 'class': 'th' }, '连接跳数'),
			E('th', { 'class': 'th' }, '状态')
		])
	];

	list.forEach(function (peer) {
		var statusBadge;
		if (peer.revoked) {
			statusBadge = formatBadge('已吊销', '#fdecea', '#b71c1c');
		} else if (peer.online) {
			statusBadge = formatBadge('在线', '#e8f5e9', '#1b5e20');
		} else {
			statusBadge = formatBadge('离线', '#f5f5f5', '#616161');
		}

		rows.push(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, peer.name || '-'),
			E('td', { 'class': 'td', 'style': 'font-family:monospace;font-size:12px;' }, peer.node_id || '-'),
			E('td', { 'class': 'td', 'style': 'font-family:monospace;font-size:12px;' }, [
				E('div', {}, peer.ipv4 || '-'),
				E('div', {}, peer.ipv6 || '-')
			]),
			E('td', { 'class': 'td' }, peer.nat || '-'),
			E('td', { 'class': 'td' }, (peer.rtt_ms != null ? peer.rtt_ms + ' ms' : '-')),
			E('td', { 'class': 'td' }, (peer.hops != null ? String(peer.hops) : '-')),
			E('td', { 'class': 'td' }, statusBadge)
		]));
	});

	return E('table', { 'class': 'table' }, rows);
}

function renderStatusContent(data) {
	var running = Boolean(data && data.running);
	var daemon = (data && data.daemon && typeof data.daemon === 'object') ? data.daemon : {};
	var peers = Array.isArray(daemon.peers) ? daemon.peers : [];
	var onlinePeers = peers.filter(function (p) { return p && p.online && !p.revoked; }).length;
	var exitMode = daemon.exit_mode || (data && data.exit_mode) || '-';
	var apiPort = (data && data.api_port) || 18920;
	var meshCidr = daemon.mesh_cidr_v4 || (data && data.mesh_cidr_v4) || '10.196.0.0/16';
	var hasRendezvousField = (daemon.rendezvous_connected != null) || (data && data.rendezvous_connected != null);
	var rendezvousConnected = daemon.rendezvous_connected != null
		? Boolean(daemon.rendezvous_connected)
		: Boolean(data && data.rendezvous_connected);
	var activeSessions = daemon.active_sessions != null ? daemon.active_sessions : 0;

	var exitModeLabel = String(exitMode);
	if (exitMode === 'openwrt_passthrough' || exitMode === 'openwrt-passthrough') {
		exitModeLabel = 'OpenWrt 透传（与 OpenClash / PassWall 和平共存）';
	} else if (exitMode === 'builtin_split' || exitMode === 'builtin-split') {
		exitModeLabel = '内置分流（由 VeilMesh 自行处理分流）';
	}

	var rows = [
		[
			formatMetricLabel('服务运行状态', '检测本机 VeilMesh 守护进程是否在线'),
			running
				? formatBadge('运行中（本地接口 :' + apiPort + '）', '#e8f5e9', '#1b5e20')
				: formatBadge('未运行或未连接（本地接口 :' + apiPort + '）', '#fff3e0', '#e65100')
		],
		[
			formatMetricLabel('实机验证分级', '如实标注各硬件架构的测试进展'),
			formatBadge('x86_64 iStoreOS 已实机验证 · ARM64 待实测', '#e3f2fd', '#0d47a1')
		],
		[
			formatMetricLabel('虚拟内网网段（mesh_cidr_v4）', '所有组网设备共享的私有 IP 池，默认避开 Tailscale 100.64 段'),
			E('code', {}, meshCidr)
		],
		[
			formatMetricLabel('本机虚拟内网 IP（IPv4 / IPv6）', '外部电脑/手机连回家后，可用此地址直接访问路由器'),
			running ? E('span', { 'style': 'font-family:monospace;' },
				(daemon.virtual_ipv4 || '-') + '  |  ' + (daemon.virtual_ipv6 || '-')
			) : '-'
		]
	];

	if (hasRendezvousField) {
		rows.push([
			formatMetricLabel('协调/信令连接（rendezvous_connected）', '用于帮外网设备互相发现地址并完成 P2P 打洞'),
			rendezvousConnected
				? formatBadge('已连接（可自动发现设备与打洞）', '#e8f5e9', '#1b5e20')
				: formatBadge('未连接（等待重连或仅局域网/直连）', '#fff3e0', '#e65100')
		]);
	}

	rows.push(
		[
			formatMetricLabel('活跃加密会话（active_sessions）', '当前正在与外部设备通信的端到端加密通道数量'),
			running ? E('span', {}, [
				formatBadge(String(activeSessions) + ' 个活跃会话', activeSessions > 0 ? '#e8f5e9' : '#f5f5f5', activeSessions > 0 ? '#1b5e20' : '#616161')
			]) : '-'
		],
		[
			formatMetricLabel('在线对等设备', '已加入同一虚拟内网的电脑、手机或路由器数量（在线 / 总数）'),
			running ? (onlinePeers + ' / ' + peers.length + ' 台') : '-'
		],
		[
			formatMetricLabel('当前出口节点', '默认上网出口；未指定时按本机原有网络直连上网'),
			running ? (daemon.default_exit_node || '未指定（本机直接上网）') : '-'
		],
		[
			formatMetricLabel('出口转发模式', '外部设备借道这台路由器上网时的转发方式'),
			exitModeLabel
		],
		[
			formatMetricLabel('平均网络延迟（RTT）', '与对端设备的平滑往返耗时，数值越低越流畅'),
			running && daemon.rtt_ewma_ms != null ? (daemon.rtt_ewma_ms + ' ms') : '-'
		],
		[
			formatMetricLabel('数据包与漫游统计', '已发送 (TX) / 已接收 (RX) / 中继转发包数 / 网络切换无感漫游次数'),
			running ? (
				'发送 ' + (daemon.tx_packets != null ? daemon.tx_packets : 0) +
				' · 接收 ' + (daemon.rx_packets != null ? daemon.rx_packets : 0) +
				' · 中继 ' + (daemon.relayed_packets != null ? daemon.relayed_packets : 0) +
				' · 漫游 ' + (daemon.roamed_events != null ? daemon.roamed_events : 0)
			) : '-'
		],
		[
			formatMetricLabel('节点 ID（唯一身份指纹）', '本机在加密网络中的 Ed25519 身份标识'),
			running ? E('code', {}, daemon.node_id || '-') : '-'
		],
		[
			formatMetricLabel('版本 / 策略纪元', '程序版本与当前已同步的网络策略版本号'),
			running ? ((daemon.version || '-') + ' / 策略第 ' + (daemon.epoch != null ? daemon.epoch : '-') + ' 版') : '-'
		],
		[
			formatMetricLabel('防回环标记 / UDP 监听', '绕过透明代理的 SO_MARK 标记与加密通信端口'),
			(daemon.so_mark || (data && data.so_mark) || '-') + ' / ' + (daemon.listen_udp || '-')
		]
	);

	var nodes = [
		E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, '运行状态'),
			renderStatsTable(rows)
		]),
		E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, '对等设备列表'),
			renderPeersTable(peers)
		])
	];

	if (!running) {
		nodes.unshift(E('div', { 'class': 'alert-message warning' },
			'当前尚未连接到本地 VeilMesh 守护进程 (127.0.0.1:' + apiPort + ')。请前往「基础配置」粘贴入网邀请码、勾选「启用服务」并点击「保存并应用」。'
		));
	}

	return nodes;
}

return view.extend({
	load: function () {
		return callStatus().catch(function () {
			return { running: false, error: 'rpc_failed', api_port: 18920 };
		});
	},

	render: function (initialData) {
		var container = E('div', { 'id': 'veilmesh-overview-live' }, renderStatusContent(initialData));

		poll.add(function () {
			return callStatus().then(function (data) {
				while (container.firstChild) {
					container.removeChild(container.firstChild);
				}
				renderStatusContent(data).forEach(function (el) {
					container.appendChild(el);
				});
			}).catch(function () {
				/* keep previous snapshot on transient poll errors */
			});
		}, 5);

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, 'VeilMesh 概览'),
			E('div', { 'class': 'cbi-map-descr' }, [
				'实时查看家里路由器的虚拟内网状态、分配的虚拟 IP、活跃加密会话与外部接入设备（每 5 秒自动刷新）。 ',
				formatBadge('x86_64 iStoreOS 已实机验证 · ARM64 待实测', '#e3f2fd', '#0d47a1')
			]),
			E('div', { 'class': 'alert-message notice', 'style': 'margin-bottom:12px;' },
				'平台验证状态：x86_64 iStoreOS 已实机验证 · ARM64 待实测。若您正在使用 ARM64 路由器，建议首次启用后前往「OpenClash / fw4 诊断」页核验 7 项健康检查。'
			),
			container
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
