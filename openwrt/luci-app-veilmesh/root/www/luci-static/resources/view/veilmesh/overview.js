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

function renderStatsTable(rows) {
	return E('table', { 'class': 'table' },
		rows.map(function (row) {
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'style': 'width:34%;font-weight:600;' }, row[0]),
				E('td', { 'class': 'td left' }, row[1])
			]);
		})
	);
}

function renderPeersTable(peers) {
	var list = Array.isArray(peers) ? peers : [];
	if (list.length === 0) {
		return E('div', { 'class': 'cbi-section-descr' }, '暂无对等节点数据。');
	}

	var rows = [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, '节点名称'),
			E('th', { 'class': 'th' }, '节点 ID'),
			E('th', { 'class': 'th' }, 'IPv4 / IPv6'),
			E('th', { 'class': 'th' }, 'NAT'),
			E('th', { 'class': 'th' }, 'RTT'),
			E('th', { 'class': 'th' }, '跳数'),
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

	var rows = [
		['运行状态', running
			? formatBadge('运行中 (API :' + apiPort + ')', '#e8f5e9', '#1b5e20')
			: formatBadge('未连接守护进程 (API :' + apiPort + ')', '#fff3e0', '#e65100')],
		['验证状态', formatBadge('Experimental — 未在物理路由器验证', '#fff8e1', '#f57f17')],
		['版本 / 策略纪元', running ? ((daemon.version || '-') + ' / epoch ' + (daemon.epoch != null ? daemon.epoch : '-')) : '-'],
		['节点 ID', running ? E('code', {}, daemon.node_id || '-') : '-'],
		['双栈虚拟 IP', running ? E('span', { 'style': 'font-family:monospace;' },
			(daemon.virtual_ipv4 || '-') + '  |  ' + (daemon.virtual_ipv6 || '-')
		) : '-'],
		['当前出口节点', running ? (daemon.default_exit_node || '直连（未指定默认出口）') : '-'],
		['出口模式', String(exitMode)],
		['SO_MARK / UDP 监听', (daemon.so_mark || (data && data.so_mark) || '-') + ' / ' + (daemon.listen_udp || '-')],
		['对等节点（在线 / 总数）', running ? (onlinePeers + ' / ' + peers.length) : '-'],
		['平滑 RTT (EWMA)', running && daemon.rtt_ewma_ms != null ? (daemon.rtt_ewma_ms + ' ms') : '-'],
		['活跃会话 / 数据统计', running ? (
			'会话 ' + (daemon.active_sessions != null ? daemon.active_sessions : 0) +
			' · TX ' + (daemon.tx_packets != null ? daemon.tx_packets : 0) +
			' · RX ' + (daemon.rx_packets != null ? daemon.rx_packets : 0) +
			' · 中继 ' + (daemon.relayed_packets != null ? daemon.relayed_packets : 0) +
			' · 漫游 ' + (daemon.roamed_events != null ? daemon.roamed_events : 0)
		) : '-']
	];

	var nodes = [
		E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, '运行状态'),
			renderStatsTable(rows)
		]),
		E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, '对等节点列表'),
			renderPeersTable(peers)
		])
	];

	if (!running) {
		nodes.unshift(E('div', { 'class': 'alert-message warning' },
			'未能连接本地 VeilMesh 守护进程 (127.0.0.1:' + apiPort + ')。请确认已安装 veilmesh 并在「基础配置」中启用服务。'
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
				'查看 VeilMesh 私有 P2P Mesh 节点的实时连接状态、双栈虚拟地址、RTT 与出口节点。 ',
				formatBadge('Experimental', '#fff8e1', '#f57f17')
			]),
			E('div', { 'class': 'alert-message notice', 'style': 'margin-bottom:12px;' },
				'诚实性声明：本 LuCI 应用及 fw4/OpenClash 规则尚未在物理 OpenWrt / iStoreOS 路由器上完成实机验证，当前标为 Experimental。'
			),
			container
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
