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

var callDoctor = rpc.declare({
	object: 'luci.veilmesh',
	method: 'doctor',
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

function formatNodeClass(val) {
	if (val == null || val === '') return '-';
	var s = String(val).toLowerCase();
	if (s === 'edge' || s === 'client') return formatBadge('边缘节点（edge）', '#e3f2fd', '#0d47a1');
	if (s === 'exit' || s === 'gateway') return formatBadge('出口节点（' + val + '）', '#e8f5e9', '#1b5e20');
	if (s === 'relay' || s === 'anchor' || s === 'peer_relay') return formatBadge('动态中继/锚点（' + val + '）', '#f3e5f5', '#4a148c');
	return String(val);
}

function formatPeerRelay(daemon) {
	var pr = daemon.peer_relay;
	if (pr == null) {
		if (daemon.relayed_packets != null) {
			return '已转发 ' + daemon.relayed_packets + ' 包（未上报明细）';
		}
		return '-';
	}
	if (typeof pr === 'boolean') {
		return pr
			? formatBadge('已启用', '#e8f5e9', '#1b5e20')
			: formatBadge('未启用', '#f5f5f5', '#616161');
	}
	if (typeof pr === 'object') {
		var enabled = pr.enabled != null ? Boolean(pr.enabled) : (pr.active != null ? Boolean(pr.active) : true);
		var pkts = pr.forwarded_packets != null ? pr.forwarded_packets
			: (pr.relayed_packets != null ? pr.relayed_packets : (daemon.relayed_packets != null ? daemon.relayed_packets : 0));
		var extra = pr.max_rtt_ms != null ? (' · RTT 阈值 ' + pr.max_rtt_ms + ' ms') : '';
		return E('span', {}, [
			enabled
				? formatBadge('运行中', '#e8f5e9', '#1b5e20')
				: formatBadge('已停用', '#f5f5f5', '#616161'),
			'  转发 ' + pkts + ' 包' + extra
		]);
	}
	return String(pr);
}

function formatPortMapping(val) {
	if (val == null || val === '') return '-';
	if (typeof val === 'boolean') {
		return val
			? formatBadge('已映射', '#e8f5e9', '#1b5e20')
			: formatBadge('未映射', '#f5f5f5', '#616161');
	}
	if (typeof val === 'object') {
		var active = val.active != null ? Boolean(val.active)
			: (val.mapped != null ? Boolean(val.mapped) : (val.status === 'ok' || val.status === 'active'));
		var proto = val.protocol || val.proto || 'UPnP/NAT-PMP';
		var ext = val.external_addr || (val.external_ip && val.external_port ? (val.external_ip + ':' + val.external_port) : (val.external_port != null ? ('端口 ' + val.external_port) : ''));
		var text = proto + (ext ? (' · ' + ext) : (val.status ? (' · ' + val.status) : ''));
		return E('span', {}, [
			active
				? formatBadge('已映射', '#e8f5e9', '#1b5e20')
				: formatBadge('未映射', '#fff3e0', '#e65100'),
			'  ' + text
		]);
	}
	return String(val);
}

function formatActionTree(daemon) {
	var genome = (daemon.obf_genome && typeof daemon.obf_genome === 'object') ? daemon.obf_genome : null;
	var tree = genome ? genome.action_tree : daemon.action_tree;
	if (tree == null || tree === '') return '-';
	if (Array.isArray(tree)) {
		return E('code', { 'style': 'font-size:12px;' }, tree.length > 0 ? tree.join(' → ') : '-');
	}
	if (typeof tree === 'object') {
		try {
			return E('code', { 'style': 'font-size:12px;word-break:break-all;' }, JSON.stringify(tree));
		} catch (e) {
			return String(tree);
		}
	}
	return E('code', { 'style': 'font-size:12px;word-break:break-all;' }, String(tree));
}

function formatUdpHop(val) {
	if (val == null || val === '') return '-';
	if (typeof val === 'boolean') {
		return val
			? formatBadge('已开启', '#e8f5e9', '#1b5e20')
			: formatBadge('未开启', '#f5f5f5', '#616161');
	}
	if (typeof val === 'object') {
		var enabled = val.enabled != null ? Boolean(val.enabled) : (val.active != null ? Boolean(val.active) : false);
		var range = (val.port_start != null && val.port_end != null) ? (val.port_start + '-' + val.port_end) : '';
		var cur = val.current_port != null ? ('当前 ' + val.current_port) : '';
		var interval = val.interval_secs != null ? ('每 ' + val.interval_secs + 's') : '';
		var detail = [range, cur, interval].filter(Boolean).join(' · ');
		return E('span', {}, [
			enabled
				? formatBadge('跳跃中', '#e8f5e9', '#1b5e20')
				: formatBadge('未开启', '#f5f5f5', '#616161'),
			detail ? ('  ' + detail) : ''
		]);
	}
	return String(val);
}

function showDoctorModal(doc) {
	var items = Array.isArray(doc && doc.items) ? doc.items : [];
	var okCount = 0;
	var warnCount = 0;
	var failCount = 0;
	items.forEach(function (it) {
		if (!it) return;
		if (it.status === 'ok') okCount++;
		else if (it.status === 'warn') warnCount++;
		else if (it.status === 'fail') failCount++;
	});

	var summaryBadge;
	if (failCount > 0) {
		summaryBadge = formatBadge('发现 ' + failCount + ' 项异常 · ' + warnCount + ' 项提醒', '#fdecea', '#b71c1c');
	} else if (warnCount > 0) {
		summaryBadge = formatBadge('基本正常（' + okCount + ' 项通过 · ' + warnCount + ' 项提醒）', '#fff3e0', '#e65100');
	} else if (doc && doc.ok) {
		summaryBadge = formatBadge('体检通过（' + okCount + ' 项正常）', '#e8f5e9', '#1b5e20');
	} else {
		summaryBadge = formatBadge('体检未返回完整结果', '#f5f5f5', '#616161');
	}

	var rows = items.map(function (item) {
		var badge;
		if (item.status === 'ok') badge = formatBadge('通过', '#e8f5e9', '#1b5e20');
		else if (item.status === 'warn') badge = formatBadge('提醒', '#fff3e0', '#e65100');
		else if (item.status === 'fail') badge = formatBadge('异常', '#fdecea', '#b71c1c');
		else badge = formatBadge('跳过', '#f5f5f5', '#616161');
		return E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td', 'style': 'width:72px;' }, badge),
			E('td', { 'class': 'td', 'style': 'font-family:monospace;font-size:12px;' }, item.message || '-')
		]);
	});

	var body = [
		E('div', { 'style': 'margin-bottom:10px;' }, [
			summaryBadge,
			'  ',
			doc && doc.fw4_table_active
				? formatBadge('table inet veilmesh 已加载', '#e8f5e9', '#1b5e20')
				: formatBadge('table inet veilmesh 未加载', '#fff3e0', '#e65100')
		]),
		rows.length > 0
			? E('table', { 'class': 'table' }, rows)
			: E('p', { 'style': 'color:#666;' }, '未能获取到体检明细，请确认路由器已安装 veilmesh-fw4.sh。'),
		E('p', { 'style': 'color:#666;font-size:12px;margin-top:8px;' },
			'提示：此体检为只读检测，不会修改 OpenClash、Tailscale 或现有 fw4 规则。如需一键应用/卸载规则，请前往「OpenClash / fw4 诊断」页。'
		),
		E('div', { 'class': 'right', 'style': 'margin-top:12px;' }, [
			E('button', { 'class': 'btn cbi-button-action', 'click': ui.hideModal }, '关闭')
		])
	];

	ui.showModal('fw4 / OpenClash 共存体检结果', body);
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
			formatMetricLabel('节点角色（node_class）', '当前设备在组网中的角色（边缘/出口/中继锚点）'),
			running ? formatNodeClass(daemon.node_class) : '-'
		],
		[
			formatMetricLabel('国内动态中继（peer_relay）', '自动择优中继状态与已转发数据包数'),
			running ? formatPeerRelay(daemon) : '-'
		],
		[
			formatMetricLabel('局域网自发现（lan_discovered_peers）', '同一局域网内通过广播/mDNS 自动发现的节点数'),
			running && daemon.lan_discovered_peers != null ? (String(daemon.lan_discovered_peers) + ' 台') : '-'
		],
		[
			formatMetricLabel('已拦截违规中继（relay_refused）', '被策略或权限拒绝的异常中继请求数'),
			running && daemon.relay_refused != null ? (String(daemon.relay_refused) + ' 次') : '-'
		],
		[
			formatMetricLabel('UPnP / NAT-PMP 端口映射（port_mapping）', '向上级路由器自动申请公网端口映射的状态'),
			running ? formatPortMapping(daemon.port_mapping) : '-'
		],
		[
			formatMetricLabel('基因动作树（obf_genome.action_tree）', '当前混淆协议的自适应变异动作树'),
			running ? formatActionTree(daemon) : '-'
		],
		[
			formatMetricLabel('端口跳跃（udp_hop）', '定时切换 UDP 监听端口以提升抗干扰能力'),
			running ? formatUdpHop(daemon.udp_hop) : '-'
		],
		[
			formatMetricLabel('组级 ACL 拦截数（acl_denied_packets）', '按分组访问控制规则丢弃的数据包数量'),
			running && daemon.acl_denied_packets != null ? (String(daemon.acl_denied_packets) + ' 包') : '-'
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

		function handleQuickDoctor() {
			ui.showModal('正在体检 fw4 / OpenClash 共存', [
				E('p', { 'class': 'spinning' }, '正在调用只读体检接口 luci.veilmesh doctor ...')
			]);
			callDoctor().then(function (doc) {
				ui.hideModal();
				showDoctorModal(doc);
			}).catch(function (err) {
				ui.hideModal();
				ui.addNotification(null, E('p', '体检调用失败：' + String(err)), 'error');
			});
		}

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, 'VeilMesh 概览'),
			E('div', { 'class': 'cbi-map-descr' }, [
				'实时查看家里路由器的虚拟内网状态、分配的虚拟 IP、活跃加密会话与外部接入设备（每 5 秒自动刷新）。 ',
				formatBadge('x86_64 iStoreOS 已实机验证 · ARM64 待实测', '#e3f2fd', '#0d47a1')
			]),
			E('div', { 'class': 'alert-message notice', 'style': 'margin-bottom:12px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;' }, [
				E('span', {}, '平台验证状态：x86_64 iStoreOS 已实机验证 · ARM64 待实测。首次启用后建议点击右侧按钮核验防火墙共存状态。'),
				E('button', {
					'class': 'btn cbi-button-action',
					'click': handleQuickDoctor
				}, '一键体检 fw4 / OpenClash 共存')
			]),
			container
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
