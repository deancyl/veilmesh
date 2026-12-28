'use strict';
'require view';
'require rpc';
'require uci';

var callRoutes = rpc.declare({
	object: 'luci.veilmesh',
	method: 'routes',
	expect: {}
});

var callSetExitMode = rpc.declare({
	object: 'luci.veilmesh',
	method: 'set_exit_mode',
	params: [ 'exit_mode' ],
	expect: {}
});

var callSetRoutes = rpc.declare({
	object: 'luci.veilmesh',
	method: 'set_routes',
	params: [ 'subnet_routes' ],
	expect: {}
});

function pickArray(obj, keys) {
	if (!obj || typeof obj !== 'object') {
		return [];
	}
	for (var i = 0; i < keys.length; i++) {
		if (Array.isArray(obj[keys[i]])) {
			return obj[keys[i]];
		}
	}
	return [];
}

function renderSubnetRoutes(payload) {
	var routes = pickArray(payload, ['subnet_routes', 'routes', 'advertised_routes']);
	if (routes.length === 0) {
		return E('div', { 'class': 'cbi-section-descr' }, '暂无子网路由记录。');
	}

	var rows = [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, '目标网段 (CIDR)'),
			E('th', { 'class': 'th' }, '通告节点 / 下一跳'),
			E('th', { 'class': 'th' }, '说明')
		])
	];

	routes.forEach(function (item) {
		if (typeof item === 'string') {
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td', 'style': 'font-family:monospace;' }, item),
				E('td', { 'class': 'td' }, '-'),
				E('td', { 'class': 'td' }, '-')
			]));
		} else {
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td', 'style': 'font-family:monospace;' }, item.cidr || item.prefix || item.subnet || '-'),
				E('td', { 'class': 'td', 'style': 'font-family:monospace;font-size:12px;' }, item.via_node_id || item.node_id || item.via || item.gateway || '-'),
				E('td', { 'class': 'td' }, item.comment || item.description || item.note || '-')
			]));
		}
	});

	return E('table', { 'class': 'table' }, rows);
}

function renderSplitRules(payload) {
	var rules = pickArray(payload, ['split_rules', 'rules']);
	if (rules.length === 0) {
		return E('div', { 'class': 'cbi-section-descr' }, '暂无分流规则记录。');
	}

	var rows = [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, '匹配类型 / 模式'),
			E('th', { 'class': 'th' }, '动作'),
			E('th', { 'class': 'th' }, '优先级 / 备注')
		])
	];

	rules.forEach(function (rule) {
		if (typeof rule === 'string') {
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td', 'style': 'font-family:monospace;' }, rule),
				E('td', { 'class': 'td' }, '-'),
				E('td', { 'class': 'td' }, '-')
			]));
		} else {
			var matcher = (rule.match_type ? (rule.match_type + ': ') : '') + (rule.pattern || rule.match || rule.cidr || rule.domain || '-');
			var meta = rule.priority != null ? ('P' + rule.priority) : (rule.note || rule.description || '-');
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td', 'style': 'font-family:monospace;' }, matcher),
				E('td', { 'class': 'td' }, rule.action || rule.policy || '-'),
				E('td', { 'class': 'td' }, meta)
			]));
		}
	});

	return E('table', { 'class': 'table' }, rows);
}

function renderExitPolicies(payload) {
	var defaultExit = (payload && (payload.default_exit_node || (payload.exit_policy && payload.exit_policy.default_exit_node))) || '直连（未指定）';
	var followDns = (payload && (payload.dns_policy && payload.dns_policy.follow_exit_dns != null
		? payload.dns_policy.follow_exit_dns
		: (payload.follow_exit_dns != null ? payload.follow_exit_dns : (payload.exit_policy && payload.exit_policy.follow_exit_dns))));
	var perNodeMap = (payload && payload.per_node_exit && typeof payload.per_node_exit === 'object' && !Array.isArray(payload.per_node_exit))
		? payload.per_node_exit
		: null;
	var overrides = pickArray(payload, ['per_node_exit_policies', 'node_exit_overrides', 'exit_policies']);
	if (perNodeMap) {
		Object.keys(perNodeMap).forEach(function (nodeId) {
			overrides.push({ node_id: nodeId, exit_node: perNodeMap[nodeId] });
		});
	}

	var summary = E('table', { 'class': 'table', 'style': 'margin-bottom:12px;' }, [
		E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td left', 'style': 'width:34%;font-weight:600;' }, '默认出口节点'),
			E('td', { 'class': 'td left' }, String(defaultExit))
		]),
		E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td left', 'style': 'width:34%;font-weight:600;' }, '跟随出口 DNS'),
			E('td', { 'class': 'td left' }, followDns == null ? '-' : (followDns ? '是' : '否'))
		])
	]);

	if (overrides.length === 0) {
		return E('div', {}, [
			summary,
			E('div', { 'class': 'cbi-section-descr' }, '暂无按节点细分的出口策略。')
		]);
	}

	var rows = [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, '来源节点'),
			E('th', { 'class': 'th' }, '出口策略 / 目标出口'),
			E('th', { 'class': 'th' }, '跟随 DNS')
		])
	];

	overrides.forEach(function (entry) {
		rows.push(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td', 'style': 'font-family:monospace;' }, entry.node_id || entry.node || '-'),
			E('td', { 'class': 'td' }, entry.exit_node || entry.policy || entry.mode || '-'),
			E('td', { 'class': 'td' }, entry.follow_exit_dns == null ? '-' : (entry.follow_exit_dns ? '是' : '否'))
		]));
	});

	return E('div', {}, [
		summary,
		E('table', { 'class': 'table' }, rows)
	]);
}

return view.extend({
	load: function () {
		return Promise.all([
			uci.load('veilmesh'),
			callRoutes().catch(function () {
				return { ok: false, source: 'offline', data: null, api_port: 18920 };
			})
		]);
	},

	render: function (loaded) {
		var res = loaded[1] || { ok: false, source: 'offline', data: null };
		var payload = (res.data && typeof res.data === 'object') ? res.data : {};
		var currentExitMode = uci.get('veilmesh', 'main', 'exit_mode') || 'openwrt_passthrough';
		var currentSubnetRoutes = uci.get('veilmesh', 'main', 'subnet_routes') || '';

		var sourceHint;
		if (res.source === 'routes') {
			sourceHint = '数据来源：ubus/rpcd → 守护进程 /api/routes';
		} else if (res.source === 'policy') {
			sourceHint = '数据来源：ubus/rpcd → 守护进程 /api/policy（/api/routes 尚未返回数据，已回退展示已签名策略）';
		} else {
			sourceHint = '当前未能经 ubus/rpcd 连接守护进程 /api/routes 或 /api/policy。请确认服务已启动。';
		}

		var statusBox = E('div', { 'class': 'alert-message notice', 'style': 'display:none;margin-top:8px;' });
		var showNotice = function (ok, msg) {
			statusBox.className = 'alert-message ' + (ok ? 'notice' : 'warning');
			statusBox.textContent = msg;
			statusBox.style.display = 'block';
		};

		var exitModeSelect = E('select', { 'class': 'cbi-input-select', 'style': 'min-width:220px;margin-right:8px;' }, [
			E('option', { 'value': 'openwrt_passthrough', 'selected': currentExitMode === 'openwrt_passthrough' ? 'selected' : null }, 'openwrt_passthrough（OpenClash 共存透传）'),
			E('option', { 'value': 'builtin_split', 'selected': currentExitMode === 'builtin_split' ? 'selected' : null }, 'builtin_split（内置分流）')
		]);

		var saveExitBtn = E('button', {
			'class': 'cbi-button cbi-button-apply',
			'click': function () {
				var mode = exitModeSelect.value;
				saveExitBtn.disabled = true;
				callSetExitMode(mode).then(function (out) {
					if (out && out.ok) {
						showNotice(true, '出口模式已保存为 ' + out.exit_mode + (out.reloaded ? ' 并已重载服务。' : '（服务未重载，请稍后手动启动/重载）。'));
					} else {
						showNotice(false, '保存出口模式失败：' + ((out && out.error) || 'unknown_error'));
					}
				}).catch(function (err) {
					showNotice(false, 'ubus 调用失败：' + String(err));
				}).finally(function () {
					saveExitBtn.disabled = false;
				});
			}
		}, '保存出口模式');

		var routesInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'style': 'min-width:320px;margin-right:8px;font-family:monospace;',
			'value': currentSubnetRoutes,
			'placeholder': '例如：10.0.0.0/8,192.168.10.0/24'
		});

		var saveRoutesBtn = E('button', {
			'class': 'cbi-button cbi-button-apply',
			'click': function () {
				var routesStr = routesInput.value.trim();
				saveRoutesBtn.disabled = true;
				callSetRoutes(routesStr).then(function (out) {
					if (out && out.ok) {
						showNotice(true, '子网路由配置已保存' + (out.reloaded ? ' 并已重载服务。' : '。'));
					} else {
						showNotice(false, '保存子网路由失败：' + ((out && out.error) || 'unknown_error'));
					}
				}).catch(function (err) {
					showNotice(false, 'ubus 调用失败：' + String(err));
				}).finally(function () {
					saveRoutesBtn.disabled = false;
				});
			}
		}, '保存子网路由');

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, '路由与出口策略'),
			E('div', { 'class': 'cbi-map-descr' }, '管理这台路由器如何帮外部设备转发上网流量、以及把家里哪些局域网网段开放给外网设备访问。所有操作均安全经由本地 ubus/rpcd (luci.veilmesh) 执行，不对外网暴露端口。'),
			E('div', { 'class': 'alert-message notice', 'style': 'margin-bottom:12px;' },
				'安全隔离承诺：应用或移除 VeilMesh fw4 规则仅操作独立隔离的 table inet veilmesh，绝不会修改或删除您路由器中现有的 OpenClash、Tailscale 或 EasyTier 规则，可放心切换与保存。'
			),
			E('div', { 'class': 'alert-message ' + (res.ok ? 'notice' : 'warning'), 'style': 'margin-bottom:12px;' }, sourceHint),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, '快速策略调整（即时保存并重载）'),
				E('div', { 'class': 'cbi-section-descr', 'style': 'margin-bottom:10px;' },
					'提示：「保存出口模式」决定外部设备把家里路由器当出口时是否直接沿用本机现有透明代理（OpenWrt 透传）；「保存子网路由」填写家里内网网段（如 192.168.1.0/24），让外面的手机/电脑连回家后能直接访问家里的 NAS 和局域网设备。'
				),
				E('div', { 'style': 'margin-bottom:10px;display:flex;align-items:center;flex-wrap:wrap;gap:6px;' }, [
					E('label', { 'style': 'min-width:96px;font-weight:600;' }, '出口模式'),
					exitModeSelect,
					saveExitBtn
				]),
				E('div', { 'style': 'display:flex;align-items:center;flex-wrap:wrap;gap:6px;' }, [
					E('label', { 'style': 'min-width:96px;font-weight:600;' }, '子网路由'),
					routesInput,
					saveRoutesBtn
				]),
				statusBox
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, '已生效的子网路由'),
				E('div', { 'class': 'cbi-section-descr' }, '展示虚拟内网中各节点对外共享的局域网网段。'),
				renderSubnetRoutes(payload)
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, '已生效的分流规则'),
				E('div', { 'class': 'cbi-section-descr' }, '仅在启用「内置分流」或下发自定义分流策略时生效。'),
				renderSplitRules(payload)
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, '出口策略总览'),
				E('div', { 'class': 'cbi-section-descr' }, '展示全网默认出口节点及针对单台设备的独立出口设置。'),
				renderExitPolicies(payload)
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
