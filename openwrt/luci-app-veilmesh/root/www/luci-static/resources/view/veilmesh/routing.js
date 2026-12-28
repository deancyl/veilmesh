'use strict';
'require view';
'require rpc';
'require uci';

var callRoutes = rpc.declare({
	object: 'luci.veilmesh',
	method: 'routes',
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
		var apiPort = uci.get('veilmesh', 'main', 'api_port') || res.api_port || '18920';
		var payload = (res.data && typeof res.data === 'object') ? res.data : {};
		var consoleUrl = 'http://' + window.location.hostname + ':' + apiPort + '/';

		var sourceHint;
		if (res.source === 'routes') {
			sourceHint = '数据来源：守护进程 /api/routes';
		} else if (res.source === 'policy') {
			sourceHint = '数据来源：守护进程 /api/policy（/api/routes 尚未返回数据，已回退展示已签名策略）';
		} else {
			sourceHint = '当前未能连接守护进程 /api/routes 或 /api/policy。请确认服务已启动。';
		}

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, '路由与出口策略'),
			E('div', { 'class': 'cbi-map-descr' }, [
				'只读展示子网路由、分流规则、默认与按节点出口策略。 ',
				E('a', {
					'href': consoleUrl,
					'target': '_blank',
					'rel': 'noopener noreferrer',
					'class': 'cbi-button cbi-button-action'
				}, '打开完整 Admin Console ↗')
			]),
			E('div', { 'class': 'alert-message ' + (res.ok ? 'notice' : 'warning'), 'style': 'margin-bottom:12px;' }, sourceHint),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, '子网路由'),
				renderSubnetRoutes(payload)
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, '分流规则'),
				renderSplitRules(payload)
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, '出口策略'),
				renderExitPolicies(payload)
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
