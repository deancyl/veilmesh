'use strict';
'require view';
'require rpc';
'require ui';

var callDoctor = rpc.declare({
	object: 'luci.veilmesh',
	method: 'doctor',
	expect: {}
});

var callFw4Apply = rpc.declare({
	object: 'luci.veilmesh',
	method: 'fw4_apply',
	expect: {}
});

var callFw4Teardown = rpc.declare({
	object: 'luci.veilmesh',
	method: 'fw4_teardown',
	expect: {}
});

function statusBadge(status) {
	if (status === 'ok') {
		return E('span', { 'style': 'padding:2px 8px;border-radius:10px;background:#e8f5e9;color:#1b5e20;font-weight:600;font-size:12px;' }, 'OK');
	}
	if (status === 'warn') {
		return E('span', { 'style': 'padding:2px 8px;border-radius:10px;background:#fff3e0;color:#e65100;font-weight:600;font-size:12px;' }, 'WARN');
	}
	if (status === 'fail') {
		return E('span', { 'style': 'padding:2px 8px;border-radius:10px;background:#fdecea;color:#b71c1c;font-weight:600;font-size:12px;' }, 'FAIL');
	}
	return E('span', { 'style': 'padding:2px 8px;border-radius:10px;background:#f5f5f5;color:#616161;font-weight:600;font-size:12px;' }, String(status || 'SKIPPED').toUpperCase());
}

function renderCoexistenceTable(doc) {
	var rows = [
		['table inet veilmesh (fw4)', doc.fw4_table_active
			? statusBadge('ok')
			: statusBadge('warn'), doc.fw4_table_active ? '已加载' : '未加载或 nft 不可用'],
		['OpenClash 检测', statusBadge(doc.openclash_installed ? 'ok' : 'skipped'),
			doc.openclash_installed ? '检测到 /etc/config/openclash' : '未安装 OpenClash'],
		['OpenClash 自定义旁路 Hook', statusBadge(doc.openclash_hook_installed ? 'ok' : (doc.openclash_installed ? 'warn' : 'skipped')),
			doc.openclash_hook_installed ? '已写入 /etc/openclash/custom/openclash_custom_firewall_rules.sh' : (doc.hook_path || '未检测到已安装的旁路 Hook')],
		['PassWall / PassWall2', statusBadge(doc.passwall_installed ? 'ok' : 'skipped'),
			doc.passwall_installed ? '检测到配置，请确认 SO_MARK 对齐' : '未安装'],
		['HomeProxy', statusBadge(doc.homeproxy_installed ? 'ok' : 'skipped'),
			doc.homeproxy_installed ? '检测到配置，请确认 SO_MARK 对齐' : '未安装'],
		['fw4 脚本路径', statusBadge(doc.fw4_script ? 'ok' : 'fail'),
			doc.fw4_script || '未找到 veilmesh-fw4.sh']
	];

	return E('table', { 'class': 'table' }, [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th', 'style': 'width:32%;' }, '检查项'),
			E('th', { 'class': 'th', 'style': 'width:14%;' }, '状态'),
			E('th', { 'class': 'th' }, '详情')
		])
	].concat(rows.map(function (r) {
		return E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, r[0]),
			E('td', { 'class': 'td' }, r[1]),
			E('td', { 'class': 'td', 'style': 'font-family:monospace;font-size:12px;' }, r[2])
		]);
	})));
}

function renderDoctorTable(items) {
	var list = Array.isArray(items) ? items : [];
	if (list.length === 0) {
		return E('div', { 'class': 'cbi-section-descr' }, '暂无诊断条目。');
	}

	var rows = [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th', 'style': 'width:8%;' }, '#'),
			E('th', { 'class': 'th', 'style': 'width:14%;' }, '结果'),
			E('th', { 'class': 'th' }, '诊断详情')
		])
	];

	list.forEach(function (item, idx) {
		rows.push(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, String(idx + 1)),
			E('td', { 'class': 'td' }, statusBadge(item.status)),
			E('td', { 'class': 'td', 'style': 'font-family:monospace;font-size:12px;' }, item.message || '-')
		]));
	});

	return E('table', { 'class': 'table' }, rows);
}

return view.extend({
	load: function () {
		return callDoctor().catch(function () {
			return { ok: false, items: [], raw: 'rpc_failed' };
		});
	},

	render: function (initialDoc) {
		var coexistenceBox = E('div', {}, renderCoexistenceTable(initialDoc));
		var doctorBox = E('div', {}, renderDoctorTable(initialDoc.items));

		function refreshDoctor() {
			return callDoctor().then(function (doc) {
				while (coexistenceBox.firstChild) coexistenceBox.removeChild(coexistenceBox.firstChild);
				while (doctorBox.firstChild) doctorBox.removeChild(doctorBox.firstChild);
				coexistenceBox.appendChild(renderCoexistenceTable(doc));
				doctorBox.appendChild(renderDoctorTable(doc.items));
			});
		}

		function handleApply() {
			ui.showModal('应用 fw4 规则', [
				E('p', {}, '确定要写入并启用独立的 table inet veilmesh 规则表吗？'),
				E('p', { 'style': 'color:#555;font-size:13px;' }, '安全保障：此操作仅触及独立隔离的 table inet veilmesh，绝不会修改或删除您原有的 OpenClash、Tailscale 或 EasyTier 规则。'),
				E('div', { 'class': 'right' }, [
					E('button', {
						'class': 'btn',
						'click': ui.hideModal
					}, '取消'),
					' ',
					E('button', {
						'class': 'btn cbi-button-action important',
						'click': function () {
							ui.hideModal();
							ui.showModal('正在应用 fw4 规则', [
								E('p', { 'class': 'spinning' }, '正在调用 veilmesh-fw4.sh up ...')
							]);
							callFw4Apply().then(function (res) {
								ui.hideModal();
								if (res && res.ok) {
									ui.addNotification(null, E('p', 'fw4 规则已应用（仅更新 table inet veilmesh）。'), 'info');
								} else {
									ui.addNotification(null, E('p', 'fw4 应用失败：' + ((res && res.error) || '未知错误')), 'error');
								}
								return refreshDoctor();
							}).catch(function (err) {
								ui.hideModal();
								ui.addNotification(null, E('p', 'RPC 调用失败：' + String(err)), 'error');
							});
						}
					}, '确认应用')
				])
			]);
		}

		function handleTeardown() {
			ui.showModal('卸载 fw4 规则', [
				E('p', {}, '确定要移除 table inet veilmesh 规则表吗？'),
				E('p', { 'style': 'color:#555;font-size:13px;' }, '安全保障：卸载操作仅删除 VeilMesh 专属的独立表 table inet veilmesh，绝不会触碰、修改或删除您原有的 OpenClash、Tailscale 或 EasyTier 规则。'),
				E('div', { 'class': 'right' }, [
					E('button', {
						'class': 'btn',
						'click': ui.hideModal
					}, '取消'),
					' ',
					E('button', {
						'class': 'btn cbi-button-reset',
						'click': function () {
							ui.hideModal();
							ui.showModal('正在卸载 fw4 规则', [
								E('p', { 'class': 'spinning' }, '正在调用 veilmesh-fw4.sh down ...')
							]);
							callFw4Teardown().then(function (res) {
								ui.hideModal();
								if (res && res.ok) {
									ui.addNotification(null, E('p', 'fw4 规则已安全卸载（原有代理与组网规则未受影响）。'), 'info');
								} else {
									ui.addNotification(null, E('p', 'fw4 卸载失败：' + ((res && res.error) || '未知错误')), 'error');
								}
								return refreshDoctor();
							}).catch(function (err) {
								ui.hideModal();
								ui.addNotification(null, E('p', 'RPC 调用失败：' + String(err)), 'error');
							});
						}
					}, '确认卸载')
				])
			]);
		}

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, 'OpenClash / PassWall 共存与 fw4 诊断'),
			E('div', { 'class': 'cbi-map-descr' },
				'一键检查路由器上的 OpenClash / PassWall / HomeProxy 旁路状态与 7 项防火墙健康体检，确保组网与代理工具和平共存、不冲突不断网。'
			),
			E('div', { 'class': 'alert-message notice', 'style': 'margin-bottom:12px;' },
				'安全隔离承诺：应用或卸载 VeilMesh fw4 规则仅操作独立隔离的 table inet veilmesh，绝不会修改或删除您路由器中已有的 OpenClash、Tailscale 或 EasyTier 规则。即使随时卸载，原有网络与代理配置也完好无损。'
			),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, '共存环境检查'),
				coexistenceBox
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, '7 项防火墙健康体检（doctor）'),
				doctorBox
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, 'fw4 规则安全操作'),
				E('div', { 'class': 'cbi-section-descr', 'style': 'margin-bottom:10px;' }, [
					E('div', {}, '• 重新检测：只读刷新上方全部检查项，不改动任何防火墙规则。'),
					E('div', {}, '• 应用 fw4 规则：仅向独立隔离的 table inet veilmesh 写入 VeilMesh 转发与防回环规则，不动 OpenClash / Tailscale / EasyTier。'),
					E('div', {}, '• 卸载 fw4 规则：仅清理并移除 table inet veilmesh 这一张表，完全不影响其他代理或组网工具。')
				]),
				E('div', { 'class': 'cbi-page-actions' }, [
					E('button', {
						'class': 'cbi-button cbi-button-action',
						'click': refreshDoctor
					}, '重新检测'),
					' ',
					E('button', {
						'class': 'cbi-button cbi-button-apply',
						'click': handleApply
					}, '应用 fw4 规则'),
					' ',
					E('button', {
						'class': 'cbi-button cbi-button-reset',
						'click': handleTeardown
					}, '卸载 fw4 规则')
				])
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
