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
				E('p', {}, '确定要原子应用 table inet veilmesh 规则集吗？操作前请确认 SO_MARK 与 OpenClash/PassWall 设置。'),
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
									ui.addNotification(null, E('p', 'fw4 规则已应用。'), 'info');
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
				E('p', {}, '确定要删除 table inet veilmesh 吗？这不会删除 OpenClash/PassWall 自有规则表。'),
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
									ui.addNotification(null, E('p', 'fw4 规则已卸载。'), 'info');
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
				'查看 OpenClash / PassWall / HomeProxy 旁路 Hook 状态与 veilmesh-fw4.sh doctor 7 项诊断结果，并提供安全的 fw4 规则一键应用/卸载操作。'
			),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, '共存 Hook 状态'),
				coexistenceBox
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, '7 项 doctor 诊断报告'),
				doctorBox
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, 'fw4 规则操作'),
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
