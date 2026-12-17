'use strict';
'require view';
'require poll';
'require rpc';
'require uci';
'require ui';
'require dom';
'require campus-auth-router.state as state';

var callStatus = rpc.declare({
	object: 'campus-auth-router',
	method: 'status',
	expect: { }
});

var serviceCalls = {
	start: rpc.declare({ object: 'campus-auth-router', method: 'start', expect: {} }),
	stop: rpc.declare({ object: 'campus-auth-router', method: 'stop', expect: {} }),
	restart: rpc.declare({ object: 'campus-auth-router', method: 'restart', expect: {} })
};

var NET_TEXT = {
	connected:      [ '%s: 已连通'.format(_('上联')), 'success'  ],
	captive_portal: [ '被劫持到认证门户',             'warning' ],
	no_ipv4:        [ '上联未获取 IPv4',              'warning' ],
	dns_pending:    [ 'DNS 暂不可用',                 'warning' ],
	disconnected:   [ '无法联网',                     'danger'  ]
};

var AUTH_TEXT = {
	success:        [ '认证成功',           'success' ],
	already_online: [ '已在线，无需认证',   'success' ],
	failed:         [ '认证失败',           'danger'  ],
	network_error:  [ '网络错误',           'danger'  ]
};

var STATE_TEXT = {
	monitoring:     [ '监控中',   'success' ],
	authenticating: [ '认证中…',  'warning' ],
	stopped:        [ '已停止',   'danger'  ]
};

/* ── helpers ─────────────────────────────────────────────── */

function badge(text, kind) {
	var bg = kind === 'success' ? '#4caf50' :
	         kind === 'warning' ? '#ff9800' :
	         kind === 'danger'  ? '#f44336' : '#9e9e9e';
	return E('span', {
		'class': 'ifacebadge car-badge car-badge-%s'.format(kind || 'muted'),
		'style': 'background:%s;color:#fff;padding:3px 10px;border-radius:4px;font-size:13px'.format(bg)
	}, [ text ]);
}

function infoTable(rows) {
	/* rows = [ [label, value], ... ] */
	return E('table', { 'class': 'table', 'style': 'margin:0' }, rows.map(function(r) {
		return E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td', 'style': 'width:120px;font-weight:600;color:#555;white-space:nowrap;padding:8px 12px' }, [ r[0] ]),
			E('td', { 'class': 'td car-feedback', 'style': 'padding:8px 12px' }, [ r[1] ])
		]);
	}));
}

function sectionCard(title, contentNodes) {
	return E('section', { 'class': 'cbi-section car-card', 'style': 'margin-bottom:16px;padding:16px 20px' }, [
		E('h3', { 'class': 'car-card-title', 'style': 'margin:0 0 12px 0' }, [ title ]),
		E('div', { 'class': 'car-card-body', 'style': 'padding:0' }, contentNodes)
	]);
}

function statValue(label, value) {
	return E('div', { 'class': 'car-stat' }, [
		E('div', { 'class': 'car-stat-label' }, [ label ]),
		E('div', { 'class': 'car-stat-value' }, [ value == null || value === '' ? '—' : value ])
	]);
}

function cssLink() {
	return typeof L !== 'undefined' ? E('link', { 'rel': 'stylesheet', 'href': L.resource('campus-auth-router/style.css') }) : E('span');
}

function tsToString(ts) {
	if (!ts) return '—';
	var d = new Date(ts * 1000);
	var p = function(n) { return (n < 10 ? '0' : '') + n; };
	return [ d.getFullYear(), p(d.getMonth() + 1), p(d.getDate()) ].join('-') +
		' ' + [ p(d.getHours()), p(d.getMinutes()), p(d.getSeconds()) ].join(':');
}

function problemField(problem) {
	var text = String(problem || '');
	var named = /[（(]([a-z][a-z0-9_]+)[)）]/.exec(text);
	if (named) return named[1];
	if (/认证地址|auth_url|门户/.test(text)) return 'auth_url';
	if (/学号|账号|student_id/.test(text)) return 'student_id';
	if (/密码|password/.test(text)) return 'password';
	if (/检测地址|check_url/.test(text)) return 'check_url';
	if (/协议|protocol/.test(text)) return 'protocol';
	return null;
}

/* ── view ────────────────────────────────────────────────── */

return view.extend({
	load: function() {
		return Promise.all([
			callStatus(),
			uci.load('campus-auth-router')
		]);
	},

	render: function(data) {
		var st = data[0] || {};
		var self = this;

		this.daemonNode  = E('div');
		this.summaryNode = E('div');
		this.netNode     = E('div');
		this.authFeedback = E('p', { class: 'car-feedback', role: 'status' });
		this.authNode    = E('div');
		this.problemNode = E('div');
		this.serviceButtons = {};
		this.authButton = E('button', {
			'class': 'btn cbi-button cbi-button-apply',
			'style': 'padding:6px 20px',
			'click': ui.createHandlerFn(this, 'handleAuth')
		}, [ '立即认证' ]);
		var controls = [ [ 'start', '启动守护', 'cbi-button-apply' ],
			[ 'stop', '停止守护', 'cbi-button-negative' ], [ 'restart', '重启守护', '' ] ];
		controls.forEach(function(control) {
			self.serviceButtons[control[0]] = E('button', {
				'class': 'btn cbi-button ' + control[2],
				'click': ui.createHandlerFn(self, 'handleService', control[0])
			}, [ control[1] ]);
		});

		this.update(st);

		this.pollFn = function() {
			if (typeof document !== 'undefined' && document.hidden) return;
			var now = Date.now();
			if (self.nextPollAt && now < self.nextPollAt) return;
			self.nextPollAt = now + (typeof state !== 'undefined' && state.interval ? state.interval(self.lastStatus || {}) : 5000);
			return callStatus().then(function(s) { self.update(s || {}); });
		};
		poll.add(this.pollFn, 5);
		this.visibilityHandler = function() {
			if (!document.hidden) { self.nextPollAt = 0; self.pollFn(); }
		};
		if (typeof document !== 'undefined') document.addEventListener('visibilitychange', this.visibilityHandler);

		return E('div', { 'class': 'cbi-map car-page' }, [
			cssLink(),
			E('h2', { 'name': 'content' }, [ '校园网认证' ]),
			this.summaryNode,
			this.problemNode,
			E('div', { 'class': 'car-toolbar' }, [
				this.authButton,
				E('a', { 'class': 'btn cbi-button', href: 'settings' }, [ '配置' ]),
				E('a', { 'class': 'btn cbi-button', href: 'log' }, [ '诊断' ])
			]),
			this.authFeedback,
			sectionCard('自动守护', [
				E('div', { 'class': 'car-toolbar' }, controls.map(function(c) { return self.serviceButtons[c[0]]; })),
				E('p', {}, [ '启停守护会同步开机自启动。停止后仍可手动认证。' ])
			]),
			E('details', { 'class': 'car-details' }, [ E('summary', {}, [ '运行明细' ]),
				this.daemonNode, this.netNode, this.authNode
			])
		]);
	},

	update: function(st) {
		this.lastStatus = st;
		var running = st.running === true;
		var enabled = st.enabled === true;
		var serviceState = running ? (st.state || 'monitoring') : 'stopped';
		var stLabel = STATE_TEXT[serviceState] || [ serviceState, 'warning' ];
		if (this.serviceButtons) {
			this.serviceButtons.start.disabled = !!this.serviceBusy || running;
			this.serviceButtons.stop.disabled = !!this.serviceBusy || (!running && !enabled && !st.boot_enabled);
			this.serviceButtons.restart.disabled = !!this.serviceBusy || !running;
		}
		if (this.authButton)
			this.authButton.disabled = !!this.authBusy;

		/* ── 守护进程 ── */
		var samAuto = st.protocol === 'ruijie_eportal' && st.ruijie_variant === 'auto' &&
			st.ruijie_sam_recognition === true;
		var protocolLabel = '—';
		if (st.protocol === 'eportal_legacy')
			protocolLabel = 'Dr.COM 老通道（待实网验证）';
		else if (st.protocol === 'eportal_jsonp')
			protocolLabel = 'Dr.COM 新版 JSONP';
		else if (st.protocol === 'srun')
			protocolLabel = 'SRun Web（BitSrunLoginGo 兼容）';
		else if (st.protocol === 'feiyoung_hbct')
			protocolLabel = '飞Young湖北新门户（school_hbct）';
		else if (st.protocol === 'feiyoung_wispr')
			protocolLabel = '飞Young旧版 WISPr（每日密码）';
		else if (st.protocol === 'ruijie_eportal') {
			if (st.ruijie_variant === 'quickauth')
				protocolLabel = '锐捷 QuickAuth';
			else if (st.ruijie_variant === 'cuit_cas')
				protocolLabel = '成都信息工程大学 SAM/CAS（实验性登录）';
			else if (st.ruijie_variant === 'classic')
				protocolLabel = '锐捷 ePortal（经典 InterFace.do）';
			else if (st.ruijie_variant === 'sam_sso' || samAuto)
				protocolLabel = samAuto ? '锐捷 SAM / SSO（自动，一期仅识别）' : '锐捷 SAM / SSO（一期仅识别）';
			else
				protocolLabel = '锐捷 ePortal（自动）';
		}
		else if (st.protocol)
			protocolLabel = st.protocol;

		var daemonRows = [
			[ '进程状态', running ? badge('运行中', 'success') : badge('未运行', 'danger') ],
			[ '服务开关', enabled ? badge('已启用', 'success') : badge('已停用', 'warning') ],
			[ '开机自启动', st.boot_enabled === true ? badge('已启用', 'success') : badge('已停用', 'warning') ],
			[ '认证协议', protocolLabel ],
			[ '当前状态', badge(stLabel[0], stLabel[1]) ],
			[ '下次检测', running ? '%d 秒后'.format(st.next_check_secs || 0) : '—' ],
			[ '连续失败', String(st.consecutive_failures || 0) ],
			[ '版本',     st.version || '—' ]
		];
		if (st.endpoint) {
			var ep = st.endpoint;
			daemonRows.push([ '认证端点', E('code', {}, [ (ep.scheme || '') + '://' + (ep.host || '') + (ep.port ? ':' + ep.port : '') ]) ]);
			daemonRows.push([ '登录页', ep.page ? E('code', {}, [ ep.page ]) : '按模板推导' ]);
			daemonRows.push([ '状态查询', ep.status ? E('code', {}, [ ep.status ]) : '未启用' ]);
			daemonRows.push([ 'TLS', ep.tls_ca ? '自定义 CA' : '系统根证书' ]);
			daemonRows.push([ '域名解析', ep.resolve_ip ? '覆盖为 ' + ep.resolve_ip : '系统 DNS' ]);
			if (ep.http_fallback)
				daemonRows.push([ 'HTTP 回退', badge('已启用（明文风险）', 'warning') ]);
		}
		if (st.protocol === 'feiyoung_hbct') {
			var session = st.session || {};
			daemonRows.push(['适配验证', '公开源码适配；尚未当前校园实测']);
			daemonRows.push(['认证终端', session.client_type === 'mobile' ? 'Mobile（移动门户）' : 'PC（电脑门户）']);
			daemonRows.push(['绑定出口', (session.device || '尚未建立会话') + (session.source_ip ? ' / ' + session.source_ip : '')]);
			daemonRows.push(['HTTP会话', session.active && running ? '已建立（Cookie不显示）' : '未建立或已停止']);
			daemonRows.push(['最近保活', tsToString(session.last_keepalive_ts)]);
			daemonRows.push(['下次保活', !running ? '—' : session.keepalive_enabled === false ? '已关闭' :
				(session.next_keepalive_secs != null ? String(session.next_keepalive_secs) + ' 秒后' : '等待登录')]);
			if (session.last_keepalive_error) daemonRows.push(['保活错误', state.displayMessage(session.last_keepalive_error)]);
		}
		if (st.protocol === 'ruijie_eportal' && (st.ruijie_variant === 'sam_sso' || samAuto))
			daemonRows.push(['适配验证', 'SAM/SSO 一期只识别入口与身份页线索；不下发账号密码，登录流程尚未验证']);
		dom.content(this.daemonNode, [ infoTable(daemonRows) ]);

		/* ── 网络 ── */
		var net = st.net;
		if (!net) {
			dom.content(this.netNode, [
				E('p', { 'style': 'color:#999;font-style:italic;padding:8px 0' }, [ '尚无检测结果' ])
			]);
		} else {
			var nt = NET_TEXT[net.kind] || [ net.kind, 'warning', '?' ];
			var netRows = [
				[ '记录类型', running ? '当前守护快照' : '停止前的历史记录' ],
				[ '连通性',   badge(nt[0], nt[1]) ],
				[ '上联 IP',   st.wan_ip || '—' ],
				[ '检测时间', tsToString(st.last_net_ts) ]
			];
			if (net.kind === 'captive_portal' && net.redirect)
				netRows.push([ '重定向到', E('code', {}, [ net.redirect ]) ]);
			if ((net.kind === 'disconnected' || net.kind === 'no_ipv4') && net.reason)
				netRows.push([ '断线原因', state.displayMessage(net.reason) ]);
			dom.content(this.netNode, [ infoTable(netRows) ]);
		}

		/* ── 认证 ── */
		var auth = st.last_auth;
		if (!auth) {
			dom.content(this.authNode, [
				E('p', { 'style': 'color:#999;font-style:italic;padding:8px 0' }, [ '尚无认证记录' ])
			]);
		} else {
			var at = AUTH_TEXT[auth.kind] || [ auth.kind, 'warning', '?' ];
			var authRows = [
				[ '上次结果', badge(at[0], at[1]) ],
				[ '认证时间', tsToString(st.last_auth_ts) ]
			];
			if (auth.msg)
				authRows.push([ '详情', state.displayMessage(auth.msg) ]);
			dom.content(this.authNode, [ infoTable(authRows) ]);
		}

		var netSummary = st.network || st.net || {};
		var authSummary = st.auth || st.last_auth || {};
		var netKind = netSummary.kind || 'unknown';
		var authKind = authSummary.kind || 'unknown';
		var netLabel = NET_TEXT[netKind] ? NET_TEXT[netKind][0] : '尚无检测结果';
		var authLabel = AUTH_TEXT[authKind] ? AUTH_TEXT[authKind][0] : '尚无认证记录';
		dom.content(this.summaryNode, [
			E('div', { 'class': 'car-summary-grid' }, [
				E('div', { 'class': 'car-summary-item' }, [ statValue(running || !st.net ? '上联' : '上联（历史）', badge(netLabel, NET_TEXT[netKind] ? NET_TEXT[netKind][1] : 'muted')) ]),
				E('div', { 'class': 'car-summary-item' }, [ statValue(running || !st.last_auth ? '最近认证' : '最近认证（历史）', badge(authLabel, AUTH_TEXT[authKind] ? AUTH_TEXT[authKind][1] : 'muted')) ]),
				E('div', { 'class': 'car-summary-item' }, [ statValue('自动守护', badge(running ? '运行中' : '已停止', running ? 'success' : 'warning')) ])
			])
		]);

		/* ── 配置问题 ── */
		var problems = st.config_problems || [];
		if (running && netKind === 'no_ipv4') {
			dom.content(this.problemNode, [ E('p', { class: 'car-alert car-alert-warning' }, [
				state.displayMessage(netSummary.reason) || '上联未获取 IPv4 地址。', ' ',
				E('a', { href: 'settings#cbi-campus-auth-router-main-wan_iface' }, [ '核对上联接口' ])
			]) ]);
		} else if (problems.length) {
			dom.content(this.problemNode, [
				sectionCard('配置待完善', [
					E('div', { 'class': 'alert-message warning' }, [
						E('ul', { 'style': 'margin:4px 0' }, problems.map(function(p) {
							var field = problemField(p);
							return E('li', { 'class': 'car-config-problem' }, [
								E('span', { 'class': 'car-problem-text' }, [ p ]),
								field ? E('a', { 'href': 'settings#cbi-campus-auth-router-main-' + field }, [ '去设置' ]) : E('span')
							]);
						})),
						E('p', { 'style': 'margin:8px 0 0 0' }, [
							'请到「设置」页补全；启用时保存会重启服务，停用时保持停止。'
						])
					])
				])
			]);
		} else if (running && (authKind === 'failed' || authKind === 'network_error' || netKind === 'disconnected')) {
			dom.content(this.problemNode, [ E('p', { class: 'car-alert car-alert-warning' }, [
				state.displayMessage(authSummary.msg || netSummary.reason) || '请检查上联接口与门户配置。', ' ',
				E('a', { href: 'log' }, [ '查看诊断' ])
			]) ]);
		} else {
			dom.content(this.problemNode, []);
		}
	},

	destroy: function() {
		if (this.pollFn && poll.remove) poll.remove(this.pollFn);
		if (this.visibilityHandler && typeof document !== 'undefined') document.removeEventListener('visibilitychange', this.visibilityHandler);
	},

	handleService: function(action) {
		var self = this;
		if (this.serviceBusy || !serviceCalls[action]) return Promise.resolve();
		this.serviceBusy = true;
		this.update(this.lastStatus || {});
		return serviceCalls[action]().then(function(res) {
			ui.addNotification(null, E('p', {}, [ (res && res.msg) || '服务未返回操作结果' ]),
				res && res.ok ? 'info' : 'error');
			return callStatus();
		}).then(function(st) {
			self.update(st || {});
		}).catch(function(err) {
			ui.addNotification(null, E('p', {}, [ '服务操作失败：' + err.message ]), 'error');
		}).finally(function() {
			self.serviceBusy = false;
			self.update(self.lastStatus || {});
		});
	},

	handleAuth: function() {
		var self = this;
		if (this.authBusy) return Promise.resolve();
		this.authBusy = true;
		this.update(this.lastStatus || {});
		this.authFeedback.textContent = '正在认证…';
		return state.testAuth(function() { self.authFeedback.textContent = '已排队，等待本次认证结果…'; }).then(function(result) {
			self.authFeedback.textContent = state.authMessage(result);
			return callStatus();
		}).then(function(status) {
			self.update(status);
		}).catch(function(err) {
			self.authFeedback.textContent = '认证操作失败：' + err.message;
		}).finally(function() {
			self.authBusy = false;
			self.update(self.lastStatus || {});
		});
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
