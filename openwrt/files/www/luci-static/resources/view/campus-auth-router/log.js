'use strict';
'require view';
'require poll';
'require rpc';
'require dom';
'require ui';
'require campus-auth-router.discovery as discovery';
'require campus-auth-router.state as state';
'require campus-auth-router.components as components';

var callDetectIp = rpc.declare({
	object: 'campus-auth-router',
	method: 'detect_ip',
	expect: { }
});

var callStatus = rpc.declare({ object: 'campus-auth-router', method: 'status', expect: {} });

var callLogTail = rpc.declare({
	object: 'campus-auth-router',
	method: 'log_tail',
	params: [ 'lines' ],
	expect: { log: [] }
});

return view.extend({
	load: function() {
		return Promise.all([callLogTail(200), callStatus()]);
	},

	render: function(data) {
		var self = this;
		this.rawLines = null;
		this.detectIpButton = components.button('探测上联 IP', ui.createHandlerFn(this, 'handleDetectIp'));
		var report = E('details', { class: 'car-details' }, [
			E('summary', {}, [ '门户探测报告' ]), Object.create(discovery).render()
		]);
		report.open = /\/discover\/?$/.test(window.location.pathname);
		this.failure = E('p', { class: 'car-feedback', role: 'status' });
		this.showFailure(data[1]);
		this.lines = 200;
		this.level = 'all';
		this.keyword = '';
		this.paused = false;
		this.logNode = E('pre', { 'id': 'cag-log', 'class': 'car-log', 'aria-live': 'polite' });
		this.metaNode = E('div', { 'class': 'car-log-meta' });
		this.pauseButton = E('button', {
			'class': 'btn cbi-button',
			'click': ui.createHandlerFn(this, 'togglePause')
		}, [ '暂停刷新' ]);
		this.setLines(data[0]);

		this.pollFn = function() {
			if (self.paused || (typeof document !== 'undefined' && document.hidden))
				return;
			return Promise.all([callLogTail(self.lines), callStatus()]).then(function(data) {
				self.showFailure(data[1]);
				self.setLines(data[0]);
			});
		};
		poll.add(this.pollFn, 10);
		this.visibilityHandler = function() {
			if (!document.hidden && !self.paused) self.handleRefresh();
		};
		if (typeof document !== 'undefined') document.addEventListener('visibilitychange', this.visibilityHandler);

		var lineSelect = E('select', { 'change': function(ev) {
			self.lines = Number(ev.target.value) || 200;
			self.handleRefresh();
		} }, [
			E('option', { 'value': '100' }, [ '最近 100 行' ]),
			E('option', { 'value': '200', 'selected': 'selected' }, [ '最近 200 行' ]),
			E('option', { 'value': '500' }, [ '最近 500 行' ]),
			E('option', { 'value': '1000' }, [ '最近 1000 行' ]),
			E('option', { 'value': '2000' }, [ '最近 2000 行' ])
		]);
		var levelSelect = E('select', { 'change': function(ev) {
			self.level = ev.target.value;
			self.renderFiltered();
		} }, [
			E('option', { 'value': 'all' }, [ '全部级别' ]),
			E('option', { 'value': 'error' }, [ '仅错误' ]),
			E('option', { 'value': 'warn' }, [ '警告及错误' ]),
			E('option', { 'value': 'info' }, [ '信息及以上' ])
		]);
		var keywordInput = E('input', {
			'type': 'search', 'placeholder': '关键词筛选', 'aria-label': '关键词筛选',
			'input': function(ev) { self.keyword = ev.target.value || ''; self.renderFiltered(); }
		});

		return E('div', { 'class': 'cbi-map car-page' }, [
			E('link', { rel: 'stylesheet', href: L.resource('campus-auth-router/style.css') }),
			E('h2', { name: 'content' }, [ '校园网认证 · 诊断' ]),
			this.failure, this.detectIpButton, report,
			E('h3', {}, [ '认证日志' ]),
			E('div', { 'class': 'cbi-section car-card' }, [
				E('div', { 'class': 'car-card-body' }, [
					E('div', { 'class': 'car-log-toolbar' }, [
						E('label', {}, [ '行数', lineSelect ]),
						E('label', {}, [ '级别', levelSelect ]),
						keywordInput,
						this.pauseButton,
						E('button', { 'class': 'btn cbi-button', 'click': ui.createHandlerFn(this, 'handleRefresh') }, [ '刷新' ]),
						E('button', { 'class': 'btn cbi-button', 'click': ui.createHandlerFn(this, 'handleCopy') }, [ '复制' ])
					]),
					this.metaNode,
					this.logNode
				])
			]),
			E('div', { 'class': 'cbi-section-descr' }, [
				'查看完整日志：', E('code', {}, [ 'logread -f | grep campus-auth' ])
			])
		]);
	},

	classify: function(line) {
		var marker = /\[(INFO|WARN|ERROR)\]/i.exec(line);
		if (marker) return marker[1].toLowerCase();
		if (/error|失败|异常|无法|拒绝/i.test(line)) return 'error';
		if (/warn|警告|重试|等待/i.test(line)) return 'warn';
		return 'info';
	},

	showFailure: function(status) {
		var net = status.network || status.net;
		if (status.running && net && net.kind === 'no_ipv4') {
			this.failure.textContent = '当前上联 · ' + (state.displayMessage(net.reason) || '未获取 IPv4 地址');
			return;
		}
		var failure = status.last_failure;
		if (!failure && status.last_auth && ['failed', 'network_error'].includes(status.last_auth.kind))
			failure = { time: status.last_auth_ts, outcome: status.last_auth };
		this.failure.textContent = failure ? '最近失败 · ' + new Date(failure.time * 1000).toLocaleString() + ' · ' +
			(state.displayMessage(failure.outcome.msg) || failure.outcome.kind) : '暂无失败记录';
	},

	renderFiltered: function() {
		var self = this;
		var keyword = (this.keyword || '').toLowerCase();
		var counts = { info: 0, warn: 0, error: 0 };
		var filtered = [], nodes = [];
		(this.rawLines || []).forEach(function(raw) {
			var line = state.displayMessage(raw);
			var kind = self.classify(line);
			counts[kind]++;
			var levelOk = self.level === 'all' || self.level === 'info' ||
				(self.level === 'warn' && kind !== 'info') || (self.level === 'error' && kind === 'error');
			if (!levelOk || (keyword && line.toLowerCase().indexOf(keyword) < 0)) return;
			filtered.push(line);
			nodes.push(E('span', { class: 'car-log-line-' + kind }, [ line + '\n' ]));
		});
		this.filteredLines = filtered;
		dom.content(this.logNode, nodes.length ? nodes : [ '（没有匹配的日志）' ]);
		this.logNode.scrollTop = this.logNode.scrollHeight;
		dom.content(this.metaNode, [
			E('span', {}, [ '共 ' + (this.rawLines || []).length + ' 行' ]),
			E('span', {}, [ '当前显示 ' + filtered.length + ' 行' ]),
			E('span', { 'class': 'warning' }, [ '警告 ' + counts.warn ]),
			E('span', { 'class': 'danger' }, [ '错误 ' + counts.error ])
		]);
	},

	setLines: function(lines) {
		lines = lines || [];
		if (this.rawLines && this.rawLines.length === lines.length &&
		    lines.every(function(line, i) { return line === this.rawLines[i]; }, this)) return;
		this.rawLines = lines;
		if (this.logNode) this.renderFiltered();
	},

	handleRefresh: function() {
		var self = this;
		return callLogTail(this.lines).then(function(lines) {
			self.setLines(lines);
		}).catch(function(err) {
			ui.addNotification(null, E('p', {}, [ '日志刷新失败：' + err.message ]), 'error');
		});
	},

	togglePause: function() {
		this.paused = !this.paused;
		this.pauseButton.textContent = this.paused ? '继续刷新' : '暂停刷新';
	},

	handleCopy: function() {
		var text = (this.filteredLines || []).join('\n');
		var done = typeof navigator !== 'undefined' && navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject(new Error('clipboard unavailable'));
		done.then(function() {
			ui.addNotification(null, E('p', {}, [ '日志已复制' ]), 'info');
		}).catch(function() {
			var area = E('textarea', { 'style': 'position:fixed;left:-9999px' }, [ text ]);
			document.body.appendChild(area); area.select();
			try { document.execCommand('copy'); ui.addNotification(null, E('p', {}, [ '日志已复制' ]), 'info'); }
			catch (e) { ui.addNotification(null, E('p', {}, [ '复制失败，请手动选择日志' ]), 'error'); }
			document.body.removeChild(area);
		});
	},

	handleDetectIp: function() {
		var self = this;
		if (this.detectIpBusy) return Promise.resolve();
		this.detectIpBusy = true;
		this.detectIpButton.disabled = true;
		return callDetectIp().then(function(r) {
			if (!r || r.error) {
				ui.addNotification(null, E('p', {}, [
					(r && r.error) || '探测失败'
				]), 'error');
				return;
			}

			var adapters = (r.adapters || []).map(function(a) {
				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [ E('code', {}, [ a.name ]) ]),
					E('td', { 'class': 'td' }, [ E('code', {}, [ a.ip ]) ]),
					E('td', { 'class': 'td' }, [ a.mac || '—' ]),
					E('td', { 'class': 'td', 'style': 'text-align:center' }, [ String(a.score) ]),
					E('td', { 'class': 'td', 'style': 'text-align:center' }, [
						a.usable ? components.badge('可用', 'success') : components.badge('不可用', 'danger')
					])
				]);
			});

			ui.showModal('IP 探测结果', [
				E('div', { 'style': 'margin-bottom:12px' }, [
					E('p', {}, [
						'上联接口：', r.wan_iface || 'auto'
					]),
					r.uplink_error ? E('p', { class: 'car-alert car-alert-warning' }, [ state.displayMessage(r.uplink_error) ]) :
					E('p', {}, [
						'通往门户的源 IP：',
						E('strong', { 'style': 'font-size:15px' }, [ r.kernel_source_ip || '（探测失败）' ])
					]),
					r.binding ? E('p', {}, [
						'飞Young绑定出口：',
						r.binding.error || ((r.binding.device || '') + ' / ' + (r.binding.source_ip || ''))
					]) : E('span'),
					E('p', {}, [
						'认证地址：', E('code', {}, [ r.auth_url || '—' ])
					])
				]),
				E('table', { 'class': 'table' }, [
					E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, [ '接口' ]),
						E('th', { 'class': 'th' }, [ 'IPv4' ]),
						E('th', { 'class': 'th' }, [ 'MAC' ]),
						E('th', { 'class': 'th', 'style': 'text-align:center' }, [ '评分' ]),
						E('th', { 'class': 'th', 'style': 'text-align:center' }, [ 'IPv4 地址有效' ])
					])
				].concat(adapters)),
				E('div', { 'class': 'right', 'style': 'margin-top:12px' }, [
					E('button', {
						'class': 'btn',
						'click': ui.hideModal
					}, [ '关闭' ])
				])
			]);
		}).catch(function(err) {
			ui.addNotification(null, E('p', {}, [ 'IP 探测失败：' + err.message ]), 'error');
		}).finally(function() {
			self.detectIpBusy = false;
			self.detectIpButton.disabled = false;
		});
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	destroy: function() {
		if (this.pollFn && poll.remove) poll.remove(this.pollFn);
		if (this.visibilityHandler && typeof document !== 'undefined') document.removeEventListener('visibilitychange', this.visibilityHandler);
	}
});
