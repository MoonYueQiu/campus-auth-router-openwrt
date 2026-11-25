'use strict';
'require baseclass';
'require ui';
'require dom';
'require campus-auth-router.components as components';
'require campus-auth-router.har as har';

var PATCH_KEYS = {
	protocol: true, portal_preset: true, auth_url: true, jsonp_callback: true, jsonp_js_version: true,
	jsonp_version: true, srun_ac_id: true, srun_enc: true, srun_n: true,
	srun_type: true, srun_os: true, srun_name: true, ruijie_variant: true,
	ruijie_service: true, ruijie_encoding: true, ruijie_password_mode: true, legacy_mkkey: true,
	account_prefix_mode: true, account_suffix_mode: true, ruijie_quickauth_suffix: true,
	feiyoung_wispr_prefix: true
};

var encryptionWarning = '当前表单使用明文（plain），与抓包的加密标记冲突。请在协议参数中选择门户使用的加密模式后再保存。';

function readFile(file) {
	if (file && typeof file.text === 'function') return file.text();
	return new Promise(function(resolve, reject) {
		var reader = new FileReader();
		reader.onload = function() { resolve(String(reader.result || '')); };
		reader.onerror = function() { reject(new Error('读取 HAR 文件失败')); };
		reader.readAsText(file);
	});
}

return baseclass.extend({
	render: function(fill, classicActive, passwordMode) {
		this.fill = fill;
		this.classicActive = classicActive;
		this.passwordMode = passwordMode;
		this.generation = 0;
		this.candidates = [];
		this.resultNode = E('div');
		this.fileInput = E('input', {
			type: 'file', accept: '.har,.json,application/json',
			change: this.handleFile.bind(this)
		});
		this.renderEmpty();
		return E('div', {}, [
			E('label', {}, [ '选择登录 HAR（最大 10 MiB，浏览器本地解析）', this.fileInput ]),
			this.resultNode
		]);
	},

	renderEmpty: function(message) {
		this.clearSensitive();
		dom.content(this.resultNode, [ components.card('等待导入', [
			E('p', { class: 'car-muted' }, [ message || '选择 HAR 文件后，本页会列出识别到的认证请求。' ])
		]) ]);
	},

	handleFile: function(ev) {
		var self = this;
		var input = ev && ev.target;
		var file = input && input.files && input.files[0];
		if (input) input.value = '';
		var generation = ++this.generation;
		this.clearSensitive();
		this.candidates = [];
		if (!file) { this.renderEmpty(); return; }
		if (file.size > har.maxHarChars) {
			this.renderEmpty('文件超过 10 MiB 限制；未读取文件内容。');
			return;
		}
		dom.content(this.resultNode, [ components.card('正在本地解析', [ components.alert('HAR 内容不会发送到路由器。', 'info') ]) ]);
		return readFile(file).then(function(contents) {
			if (generation !== self.generation) return;
			self.candidates = har.parseText(contents);
			if (!self.candidates.length) self.renderEmpty('没有找到可识别的认证请求。可检查 HAR 是否包含登录请求及其请求参数。');
			else self.renderCandidates();
		}).catch(function(error) {
			if (generation !== self.generation) return;
			self.candidates = [];
			self.renderEmpty(error.message || 'HAR 解析失败');
		});
	},

	clearSensitive: function() {
		(this.candidates || []).forEach(function(candidate) { candidate.password = ''; candidate.account = ''; });
		if (this.passwordInput) this.passwordInput.value = '';
		if (this.accountInput) this.accountInput.value = '';
		this.passwordInput = null;
		this.accountInput = null;
		this.confirmPassword = null;
	},

	renderCandidates: function() {
		var self = this;
		var select = E('select', { class: 'cbi-input-select', change: function(ev) {
			self.selectedIndex = Number(ev.target.value) || 0;
			self.renderSelected();
		} }, this.candidates.map(function(candidate, i) {
			return E('option', { value: String(i) }, [ candidate.label + ' · ' + candidate.method + ' · HTTP ' + (candidate.status || '—') ]);
		}));
		this.selectedIndex = 0;
		this.candidateSelect = select;
		this.detailNode = E('div');
		dom.content(this.resultNode, [
			components.card('识别结果（' + this.candidates.length + ' 条请求）', [
				E('label', {}, [ '选择认证请求：', select ]),
				this.detailNode
			])
		]);
		this.renderSelected();
	},

	renderSelected: function() {
		var self = this;
		var candidate = this.candidates[this.selectedIndex || 0];
		if (!candidate) { this.renderEmpty(); return; }
		this.accountInput = E('input', { type: 'text', class: 'cbi-input-text', value: candidate.account || '', maxlength: 256 });
		this.passwordInput = E('input', { type: 'password', class: 'cbi-input-text', autocomplete: 'new-password' });
		this.passwordInput.value = candidate.password || '';
		this.confirmPassword = E('input', { type: 'checkbox' });
		var labels = { ruijie_service: '认证服务', ruijie_encoding: '表单编码', ruijie_password_mode: '密码模式' };
		var patchRows = Object.keys(candidate.patch).filter(function(key) { return PATCH_KEYS[key]; }).map(function(key) {
			return E('tr', { class: 'tr' }, [ E('td', { class: 'td' }, [ labels[key] || key ]), E('td', { class: 'td' }, [ key === 'ruijie_service' && candidate.patch[key] === '' ? '沿用门户默认服务' : String(candidate.patch[key]) ]) ]);
		});
		var children = [
			components.alert('协议候选：' + candidate.label + '（置信度：' + candidate.confidence + '）', candidate.confidence === '高' ? 'success' : 'warning'),
			E('div', { class: 'car-grid' }, [
				components.value('请求端点', candidate.endpoint || '未识别（需手动填写）'),
				components.value('HTTP 状态', candidate.status || '—'),
				components.value('请求时间', candidate.started || '—')
			]),
			E('p', { class: 'car-muted' }, [ '识别依据：' + candidate.evidence.join('；') ]),
			E('div', { class: 'car-grid' }, [
				E('label', {}, [ '账号（可编辑）', this.accountInput ]),
				E('label', {}, [ '密码候选（掩码显示）', this.passwordInput ])
			]),
			E('p', { class: 'car-muted' }, [ candidate.passwordNote + ' 未勾选时保留表单密码。' ]),
			candidate.password ? E('label', { class: 'car-confirm-secret' }, [ this.confirmPassword, ' 我确认该密码字段为明文，并同意填入当前表单。' ]) : E('span'),
			patchRows.length ? E('div', { class: 'car-table-wrap' }, [ E('table', { class: 'table' }, [
				E('tr', { class: 'tr table-titles' }, [ E('th', { class: 'th' }, [ '配置字段' ]), E('th', { class: 'th' }, [ '拟写入值' ]) ])
			].concat(patchRows)) ]) : E('p', { class: 'car-muted' }, [ '没有可安全映射的协议参数；可核对账号后填入。' ]),
			E('div', { class: 'car-toolbar' }, [
				candidate.patch.ruijie_service !== undefined || candidate.patch.ruijie_encoding ? components.button(candidate.patch.ruijie_service === undefined ? '仅填入表单编码' : '仅填入认证服务及编码', function() { return self.applyCandidate(candidate, true); }) : E('span'),
				components.button('填入当前表单', function() { return self.applyCandidate(candidate); }, 'cbi-button-apply'),
				components.button('清空导入结果', function() { ++self.generation; self.renderEmpty(); self.candidates = []; })
			])
		];
		if (candidate.passwordEncrypted && this.passwordMode() === 'plain')
			children.unshift(components.alert(encryptionWarning, 'warning'));
		dom.content(this.detailNode, children);
	},

	applyCandidate: function(candidate, serviceOnly) {
		var account = this.accountInput.value.trim();
		var password = this.passwordInput.value;
		var includePassword = !!this.confirmPassword.checked;
		if (serviceOnly && !this.classicActive()) {
			ui.addNotification(null, E('p', {}, [ '请先在表单中选择锐捷 Classic，或使用“填入当前表单”同时切换协议。' ]), 'warning');
			return;
		}
		if (!serviceOnly && includePassword && !password) {
			ui.addNotification(null, E('p', {}, [ '密码为空，未保存。' ]), 'warning');
			return Promise.resolve();
		}
		var patch = {};
		Object.keys(candidate.patch).forEach(function(key) {
			if (serviceOnly && key !== 'ruijie_service' && key !== 'ruijie_encoding') return;
			if (PATCH_KEYS[key] && candidate.patch[key] != null && (key === 'ruijie_service' || key === 'ruijie_quickauth_suffix' || candidate.patch[key] !== ''))
				patch[key] = String(candidate.patch[key]);
		});
		if (!serviceOnly && account) patch.student_id = account;
		if (!serviceOnly && includePassword) patch.password = password;
		if (!Object.keys(patch).length) return Promise.resolve();
		this.fill(patch);
		if (!serviceOnly) {
			if (candidate.passwordEncrypted && this.passwordMode() === 'plain')
				ui.addNotification(null, E('p', {}, [ encryptionWarning ]), 'warning');
			this.passwordInput.value = '';
			candidate.password = '';
			this.confirmPassword.checked = false;
		}
	}
});
