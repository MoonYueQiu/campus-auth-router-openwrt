'use strict';
'require baseclass';
'require rpc';
'require dom';
'require campus-auth-router.components as components';
'require campus-auth-router.state as state';

var callDiscover = rpc.declare({ object: 'campus-auth-router', method: 'discover', expect: {} });

var PATCH_KEYS = {
	protocol: true, auth_url: true, fixed_ip: true, portal_preset: true,
	jsonp_callback: true, jsonp_js_version: true, jsonp_version: true,
	jsonp_v_mode: true, jsonp_extra: true, srun_ac_id: true, srun_enc: true,
	ruijie_variant: true, ruijie_password_mode: true, portal_resolve_ip: true,
	login_page_url: true, status_url: true, wlan_user_ipv6: true
};

function rows(items) {
	return E('table', { class: 'table' }, [ E('tr', { class: 'tr table-titles' }, [
		E('th', { class: 'th' }, [ '项目' ]), E('th', { class: 'th' }, [ '结果' ]), E('th', { class: 'th' }, [ '说明' ])
	]) ].concat(items.map(function(item) {
		return E('tr', { class: 'tr' }, [
			E('td', { class: 'td' }, [ item[0] ]),
			E('td', { class: 'td' }, [ item[1] ]),
			E('td', { class: 'td' }, [ item[2] || '—' ])
		]);
	})));
}

return baseclass.extend({
	render: function(fill) {
		this.fill = fill;
		this.resultNode = E('div');
		return E('div', {}, [
			components.button(fill ? '识别当前门户' : '生成门户报告', this.run.bind(this)),
			this.resultNode
		]);
	},

	run: function() {
		var self = this;
		if (this.busy) return Promise.resolve();
		this.busy = true;
		this.renderResult({ loading: true });
		return state.timeout(callDiscover(), 20000).then(function(result) {
			if (!result || result.ok !== true) throw new Error((result && result.error) || '门户探测失败');
			self.renderResult(result);
		}).catch(function(error) {
			self.renderResult({ error: error.message });
		}).finally(function() { self.busy = false; });
	},

	renderResult: function(r) {
		var self = this;
		if (r.loading) {
			dom.content(this.resultNode, [ components.card('探测进行中', [ components.alert('正在读取检测地址和门户页面，请稍候。', 'info') ]) ]);
			return;
		}
		if (r.error) {
			dom.content(this.resultNode, [ components.card('探测失败', [ components.alert(r.error, 'danger') ]) ]);
			return;
		}
		var kind = r.result_kind === 'portal' ? 'warning' : r.result_kind === 'no_portal' ? 'info' : 'danger';
		var title = r.result_kind === 'portal' ? '发现认证门户' : r.result_kind === 'no_portal' ? '网络已连通，未发现认证门户' : '网络状态需要进一步确认';
		var protocols = (r.protocols || []).map(function(p) {
			var text = p.state === 'identity_unsupported' ? '身份线索（未支持登录）' :
				p.state === 'entry_candidate' ? '入口候选（待确认）' :
				p.available ? '可用候选' : '不可直接使用';
			var kind = p.state === 'identity_unsupported' || p.state === 'entry_candidate' ? 'warning' :
				p.available ? 'success' : 'muted';
			return [p.label || p.id, components.badge(text, kind), p.reason];
		});
		var templates = (r.templates || []).map(function(t) {
			return [t.label || t.id, components.badge(t.available ? '匹配' : '参考', t.available ? 'success' : 'muted'), t.reason];
		});
		var patch = {};
		Object.keys(r.config_patch || {}).forEach(function(key) { if (PATCH_KEYS[key]) patch[key] = r.config_patch[key]; });
		var matches = (r.protocols || []).filter(function(p) { return p.available; });
		if (!patch.protocol && matches.length === 1 && ['eportal_jsonp', 'eportal_legacy'].includes(matches[0].id))
			patch.protocol = matches[0].id;
		if (patch.protocol === 'eportal_jsonp') {
			var template = (r.templates || []).find(function(t) { return t.state === 'matched_reference'; });
			patch.portal_preset = template ? template.id : 'generic';
		}
		var patchText = Object.keys(patch).map(function(key) { return key + ' = ' + (patch[key] || '（留空）'); }).join('\n');
		var review = components.card('识别结果', [
			components.alert(title, kind),
			E('p', {}, [ matches.map(function(p) { return p.label; }).join('、') || '未识别到可用协议。' ]),
			patchText ? E('pre', { class: 'car-pre' }, [ patchText ]) : E('span'),
			(r.warnings || []).length ? E('ul', {}, r.warnings.map(function(w) { return E('li', {}, [ w ]); })) : E('span')
		]);
		if (this.fill) {
			var canFill = r.result_kind === 'portal' && matches.length === 1 && patch.protocol;
			dom.content(this.resultNode, [ review, canFill
				? components.button('填入当前表单', function() { self.fill(patch); }, 'cbi-button-apply')
				: E('p', {}, [ '请手动选择协议，或导入一次成功登录的 HAR。' ]) ]);
			return;
		}
		dom.content(this.resultNode, [
			review,
			components.card('响应概览', [ E('div', { class: 'car-grid' }, [
				components.value('探测地址', state.redact(r.probe_url)),
				components.value('HTTP 状态', r.probe_status || '—'),
				components.value('重定向', state.redact(r.redirect) || '无'),
				components.value('门户状态', r.portal_status || '—')
			]) ]),
			components.card('协议候选', [ E('div', { class: 'car-table-wrap' }, [ rows(protocols) ]) ]),
			components.card('参数模板', [ E('div', { class: 'car-table-wrap' }, [ rows(templates) ]) ]),
			(r.endpoints || []).length ? components.card('端点检查', [ E('div', { class: 'car-table-wrap' }, [
				rows(r.endpoints.map(function(ep) { return [ ep.url, ep.reachable ? '可达' : '无法连接', ep.reason ]; }))
			]) ]) : E('span'),
			r.load_config ? components.card('loadConfig 参数', [ E('pre', { class: 'car-pre' }, [
				JSON.stringify(r.load_config, null, 2)
			]) ]) : E('span'),
			E('a', { href: 'settings#identify' }, [ '前往配置识别并填写' ])
		]);
	}
});
