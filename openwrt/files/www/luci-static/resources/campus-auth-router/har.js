'use strict';
'require baseclass';

var MAX_HAR_CHARS = 10 * 1024 * 1024;
var MAX_ENTRIES = 20000;

// Path parameters such as ;jsessionid=... are session state, never shared.
function cleanPath(pathname) {
	var path = String(pathname || '').replace(/;[^/]*/g, '');
	return path || '/';
}

// Exact SAM/SSO paths only. Approximate suffixes and query fragments are not
// treated as identity entries by the importer.
function samKind(url) {
	var path = url.pathname.replace(/;[^/]*(\/?)$/, '$1').toLowerCase();
	if (path.length > 1 && path.endsWith('/')) path = path.slice(0, -1);
	if (path === '/portal/entry/pc/authenticate') return 'entry';
	if (path === '/sam-sso/login') return 'sam';
	if (path === '/cas-sso/login') return 'cas';
	return null;
}

function addParam(target, name, value) {
	if (name == null || value == null) return;
	var key = String(name).toLowerCase();
	if (!key || key.length > 128) return;
	target[key] = String(value).slice(0, 4096);
}

function readParamArray(target, list) {
	(list || []).forEach(function(item) {
		if (item && typeof item === 'object') addParam(target, item.name, item.value);
	});
}

function readPostData(target, postData) {
	if (!postData || typeof postData !== 'object') return;
	readParamArray(target, postData.params);
	if (typeof postData.text !== 'string' || postData.text.length > MAX_HAR_CHARS) return;
	var type = String(postData.mimeType || '').toLowerCase();
	if (type.indexOf('application/json') >= 0 || /^[\s]*[\[{]/.test(postData.text)) {
		try {
			var json = JSON.parse(postData.text);
			if (json && typeof json === 'object' && !Array.isArray(json))
				Object.keys(json).forEach(function(key) {
					var value = json[key];
					if (value == null || typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean')
						addParam(target, key, value);
				});
			return;
		} catch (_) {}
	}
	if (typeof URLSearchParams !== 'undefined') {
		new URLSearchParams(postData.text).forEach(function(value, key) { addParam(target, key, value); });
	}
}

// readPostData removes the outer form-encoding layer. The embedded portal
// query has literal key=value pairs, so its separators distinguish the modes.
function classicForm(post, patch, evidence) {
	var query = post.querystring || '';
	var mode;
	if (/^[\w.-]+=/.test(query)) mode = 'single';
	else if (/^[\w.-]+%3d/i.test(query)) mode = 'double';
	if (mode) {
		patch.ruijie_encoding = mode;
		evidence.push('queryString 分隔符表明表单使用' + (mode === 'double' ? '双重编码' : '单次编码'));
	}
	if (post.service === undefined) return;
	var value = post.service;
	if (mode === 'double') {
		try { value = decodeURIComponent(value); }
		catch (_) { evidence.push('服务值的双重编码无效，已保留现有设置'); return; }
	} else if (!mode && /%[0-9a-f]{2}/i.test(value)) {
		evidence.push('无法区分服务代码中的百分号与双重编码，请在设置页核对服务值');
		return;
	}
	if (value !== value.trim() || /[\u0000-\u001f\u007f-\u009f\ufffd]/.test(value) ||
	    new TextEncoder().encode(value).length > 128) {
		evidence.push('认证服务值超出支持范围，已保留现有设置');
		return;
	}
	patch.ruijie_service = value;
	if (!mode && /[^A-Za-z0-9_.~-]/.test(value)) patch.ruijie_encoding = 'single';
}

function first(params, names) {
	for (var i = 0; i < names.length; i++)
		if (params[names[i]] != null && params[names[i]] !== '') return params[names[i]];
	return '';
}

function protocolFor(url, params) {
	var path = String(url.pathname || '').toLowerCase();
	var query = String(url.search || '').toLowerCase();
	var all = path + query;
	if (/(?:^|\/)(?:logout|logoff|signout)(?:\/|$)/.test(path) || params.ac_logout === '1' || params.ac_logout === 'true')
		return null;
	if (samKind(url))
		return ['ruijie_eportal', '锐捷 SAM / SSO（门户线索）', '中'];
	if (/quickauth\.do/.test(path) && (params.userid || params.username) && (params.passwd || params.password)) return ['ruijie_eportal', '锐捷 QuickAuth', '高'];
	if (/interface\.do/.test(all) && (params.method || '').toLowerCase() === 'login')
		return ['ruijie_eportal', '锐捷 ePortal（classic）', '高'];
	if (/srun_portal/.test(all) && params.info)
		return ['srun', 'SRun Web', '高'];
	if (/\/eportal\/\?/.test(path + (url.search || '')) && params.ddddd && params.upass)
		return ['eportal_legacy', 'Dr.COM 老通道 POST', '高'];
	if (/eportal\/portal\/login/.test(all) && params.user_account && params.user_password)
		return ['eportal_jsonp', 'Dr.COM 新版 JSONP', '高'];
	if ((/page_auth\.jsp/.test(path) || params.paramstr) && (params.username || params.userid || params.useraccount) && (params.password || params.passwd))
		return ['feiyoung_hbct', '飞Young 湖北新门户', '中'];
	if (/wispr|loginurl/.test(all) && (params.username || params.userid) && (params.password || params.passwd))
		return ['feiyoung_wispr', '飞Young 旧版 WISPr', '中'];
	return null;
}

function makeCandidate(entry) {
	var request = entry && entry.request;
	if (!request || typeof request.url !== 'string') return null;
	var params = Object.create(null);
	readParamArray(params, request.queryString);
	var post = Object.create(null);
	readPostData(post, request.postData);
	Object.assign(params, post);
	var url;
	try { url = new URL(request.url); } catch (_) { return null; }
	if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
	var sam = samKind(url);
	url.searchParams.forEach(function(value, key) { addParam(params, key, value); });
	var match = protocolFor(url, params);
	if (!match) return null;
	var protocol = match[0];
	var account = first(params, ['user_account', 'ddddd', 'userid', 'username', 'user_name', 'account', 'loginname']);
	if (protocol === 'feiyoung_hbct' || protocol === 'feiyoung_wispr')
		account = first(params, ['username', 'userid', 'user_name', 'useraccount', 'account']) || account;
	var password = protocol === 'srun' ? '' : first(params, ['user_password', 'upass', 'password', 'passwd']);
	if (protocol === 'feiyoung_hbct' || protocol === 'feiyoung_wispr')
		password = first(params, ['password', 'passwd', 'user_password']);
	var evidence = ['请求 ' + String(request.method || 'GET').toUpperCase() + ' ' + url.pathname];
	if (params.info) evidence.push('包含 info 字段（SRun 认证数据，不是原始密码）');
	if (params.user_account) evidence.push('包含 user_account');
	if (params.ddddd) evidence.push('包含 DDDDD');
	if (params.userid) evidence.push('包含 userid');
	if (params.username || params.user_name) evidence.push('包含用户名字段');
	if (params.user_password || params.upass || params.password || params.passwd) evidence.push('包含密码字段');
	var patch = { protocol: protocol };
	var passwordEncrypted = false;
	var passwordNote;
	var endpoint = url.origin + cleanPath(url.pathname);
	if (protocol === 'eportal_legacy') endpoint += '?c=ACSetting&a=Login';
	patch.auth_url = endpoint;
	if (protocol === 'srun') {
		[['ac_id', 'srun_ac_id'], ['enc', 'srun_enc'], ['n', 'srun_n'], ['type', 'srun_type'], ['os', 'srun_os'], ['name', 'srun_name']].forEach(function(pair) {
			if (params[pair[0]]) patch[pair[1]] = params[pair[0]];
		});
	} else if (protocol === 'eportal_jsonp') {
		patch.portal_preset = url.hostname === 'wlan.bistu.edu.cn' ? 'bistu' : 'generic';
		if (params.callback) patch.jsonp_callback = params.callback;
		if (params.jsversion) patch.jsonp_js_version = params.jsversion;
		if (params.v) patch.jsonp_version = params.v;
	} else if (protocol === 'eportal_legacy' && params['0mkkey']) {
		patch.legacy_mkkey = params['0mkkey'];
	} else if (protocol === 'ruijie_eportal') {
		if (sam) {
			patch.ruijie_variant = 'sam_sso';
			account = '';
			password = '';
			passwordEncrypted = false;
			evidence.length = 0;
			evidence.push('请求 ' + String(request.method || 'GET').toUpperCase() + ' ' + cleanPath(url.pathname));
			if (sam === 'entry') {
				patch.auth_url = url.origin + '/portal/entry/pc/authenticate';
				evidence.push('固定门户入口；已去除查询串、片段和分号参数');
			} else {
				// The identity origin is a clue, never the campus authentication base.
				delete patch.auth_url;
				evidence.push((sam === 'sam' ? 'SAM' : 'CAS') + ' 身份页线索；独立身份域不自动作为校园认证基址');
			}
			evidence.push('SAM/SSO 一期不导入账号、密码、Cookie 或令牌');
			passwordNote = 'SAM/SSO 一期仅提取门户固定入口，不导入账号、密码、Cookie 或会话参数；登录流程尚未验证。';
		} else {
			patch.ruijie_variant = /quickauth\.do/.test(url.pathname.toLowerCase()) ? 'quickauth' : 'classic';
			if (patch.ruijie_variant === 'classic' && /\/interface\.do$/i.test(url.pathname) &&
			    String(request.method).toUpperCase() === 'POST') {
				classicForm(post, patch, evidence);
				if (patch.ruijie_encoding === 'double') {
					try { account = decodeURIComponent(post.userid || account); } catch (_) { account = ''; }
					try { password = decodeURIComponent(post.password || password); } catch (_) { password = ''; }
				}
				var flag = (post.passwordencrypt || '').trim().toLowerCase();
				if (flag === 'false') {
					patch.ruijie_password_mode = 'plain';
					evidence.push('passwordEncrypt=false，门户使用明文密码');
				} else {
					password = '';
					passwordEncrypted = flag === 'true';
					passwordNote = passwordEncrypted
						? 'passwordEncrypt=true，抓包只能确认已加密，无法区分 RSA 方式或是否拼接 MAC。已忽略密文，请核对密码模式。'
						: '缺少可识别的 passwordEncrypt 标记，已保留表单中的密码和密码模式。';
				}
			}
		}
	}
	// The captured login name already includes the formatting used on the wire.
	if (account && ['eportal_jsonp', 'eportal_legacy', 'srun'].includes(protocol)) {
		patch.account_prefix_mode = 'none';
		patch.account_suffix_mode = 'none';
	} else if (account && patch.ruijie_variant === 'quickauth') {
		patch.ruijie_quickauth_suffix = '';
	} else if (account && protocol === 'feiyoung_wispr') {
		var prefix = /^!\^[A-Za-z]{4}\d/.exec(account);
		if (prefix) {
			patch.feiyoung_wispr_prefix = prefix[0];
			account = account.slice(prefix[0].length);
		} else {
			account = '';
			evidence.push('账号前缀未识别，请手动填写账号和前缀');
		}
	}

	return {
		protocol: protocol,
		label: match[1],
		confidence: match[2],
		method: String(request.method || 'GET').toUpperCase(),
		endpoint: endpoint,
		status: entry.response && Number(entry.response.status) || null,
		started: typeof entry.startedDateTime === 'string' ? entry.startedDateTime : '',
		account: account,
		password: password,
		passwordEncrypted: passwordEncrypted,
		passwordNote: passwordNote || (protocol === 'srun' ? 'HAR 中的 info 是挑战计算后的认证数据，无法还原原始密码。' :
			(password ? '已提取密码候选；请确认抓包字段是明文后再保存。' : '未找到可识别的原始密码字段。')),
		evidence: evidence,
		patch: patch
	};
}

return baseclass.extend({
	parseText: function(text) {
		if (typeof text !== 'string' || text.length === 0) throw new Error('文件为空或无法读取');
		if (text.length > MAX_HAR_CHARS) throw new Error('HAR 文件超过 10 MiB 限制');
		var har;
		try { har = JSON.parse(text); } catch (_) { throw new Error('文件不是有效的 HAR/JSON'); }
		var entries = har && har.log && har.log.entries;
		if (!Array.isArray(entries)) throw new Error('HAR 缺少 log.entries');
		if (entries.length > MAX_ENTRIES) throw new Error('HAR 条目超过 20000 条限制');
		var candidates = [];
		entries.forEach(function(entry) {
			var candidate = makeCandidate(entry);
			if (candidate) candidates.push(candidate);
		});
		candidates.sort(function(a, b) {
			return (b.started || '').localeCompare(a.started || '');
		});
		return candidates;
	},
	maxHarChars: MAX_HAR_CHARS
});
