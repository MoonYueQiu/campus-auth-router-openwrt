'use strict';
'require form';
'require uci';
'require view';
'require rpc';
'require ui';
'require campus-auth-router.discovery as discovery';
'require campus-auth-router.harimport as harimport';
'require campus-auth-router.state as state';
'require campus-auth-router.templates as templates';

var readRuijieServices = rpc.declare({
	object: 'campus-auth-router', method: 'ruijie_services', expect: {}
});

// Only the fixed entry and identity paths from the public samples. The client
// still treats these as clues; the variant never submits credentials in 1.x.
var SAM_URL = /^https?:\/\/[^\/?#]+\/(?:sam-sso\/login|cas-sso\/login|portal\/entry\/pc\/authenticate)(?:;[^\/?#]*)?\/?(?:[?#]|$)/i;
var QUICK_URL = /^https?:\/\/[^\/?#]+\/(?:[^?#]*\/)?quickauth\.do(?:[?#]|$)/i;
var CLASSIC_URL = new RegExp('^(?!' + SAM_URL.source + '|' + QUICK_URL.source + ')', 'i');

function accountPreview(read) {
	function get(name, fallback) {
		var value = read ? read(name) : null;
		if (value == null)
			value = uci.get('campus-auth-router', 'main', name);
		return value == null ? fallback : value;
	}

	var protocol = get('protocol', 'eportal_jsonp');
	var preset = get('portal_preset', 'generic');
	var student = get('student_id', '');
	if (!student) student = '（未填写）';
	if (protocol === 'ruijie_eportal') {
		var variant = get('ruijie_variant', 'auto');
		var quick = variant === 'quickauth' || (variant === 'auto' && QUICK_URL.test(get('auth_url', '')));
		return student + (quick ? get('ruijie_quickauth_suffix', '') : '');
	}
	if (protocol === 'feiyoung_wispr') return get('feiyoung_wispr_prefix', '!^Mdsc0') + student;
	if (protocol === 'feiyoung_hbct')
		return student;
	var prefixMode = get('account_prefix_mode', 'auto');
	var prefix = prefixMode === 'custom' ? get('account_prefix', '') :
		(prefixMode === 'none' ? '' : (protocol === 'eportal_jsonp' ? ',0,' : ''));
	var suffixMode = get('account_suffix_mode', 'auto');
	var operator = get('operator', 'campus');
	var suffix = '';
	if (suffixMode === 'custom') suffix = get('account_suffix', '');
	else if (suffixMode === 'auto') {
		if (protocol === 'eportal_jsonp' && (preset === 'bistu' || preset === 'bistu_fields'))
			suffix = operator === 'telecom' ? '@dx' : (operator === 'unicom' ? '@lt' : '');
		else
			suffix = operator === 'cmcc' ? '@cmcc' : (operator === 'unicom' ? '@unicom' : (operator === 'telecom' ? '@telecom' : ''));
	}
	return prefix + student + suffix;
}

function accountComponentError(value) {
	var text = value == null ? '' : String(value);
	return text.length > 0 && new TextEncoder().encode(text).length <= 64 &&
		!/[\u0000-\u001f\u007f-\u009f]/.test(text) ||
		_('自定义值不能为空、不能含控制字符且 UTF-8 长度不得超过64字节。');
}

// Overview links target a specific UCI field, including fields on another tab.
function revealLinkedField(node) {
	var id = window.location.hash.slice(1);
	if (!/^cbi-campus-auth-router-main-\w+$/.test(id)) return;
	var field = node.querySelector('#' + id);
	var pane = field && field.closest('[data-tab-title]');
	if (!pane) return;
	var link = node.querySelector('.cbi-tabmenu [data-tab="' + pane.dataset.tab + '"] a');
	if (link) link.click();
	requestAnimationFrame(function() { field.scrollIntoView({ block: 'center' }); });
}

// Match the same auto-mode dispatch as the authentication client.
function ruijieFields(option, variant) {
	option.retain = true;
	option.depends({ protocol: 'ruijie_eportal', ruijie_variant: variant });
	if (variant === 'classic')
		option.depends({ protocol: 'ruijie_eportal', ruijie_variant: 'auto',
			auth_url: CLASSIC_URL });
	else if (variant === 'quickauth')
		option.depends({ protocol: 'ruijie_eportal', ruijie_variant: 'auto', auth_url: QUICK_URL });
}

function servicePicker(map, section, service) {
	var result = E('div', { role: 'status', 'aria-live': 'polite' });
	var messages = {
		online: _('网络已在线，探测地址未返回登录页。可手填服务或导入登录 HAR。'),
		no_static_list: _('登录页没有可读取的静态服务选项，可手填或导入 HAR。'),
		dynamic_hint: _('页面带有 getServices 标记，可能需要动态加载。可从登录 HAR 导入服务。'),
		unsupported: _('登录页格式暂不支持，可手填或导入 HAR。'),
		not_classic: _('已保存的配置使用其他认证方式。'),
		sam_sso: _('已识别 SAM/SSO；Classic 服务读取不适用，一期不提交凭据。'),
		portal_unavailable: _('无法读取 Classic 登录页，请检查上联和已保存的门户地址。'),
		config_error: _('路由器无法读取已保存的配置。')
	};
	function samePortal() {
		return ['protocol', 'auth_url', 'check_url', 'ruijie_variant'].every(function(key) {
			var field = map.lookupOption(key, section)[0];
			return (field.formvalue(section) || '') === (field.cfgvalue(section) || field.default || '');
		});
	}
	function choose(value) {
		service.getUIElement(section).setValue(value);
	}
	var button = E('button', { type: 'button', class: 'btn cbi-button', click: function() {
		if (button.disabled) return;
		if (!samePortal()) {
			result.textContent = _('门户配置有未保存的修改，请先保存，再读取服务。');
			return;
		}
		button.disabled = true;
		result.textContent = _('正在读取已保存门户的登录页…');
		var initial = service.formvalue(section) || '';
		return readRuijieServices().then(function(reply) {
			if (!samePortal()) { result.textContent = _('门户配置已改变，请保存后重新读取。'); return; }
			if (reply.state !== 'ok' || !Array.isArray(reply.services) || !reply.services.length) {
				result.textContent = (reply.state === 'no_ipv4' && reply.detail) || messages[reply.state] || _('读取失败，请重试。');
				return;
			}
			var items = reply.services;
			var current = service.formvalue(section) || '';
			var selected = items.findIndex(function(item) { return item.value === current; });
			if (items.length === 1 && !current && initial === current && selected < 0) {
				selected = 0;
				choose(items[0].value);
			}
			var select = E('select', { class: 'cbi-input-select', 'aria-label': _('门户服务'), change: function() {
				if (!samePortal()) { result.textContent = _('门户配置已改变，请保存后重新读取。'); return; }
				if (select.value !== '') choose(items[Number(select.value)].value);
			} }, [ E('option', { value: '', disabled: 'disabled' }, _('请选择门户服务')) ].concat(items.map(function(item, i) {
				return E('option', { value: String(i) }, [ document.createTextNode((item.label || _('门户默认服务')) + (item.selected ? _('（页面预选）') : '')) ]);
			})));
			select.value = selected < 0 ? '' : String(selected);
			result.replaceChildren(select, E('small', {}, current && selected < 0
				? _(' 原服务不在列表中，已保留原值。') : _(' 可核对上方服务值，保存后生效。')));
		}).catch(function() { result.textContent = _('服务查询失败，请重试。'); })
			.finally(function() { button.disabled = false; });
	} }, _('读取可用服务'));
	return E('div', {}, [ button, result ]);
}

return view.extend({
	load: function() {
		return uci.load('campus-auth-router');
	},

	render: function() {
		var m, s, o;

		m = new form.Map('campus-auth-router', _('校园网认证'),
			_('启用守护时，保存并应用会重新启动认证服务。'));

		s = m.section(form.NamedSection, 'main', 'campus-auth-router');
		s.anonymous = true;
		s.tab('login', _('登录设置'));
		s.tab('protocol', _('协议参数'));
		s.tab('network', _('网络与守护'));

		function value(key) {
			var field = m.lookupOption(key, 'main');
			return field && field[0].formvalue('main');
		}

		function fill(patch) {
			if (m.readonly) return;
			Object.keys(patch).forEach(function(key) {
				var field = m.lookupOption(key, 'main');
				var widget = field && field[0].getUIElement('main');
				if (widget) {
					widget.setValue(String(patch[key]));
					widget.triggerValidation();
				}
			});
			m.checkDepends();
			m.root.dispatchEvent(new Event('change', { bubbles: true }));
			ui.addNotification(null, E('p', {}, [ '已填入当前表单。请核对最终账号和密码，然后保存并应用。' ]), 'info');
		}

		o = s.taboption('login', form.DummyValue, '_source', _('配置方式'));
		o.renderWidget = function() {
			var panel = E('div');
			var modes = E('select', { class: 'cbi-input-select', 'aria-label': '配置方式', change: show }, [
				E('option', { value: 'manual' }, [ '手动填写' ]),
				E('option', { value: 'templates' }, [ '协议模板（使用／导入／删除）' ]),
				E('option', { value: 'identify' }, [ '自动识别门户' ]),
				E('option', { value: 'har' }, [ '导入登录 HAR' ])
			]);
			var panes = {};
			function show() {
				panel.replaceChildren();
				if (modes.value === 'manual') return;
				if (!panes[modes.value]) {
					if (modes.value === 'templates')
						panes.templates = templates.render(fill, m.readonly);
					else if (modes.value === 'identify')
						panes.identify = Object.create(discovery).render(fill);
					else
						panes.har = Object.create(harimport).render(fill, function() {
							return value('protocol') === 'ruijie_eportal' && (value('ruijie_variant') === 'classic' ||
								(value('ruijie_variant') === 'auto' && !QUICK_URL.test(value('auth_url')) &&
									!SAM_URL.test(value('auth_url'))));
						}, function() { return value('ruijie_password_mode'); });
				}
				panel.appendChild(panes[modes.value]);
			}
			var path = window.location.pathname.split('/').filter(Boolean).pop();
			modes.value = path === 'har-import' ? 'har' : path === 'setup' || window.location.hash === '#identify' ? 'identify' : 'manual';
			show();
			return E('div', {}, [ modes, panel ]);
		};

		o = s.taboption('login', form.Flag, 'enabled', _('启用守护'),
			_('保存后同步控制运行与开机自启动。关闭后停止进程，仍可在状态页手动认证一次。'));
		o.rmempty = false;
		o.default = '1';

		o = s.taboption('login', form.ListValue, 'protocol', _('认证协议'), _('可从上方选择协议模板、自动识别或导入登录 HAR。'));
		o.value('eportal_jsonp', _('Dr.COM 新版 JSONP'));
		o.value('eportal_legacy', _('Dr.COM 老通道 POST'));
		o.value('srun', _('SRun Web（BitSrunLoginGo 兼容）'));
		o.value('feiyoung_hbct', _('飞Young 湖北新门户（school_hbct）'));
		o.value('feiyoung_wispr', _('飞Young 旧版 WISPr（每日密码）'));
		o.value('ruijie_eportal', _('锐捷 ePortal（Classic / QuickAuth）'));
		o.default = 'eportal_jsonp';
		o.rmempty = false;

		// 模板、识别和 HAR 共用此草稿值，由 LuCI 随表单统一保存或丢弃。
		o = s.taboption('login', form.HiddenValue, 'portal_preset');
		o.default = 'generic';
		o.rmempty = false;

		o = s.taboption('login', form.Value, 'auth_url', _('认证服务器地址'),
			_('填写校园网跳转后的门户地址，包含所用端口。锐捷可填完整 index.jsp、quickauth.do 或 SAM/SSO 固定入口，身份域不要直接当作校园认证基址。飞Young可留空自动发现。'));
		o.placeholder = _('https://wlan.bistu.edu.cn:802/eportal/portal/login');
		o.rmempty = true;

		function credentialValidator(message) {
			return function(section, candidate) {
				if (candidate) return true;
				var variant = value('ruijie_variant');
				return (value('protocol') === 'ruijie_eportal' && (variant === 'sam_sso' ||
					(variant === 'auto' && SAM_URL.test(value('auth_url'))))) || message;
			};
		}
		o = s.taboption('login', form.Value, 'student_id', _('校园账号 / 手机号 / 学号'));
		o.rmempty = true;
		o.validate = credentialValidator(_('账号不能为空'));

		o = s.taboption('login', form.Value, 'password', _('密码'));
		o.password = true;
		o.rmempty = true;
		o.validate = credentialValidator(_('密码不能为空'));
		o.description = _('密码在路由器上以明文存储（配置文件权限 0600，仅 root 可读）。SAM/SSO 一期不提交密码，可留空。');

		o = s.taboption('login', form.ListValue, 'operator', _('运营商'), _('按开户时的运营商选择。请核对下方最终账号。'));
		o.depends('protocol', 'eportal_jsonp');
		o.depends('protocol', 'eportal_legacy');
		o.depends('protocol', 'srun');
		o.value('campus',  _('校园网'));
		o.value('cmcc',    _('中国移动'));
		o.value('unicom',  _('中国联通'));
		o.value('telecom', _('中国电信'));
		o.default = 'campus';
		o.rmempty = false;

		o = s.taboption('login', form.ListValue, 'ruijie_variant', _('门户变种'),
			_('自动模式根据认证地址识别 QuickAuth、SAM/SSO，其余地址使用 Classic。SAM/SSO 一期只识别入口和身份页线索，不下发账号密码。'));
		o.value('auto', _('自动'));
		o.value('classic', _('经典 InterFace.do'));
		o.value('quickauth', _('QuickAuth quickauth.do'));
		o.value('sam_sso', _('锐捷 SAM / SSO（一期仅识别）'));
		o.value('cuit_cas', _('成都信息工程大学 SAM/CAS（实验性登录）'));
		o.default = 'auto';
		o.rmempty = false;
		o.depends('protocol', 'ruijie_eportal');

		o = s.taboption('login', form.DummyValue, '_sam_scope', _('SAM/SSO 验证范围'));
		o.depends({ protocol: 'ruijie_eportal', ruijie_variant: 'sam_sso' });
		o.depends({ protocol: 'ruijie_eportal', ruijie_variant: 'auto', auth_url: SAM_URL });
		o.renderWidget = function() {
			return E('div', { class: 'alert-message warning' }, [
				'一期验证范围：只识别固定门户入口 /portal/entry/pc/authenticate、SAM/CAS 身份页线索和重定向/iframe；不下发账号、密码、Cookie 或令牌。纯 HTTP 登录流程尚未验证，Classic 与 QuickAuth 行为不变。'
			]);
		};

		o = s.taboption('login', form.Value, 'ruijie_service', _('认证服务（校园网／运营商）'),
			_('留空沿用门户默认服务。Classic 可读取静态列表。成都 CAS 多项时请填写当前线路的服务值或名称，例如 unicom 或 联通。'));
		o.placeholder = _('沿用门户默认服务');
		o.rmempty = true;
		ruijieFields(o, 'classic');

		o.depends({ protocol: 'ruijie_eportal', ruijie_variant: 'cuit_cas' });
		var serviceField = o;

		o = s.taboption('login', form.DummyValue, '_ruijie_services', _('门户服务列表'));
		ruijieFields(o, 'classic');
		o.renderWidget = function(section) { return servicePicker(m, section, serviceField); };

		o = s.taboption('login', form.Value, 'ruijie_quickauth_suffix', _('QuickAuth 账号后缀'),
			_('仅 QuickAuth 使用，例如 @学校代码+运营商。经典 InterFace.do 忽略此项。留空表示账号原样提交。'));
		o.placeholder = _('例如 @kjxyyd');
		o.rmempty = true;
		ruijieFields(o, 'quickauth');

		o = s.taboption('login', form.ListValue, 'feiyoung_client_type', _('终端形态'), _('PC与Mobile是终端类型，不是运营商。仅单出口单会话；不创建多拨网卡或更改路由。'));
		o.value('pc', _('PC（电脑门户）'));
		o.value('mobile', _('Mobile（移动门户）'));
		o.default = 'pc';
		o.depends('protocol', 'feiyoung_hbct');

		o = s.taboption('protocol', form.ListValue, 'account_prefix_mode', _('账号前缀模式'), _('auto 按协议默认：JSONP 为 ,0,，老通道和 SRun 为空；none 明确不加前缀；custom 使用自定义值。只对 ePortal 与 SRun Web 账号生效。'));
		o.value('auto', _('按协议模板'));
		o.value('none', _('无前缀'));
		o.value('custom', _('自定义'));
		o.default = 'auto';
		o.rmempty = false;
		o.depends('protocol', 'eportal_jsonp');
		o.depends('protocol', 'eportal_legacy');
		o.depends('protocol', 'srun');

		o = s.taboption('protocol', form.Value, 'account_prefix', _('自定义账号前缀'), _('填写精确文本，例如 ,0,；只在前缀模式为“自定义”时使用。'));
		o.placeholder = ',0,';
		o.maxlength = 64;
		o.rmempty = false;
		o.validate = function(section_id, value) { return accountComponentError(value); };
		o.depends({ protocol: 'eportal_jsonp', account_prefix_mode: 'custom' });
		o.depends({ protocol: 'eportal_legacy', account_prefix_mode: 'custom' });
		o.depends({ protocol: 'srun', account_prefix_mode: 'custom' });

		o = s.taboption('protocol', form.ListValue, 'account_suffix_mode', _('运营商后缀模式'), _('auto 使用已知映射：BISTU JSONP 的联通/电信值为 @lt/@dx；其他协议与模板保留通用旧规则。none 明确无后缀；custom 使用下方精确文本。BISTU 运营商值尚需对应学校实测确认。'));
		o.value('auto', _('按门户模板'));
		o.value('none', _('无后缀'));
		o.value('custom', _('自定义'));
		o.default = 'auto';
		o.rmempty = false;
		o.depends('protocol', 'eportal_jsonp');
		o.depends('protocol', 'eportal_legacy');
		o.depends('protocol', 'srun');

		o = s.taboption('protocol', form.Value, 'account_suffix', _('自定义运营商后缀'), _('填写精确文本，例如 @lt；只在后缀模式为“自定义”时使用。'));
		o.placeholder = '@lt';
		o.maxlength = 64;
		o.rmempty = false;
		o.validate = function(section_id, value) { return accountComponentError(value); };
		o.depends({ protocol: 'eportal_jsonp', account_suffix_mode: 'custom' });
		o.depends({ protocol: 'eportal_legacy', account_suffix_mode: 'custom' });
		o.depends({ protocol: 'srun', account_suffix_mode: 'custom' });

		o = s.taboption('protocol', form.Value, 'feiyoung_wispr_prefix', _('账号前缀'),
			_('例如 !^Mdsc0、!^Adcm0、!^Iqnd0、!^Mswx0；必须与当前客户端一致。'));
		o.default = '!^Mdsc0';
		o.rmempty = true;
		o.depends('protocol', 'feiyoung_wispr');

		o = s.taboption('login', form.DummyValue, '_account_preview', _('最终账号预览'), _('预览当前协议、模板、运营商和前后缀设置生成的账号。'));
		o.cfgvalue = function() { return accountPreview(); };
		o.readonly = true;

		o = s.taboption('protocol', form.Value, 'login_page_url', _('登录页地址'),
			_('可选完整 URL。BISTU 示例：https://wlan.bistu.edu.cn/a79.htm。留空时按模板推导；a79 里的 801 是旧通道静态配置，不代表当前登录端口。'));
		o.placeholder = 'https://wlan.bistu.edu.cn/a79.htm';
		o.rmempty = true;
		o.depends('protocol', 'eportal_jsonp');

		o = s.taboption('protocol', form.Value, 'status_url', _('状态查询地址'),
			_('可选完整 URL。BISTU 示例：https://wlan.bistu.edu.cn/drcom/chkstatus。留空时仅 BISTU 模板默认查询；generic 不猜测状态响应格式。'));
		o.placeholder = 'https://wlan.bistu.edu.cn/drcom/chkstatus';
		o.rmempty = true;
		o.depends('protocol', 'eportal_jsonp');

		o = s.taboption('protocol', form.ListValue, 'feiyoung_wispr_password_mode', _('密码模式'),
			_('daily 使用日期 key 生成每日密码；static 使用账号配置中的静态密码。必须按当前门户确认。'));
		o.value('daily', _('每日密码'));
		o.value('static', _('静态密码'));
		o.default = 'daily';
		o.rmempty = false;
		o.depends('protocol', 'feiyoung_wispr');

		o = s.taboption('protocol', form.Value, 'feiyoung_wispr_extra', _('额外 AidcAuthAttr 字段'),
			_('可选，格式 key=value&key=value；仅允许 AidcAuthAttrN 或 createAuthorFlag，禁止账号密码。未填写时只发送基础字段。'));
		o.placeholder = _('AidcAuthAttr3=...&AidcAuthAttr4=...');
		o.rmempty = true;
		o.depends('protocol', 'feiyoung_wispr');

		o = s.taboption('protocol', form.ListValue, 'ruijie_password_mode', _('密码模式'),
			_('auto 从 pageInfo 取公钥，用 RSA 加密密码和 MAC。取钥失败时停止登录。确认门户要求明文时请选择 plain。rsa_js 系列适用于旧版 security.js。'));
		o.value('auto', _('自动'));
		o.value('plain', _('明文（passwordEncrypt=false）'));
		o.value('rsa', _('RSA 标准（仅密码）'));
		o.value('rsa_mac', _('RSA 标准（密码>MAC）'));
		o.value('rsa_js', _('RSA security.js（仅密码）'));
		o.value('rsa_js_mac', _('RSA security.js（密码>MAC）'));
		o.default = 'auto';
		o.rmempty = false;
		ruijieFields(o, 'classic');

		o = s.taboption('protocol', form.ListValue, 'ruijie_encoding', _('表单编码'),
			_('默认使用单次编码。门户要求所有字段（含 queryString）编码两次时，选择双重编码。'));
		o.value('single', _('单次编码'));
		o.value('double', _('双重编码'));
		o.default = 'single';
		o.load = function(section) {
			var stored = this.map.data.get(this.map.config, section, this.option);
			return stored === 'auto' || stored == null ? this.default : stored;
		};
		o.rmempty = false;
		ruijieFields(o, 'classic');

		o = s.taboption('protocol', form.Value, 'wlan_user_mac', _('JSONP 认证 MAC'),
			_('默认 000000000000 保留原行为；auto 从认证 IP 所属设备读取真实上联 MAC，也可填写实际 MAC。'));
		o.default = '000000000000';
		o.depends('protocol', 'eportal_jsonp');

		o = s.taboption('protocol', form.Value, 'wlan_user_ipv6', _('JSONP 认证 IPv6'),
			_('留空使用 IPv4-only；填写 auto 自动读取上联 IPv6，也可填写实际 IPv6。BISTU 双栈门户建议启用。'));
		o.placeholder = 'auto';
		o.depends('protocol', 'eportal_jsonp');

		o = s.taboption('protocol', form.Value, 'wlan_user_ssid', _('校园网 SSID'), _('仅填写校园上联 SSID；需要此参数的无线门户才填写。'));
		o.depends('protocol', 'eportal_jsonp');

		o = s.taboption('protocol', form.Flag, 'jsonp_auto_profile', _('按认证地址匹配内置参数'),
			_('校园网账号使用通用默认参数时，精确匹配的门户可采用内置模板。若学校使用相同的内网地址，关闭后按表单参数认证。'));
		o.default = '1';
		o.rmempty = false;
		o.retain = true;
		o.depends({ protocol: 'eportal_jsonp', portal_preset: 'generic' });

		[['jsonp_user_agent', 'User-Agent'], ['jsonp_accept_language', 'Accept-Language']].forEach(function(field) {
			var header = s.taboption('protocol', form.Value, field[0], field[1], _('可选，按学校登录页面要求填写。'));
			header.depends({ protocol: 'eportal_jsonp', portal_preset: /^(generic|manual|bistu_fields)$/ });
			header.maxlength = 512;
			header.validate = function(section, text) {
				return !text || /^[ -~]{1,512}$/.test(text) || _('请填写不超过 512 个可打印 ASCII 字符。');
			};
		});

		o = s.taboption('protocol', form.Value, 'jsonp_callback', _('JSONP callback'), _('通用模式填写登录页实际 callback，例如 dr1003、dr1004；模板模式自动填写。'));
		o.default = 'dr1005';
		o.depends({ protocol: 'eportal_jsonp', portal_preset: /^(generic|manual|bistu_fields)$/ });

		o = s.taboption('protocol', form.Value, 'jsonp_js_version', _('JSONP jsVersion'), _('按当前登录请求填写。'));
		o.default = '4.1.3';
		o.depends({ protocol: 'eportal_jsonp', portal_preset: /^(generic|manual|bistu_fields)$/ });

		o = s.taboption('protocol', form.Value, 'jsonp_version', _('JSONP v 参数'), _('fixed 模式使用此值；random/timestamp 模式由程序生成。'));
		o.default = '3015';
		o.depends({ protocol: 'eportal_jsonp', portal_preset: /^(generic|manual|bistu_fields)$/ });

		o = s.taboption('protocol', form.ListValue, 'jsonp_v_mode', _('JSONP v 生成方式'), _('fixed 使用填写的 v；random 生成 1-9999；timestamp 使用当前毫秒时间戳。BISTU 模板默认 random。'));
		o.value('fixed', _('固定值'));
		o.value('random', _('随机数'));
		o.value('timestamp', _('毫秒时间戳'));
		o.default = 'fixed';
		o.depends({ protocol: 'eportal_jsonp', portal_preset: /^(generic|manual|bistu_fields)$/ });

		o = s.taboption('protocol', form.Value, 'jsonp_extra', _('JSONP 附加参数'), _('填写未编码的 key=value，使用 & 分隔。同名字段采用此处的值。允许 wlan_vlan_id、authex_enable、business_type、wlan_ac_ip、wlan_ac_name、terminal_type、lang；不可覆盖账号、密码、IP、MAC、callback。'));
		o.placeholder = 'wlan_vlan_id=0&authex_enable=undefined';
		o.depends({ protocol: 'eportal_jsonp', portal_preset: /^(generic|manual|bistu_fields)$/ });

		o = s.taboption('protocol', form.Value, 'legacy_mkkey', _('老通道 0MKKey'), _('须从目标网络实际登录请求提取，不提供学校猜测值。'));
		o.depends('protocol', 'eportal_legacy');

		o = s.taboption('protocol', form.Value, 'legacy_params', _('老通道其他参数'),
			_('填写未 URL 编码的 R1/R2/R3/R6/para/v/ver，使用 & 分隔，例如 R1=0&R2=0&R3=0&R6=0&para=00。字段值不支持包含 &；不可填账号密码。当前仅支持 UTF-8 表单。'));
		o.default = 'R1=0&R2=0&R3=0&R6=0&para=00';
		o.depends('protocol', 'eportal_legacy');

		o = s.taboption('protocol', form.Value, 'srun_ac_id', _('SRun AC ID'), _('对应 /srun_portal 请求的 ac_id；开启自动探测时作为探测失败后的备用值。'));
		o.default = '5';
		o.depends('protocol', 'srun');

		o = s.taboption('protocol', form.Value, 'srun_n', _('SRun n 参数'), _('通常为 200，必须以当前网页请求为准。'));
		o.default = '200';
		o.depends('protocol', 'srun');

		o = s.taboption('protocol', form.Value, 'srun_type', _('SRun type 参数'), _('通常为 1，必须以当前网页请求为准。'));
		o.default = '1';
		o.depends('protocol', 'srun');

		o = s.taboption('protocol', form.Value, 'srun_enc', _('SRun enc 参数'), _('通常为 srun_bx1；自动探测会从 portal 脚本读取。'));
		o.default = 'srun_bx1';
		o.depends('protocol', 'srun');

		o = s.taboption('protocol', form.Value, 'srun_os', _('SRun os 参数'), _('例如 Windows 10，按网页请求填写。'));
		o.default = 'Windows 10';
		o.depends('protocol', 'srun');

		o = s.taboption('protocol', form.Value, 'srun_name', _('SRun name 参数'), _('例如 windows，按网页请求填写。'));
		o.default = 'windows';
		o.depends('protocol', 'srun');

		o = s.taboption('protocol', form.Value, 'srun_info_prefix', _('SRun info 前缀'), _('通常为 SRBX1；程序会自动加上大括号。'));
		o.default = 'SRBX1';
		o.depends('protocol', 'srun');

		o = s.taboption('protocol', form.Flag, 'srun_double_stack', _('SRun 双栈'), _('请求中的 double_stack；仅当网页请求为 1 时开启。'));
		o.default = '0';
		o.depends('protocol', 'srun');

		o = s.taboption('protocol', form.Flag, 'srun_auto_acid', _('自动探测 AC ID'), _('先读取门户页面中的 ac_id，失败后使用上面的备用值。'));
		o.default = '1';
		o.depends('protocol', 'srun');

		o = s.taboption('protocol', form.Flag, 'srun_auto_enc', _('自动探测 enc'), _('尝试读取 portal 脚本中的 enc，失败后使用上面的备用值。'));
		o.default = '1';
		o.depends('protocol', 'srun');

		o = s.taboption('protocol', form.Value, 'feiyoung_pwd_type', _('门户密码类型 pwdType'), _('静态密码默认1；仅在当前登录抓包明确不同时修改。'));
		o.default = '1';
		o.datatype = 'range(0,99)';
		o.depends('protocol', 'feiyoung_hbct');

		o = s.taboption('network', form.Value, 'wan_iface', _('上联接口名'),
			_('填写校园上联逻辑接口名或实际设备名。auto 检查 wan 和 wwan。接口未获取 IPv4 时暂停认证，每 5 秒复检。飞Young 会绑定该设备及 IPv4，多上联时请明确指定。'));
		o.placeholder = 'auto';

		o = s.taboption('network', form.Value, 'fixed_ip', _('固定认证 IP'),
			_('留空 = 自动探测（推荐）。只有在原有协议自动探测出错时才指定；飞Young忽略此字段，使用服务器上下文和真实绑定出口。'));
		o.datatype = 'ip4addr';
		o.placeholder = _('留空');

		o = s.taboption('network', form.Value, 'check_url', _('连通性检测地址'),
			_('用来判断网络是否已连通。建议填一个稳定、响应小的地址。'));
		o.placeholder = 'http://www.msftconnecttest.com/connecttest.txt';
		o.rmempty = false;

		o = s.taboption('network', form.Value, 'check_interval', _('检测间隔'),
			_('单位：秒，上限86400。飞Young保活使用独立计时，不随检测间隔延后。'));
		o.datatype = 'range(1,86400)';
		o.placeholder = '30';

		o = s.taboption('network', form.Value, 'retry_interval', _('重试间隔'),
			_('单位：秒。认证失败后的重试间隔。'));
		o.datatype = 'range(1,3600)';
		o.placeholder = '10';

		o = s.taboption('network', form.Value, 'max_retries', _('单轮重试次数'),
			_('一轮里最多重试几次。全部失败后进入指数退避，最长等 10 分钟。'));
		o.datatype = 'range(1,100)';
		o.placeholder = '3';

		o = s.taboption('network', form.Flag, 'feiyoung_keepalive', _('启用会话保活'), _('参考上游，每300秒携带Cookie访问成功页并确认外网；待当前校园实测。停止守护后保活终止，一次性认证不持续保活。'));
		o.default = '1';
		o.rmempty = false;
		o.depends('protocol', 'feiyoung_hbct');

		o = s.taboption('network', form.Value, 'feiyoung_keepalive_interval', _('会话保活间隔'), _('单位：秒，30-3600。与检测和失败重试分别计时。'));
		o.datatype = 'range(30,3600)';
		o.default = '300';
		o.depends({protocol:'feiyoung_hbct', feiyoung_keepalive:'1'});

		o = s.taboption('network', form.Value, 'tls_ca_file', _('TLS CA 文件'),
			_('可选，PEM 路径，仅 HTTPS 生效。留空使用系统根证书；学校内部 CA 才需要填写。不要用关闭证书校验代替。'));
		o.placeholder = '/etc/ssl/certs/campus-ca.pem';
		o.rmempty = true;

		o = s.taboption('network', form.Value, 'portal_resolve_ip', _('门户解析 IP'),
			_('可选 IPv4。仅在路由器 DNS 无法解析门户域名时使用；登录地址仍写域名，证书和 Host 按域名校验。不是认证 IP。'));
		o.datatype = 'ip4addr';
		o.placeholder = _('留空使用 DNS');
		o.rmempty = true;

		o = s.taboption('network', form.Flag, 'allow_http_fallback', _('允许 HTTP 回退'),
			_('默认关闭。仅当 HTTPS 连接失败时尝试 HTTP:801；密码会明文传输，证书错误不会降级。BISTU 正常使用 802 HTTPS，不需要开启。'));
		o.default = '0';
		o.rmempty = false;
		o.depends('protocol', 'eportal_jsonp');

		// LuCI 会删除空字符串。对有协议默认值的文本，用一个空格保存显式清空，
		// 让 Config 的 trim() 读到空值，避免重新启用旧前缀或学校附加参数。
		['feiyoung_wispr_prefix', 'legacy_params', 'srun_ac_id', 'srun_os', 'srun_name',
			'srun_info_prefix', 'jsonp_js_version', 'jsonp_version', 'jsonp_extra', 'wlan_user_ipv6'
		].forEach(function(key) {
			var option = s.children.find(function(child) { return child.option === key; });
			var load = option.load, remove = option.remove;
			option.load = function(section) {
				var stored = load.call(this, section);
				return stored === ' ' ? '' : stored;
			};
			option.remove = function(section) {
				var schoolDefault = key === 'jsonp_extra' || key === 'wlan_user_ipv6';
				if (schoolDefault && value('portal_preset') !== 'bistu_fields')
					return remove.call(this, section);
				if (this.map.data.get(this.map.config, section, key) !== ' ')
					return this.write(section, ' ');
			};
		});

		function formSnapshot() {
			return JSON.stringify(s.children.filter(function(field) {
				return field.option.charAt(0) !== '_';
			}).map(function(field) { return field.formvalue('main'); }));
		}

		var baseline;
		o = s.taboption('login', form.DummyValue, '_test', _('认证测试'));
		o.renderWidget = function() {
			var output = E('span', { class: 'car-feedback', role: 'status' });
			var button = E('button', { type: 'button', class: 'btn cbi-button', disabled: m.readonly,
				click: async function() {
					if (button.disabled) return;
					button.disabled = true;
					try {
						var changes = await uci.changes();
						if (baseline !== formSnapshot() || (changes['campus-auth-router'] || []).length) {
							output.textContent = '当前配置有未应用的修改，请先保存并应用。';
							return;
						}
						output.textContent = '正在测试已应用的配置…';
						var result = await state.testAuth(function() { output.textContent = '本次认证已排队，等待守护返回结果…'; });
						output.textContent = state.authMessage(result);
					} catch (err) {
						output.textContent = '测试失败：' + err.message;
					} finally {
						button.disabled = !!m.readonly;
					}
				}
			}, [ '测试已应用配置' ]);
			return E('div', { class: 'car-toolbar' }, [ button, output, E('a', { href: 'log' }, [ '查看诊断' ]) ]);
		};

		s.children.forEach(function(option) {
			if (option.deps.length) option.retain = true;
		});

		// LuCI replaces all widgets after Save or Reset. Capture their actual defaults each time.
		var renderContents = m.renderContents;
		m.renderContents = function() {
			return renderContents.apply(m, arguments).then(function(node) {
				node.prepend(E('link', { rel: 'stylesheet', href: L.resource('campus-auth-router/style.css') }));
				baseline = formSnapshot();
				return node;
			});
		};
		return m.render().then(function(node) {
			revealLinkedField(node);
			if (!node.__accountPreviewBound) {
				var previewId = 'cbid.campus-auth-router.main._account_preview';
				var refreshPreview = function() {
					var output = node.querySelector('output[for="' + previewId + '"]');
					if (!output) return;
					output.textContent = accountPreview(function(name) {
						var option = m.lookupOption(name, 'main');
						return option ? option[0].formvalue(option[1]) : null;
					});
				};
				node.addEventListener('widget-change', refreshPreview);
				node.addEventListener('input', refreshPreview);
				node.addEventListener('change', refreshPreview);
				node.__accountPreviewBound = true;
				refreshPreview();
			}
			return node;
		});
	}
});
