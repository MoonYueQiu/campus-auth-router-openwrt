'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const values = {
    protocol: 'eportal_jsonp', portal_preset: 'generic', student_id: 'student',
    account_prefix_mode: 'auto', account_suffix_mode: 'auto', operator: 'unicom'
};
const options = {};
const stored = {};
const listeners = {};
const preview = { textContent: '' };
const root = {
    prepend() {},
    addEventListener: (name, cb) => { listeners[name] = cb; },
    querySelector: selector => selector.includes('_account_preview') ? preview : null
};

class Section {
    constructor() { this.children = []; this.tabs = new Set(); }
    tab(name) { this.tabs.add(name); }
    taboption(tab, _type, name) {
        assert.ok(this.tabs.has(tab));
        assert.ok(!options[name]);
        const option = {
            option: name, tab,
            load: () => stored[name],
            write: (_section, v) => { stored[name] = v; },
            remove: () => { delete stored[name]; },
            map: {config:'campus-auth-router', data:{get: (_cfg, _section, key) => stored[key]}},

            formvalue: () => values[name] ?? null,
            choices: [],
            value: v => { option.choices.push(v); return option; },
            deps: [],
            depends: dep => { option.deps.push(dep); return option; }
        };
        options[name] = option;
        this.children.push(option);
        return option;
    }
}
class Map {
    constructor() {}
    section() { return new Section(); }
    lookupOption(name) { return options[name] ? [options[name], 'main'] : null; }
    render() { return Promise.resolve(root); }
}

const form = { Map, NamedSection: function() {}, Value: function() {}, ListValue: function() {},
    Flag: function() {}, DummyValue: function() {} };
const uci = { load: () => Promise.resolve(), get: (_config, _section, name) => values[name] ?? null };
const view = { extend: value => value };
const source = fs.readFileSync(path.join(__dirname,
    '../../openwrt/files/www/luci-static/resources/view/campus-auth-router/settings.js'), 'utf8');
const page = new Function('form', 'uci', 'view', '_', 'E', 'rpc', source)(form, uci, view, s => s,
    (tag, attrs, children) => ({ tag, attrs, children, replaceChildren(...nodes) { this.children = nodes; } }),
    {declare: () => async () => response});
let response;
global.L = {resource: x => x};
global.window = {location:{hash:''}};
global.document = {createTextNode: text => ({text})};

(async () => {
    await page.render();
    for (const id of ['student_id','protocol','password','_ruijie_services'])
        assert.equal(options[id].tab, 'login');
    assert.equal(options.check_url.tab, 'network');
    assert.equal(options.ruijie_encoding.tab, 'protocol');
    const encoding = options.ruijie_encoding;
    assert.deepEqual(encoding.choices, ['single', 'double']);
    for (const [old, expected] of [[undefined, 'single'], ['auto', 'single'], ['double', 'double']]) {
        stored.ruijie_encoding = old;
        assert.equal(encoding.load('main'), expected);
    }
    for (const option of Object.values(options))
        if (option.deps.length) assert.equal(option.retain, true, option.option);
    for (const [variant, url, classic, quick] of [
        ['auto', '', true, false], ['auto', 'http://example/QUICKAUTH.do', false, true],
        ['auto', 'http://example/portal/entry/pc/authenticate', false, false],
        ['auto', 'https://example/sam-sso/login', false, false],
        ['auto', 'https://example/sam-sso/login;jsessionid=x', false, false],
        ['auto', 'https://example/cas-sso/login', false, false],
        ['auto', 'https://example/cas-sso/login?next=quickauth.do', false, false],
        ['auto', 'https://example/cas-sso/login;sid=x/extra', true, false],
        ['auto', 'https://example/portal?next=/sam-sso/login', true, false],
        ['auto', 'https://example/sam-sso/login/extra', true, false],
        ['auto', 'https://example/foo/sam-sso/login', true, false],
        ['classic', 'http://example/quickauth.do', true, false],
        ['quickauth', '', false, true], ['sam_sso', '', false, false], ['cuit_cas', '', false, false]
    ]) {
        const fields = {protocol:'ruijie_eportal', ruijie_variant:variant, auth_url:url};
        for (const [key, expected] of [
            ['ruijie_service', classic || variant === 'cuit_cas'], ['ruijie_encoding', classic],
            ['ruijie_password_mode', classic], ['ruijie_quickauth_suffix', quick]
        ]) {
            const field = options[key];
            const visible = field.deps.some(dep => Object.entries(dep).every(([k, v]) =>
                v instanceof RegExp ? v.test(fields[k]) : fields[k] === v));
            assert.equal(visible, expected, key + ' ' + variant + ' ' + url);
            assert.equal(field.retain, true);
        }
        const scope = options._sam_scope;
        const scopeVisible = scope.deps.some(dep => Object.entries(dep).every(([k, v]) =>
            v instanceof RegExp ? v.test(fields[k]) : fields[k] === v));
        assert.equal(scopeVisible, !classic && !quick && variant !== 'cuit_cas');
    }
    values.ruijie_variant = 'sam_sso';
    values.protocol = 'ruijie_eportal';
    values.auth_url = 'https://example/portal/entry/pc/authenticate';
    assert.equal(options.password.validate('main', ''), true);
    assert.equal(options.student_id.validate('main', ''), true);
    values.ruijie_variant = 'classic';
    values.auth_url = 'https://example/eportal/index.jsp?wlanuserip=1';
    assert.equal(options.password.validate('main', ''), '密码不能为空');
    assert.equal(options.password.validate('main', 'x'), true);
    values.ruijie_variant = 'classic';
    values.protocol = 'ruijie_eportal';
    ['protocol', 'auth_url', 'check_url', 'ruijie_variant'].forEach(k => {
        options[k].cfgvalue = () => values[k];
    });
    options.ruijie_service.getUIElement = () => ({setValue: v => { values.ruijie_service = v; }});
    const [button, result] = options._ruijie_services.renderWidget('main').children;
    response = {state:'ok', services:[{value:'cn', label:'校园网'}]};
    await button.attrs.click();
    assert.equal(values.ruijie_service, 'cn');
    values.ruijie_service = 'old';
    await button.attrs.click();
    assert.equal(values.ruijie_service, 'old');
    for (const state of ['online', 'no_static_list', 'dynamic_hint', 'portal_unavailable', 'sam_sso']) {
        response = {state};
        await button.attrs.click();
        assert.equal(values.ruijie_service, 'old');
    }
    response = {state:'ok', services:[{value:'',label:'默认'}, {value:'carrier',label:'运营商'}]};
    await button.attrs.click();
    const select = result.children[0];
    select.value = '1';
    select.attrs.change();
    assert.equal(values.ruijie_service, 'carrier');
    values.protocol = 'eportal_jsonp';
    assert.equal(preview.textContent, ',0,student@unicom');

    Object.assign(values, { portal_preset: 'bistu', account_suffix_mode: 'auto' });
    listeners['widget-change']();
    assert.equal(preview.textContent, ',0,student@lt');

    values.portal_preset = 'bistu_fields';
    listeners.change();
    assert.equal(preview.textContent, ',0,student@lt');
    for (const name of ['feiyoung_wispr_prefix', 'jsonp_extra', 'wlan_user_ipv6']) {
        options[name].remove('main');
        assert.equal(stored[name], ' ');
        assert.equal(options[name].load('main'), '');
    }
    values.portal_preset = 'generic';
    options.jsonp_extra.remove('main');
    assert.equal(stored.jsonp_extra, undefined);

    Object.assign(values, { account_prefix_mode: 'custom', account_prefix: ',b,',
        account_suffix_mode: 'custom', account_suffix: '@isp.example' });
    listeners.input();
    assert.equal(preview.textContent, ',b,student@isp.example');

    Object.assign(values, { protocol: 'feiyoung_hbct' });
    listeners.change();
    assert.equal(preview.textContent, 'student');
    Object.assign(values, { protocol:'ruijie_eportal', ruijie_variant:'classic' });
    listeners.input();
    assert.equal(preview.textContent, 'student');
    Object.assign(values, { ruijie_variant:'auto', auth_url:'https://example/quickauth.do', ruijie_quickauth_suffix:'@isp' });
    listeners.input();
    assert.equal(preview.textContent, 'student@isp');
    Object.assign(values, { ruijie_variant:'sam_sso', auth_url:'https://example/portal/entry/pc/authenticate' });
    listeners.input();
    assert.equal(preview.textContent, 'student');
    assert.match(JSON.stringify(options._sam_scope.renderWidget()), /不下发账号/);
    Object.assign(values, { protocol:'feiyoung_wispr', feiyoung_wispr_prefix:'prefix-' });
    listeners.input();
    assert.equal(preview.textContent, 'prefix-student');
    console.log('LuCI 账号预览：通用/BISTU 自动映射、自定义及飞Young原始账号通过');
})().catch(error => { console.error(error); process.exitCode = 1; });
