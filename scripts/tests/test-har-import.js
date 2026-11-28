'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.join(__dirname,
    '../../openwrt/files/www/luci-static/resources/campus-auth-router/har.js'), 'utf8');
const har = new Function('baseclass', source)({ extend: members => members });

function makeHar(entries) {
    return JSON.stringify({ log: { version: '1.2', entries } });
}
function entry(url, params, status = 200) {
    return { startedDateTime: '2026-01-01T00:00:00Z', request: {
        method: 'GET', url, queryString: Object.keys(params).map(name => ({ name, value: params[name] }))
    }, response: { status } };
}

const jsonp = har.parseText(makeHar([entry('https://portal.example/eportal/portal/login?user_account=%2C0%2C123&user_password=secret&v=42', {
    callback: 'dr1004', jsVersion: '4.2.1', user_account: ',0,123', user_password: 'secret', v: '42'
})]))[0];
assert.equal(jsonp.protocol, 'eportal_jsonp');
assert.equal(jsonp.account, ',0,123');
assert.equal(jsonp.password, 'secret');
assert.equal(jsonp.endpoint, 'https://portal.example/eportal/portal/login');
assert.equal(jsonp.patch.jsonp_callback, 'dr1004');
assert.equal(jsonp.patch.auth_url.includes('secret'), false);

const legacy = har.parseText(makeHar([{
    request: { method: 'POST', url: 'http://portal.example/eportal/?c=ACSetting&a=Login&token=private',
        postData: { mimeType: 'application/x-www-form-urlencoded', text: 'DDDDD=student%40isp&upass=pw' } },
    response: { status: 200 }
}]))[0];
assert.equal(legacy.protocol, 'eportal_legacy');
assert.equal(legacy.account, 'student@isp');
assert.equal(legacy.password, 'pw');
assert.equal(legacy.patch.auth_url, 'http://portal.example/eportal/?c=ACSetting&a=Login');

const srun = har.parseText(makeHar([entry('https://srun.example/cgi-bin/srun_portal', {
    username: 'student', info: 'SRBX1{opaque}', ac_id: '5', enc: 'srun_bx1', n: '200', type: '1'
})]))[0];
assert.equal(srun.protocol, 'srun');
assert.equal(srun.account, 'student');
assert.equal(srun.password, '');
assert.match(srun.passwordNote, /无法还原/);
assert.equal(srun.patch.srun_ac_id, '5');

const quickauth = har.parseText(makeHar([entry('http://ruijie.example/eportal/quickauth.do', {
    userid: 'student', password: 'plain'
})]))[0];
assert.equal(quickauth.protocol, 'ruijie_eportal');
assert.equal(quickauth.patch.ruijie_variant, 'quickauth');

const samEntry = har.parseText(makeHar([entry(
    'https://portal.example/portal/entry/pc/authenticate;jsessionid=session-secret?flowSessionId=session-secret&ticket=secret',
    { userid: 'student', password: 'plain', ticket: 'secret' }
)]))[0];
assert.equal(samEntry.protocol, 'ruijie_eportal');
assert.equal(samEntry.patch.ruijie_variant, 'sam_sso');
assert.equal(samEntry.patch.auth_url, 'https://portal.example/portal/entry/pc/authenticate');
assert.equal(samEntry.endpoint, 'https://portal.example/portal/entry/pc/authenticate');
assert.equal(samEntry.account, '');
assert.equal(samEntry.password, '');
assert.equal(samEntry.confidence, '中');
assert.equal(JSON.stringify(samEntry).includes('session-secret'), false);
assert.equal(JSON.stringify(samEntry).includes('ticket'), false);
assert.equal(Object.hasOwn(samEntry.patch, 'ruijie_password_mode'), false);

const samIdentity = har.parseText(makeHar([entry(
    'https://sso.example/sam-sso/login?ticket=secret',
    { username: 'student', password: 'plain', ticket: 'secret' }
)]))[0];
assert.equal(samIdentity.patch.ruijie_variant, 'sam_sso');
assert.equal(Object.hasOwn(samIdentity.patch, 'auth_url'), false, '独立身份域不能成为校园认证基址');
assert.equal(samIdentity.account, '');
assert.equal(samIdentity.password, '');
assert.equal(JSON.stringify(samIdentity).includes('secret'), false);
assert.match(samIdentity.passwordNote, /不导入账号、密码、Cookie/);
assert.notEqual(samIdentity.confidence, '高');
assert.equal(har.parseText(makeHar([entry('https://sso.example/cas-sso/login', {})])).length, 1);
assert.equal(har.parseText(makeHar([entry('https://portal.example/sam-sso/login;sid=x/extra', {})])).length, 0);
assert.equal(har.parseText(makeHar([entry('https://portal.example/sam-sso/login/extra', {})])).length, 0);
assert.equal(har.parseText(makeHar([entry('https://portal.example/portal/entry/pc/authenticate/v2', {})])).length, 0);
assert.equal(har.parseText(makeHar([entry('https://portal.example/portal?next=/sam-sso/login', {next:'/sam-sso/login'})])).length, 0);

const logout = har.parseText(makeHar([entry('https://portal.example/eportal/portal/logout?user_account=student&user_password=secret&ac_logout=1', {
    user_account: 'student', user_password: 'secret', ac_logout: '1'
})]));
assert.equal(har.parseText(makeHar([entry('https://portal.example/quickauth.do', {})])).length, 0);
assert.equal(har.parseText(makeHar([entry('https://portal.example/page_auth.jsp', {})])).length, 0);
assert.equal(logout.length, 0, 'logout requests must never be imported as login credentials');

assert.throws(() => har.parseText('not json'), /有效的 HAR/);
assert.throws(() => har.parseText(JSON.stringify({ log: {} })), /缺少 log.entries/);
assert.throws(() => har.parseText('x'.repeat(har.maxHarChars + 1)), /10 MiB/);
console.log('HAR 导入：Dr.COM JSONP/老通道、SRun、锐捷 QuickAuth、登出排除和格式限制通过');

function classic(postData, suffix = '') {
    const candidate = { request: { method: 'POST',
        url: 'https://portal.example/eportal/InterFace.do?method=login' + suffix, postData } };
    return har.parseText(makeHar([candidate]))[0];
}

const service = '校园网+50% & A';
const query = 'wlanuserip=192.0.2.1&mac=test';
for (const mode of ['single', 'double']) {
    const encode = value => mode === 'double' ? encodeURIComponent(encodeURIComponent(value)) : encodeURIComponent(value);
    const raw = 'service=' + encode(service) + '&queryString=' + encode(query) + '&userId=' + encode('abc@isp');
    const result = classic({text: raw}, '&service=unrelated');
    assert.equal(result.patch.ruijie_service, service);
    assert.equal(result.patch.ruijie_encoding, mode);
    assert.equal(result.account, 'abc@isp');
    assert.equal(encode(result.patch.ruijie_service), raw.split('&')[0].slice(8));
}
assert.equal(classic({params: [{name:'service', value:'移动'}]}).patch.ruijie_service, '移动');
assert.equal(classic({text:'service='}).patch.ruijie_service, '');
assert.equal(classic({text:'userId=x'}, '&service=ignored').patch.ruijie_service, undefined);
assert.equal(classic({text:'service=plan%2520A&queryString=x%3D1'}).patch.ruijie_service, 'plan%20A');
assert.equal(classic({text:'service=plan%2520A'}).patch.ruijie_service, undefined);
assert.equal(classic({text:'service=%00'}).patch.ruijie_service, undefined);
assert.equal(classic({text:'service=' + '界'.repeat(43)}).patch.ruijie_service, undefined);
assert.equal(quickauth.patch.ruijie_service, undefined);
assert.equal(classic({text:'service=x&passwordEncrypt=true&password=ciphertext'}).password, '');

const password = 'p%2A +字';
const account = 'abc+z@isp';
for (const mode of ['single', 'double']) {
    const field = value => mode === 'double' ? encodeURIComponent(value) : value;
    const fields = {queryString: field(query), userId: field(account), password: field(password), passwordEncrypt: 'false'};
    for (const post of [
        {text: new URLSearchParams(fields).toString()},
        {params: Object.entries(fields).map(([name, value]) => ({name, value}))}
    ]) {
        const c = classic(post);
        assert.equal(c.patch.ruijie_encoding, mode);
        assert.equal(c.patch.ruijie_service, undefined);
        assert.equal(c.patch.ruijie_password_mode, 'plain');
        assert.equal(c.account, account);
        assert.equal(c.password, password);
    }
}
const invalidService = classic({text: 'service=%25ZZ&queryString=x%253D1'});
assert.equal(invalidService.patch.ruijie_encoding, 'double');
assert.equal(invalidService.patch.ruijie_service, undefined);
const encrypted = classic({text: 'passwordEncrypt=TRUE&password=ciphertext'});
assert.equal(encrypted.passwordEncrypted, true);
assert.equal(encrypted.patch.ruijie_password_mode, undefined);
assert.equal(JSON.stringify(encrypted).includes('ciphertext'), false);
for (const text of ['password=value', 'password=value&passwordEncrypt=unknown']) {
    const c = classic({text});
    assert.equal(c.patch.ruijie_password_mode, undefined);
    assert.equal(c.patch.ruijie_encoding, undefined);
    assert.equal(c.password, '');
}
assert.equal(quickauth.patch.ruijie_password_mode, undefined);
assert.equal(quickauth.password, 'plain');

(async () => {
    const drafts = [];
    const source = fs.readFileSync(path.join(__dirname,
        '../../openwrt/files/www/luci-static/resources/campus-auth-router/harimport.js'), 'utf8');
    const notices = [];
    const page = new Function('baseclass', 'ui', 'E', source)({extend: x => x},
        {addNotification: (_title, message) => notices.push(message)}, (_tag, _attrs, children) => children);
    let currentMode = 'plain';
    page.passwordMode = () => currentMode;
    Object.assign(page, {accountInput: {value:'existing'}, passwordInput:{value:'secret'}, confirmPassword:{checked:false},
        fill: patch => drafts.push(patch), classicActive: () => true});
    page.applyCandidate(classic({text:'service=&queryString=x%3D1&passwordEncrypt=false'}), true);
    assert.deepEqual(drafts[0], {ruijie_service:'', ruijie_encoding:'single'});
    assert.equal(page.passwordInput.value, 'secret');
    page.applyCandidate(classic({text:'userId=x&password=p&passwordEncrypt=false'}));
    assert.equal(drafts[1].ruijie_password_mode, 'plain');
    assert.equal(Object.hasOwn(drafts[1],'ruijie_service'), false);
    assert.equal(Object.hasOwn(drafts[1],'password'), false);
    page.passwordInput.value = 'confirmed';
    page.confirmPassword.checked = true;
    page.applyCandidate(jsonp);
    assert.equal(drafts[2].password, 'confirmed');
    assert.equal(drafts[2].account_prefix_mode, 'none');
    assert.equal(drafts[2].account_suffix_mode, 'none');
    page.applyCandidate(encrypted);
    assert.match(notices[0][0], /明文.*冲突/);
    assert.equal(drafts[3].ruijie_password_mode, undefined);
    currentMode = 'rsa_mac';
    page.applyCandidate(encrypted);
    assert.equal(notices.length, 1);
    page.accountInput.value = '';
    page.applyCandidate(samIdentity);
    const samDraft = drafts[drafts.length - 1];
    assert.equal(samDraft.ruijie_variant, 'sam_sso');
    assert.equal(Object.hasOwn(samDraft, 'auth_url'), false);
    assert.equal(Object.hasOwn(samDraft, 'student_id'), false);
    assert.equal(Object.hasOwn(samDraft, 'password'), false);
    console.log('HAR 表单草稿、密码确认、服务独立导入及 SAM 去敏通过');
})().catch(err => { console.error(err); process.exitCode = 1; });
