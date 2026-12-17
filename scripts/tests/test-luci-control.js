'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
String.prototype.format = function(...values) {
    let i = 0;
    return this.replace(/%[sd]/g, () => String(values[i++]));
};
let state = { running: false, enabled: false, boot_enabled: false, state: 'monitoring' };
const calls = [];
const notifications = [];
const rpc = { declare: ({ method }) => () => {
    calls.push(method);
    if (method === 'status') return Promise.resolve({ ...state });
    const running = method !== 'stop';
    state = { ...state, running, enabled: running, boot_enabled: running };
    return Promise.resolve({ ok: true, msg: method });
} };
const ui = {
    createHandlerFn: (self, method, ...args) => () => self[method](...args),
    addNotification: (...args) => notifications.push(args)
};
const E = (tag, attrs, children) => ({ tag, attrs: attrs || {}, children: children || [] });
const dom = { content: (node, children) => { node.children = children; } };
const source = fs.readFileSync(path.join(__dirname, '../../openwrt/files/www/luci-static/resources/view/campus-auth-router/overview.js'), 'utf8');
const stateSource = fs.readFileSync(path.join(__dirname,
    '../../openwrt/files/www/luci-static/resources/campus-auth-router/state.js'), 'utf8');
const shared = new Function('baseclass', 'rpc', stateSource)({extend: x => x}, rpc);
const oldError = 'DNS 解析失败: https://portal.example:802/login?user_account=student&user_password=example: Dns Failed';
const noIp = {kind:'no_ipv4', reason:'上联接口 wwan 尚未获取可用 IPv4 地址，请检查 DHCP。'};
const safeError = 'DNS 解析失败: https://portal.example:802/login Dns Failed';
assert.equal(shared.authMessage({kind:'network_error', msg:oldError}), '网络错误 · ' + safeError);
const view = new Function('view', 'poll', 'rpc', 'uci', 'ui', 'dom', 'E', '_', 'state', source)(
    { extend: obj => obj }, { add: () => {} }, rpc, {}, ui, dom, E, s => s, shared);
(async () => {
    view.render([{ ...state }]);
    assert.equal(view.verifyButton, undefined);
    assert.equal(view.serviceButtons.start.disabled, false);
    assert.equal(view.serviceButtons.stop.disabled, true);
    assert.equal(view.serviceButtons.restart.disabled, true);
    assert.equal(view.daemonNode.children[0].children.find(row => row.children[0].children[0] === '当前状态').children[1].children[0].children[0], '已停止');
    view.update({running:true, last_auth:{kind:'network_error', msg:oldError}});
    assert.equal(view.problemNode.children[0].children[0], safeError);
    assert.ok(JSON.stringify(view.authNode).includes(safeError));
    view.update({running:true, net:noIp, last_auth:{kind:'network_error', msg:oldError}});
    assert.ok(JSON.stringify(view.summaryNode).includes('上联未获取 IPv4'));
    assert.equal(view.problemNode.children[0].children[0], noIp.reason);
    assert.ok(JSON.stringify(view.netNode).includes(noIp.reason));
    view.update({running:true, net:{kind:'dns_pending'}});
    assert.ok(JSON.stringify(view.summaryNode).includes('DNS 暂不可用'));
    assert.deepEqual(view.problemNode.children, []);
    const pending = view.handleService('start');
    assert.equal(view.serviceButtons.start.disabled, true);
    assert.equal(view.serviceButtons.stop.disabled, true);
    await view.handleService('start'); // 并发重复点击不能发送第二次命令
    await pending;
    assert.equal(calls.filter(m => m === 'start').length, 1);
    assert.equal(view.serviceButtons.start.disabled, true);
    assert.equal(view.serviceButtons.stop.disabled, false);
    assert.equal(view.serviceButtons.restart.disabled, false);
    await view.handleService('restart');
    await view.handleService('stop');
    assert.equal(view.serviceButtons.start.disabled, false);
    assert.equal(view.serviceButtons.stop.disabled, true);
    assert.equal(notifications.length, 3);
    view.update({running:true, enabled:true, protocol:'feiyoung_hbct',
        session:{active:true, client_type:'mobile', device:'wlan0', source_ip:'100.64.9.10', keepalive_enabled:true, next_keepalive_secs:299}});
    const rowText = label => view.daemonNode.children[0].children.find(row => row.children[0].children[0] === label).children[1].children[0];
    assert.equal(rowText('认证终端'), 'Mobile（移动门户）');
    assert.equal(rowText('绑定出口'), 'wlan0 / 100.64.9.10');
    assert.equal(rowText('下次保活'), '299 秒后');
    view.update({running:false, protocol:'feiyoung_hbct', session:{active:true, next_keepalive_secs:299}});
    assert.equal(rowText('HTTP会话'), '未建立或已停止');
    assert.equal(rowText('下次保活'), '—');
    view.update({running:true, enabled:true, protocol:'ruijie_eportal', ruijie_variant:'sam_sso'});
    assert.equal(rowText('认证协议'), '锐捷 SAM / SSO（一期仅识别）');
    assert.match(String(rowText('适配验证')), /不下发账号密码/);
    view.update({running:true, enabled:true, protocol:'ruijie_eportal', ruijie_variant:'auto',
        ruijie_sam_recognition:true, endpoint:{login:'http://portal.example/portal/entry/pc/authenticate'}});
    assert.equal(rowText('认证协议'), '锐捷 SAM / SSO（自动，一期仅识别）');
    assert.match(String(rowText('适配验证')), /不下发账号密码/);
    view.update({running:true, enabled:true, protocol:'ruijie_eportal', ruijie_variant:'auto',
        endpoint:{login:'http://portal.example/sam-sso/login/extra'}});
    assert.equal(rowText('认证协议'), '锐捷 ePortal（自动）');
    console.log('LuCI 启停、重复点击、飞Young出口/保活、SAM范围及停止后历史会话检查通过');
})().catch(err => { console.error(err); process.exitCode = 1; });

const logSource = fs.readFileSync(path.join(__dirname, '../../openwrt/files/www/luci-static/resources/view/campus-auth-router/log.js'), 'utf8');
const logView = new Function('view', 'rpc', 'state', 'dom', 'E', logSource)({ extend: obj => obj }, rpc, shared, dom, E);
logView.failure = {};
logView.showFailure({running:true, network:noIp, last_failure:{time:1, outcome:{msg:oldError}}});
assert.ok(logView.failure.textContent.includes(noIp.reason));
logView.showFailure({last_failure:{time:1, outcome:{msg:oldError}}});
assert.ok(logView.failure.textContent.endsWith(safeError));
Object.assign(logView, {rawLines:[oldError], level:'all', logNode:{}, metaNode:{}});
logView.renderFiltered();
assert.deepEqual(logView.filteredLines, [safeError]);
const previousNodes = logView.logNode.children;
logView.setLines([oldError]);
assert.equal(logView.logNode.children, previousNodes);
logView.setLines(['new entry']);
assert.notEqual(logView.logNode.children, previousNodes);
for (const [line, level] of [
    ['daemon.err campus-auth-router: [INFO] router online', 'info'],
    ['daemon.err campus-auth-router: [WARN] retry after error', 'warn'],
    ['daemon.err campus-auth-router: [ERROR] login failed', 'error'],
    ['campus-auth-router: online', 'info'],
    ['campus-auth-router: 正在重试', 'warn'],
    ['campus-auth-router: 配置失败', 'error']
]) assert.equal(logView.classify(line), level);

(async () => {
    const source = fs.readFileSync(path.join(__dirname,
        '../../openwrt/files/www/luci-static/resources/campus-auth-router/state.js'), 'utf8');
    let statusCalls = 0;
    let response = {kind:'queued', request_id:'current'};
    let complete = true;
    const state = new Function('baseclass', 'rpc', 'setTimeout', source)({extend: x => x}, {
        declare: ({method}) => async () => {
            if (method === 'auth') return response;
            statusCalls++;
            return {running:true, state:'monitoring', last_auth:{kind:'success'},
                manual_result:{id:complete && statusCalls > 1 ? 'current' : 'old', outcome:{kind:'already_online'}}};
        }
    }, cb => cb());
    assert.equal((await state.testAuth(() => {})).kind, 'already_online');
    assert.equal(statusCalls, 2);
    complete = false;
    assert.equal((await state.testAuth(() => {})).kind, 'pending');
    response = {kind:'failed', msg:'一次性认证失败'};
    assert.deepEqual(await state.testAuth(() => assert.fail()), response);
    console.log('手动认证同步结果、排队请求匹配与超时通过');
})().catch(err => { console.error(err); process.exitCode = 1; });
