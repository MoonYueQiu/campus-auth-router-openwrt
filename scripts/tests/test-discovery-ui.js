'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const E = (tag, attrs, children) => ({ tag, attrs: attrs || {}, children: children || [] });
const dom = { content: (node, children) => { node.children = children; } };
const components = {
    badge: (text, kind) => ({ text, kind }),
    card: (title, children) => ({ title, children: children || [] }),
    alert: (text, kind) => ({ text, kind }),
    value: (label, value) => ({ label, value }),
    button: label => ({ label })
};
const state = { timeout: promise => promise, redact: value => value };
const rpc = { declare: () => async () => ({}) };
const source = fs.readFileSync(path.join(__dirname,
    '../../openwrt/files/www/luci-static/resources/campus-auth-router/discovery.js'), 'utf8');
const discovery = new Function('baseclass', 'rpc', 'dom', 'components', 'state', 'E', source)(
    { extend: value => value }, rpc, dom, components, state, E);
const page = Object.create(discovery);
page.resultNode = E('div');

page.renderResult({
    result_kind: 'portal',
    protocols: [
        { id: 'ruijie_sam_sso', label: '锐捷 SAM / SSO（一期仅识别）', available: true,
            state: 'identity_unsupported', reason: 'SAM 统一身份入口；登录流程尚未验证，不下发凭据' },
        { id: 'ruijie_eportal', label: '锐捷 ePortal', available: false, state: 'manual_unverified', reason: '未检测到' }
    ],
    templates: [], warnings: ['一期不提交凭据'],
    config_patch: { protocol: 'ruijie_eportal', ruijie_variant: 'sam_sso' },
    redirect: '', portal_status: 200, probe_url: 'http://portal.example/check', probe_status: 302
});
const text = JSON.stringify(page.resultNode);
assert.match(text, /身份线索（未支持登录）/);
assert.match(text, /入口候选|不可直接使用/);
assert.match(text, /ruijie_variant = sam_sso/);
assert.match(text, /一期不提交凭据/);

page.renderResult({
    result_kind: 'portal',
    protocols: [{ id: 'ruijie_sam_sso', label: '锐捷 SAM / SSO', available: true,
        state: 'entry_candidate', reason: '仅入口线索' }],
    templates: [], warnings: [], config_patch: { protocol: 'ruijie_eportal', ruijie_variant: 'sam_sso' }
});
assert.match(JSON.stringify(page.resultNode), /入口候选（待确认）/);
console.log('LuCI 门户候选提示：SAM 身份线索/入口候选与协议草稿通过');
