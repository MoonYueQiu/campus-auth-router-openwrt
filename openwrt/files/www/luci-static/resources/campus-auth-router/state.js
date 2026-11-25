'use strict';
'require baseclass';
'require rpc';

var callAuth = rpc.declare({ object: 'campus-auth-router', method: 'auth', expect: {} });
var callStatus = rpc.declare({ object: 'campus-auth-router', method: 'status', expect: {} });

// 升级前的状态快照和 logread 仍可能包含带查询参数的认证地址。
function displayMessage(value) {
	return typeof value === 'string' ? value.replace(/(https?:\/\/[^\s?#]+)[?#][^\s]*/gi, '$1') : value;
}

return baseclass.extend({
	displayMessage: displayMessage,
	testAuth: async function(onQueued) {
		var reply = await callAuth();
		if (reply.kind !== 'queued') return reply;
		onQueued();
		for (var i = 0; reply.request_id && i < 15; i++) {
			await new Promise(function(resolve) { setTimeout(resolve, 1000); });
			var status = await callStatus();
			var result = status.manual_result;
			if (result && result.id === reply.request_id) return result.outcome;
			if (!status.running) break;
		}
		return { kind: 'pending', msg: '尚未取得本次认证结果，请查看诊断日志。' };
	},
	authMessage: function(result) {
		var labels = { success: '认证成功', already_online: '已在线，无需认证',
			failed: '认证失败', network_error: '网络错误' };
		return [ labels[result.kind], displayMessage(result.msg) ].filter(Boolean).join(' · ') || '没有取得认证结果';
	},
	timeout: function(promise, milliseconds) {
		var timer;
		var timeout = new Promise(function(_, reject) {
			timer = setTimeout(function() { reject(new Error('请求超时')); }, milliseconds);
		});
		return Promise.race([ promise, timeout ]).then(function(value) {
			clearTimeout(timer);
			return value;
		}, function(error) {
			clearTimeout(timer);
			throw error;
		});
	},
	interval: function(status) {
		return status && status.running === true ? 5000 : 15000;
	},
	redact: function(value) {
		return typeof value === 'string' ? value.replace(/[?&](token|session|password|wlan_user_ip|wlanacname)=[^&#]*/ig, '$1=***') : value;
	}
});
