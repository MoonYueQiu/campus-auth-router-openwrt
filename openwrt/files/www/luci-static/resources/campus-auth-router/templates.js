'use strict';
'require baseclass';
'require rpc';

var list = rpc.declare({ object: 'campus-auth-router', method: 'template_list', expect: {} });
var save = rpc.declare({ object: 'campus-auth-router', method: 'template_import', params: ['content'], expect: {} });
var remove = rpc.declare({ object: 'campus-auth-router', method: 'template_delete', params: ['id'], expect: {} });

var labels = {
	eportal_jsonp: 'Dr.COM 新版 JSONP', eportal_legacy: 'Dr.COM 老通道 POST', srun: 'SRun Web',
	feiyoung_hbct: '飞Young 湖北', feiyoung_wispr: '飞Young WISPr', ruijie_eportal: '锐捷 ePortal'
};

function formPatch(item, builtin) {
	var patch = { protocol: item.protocol, auth_url: item.auth_url };
	var options = item.options || {};
	if (item.protocol === 'eportal_jsonp') {
		patch.portal_preset = 'generic';
		if (options.portal_preset === 'bistu') {
			Object.keys(builtin.options).filter(function(k) { return k.startsWith('jsonp_'); })
				.forEach(function(k) { patch[k] = builtin.options[k]; });
		}
	}
	if (options.account_prefix != null) patch.account_prefix_mode = 'custom';
	if (options.account_suffix != null) patch.account_suffix_mode = 'custom';
	return Object.assign(patch, options);
}

function download(item) {
	var copy = { version: 2, name: item.name, protocol: item.protocol, auth_url: item.auth_url };
	if (item.options && Object.keys(item.options).length) copy.options = item.options;
	var text = JSON.stringify(copy, null, 2) + '\n';
	if (new Blob([text]).size > 4096) text = JSON.stringify(copy);
	var url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
	var a = E('a', { href: url, download: item.name.replace(/[\\/:*?"<>|]/g, '-') + '.json' });
	a.click();
	setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
}

return baseclass.extend({
	render: function(fill, readonly) {
		var items = [], busy = false, bistu;
		var picker = E('select', { class: 'cbi-input-select', 'aria-label': '已导入的可用模板', change: show });
		var preview = E('div');
		var drafts = E('div');
		var notice = E('p', { role: 'status', 'aria-live': 'polite' });
		var apply = E('button', { type: 'button', class: 'btn cbi-button-apply', click: function() {
			if (busy || readonly || !current()) return;
			var patch = formPatch(current(), bistu);
			if (patch.portal_preset === 'bistu') patch.portal_preset = 'bistu_fields';
			fill(patch);
		} }, [ '使用此模板' ]);
		function deleteItem(item) {
			if (busy || readonly || !item || item.builtin || !window.confirm('删除模板「' + item.name + '」？')) return;
			return run(async function() {
				await checked(remove(item.id));
				await refresh();
				return '模板已删除。';
			});
		}
		var del = E('button', { type: 'button', class: 'btn cbi-button-remove', click: function() {
			return deleteItem(current());
		} }, [ '删除模板' ]);
		var share = E('button', { type: 'button', class: 'btn', click: function() {
			if (current()) download(current());
		} }, [ '导出分享文件' ]);
		var file = E('input', { type: 'file', accept: '.json,application/json', change: function() {
			var chosen = file.files[0];
			file.value = '';
			if (!chosen || readonly || busy) return;
			run(async function() {
				if (chosen.size > 4096) throw new Error('文件超过 4 KiB');
				var contents = await chosen.text();
				var reply = await checked(save(contents));
				await refresh(reply.id);
				return '模板已导入，点击「使用此模板」填入当前表单。';
			});
		} });
		function current() { return items.find(function(item) { return item.id === picker.value; }); }
		function show() {
			var item = current();
			preview.replaceChildren();
			if (item) {
				preview.appendChild(E('p', {}, [ document.createTextNode('认证协议　' + labels[item.protocol]) ]));
				preview.appendChild(E('p', {}, [ document.createTextNode('认证服务器　' + (item.auth_url || '自动发现')) ]));
				preview.appendChild(E('details', {}, [ E('summary', {}, [ '查看将填入的字段' ]),
					E('pre', { class: 'car-pre' }, [ document.createTextNode(JSON.stringify(formPatch(item, bistu), null, 2)) ]) ]));
			}
			del.disabled = busy || readonly || !item || !!item.builtin;
			share.disabled = busy || !item;
			apply.disabled = busy || readonly || !item;
			file.disabled = busy || readonly;
			picker.disabled = busy || !items.length;
		}
		function populate(id) {
			picker.replaceChildren();
			if (!items.length) picker.appendChild(E('option', { value: '' }, [ '暂无可用模板，请导入学校模板' ]));
			items.forEach(function(item) {
				picker.appendChild(E('option', { value: item.id }, [
					document.createTextNode(item.name + (item.builtin ? '（内置）' : '') + ' · ' + labels[item.protocol])
				]));
			});
			if (items.some(function(item) { return item.id === id; })) picker.value = id;
			show();
		}
		async function checked(request) {
			var reply = await request;
			if (reply.ok !== true) throw new Error(reply.error || '模板操作失败');
			return reply;
		}
		async function refresh(id) {
			var reply = await list();
			if (!Array.isArray(reply.templates)) throw new Error(reply.error || '无法读取模板库');
			items = reply.templates;
			bistu = items.find(function(item) { return item.id === 'builtin-bistu'; });
			drafts.replaceChildren();
			if ((reply.drafts || []).length) {
				drafts.appendChild(E('p', {}, [ '旧模板需要补全学校参数。下载后编辑，再更名导入或删除旧条目。' ]));
				reply.drafts.forEach(function(item) {
					drafts.appendChild(E('div', { class: 'car-toolbar' }, [ document.createTextNode(item.name),
						E('button', { type: 'button', class: 'btn', click: function() { download(item); } }, [ '下载待补全模板' ]),
						E('button', { type: 'button', class: 'btn', disabled: readonly, click: function() { return deleteItem(item); } }, [ '删除' ]) ]));
				});
			}
			populate(id || picker.value);
		}
		async function run(action) {
			busy = true;
			show();
			try { notice.textContent = await action() || ''; }
			catch (e) { notice.textContent = e.message; }
			finally { busy = false; show(); }
		}
		populate();
		run(function() { return refresh(); });
		return E('div', {}, [
			E('label', {}, [ '导入学校模板（JSON，最多 4 KiB）', file ]), notice,
			E('label', {}, [ '已导入的可用模板', picker ]), preview,
			E('div', { class: 'car-toolbar' }, [ apply, share, del ]), drafts,
			E('details', {}, [ E('summary', {}, [ '制作模板 · 下载样板' ]),
				E('p', {}, [ '下载通用 JSON，在 protocol 中声明协议，在 options 中填写该协议的参数。' ]),
				E('div', { class: 'car-toolbar' }, [
					E('a', { class: 'btn', href: L.resource('campus-auth-router/template.json'), download: 'campus-template.json' }, [ '下载通用样板' ]),
					E('a', { href: L.resource('campus-auth-router/template-guide.md'), download: '模板制作规范.md' }, [ '下载字段规范' ])
				]) ])
		]);
	}
});
