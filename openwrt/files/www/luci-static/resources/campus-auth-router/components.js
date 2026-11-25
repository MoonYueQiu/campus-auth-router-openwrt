'use strict';
'require baseclass';

/* LuCI 轻量公共组件：不引入第三方框架，保持低内存和离线可用。 */

return baseclass.extend({
	badge: function(text, kind) {
		return E('span', { 'class': 'car-badge car-badge-%s'.format(kind || 'muted') }, [ text ]);
	},
	card: function(title, body, extraClass) {
		return E('section', { 'class': 'car-card %s'.format(extraClass || '') }, [
			E('div', { 'class': 'car-card-title' }, [ title ]),
			E('div', { 'class': 'car-card-body' }, body || [])
		]);
	},
	alert: function(text, kind) {
		return E('div', { 'class': 'car-alert car-alert-%s'.format(kind || 'info'), 'role': 'status', 'aria-live': 'polite' }, [ text ]);
	},
	value: function(label, value, className) {
		return E('div', { 'class': 'car-stat %s'.format(className || '') }, [
			E('div', { 'class': 'car-stat-label' }, [ label ]),
			E('div', { 'class': 'car-stat-value' }, [ value == null || value === '' ? '—' : value ])
		]);
	},
	button: function(label, handler, kind) {
		return E('button', {
			'class': 'btn cbi-button car-action %s'.format(kind || ''),
			'type': 'button', 'click': handler
		}, [ label ]);
	}
});
