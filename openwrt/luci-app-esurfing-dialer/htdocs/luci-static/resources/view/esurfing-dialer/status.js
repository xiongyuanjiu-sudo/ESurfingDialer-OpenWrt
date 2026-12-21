'use strict';
'require view';
'require fs';
'require poll';
'require uci';
'require ui';

function fmtUptime(sinceMs) {
	if (!sinceMs || sinceMs <= 0) return '-';
	var sec = Math.max(0, Math.floor((Date.now() - sinceMs) / 1000));
	var h = Math.floor(sec / 3600);
	var m = Math.floor((sec % 3600) / 60);
	var s = sec % 60;
	if (h > 0) return h + 'h ' + String(m).padStart(2, '0') + 'm';
	if (m > 0) return m + 'm ' + String(s).padStart(2, '0') + 's';
	return s + 's';
}

function phaseBadge(phase, logged) {
	var color = '#64748b';
	var text = phase || '未知';
	if (phase === 'Online' || logged) { color = '#10b981'; text = '已在线 · 保活中'; }
	else if (phase === 'ExternalOnline') { color = '#0ea5e9'; text = '已联网 · 巡检中'; }
	else if (phase === 'Probing' || phase === 'Authenticating') { color = '#f59e0b'; text = '正在探测/认证'; }
	else if (phase === 'WaitingSms') { color = '#f59e0b'; text = '等待短信验证码'; }
	else if (phase === 'ErrorBackoff') { color = '#ef4444'; text = '失败退避重试'; }
	else if (phase === 'WaitingNetwork') { color = '#64748b'; text = '等待接口接入'; }
	else if (phase === 'Stopped') { color = '#64748b'; text = '已停止'; }
	return E('span', {
		'style': 'display:inline-block;padding:2px 8px;border-radius:99px;font-size:12px;font-weight:600;color:#fff;background:' + color
	}, text);
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('esurfing-dialer'),
			fs.exec('/sbin/logread', ['-e', 'esurfing-dialer']).catch(function() { return { stdout: '' }; })
		]).then(function(res) {
			var sections = uci.sections('esurfing-dialer', 'leg');
			var reads = sections.map(function(s) {
				var name = s['.name'];
				return fs.read('/tmp/run/esurfing-dialer-' + name + '.json')
					.then(function(raw) { return { name: name, cfg: s, st: JSON.parse(raw) }; })
					.catch(function() { return { name: name, cfg: s, st: null }; });
			});
			return Promise.all(reads).then(function(legs) {
				return { legs: legs, logs: (res[1] && res[1].stdout) ? res[1].stdout.split('\n').slice(-40).join('\n') : '' };
			});
		});
	},

	execAction: function(args, okMsg) {
		return fs.exec('/usr/bin/esurfing-dialer', args).then(function(res) {
			if (res.code === 0) {
				ui.addNotification(null, E('p', okMsg), 'info');
			} else {
				ui.addNotification(null, E('p', '操作失败：' + (res.stderr || res.stdout || ('exit ' + res.code))), 'error');
			}
		}).catch(function(e) {
			ui.addNotification(null, E('p', '执行失败：' + e.message), 'error');
		});
	},

	renderLegs: function(container, legs) {
		container.innerHTML = '';
		if (!legs.length) {
			container.appendChild(E('p', { 'class': 'cbi-section-descr' }, '尚未配置拨号腿，请前往「账号与线路」页面添加。'));
			return;
		}
		var self = this;
		legs.forEach(function(item) {
			var name = item.name;
			var st = item.st;
			var enabled = item.cfg.enabled === '1';
			var card = E('div', {
				'class': 'cbi-section',
				'style': 'border:1px solid #d1d5db;border-radius:10px;padding:14px 16px;margin-bottom:12px;'
			}, [
				E('div', { 'style': 'display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;' }, [
					E('div', {}, [
						E('strong', { 'style': 'font-size:15px;margin-right:10px;' }, name + ' (' + (item.cfg.iface || name) + ')'),
						enabled ? phaseBadge(st ? st.phase : 'Stopped', st && st.logged) : E('span', { 'style': 'color:#64748b;' }, '已禁用')
					]),
					E('div', { 'style': 'display:flex;gap:6px;flex-wrap:wrap;' }, [
						E('button', {
							'class': 'btn cbi-button cbi-button-apply',
							'click': function() { self.execAction(['reauth', '--leg', name], '已向 ' + name + ' 发送重认证信号 (SIGUSR1)'); }
						}, '重新认证'),
						E('button', {
							'class': 'btn cbi-button',
							'click': function() { self.execAction(['keep', '--leg', name], '已向 ' + name + ' 发送心跳信号 (SIGUSR2)'); }
						}, '发送 KEEP'),
						E('button', {
							'class': 'btn cbi-button cbi-button-negative',
							'click': function() { self.execAction(['stop', '--leg', name], '已向 ' + name + ' 发送下线信号 (SIGTERM)'); }
						}, '下线')
					])
				]),
				st ? E('div', { 'style': 'margin-top:10px;font-size:13px;line-height:1.7;color:#374151;' }, [
					E('div', {}, '状态：' + (st.message || '-')),
					E('div', {}, 'IPv4：' + (st.ipv4 || '-') + '  |  MAC：' + (st.mac || '-') + '  |  网关：' + (st.gateway_ip || '-')),
					E('div', {}, '算法：' + (st.algo || '-') + (st.dynamic_zsm ? ' (动态ZSM v2)' : '') +
						'  |  在线：' + fmtUptime(st.connected_since_ms) +
						'  |  保活：' + (st.keep_success_count || 0) + ' 次' +
						'  |  最近延迟：' + (st.last_keep_latency_ms ? (st.last_keep_latency_ms + 'ms') : '-'))
				]) : E('div', { 'style': 'margin-top:8px;color:#6b7280;font-size:13px;' }, enabled ? '暂未读取到状态文件（服务可能未启动）' : '该拨号腿未启用')
			]);
			container.appendChild(card);
		});
	},

	render: function(data) {
		var self = this;
		var legsBox = E('div', { 'id': 'esurfing-legs' });
		var logPre = E('pre', {
			'id': 'esurfing-logs',
			'style': 'background:#0f172a;color:#e2e8f0;padding:12px;border-radius:8px;max-height:320px;overflow:auto;font-size:12px;white-space:pre-wrap;'
		}, data.logs || '暂无日志');

		this.renderLegs(legsBox, data.legs);

		poll.add(function() {
			return self.load().then(function(next) {
				self.renderLegs(legsBox, next.legs);
				logPre.textContent = next.logs || '暂无日志';
			});
		}, 3);

		return E('div', {}, [
			E('h2', {}, 'ESurfingDialer 运行状态'),
			E('div', { 'class': 'cbi-map-descr' }, '多腿独立保活状态监控（每 3 秒自动刷新，日志保留自 syslog）。'),
			legsBox,
			E('div', { 'style': 'margin-top:16px;' }, [
				E('h3', {}, '最近日志（logread）'),
				logPre
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
