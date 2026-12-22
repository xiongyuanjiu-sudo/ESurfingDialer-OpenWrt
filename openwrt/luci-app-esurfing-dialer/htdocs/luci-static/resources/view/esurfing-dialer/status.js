'use strict';
'require view';
'require fs';
'require poll';
'require uci';
'require ui';

var KEEP_MIN = 15, KEEP_MAX = 480;
var BIN = '/usr/bin/esurfing-dialer';
var INIT = '/etc/init.d/esurfing-dialer';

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

function phaseBadge(phase, logged, enabled) {
	var color = '#64748b';
	var text = phase || '未知';
	if (!enabled) { color = '#94a3b8'; text = '已停用'; }
	else if (phase === 'Online' || logged) { color = '#10b981'; text = '已在线 · 保活中'; }
	else if (phase === 'ExternalOnline') { color = '#0ea5e9'; text = '已联网 · 巡检中'; }
	else if (phase === 'Probing' || phase === 'Authenticating') { color = '#f59e0b'; text = '正在探测/认证'; }
	else if (phase === 'WaitingSms') { color = '#f59e0b'; text = '等待短信验证码'; }
	else if (phase === 'ErrorBackoff') { color = '#ef4444'; text = '失败退避重试'; }
	else if (phase === 'LinkUnreachable') { color = '#ef4444'; text = '接口不可达'; }
	else if (phase === 'WaitingNetwork') { color = '#64748b'; text = '等待接口接入'; }
	else if (phase === 'Stopped') { color = '#64748b'; text = '已停止'; }
	return { color: color, text: text };
}

function clampKeep(v) {
	v = parseInt(v, 10);
	if (isNaN(v)) return KEEP_MIN;
	return Math.min(KEEP_MAX, Math.max(KEEP_MIN, v));
}

function btn(label, cls, onclick) {
	return E('button', { 'class': 'btn cbi-button ' + (cls || ''), 'click': onclick }, label);
}

return view.extend({
	refs: {},
	dirty: {},

	load: function() {
		uci.unload('esurfing-dialer');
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
				return { legs: legs, logs: (res[1] && res[1].stdout) ? res[1].stdout : '' };
			});
		});
	},

	notify: function(msg, type) {
		ui.addNotification(null, E('p', msg), type || 'info');
	},

	run: function(bin, args, okMsg) {
		var self = this;
		return fs.exec(bin, args).then(function(res) {
			if (res.code === 0) {
				self.notify(okMsg + (res.stdout && /^ok:/.test(res.stdout.trim()) ? '（' + res.stdout.trim() + '）' : ''));
			} else {
				self.notify('操作失败：' + (res.stderr || res.stdout || ('exit ' + res.code)), 'error');
			}
			return res;
		}).catch(function(e) {
			self.notify('执行失败：' + e.message, 'error');
		});
	},

	execAction: function(args, okMsg) { return this.run(BIN, args, okMsg); },

	refresh: function() {
		var self = this;
		return self.load().then(function(next) { self.apply(next); });
	},

	// ---- per-leg card -------------------------------------------------
	buildCard: function(item) {
		var self = this;
		var name = item.name;
		var r = { name: name };

		r.title = E('strong', { 'style': 'font-size:15px;margin-right:10px;' });
		r.badge = E('span', { 'style': 'display:inline-block;padding:2px 8px;border-radius:99px;font-size:12px;font-weight:600;color:#fff;' });
		r.info1 = E('div');
		r.info2 = E('div');
		r.info2pub = E('div');
		r.info3 = E('div');
		r.toggleBtn = btn('', '', function() {
			var cur = r.enabled ? '0' : '1';
			if (cur === '0' && !confirm('停用 ' + name + ' 将让该腿下线并停止认证，确认？')) return;
			self.execAction(['set', '--leg', name, 'enabled', cur], name + (cur === '1' ? ' 已启用' : ' 已停用')).then(function() {
				window.setTimeout(function() { self.refresh(); }, 1500);
			});
		});

		// KEEP interval control
		r.keepAuto = E('input', { 'type': 'checkbox', 'id': 'keepauto-' + name });
		r.keepNum = E('input', { 'type': 'number', 'min': KEEP_MIN, 'max': KEEP_MAX, 'step': 1, 'style': 'width:80px;' });
		r.keepRange = E('input', { 'type': 'range', 'min': KEEP_MIN, 'max': KEEP_MAX, 'step': 5, 'style': 'width:220px;vertical-align:middle;' });
		r.keepHint = E('div', { 'style': 'font-size:12px;color:#6b7280;margin-top:4px;' });
		var markDirty = function() { self.dirty[name] = true; self.syncKeepControls(r); };
		r.keepAuto.addEventListener('change', markDirty);
		r.keepNum.addEventListener('input', function() { r.keepRange.value = clampKeep(r.keepNum.value); markDirty(); });
		r.keepRange.addEventListener('input', function() { r.keepNum.value = r.keepRange.value; markDirty(); });
		r.keepApply = btn('应用保活间隔', 'cbi-button-apply', function() {
			var val = r.keepAuto.checked ? 'auto' : String(clampKeep(r.keepNum.value));
			self.execAction(['set', '--leg', name, 'keep_interval', val],
				name + ' 保活间隔已设为 ' + (val === 'auto' ? '跟随服务端' : val + 's') + '（热生效，无需重新认证）').then(function() {
				self.dirty[name] = false;
				window.setTimeout(function() { self.refresh(); }, 800);
			});
		});

		// SMS row (only shown when the leg is waiting for an SMS code)
		r.smsInput = E('input', { 'type': 'text', 'placeholder': '短信验证码', 'style': 'width:120px;' });
		r.smsRow = E('div', { 'style': 'margin-top:8px;display:none;' }, [
			E('span', { 'style': 'color:#b45309;margin-right:8px;' }, '该腿正在等待短信验证码：'),
			r.smsInput,
			btn('提交', 'cbi-button-apply', function() {
				var code = (r.smsInput.value || '').trim();
				if (!code) { self.notify('请输入验证码', 'error'); return; }
				self.execAction(['sms', '--leg', name, code], '已提交验证码到 ' + name).then(function() { r.smsInput.value = ''; });
			})
		]);

		r.node = E('div', {
			'class': 'cbi-section',
			'style': 'border:1px solid #d1d5db;border-radius:10px;padding:14px 16px;margin-bottom:12px;'
		}, [
			E('div', { 'style': 'display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;' }, [
				E('div', {}, [r.title, r.badge]),
				E('div', { 'style': 'display:flex;gap:6px;flex-wrap:wrap;' }, [
					btn('重新认证', 'cbi-button-apply', function() { self.execAction(['reauth', '--leg', name], '已向 ' + name + ' 发送重认证信号 (SIGUSR1)'); }),
					btn('发送 KEEP', '', function() { self.execAction(['keep', '--leg', name], '已向 ' + name + ' 发送心跳信号 (SIGUSR2)'); }),
					btn('更换 IP', 'cbi-button-apply', function() {
						if (!confirm('将释放 ' + name + ' 的 DHCP 租约并重新获取 IP（约 5–15 秒），该腿会短暂断网并自动重新认证；期间另一条腿继续承载流量。确认？')) return;
						self.execAction(['change-ip', '--leg', name], name + ' 更换 IP').then(function(res) {
							window.setTimeout(function() { self.refresh(); }, 3000);
						});
					}),
					btn('下线并重连', 'cbi-button-negative', function() {
						if (!confirm(name + ' 将发送 TERM 下线并由 procd 自动重新拉起认证（每小时最多自动拉起 5 次），确认？')) return;
						self.execAction(['stop', '--leg', name], '已向 ' + name + ' 发送下线信号 (SIGTERM)，procd 将自动重连');
					}),
					r.toggleBtn
				])
			]),
			E('div', { 'style': 'margin-top:10px;font-size:13px;line-height:1.7;color:#374151;' }, [r.info1, r.info2, r.info2pub, r.info3]),
			E('div', { 'style': 'margin-top:10px;padding-top:10px;border-top:1px dashed #d1d5db;' }, [
				E('div', { 'style': 'font-weight:600;font-size:13px;margin-bottom:6px;' }, 'KEEP 保活间隔（' + KEEP_MIN + '–' + KEEP_MAX + ' 秒）'),
				E('div', { 'style': 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;' }, [
					E('label', { 'for': 'keepauto-' + name, 'style': 'display:flex;align-items:center;gap:4px;' }, [r.keepAuto, '跟随服务端']),
					r.keepRange, r.keepNum, E('span', {}, '秒'), r.keepApply
				]),
				r.keepHint
			]),
			r.smsRow
		]);
		return r;
	},

	syncKeepControls: function(r) {
		var auto = r.keepAuto.checked;
		r.keepNum.disabled = auto;
		r.keepRange.disabled = auto;
	},

	updateCard: function(r, item) {
		var st = item.st;
		var cfg = item.cfg;
		var name = item.name;
		r.enabled = cfg.enabled === '1';

		r.title.textContent = name + ' (' + (cfg.iface || name) + (cfg.fwmark ? ' · fwmark ' + cfg.fwmark : '') + ')';
		var b = phaseBadge(st ? st.phase : 'Stopped', st && st.logged, r.enabled);
		r.badge.textContent = b.text;
		r.badge.style.background = b.color;
		r.toggleBtn.textContent = r.enabled ? '停用' : '启用';
		r.toggleBtn.className = 'btn cbi-button ' + (r.enabled ? '' : 'cbi-button-positive');

		if (st) {
			r.info1.textContent = '状态：' + (st.message || '-') + (st.retry_count ? '  |  重试 ' + st.retry_count + ' 次' : '');
			r.info2.textContent = '接口地址：' + (st.ipv4 || '-') + '  |  MAC：' + (st.mac || '-') + '  |  网关：' + (st.gateway_ip || '-');
			r.info2pub.textContent = '公网出口 IP：' + (st.public_ip || '（等待查询…）') +
				(st.public_ip_at_ms ? '  (更新于 ' + new Date(st.public_ip_at_ms).toLocaleTimeString() + ')' : '') +
				(st.auto_renew_count ? '  |  自动重取租约：' + st.auto_renew_count + ' 次' : '');
			r.info3.textContent = '算法：' + (st.algo || '-') + (st.dynamic_zsm ? ' (动态ZSM v2)' : '') +
				'  |  在线：' + fmtUptime(st.connected_since_ms) +
				'  |  保活：' + (st.keep_success_count || 0) + ' 次' +
				'  |  最近延迟：' + (st.last_keep_latency_ms ? (st.last_keep_latency_ms + 'ms') : '-') +
				(st.logged && st.next_keep_remaining_sec ? '  |  下次 KEEP：' + st.next_keep_remaining_sec + 's' : '');
		} else {
			r.info1.textContent = r.enabled ? '暂未读取到状态文件（服务可能未启动）' : '该拨号腿未启用';
			r.info2.textContent = '';
			r.info2pub.textContent = '';
			r.info3.textContent = '';
		}

		// keep-interval controls: don't overwrite while the user is editing
		var conf = parseInt(cfg.keep_interval, 10) || 0;
		if (!this.dirty[name]) {
			r.keepAuto.checked = conf === 0;
			var v = conf === 0 ? ((st && st.server_keep_sec) || KEEP_MIN) : clampKeep(conf);
			r.keepNum.value = v;
			r.keepRange.value = v;
		}
		this.syncKeepControls(r);

		var server = st ? (st.server_keep_sec || 0) : 0;
		var eff = st ? (st.keep_interval_sec || 0) : 0;
		var hint = '当前生效 ' + (eff ? eff + 's' : '-') + (st && st.keep_custom ? '（自定义）' : '（跟随服务端）') +
			(server ? '  |  服务端要求 ' + server + 's' : '');
		var pendingCustom = !r.keepAuto.checked ? clampKeep(r.keepNum.value) : 0;
		if (pendingCustom && server && pendingCustom > server) {
			hint += '  ⚠ 超过服务端要求，服务端可能判定超时并踢下线；若出现重登请调小或勾选「跟随服务端」。';
			r.keepHint.style.color = '#b45309';
		} else {
			r.keepHint.style.color = '#6b7280';
		}
		r.keepHint.textContent = hint;

		r.smsRow.style.display = (st && st.pending_sms) ? '' : 'none';
	},

	apply: function(data) {
		var self = this;
		var container = this.legsBox;
		var names = data.legs.map(function(l) { return l.name; }).join(',');
		if (names !== this.legNames) {
			this.legNames = names;
			this.refs = {};
			container.innerHTML = '';
			if (!data.legs.length) {
				container.appendChild(E('p', { 'class': 'cbi-section-descr' }, '尚未配置拨号腿，请前往「账号与线路」页面添加。'));
			}
			data.legs.forEach(function(item) {
				var r = self.buildCard(item);
				self.refs[item.name] = r;
				container.appendChild(r.node);
			});
		}
		data.legs.forEach(function(item) { self.updateCard(self.refs[item.name], item); });
		this.allLogs = data.logs || '';
		this.renderLogs();
	},

	renderLogs: function() {
		var lines = (this.allLogs || '').split('\n').filter(function(l) { return l.length; });
		var onlyWarn = this.warnOnly && this.warnOnly.checked;
		var legSel = this.legFilter ? this.legFilter.value : '';
		if (onlyWarn) lines = lines.filter(function(l) { return /\[(WARN|ERROR)\]/.test(l); });
		if (legSel) lines = lines.filter(function(l) { return l.indexOf('esurfing-dialer:' + legSel + ']') >= 0; });
		var shown = lines.slice(-60).join('\n');
		if (!this.logPaused || !this.logPaused.checked) {
			this.logPre.textContent = shown || '暂无日志';
		}
	},

	diagnostics: function() {
		var self = this;
		return Promise.all(Object.keys(this.refs).map(function(n) {
			return fs.read('/tmp/run/esurfing-dialer-' + n + '.json').then(function(t) { return '## ' + n + '\n' + t; }).catch(function() { return '## ' + n + '\n(no status)'; });
		})).then(function(parts) {
			return parts.join('\n') + '\n## logread (last 60)\n' + (self.allLogs || '').split('\n').slice(-60).join('\n');
		});
	},

	render: function(data) {
		var self = this;
		this.legsBox = E('div', { 'id': 'esurfing-legs' });
		this.legNames = null;
		this.logPre = E('pre', {
			'id': 'esurfing-logs',
			'style': 'background:#0f172a;color:#e2e8f0;padding:12px;border-radius:8px;max-height:360px;overflow:auto;font-size:12px;white-space:pre-wrap;'
		}, '加载中…');

		this.warnOnly = E('input', { 'type': 'checkbox', 'change': function() { self.renderLogs(); } });
		this.logPaused = E('input', { 'type': 'checkbox' });
		this.legFilter = E('select', { 'change': function() { self.renderLogs(); } }, [E('option', { 'value': '' }, '全部腿')].concat(
			data.legs.map(function(l) { return E('option', { 'value': l.name }, l.name); })));

		this.apply(data);

		poll.add(function() { return self.refresh(); }, 3);

		var globalBar = E('div', { 'style': 'display:flex;gap:6px;flex-wrap:wrap;margin:8px 0 14px;' }, [
			btn('全部重新认证', 'cbi-button-apply', function() {
				Object.keys(self.refs).forEach(function(n) { fs.exec(BIN, ['reauth', '--leg', n]); });
				self.notify('已向所有腿发送重认证信号');
			}),
			btn('全部发送 KEEP', '', function() {
				Object.keys(self.refs).forEach(function(n) { fs.exec(BIN, ['keep', '--leg', n]); });
				self.notify('已向所有腿发送心跳信号');
			}),
			btn('重载配置', '', function() {
				self.run(INIT, ['reload'], '已重载配置（仅身份/网卡变更的腿会重启，其余热更新）').then(function() {
					window.setTimeout(function() { self.refresh(); }, 1500);
				});
			}),
			btn('重启全部服务', 'cbi-button-negative', function() {
				if (!confirm('将重启所有腿并重新认证，期间对应线路会短暂断网。确认？')) return;
				self.run(INIT, ['restart'], '已重启 esurfing-dialer 服务').then(function() {
					window.setTimeout(function() { self.refresh(); }, 3000);
				});
			}),
			btn('复制诊断信息', '', function() {
				self.diagnostics().then(function(text) {
					if (navigator.clipboard && navigator.clipboard.writeText) {
						navigator.clipboard.writeText(text).then(function() { self.notify('诊断信息（状态 JSON + 最近日志，不含密码）已复制'); });
					} else {
						var ta = E('textarea', { 'style': 'position:fixed;left:-9999px;' }, text);
						document.body.appendChild(ta);
						ta.select();
						document.execCommand('copy');
						document.body.removeChild(ta);
						self.notify('诊断信息已复制');
					}
				});
			})
		]);

		return E('div', {}, [
			E('h2', {}, 'ESurfingDialer 运行状态'),
			E('div', { 'class': 'cbi-map-descr' }, '天翼校园网多腿独立认证与保活（每 3 秒自动刷新；日志来自 syslog）。保活间隔修改后热生效，不会触发重新认证。'),
			globalBar,
			this.legsBox,
			E('div', { 'style': 'margin-top:16px;' }, [
				E('h3', {}, '最近日志（logread）'),
				E('div', { 'style': 'display:flex;gap:14px;align-items:center;flex-wrap:wrap;margin-bottom:6px;font-size:13px;' }, [
					E('label', {}, [this.warnOnly, ' 仅警告/错误']),
					E('label', {}, [this.logPaused, ' 暂停刷新日志']),
					this.legFilter
				]),
				this.logPre
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
