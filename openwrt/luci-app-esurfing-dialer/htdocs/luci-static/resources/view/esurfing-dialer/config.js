'use strict';
'require view';
'require form';
'require tools.widgets as widgets';

return view.extend({
	render: function() {
		var m, s, o;

		m = new form.Map('esurfing-dialer', 'ESurfingDialer 账号与线路',
			'支持天翼校园网多拨多腿（如 wan + mv1）独立认证与保活。保存并应用后仅身份/网卡变更的腿会重启，保活间隔等运行参数热更新。');

		s = m.section(form.TypedSection, 'leg', '拨号腿列表');
		s.addremove = true;
		s.anonymous = false;
		s.sortable = true;

		o = s.option(form.Flag, 'enabled', '启用');
		o.rmempty = false;

		o = s.option(widgets.DeviceSelect, 'iface', '绑定接口 / 网卡');
		o.rmempty = false;
		o.noaliases = false;
		o.description = '填写逻辑接口（如 wan）或物理/macvlan 设备名（如 eth0、mv1）。';

		o = s.option(form.Value, 'fwmark', '绑定 fwmark（可选）');
		o.placeholder = '例如 0x400';
		o.description = '多拨 mwan3 / 透明代理共存场景可选设置 SO_MARK（支持十进制或 0x 十六进制）。';

		o = s.option(form.Value, 'user', '天翼账号');
		o.rmempty = false;

		o = s.option(form.Value, 'password', '天翼密码');
		o.password = true;
		o.rmempty = false;

		o = s.option(form.Value, 'mac', '认证 MAC（可选）');
		o.placeholder = '留空自动读取接口 MAC';

		o = s.option(form.Value, 'sms_code', '预置短信码（可选）');
		o.placeholder = '留空按需通过 CLI 提交';

		o = s.option(form.Flag, 'portal_auto_login', '启用 H3C 网页 Portal 自动登录');
		o.rmempty = false;
		o.description = '⚠️ 仅适配五邑大学；其他学校请保持关闭，或自行抓包适配 src/portal.rs。';

		o = s.option(form.Value, 'portal_url', 'Portal 地址');
		o.placeholder = 'http://172.17.18.2:9092/portal/';
		o.depends('portal_auto_login', '1');

		o = s.option(form.Value, 'portal_user', 'Portal 账号（留空复用天翼账号）');
		o.depends('portal_auto_login', '1');

		o = s.option(form.Value, 'portal_password', 'Portal 密码（留空复用天翼密码）');
		o.password = true;
		o.depends('portal_auto_login', '1');

		o = s.option(form.Value, 'captive_url', '204 探测地址');
		o.default = 'http://connect.rom.miui.com/generate_204';
		o.placeholder = 'http://connect.rom.miui.com/generate_204';

		o = s.option(form.Flag, 'reauth_on_ip_change', 'IP 变更自动重连');
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Value, 'keep_interval', 'KEEP 保活间隔（秒）');
		o.datatype = 'or(eq(0),range(15,480))';
		o.default = '0';
		o.placeholder = '0 = 跟随服务端';
		o.description = '15–480 秒自定义；0 表示跟随服务端下发的 keep-retry。修改后热生效，无需重新认证。' +
			'注意：设置值大于服务端要求的间隔时，服务端可能判定超时并踢下线。';

		o = s.option(form.Flag, 'auto_renew_lease', '陈旧租约自动重取（自愈）');
		o.default = '1';
		o.rmempty = false;
		o.description = '默认开启：同一条腿连续 2 次探测到链路层不可达（网关 ARP 失效，疑似 DHCP 租约陈旧）时，自动对该腿 DHCP 接口执行一次 ifdown/ifup 重新获取租约；冷却 5–30 分钟递进，链路恢复后清零。热生效（SIGHUP），无需重启。';

		o = s.option(form.Value, 'public_ip_url', '公网出口 IP 查询地址（可选）');
		o.placeholder = '留空使用内置 HTTP 回显服务（ip.3322.net / ip.sb）';
		o.description = '状态页「公网出口 IP」每分钟通过该地址查询一次（绑定本腿接口/fwmark）。留空使用内置列表。';

		o = s.option(form.Flag, 'kick_probe', '启用 204 踢下线探测');
		o.default = '0';
		o.rmempty = false;
		o.description = '默认关闭（以 KEEP 心跳作为权威存活信号），避免部分校园网 204 瞬时跳转引发重登风暴。';

		o = s.option(form.Flag, 'persist_session', '跨重启保存会话（写入 Flash）');
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.Flag, 'debug', '调试日志');
		o.default = '0';
		o.rmempty = false;

		return m.render();
	}
});
