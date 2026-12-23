# First-login hint: tell the user to run esurfing-setup when no dialer leg is configured yet.
[ -t 0 ] && [ -t 1 ] || return 0 2>/dev/null || exit 0
[ -x /usr/sbin/esurfing-setup ] || return 0 2>/dev/null || exit 0
__es_user="$(uci -q get esurfing-dialer.wan.user 2>/dev/null)"
__es_en="$(uci -q get esurfing-dialer.wan.enabled 2>/dev/null)"
if [ -z "$__es_user" ] || [ "$__es_en" != "1" ]; then
	echo "[ESurfingDialer] 拨号器尚未配置：运行 esurfing-setup 打开首启向导（esurfing-setup --help 查看用法）。"
fi
unset __es_user __es_en
