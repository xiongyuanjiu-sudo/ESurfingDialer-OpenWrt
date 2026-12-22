# 多拨多腿路由环境配置指南（OpenWrt / ImmortalWrt）

本文说明如何在一台 OpenWrt / ImmortalWrt 路由器上把 **macvlan 多拨 + mwan3 分流 + `esurfing-dialer` 多腿认证** 搭起来。`esurfing-dialer` 只负责「认证与保活」，**不会自动创建接口、配置路由或防火墙**，下面这些前置配置需要你按自己的网络环境手动完成（或在 LuCI 里配置）。

> ⚠️ **该校验/登录适配范围**：CCTP 认证（天翼客户端协议）是按通用抓包实现的；**可选的 H3C 网页 Portal 自动登录（`portal_auto_login`）仅适配五邑大学**（Portal 地址 `http://172.17.18.2:9092/portal/`）。其他学校如无独立 H3C Portal，或 Portal 流程不同：
>
> - 请保持 `portal_auto_login '0'`（默认就是 `0`），并且一般也不需要填 `portal_*`；
> - 如果必须走 Portal，请先抓包确认流程后自行修改 `src/portal.rs` 适配，或关闭自动登录改用手动网页登录。
>
> 不要照抄示例里的 `portal_url` / `portal_auto_login '1'`。

示例配置都在 [`examples/`](examples/) 下，里面**全部是占位符**（`YOUR_ACCOUNT`、`AA:BB:CC:DD:EE:01` 等），请自行替换。

---

## 1. 整体结构

```
             校园网（DHCP，网关 100.2.0.1，具体网段以你学校为准）
                        │
                     eth1（物理口，MAC 1）── 逻辑接口 wan（第一条腿，fwmark 0x100）
                        │
                     mv1（macvlan on eth1，MAC 2）── 逻辑接口 mv1（第二条腿，fwmark 0x200）
                        │
                      br-lan 192.168.1.1/24（你的电脑/手机，经 NAT 伪装后由 mwan3 分流到两条腿）
```

- 每条腿 = 一个独立的「网卡 + DHCP 地址 + 认证会话」，自己拿 IP、自己认证、自己保活。
- `mwan3` 只做分流：新连接按权重（1:1）随机落到某条腿，并由连接跟踪固定在同一条腿上。
- 防火墙 wan 区必须包含**所有**腿的接口，并开启 `masq`（否则内网设备出不去/回不来）。

## 2. 网络接口（`/etc/config/network`）

要点：

- 第一条腿用物理口 `eth1`（或你机器上的 `wan` 口），`proto 'dhcp'`。
- 第二条腿是在同一物理口上建的 **macvlan**，必须换一个**不同的 MAC**，否则和第一条腿冲突；
- 每条腿的 DHCP 接口设置不同 metric（如 `20`/`30`）只影响主表兜底路由，真正分流靠 mwan3；
- `delegate '0'`、`peerdns '0'` 避免第二条腿干扰 IPv6/上游 DNS。

```uci
# 第一条腿：物理口直拨
config interface 'wan'
	option device 'eth1'
	option proto 'dhcp'

# 第二条腿的 macvlan 设备（挂在 eth1 上，MAC 必须唯一）
config device 'mv1_dev'
	option name 'mv1'
	option type 'macvlan'
	option ifname 'eth1'
	option macaddr 'AA:BB:CC:DD:EE:02'

config interface 'mv1'
	option device 'mv1'
	option proto 'dhcp'
	option metric '20'
	option delegate '0'
	option peerdns '0'
	option auto '1'
```

改完执行 `/etc/config/network` 保存后 `/etc/init.d/network reload`（或 LuCI 保存并应用），确认：

```sh
ip -4 addr show dev eth1    # 应看到第一条腿的 100.2.x.x
ip -4 addr show dev mv1     # 应看到第二条腿的 100.2.x.x
ubus call network.interface.wan status | grep -E '"up"|"address"'
ubus call network.interface.mv1 status | grep -E '"up"|"address"'
```

## 3. mwan3（`/etc/config/mwan3`）

要点：

- 两条腿各建一个 `config interface`，在 `track_ip` 里填你可以 ping 通的外部地址；
- 两个 `member` 权重各 1，放进一个 `policy`（`balanced`），`last_resort 'default'`；
- 一条 `default_rule` 让所有流量走该策略。
- `mmx_mask` 保持默认 `0x3F00`，下面讲 fwmark 时会用到它。

```uci
config globals 'globals'
	option mmx_mask '0x3F00'

config interface 'wan'
	option enabled '1'
	list track_ip '223.5.5.5'
	list track_ip '119.29.29.29'
	option reliability '1'
	option count '1'
	option timeout '4'
	option interval '10'
	option failure_interval '5'
	option recovery_interval '5'
	option down '3'
	option up '3'

config interface 'mv1'
	option enabled '1'
	list track_ip '223.5.5.5'
	list track_ip '119.29.29.29'
	option reliability '1'
	option count '1'
	option timeout '4'
	option interval '10'
	option failure_interval '5'
	option recovery_interval '5'
	option down '3'
	option up '3'

config member 'wan_m1_w1'
	option interface 'wan'
	option metric '1'
	option weight '1'

config member 'mv1_m1_w1'
	option interface 'mv1'
	option metric '1'
	option weight '1'

config policy 'balanced'
	option last_resort 'default'
	list use_member 'wan_m1_w1'
	list use_member 'mv1_m1_w1'

config rule 'default_rule'
	option proto 'all'
	option sticky '0'
	option use_policy 'balanced'
```

安装并配置后 `mwan3 restart`，确认：

```sh
mwan3 status | sed -n '1,8p'     # 两条腿都应为 online
ip rule show                      # 应出现 1001/1002、2001/2002、3001/3002 等规则
ip route show table 1             # 第一条腿专用路由表
ip route show table 2             # 第二条腿专用路由表
```

> mwan3 会根据接口的启用顺序给每条腿分配编号：第 1 条腿标记 `0x100` → 路由表 `1`，第 2 条腿标记 `0x200` → 路由表 `2`。**下文拨号器的 `fwmark` 必须与这里一致**。

## 4. 防火墙（`/etc/config/firewall`）

要点：

- 把 `wan`、`mv1`（以及可能存在的 `wan6`）都加进 `wan` 区；
- `masq '1'` 开启 NAT 伪装（内网设备源地址会被替换为该腿地址，上游看不到内网设备）；
- `forwarding` 允许 `lan → wan`；
- `fullcone '1'` 可选：对游戏/P2P 更友好，但会增加端口暴露面；不需要可保持默认关闭。

```uci
config defaults
	option input 'REJECT'
	option output 'ACCEPT'
	option forward 'REJECT'
	# 可选：全锥形 NAT（不需要可删）
	option fullcone '1'

config zone
	option name 'wan'
	list network 'wan'
	list network 'wan6'
	list network 'mv1'
	option input 'REJECT'
	option output 'ACCEPT'
	option forward 'REJECT'
	option masq '1'
	option mtu_fix '1'

config forwarding
	option src 'lan'
	option dest 'wan'
```

改完 `/etc/init.d/firewall reload`。

## 5. 拨号器配置（`/etc/config/esurfing-dialer`）

要点：

- **每条腿一个 `config leg`**，`iface` 填该腿绑定的**设备名或逻辑接口名**（`eth1` / `mv1`，也可直接填 `wan`）；
- `fwmark` 填该腿在 mwan3 里的标记（第 1 条腿 `0x100`，第 2 条腿 `0x200`）——这样拨号器发出的认证/保活包会被 mwan3 路由到对应的腿，不会从另一条腿出去；
- `keep_interval` 请保持 `0`（跟随服务端下发的 `keep-retry`）。设置得比服务端要求更大的值可能导致被踢下线；
- `portal_auto_login` 默认 `0`；**仅五邑大学**可设为 `1` 并填 `portal_url` / `portal_user` / `portal_password`（见文首警告）；
- `mac` 可选：填了就用它作为认证 MAC，留空自动读取接口 MAC。

```uci
config leg 'wan'
	option enabled '1'
	option iface 'eth1'
	option fwmark '0x100'
	option user 'YOUR_ACCOUNT'
	option password 'YOUR_PASSWORD'
	option mac 'AA:BB:CC:DD:EE:01'
	option portal_auto_login '0'        # 仅五邑大学可设 1 并填下方 portal_*
	option portal_url 'http://172.17.18.2:9092/portal/'
	option portal_user 'YOUR_PORTAL_USER'
	option portal_password 'YOUR_PORTAL_PASSWORD'
	option captive_url 'http://connect.rom.miui.com/generate_204'
	option reauth_on_ip_change '1'
	option kick_probe '0'
	option keep_interval '0'
	option auto_renew_lease '1'
	option debug '0'

config leg 'mv1'
	option enabled '1'
	option iface 'mv1'
	option fwmark '0x200'
	option user 'YOUR_ACCOUNT'
	option password 'YOUR_PASSWORD'
	option mac 'AA:BB:CC:DD:EE:02'
	option portal_auto_login '0'
	option portal_url 'http://172.17.18.2:9092/portal/'
	option portal_user 'YOUR_PORTAL_USER'
	option portal_password 'YOUR_PORTAL_PASSWORD'
	option captive_url 'http://connect.rom.miui.com/generate_204'
	option reauth_on_ip_change '1'
	option kick_probe '0'
	option keep_interval '0'
	option auto_renew_lease '1'
	option debug '0'
```

> `fwmark` 与 mwan3 编号的对应关系务必核对：`ip rule show` 里 `fwmark 0x100/0x3f00 lookup 1` 和 `fwmark 0x200/0x3f00 lookup 2` 存在时，上面配置才成立。如果你调整了 mwan3 接口顺序导致标号变化，请同步改 `fwmark`。

配置完成后：

```sh
chmod 600 /etc/config/esurfing-dialer    # 含明文账号密码，务必收紧权限
/etc/init.d/esurfing-dialer enable
/etc/init.d/esurfing-dialer restart
```

## 6. 验证步骤

```sh
# 1) 版本与进程
esurfing-dialer version
ps w | grep esurfing-dialer | grep -v grep

# 2) 两条腿各自的状态（phase 应为 Online）
esurfing-dialer status --leg wan
esurfing-dialer status --leg mv1

# 3) mwan3 两腿 online
mwan3 status | sed -n '1,8p'

# 4) 两腿分别做 204 探测（都应为 HTTP=204）
mwan3 use wan curl -sS -o /dev/null -w 'wan HTTP=%{http_code} %{time_total}s\n' --max-time 8 http://connect.rom.miui.com/generate_204
mwan3 use mv1 curl -sS -o /dev/null -w 'mv1 HTTP=%{http_code} %{time_total}s\n' --max-time 8 http://connect.rom.miui.com/generate_204

# 5) 两腿公网出口 IP（应不同，且与 status 的 public_ip 一致）
esurfing-dialer public-ip --leg wan
esurfing-dialer public-ip --leg mv1

# 6) 日志排障
logread -e esurfing-dialer
```

## 7. 注意事项与已知问题

- **一次只上一条腿，跑稳再加第二条**。实测 3 条及以上会话可能互相顶掉（某条腿出现周期性重认证 / 掉线），先按 2 条运行。
- **只重启守护进程后偶发「陈旧 DHCP 租约」**：接口还有旧 IP，但网关 ARP 已失效，表现为 `LinkUnreachable`。v1.0.7+ 守护进程会自动 `ifdown` + `ifup` 该腿的 DHCP 逻辑接口自愈（`auto_renew_lease '1'`）；也可手动 `esurfing-dialer change-ip --leg <腿>`。
- **`fwmark` 必须和 mwan3 对应**，否则拨号器流量走错腿会导致认证成功但分流错乱。
- **`keep_interval` 用默认 `0`（跟随服务端）**，不要照抄别人的自定义值。
- **Portal 地址 / 流程因学校而异**：本仓库的独立 H3C Portal 自动登录**只适配五邑大学**；其他学校请关闭 `portal_auto_login` 或自行抓包适配 `src/portal.rs`。
- **不要把带有密码的 `/etc/config/esurfing-dialer`、抓包或诊断信息外传**；分享配置时用占位符。
- 遵守所在学校的网络管理规定，仅用于个人合法校园网接入。
