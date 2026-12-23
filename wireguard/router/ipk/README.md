# wg-agent ipk（路由器侧）

把路由器侧 wg-agent 相关文件整理成可 `opkg install` 的 `.ipk`，不依赖 OpenWrt SDK（纯 `tar` 打包，`debian-binary` = `2.0`，Architecture `all`）。

## 目录

```
ipk/
├── build_ipk.sh                     # 打包脚本：bash build_ipk.sh <version> [out_dir]
└── wg-agent/
    ├── control/
    │   ├── control.in               # 包元数据（@VERSION@ 由脚本替换）
    │   ├── conffiles                # /etc/config/wg-agent
    │   ├── postinst                 # chmod、幂等追加 cron 行、fw4 check 后 reload 防火墙
    │   └── prerm                    # 只删自己那行 cron，保留 /etc/crontabs/root 其它条目
    └── files/                       # 原样打进 data.tar.gz（路径即路由器绝对路径）
        ├── usr/sbin/wg-agent
        ├── etc/hotplug.d/iface/99-wg-agent
        ├── etc/config/wg-agent              # host / user 可覆盖（默认 wg.example.com / wgsync）
        ├── usr/share/nftables.d/chain-post/mangle_postrouting/30-wg0-mss.nft
        └── lib/upgrade/keep.d/wg-agent      # 列出 MSS 规则，sysupgrade 保留
```

## 构建

```sh
cd wireguard/router/ipk
bash build_ipk.sh 1.0.0 dist
# 产物 dist/wg-agent_1.0.0-1_all.ipk
```

## 路由器上安装 / 升级 / 卸载

```sh
opkg install /tmp/wg-agent_1.0.0-1_all.ipk
opkg info wg-agent && cat /etc/crontabs/root
logread -e wg-agent
opkg remove wg-agent     # 删除文件与 cron 行
```

- 安装/升级会重新 `fw4 check && /etc/init.d/firewall reload`，规则即生效；`fw4 check` 失败时跳过 reload，不动现有防火墙。
- `postinst` 用 `grep -qF` 保证 cron 行只出现一次；`prerm` 只删除 `*/1 * * * * /usr/sbin/wg-agent >/dev/null 2>&1`。
- 包不包含 `/etc/wireguard/dist/`（SSH 私钥、known_hosts、applied_synth），也不包含借用者密钥，需按主 README 单独准备
  （`id_dropbear`、`home/.ssh/known_hosts`）。
- 依赖：`wireguard-tools, dropbear, jsonfilter, ubus, uci, busybox, firewall4`（opkg 会检查；OpenWrt 23.05 / ImmortalWrt 24.10 默认已装）。

## 配置

```sh
uci set wg-agent.main.host='wg.example.com'   # 控制面服务器（你的域名）
uci set wg-agent.main.user='wgsync'           # 受限 SSH 账号
uci commit wg-agent
```

不配置时默认 `wg.example.com` / `wgsync`。

## MSS 规则

`files/usr/share/nftables.d/chain-post/mangle_postrouting/30-wg0-mss.nft` 会被 fw4 自动 include 到 `mangle_postrouting` 链末尾
（位于 wan zone `mtu_fix` 之后），把 `iifname wg0` 转发的 IPv4 TCP SYN MSS 钳到 1380（隧道 MTU 1420 − 40），
修复「小请求正常、大响应卡死」的 PMTU 黑洞。验证：`nft list chain inet fw4 mangle_postrouting`。
