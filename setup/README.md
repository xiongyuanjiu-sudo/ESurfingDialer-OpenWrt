# 首启向导（esurfing-setup）

给刷好官方 ImmortalWrt / OpenWrt 的路由器用的一步式交互向导：首次 SSH 登录后跑 `esurfing-setup`，
回答几个问题就把拨号器、双腿多拨与（可选）WireGuard 借网的 UCI 全部生成好。

- 纯 POSIX shell 脚本（`setup/files/usr/sbin/esurfing-setup`，约 650 行），只依赖 OpenWrt 自带 `uci` + `busybox`。
- 不包含任何账号、密码、密钥、真实域名：所有输入都在路由器本地写入 `/etc/config/*`（600）。
- 幂等、可回滚：写入前把现有 `/etc/config/{network,firewall,mwan3,esurfing-dialer,wg-agent}`
  备份到 `/root/esurfing-setup-backup-<时间>/`（700，**含明文凭据，勿外传**）；
  `--dry-run` 只写 `/tmp/esurfing-setup-preview/` 供检查，不改系统、不重启服务。

## 做什么

1. **拨号腿**（必选）：1 条或 2 条（`wan` / `mv1`），每条填天翼账号、密码；可选 H3C 网页 Portal 自动登录
   （⚠️ **仅五邑大学适配**，其他学校保持关闭），写入 `/etc/config/esurfing-dialer`（600）。
2. **双腿时**自动补齐：`network.mv1_dev`（macvlan，随机本地管理 MAC）+ `network.mv1`、`mwan3`
   的 `wan/mv1` 接口 + `wan_m1_w1`/`mv1_m1_w1` + `balanced` 策略 + `default_rule`、防火墙 `wan` 区加入 `wan`/`mv1` 并开启 `masq`/`mtu_fix`。
   已存在的段一律保留（不覆盖你已有的 `mv1_dev` MAC 或 `mv1` 设置）。
3. **可选 WireGuard 借网**：
   - `network.wg0`（`wg genkey` 生成服务器私钥，已存在则沿用；UDP 51820、`10.66.0.1/24`、MTU 1420）；
   - 防火墙 `vpn` 区（`wg0` accept/reject）+ `vpn→wan` 转发 + `Allow-WireGuard` 规则（可填来源网段 CIDR，留空 = 任意）；
   - `wg-agent` 的 `host` / `user`（若已安装 wg-agent ipk 或已有 `/etc/config/wg-agent`）；
   - 若 `wg-agent` 的 `/etc/wireguard/dist/id_dropbear` 不存在，可用 `dropbearkey`/`ssh-keygen` 生成；
   - 可粘贴服务器的 `ssh_host_ed25519_key.pub` 内容，自动写入 `home/.ssh/known_hosts`（600）。
   - 最后打印：服务器公钥、要加入服务器 `authorized_keys` 的一行、`wg-admin init` 示例命令。

`profile.d/99-esurfing-setup.sh` 会在拨号腿未配置时于交互式 SSH 登录给出一次提示；配置完成后自动静默。

## 安装（`setup` ipk）

```sh
cd setup && bash build_ipk.sh 1.0.0 dist    # → dist/esurfing-setup_1.0.0-1_all.ipk
opkg install esurfing-setup_1.0.0-1_all.ipk
esurfing-setup --help
```

已构建的包可在 CI 产物中下载（`esurfing-setup_1.0.0-1_all.ipk`）。

## 使用

```sh
esurfing-setup --dry-run    # 先演练，看 /tmp/esurfing-setup-preview/ 里的结果
esurfing-setup              # 正式写入并重载服务
```

`--dry-run` 的预览文件权限 600、目录 700，看完可 `rm -rf /tmp/esurfing-setup-preview`。

向导不会删除你原有 `/etc/config/esurfing-dialer` 里其它腿或自定义选项，只设置它询问的字段；
`network`/`firewall`/`mwan3` 只追加缺失的段与列表项。

## 回滚

```sh
ls /root/esurfing-setup-backup-*            # 找到最近一次备份目录
cp /root/esurfing-setup-backup-<时间>/{network,firewall,mwan3,esurfing-dialer} /etc/config/   # 只拷你需要的
/etc/init.d/network reload; /etc/init.d/firewall reload; /etc/init.d/esurfing-dialer restart
```

（首次运行的机器上原文件可能不存在，对应备份也缺失；此时删除向导新加的段即可，或直接恢复出厂固件配置。）

## 适配范围提示

- **H3C 网页 Portal 自动登录仅适配五邑大学**；其他学校保持 `portal_auto_login '0'`。
- `wan`/`mv1` 的 fwmark（0x100/0x200）与 mwan3 腿顺序绑定；如果机器上接口顺序不同，请用 LuCI 或 `uci` 调整后核对 `ip rule show`。
- 建议一次先上一条腿跑稳，再加第二条；3 条以上会话可能互相顶掉。
- 向导不安装 ipk、不动 `kmod-wireguard`；需要先按仓库 README 安装 `esurfing-dialer`、`wireguard-tools` 等包。
