# WireGuard 借用者管理（wg-admin + wg-agent）

一套自托管的 WireGuard「借网」控制面：把路由器的 WireGuard 隧道以**一次性令牌 + 自助兑换页**的形式借给朋友，
支持密钥有效期、每密钥多令牌、令牌撤销、停用/启用、管理员后台与审计。适用于「路由器在校园网/内网、想给外部朋友开临时隧道」等场景。

本目录是 ESurfingDialer-OpenWrt 的一个独立子系统（`wireguard/`），与拨号器无编译依赖，可单独部署：

| 目录 | 内容 |
|---|---|
| `server/` | Rust 控制面 `wg-admin`（静态 musl 单文件）：HTTP 管理后台 + 兑换页 + 路由器 agent 协议 + CLI |
| `router/ipk/` | 路由器侧 `wg-agent` 的 ipk 源码树（`build_ipk.sh` 打包）：cron 每分钟 + wan/mv1 热插拔同步 `wg0` peer，附带 fw4 TCP MSS 钳制规则 |
| `systemd/wg-admin.service` | systemd unit 模板 |
| `nginx/wg-dist.conf` | nginx 反代片段模板（`/download/wg/` → `127.0.0.1:49801`） |
| `../setup/` | 首启配置向导 `esurfing-setup`（路由器 SSH 交互式生成拨号腿 / 双腿 mwan3 / WireGuard UCI，可选装 ipk） |

## 架构

```
借用者浏览器 ──HTTPS──▶ nginx /download/wg/ ──▶ wg-admin (127.0.0.1:49801) ──▶ state.json
管理员浏览器 ──HTTPS──▶ nginx /download/wg/admin/ ──▶ wg-admin ──▶ state.json
路由器 wg-agent ──Dropbear ssh (受限账号 wgsync, forced command)──▶ wg-admin agent ──▶ state.json ──▶ wg set/uci
手机/电脑 WireGuard 客户端 ◀── 隧道 ──▶ 路由器 wg0 (10.66.0.1/24)
```

- **控制面 `wg-admin`**：只监听 `127.0.0.1:49801`，由 nginx 反代；状态是单个 JSON 文件（flock 串行，原子 rename）。
  借用者私钥只存在服务器 state 中；路由器不持有借用者私钥/令牌。令牌明文不落盘，仅存 `sha256(token)`，只在创建后的
  一次性 flash 里显示。
- **数据面 `wg-agent`**：路由器 `/usr/sbin/wg-agent`（ipk `wg-agent`）每分钟（以及 wan/mv1 热插拔后 2 秒）通过受限 SSH
  向服务器上报当前端点、握手统计，拿回「期望 peer 列表」，diff 后 `wg set wg0` + `uci set/commit network`
  （写入 `config wireguard_wg0 '<name>'`，重启持久），并记录已应用的 synth。
  写 UCI 前先快照 section 类型，若 peer 名撞上已有非 `wireguard_wg0` 段（如 `wan`/`lan`/`mv1`）则跳过不改，防误覆盖。

> **最省事：用首启向导**——安装 `esurfing-setup` ipk（见 [`../setup/README.md`](../setup/README.md)）后在路由器 SSH 里运行 `esurfing-setup`，
> 一次生成拨号腿 / 双腿 mwan3 / `wg0` + 防火墙 `vpn` 区 / `wg-agent` host / 路由器 SSH 密钥，并打印服务器端 `authorized_keys` 与 `wg-admin init` 命令。
> 下面的服务器端步骤仍然需要手动执行。

## 快速开始（服务器，Debian/Ubuntu 示例）

1. 准备 WireGuard 密钥（`wg genkey` / `wg genpsk`）、服务器公钥与管理员密码文件（`chmod 600`，不写入仓库/文档）。
2. 初始化状态并启动：

```sh
install -m 755 wg-admin /usr/local/bin/wg-admin
umask 077; printf '%s\n' "$ADMIN_PASSWORD" > /root/.pw.tmp
/usr/local/bin/wg-admin init /var/lib/wg-dist/state/state.json \
  --password-file /root/.pw.tmp --server-public-key "$SERVER_PUBLIC_KEY"
rm -f /root/.pw.tmp
# 建系统账号 wgadmin（nologin）与受限 SSH 账号 wgsync（shell /bin/sh），共享组 wgstate；
# state.json 660 wgsync:wgstate，目录 setgid；wgsync 的 authorized_keys 仅一行：
#   restrict,command="/usr/local/bin/wg-admin agent /var/lib/wg-dist/state/state.json" ssh-ed25519 AAAA...
systemctl enable --now wg-admin
```

3. nginx 在目标 server 块里 `include snippets/wg-dist.conf;`（文件放 `/etc/nginx/snippets/wg-dist.conf`），
   `nginx -t && nginx -s reload`。访问 `https://你的域名/download/wg/admin/` 登录后台，`https://你的域名/download/wg/` 是兑换页。
4. 离线改密：`wg-admin passwd /var/lib/wg-dist/state/state.json --password-file /root/.pw.tmp && rm -f /root/.pw.tmp`
   （会清空全部会话并记一条 `cli/passwd` 审计；改完保持 `chown wgsync:wgstate && chmod 660`）。

> `wg-admin import-key` 可迁移已有借用者：`--name N --privkey-file F --psk-file F --address 10.66.0.2/32 [--note S] [--token T]`。

## 快速开始（路由器）

```sh
opkg install wg-agent_1.0.0-1_all.ipk     # 从 Releases 下载；依赖 wireguard-tools dropbear jsonfilter ubus uci busybox firewall4
uci set wg-agent.main.host='wg.example.com'   # 你的控制面域名
uci set wg-agent.main.user='wgsync'
uci commit wg-agent
```

- 需要事先准备 `/etc/wireguard/dist/`（700）：`id_dropbear`（600，SSH 私钥）、`home/.ssh/known_hosts`（固定服务器 host key）、
  `applied_synth`（agent 自动维护）。路由器上还需已有 `wg0` 接口（WireGuard 服务端，UCI `network.wg0`）与 firewall zone `vpn`。
- ipk 安装后会幂等追加 cron 行 `*/1 * * * * /usr/sbin/wg-agent >/dev/null 2>&1`，并在 `fw4 check` 通过后 `firewall reload`；
  卸载 `opkg remove wg-agent` 只删该 cron 行与包内文件。MSS 规则 `/usr/share/nftables.d/chain-post/mangle_postrouting/30-wg0-mss.nft`
  把经 `wg0` 转发的 IPv4 TCP SYN MSS 钳到 1380（隧道 MTU 1420 − 40），抵消 fw4 按外层 1500 MTU 把 MSS 改写为 1460 造成的 PMTU 黑洞；
  由 `lib/upgrade/keep.d/wg-agent` 在 sysupgrade 时保留。

## 后台功能

- 新增密钥：自动分配 `10.66.0.x/32`，生成 key/psk，可填备注、隧道有效期（留空 = 长期），自动创建一枚令牌（只显示一次）。
  名字限制 `[A-Za-z0-9_]{1,40}` 且禁止路由器接口保留名（`wan wan6 mv1 mv2 mv3 lan loopback wg0 wg globals *_dev` 等，不区分大小写）。
- 到期时间必须晚于当前时间；端点覆盖仅接受合法 `IP:端口` 或 `域名:端口`。
- 每密钥多令牌（独立有效期、撤销、`+ 令牌` 轮换）；停用/启用、改期、删除（连带撤销全部令牌；路由器下个周期移除 peer）。
- 兑换页：粘贴令牌 → 步骤卡片（① 自动下载 `.conf` 附件，同源 `/dl.js` 用 `sessionStorage` 按令牌去重只触发一次；② 手机扫码；
  ③ 配置文本默认折叠在「显示配置文本（含私钥，请勿外传）」之后；④ 断线后重取）。按 `User-Agent` 区分桌面/手机文案，
  桌面不渲染二维码、显示 Windows/电脑客户端「导入隧道 → 从文件导入」步骤。
- 审计：登录、创建、删除、停用、改期、令牌、端点、改密；后台显示最近 30 条。登录失败同 IP 10 次锁 5 分钟。会话最多 20 个。
- 一次性 flash（含新建令牌明文）只存在进程内存，不写入 state.json；所有写盘失败都会报错并在关键操作返回 500。

## 有效期语义

| 层 | 字段 | 到期效果 |
|---|---|---|
| 隧道密钥 | `keys[name].expires_at` | 兑换 404/410；路由器 `wg-agent` 下个拉取周期（≤1 分钟）把该 peer 从 `wg0` 和 UCI 移除 |
| 令牌 | `tokens[].expires_at` | 兑换 410；隧道本身仍有效直到密钥到期或被删/停用 |

## 构建

**wg-admin（服务端）**：

```sh
cd server && cargo test
cargo build --release --target x86_64-unknown-linux-musl   # → target/x86_64-unknown-linux-musl/release/wg-admin（~0.9 MB，静态）
```

**wg-agent（路由器 ipk）**：

```sh
cd router/ipk && bash build_ipk.sh 1.0.0 dist   # → dist/wg-agent_1.0.0-1_all.ipk（Architecture: all，纯 tar，无 SDK 依赖）
```

CI（`.github/workflows/ci.yml`）在 push 到 `main` / `v*` tag 时运行 `cargo test` 与静态构建，构建产物与 `SHA256SUMS.txt` 随 Release 发布。
`wireguard/` 子目录的产物命名：`wg-admin-x86_64-linux-musl`、`wg-agent_<ver>-1_all.ipk`；需要其它架构的 `wg-admin` 可用
`rustup target add <arch>-unknown-linux-musl && cargo build --release --target <arch>-unknown-linux-musl`（纯 Rust 无 C 依赖，一般不必）。

## 安全与适用边界

- **私钥与凭据**：借用者私钥明文在服务器 `state.json`；服务器 root/wgsync 可读，被攻破则全部借用者密钥泄露，需全部重建。
  仓库不包含任何密钥/账号/密码/真实域名；文档里的端口、IP（`192.0.2.x` 等 TEST-NET）、域名（`wg.example.com`）均为占位符。
- **兑换不绑定设备/不限次数**：同一令牌可多次打开、多设备导入；要限人就撤销令牌或删密钥。
- 到期清理在下个 agent 周期（≤1 分钟）；到期瞬间已建立的隧道要等 agent 删除 peer 后的下一次握手（≤约 2 分钟）才断。
- `wg-agent` 依赖 Dropbear ssh（`/usr/bin/ssh`）、`wg`、`ubus`、`jsonfilter`、`flock`（OpenWrt 标配）；没有 systemd，cron 精度 1 分钟。
- 端点默认取路由器上报的 wan DHCP 地址；该地址变化后借用者重新打开兑换页拿新配置即可（或管理员后台设置端点覆盖）。
- 本工程 MIT 许可（见仓库根 `LICENSE`）。

## 目录约定（部署参考）

| 路径 | 说明 |
|---|---|
| `/usr/local/bin/wg-admin` | Rust 静态 musl 二进制 |
| `/etc/systemd/system/wg-admin.service` | `User=wgadmin`, `Group=wgstate`, `ReadWritePaths=/var/lib/wg-dist/state` |
| `/var/lib/wg-dist/` | `750 wgsync:wgstate`；`.ssh/authorized_keys`（600 wgsync，仅一行 forced command）；`state/state.json`（660） |
| `/etc/nginx/snippets/wg-dist.conf` | 反代片段（`/download/wg/` → `127.0.0.1:49801`，`access_log off`，HSTS/XFO/nosniff） |
| `/etc/wireguard/dist/`（路由器） | `700 root`：`id_dropbear`、`home/.ssh/known_hosts`、`applied_synth` |
| `/etc/config/wg-agent`（路由器） | `host` / `user` 覆盖项（默认 `wg.example.com` / `wgsync`） |
