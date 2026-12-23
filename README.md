# ESurfingDialer-OpenWrt

纯 Rust（`musl` 静态链接）编写的 OpenWrt / ImmortalWrt **多拨多腿「天翼校园网」（中国电信 ESurfing，CCTP 认证）**自动认证守护进程，并附带纯 JS LuCI 管理界面与全架构 `.ipk` 分发包。

> ## ⚠️ 重要适用范围（必读）
>
> - **CCTP 认证（天翼客户端协议）**：按通用抓包实现，适用于使用天翼校园网的高校（需自行填入本校账号；`captive_url` 等探测地址一般通用）。
> - **H3C 网页 Portal 自动登录（`portal_auto_login`）：仅适配五邑大学**（Portal 地址 `http://172.17.18.2:9092/portal/`）。**其他学校请务必保持 `portal_auto_login '0'`（默认即为 `0`）**；若本校也需要网页 Portal，请先抓包确认流程并自行修改 `src/portal.rs` 适配，或关闭自动登录改用手动网页登录。不要在非五邑大学环境照抄示例中的 `portal_auto_login '1'`。
> - **路由器前置配置（macvlan 多拨 + mwan3 分流 + 防火墙 NAT）不在本程序内自动完成**，请参照 [docs/MULTI_LEG_SETUP_ZH.md](docs/MULTI_LEG_SETUP_ZH.md) 与 [docs/examples/](docs/examples/) 手动配置。
>
> 本项目为独立第三方开源实现，与中国电信及任何高校均无隶属或官方合作关系；仅用于技术学习与个人合法校园网接入，请遵守所在学校网络管理规定。

## 文档

- [多拨多腿路由环境配置指南](docs/MULTI_LEG_SETUP_ZH.md)：macvlan + mwan3 + 防火墙 NAT + 拨号器双腿 UCI 的完整前置配置、验证步骤与注意事项
- 示例配置（全部为占位符）：[`docs/examples/`](docs/examples/)（`network.multi-leg.uci`、`mwan3.dual-leg.uci`、`firewall.wan-zone.uci`、`esurfing-dialer.dual-leg.uci`）
- [首启配置向导 esurfing-setup](setup/README.md)：刷好系统后 SSH 里跑一条命令，交互式生成拨号腿、双腿 mwan3 / 防火墙与（可选）WireGuard 借网的 UCI（`setup/files/usr/sbin/esurfing-setup`，可打包为 `esurfing-setup_1.0.0-1_all.ipk`）

## 上游核心依赖

本仓库直接复用上游共享核心仓库：

- `esurfing-core`：[ESurfingDialer-Core](https://github.com/xiongyuanjiu-sudo/ESurfingDialer-Core)（Gitee：[ESurfingDialer-Core](https://gitee.com/xiong-yuanjiu/ESurfingDialer-Core)）

本地开发请保持与 `ESurfingDialer-Core` 位于同一父目录。

## 核心特性

- **零依赖轻量静态二进制**：自研极简 `socket2` HTTP/1.1 客户端（无 `tokio`/`hyper`/OpenSSL），支持可选 `rustls` TLS。
- **多拨多腿原生支持**：每条 `config leg`（如 `wan`、`mv1`）对应独立 `procd` 实例、独立 PID 与状态 JSON（`/tmp/run/esurfing-dialer-<leg>.json`），重启/排障互不干扰。
- **严格出口绑定与防代理劫持**：同时支持 `SO_BINDTODEVICE`（`--iface`）、`SO_MARK`（`--fwmark`，如 `0x400`）与源 IPv4 绑定，直连校园网不走代理，完美兼容 `mwan3` 多拨与透明代理共存。
- **完整自动重连机制**：默认以 `KEEP` 心跳作为权威存活信号（`kick_probe=0`，避免部分校园网 204 瞬时跳转引发重登风暴；可按需开启 `kick_probe=1`），支持外部已联网 25s 巡检、指数退避重试、IP 变更自动重认证、`hotplug` 接口热插拔毫秒级触发（`SIGUSR1`）、时钟/休眠跳变重置连接池、NTP 未同步告警、SMS 文件/CLI 提交；**链路不可达判定**（`LinkUnreachable`，如 DHCP 租约失效导致网关不可达时显式上报并退避 5→30s，不再空转刷 Portal）、**Portal 已登录文案**（`ExternalOnline` 明确提示“网页 Portal 已登录，上游已放行直连”）与 **Portal 盲区超时**（登录成功 120s 内既无 CCTP 进展也无直连公网则自动重试）。
- **自定义保活间隔（15–480 秒）**：UCI `keep_interval`（`0` = 跟随服务端 `keep-retry`），在 LuCI「运行状态」页用滑块/数字框即时设置，或 `esurfing-dialer set --leg <腿> keep_interval <秒|auto>`；通过 `SIGHUP` **热生效，不触发重新认证**。注意设置值大于服务端要求时，服务端可能判定超时踢下线（守护进程会打印警告）。
- **精细化控制面板**：LuCI「运行状态」按腿提供重新认证 / 立即 KEEP / 更换 IP / 下线重连 / 启用停用 / 短信验证码提交 / 保活间隔调节，以及全部重认证、重载配置、重启服务、复制诊断信息（不含密码）和日志筛选；`reload` 只重启身份/网卡/fwmark 变更的腿，其余腿保持在线热更新。
- **一键更换公网 IP**：LuCI 每腿「更换 IP」按钮或 `esurfing-dialer change-ip --leg <腿>`，对该腿对应的 netifd DHCP 接口执行释放 + 重新获取（`ifdown`/`ifup`），等待并报告新 IPv4；30 秒冷却（`/tmp/run/esurfing-dialer-<腿>.iprenew`），IP 变更后守护进程自动重新 Portal + CCTP 认证，只需切换一条腿即可降低断网影响。
- **陈旧 DHCP 租约自动自愈（v1.0.7+）**：同一条腿连续 2 次探测到链路层硬错误（`host is unreachable` 等，网关 ARP 失效，通常是守护进程重启/升级后旧租约失效）且接口仍有 IPv4 时，守护进程自动对该腿 netifd DHCP 逻辑接口执行一次 `ifdown` + `ifup` 重新获取租约，随后经 hotplug `SIGUSR1` 自动重新认证；复用 30 秒冷却文件避免与手动 `change-ip` 冲突，自动重试间隔按 5→10→20→30 分钟递进（链路恢复后清零），可用 UCI `auto_renew_lease '0'` 关闭（默认开启，SIGHUP 热生效）。普通超时（portal 慢、上游故障）不会触发。
- **公网出口 IP 显示（v1.0.7+）**：校园网 DHCP 地址（`100.2.x.x`）不是外网看到的地址。守护进程在该腿联网后每 60 秒通过绑定本腿接口/fwmark 的 HTTP 回显（`ip.3322.net`→`members.3322.org`→`ip.sb`，可用 `public_ip_url` 覆盖）查询真实公网出口 IP，写入状态 JSON 的 `public_ip` / `public_ip_at_ms`（接口地址变化或断链时清空重查），LuCI「运行状态」每腿显示「公网出口 IP」；也可用 `esurfing-dialer public-ip --leg <腿>` 一次性查询。
- **兼容旧 Go JSON 配置**：`daemon -c /etc/esurfingdialer-mv1.json` 直接兼容 `bind_interface`、`portal_mac`、`bind_fwmark`（字符串 `"0x200"` 或数字）与 `log_level`。
- **保留排障日志**：默认输出到 `syslog`（`logread -e esurfing-dialer`），`start`/`restart` 绝不清空历史日志。
- **纯 JS LuCI 管理界面**：适配 OpenWrt 22.03 / 23.05 / 24.10 与 ImmortalWrt 24.10（CMCC RAX3000M 等）。

## 全架构分发

| 架构 Target | `.ipk` 架构 | 典型设备 | TLS |
| --- | --- | --- | --- |
| `aarch64-unknown-linux-musl` | `aarch64_cortex-a53` | **CMCC RAX3000M / ImmortalWrt 24.10**、AX3000T、AX6000、NanoPi R4S/R6S | 支持 |
| `x86_64-unknown-linux-musl` | `x86_64` | x86 软路由 / PVE / ESXi | 支持 |
| `armv7-unknown-linux-musleabihf` | `arm_cortex-a7_neon-vfpv4` | IPQ40xx / IPQ60xx / ARMv7 硬路由 | 支持 |
| `riscv64gc-unknown-linux-musl` | `riscv64_riscv64` | RISC-V 开发板 / 软路由 | 支持 |
| `mipsel-unknown-linux-musl` | `mipsel_24kc` | MT7621 老硬路由（小端） | HTTP-only |
| `mips-unknown-linux-musl` | `mips_24kc` | AR71xx / QCA95xx 老硬路由（大端） | HTTP-only |

## 安装与使用

### 方式一：安装 `.ipk` 包（推荐）

可从 [GitHub Releases](https://github.com/xiongyuanjiu-sudo/ESurfingDialer-OpenWrt/releases) 或 [Gitee Releases](https://gitee.com/xiong-yuanjiu/ESurfingDialer-OpenWrt/releases) 下载对应架构包与 `SHA256SUMS.txt`：

```sh
opkg install esurfing-dialer_1.0.8-1_aarch64_cortex-a53.ipk
opkg install luci-app-esurfing-dialer_1.0.8-1_all.ipk
```

> **实机验证（CMCC RAX3000M / ImmortalWrt 24.10.0，`v1.0.3`）**：`wan` + `mv1` 双腿（`mwan3` 50/50 均衡）已零断流上线；单腿实测 `VmSize=3,928 kB`、`VmRSS≈3.0–3.1 MB`（双腿合并约 6.1 MB）；一次通过 `AES-ECB`、`AES-CBC`、`SM4-CBC`、`ModXTEA-IV`、`3DES-CBC` 五种动态 ZSM v2 协商算法；`keep_interval` 支持 `15–480s` `SIGHUP` 热生效。

### 方式二：直接运行静态二进制

```sh
cp esurfing-dialer-aarch64-linux-musl /usr/bin/esurfing-dialer
chmod +x /usr/bin/esurfing-dialer
esurfing-dialer daemon --leg wan --iface eth0 --fwmark 0x400
```

### 常用 CLI 命令

```sh
esurfing-dialer status --leg wan        # 查看实时状态 JSON
esurfing-dialer reauth --leg wan        # 发送 SIGUSR1 立即重认证
esurfing-dialer keep   --leg wan        # 发送 SIGUSR2 立即发 KEEP
esurfing-dialer reload --leg wan        # 发送 SIGHUP，热更新 keep_interval / kick_probe（不重新认证）
esurfing-dialer change-ip --leg wan     # 释放 DHCP 租约并重新获取 IP（30s 冷却，IP 变更后自动重认证）
esurfing-dialer public-ip --leg wan     # 经本腿查询真实公网出口 IP（一次性；状态 JSON 的 ipv4 只是内网 DHCP 地址）
esurfing-dialer set --leg wan keep_interval 120   # 自定义保活间隔 15–480 秒，热生效
esurfing-dialer set --leg wan keep_interval auto  # 跟随服务端下发的 keep-retry
esurfing-dialer set --leg wan enabled 0           # 停用/启用某条腿（kick_probe/debug/reauth_on_ip_change/auto_renew_lease 同理）
esurfing-dialer list-legs               # 以 JSON 列出已配置的腿（不含密码）
esurfing-dialer stop   --leg wan        # 发送 SIGTERM 快速下线
esurfing-dialer sms    --leg wan 123456 # 提交短信验证码
esurfing-dialer list-ifaces             # 列出网卡与 IPv4/MAC/网关
logread -e esurfing-dialer              # 查看守护进程日志
```

### 安全提示

填写账号密码后请执行：

```sh
chmod 600 /etc/config/esurfing-dialer
```

## 附：WireGuard 借用者管理（[`wireguard/`](wireguard/README.md)）

同一仓库附带一套独立的 **WireGuard「借网」系统**（与拨号器无编译依赖，可单独部署）：
把路由器上的 WireGuard 隧道以「**一次性令牌 + 自助兑换页**」的方式临时借给朋友，支持密钥有效期、每密钥多令牌、令牌撤销、停用/启用、管理员后台与审计。适合「路由器在校园网/内网，想给外面的朋友开临时隧道」的场景。

### 怎么用（三步）

1. **路由器装 `wg-agent` ipk**：`opkg install wg-agent_1.0.0-1_all.ipk`（或运行首启向导 [`esurfing-setup`](setup/README.md) 一次生成 `wg0`、防火墙 `vpn` 区、`Allow-WireGuard` 规则与 agent 配置）。装包后自动注册每分钟 cron + wan/mv1 热插拔，并附带经 `wg0` 转发流量的 TCP MSS 钳制规则（修复大包卡死的 PMTU 黑洞）。
2. **服务器起 `wg-admin`**：一个静态 musl 单文件（`wg-admin-x86_64/aarch64-linux-musl`），`wg-admin init` 初始化状态，systemd 托管，只监听 `127.0.0.1:49801`，由 nginx 反代 `/download/wg/`（片段模板见 `wireguard/nginx/wg-dist.conf`）。受限 SSH 账号 `wgsync` 的 `authorized_keys` 只放一行强制命令 `wg-admin agent <state.json>`。
3. **发链接**：管理员登录 `/download/wg/admin/`（密码 + CSRF + 会话 Cookie）→ 创建密钥（自动分配 `10.66.0.x/32`、生成 key/PSK）→ 页面只显示一次令牌；把 `/download/wg/c/<token>` 发给借用者。对方在兑换页/专属链接上按设备提示（手机扫码，桌面「导入隧道 → 从文件导入」）自动下载 `.conf` 并导入 WireGuard 客户端即可。

到期/停用/删除后：兑换页返回 410，路由器在下一个同步周期（≤1 分钟）把该 peer 从 `wg0` 和 UCI 移除。

### 怎么实现的（一句话版）

- **控制面 `wg-admin`（服务器）**：单个 `state.json`（flock + 原子写）保存全部借用者私钥/PSK、令牌哈希（明文不落盘）、会话、审计；HTTP 管理后台 + 兑换页 + 二维码 + 自动下载 + 公开 `status.json`。
- **数据面 `wg-agent`（路由器）**：每分钟通过受限 Dropbear SSH（固定 host key，45s 超时）上报当前端点与 `wg show wg0 dump`，服务器回「期望 peer 列表 + 指纹 synth」，agent 校验后 diff 应用到 live `wg0` 与 UCI（`config wireguard_wg0 '<name>'`，重启持久），再回读校验一致才记录 `applied_synth`——后台据此显示「已一致 / 等待同步」。**借用者私钥/令牌从不存在于路由器**。
- **网络**：`wg0` 10.66.0.1/24（UDP 51820，MTU 1420），防火墙 `vpn` 区（input/output ACCEPT、forward REJECT）+ `vpn→wan` 转发 + `Allow-WireGuard` 规则（可限源网段）；借用者之间互不互通。

目录：`wireguard/server/`（Rust 控制面，`cargo test` 10 项）、`wireguard/router/ipk/`（`wg-agent` ipk 源码树，pure tar 打包）、`wireguard/systemd/`、`wireguard/nginx/`、`setup/`（首启向导 ipk）。
CI 的 `wireguard` 任务会自动构建 `wg-admin` x86_64/aarch64 musl 二进制、`wg-agent_1.0.0-1_all.ipk`、`esurfing-setup_1.0.0-1_all.ipk` 并入 Release 产物与 `SHA256SUMS.txt`。
文档中的域名、IP 均为占位符（`wg.example.com`、`192.0.2.x`），不包含任何密钥/账号/密码。详见 [`wireguard/README.md`](wireguard/README.md)、[`setup/README.md`](setup/README.md)。

## 开源协议

MIT License
