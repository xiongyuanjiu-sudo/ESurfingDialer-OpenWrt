//! One-shot "change public IP" for a single leg: release the DHCP lease and
//! re-discover on the leg's netifd interface, then report whether the IPv4
//! address changed. The running daemon notices the new address through hotplug
//! (`SIGUSR1`) / `reauth_on_ip_change` and re-authenticates on its own.

use std::fs;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
use esurfing_core::protocol::ip_renew::{
    classify_ip_renew, cooldown_remaining_secs, IpRenewOutcome, IP_RENEW_COOLDOWN_SECS,
};

use crate::net_info::query_interface;
use crate::uci::{sanitize_leg, LegConfig};

const RENEW_POLL_TIMEOUT: Duration = Duration::from_secs(12);
const RENEW_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Pick the netifd logical interface (e.g. `wan`, `mv1`) backing a device name
/// (e.g. `eth1`, `mv1`) from `ubus call network.interface dump` output.
pub fn resolve_logical_interface(dump: &serde_json::Value, device: &str) -> Option<String> {
    let device = device.trim();
    if device.is_empty() {
        return None;
    }
    let list = dump.get("interface")?.as_array()?;
    // Pass 1: exact logical-interface name match (leg `iface` may already be logical).
    for item in list {
        if item.get("interface").and_then(|v| v.as_str()) == Some(device) {
            return Some(device.to_string());
        }
    }
    // Pass 2: match by device / l3_device, requiring a DHCP-like proto so we
    // never touch a static or ppp interface accidentally.
    for item in list {
        let proto = item.get("proto").and_then(|v| v.as_str()).unwrap_or("");
        let is_dhcp = proto.eq_ignore_ascii_case("dhcp");
        if !is_dhcp {
            continue;
        }
        let matches_dev = item.get("device").and_then(|v| v.as_str()) == Some(device)
            || item.get("l3_device").and_then(|v| v.as_str()) == Some(device);
        if matches_dev {
            if let Some(name) = item.get("interface").and_then(|v| v.as_str()) {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn cooldown_path(leg: &str) -> String {
    format!("/tmp/run/esurfing-dialer-{}.iprenew", sanitize_leg(leg))
}

fn read_last_renew(leg: &str) -> i64 {
    fs::read_to_string(cooldown_path(leg))
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(0)
}

fn write_last_renew(leg: &str, epoch_secs: i64) {
    let _ = fs::create_dir_all("/tmp/run");
    let _ = fs::write(cooldown_path(leg), epoch_secs.to_string());
}

fn run_cmd(bin: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| format!("执行 {bin} 失败: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !err.is_empty() { err } else { stdout };
        return Err(format!("{bin} {} 退出码 {}: {detail}", args.join(" "), out.status));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Resolve the leg's device to a netifd logical interface via `ubus`.
fn logical_interface_for_device(device: &str) -> Result<String, String> {
    let stdout = run_cmd("ubus", &["call", "network.interface", "dump"])?;
    let dump: serde_json::Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("解析 ubus network.interface dump 失败: {e}"))?;
    resolve_logical_interface(&dump, device)
        .ok_or_else(|| format!("未找到绑定设备 {device} 对应的 DHCP 逻辑接口（请确认该腿使用 netifd DHCP）"))
}

/// Trigger the DHCP release + re-discover for one leg without waiting for the
/// result. Returns the netifd logical interface that was bounced. Respects the
/// shared 30s cooldown file (`/tmp/run/esurfing-dialer-<leg>.iprenew`), so the
/// daemon's automatic renewal and the manual `change-ip` CLI never hammer
/// netifd back-to-back. `iface` is either a netdev (`eth1`, `mv1`) or a logical
/// interface name (`wan`).
pub fn trigger_lease_renew(leg: &str, iface: &str) -> Result<String, String> {
    let leg = sanitize_leg(leg);
    let iface = iface.trim().to_string();
    if iface.is_empty() {
        return Err(format!("腿 {leg} 未配置绑定接口"));
    }

    let now = Utc::now().timestamp();
    let remaining = cooldown_remaining_secs(read_last_renew(&leg), now);
    if remaining > 0 {
        return Err(format!(
            "更换 IP 过于频繁：请 {remaining}s 后再试（冷却 {IP_RENEW_COOLDOWN_SECS}s，避免校园网判定异常）"
        ));
    }

    let logical = logical_interface_for_device(&iface)?;

    run_cmd("/sbin/ifdown", &[&logical])
        .map_err(|e| format!("释放 DHCP 租约失败（ifdown {logical}）: {e}"))?;
    run_cmd("/sbin/ifup", &[&logical])
        .map_err(|e| format!("重新获取 DHCP 租约失败（ifup {logical}）: {e}"))?;
    write_last_renew(&leg, now);
    Ok(logical)
}

/// Perform the release + re-discover for one leg. Returns the user-facing
/// outcome, or an error string. Blocks until a new lease is obtained or the
/// timeout elapses.
pub fn change_ip_for_leg(leg: &str) -> Result<IpRenewOutcome, String> {
    let leg = sanitize_leg(leg);
    let cfg = LegConfig::load_uci(&leg).map_err(|e| format!("读取腿 {leg} 配置失败: {e}"))?;
    let iface = cfg.iface.trim().to_string();
    if iface.is_empty() {
        return Err(format!("腿 {leg} 未配置绑定接口"));
    }
    let old_ip = query_interface(&iface).ipv4.unwrap_or_default();
    trigger_lease_renew(&leg, &iface)?;

    let deadline = Instant::now() + RENEW_POLL_TIMEOUT;
    let mut new_ip = String::new();
    while Instant::now() < deadline {
        let snap = query_interface(&iface);
        if snap.connected {
            if let Some(ip) = snap.ipv4.as_deref().filter(|ip| !ip.is_empty()) {
                new_ip = ip.to_string();
                break;
            }
        }
        thread::sleep(RENEW_POLL_INTERVAL);
    }
    if new_ip.is_empty() {
        return Err(format!(
            "已发送 DHCP 释放，但 {}s 内未重新获得 IPv4（接口 {iface}）",
            RENEW_POLL_TIMEOUT.as_secs()
        ));
    }
    Ok(classify_ip_renew(&old_ip, &new_ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dump_fixture() -> serde_json::Value {
        serde_json::json!({
            "interface": [
                { "interface": "lan", "up": true, "proto": "static", "device": "br-lan", "l3_device": "br-lan" },
                { "interface": "wan6", "up": false, "proto": "dhcpv6", "device": "eth1" },
                { "interface": "mv1", "up": true, "proto": "dhcp", "device": "mv1", "l3_device": "mv1" },
                { "interface": "wan", "up": true, "proto": "dhcp", "device": "eth1", "l3_device": "eth1" }
            ]
        })
    }

    #[test]
    fn resolves_device_to_dhcp_logical_interface() {
        let dump = dump_fixture();
        assert_eq!(resolve_logical_interface(&dump, "eth1").as_deref(), Some("wan"));
        assert_eq!(resolve_logical_interface(&dump, "mv1").as_deref(), Some("mv1"));
        // Logical name passes through directly.
        assert_eq!(resolve_logical_interface(&dump, "wan").as_deref(), Some("wan"));
        // Static interfaces are never matched by device.
        assert_eq!(resolve_logical_interface(&dump, "br-lan"), None);
        assert_eq!(resolve_logical_interface(&dump, ""), None);
        assert_eq!(resolve_logical_interface(&dump, "eth9"), None);
    }
}
