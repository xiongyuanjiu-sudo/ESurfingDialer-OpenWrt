use std::net::{IpAddr, Ipv4Addr};

use url::Url;

const INVALID_MACS: [&str; 3] = [
    "00:00:00:00:00:00",
    "02:00:00:00:00:00",
    "ff:ff:ff:ff:ff:ff",
];

const MAC_QUERY_KEYS: [&str; 6] = [
    "usermac",
    "wlanusermac",
    "mac",
    "userMac",
    "wlanUserMac",
    "clientmac",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterfaceSnapshot {
    pub connected: bool,
    pub iface: String,
    pub ipv4: Option<String>,
    pub mac: Option<String>,
    pub gateway_ip: String,
}

pub fn normalize_mac(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let hex: String = trimmed
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let formatted = format!(
        "{}:{}:{}:{}:{}:{}",
        &hex[0..2],
        &hex[2..4],
        &hex[4..6],
        &hex[6..8],
        &hex[8..10],
        &hex[10..12]
    );
    if INVALID_MACS.contains(&formatted.as_str()) {
        None
    } else {
        Some(formatted)
    }
}

pub fn extract_mac_from_url(url: &Url) -> Option<String> {
    for key in MAC_QUERY_KEYS {
        for (k, v) in url.query_pairs() {
            if k == key {
                if let Some(mac) = normalize_mac(Some(&v)) {
                    return Some(mac);
                }
            }
        }
    }
    None
}

pub fn parse_ipv4(s: &str) -> Option<IpAddr> {
    s.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
}

pub fn query_interface(iface: &str) -> InterfaceSnapshot {
    #[cfg(target_os = "linux")]
    {
        linux_impl::query_interface(iface)
    }
    #[cfg(not(target_os = "linux"))]
    {
        InterfaceSnapshot {
            iface: iface.to_string(),
            ..Default::default()
        }
    }
}

pub fn list_interfaces() -> Vec<InterfaceSnapshot> {
    #[cfg(target_os = "linux")]
    {
        linux_impl::list_interfaces()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::fs;
    use std::net::Ipv4Addr;
    use std::process::Command;

    use super::{normalize_mac, InterfaceSnapshot};

    pub fn query_interface(iface: &str) -> InterfaceSnapshot {
        let trimmed = iface.trim();
        let effective = if trimmed.is_empty() {
            detect_default_iface().unwrap_or_default()
        } else {
            resolve_uci_device(trimmed).unwrap_or_else(|| trimmed.to_string())
        };
        if effective.is_empty() {
            return InterfaceSnapshot::default();
        }

        let operstate = fs::read_to_string(format!("/sys/class/net/{effective}/operstate"))
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let carrier = fs::read_to_string(format!("/sys/class/net/{effective}/carrier"))
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        let mac = fs::read_to_string(format!("/sys/class/net/{effective}/address"))
            .ok()
            .and_then(|s| normalize_mac(Some(&s)));
        let ipv4 = get_iface_ipv4(&effective);
        let gateway_ip = get_iface_gateway(&effective).unwrap_or_default();

        let is_up = operstate == "up" || operstate == "unknown" || carrier;
        let connected = is_up && ipv4.is_some();

        InterfaceSnapshot {
            connected,
            iface: effective,
            ipv4,
            mac,
            gateway_ip,
        }
    }

    pub fn list_interfaces() -> Vec<InterfaceSnapshot> {
        let Ok(entries) = fs::read_dir("/sys/class/net") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "lo" || name.starts_with("br-") || name.starts_with("docker") {
                continue;
            }
            let snap = query_interface(&name);
            if snap.ipv4.is_some() || snap.mac.is_some() {
                out.push(snap);
            }
        }
        out.sort_by(|a, b| a.iface.cmp(&b.iface));
        out
    }

    fn resolve_uci_device(name: &str) -> Option<String> {
        // If `/sys/class/net/<name>` already exists, it's a real Linux netdev (e.g. eth0, mv1).
        if fs::metadata(format!("/sys/class/net/{name}")).is_ok() {
            return Some(name.to_string());
        }
        // Otherwise try resolving OpenWrt logical interface name via `uci` (e.g. `wan` -> `eth0`).
        let out = Command::new("uci")
            .args(["-q", "get", &format!("network.{name}.device")])
            .output()
            .ok()?;
        if out.status.success() {
            let dev = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !dev.is_empty() {
                return Some(dev);
            }
        }
        let out2 = Command::new("uci")
            .args(["-q", "get", &format!("network.{name}.ifname")])
            .output()
            .ok()?;
        if out2.status.success() {
            let dev = String::from_utf8_lossy(&out2.stdout)
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_string();
            if !dev.is_empty() {
                return Some(dev);
            }
        }
        None
    }

    fn detect_default_iface() -> Option<String> {
        let content = fs::read_to_string("/proc/net/route").ok()?;
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 3 && cols[1] == "00000000" {
                return Some(cols[0].to_string());
            }
        }
        None
    }

    fn get_iface_ipv4(iface: &str) -> Option<String> {
        // Prefer direct ioctl(SIOCGIFADDR) — zero subprocess spawning.
        if let Some(ip) = ioctl_ipv4(iface) {
            if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() {
                return Some(ip.to_string());
            }
        }
        None
    }

    fn ioctl_ipv4(iface: &str) -> Option<Ipv4Addr> {
        use std::ffi::CString;
        use std::mem::zeroed;

        let c_name = CString::new(iface).ok()?;
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return None;
        }
        let mut req: libc::ifreq = unsafe { zeroed() };
        let bytes = c_name.as_bytes_with_nul();
        if bytes.len() > req.ifr_name.len() {
            unsafe { libc::close(fd) };
            return None;
        }
        for (i, &b) in bytes.iter().enumerate() {
            req.ifr_name[i] = b as libc::c_char;
        }
        // SIOCGIFADDR = 0x8915 on Linux
        let ret = unsafe { libc::ioctl(fd, libc::SIOCGIFADDR as _, &mut req) };
        unsafe { libc::close(fd) };
        if ret < 0 {
            return None;
        }
        let sin = unsafe { *(&req.ifr_ifru.ifru_addr as *const libc::sockaddr as *const libc::sockaddr_in) };
        let octets = sin.sin_addr.s_addr.to_ne_bytes();
        Some(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
    }

    fn get_iface_gateway(iface: &str) -> Option<String> {
        let content = fs::read_to_string("/proc/net/route").ok()?;
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 3 && cols[0] == iface && cols[1] == "00000000" {
                let gw_hex = u32::from_str_radix(cols[2], 16).ok()?;
                if gw_hex != 0 {
                    let b = gw_hex.to_ne_bytes();
                    return Some(Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string());
                }
            }
        }
        None
    }
}
