//! Small helpers: time, random hex, base64, hashing.

use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).expect("getrandom");
    b
}

pub fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex(&h.finalize())
}

pub fn b64(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Validate our restricted name charset (also valid UCI section names).
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// UCI section names of the router's network config. A peer key with one of
/// these names would be written as `network.<name>=wireguard_wg0` on the router
/// and clobber the existing interface section, so they are rejected.
const RESERVED_NAMES: &[&str] = &[
    "wan", "wan6", "mv1", "mv2", "mv3", "lan", "loopback", "wg0", "wg", "globals",
    "mv1_dev", "mv2_dev", "mv3_dev", "eth1_dev",
];

pub fn is_reserved_name(name: &str) -> bool {
    RESERVED_NAMES.iter().any(|r| r.eq_ignore_ascii_case(name))
}

/// Endpoint must be a literal `host:port` with no whitespace/control chars
/// (it is spliced into the `Endpoint = ...` line of every client config).
pub fn valid_endpoint(s: &str) -> bool {
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    if host.is_empty() || host.len() > 253 || port.is_empty() || port.len() > 5 {
        return false;
    }
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match port.parse::<u32>() {
        Ok(p) if (1..=65535).contains(&p) => {}
        _ => return false,
    }
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        let parts: Vec<&str> = host.split('.').collect();
        return parts.len() == 4
            && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u16>().map(|v| v <= 255).unwrap_or(false));
    }
    host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && !host.starts_with('-')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
}

pub fn valid_token(tok: &str) -> bool {
    (16..=64).contains(&tok.len()) && tok.chars().all(|c| c.is_ascii_hexdigit())
}

/// Format a unix time as `YYYY-MM-DD HH:MM:SS` in UTC+8 (CST, no DST).
pub fn fmt_time(t: u64) -> String {
    let t = t + 8 * 3600;
    let days = t / 86400;
    let secs = t % 86400;
    let (y, m, d) = civil_from_days(days as i64);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Parse `YYYY-MM-DD HH:MM` or `YYYY-MM-DD` (CST) into unix time.
pub fn parse_time(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let norm = s.replace('T', " ");
    let parts: Vec<&str> = norm.split_whitespace().collect();
    let date: Vec<i64> = parts.get(0)?.split('-').filter_map(|x| x.parse().ok()).collect();
    if date.len() != 3 {
        return None;
    }
    let (y, m, d) = (date[0], date[1], date[2]);
    // days_from_civil
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = (y2 - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe as i64 - 719468;
    let mut secs = 0i64;
    if let Some(t) = parts.get(1) {
        let t: Vec<i64> = t.split(':').filter_map(|x| x.parse().ok()).collect();
        if t.len() < 2 {
            return None;
        }
        secs = t[0] * 3600 + t[1] * 60 + *t.get(2).unwrap_or(&0);
    }
    let unix = days * 86400 + secs - 8 * 3600;
    if unix <= 0 {
        None
    } else {
        Some(unix as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_roundtrip() {
        let t = parse_time("2026-12-23 08:30").unwrap();
        assert_eq!(fmt_time(t), "2026-12-23 08:30:00");
        let t = parse_time("2026-12-23").unwrap();
        assert_eq!(fmt_time(t), "2026-12-23 00:00:00");
        let t = parse_time("2026-12-23T08:30").unwrap();
        assert_eq!(fmt_time(t), "2026-12-23 08:30:00");
        assert_eq!(fmt_time(0), "1970-01-01 08:00:00");
        assert!(parse_time("").is_none());
    }

    #[test]
    fn names_and_tokens() {
        assert!(valid_name("alice_2"));
        assert!(!valid_name("alice-2"));
        assert!(valid_token("0123456789abcdef"));
        assert!(!valid_token("xyz"));
        assert!(is_reserved_name("wan"));
        assert!(is_reserved_name("WAN"));
        assert!(is_reserved_name("wg0"));
        assert!(!is_reserved_name("alice"));
        assert!(!is_reserved_name("laptop"));
        assert!(valid_endpoint("192.0.2.10:51820"));
        assert!(valid_endpoint("vpn.example.com:51820"));
        assert!(!valid_endpoint("192.0.2.10"));
        assert!(!valid_endpoint("192.0.2.10:0"));
        assert!(!valid_endpoint("192.0.2.10:70000"));
        assert!(!valid_endpoint("192.0.2.10:51820\nPublicKey = x"));
        assert!(!valid_endpoint("999.1.1.1:51820"));
        assert!(!valid_endpoint("host name:51820"));
        assert!(!valid_endpoint(""));
        assert!(parse_time("2099-01-01 00:00").is_some());
    }
}
