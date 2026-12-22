use std::fs;
use std::path::Path;

use esurfing_core::protocol::constants;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LegConfig {
    pub leg: String,
    #[serde(alias = "bind_interface")]
    pub iface: String,
    #[serde(default, deserialize_with = "deserialize_opt_fwmark")]
    pub bind_fwmark: Option<u32>,
    #[serde(default)]
    pub bind_source_ip: String,
    pub user: String,
    pub password: String,
    pub sms_code: String,
    #[serde(alias = "portal_mac")]
    pub mac: String,
    pub portal_auto_login: bool,
    pub portal_url: String,
    pub portal_user: String,
    pub portal_password: String,
    pub user_agent: String,
    pub legacy_user_agent: String,
    pub captive_url: String,
    pub reauth_on_ip_change: bool,
    /// When false (default), KEEP heartbeat is the authoritative liveness signal
    /// (prevents transient captive-portal 204 redirects from causing reauth storms).
    pub kick_probe: bool,
    /// Custom KEEP heartbeat interval in seconds (15..=480). `0` = follow the server-provided `keep-retry`.
    pub keep_interval: u32,
    /// When true (default), a stale DHCP lease detected as repeated link-unreachable
    /// probes triggers one automatic `ifdown`+`ifup` of the leg's logical interface.
    pub auto_renew_lease: bool,
    /// Optional override for the public egress-IP echo endpoint queried by the
    /// daemon and `esurfing-dialer public-ip`. Empty = built-in HTTP echo list
    /// (`ip.3322.net`, `members.3322.org`, `ip.sb`).
    pub public_ip_url: String,
    #[serde(default)]
    pub log_level: Option<String>,
    pub debug: bool,
    pub persist_session: bool,
}

impl Default for LegConfig {
    fn default() -> Self {
        Self {
            leg: "wan".to_string(),
            iface: "wan".to_string(),
            bind_fwmark: None,
            bind_source_ip: String::new(),
            user: String::new(),
            password: String::new(),
            sms_code: String::new(),
            mac: String::new(),
            portal_auto_login: false,
            portal_url: String::new(),
            portal_user: String::new(),
            portal_password: String::new(),
            user_agent: constants::DEFAULT_USER_AGENT.to_string(),
            legacy_user_agent: constants::DEFAULT_LEGACY_USER_AGENT.to_string(),
            captive_url: constants::DEFAULT_CAPTIVE_URL.to_string(),
            reauth_on_ip_change: true,
            kick_probe: false,
            keep_interval: 0,
            auto_renew_lease: true,
            public_ip_url: String::new(),
            log_level: None,
            debug: false,
            persist_session: false,
        }
    }
}

pub const KEEP_INTERVAL_MIN: u32 = 15;
pub const KEEP_INTERVAL_MAX: u32 = 480;

/// Normalizes a user-provided keep interval: `0` stays `0` (follow server), otherwise clamp to 15..=480.
pub fn normalize_keep_interval(v: u32) -> u32 {
    if v == 0 {
        0
    } else {
        v.clamp(KEEP_INTERVAL_MIN, KEEP_INTERVAL_MAX)
    }
}

impl LegConfig {
    /// `Some(seconds)` when a custom interval is configured, `None` to follow the server.
    pub fn keep_interval_override(&self) -> Option<u32> {
        match normalize_keep_interval(self.keep_interval) {
            0 => None,
            v => Some(v),
        }
    }

    pub fn has_credentials(&self) -> bool {
        !self.user.trim().is_empty() && !self.password.is_empty()
    }

    pub fn effective_portal_user(&self) -> &str {
        if self.portal_user.trim().is_empty() {
            &self.user
        } else {
            &self.portal_user
        }
    }

    pub fn effective_portal_password(&self) -> &str {
        if self.portal_password.is_empty() {
            &self.password
        } else {
            &self.portal_password
        }
    }

    pub fn status_path(&self) -> String {
        format!("/tmp/run/esurfing-dialer-{}.json", sanitize_leg(&self.leg))
    }

    pub fn pid_path(&self) -> String {
        format!("/tmp/run/esurfing-dialer-{}.pid", sanitize_leg(&self.leg))
    }

    pub fn sms_path(&self) -> String {
        format!("/tmp/run/esurfing-dialer-{}.sms", sanitize_leg(&self.leg))
    }

    pub fn session_path(&self) -> String {
        let name = sanitize_leg(&self.leg);
        if self.persist_session {
            format!("/etc/esurfing-dialer/session-{name}.json")
        } else {
            format!("/tmp/run/esurfing-dialer-{name}.session.json")
        }
    }

    pub fn load_json(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("read config '{}' failed: {e}", path.display()))?;
        let mut cfg: LegConfig = serde_json::from_str(&text)
            .map_err(|e| format!("parse config '{}' failed: {e}", path.display()))?;
        if cfg.user_agent.trim().is_empty() {
            cfg.user_agent = constants::DEFAULT_USER_AGENT.to_string();
        }
        if cfg.legacy_user_agent.trim().is_empty() {
            cfg.legacy_user_agent = constants::DEFAULT_LEGACY_USER_AGENT.to_string();
        }
        if cfg.captive_url.trim().is_empty() {
            cfg.captive_url = constants::DEFAULT_CAPTIVE_URL.to_string();
        }
        if !cfg.debug {
            if let Some(ref lvl) = cfg.log_level {
                if lvl.trim().eq_ignore_ascii_case("debug") {
                    cfg.debug = true;
                }
            }
        }
        Ok(cfg)
    }

    pub fn load_uci(leg: &str) -> Result<Self, String> {
        let mut cfg = LegConfig {
            leg: leg.to_string(),
            iface: leg.to_string(),
            ..Default::default()
        };
        if let Some(v) = uci_get(leg, "iface") {
            cfg.iface = v;
        }
        if let Some(v) = uci_get(leg, "fwmark") {
            cfg.bind_fwmark = parse_fwmark(&v);
        }
        if let Some(v) = uci_get(leg, "user") {
            cfg.user = v;
        }
        if let Some(v) = uci_get(leg, "password") {
            cfg.password = v;
        }
        if let Some(v) = uci_get(leg, "sms_code") {
            cfg.sms_code = v;
        }
        if let Some(v) = uci_get(leg, "mac") {
            cfg.mac = v;
        }
        if let Some(v) = uci_get(leg, "portal_auto_login") {
            cfg.portal_auto_login = parse_bool(&v);
        }
        if let Some(v) = uci_get(leg, "portal_url") {
            cfg.portal_url = v;
        }
        if let Some(v) = uci_get(leg, "portal_user") {
            cfg.portal_user = v;
        }
        if let Some(v) = uci_get(leg, "portal_password") {
            cfg.portal_password = v;
        }
        if let Some(v) = uci_get(leg, "user_agent") {
            if !v.is_empty() {
                cfg.user_agent = v;
            }
        }
        if let Some(v) = uci_get(leg, "legacy_user_agent") {
            if !v.is_empty() {
                cfg.legacy_user_agent = v;
            }
        }
        if let Some(v) = uci_get(leg, "captive_url") {
            if !v.is_empty() {
                cfg.captive_url = v;
            }
        }
        if let Some(v) = uci_get(leg, "reauth_on_ip_change") {
            cfg.reauth_on_ip_change = parse_bool(&v);
        }
        if let Some(v) = uci_get(leg, "kick_probe") {
            cfg.kick_probe = parse_bool(&v);
        }
        if let Some(v) = uci_get(leg, "keep_interval") {
            cfg.keep_interval = v.trim().parse::<u32>().map(normalize_keep_interval).unwrap_or(0);
        }
        if let Some(v) = uci_get(leg, "auto_renew_lease") {
            cfg.auto_renew_lease = parse_bool(&v);
        }
        if let Some(v) = uci_get(leg, "public_ip_url") {
            cfg.public_ip_url = v.trim().to_string();
        }
        if let Some(v) = uci_get(leg, "debug") {
            cfg.debug = parse_bool(&v);
        }
        if let Some(v) = uci_get(leg, "persist_session") {
            cfg.persist_session = parse_bool(&v);
        }
        Ok(cfg)
    }
}

pub fn sanitize_leg(leg: &str) -> String {
    let s: String = leg
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if s.is_empty() {
        "wan".to_string()
    } else {
        s
    }
}

pub fn parse_fwmark(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

fn deserialize_opt_fwmark<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum FwMarkValue {
        Int(u32),
        Str(String),
        Null,
    }
    match Option::<FwMarkValue>::deserialize(deserializer)? {
        None | Some(FwMarkValue::Null) => Ok(None),
        Some(FwMarkValue::Int(n)) => Ok(Some(n)),
        Some(FwMarkValue::Str(s)) => {
            if s.trim().is_empty() {
                Ok(None)
            } else {
                parse_fwmark(&s)
                    .map(Some)
                    .ok_or_else(|| serde::de::Error::custom(format!("invalid fwmark '{s}'")))
            }
        }
    }
}

fn parse_bool(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn uci_get(leg: &str, key: &str) -> Option<String> {
    let out = std::process::Command::new("uci")
        .args(["-q", "get", &format!("esurfing-dialer.{leg}.{key}")])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_decimal_and_hex_fwmark() {
        assert_eq!(parse_fwmark("0x400"), Some(1024));
        assert_eq!(parse_fwmark("0X100"), Some(256));
        assert_eq!(parse_fwmark("1024"), Some(1024));
        assert_eq!(parse_fwmark(""), None);
    }

    #[test]
    fn sanitizes_leg_names() {
        assert_eq!(sanitize_leg("mv1"), "mv1");
        assert_eq!(sanitize_leg("../bad"), "bad");
        assert_eq!(sanitize_leg(""), "wan");
    }

    #[test]
    fn parses_legacy_go_json_config() {
        let json = r#"{
            "user": "3120000000",
            "password": "secret",
            "sms_code": "",
            "log_level": "debug",
            "bind_interface": "mv1",
            "bind_source_ip": "",
            "bind_fwmark": "0x200",
            "legacy_user_agent": "CCTP/android64_vpn/2089",
            "portal_auto_login": true,
            "portal_mac": "b8:60:61:53:7c:2b",
            "portal_url": "http://172.17.18.2:9092/portal/",
            "portal_user": "3120000000",
            "portal_password": "secret"
        }"#;
        let mut cfg: LegConfig = serde_json::from_str(json).expect("parse legacy Go json");
        if !cfg.debug {
            if let Some(ref lvl) = cfg.log_level {
                if lvl.trim().eq_ignore_ascii_case("debug") {
                    cfg.debug = true;
                }
            }
        }
        assert_eq!(cfg.iface, "mv1");
        assert_eq!(cfg.bind_fwmark, Some(0x200));
        assert_eq!(cfg.mac, "b8:60:61:53:7c:2b");
        assert!(cfg.portal_auto_login);
        assert!(!cfg.kick_probe, "kick_probe must default to false");
        assert!(cfg.debug);
    }

    #[test]
    fn keep_interval_is_clamped_or_follows_server() {
        assert_eq!(normalize_keep_interval(0), 0);
        assert_eq!(normalize_keep_interval(1), 15);
        assert_eq!(normalize_keep_interval(15), 15);
        assert_eq!(normalize_keep_interval(300), 300);
        assert_eq!(normalize_keep_interval(9999), 480);
        let mut c = LegConfig::default();
        assert_eq!(c.keep_interval_override(), None);
        c.keep_interval = 120;
        assert_eq!(c.keep_interval_override(), Some(120));
        let j: LegConfig = serde_json::from_str(r#"{"keep_interval": 600}"#).unwrap();
        assert_eq!(j.keep_interval_override(), Some(480));
    }

    #[test]
    fn parses_numeric_and_empty_fwmark_in_json() {
        let c1: LegConfig = serde_json::from_str(r#"{"bind_fwmark": 256}"#).unwrap();
        assert_eq!(c1.bind_fwmark, Some(256));
        let c2: LegConfig = serde_json::from_str(r#"{"bind_fwmark": ""}"#).unwrap();
        assert_eq!(c2.bind_fwmark, None);
        let c3: LegConfig = serde_json::from_str(r#"{"bind_fwmark": null}"#).unwrap();
        assert_eq!(c3.bind_fwmark, None);
    }
}
