use std::fs;
use std::path::Path;

use esurfing_core::protocol::constants;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LegConfig {
    pub leg: String,
    pub iface: String,
    pub bind_fwmark: Option<u32>,
    pub user: String,
    pub password: String,
    pub sms_code: String,
    pub mac: String,
    pub portal_auto_login: bool,
    pub portal_url: String,
    pub portal_user: String,
    pub portal_password: String,
    pub user_agent: String,
    pub legacy_user_agent: String,
    pub captive_url: String,
    pub reauth_on_ip_change: bool,
    pub debug: bool,
    pub persist_session: bool,
}

impl Default for LegConfig {
    fn default() -> Self {
        Self {
            leg: "wan".to_string(),
            iface: "wan".to_string(),
            bind_fwmark: None,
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
            debug: false,
            persist_session: false,
        }
    }
}

impl LegConfig {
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
}
