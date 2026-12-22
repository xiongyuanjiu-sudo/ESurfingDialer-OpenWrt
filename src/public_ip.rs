//! Public egress IP lookup for status display.
//!
//! The interface IPv4 (e.g. `100.2.x.x`) is the campus DHCP address, which is
//! NOT the address the internet sees: the real egress IP is whatever the campus
//! NAT/BRAS presents to external services. This module queries a few plain-HTTP
//! echo endpoints bound to the leg's interface/fwmark/source IP and extracts the
//! IPv4 address from the response body.

use std::sync::OnceLock;

use regex::Regex;

use crate::http::DialerHttpClient;

/// Interval between public-IP refresh attempts while the leg is online.
pub const PUBLIC_IP_REFRESH_SECS: i64 = 60;

/// Plain-HTTP echo endpoints tried in order (work on HTTP-only builds too).
pub const PUBLIC_IP_SOURCES: [&str; 3] = [
    "http://ip.3322.net",
    "http://members.3322.org/dyndns/getip",
    "http://ip.sb",
];

/// Candidate sources: user-configured URL first (if any), then the built-ins,
/// de-duplicated while preserving order.
pub fn candidate_sources(configured: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let cfg = configured.trim();
    if !cfg.is_empty() {
        out.push(cfg.to_string());
    }
    for s in PUBLIC_IP_SOURCES {
        if !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
    }
    out
}

/// Extract the first plausible public IPv4 address from an echo response body.
/// Private / loopback / link-local / multicast / unspecified addresses are skipped.
pub fn extract_ipv4(body: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b").unwrap());
    for cap in re.captures_iter(body) {
        let Some(m) = cap.get(1) else { continue };
        let Ok(ip) = m.as_str().parse::<std::net::Ipv4Addr>() else {
            continue;
        };
        if ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_private()
            || ip.is_broadcast()
            || ip.is_multicast()
        {
            continue;
        }
        return Some(ip.to_string());
    }
    None
}

/// Query the public egress IP through the leg-bound HTTP client.
/// Returns `(ip, source_url)` on success.
pub fn query_public_ip(
    client: &DialerHttpClient,
    configured_url: &str,
) -> Result<(String, String), String> {
    let mut last_err = String::from("no source available");
    for url in candidate_sources(configured_url) {
        match client.get_auxiliary_text(&url, 3) {
            Ok(body) => match extract_ipv4(&body) {
                Some(ip) => return Ok((ip, url)),
                None => last_err = format!("{url}: 响应中未找到 IPv4"),
            },
            Err(e) => last_err = format!("{url}: {e}"),
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ipv4_from_plain_and_textual_bodies() {
        assert_eq!(extract_ipv4("119.133.7.201\n").as_deref(), Some("119.133.7.201"));
        assert_eq!(
            extract_ipv4("当前 IP：119.133.5.226  来自于：中国 广东 江门 电信").as_deref(),
            Some("119.133.5.226")
        );
        assert_eq!(extract_ipv4("<html><body>no address here</body></html>"), None);
        assert_eq!(extract_ipv4(""), None);
        // Private / loopback candidates are skipped, next public one wins.
        assert_eq!(
            extract_ipv4("gateway 192.168.1.1 127.0.0.1 10.0.0.1 172.16.0.1 8.8.8.8").as_deref(),
            Some("8.8.8.8")
        );
    }

    #[test]
    fn candidate_sources_prefers_configured_and_dedups() {
        let d = candidate_sources("");
        assert_eq!(d.first().map(String::as_str), Some(PUBLIC_IP_SOURCES[0]));
        assert_eq!(d.len(), PUBLIC_IP_SOURCES.len());
        let c = candidate_sources(" http://ip.3322.net ");
        assert_eq!(c.len(), PUBLIC_IP_SOURCES.len());
        let c2 = candidate_sources("http://example.test/ip");
        assert_eq!(c2.first().map(String::as_str), Some("http://example.test/ip"));
        assert_eq!(c2.len(), PUBLIC_IP_SOURCES.len() + 1);
    }
}
