use std::sync::{Arc, OnceLock, RwLock};

use regex::Regex;
use url::Url;

use esurfing_core::protocol::constants;
use esurfing_core::protocol::portal_parser::parse_portal_config;
use esurfing_core::protocol::state::DialerState;
use esurfing_core::protocol::xml::extract_between_tags;

use crate::http::{DialerHttpClient, DialerHttpResponse};
use crate::net_info::extract_mac_from_url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectivityStatus {
    Success,
    RequireAuthorization,
    RequirePortalLogin,
    RequestError,
}

pub struct ConnectivityClient<'a> {
    state: Arc<RwLock<DialerState>>,
    http: &'a DialerHttpClient,
    captive_url: String,
}

impl<'a> ConnectivityClient<'a> {
    pub fn new(
        state: Arc<RwLock<DialerState>>,
        http: &'a DialerHttpClient,
        captive_url: String,
    ) -> Self {
        Self {
            state,
            http,
            captive_url,
        }
    }

    pub fn detect_connectivity(&self, override_url: Option<&str>) -> Result<ConnectivityStatus, String> {
        let target_url = override_url
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.captive_url);
        let resp = self.http.get_following_redirects(
            target_url,
            constants::MAX_REDIRECTS,
            false,
            false,
            true,
            true,
        )?;
        self.classify_response(&resp, is_204_probe_url(target_url), 3)
    }

    pub fn probe_portal_discovery(&self, url: &str) -> Result<ConnectivityStatus, String> {
        let resp = self.http.get_following_redirects(
            url,
            constants::MAX_REDIRECTS,
            false,
            false,
            true,
            true,
        )?;
        self.classify_response(&resp, true, 3)
    }

    fn classify_response(
        &self,
        resp: &DialerHttpResponse,
        strict_204_required: bool,
        remaining_js_hops: u8,
    ) -> Result<ConnectivityStatus, String> {
        if !(200..300).contains(&resp.status_code) {
            return Err(format!("unexpected status: {}", resp.status_code));
        }
        let body_text = String::from_utf8_lossy(&resp.body);
        let portal_config_raw = extract_between_tags(
            &body_text,
            constants::PORTAL_START,
            constants::PORTAL_END,
        );
        if !portal_config_raw.is_empty() {
            return self.parse_cctp_config(portal_config_raw);
        }

        if is_standalone_portal(&resp.final_url, &body_text) {
            let mut g = self.state.write().expect("state lock");
            g.auth_url.clear();
            g.ticket_url.clear();
            return Ok(ConnectivityStatus::RequirePortalLogin);
        }

        if remaining_js_hops > 0 && !body_text.trim().is_empty() {
            if let Some(next_url) = extract_html_or_js_redirect(&resp.final_url, &body_text) {
                if next_url != resp.final_url.to_string() {
                    let followed = self.http.get_following_redirects(
                        &next_url,
                        constants::MAX_REDIRECTS,
                        true,
                        false,
                        true,
                        strict_204_required,
                    )?;
                    return self.classify_response(
                        &followed,
                        strict_204_required,
                        remaining_js_hops - 1,
                    );
                }
            }
        }

        if is_byod_redirect(&resp.final_url) {
            self.sync_params_from_portal_url(&resp.final_url);
            let mut g = self.state.write().expect("state lock");
            g.last_captive_redirect_url = resp.final_url.to_string();
            g.auth_url.clear();
            g.ticket_url.clear();
            return Ok(ConnectivityStatus::RequirePortalLogin);
        }

        if resp.status_code == 204 && resp.body.is_empty() {
            return Ok(ConnectivityStatus::Success);
        }

        if strict_204_required {
            let preview = summarize_unexpected_html(&body_text, resp.final_url.as_str());
            return Err(format!(
                "探测返回 HTTP {}（{}B）{preview}",
                resp.status_code,
                resp.body.len()
            ));
        }

        Ok(ConnectivityStatus::Success)
    }

    fn sync_params_from_portal_url(&self, url: &Url) {
        let ip = query_param(url, "wlanuserip")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| query_param(url, "userip").filter(|s| !s.trim().is_empty()));
        let mac = extract_mac_from_url(url);
        if ip.is_some() || mac.is_some() {
            let mut g = self.state.write().expect("state lock");
            if let Some(v) = ip {
                g.user_ip = v;
            }
            if let Some(m) = mac {
                g.mac = m;
            }
        }
    }

    fn parse_cctp_config(&self, portal_config_raw: &str) -> Result<ConnectivityStatus, String> {
        let parsed = parse_portal_config(portal_config_raw);
        if parsed.auth_url.is_empty() || parsed.ticket_url.is_empty() {
            return Err("missing auth-url or ticket-url".into());
        }
        let ticket_http_url =
            Url::parse(&parsed.ticket_url).map_err(|_| "invalid ticket-url".to_string())?;
        let user_ip = query_param(&ticket_http_url, "wlanuserip").unwrap_or_default();
        let ac_ip = query_param(&ticket_http_url, "wlanacip").unwrap_or_default();
        if user_ip.is_empty() || ac_ip.is_empty() {
            return Err("missing wlanuserip or wlanacip".into());
        }

        let mut g = self.state.write().expect("state lock");
        g.auth_url = parsed.auth_url;
        g.ticket_url = parsed.ticket_url;
        for (k, v) in parsed.funcfg {
            g.set_extra_cfg_url(k, v);
        }
        g.user_ip = user_ip;
        g.ac_ip = ac_ip;
        Ok(ConnectivityStatus::RequireAuthorization)
    }

    pub fn detect_standalone_portal(&self, portal_url: &str) -> Result<bool, String> {
        let trimmed = portal_url.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        let mut resp = self.http.get_following_redirects(
            trimmed,
            constants::MAX_REDIRECTS,
            true,
            true,
            true,
            true,
        )?;
        for _ in 0..=2 {
            if !(200..300).contains(&resp.status_code) {
                return Ok(false);
            }
            let body_text = String::from_utf8_lossy(&resp.body);
            if is_standalone_portal(&resp.final_url, &body_text) {
                return Ok(true);
            }
            let Some(next_url) = extract_html_or_js_redirect(&resp.final_url, &body_text) else {
                return Ok(false);
            };
            if next_url == resp.final_url.to_string() {
                return Ok(false);
            }
            resp = self.http.get_following_redirects(
                &next_url,
                constants::MAX_REDIRECTS,
                true,
                true,
                true,
                false,
            )?;
        }
        Ok(false)
    }
}

pub fn query_param(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

pub fn is_204_probe_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("204") || lower.contains("generate_204")
}

pub fn is_byod_redirect(url: &Url) -> bool {
    let path = url.path().to_ascii_lowercase();
    path.contains("/byod/") || path.ends_with("/byod")
}

pub fn is_standalone_portal(url: &Url, body_text: &str) -> bool {
    let lower = body_text.to_ascii_lowercase();
    if is_portal_endpoint(url) {
        return lower.contains("id_username") || lower.contains("/portal/pws");
    }
    lower.contains("/portal/pws") && (lower.contains("id_username") || lower.contains("username"))
}

pub fn is_portal_endpoint(url: &Url) -> bool {
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let path = url.path().to_ascii_lowercase();
    host == "172.17.18.2" && path.starts_with("/portal")
}

pub fn extract_html_or_js_redirect(base_url: &Url, html: &str) -> Option<String> {
    static META_FWD: OnceLock<Regex> = OnceLock::new();
    static META_REV: OnceLock<Regex> = OnceLock::new();
    static JS_LOC: OnceLock<Regex> = OnceLock::new();
    static JS_CALL: OnceLock<Regex> = OnceLock::new();
    static FORM_ACTION: OnceLock<Regex> = OnceLock::new();
    static INLINE_PORTAL: OnceLock<Regex> = OnceLock::new();

    let meta_fwd = META_FWD.get_or_init(|| {
        Regex::new(r#"(?is)<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+content\s*=\s*["'][^"']*url\s*=\s*([^"'\s>]+)"#).unwrap()
    });
    let meta_rev = META_REV.get_or_init(|| {
        Regex::new(r#"(?is)<meta[^>]+content\s*=\s*["'][^"']*url\s*=\s*([^"'\s>]+)[^>]+http-equiv\s*=\s*["']?refresh["']?"#).unwrap()
    });
    let js_loc = JS_LOC.get_or_init(|| {
        Regex::new(r#"(?is)(?:(?:top|window|self|parent|document)\.)*location(?:\.href)?\s*=\s*["']([^"']+)["']"#).unwrap()
    });
    let js_call = JS_CALL.get_or_init(|| {
        Regex::new(r#"(?is)(?:(?:top|window|self|parent|document)\.)*location\.(?:replace|assign)\(\s*["']([^"']+)["']\s*\)"#).unwrap()
    });
    let form_action = FORM_ACTION
        .get_or_init(|| Regex::new(r#"(?is)<form[^>]+action\s*=\s*["']([^"']+)["']"#).unwrap());
    let inline_portal = INLINE_PORTAL.get_or_init(|| {
        Regex::new(r#"(?is)https?://[^\s"'<>]+?(?:wlanuserip|wlanacip|/portal|config\.campus|eportal|webauth)[^\s"'<>]*"#).unwrap()
    });

    let mut candidates = Vec::new();
    if let Some(m) = meta_fwd.captures(html).and_then(|c| c.get(1)) {
        candidates.push(m.as_str());
    }
    if let Some(m) = meta_rev.captures(html).and_then(|c| c.get(1)) {
        candidates.push(m.as_str());
    }
    if let Some(m) = js_loc.captures(html).and_then(|c| c.get(1)) {
        candidates.push(m.as_str());
    }
    if let Some(m) = js_call.captures(html).and_then(|c| c.get(1)) {
        candidates.push(m.as_str());
    }
    if html.to_ascii_lowercase().contains(".submit(") {
        if let Some(m) = form_action.captures(html).and_then(|c| c.get(1)) {
            candidates.push(m.as_str());
        }
    }
    if let Some(m) = inline_portal.find(html) {
        candidates.push(m.as_str());
    }

    for raw in candidates {
        let cleaned = raw.trim().replace("&amp;", "&");
        if cleaned.is_empty() || cleaned.to_ascii_lowercase().starts_with("javascript:") {
            continue;
        }
        if let Ok(resolved) = base_url.join(&cleaned) {
            return Some(resolved.to_string());
        }
    }
    None
}

fn summarize_unexpected_html(html: &str, final_url: &str) -> String {
    static TITLE_RE: OnceLock<Regex> = OnceLock::new();
    static URL_HINT_RE: OnceLock<Regex> = OnceLock::new();
    static WS_RE: OnceLock<Regex> = OnceLock::new();

    let title_re = TITLE_RE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
    let url_hint_re = URL_HINT_RE.get_or_init(|| Regex::new(r#"https?://[^\s"'<>]+"#).unwrap());
    let ws_re = WS_RE.get_or_init(|| Regex::new(r"\s+").unwrap());

    let title = title_re
        .captures(html)
        .and_then(|c| c.get(1))
        .map(|m| {
            let collapsed = ws_re.replace_all(m.as_str(), " ");
            collapsed.trim().chars().take(40).collect::<String>()
        })
        .unwrap_or_default();
    let url_hint = url_hint_re
        .find(html)
        .map(|m| m.as_str().chars().take(80).collect::<String>())
        .unwrap_or_default();

    let mut out = String::new();
    if !final_url.is_empty() {
        out.push_str(&format!(" [final={final_url}]"));
    }
    if !title.is_empty() {
        out.push_str(&format!(" [title={title}]"));
    }
    if !url_hint.is_empty() {
        out.push_str(&format!(" [hint={url_hint}]"));
    }
    out
}
