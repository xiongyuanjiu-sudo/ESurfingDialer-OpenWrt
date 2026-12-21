use std::collections::HashSet;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use chrono::Utc;
use serde_json::{json, Value};
use url::Url;

use esurfing_core::protocol::constants;
use esurfing_core::protocol::portal_parser::{
    decode_portal_response, parse_portal_hidden_fields, url_decode_form,
};

use crate::connectivity::{
    extract_html_or_js_redirect, is_byod_redirect, is_standalone_portal, query_param,
};
use crate::http::DialerHttpClient;
use crate::net_info::{extract_mac_from_url, normalize_mac};

enum PortalEntry {
    ClassicForm {
        entry_url: Url,
        page_html: String,
    },
    ByodTemplate {
        target_url: Url,
        byod_url: Url,
        shop_id_e: String,
        wlannasid: String,
        resolved_mac: String,
    },
}

pub struct PortalClient<'a> {
    http: &'a DialerHttpClient,
    captive_url: String,
    on_diag: Box<dyn Fn(String) + 'a>,
}

impl<'a> PortalClient<'a> {
    pub fn new(
        http: &'a DialerHttpClient,
        captive_url: String,
        on_diag: impl Fn(String) + 'a,
    ) -> Self {
        Self {
            http,
            captive_url,
            on_diag: Box::new(on_diag),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn portal_login(
        &self,
        raw_portal_url: &str,
        user: &str,
        password: &str,
        user_ip: &str,
        mac: &str,
        detected_device_mac: &str,
        cached_byod_url: &str,
    ) -> Result<String, String> {
        let trimmed = raw_portal_url.trim();
        if trimmed.is_empty() {
            return Err("portal URL is empty".into());
        }
        let configured_url =
            Url::parse(trimmed).map_err(|_| "invalid portal URL".to_string())?;
        let cached = Url::parse(cached_byod_url.trim()).ok();

        match self.resolve_portal_entry(&configured_url, cached.as_ref())? {
            PortalEntry::ByodTemplate {
                target_url,
                byod_url,
                shop_id_e,
                wlannasid,
                resolved_mac,
            } => self.perform_byod_template_login(
                &target_url,
                &byod_url,
                &shop_id_e,
                &wlannasid,
                &resolved_mac,
                user,
                password,
                mac,
                detected_device_mac,
            ),
            PortalEntry::ClassicForm {
                entry_url,
                page_html,
            } => self.perform_classic_portal_login(
                &entry_url,
                &page_html,
                user,
                password,
                user_ip,
                mac,
                detected_device_mac,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn perform_byod_template_login(
        &self,
        target_url: &Url,
        byod_url: &Url,
        shop_id_e: &str,
        wlannasid: &str,
        resolved_mac: &str,
        user: &str,
        password: &str,
        mac: &str,
        detected_device_mac: &str,
    ) -> Result<String, String> {
        let trimmed_user = user.trim();
        if trimmed_user.is_empty() || password.is_empty() {
            return Err("网页 Portal 账号或密码为空，请先在账号页填写".into());
        }

        let hp = if target_url.scheme() == "https" {
            "0"
        } else {
            "1"
        };
        let mut init_url = target_url.clone();
        init_url.set_path("/byod/byodrs/login/init");
        init_url.set_query(None);
        init_url
            .query_pairs_mut()
            .append_pair("hp", hp)
            .append_pair("_", &Utc::now().timestamp_millis().to_string());

        let init_resp = self.http.execute_get_raw(
            init_url.as_str(),
            &[
                ("User-Agent", constants::PORTAL_USER_AGENT),
                ("Accept", "application/json, text/javascript, */*; q=0.01"),
                ("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8"),
                ("X-Requested-With", "XMLHttpRequest"),
                ("Referer", target_url.as_str()),
                ("Cache-Control", "no-cache, no-store"),
            ],
        )?;
        if !(200..300).contains(&init_resp.status_code) {
            return Err(format!("BYOD login/init 状态异常: {}", init_resp.status_code));
        }
        let init_json: serde_json::Map<String, Value> = serde_json::from_slice(&init_resp.body)
            .map_err(|_| "BYOD login/init 返回非 JSON".to_string())?;

        let init_code = json_str(&init_json, "code");
        let init_err_msg = json_str(&init_json, "errormsg");
        if init_code == "-1" || (!init_err_msg.is_empty() && init_err_msg != "success") {
            let msg = {
                let m = json_str(&init_json, "msg");
                if m.is_empty() {
                    init_err_msg
                } else {
                    m
                }
            };
            return Err(format!("BYOD login/init 拒绝: {msg}"));
        }

        let default_service_id = resolve_default_service_id(&init_json);
        let encoded_pwd = imc_byod_base64_with_chinese(password);

        let payload = json!({
            "userName": trimmed_user,
            "userPassword": encoded_pwd,
            "serviceSuffixId": default_service_id,
            "dynamicPwdAuth": false,
            "code": "",
            "codeTime": "",
            "validateCode": "",
            "licenseCode": json_str(&init_json, "licenseCode"),
            "userGroupId": json_str(&init_json, "userGroupId"),
            "validationType": json_str(&init_json, "validationType"),
            "guestManagerId": json_str(&init_json, "guestManagerId"),
            "shopIdE": shop_id_e,
            "wlannasid": wlannasid,
        });

        let mut login_url = target_url.clone();
        login_url.set_path("/byod/byodrs/login/defaultLogin");
        login_url.set_query(None);

        let login_resp = self.http.execute_post_raw(
            login_url.as_str(),
            payload.to_string().into_bytes(),
            &[
                ("Content-Type", "application/json; charset=UTF-8"),
                ("User-Agent", constants::PORTAL_USER_AGENT),
                ("Accept", "application/json, text/javascript, */*; q=0.01"),
                ("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8"),
                ("X-Requested-With", "XMLHttpRequest"),
                ("Referer", target_url.as_str()),
                ("Cache-Control", "no-cache, no-store"),
            ],
        )?;
        if !(200..300).contains(&login_resp.status_code) {
            return Err(format!(
                "BYOD defaultLogin 状态异常: {}",
                login_resp.status_code
            ));
        }
        let login_json: serde_json::Map<String, Value> = serde_json::from_slice(&login_resp.body)
            .map_err(|_| "BYOD defaultLogin 返回非 JSON".to_string())?;
        let code = json_str(&login_json, "code");
        let msg = json_str(&login_json, "msg");
        if code != "0" {
            let reason = if msg.is_empty() { "认证失败" } else { &msg };
            return Err(format!("BYOD 登录被拒绝 (code={code}): {reason}"));
        }

        if let Some(Value::Object(data_obj)) = login_json.get("data") {
            let result_url = json_str(data_obj, "url");
            let is_third_party = json_str(data_obj, "isThirdpartUrl") == "true";
            if is_third_party && !result_url.trim().is_empty() {
                let resolved = target_url
                    .join(&result_url)
                    .map(|u| u.to_string())
                    .unwrap_or(result_url);
                let _ = self.http.get_following_redirects(
                    &resolved,
                    constants::MAX_REDIRECTS,
                    true,
                    true,
                    true,
                    true,
                );
            }
        }

        Ok(normalize_mac(Some(mac))
            .or_else(|| normalize_mac(Some(resolved_mac)))
            .or_else(|| extract_mac_from_url(byod_url))
            .or_else(|| normalize_mac(Some(detected_device_mac)))
            .unwrap_or_default())
    }

    #[allow(clippy::too_many_arguments)]
    fn perform_classic_portal_login(
        &self,
        entry_url: &Url,
        page_html: &str,
        user: &str,
        password: &str,
        user_ip: &str,
        mac: &str,
        detected_device_mac: &str,
    ) -> Result<String, String> {
        let base_path = format!("{}/", entry_url.path().trim_end_matches('/'));
        let entry_referrer = entry_url.as_str();

        let mut form = parse_portal_hidden_fields(page_html);
        set_form_field(&mut form, "userName", user.trim());
        set_form_field(&mut form, "userPwd", &B64_STD.encode(password.as_bytes()));
        if !user_ip.is_empty() {
            set_form_field(&mut form, "userip", user_ip);
        }

        let explicit_mac = normalize_mac(Some(mac));
        let form_mac = get_form_field(&form, "usermac").and_then(|s| normalize_mac(Some(s)));
        let url_mac = extract_mac_from_url(entry_url);
        let local_mac = normalize_mac(Some(detected_device_mac));

        let resolved_mac = explicit_mac
            .clone()
            .or(form_mac)
            .or(url_mac)
            .or(local_mac)
            .unwrap_or_default();

        if let Some(m) = explicit_mac {
            set_form_field(&mut form, "usermac", &m);
        } else if get_form_field(&form, "usermac")
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
            && !resolved_mac.is_empty()
        {
            set_form_field(&mut form, "usermac", &resolved_mac);
        }

        if get_form_field(&form, "language")
            .map(str::is_empty)
            .unwrap_or(true)
        {
            set_form_field(&mut form, "language", "Chinese");
        }
        if get_form_field(&form, "pwdMode")
            .map(str::is_empty)
            .unwrap_or(true)
        {
            set_form_field(&mut form, "pwdMode", "0");
        }
        if get_form_field(&form, "dcPwdNeedEncrypt")
            .map(str::is_empty)
            .unwrap_or(true)
        {
            set_form_field(&mut form, "dcPwdNeedEncrypt", "1");
        }

        let mut pws_url = entry_url.clone();
        pws_url.set_path(&format!("{}/pws", base_path.trim_end_matches('/')));
        pws_url.set_query(None);
        pws_url
            .query_pairs_mut()
            .append_pair("t", "li")
            .append_pair("ifEmailAuth", "false");

        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in &form {
            serializer.append_pair(k, v);
        }
        let body = serializer.finish().into_bytes();

        let resp = self.http.execute_post_raw(
            pws_url.as_str(),
            body,
            &[
                ("User-Agent", constants::PORTAL_USER_AGENT),
                ("Accept", constants::PORTAL_ACCEPT),
                ("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8"),
                ("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8"),
                ("X-Requested-With", "XMLHttpRequest"),
                ("Referer", entry_referrer),
            ],
        )?;
        if !(200..300).contains(&resp.status_code) {
            return Err(format!("portal login status: {}", resp.status_code));
        }

        let result = decode_portal_response(&resp.body)?;
        if result.error_number != "1" {
            if result.error_number.is_empty() {
                return Err("portal login returned no result".into());
            }
            let mut details = Vec::new();
            if !result.error_code.is_empty() {
                details.push(format!("code {}", result.error_code));
            }
            if !result.error_description.is_empty() {
                details.push(result.error_description);
            }
            return if details.is_empty() {
                Err(format!(
                    "portal login rejected (error number {})",
                    result.error_number
                ))
            } else {
                Err(format!(
                    "portal login rejected (error number {}: {})",
                    result.error_number,
                    details.join("; ")
                ))
            };
        }

        if !result.portal_link.is_empty() {
            let mut cont_url = entry_url.clone();
            cont_url.set_path(&format!(
                "{}/page/afterLogin.jsp",
                base_path.trim_end_matches('/')
            ));
            cont_url.set_query(None);
            cont_url
                .query_pairs_mut()
                .append_pair("pl", &result.portal_link)
                .append_pair("custompath", "")
                .append_pair("uamInitCustom", "0")
                .append_pair("uamInitLogo", "H3C")
                .append_pair("loginType", "3")
                .append_pair("v_is_selfLogin", "0")
                .append_pair("byodserverip", "")
                .append_pair("byodserverhttpport", "8080");

            let follow_resp = self.http.execute_get_raw(
                cont_url.as_str(),
                &[
                    ("User-Agent", constants::PORTAL_USER_AGENT),
                    ("Accept", constants::PORTAL_ACCEPT),
                    ("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8"),
                    ("Referer", entry_referrer),
                ],
            )?;
            if !(200..300).contains(&follow_resp.status_code) {
                return Err(format!(
                    "portal continuation status: {}",
                    follow_resp.status_code
                ));
            }
        }

        Ok(resolved_mac)
    }

    fn resolve_portal_entry(
        &self,
        configured_url: &Url,
        cached_byod_url: Option<&Url>,
    ) -> Result<PortalEntry, String> {
        let mut diag_notes = Vec::new();
        let mut tried_byod_keys = HashSet::new();

        if let Some(cached) = cached_byod_url {
            if is_byod_redirect(cached) {
                tried_byod_keys.insert(cached.path().to_string());
                if let Some(entry) = self.resolve_byod_init_flow(configured_url, cached, &mut diag_notes) {
                    return Ok(entry);
                }
                if let Some(entry) = self.try_forwarded_portal_urls(configured_url, cached, &mut diag_notes) {
                    return Ok(entry);
                }
            }
        }

        let mut candidates = Vec::new();
        for c in [
            self.captive_url.as_str(),
            "http://189.cn",
            configured_url.as_str(),
        ] {
            if !c.trim().is_empty() && !candidates.iter().any(|x| x == c) {
                candidates.push(c.to_string());
            }
        }

        let mut last_error: Option<String> = None;
        let mut byod_url_captured: Option<Url> = cached_byod_url.cloned();

        for candidate in candidates {
            match self.http.get_following_redirects(
                &candidate,
                constants::MAX_REDIRECTS,
                true,
                true,
                true,
                true,
            ) {
                Ok(mut resp) => {
                    for _ in 0..=2 {
                        if !(200..300).contains(&resp.status_code) {
                            last_error = Some(format!("portal page status: {}", resp.status_code));
                            break;
                        }
                        let html = String::from_utf8_lossy(&resp.body).into_owned();
                        if is_standalone_portal(&resp.final_url, &html) {
                            return Ok(PortalEntry::ClassicForm {
                                entry_url: resp.final_url,
                                page_html: html,
                            });
                        }
                        if is_byod_redirect(&resp.final_url) {
                            byod_url_captured = Some(resp.final_url.clone());
                            if tried_byod_keys.insert(resp.final_url.path().to_string()) {
                                if let Some(entry) = self.resolve_byod_init_flow(
                                    configured_url,
                                    &resp.final_url,
                                    &mut diag_notes,
                                ) {
                                    return Ok(entry);
                                }
                                if let Some(entry) = self.try_forwarded_portal_urls(
                                    configured_url,
                                    &resp.final_url,
                                    &mut diag_notes,
                                ) {
                                    return Ok(entry);
                                }
                            }
                        }
                        let Some(next_url) = extract_html_or_js_redirect(&resp.final_url, &html)
                        else {
                            last_error = Some(format!(
                                "portal page does not contain a login form ({})",
                                resp.final_url
                            ));
                            break;
                        };
                        if next_url == resp.final_url.to_string() {
                            last_error = Some(format!(
                                "portal page does not contain a login form ({})",
                                resp.final_url
                            ));
                            break;
                        }
                        match self.http.get_following_redirects(
                            &next_url,
                            constants::MAX_REDIRECTS,
                            true,
                            true,
                            true,
                            true,
                        ) {
                            Ok(next_resp) => resp = next_resp,
                            Err(e) => {
                                last_error = Some(e);
                                break;
                            }
                        }
                    }
                }
                Err(e) => last_error = Some(e),
            }
        }

        if let Some(captured) = byod_url_captured {
            let mut dedup = Vec::new();
            for n in diag_notes {
                if !dedup.contains(&n) {
                    dedup.push(n);
                }
            }
            let summary = if dedup.is_empty() {
                "无响应".to_string()
            } else {
                dedup.join(" | ")
            };
            return Err(format!(
                "BYOD ({}) 未能获取登录表单; {summary}",
                captured.path()
            ));
        }

        Err(last_error.unwrap_or_else(|| "portal page is unavailable".into()))
    }

    fn resolve_byod_init_flow(
        &self,
        configured_url: &Url,
        byod_url: &Url,
        diag_notes: &mut Vec<String>,
    ) -> Option<PortalEntry> {
        let mut init_url = byod_url.clone();
        init_url.set_path("/byod/byodrs/init");
        init_url.set_query(None);
        init_url
            .query_pairs_mut()
            .append_pair("wlannasid", &query_param(byod_url, "wlannasid").unwrap_or_default())
            .append_pair("usermac", &query_param(byod_url, "usermac").unwrap_or_default())
            .append_pair("userurl", &query_param(byod_url, "userurl").unwrap_or_default())
            .append_pair("userip", &query_param(byod_url, "userip").unwrap_or_default())
            .append_pair("ssid", &query_param(byod_url, "ssid").unwrap_or_default())
            .append_pair("_", &Utc::now().timestamp_millis().to_string());

        let init_resp = match self.http.execute_get_raw(
            init_url.as_str(),
            &[
                ("User-Agent", constants::PORTAL_USER_AGENT),
                ("Accept", "application/json, text/javascript, */*; q=0.01"),
                ("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8"),
                ("X-Requested-With", "XMLHttpRequest"),
                ("Referer", byod_url.as_str()),
                ("Cache-Control", "no-cache, no-store"),
            ],
        ) {
            Ok(r) => r,
            Err(err) => {
                diag_notes.push(format!("byodrs/init->ERR({err})"));
                (self.on_diag)(format!("BYOD 初始化请求失败: {err}"));
                return None;
            }
        };

        if !(200..300).contains(&init_resp.status_code) {
            diag_notes.push(format!("byodrs/init->HTTP {}", init_resp.status_code));
            (self.on_diag)(format!(
                "BYOD 初始化返回异常状态: HTTP {}",
                init_resp.status_code
            ));
            return None;
        }

        let body_str = String::from_utf8_lossy(&init_resp.body).trim().to_string();
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&body_str) else {
            let short: String = body_str.chars().take(120).collect();
            diag_notes.push(format!("byodrs/init->非JSON({short})"));
            return None;
        };

        let code = json_str(&root, "code");
        let msg = json_str(&root, "msg");
        let data_obj = root.get("data").and_then(Value::as_object);
        let raw_target_url = data_obj.map(|d| json_str(d, "url")).unwrap_or_default();
        let mac_info = data_obj
            .and_then(|d| d.get("byodMacRegistInfo"))
            .and_then(Value::as_object);
        let wlannasid = mac_info.map(|m| json_str(m, "wlannasid")).unwrap_or_default();
        let shop_id_e = mac_info.map(|m| json_str(m, "shopIdE")).unwrap_or_default();
        let resolved_mac = mac_info.map(|m| json_str(m, "mac")).unwrap_or_default();

        (self.on_diag)(format!(
            "BYOD init 结果: code={code}, wlannasid={}, url={}",
            if wlannasid.is_empty() { "-" } else { &wlannasid },
            if raw_target_url.is_empty() { "-" } else { &raw_target_url }
        ));

        if raw_target_url.trim().is_empty() {
            diag_notes.push(format!("byodrs/init(code={code},msg={msg},no-url)"));
            return None;
        }

        let mut target_url = byod_url
            .join(&raw_target_url)
            .or_else(|_| configured_url.join(&raw_target_url))
            .ok()?;

        let existing_keys: HashSet<String> = target_url
            .query_pairs()
            .map(|(k, _)| k.into_owned())
            .collect();
        let byod_pairs: Vec<(String, String)> = byod_url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        {
            let mut qp = target_url.query_pairs_mut();
            for (k, v) in &byod_pairs {
                if !existing_keys.contains(k) {
                    qp.append_pair(k, v);
                }
            }
            if !wlannasid.is_empty()
                && !existing_keys.contains("wlannasid")
                && !byod_pairs.iter().any(|(k, _)| k == "wlannasid")
            {
                qp.append_pair("wlannasid", &wlannasid);
            }
            if !existing_keys.contains("nasRedirectUrl") {
                qp.append_pair("nasRedirectUrl", byod_url.as_str());
            }
        }

        let mut page_resp = match self.http.get_following_redirects(
            target_url.as_str(),
            constants::MAX_REDIRECTS,
            true,
            true,
            true,
            true,
        ) {
            Ok(r) => r,
            Err(err) => {
                diag_notes.push(format!("byodTarget->ERR({err})"));
                return None;
            }
        };

        for _ in 0..=2 {
            if !(200..300).contains(&page_resp.status_code) {
                diag_notes.push(format!("byodTarget->HTTP {}", page_resp.status_code));
                break;
            }
            let page_html = String::from_utf8_lossy(&page_resp.body).into_owned();
            if is_standalone_portal(&page_resp.final_url, &page_html) {
                return Some(PortalEntry::ClassicForm {
                    entry_url: page_resp.final_url,
                    page_html,
                });
            }
            if is_byod_template_page(&page_resp.final_url, &page_html) {
                return Some(PortalEntry::ByodTemplate {
                    target_url: page_resp.final_url,
                    byod_url: byod_url.clone(),
                    shop_id_e,
                    wlannasid,
                    resolved_mac,
                });
            }
            let err_info = decode_error_info_param(&page_resp.final_url);
            if err_info.is_empty() {
                diag_notes.push(format!("byodTarget->{}", page_resp.final_url.path()));
            } else {
                diag_notes.push(format!(
                    "byodTarget->{}(errorinfo={err_info})",
                    page_resp.final_url.path()
                ));
            }
            let Some(next_url) = extract_html_or_js_redirect(&page_resp.final_url, &page_html)
            else {
                break;
            };
            if next_url == page_resp.final_url.to_string() {
                break;
            }
            page_resp = self
                .http
                .get_following_redirects(&next_url, constants::MAX_REDIRECTS, true, true, true, true)
                .ok()?;
        }
        None
    }

    fn try_forwarded_portal_urls(
        &self,
        configured_url: &Url,
        byod_url: &Url,
        diag_notes: &mut Vec<String>,
    ) -> Option<PortalEntry> {
        let base_path = configured_url.path().trim_end_matches('/');
        let paths = [
            format!("{base_path}/"),
            format!("{base_path}/index_default.jsp"),
            format!("{base_path}/login.jsp"),
        ];
        let mut seen = HashSet::new();
        for path in paths {
            if !seen.insert(path.clone()) {
                continue;
            }
            let mut fwd = configured_url.clone();
            fwd.set_path(&path);
            if let Some(q) = byod_url.query() {
                fwd.set_query(Some(q));
                if let Some(user_ip) = query_param(byod_url, "userip").filter(|s| !s.is_empty()) {
                    if query_param(byod_url, "wlanuserip").is_none() {
                        fwd.query_pairs_mut().append_pair("wlanuserip", &user_ip);
                    }
                }
            }
            let mut fwd_resp = match self.http.get_following_redirects(
                fwd.as_str(),
                constants::MAX_REDIRECTS,
                true,
                true,
                true,
                true,
            ) {
                Ok(r) => r,
                Err(err) => {
                    diag_notes.push(format!("{}->ERR({err})", fwd.path()));
                    continue;
                }
            };
            for _ in 0..=2 {
                if !(200..300).contains(&fwd_resp.status_code) {
                    diag_notes.push(format!("{}->HTTP {}", fwd.path(), fwd_resp.status_code));
                    break;
                }
                let fwd_html = String::from_utf8_lossy(&fwd_resp.body).into_owned();
                if is_standalone_portal(&fwd_resp.final_url, &fwd_html) {
                    return Some(PortalEntry::ClassicForm {
                        entry_url: fwd_resp.final_url,
                        page_html: fwd_html,
                    });
                }
                let err_info = decode_error_info_param(&fwd_resp.final_url);
                if err_info.is_empty() {
                    diag_notes.push(format!("{}->{}", fwd.path(), fwd_resp.final_url.path()));
                } else {
                    diag_notes.push(format!(
                        "{}->{}(errorinfo={err_info})",
                        fwd.path(),
                        fwd_resp.final_url.path()
                    ));
                }
                let Some(next_url) = extract_html_or_js_redirect(&fwd_resp.final_url, &fwd_html)
                else {
                    break;
                };
                if next_url == fwd_resp.final_url.to_string() {
                    break;
                }
                match self.http.get_following_redirects(
                    &next_url,
                    constants::MAX_REDIRECTS,
                    true,
                    true,
                    true,
                    true,
                ) {
                    Ok(next_r) => fwd_resp = next_r,
                    Err(_) => break,
                }
            }
        }
        None
    }
}

fn resolve_default_service_id(init_json: &serde_json::Map<String, Value>) -> String {
    let default_id = json_str(init_json, "defaultServiceTypeId");
    let Some(Value::Array(list)) = init_json.get("serviceList") else {
        return "-1".into();
    };
    if list.is_empty() {
        return "-1".into();
    }
    if list.len() == 1 {
        if let Some(Value::Object(obj)) = list.first() {
            if json_str(obj, "value") == "-1" {
                return "-1".into();
            }
        }
    }
    if default_id.is_empty() {
        "-1".into()
    } else {
        default_id
    }
}

fn is_byod_template_page(url: &Url, html: &str) -> bool {
    let path = url.path().to_ascii_lowercase();
    let lower = html.to_ascii_lowercase();
    path.contains("/byod/view/")
        || lower.contains("templatepc.js")
        || lower.contains("id_authentication")
}

fn decode_error_info_param(url: &Url) -> String {
    let raw = query_param(url, "errorinfo")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if raw.is_empty() {
        return String::new();
    }
    let pad = (4 - raw.len() % 4) % 4;
    let b64 = format!("{raw}{}", "=".repeat(pad));
    if let Ok(bytes) = B64_STD.decode(b64.as_bytes()) {
        let decoded = String::from_utf8_lossy(&bytes);
        url_decode_form(&decoded)
    } else {
        raw.chars().take(80).collect()
    }
}

fn json_str(obj: &serde_json::Map<String, Value>, key: &str) -> String {
    match obj.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string().trim_matches('"').to_string(),
    }
}

fn set_form_field(form: &mut Vec<(String, String)>, key: &str, value: &str) {
    if let Some(entry) = form.iter_mut().find(|(k, _)| k == key) {
        entry.1 = value.to_string();
    } else {
        form.push((key.to_string(), value.to_string()));
    }
}

fn get_form_field<'a>(form: &'a [(String, String)], key: &str) -> Option<&'a str> {
    form.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

pub fn imc_byod_base64_with_chinese(input: &str) -> String {
    let mut iso_bytes = Vec::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        if ch == '\\' {
            iso_bytes.extend_from_slice(b"\\\\");
        } else if code <= 0xFF {
            iso_bytes.push(code as u8);
        } else {
            let escaped = format!("\\u{code:04X}");
            iso_bytes.extend_from_slice(escaped.as_bytes());
        }
    }
    B64_STD.encode(&iso_bytes)
}
