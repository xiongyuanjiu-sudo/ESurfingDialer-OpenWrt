use std::sync::{Arc, RwLock};

use esurfing_core::protocol::constants;
use esurfing_core::protocol::state::DialerState;
use esurfing_core::crypto::utils::md5_hex_upper;
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::http::DialerHttpClient;

#[derive(Serialize)]
struct SmsRequest<'a> {
    schoolid: &'a str,
    username: &'a str,
    timestamp: String,
    authenticator: String,
}

#[derive(Deserialize)]
struct SmsResponse {
    #[serde(default)]
    rescode: String,
}

pub struct SmsClient<'a> {
    state: Arc<RwLock<DialerState>>,
    http: &'a DialerHttpClient,
}

impl<'a> SmsClient<'a> {
    pub fn new(state: Arc<RwLock<DialerState>>, http: &'a DialerHttpClient) -> Self {
        Self { state, http }
    }

    pub fn check_verify_code_status(&self, username: &str) -> bool {
        self.request_verify_code(username, "QueryVerificateCodeStatus", "11062000")
    }

    pub fn get_verify_code(&self, username: &str) -> bool {
        self.request_verify_code(username, "QueryAuthCode", "0")
    }

    fn request_verify_code(&self, username: &str, req_type: &str, success_code: &str) -> bool {
        let (url, school_id) = {
            let g = self.state.read().expect("state lock");
            (
                g.get_extra_cfg_url(req_type).trim().to_string(),
                g.school_id.clone(),
            )
        };
        if url.is_empty() {
            return false;
        }
        let timestamp = Utc::now().timestamp_millis().to_string();
        let token = md5_hex_upper(&format!("{school_id}{timestamp}{}", constants::AUTH_KEY));
        let Ok(payload) = serde_json::to_string(&SmsRequest {
            schoolid: &school_id,
            username,
            timestamp,
            authenticator: token,
        }) else {
            return false;
        };

        let Ok(resp) = self.http.post_following_redirects(
            &url,
            &payload,
            "application/json",
            false,
            &[
                ("User-Agent", constants::DEFAULT_USER_AGENT),
                ("Accept", "okhttp/3.4.1"),
            ],
            constants::MAX_REDIRECTS,
        ) else {
            return false;
        };
        if !(200..300).contains(&resp.status_code) {
            return false;
        }
        serde_json::from_slice::<SmsResponse>(&resp.body)
            .map(|r| r.rescode == success_code)
            .unwrap_or(false)
    }
}
