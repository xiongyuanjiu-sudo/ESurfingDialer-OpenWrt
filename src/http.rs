//! Lightweight pure-Rust HTTP/1.1 client backed by `socket2`.
//! Supports `SO_BINDTODEVICE`, `SO_MARK` (fwmark), source IPv4 binding, zero proxy,
//! cookie jar, manual redirects, chunked decoding, 1 MiB body cap, and optional `rustls` TLS.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use url::Url;

use esurfing_core::crypto::utils::{md5_hex_lower, sha256_hex_lower};
use esurfing_core::protocol::constants;
use esurfing_core::protocol::state::DialerState;

use crate::logger::Logger;
use crate::net_info::parse_ipv4;

#[derive(Debug, Clone)]
pub struct DialerHttpResponse {
    pub body: Vec<u8>,
    pub final_url: Url,
    pub status_code: u16,
    #[allow(dead_code)]
    pub content_type: String,
    pub error_code: String,
    #[allow(dead_code)]
    pub sub_error: String,
}

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("server supplied a dynamic ZSM module (Error-Code={})", .0.error_code)]
    DynamicZsmModule(DialerHttpResponse),
    #[error("{0}")]
    Message(String),
}

#[derive(Clone)]
pub struct DialerHttpClient {
    state: Arc<RwLock<DialerState>>,
    logger: Logger,
    local_ipv4: Option<String>,
    bind_iface: Option<String>,
    bind_fwmark: Option<u32>,
    cookies: Arc<Mutex<HashMap<String, String>>>,
    #[cfg(feature = "tls")]
    tls_config: Arc<rustls::ClientConfig>,
}

impl DialerHttpClient {
    pub fn new(
        state: Arc<RwLock<DialerState>>,
        logger: Logger,
        local_ipv4: Option<String>,
        bind_iface: Option<String>,
        bind_fwmark: Option<u32>,
    ) -> Result<Self, String> {
        #[cfg(feature = "tls")]
        let tls_config = {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let provider = rustls::crypto::ring::default_provider();
            Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                    .with_safe_default_protocol_versions()
                    .map_err(|e| format!("TLS protocol versions init failed: {e}"))?
                    .with_root_certificates(root_store)
                    .with_no_client_auth(),
            )
        };

        Ok(Self {
            state,
            logger,
            local_ipv4,
            bind_iface: bind_iface.filter(|s| !s.trim().is_empty()),
            bind_fwmark,
            cookies: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(feature = "tls")]
            tls_config,
        })
    }

    pub fn get_following_redirects(
        &self,
        raw_url: &str,
        max_redirects: usize,
        set_referrer: bool,
        browser_headers: bool,
        no_cache: bool,
        use_probe_timeout: bool,
    ) -> Result<DialerHttpResponse, String> {
        let mut current_url =
            Url::parse(raw_url).map_err(|e| format!("invalid URL '{raw_url}': {e}"))?;
        let mut previous_url: Option<String> = None;
        let (connect_t, io_t) = if use_probe_timeout {
            (Duration::from_secs(3), Duration::from_secs(4))
        } else {
            (
                Duration::from_secs(constants::HTTP_TIMEOUT_SECS),
                Duration::from_secs(constants::HTTP_TIMEOUT_SECS + 2),
            )
        };

        for hop in 0..=max_redirects {
            let mut headers: Vec<(String, String)> = Vec::new();
            if browser_headers {
                headers.push(("User-Agent".into(), constants::PORTAL_USER_AGENT.into()));
                headers.push(("Accept".into(), constants::PORTAL_ACCEPT.into()));
                headers.push(("Accept-Language".into(), "zh-CN,zh;q=0.9,en;q=0.8".into()));
            } else {
                let (ua, cid) = self.effective_ua_and_client_id();
                headers.push(("User-Agent".into(), ua));
                headers.push(("Accept".into(), constants::REQUEST_ACCEPT.into()));
                headers.push(("Client-ID".into(), sanitize_header_value(&cid)));
            }
            if no_cache {
                headers.push(("Cache-Control".into(), "no-cache, no-store".into()));
                headers.push(("Pragma".into(), "no-cache".into()));
            }
            if set_referrer {
                if let Some(ref prev) = previous_url {
                    headers.push(("Referer".into(), prev.clone()));
                }
            }
            if hop > 0 {
                self.push_cdc_headers(&mut headers);
            }

            let resp = self.send_once("GET", &current_url, &headers, &[], connect_t, io_t)?;
            self.store_cookies(&resp.headers);
            self.update_redirect_headers(&resp.headers);
            if (300..400).contains(&resp.status_code) && hop < max_redirects {
                if let Some(loc) = find_header(&resp.headers, "location").filter(|s| !s.is_empty()) {
                    previous_url = Some(current_url.to_string());
                    current_url = current_url
                        .join(loc)
                        .map_err(|e| format!("invalid redirect location '{loc}': {e}"))?;
                    continue;
                }
            }
            let err_code = find_header(&resp.headers, "error-code")
                .unwrap_or_default()
                .to_string();
            let sub_error = find_header(&resp.headers, "sub-error")
                .unwrap_or_default()
                .to_string();
            let content_type = find_header(&resp.headers, "content-type")
                .unwrap_or_default()
                .to_string();
            self.log_response_metadata(&current_url, resp.status_code, &err_code, &resp.body);
            return Ok(DialerHttpResponse {
                body: resp.body,
                final_url: current_url,
                status_code: resp.status_code,
                content_type,
                error_code: err_code,
                sub_error,
            });
        }
        Err("redirect loop exceeded".into())
    }

    pub fn post_cctp(
        &self,
        raw_url: &str,
        payload: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<DialerHttpResponse, HttpError> {
        self.post_cctp_inner(raw_url, payload, extra_headers, false)
    }

    pub fn post_cctp_fast(
        &self,
        raw_url: &str,
        payload: &str,
    ) -> Result<DialerHttpResponse, HttpError> {
        self.post_cctp_inner(raw_url, payload, &[], true)
    }

    fn post_cctp_inner(
        &self,
        raw_url: &str,
        payload: &str,
        extra_headers: &[(&str, &str)],
        use_fast_timeout: bool,
    ) -> Result<DialerHttpResponse, HttpError> {
        let resp = self
            .post_following_redirects_with_timeout(
                raw_url,
                payload,
                "application/x-www-form-urlencoded",
                true,
                extra_headers,
                constants::MAX_REDIRECTS,
                use_fast_timeout,
            )
            .map_err(HttpError::Message)?;
        if !(200..300).contains(&resp.status_code) {
            return Err(HttpError::Message(format!(
                "unexpected status: {}",
                resp.status_code
            )));
        }
        if resp.error_code == "200" {
            return Err(HttpError::DynamicZsmModule(resp));
        }
        Ok(resp)
    }

    pub fn post_following_redirects(
        &self,
        raw_url: &str,
        payload: &str,
        content_type: &str,
        include_common_cctp_headers: bool,
        extra_headers: &[(&str, &str)],
        max_redirects: usize,
    ) -> Result<DialerHttpResponse, String> {
        self.post_following_redirects_with_timeout(
            raw_url,
            payload,
            content_type,
            include_common_cctp_headers,
            extra_headers,
            max_redirects,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn post_following_redirects_with_timeout(
        &self,
        raw_url: &str,
        payload: &str,
        content_type: &str,
        include_common_cctp_headers: bool,
        extra_headers: &[(&str, &str)],
        max_redirects: usize,
        use_fast_timeout: bool,
    ) -> Result<DialerHttpResponse, String> {
        let mut current_url =
            Url::parse(raw_url).map_err(|e| format!("invalid URL '{raw_url}': {e}"))?;
        let (connect_t, io_t) = if use_fast_timeout {
            (Duration::from_secs(3), Duration::from_secs(4))
        } else {
            (
                Duration::from_secs(constants::HTTP_TIMEOUT_SECS),
                Duration::from_secs(constants::HTTP_TIMEOUT_SECS + 2),
            )
        };

        for hop in 0..=max_redirects {
            let mut headers: Vec<(String, String)> =
                vec![("Content-Type".into(), content_type.into())];
            let mut algo_for_log = String::new();
            if include_common_cctp_headers {
                let (ua, cid, algo) = self.effective_cctp_headers();
                algo_for_log = algo.clone();
                headers.push(("User-Agent".into(), ua));
                headers.push(("Accept".into(), constants::REQUEST_ACCEPT.into()));
                headers.push(("CDC-Checksum".into(), md5_hex_lower(payload)));
                headers.push(("Client-ID".into(), sanitize_header_value(&cid)));
                headers.push(("Algo-ID".into(), sanitize_header_value(&algo)));
            }
            for &(k, v) in extra_headers {
                headers.push((k.into(), sanitize_header_value(v)));
            }
            if hop > 0 {
                self.push_cdc_headers(&mut headers);
            }

            self.log_request_metadata("POST", &current_url, payload.as_bytes(), &algo_for_log);
            let resp = self.send_once(
                "POST",
                &current_url,
                &headers,
                payload.as_bytes(),
                connect_t,
                io_t,
            )?;
            self.store_cookies(&resp.headers);
            if (300..400).contains(&resp.status_code) {
                self.update_redirect_headers(&resp.headers);
                if hop < max_redirects {
                    if let Some(loc) =
                        find_header(&resp.headers, "location").filter(|s| !s.is_empty())
                    {
                        current_url = current_url
                            .join(loc)
                            .map_err(|e| format!("invalid redirect location '{loc}': {e}"))?;
                        continue;
                    }
                }
            }
            let err_code = find_header(&resp.headers, "error-code")
                .unwrap_or_default()
                .to_string();
            let sub_error = find_header(&resp.headers, "sub-error")
                .unwrap_or_default()
                .to_string();
            let content_type = find_header(&resp.headers, "content-type")
                .unwrap_or_default()
                .to_string();
            self.log_response_metadata(&current_url, resp.status_code, &err_code, &resp.body);
            return Ok(DialerHttpResponse {
                body: resp.body,
                final_url: current_url,
                status_code: resp.status_code,
                content_type,
                error_code: err_code,
                sub_error,
            });
        }
        Err("redirect loop exceeded".into())
    }

    /// Plain GET for auxiliary (non-CCTP) lookups such as public-IP echo services.
    /// Uses short timeouts, follows up to `max_redirects` redirects, and does NOT
    /// touch the CCTP cookie jar or the dialer state.
    pub fn get_auxiliary_text(&self, raw_url: &str, max_redirects: usize) -> Result<String, String> {
        let mut current_url =
            Url::parse(raw_url).map_err(|e| format!("invalid URL '{raw_url}': {e}"))?;
        let connect_t = Duration::from_secs(3);
        let io_t = Duration::from_secs(4);
        for hop in 0..=max_redirects {
            let headers: Vec<(String, String)> = vec![
                ("User-Agent".into(), "esurfing-dialer".into()),
                ("Accept".into(), "*/*".into()),
                ("Connection".into(), "close".into()),
            ];
            let resp = self.send_once_ex("GET", &current_url, &headers, &[], connect_t, io_t, false)?;
            if (300..400).contains(&resp.status_code) && hop < max_redirects {
                if let Some(loc) = find_header(&resp.headers, "location").filter(|s| !s.is_empty()) {
                    current_url = current_url
                        .join(loc)
                        .map_err(|e| format!("invalid redirect location '{loc}': {e}"))?;
                    continue;
                }
            }
            if !(200..300).contains(&resp.status_code) {
                return Err(format!("unexpected status: {}", resp.status_code));
            }
            return String::from_utf8(resp.body).map_err(|e| format!("invalid utf8 body: {e}"));
        }
        Err("redirect loop exceeded".into())
    }

    pub fn execute_get_raw(
        &self,
        raw_url: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<DialerHttpResponse, String> {
        let url = Url::parse(raw_url).map_err(|e| format!("invalid URL '{raw_url}': {e}"))?;
        let headers: Vec<(String, String)> = extra_headers
            .iter()
            .map(|&(k, v)| (k.into(), sanitize_header_value(v)))
            .collect();
        let resp = self.send_once(
            "GET",
            &url,
            &headers,
            &[],
            Duration::from_secs(constants::HTTP_TIMEOUT_SECS),
            Duration::from_secs(constants::HTTP_TIMEOUT_SECS + 2),
        )?;
        self.store_cookies(&resp.headers);
        let err_code = find_header(&resp.headers, "error-code")
            .unwrap_or_default()
            .to_string();
        let sub_error = find_header(&resp.headers, "sub-error")
            .unwrap_or_default()
            .to_string();
        let content_type = find_header(&resp.headers, "content-type")
            .unwrap_or_default()
            .to_string();
        self.log_response_metadata(&url, resp.status_code, &err_code, &resp.body);
        Ok(DialerHttpResponse {
            body: resp.body,
            final_url: url,
            status_code: resp.status_code,
            content_type,
            error_code: err_code,
            sub_error,
        })
    }

    pub fn execute_post_raw(
        &self,
        raw_url: &str,
        body: Vec<u8>,
        extra_headers: &[(&str, &str)],
    ) -> Result<DialerHttpResponse, String> {
        let url = Url::parse(raw_url).map_err(|e| format!("invalid URL '{raw_url}': {e}"))?;
        let headers: Vec<(String, String)> = extra_headers
            .iter()
            .map(|&(k, v)| (k.into(), sanitize_header_value(v)))
            .collect();
        let resp = self.send_once(
            "POST",
            &url,
            &headers,
            &body,
            Duration::from_secs(constants::HTTP_TIMEOUT_SECS),
            Duration::from_secs(constants::HTTP_TIMEOUT_SECS + 2),
        )?;
        self.store_cookies(&resp.headers);
        let err_code = find_header(&resp.headers, "error-code")
            .unwrap_or_default()
            .to_string();
        let sub_error = find_header(&resp.headers, "sub-error")
            .unwrap_or_default()
            .to_string();
        let content_type = find_header(&resp.headers, "content-type")
            .unwrap_or_default()
            .to_string();
        self.log_response_metadata(&url, resp.status_code, &err_code, &resp.body);
        Ok(DialerHttpResponse {
            body: resp.body,
            final_url: url,
            status_code: resp.status_code,
            content_type,
            error_code: err_code,
            sub_error,
        })
    }

    fn send_once(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: &[u8],
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<RawHttpResponse, String> {
        self.send_once_ex(method, url, headers, body, connect_timeout, io_timeout, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn send_once_ex(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: &[u8],
        connect_timeout: Duration,
        io_timeout: Duration,
        with_cookies: bool,
    ) -> Result<RawHttpResponse, String> {
        let scheme = url.scheme();
        let is_https = match scheme {
            "http" => false,
            "https" => true,
            other => return Err(format!("unsupported URL scheme '{other}'")),
        };
        let host = url
            .host_str()
            .ok_or_else(|| format!("URL missing host: {}", safe_url(url)))?;
        let default_port = if is_https { 443 } else { 80 };
        let port = url.port().unwrap_or(default_port);

        let tcp = self.connect_bound_tcp(host, port, connect_timeout, io_timeout)?;

        let mut req = Vec::with_capacity(512 + body.len());
        let path_q = match url.query() {
            Some(q) if !q.is_empty() => format!("{}?{q}", url.path()),
            _ => {
                if url.path().is_empty() {
                    "/".to_string()
                } else {
                    url.path().to_string()
                }
            }
        };
        let host_hdr = if (is_https && port == 443) || (!is_https && port == 80) {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        let _ = write!(req, "{method} {path_q} HTTP/1.1\r\nHost: {host_hdr}\r\n");
        for (k, v) in headers {
            let _ = write!(req, "{k}: {v}\r\n");
        }
        if with_cookies {
            if let Some(cookie_hdr) = self.build_cookie_header() {
                let _ = write!(req, "Cookie: {cookie_hdr}\r\n");
            }
        }
        if !body.is_empty() || method == "POST" {
            let _ = write!(req, "Content-Length: {}\r\n", body.len());
        }
        req.extend_from_slice(b"Connection: close\r\n\r\n");
        req.extend_from_slice(body);

        if is_https {
            #[cfg(feature = "tls")]
            {
                let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
                    .map_err(|_| format!("invalid TLS server name '{host}'"))?;
                let conn = rustls::ClientConnection::new(self.tls_config.clone(), server_name)
                    .map_err(|e| format!("TLS init failed: {e}"))?;
                let mut stream = rustls::StreamOwned::new(conn, tcp);
                stream
                    .write_all(&req)
                    .map_err(|e| format!("HTTPS write {} failed: {e}", safe_url(url)))?;
                let _ = stream.flush();
                read_http_response(&mut stream)
                    .map_err(|e| format!("HTTPS read {} failed: {e}", safe_url(url)))
            }
            #[cfg(not(feature = "tls"))]
            {
                let _ = tcp;
                Err(format!(
                    "HTTPS is disabled in this no-TLS build: {}",
                    safe_url(url)
                ))
            }
        } else {
            let mut tcp = tcp;
            tcp.write_all(&req)
                .map_err(|e| format!("HTTP write {} failed: {e}", safe_url(url)))?;
            let _ = tcp.flush();
            read_http_response(&mut tcp)
                .map_err(|e| format!("HTTP read {} failed: {e}", safe_url(url)))
        }
    }

    fn connect_bound_tcp(
        &self,
        host: &str,
        port: u16,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<std::net::TcpStream, String> {
        let addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|e| format!("DNS resolve {host}:{port} failed: {e}"))?
            .filter(SocketAddr::is_ipv4)
            .collect();
        let Some(target) = addrs.first().copied() else {
            return Err(format!("no IPv4 address resolved for {host}:{port}"));
        };

        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
            .map_err(|e| format!("create socket failed: {e}"))?;

        #[cfg(target_os = "linux")]
        {
            if let Some(ref iface) = self.bind_iface {
                socket
                    .bind_device(Some(iface.as_bytes()))
                    .map_err(|e| format!("SO_BINDTODEVICE({iface}) failed: {e}"))?;
            }
            if let Some(mark) = self.bind_fwmark {
                socket
                    .set_mark(mark)
                    .map_err(|e| format!("SO_MARK(0x{mark:x}) failed: {e}"))?;
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&self.bind_iface, &self.bind_fwmark);
        }

        if let Some(ip) = self.local_ipv4.as_deref().and_then(parse_ipv4) {
            socket
                .bind(&SocketAddr::new(ip, 0).into())
                .map_err(|e| format!("bind source IP {ip} failed: {e}"))?;
        }

        socket
            .connect_timeout(&target.into(), connect_timeout)
            .map_err(|e| format!("connect {host}:{port} failed: {e}"))?;
        let stream: std::net::TcpStream = socket.into();
        let _ = stream.set_read_timeout(Some(io_timeout));
        let _ = stream.set_write_timeout(Some(io_timeout));
        Ok(stream)
    }

    fn effective_ua_and_client_id(&self) -> (String, String) {
        let g = self.state.read().expect("state lock");
        let ua = if g.user_agent.trim().is_empty() {
            constants::DEFAULT_USER_AGENT.to_string()
        } else {
            g.user_agent.clone()
        };
        (ua, g.client_id.clone())
    }

    fn effective_cctp_headers(&self) -> (String, String, String) {
        let g = self.state.read().expect("state lock");
        let ua = if g.user_agent.trim().is_empty() {
            constants::DEFAULT_USER_AGENT.to_string()
        } else {
            g.user_agent.clone()
        };
        (ua, g.client_id.clone(), g.algo_id.clone())
    }

    fn push_cdc_headers(&self, headers: &mut Vec<(String, String)>) {
        let g = self.state.read().expect("state lock");
        if !g.school_id.is_empty() {
            headers.push(("CDC-SchoolId".into(), g.school_id.clone()));
        }
        if !g.domain.is_empty() {
            headers.push(("CDC-Domain".into(), g.domain.clone()));
        }
        if !g.area.is_empty() {
            headers.push(("CDC-Area".into(), g.area.clone()));
        }
    }

    fn update_redirect_headers(&self, headers: &[(String, String)]) {
        let area = find_header(headers, "area").unwrap_or_default();
        let school_id = find_header(headers, "schoolid").unwrap_or_default();
        let domain = find_header(headers, "domain").unwrap_or_default();
        if area.is_empty() && school_id.is_empty() && domain.is_empty() {
            return;
        }
        let mut g = self.state.write().expect("state lock");
        if !area.is_empty() {
            g.area = area.to_string();
        }
        if !school_id.is_empty() {
            g.school_id = school_id.to_string();
        }
        if !domain.is_empty() {
            g.domain = domain.to_string();
        }
    }

    fn store_cookies(&self, headers: &[(String, String)]) {
        let Ok(mut jar) = self.cookies.lock() else {
            return;
        };
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("set-cookie") {
                if let Some(pair) = v.split(';').next() {
                    if let Some((ck, cv)) = pair.split_once('=') {
                        jar.insert(ck.trim().to_string(), cv.trim().to_string());
                    }
                }
            }
        }
    }

    fn build_cookie_header(&self) -> Option<String> {
        let jar = self.cookies.lock().ok()?;
        if jar.is_empty() {
            return None;
        }
        let s = jar
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        Some(s)
    }

    fn log_request_metadata(&self, method: &str, url: &Url, bytes: &[u8], algo: &str) {
        let sha = sha256_hex_lower(bytes);
        let short_sha = &sha[..12.min(sha.len())];
        let via = self.local_ipv4.as_deref().unwrap_or("default");
        self.logger.debug(format!(
            "HTTP {method} {} via={via} bytes={} sha={short_sha} algo={algo}",
            safe_url(url),
            bytes.len()
        ));
    }

    fn log_response_metadata(&self, url: &Url, status: u16, err_code: &str, data: &[u8]) {
        let sha = sha256_hex_lower(data);
        let short_sha = &sha[..12.min(sha.len())];
        self.logger.debug(format!(
            "HTTP RESP {} status={status} errCode={err_code} bytes={} sha={short_sha}",
            safe_url(url),
            data.len()
        ));
    }
}

struct RawHttpResponse {
    status_code: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn read_http_response<R: Read>(stream: &mut R) -> Result<RawHttpResponse, String> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .map_err(|e| format!("read status line: {e}"))?;
    if n == 0 {
        return Err("empty HTTP response".into());
    }
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: '{}'", status_line.trim()))?;

    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        let len = reader
            .read_line(&mut line)
            .map_err(|e| format!("read header: {e}"))?;
        if len == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let body = if status_code == 204 || status_code == 304 {
        Vec::new()
    } else if find_header(&headers, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        read_chunked_body(&mut reader)?
    } else if let Some(cl) = find_header(&headers, "content-length")
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        if cl > constants::MAX_RESPONSE_BODY_BYTES {
            return Err("response body exceeds 1 MiB limit".into());
        }
        let mut buf = vec![0u8; cl];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("read fixed body: {e}"))?;
        buf
    } else {
        let mut out = Vec::new();
        let mut limited = reader.take((constants::MAX_RESPONSE_BODY_BYTES + 1) as u64);
        limited
            .read_to_end(&mut out)
            .map_err(|e| format!("read body: {e}"))?;
        if out.len() > constants::MAX_RESPONSE_BODY_BYTES {
            return Err("response body exceeds 1 MiB limit".into());
        }
        out
    };

    Ok(RawHttpResponse {
        status_code,
        headers,
        body,
    })
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|e| format!("read chunk size: {e}"))?;
        if n == 0 {
            break;
        }
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid chunk size '{hex}'"))?;
        if chunk_len == 0 {
            break;
        }
        if out.len() + chunk_len > constants::MAX_RESPONSE_BODY_BYTES {
            return Err("response body exceeds 1 MiB limit".into());
        }
        let mut chunk = vec![0u8; chunk_len];
        reader
            .read_exact(&mut chunk)
            .map_err(|e| format!("read chunk data: {e}"))?;
        out.extend_from_slice(&chunk);
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf);
    }
    Ok(out)
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .rev()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn safe_url(url: &Url) -> String {
    let host = url.host_str().unwrap_or("");
    format!("{}://{}{}", url.scheme(), host, url.path())
}

fn sanitize_header_value(value: &str) -> String {
    value
        .trim()
        .chars()
        .filter(|&ch| ch != '\r' && ch != '\n' && (ch as u32) >= 0x20 && (ch as u32) != 0x7F)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parses_chunked_http_response() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nError-Code: 200\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut cur = Cursor::new(&raw[..]);
        let resp = read_http_response(&mut cur).expect("parse chunked");
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.body, b"hello world");
        assert_eq!(find_header(&resp.headers, "error-code"), Some("200"));
    }

    #[test]
    fn parses_204_response() {
        let raw = b"HTTP/1.1 204 No Content\r\n\r\n";
        let mut cur = Cursor::new(&raw[..]);
        let resp = read_http_response(&mut cur).expect("parse 204");
        assert_eq!(resp.status_code, 204);
        assert!(resp.body.is_empty());
    }
}
