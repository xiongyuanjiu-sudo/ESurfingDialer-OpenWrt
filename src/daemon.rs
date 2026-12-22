//! OpenWrt multi-leg CCTP + optional H3C Portal daemon loop.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{Datelike, Utc};
use esurfing_core::crypto::utils::sha256_hex_lower;
use esurfing_core::protocol::constants;
use esurfing_core::protocol::link_health::{
    external_online_message, is_link_unreachable_error, link_unreachable_message,
    PORTAL_LOGGED_RETRY_SECS,
};
use esurfing_core::protocol::session::SessionManager;
use esurfing_core::protocol::state::DialerState;
use esurfing_core::protocol::xml::{
    build_heartbeat_payload, build_login_payload, build_term_payload, build_ticket_payload,
    extract_tag, summarize_login_failure,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::connectivity::{ConnectivityClient, ConnectivityStatus};
use crate::http::{DialerHttpClient, HttpError};
use crate::logger::Logger;
use crate::net_info::{normalize_mac, query_interface, InterfaceSnapshot};
use crate::portal::PortalClient;
use crate::public_ip;
use crate::sms::SmsClient;
use crate::uci::LegConfig;

const MAX_SESSION_AGE_MS: i64 = 12 * 60 * 60 * 1000;

pub struct SignalFlags {
    pub stop: AtomicBool,
    pub reauth: AtomicBool,
    pub keep: AtomicBool,
    pub reload: AtomicBool,
}

impl Default for SignalFlags {
    fn default() -> Self {
        Self {
            stop: AtomicBool::new(false),
            reauth: AtomicBool::new(false),
            keep: AtomicBool::new(false),
            reload: AtomicBool::new(false),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub leg: String,
    pub iface: String,
    pub connected: bool,
    pub logged: bool,
    pub phase: String,
    pub message: String,
    pub ipv4: String,
    pub mac: String,
    pub gateway_ip: String,
    pub algo: String,
    pub dynamic_zsm: bool,
    pub user_ip: String,
    pub ac_ip: String,
    pub keep_host: String,
    pub keep_interval_sec: u32,
    pub server_keep_sec: u32,
    pub keep_custom: bool,    pub next_keep_remaining_sec: u32,
    pub keep_success_count: u32,
    pub last_keep_at_ms: i64,
    pub last_keep_latency_ms: u64,
    pub connected_since_ms: i64,
    pub retry_count: u32,
    pub pending_sms: bool,
    /// Public egress IP observed through the internet echo endpoint (NOT the campus
    /// DHCP address in `ipv4`). Empty until the leg has internet access and the
    /// background lookup has completed.
    #[serde(default)]
    pub public_ip: String,
    #[serde(default)]
    pub public_ip_at_ms: i64,
    /// Number of automatic stale-lease renewals (ifdown+ifup) performed by the daemon.
    #[serde(default)]
    pub auto_renew_count: u32,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct PersistedSession {
    active: bool,
    account_hash: String,
    client_id: String,
    algo_id: String,
    is_dynamic: bool,
    mac: String,
    host_name: String,
    user_agent: String,
    ticket: String,
    user_ip: String,
    ac_ip: String,
    school_id: String,
    domain: String,
    area: String,
    keep_url: String,
    term_url: String,
    keep_retry_sec: u32,
    last_keep_at_ms: i64,
    connected_since_ms: i64,
    keep_success_count: u32,
    iface: String,
    saved_at_ms: i64,
}

pub struct DaemonRunner {
    cfg: LegConfig,
    /// True when the leg config came from UCI, so SIGHUP can hot-reload runtime options.
    reloadable: bool,
    logger: Logger,
    signals: Arc<SignalFlags>,
    state: Arc<RwLock<DialerState>>,
    session: SessionManager,

    keep_url: String,
    term_url: String,
    keep_retry_sec: u32,
    last_keep_at_ms: i64,
    last_keep_latency_ms: u64,
    connected_since_ms: i64,
    keep_success_count: u32,
    retry_count: u32,
    next_keep_trigger: &'static str,

    portal_logged: bool,
    /// Wall-clock ms of the last standalone-portal success (or last proof of
    /// progress such as direct internet access). 0 when `portal_logged` is off.
    portal_logged_at_ms: i64,
    standalone_portal_probed: bool,
    external_online_iface: Option<String>,
    last_external_recheck_ms: i64,
    last_kick_probe_at_ms: i64,
    /// Consecutive link-unreachable probe cycles (drives exponential backoff).
    link_unreachable_count: u32,
    /// Automatic stale-lease recovery state.
    auto_renew_attempts: u32,
    auto_renew_last_attempt_ms: i64,
    /// Background public-IP lookup state.
    public_ip_slot: Arc<Mutex<Option<Result<(String, String), String>>>>,
    public_ip_inflight: Arc<AtomicBool>,
    public_ip_query_ipv4: String,
    last_public_ip_query_ms: i64,

    bound_iface: Option<String>,
    bound_ipv4: Option<String>,
    bound_http: Option<DialerHttpClient>,
    last_iface_snap: InterfaceSnapshot,
    last_iface_poll: Instant,
    last_loop_wall_ms: i64,
    status: DaemonStatus,
}

impl DaemonRunner {
    pub fn new(cfg: LegConfig, logger: Logger, signals: Arc<SignalFlags>) -> Self {
        let now_ms = Utc::now().timestamp_millis();
        let status = DaemonStatus {
            leg: cfg.leg.clone(),
            iface: cfg.iface.clone(),
            phase: "Starting".into(),
            message: "正在初始化".into(),
            updated_at_ms: now_ms,
            ..Default::default()
        };
        let mut runner = Self {
            cfg,
            logger,
            signals,
            state: Arc::new(RwLock::new(DialerState::default())),
            session: SessionManager::new(),
            keep_url: String::new(),
            term_url: String::new(),
            keep_retry_sec: 0,
            reloadable: false,
            last_keep_at_ms: 0,
            last_keep_latency_ms: 0,
            connected_since_ms: 0,
            keep_success_count: 0,
            retry_count: 0,
            next_keep_trigger: "自动",
            portal_logged: false,
            portal_logged_at_ms: 0,
            standalone_portal_probed: false,
            external_online_iface: None,
            last_external_recheck_ms: 0,
            last_kick_probe_at_ms: 0,
            link_unreachable_count: 0,
            auto_renew_attempts: 0,
            auto_renew_last_attempt_ms: 0,
            public_ip_slot: Arc::new(Mutex::new(None)),
            public_ip_inflight: Arc::new(AtomicBool::new(false)),
            public_ip_query_ipv4: String::new(),
            last_public_ip_query_ms: 0,
            bound_iface: None,
            bound_ipv4: None,
            bound_http: None,
            last_iface_snap: InterfaceSnapshot::default(),
            last_iface_poll: Instant::now() - Duration::from_secs(10),
            last_loop_wall_ms: now_ms,
            status,
        };
        runner.warn_if_clock_unsynced();
        runner.poll_interface(true);
        if !runner.try_restore_session() {
            {
                let mut g = runner.state.write().unwrap();
                let prev_mac = g.mac.clone();
                g.init_random_identity(&runner.cfg.user_agent);
                // Preserve MAC already synced from poll_interface(true) so startup doesn't re-log the same change.
                if !prev_mac.is_empty() {
                    g.mac = prev_mac;
                }
            }
            let det = runner.last_iface_snap.mac.clone();
            let cfg_mac = runner.cfg.mac.clone();
            runner.sync_preferred_mac(det.as_deref(), Some(&cfg_mac));
        } else {
            runner
                .logger
                .info("已恢复上次 CCTP 会话，将立即发送 KEEP 心跳核验");
        }
        runner
    }

    pub fn set_reloadable(&mut self, v: bool) {
        self.reloadable = v;
    }

    /// Effective KEEP interval: custom value (15..=480) when configured, otherwise the server's `keep-retry`.
    fn effective_keep_sec(&self) -> u32 {
        self.cfg.keep_interval_override().unwrap_or(self.keep_retry_sec)
    }

    fn warn_if_keep_exceeds_server(&self) {
        if let Some(custom) = self.cfg.keep_interval_override() {
            if self.keep_retry_sec > 0 && custom > self.keep_retry_sec {
                self.logger.warn(format!(
                    "自定义保活间隔 {custom}s 大于服务端要求 {}s，服务端可能判定超时并踢下线；如出现重登请改小或设为 0（跟随服务端）",
                    self.keep_retry_sec
                ));
            }
        }
    }

    fn handle_reload(&mut self) {
        if !self.reloadable {
            self.logger.info("收到 SIGHUP，但当前使用 JSON 配置，忽略热更新");
            return;
        }
        match LegConfig::load_uci(&self.cfg.leg) {
            Ok(new_cfg) => {
                let old = self.cfg.keep_interval;
                self.cfg.keep_interval = new_cfg.keep_interval;
                self.cfg.kick_probe = new_cfg.kick_probe;
                self.cfg.auto_renew_lease = new_cfg.auto_renew_lease;
                let public_ip_changed = self.cfg.public_ip_url != new_cfg.public_ip_url;
                self.cfg.public_ip_url = new_cfg.public_ip_url;
                self.logger.info(format!(
                    "收到 SIGHUP，已热更新: keep_interval {old} -> {} (生效 {}s{})，kick_probe={}，auto_renew_lease={}",
                    self.cfg.keep_interval,
                    self.effective_keep_sec(),
                    if self.cfg.keep_interval_override().is_none() { "，跟随服务端" } else { "" },
                    self.cfg.kick_probe,
                    self.cfg.auto_renew_lease
                ));
                if public_ip_changed {
                    // Force a fresh egress-IP lookup with the new endpoint next tick.
                    self.last_public_ip_query_ms = 0;
                }
                self.warn_if_keep_exceeds_server();
                let online = self.state.read().unwrap().logged && self.session.is_initialized;
                if online {
                    self.sync_status_online();
                }
            }
            Err(e) => self.logger.warn(format!("SIGHUP 热更新失败: {e}")),
        }
    }

    pub fn run(&mut self) {
        self.write_pid();
        self.logger.info(format!(
            "守护进程启动: leg={} iface={} fwmark={:?} portal={} kick_probe={}",
            self.cfg.leg,
            self.cfg.iface,
            self.cfg.bind_fwmark.map(|m| format!("0x{m:x}")),
            self.cfg.portal_auto_login,
            self.cfg.kick_probe
        ));

        loop {
            if self.signals.stop.load(Ordering::SeqCst) {
                self.logger.info("收到停止信号，正在优雅下线");
                break;
            }
            if self.signals.reauth.swap(false, Ordering::SeqCst) {
                self.logger.info("收到 SIGUSR1，触发重新探测与认证");
                self.external_online_iface = None;
                self.standalone_portal_probed = false;
                self.clear_portal_latch();
                self.link_unreachable_count = 0;
                self.state.write().unwrap().logged = false;
                self.retry_count = 0;
                self.poll_interface(true);
            }
            if self.signals.keep.swap(false, Ordering::SeqCst) {
                self.send_keep_manual();
            }
            if self.signals.reload.swap(false, Ordering::SeqCst) {
                self.handle_reload();
            }

            let now_wall_ms = Utc::now().timestamp_millis();
            let wall_delta = (now_wall_ms - self.last_loop_wall_ms).abs();
            self.last_loop_wall_ms = now_wall_ms;
            if wall_delta > 20_000 {
                self.logger.info(format!(
                    "检测到系统时钟/休眠跳变（{}s），重置连接池并刷新状态",
                    wall_delta / 1000
                ));
                self.release_http_client();
                self.poll_interface(true);
                if self.state.read().unwrap().logged && self.session.is_initialized {
                    self.last_keep_at_ms = 0;
                    self.next_keep_trigger = "唤醒核验";
                    self.last_kick_probe_at_ms = 0;
                }
            } else if self.last_iface_poll.elapsed() >= Duration::from_secs(2) {
                self.poll_interface(false);
            }

            let sleep_dur = self.step();
            self.flush_status();

            // Interruptible short sleep so SIGTERM/SIGUSR1/SIGUSR2 respond immediately.
            let mut waited = Duration::ZERO;
            let chunk = Duration::from_millis(200);
            while waited < sleep_dur {
                if self.signals.stop.load(Ordering::SeqCst)
                    || self.signals.reauth.load(Ordering::SeqCst)
                    || self.signals.keep.load(Ordering::SeqCst)
                    || self.signals.reload.load(Ordering::SeqCst)
                {
                    break;
                }
                let step = chunk.min(sleep_dur - waited);
                thread::sleep(step);
                waited += step;
            }
        }

        self.shutdown_logout();
    }

    fn shutdown_logout(&mut self) {
        if self.session.is_initialized && !self.term_url.is_empty() {
            match self.send_term() {
                Ok(()) => self.logger.info("下线 TERM 已发送"),
                Err(e) => self.logger.warn(format!("下线 TERM 失败: {e}")),
            }
        }
        self.reset_session();
        self.clear_session_file();
        self.release_http_client();
        self.status.logged = false;
        self.status.phase = "Stopped".into();
        self.status.message = "服务已停止".into();
        self.status.keep_interval_sec = 0;
        self.status.next_keep_remaining_sec = 0;
        self.flush_status();
        let _ = fs::remove_file(self.cfg.pid_path());
    }

    fn warn_if_clock_unsynced(&self) {
        let year = Utc::now().year();
        if year < 2024 {
            self.logger.warn(format!(
                "检测到系统年份为 {year}，可能尚未完成 NTP 同步（CCTP local-time 可能受影响）"
            ));
        }
    }

    fn poll_interface(&mut self, force: bool) {
        self.last_iface_poll = Instant::now();
        let next = query_interface(&self.cfg.iface);
        if !force && next == self.last_iface_snap {
            return;
        }
        if next.ipv4 != self.last_iface_snap.ipv4
            || next.connected != self.last_iface_snap.connected
        {
            // Lease changed or link dropped: the previously observed egress IP is stale.
            self.status.public_ip.clear();
            self.status.public_ip_at_ms = 0;
            self.last_public_ip_query_ms = 0;
        }

        let prev_ip = self.state.read().unwrap().user_ip.clone();
        let logged = self.state.read().unwrap().logged;
        let ip_changed = self.cfg.reauth_on_ip_change
            && logged
            && !prev_ip.is_empty()
            && next
                .ipv4
                .as_deref()
                .map(|ip| !ip.is_empty() && ip != prev_ip)
                .unwrap_or(false);

        if next.connected {
            if let Some(ref m) = next.mac {
                let cfg_mac = self.cfg.mac.clone();
                self.sync_preferred_mac(Some(m), Some(&cfg_mac));
            }
        }

        if !next.connected {
            if logged || self.bound_iface.is_some() {
                self.logger
                    .info(format!("接口 {} 已断开，暂停认证并释放连接", next.iface));
            }
            self.state.write().unwrap().logged = false;
            self.retry_count = 0;
            self.external_online_iface = None;
            self.standalone_portal_probed = false;
            self.clear_portal_latch();
            self.link_unreachable_count = 0;
            self.release_http_client();
        } else if ip_changed {
            self.logger.warn(format!(
                "检测到接口 {} IPv4 变更 ({prev_ip} -> {})，重置登录态以重新认证",
                next.iface,
                next.ipv4.as_deref().unwrap_or("-")
            ));
            self.state.write().unwrap().logged = false;
            self.external_online_iface = None;
            self.standalone_portal_probed = false;
            self.link_unreachable_count = 0;
            self.release_http_client();
        } else if next.ipv4 != self.last_iface_snap.ipv4 {
            // IPv4 changed while not logged (e.g. DHCP renew after stale lease).
            self.link_unreachable_count = 0;
            self.release_http_client();
        } else if let Some(ref bound) = self.bound_iface {
            if bound != &next.iface {
                self.logger.info("检测到绑定接口变更，重新绑定底层通道");
                self.state.write().unwrap().logged = false;
                self.external_online_iface = None;
                self.standalone_portal_probed = false;
                self.clear_portal_latch();
                self.link_unreachable_count = 0;
                self.release_http_client();
            }
        }

        self.status.connected = next.connected;
        self.status.iface = next.iface.clone();
        self.status.ipv4 = next.ipv4.clone().unwrap_or_default();
        self.status.mac = next.mac.clone().unwrap_or_default();
        self.status.gateway_ip = next.gateway_ip.clone();
        self.last_iface_snap = next;
    }

    fn step(&mut self) -> Duration {
        // Refresh the interface snapshot right before probing so an IP change
        // applied by netifd between poll ticks is never used as a stale bind IP.
        self.poll_interface(false);
        let iface = self.last_iface_snap.clone();
        if !iface.connected || iface.ipv4.as_deref().unwrap_or("").is_empty() {
            self.retry_count = 0;
            self.status.logged = false;
            self.status.phase = "WaitingNetwork".into();
            self.status.message = format!("等待接口 {} 接入并获取 IPv4", self.cfg.iface);
            self.status.next_keep_remaining_sec = 0;
            self.status.retry_count = 0;
            return Duration::from_secs(2);
        }

        self.tick_public_ip(&iface);

        let is_logged = self.state.read().unwrap().logged;
        if is_logged && self.session.is_initialized {
            let client = match self.ensure_http_client(&iface.iface, iface.ipv4.as_deref()) {
                Ok(c) => c,
                Err(e) => {
                    self.logger.error(format!("初始化 HTTP 客户端失败: {e}"));
                    return Duration::from_secs(3);
                }
            };
            let now_ms = Utc::now().timestamp_millis();
            if self.cfg.kick_probe
                && self.effective_keep_sec() > 45
                && (now_ms - self.last_kick_probe_at_ms) >= 30_000
            {
                self.last_kick_probe_at_ms = now_ms;
                if self.check_kicked_offline(&client) {
                    return Duration::from_millis(200);
                }
            }
            return self.maybe_heartbeat();
        }

        if self.external_online_iface.as_deref() == Some(&iface.iface)
            && !self.session.is_initialized
        {
            let now_ms = Utc::now().timestamp_millis();
            let elapsed = now_ms - self.last_external_recheck_ms;
            if elapsed < 25_000 {
                let rem = ((25_000 - elapsed + 999) / 1000).max(1) as u32;
                self.status.phase = "ExternalOnline".into();
                self.status.message = external_online_message(self.portal_logged, Some(rem));
                return Duration::from_secs(1);
            }
            self.last_external_recheck_ms = now_ms;
            self.external_online_iface = None;
        }

        // Safety latch: a successful standalone-portal login that is followed by
        // neither CCTP progress nor direct internet access must not loop forever.
        if self.portal_logged && !self.session.is_initialized {
            let now_ms = Utc::now().timestamp_millis();
            if self.portal_logged_at_ms > 0
                && now_ms - self.portal_logged_at_ms >= PORTAL_LOGGED_RETRY_SECS * 1000
            {
                self.logger.warn(format!(
                    "网页 Portal 登录已超过 {PORTAL_LOGGED_RETRY_SECS}s 仍未进入 CCTP 认证或直连公网，重置 Portal 登录状态并重试"
                ));
                self.clear_portal_latch();
                self.standalone_portal_probed = false;
            }
        }

        if !self.standalone_portal_probed
            && self.cfg.portal_auto_login
            && !self.cfg.portal_url.trim().is_empty()
        {
            self.standalone_portal_probed = true;
            if let Ok(client) = self.ensure_http_client(&iface.iface, iface.ipv4.as_deref()) {
                let conn = ConnectivityClient::new(
                    self.state.clone(),
                    &client,
                    self.cfg.captive_url.clone(),
                );
                if conn
                    .detect_standalone_portal(&self.cfg.portal_url)
                    .unwrap_or(false)
                {
                    self.handle_standalone_portal(&iface);
                    return Duration::from_secs(1);
                }
            }
        }

        let via = iface.ipv4.as_deref().unwrap_or("default").to_string();
        self.status.phase = "Probing".into();
        self.status.message = format!("正在通过 {} ({via}) 探测校园网", iface.iface);

        let client = match self.ensure_http_client(&iface.iface, iface.ipv4.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                self.logger.error(format!("初始化 HTTP 客户端失败: {e}"));
                return Duration::from_secs(3);
            }
        };
        let conn = ConnectivityClient::new(
            self.state.clone(),
            &client,
            self.cfg.captive_url.clone(),
        );
        let mut probe_error: Option<String> = None;
        let mut status = match conn.detect_connectivity(None) {
            Ok(s) => s,
            Err(e) => {
                self.logger.error(format!("连通性探测失败: {e}"));
                probe_error = Some(e);
                ConnectivityStatus::RequestError
            }
        };
        if status == ConnectivityStatus::RequestError {
            for alt in [
                "http://connectivitycheck.platform.hicloud.com/generate_204",
                "http://189.cn",
            ] {
                if let Ok(st) = conn.probe_portal_discovery(alt) {
                    if matches!(
                        st,
                        ConnectivityStatus::RequireAuthorization
                            | ConnectivityStatus::RequirePortalLogin
                    ) {
                        status = st;
                        break;
                    }
                }
            }
        }

        match status {
            ConnectivityStatus::Success => {
                self.link_unreachable_count = 0;
                self.auto_renew_attempts = 0;
                if self.portal_logged && self.portal_logged_at_ms > 0 {
                    // Direct internet access proves the post-portal upstream is open
                    // right now; keep the latch alive without re-logging in.
                    self.portal_logged_at_ms = Utc::now().timestamp_millis();
                }
                if !self.session.is_initialized {
                    self.external_online_iface = Some(iface.iface.clone());
                    self.last_external_recheck_ms = Utc::now().timestamp_millis();
                    self.logger.info(format!(
                        "接口 {} ({via}) 204 探测已连通公网，每 25s 持续巡检",
                        iface.iface
                    ));
                    self.status.phase = "ExternalOnline".into();
                    self.status.message = external_online_message(self.portal_logged, None);
                } else if self.should_reauthorize() {
                    self.begin_authorization(&iface);
                }
                Duration::from_secs(1)
            }
            ConnectivityStatus::RequireAuthorization => {
                self.external_online_iface = None;
                self.link_unreachable_count = 0;
                self.auto_renew_attempts = 0;
                if !self.cfg.has_credentials() {
                    self.status.phase = "ErrorBackoff".into();
                    self.status.message = "检测到天翼校园网，但未配置账号或密码".into();
                    self.logger.error("未配置账号或密码，请检查 UCI/JSON 配置");
                    return Duration::from_secs(5);
                }
                self.begin_authorization(&iface);
                if self.state.read().unwrap().logged {
                    return Duration::from_millis(500);
                }
                let backoff_ms = auth_retry_delay_ms(self.retry_count);
                self.status.phase = "ErrorBackoff".into();
                self.status.retry_count = self.retry_count;
                self.status.message = format!(
                    "认证未完成，{}s 后重试（第 {} 次）",
                    backoff_ms / 1000,
                    self.retry_count
                );
                Duration::from_millis(backoff_ms)
            }
            ConnectivityStatus::RequirePortalLogin => {
                self.external_online_iface = None;
                self.link_unreachable_count = 0;
                self.auto_renew_attempts = 0;
                self.state.write().unwrap().logged = false;
                self.clear_portal_latch();
                self.handle_standalone_portal(&iface);
                if self.cfg.portal_auto_login {
                    Duration::from_secs(2)
                } else {
                    Duration::from_secs(10)
                }
            }
            ConnectivityStatus::RequestError => {
                // Link-level unreachability (stale DHCP lease, gateway gone) is
                // not an authentication problem: report it as such and back off
                // instead of hammering the portal every few seconds.
                if probe_error
                    .as_deref()
                    .map(is_link_unreachable_error)
                    .unwrap_or(false)
                {
                    self.link_unreachable_count = self.link_unreachable_count.saturating_add(1);
                    if self.maybe_auto_renew_lease(&iface) {
                        return Duration::from_secs(2);
                    }
                    let backoff_sec = link_unreachable_backoff_sec(self.link_unreachable_count);
                    let ip = iface.ipv4.as_deref().unwrap_or("");
                    self.status.phase = "LinkUnreachable".into();
                    self.status.message = format!(
                        "{}（{}s 后重试）",
                        link_unreachable_message(&iface.iface, ip),
                        backoff_sec
                    );
                    return Duration::from_secs(backoff_sec as u64);
                }
                self.link_unreachable_count = 0;
                if self.cfg.portal_auto_login
                    && !self.cfg.portal_url.trim().is_empty()
                    && !self.portal_logged
                {
                    self.logger.info(format!(
                        "204 探测未返回配置，尝试直接通过网页 Portal ({}) 登录",
                        self.cfg.portal_url
                    ));
                    self.handle_standalone_portal(&iface);
                    Duration::from_secs(3)
                } else if self.portal_logged {
                    self.status.phase = "ErrorBackoff".into();
                    self.status.message =
                        "网页 Portal 已登录但上游尚未放行，稍后重试".into();
                    Duration::from_secs(5)
                } else {
                    self.status.phase = "ErrorBackoff".into();
                    self.status.message = "探测未返回认证配置，5s 后重试".into();
                    Duration::from_secs(5)
                }
            }
        }
    }

    fn should_reauthorize(&self) -> bool {
        let logged = self.state.read().unwrap().logged;
        self.session.is_initialized
            && !logged
            && (!self.keep_url.is_empty() || !self.term_url.is_empty())
    }

    /// Stale DHCP lease self-healing: after repeated hard link-unreachable probes
    /// (gateway ARP gone while the interface still holds an old IPv4), bounce the
    /// leg's netifd DHCP interface once (`ifdown` + `ifup`). Guarded by:
    /// - UCI `auto_renew_lease` (default on),
    /// - 2 consecutive hard-error probe cycles (~15s+) before acting,
    /// - the shared 30s lease-renew cooldown file used by `change-ip`,
    /// - escalating per-leg backoff (5 min, 10 min, 20 min, 30 min) that resets
    ///   as soon as a probe stops reporting hard link errors.
    fn maybe_auto_renew_lease(&mut self, iface: &InterfaceSnapshot) -> bool {
        if !self.cfg.auto_renew_lease {
            return false;
        }
        if self.link_unreachable_count < AUTO_RENEW_AFTER_CYCLES {
            return false;
        }
        if other_leg_link_unreachable(&self.cfg.leg, &self.cfg.status_path()) {
            // Another leg is unreachable at the same time: that points at the campus
            // network upstream rather than this leg's lease, so don't bounce interfaces.
            return false;
        }
        let now_ms = Utc::now().timestamp_millis();
        let wait_sec = auto_renew_backoff_sec(self.auto_renew_attempts);
        if self.auto_renew_last_attempt_ms > 0
            && now_ms - self.auto_renew_last_attempt_ms < wait_sec * 1000
        {
            return false;
        }
        self.auto_renew_last_attempt_ms = now_ms;
        match crate::ip_renew::trigger_lease_renew(&self.cfg.leg, &iface.iface) {
            Ok(logical) => {
                let cycles = self.link_unreachable_count;
                self.auto_renew_attempts = self.auto_renew_attempts.saturating_add(1);
                self.link_unreachable_count = 0;
                self.status.auto_renew_count = self.status.auto_renew_count.saturating_add(1);
                self.status.phase = "LinkUnreachable".into();
                self.status.message = format!(
                    "连续 {cycles} 次链路不可达（疑似 DHCP 租约失效）：已自动重新获取租约（ifdown/ifup {logical}），等待新地址"
                );
                self.logger.warn(format!(
                    "连续 {cycles} 次探测到链路不可达（疑似陈旧 DHCP 租约），自动执行 ifdown/ifup {logical} 重新获取租约（累计 {} 次）",
                    self.status.auto_renew_count
                ));
                true
            }
            Err(e) => {
                if e.contains("过于频繁") {
                    // Shared 30s cooldown with manual `change-ip`: let the normal
                    // link-unreachable backoff wait it out without burning an attempt.
                    self.auto_renew_last_attempt_ms = 0;
                } else {
                    self.auto_renew_attempts = self.auto_renew_attempts.saturating_add(1);
                }
                self.logger.warn(format!("自动重新获取 DHCP 租约失败: {e}"));
                false
            }
        }
    }

    /// Periodic public egress IP lookup (background thread, bound to this leg's
    /// interface/fwmark/source IP). Runs only while the leg has internet access
    /// (CCTP Online or ExternalOnline) so a captive portal page is never mistaken
    /// for an echo response.
    fn tick_public_ip(&mut self, iface: &InterfaceSnapshot) {
        let done = self.public_ip_slot.lock().ok().and_then(|mut g| g.take());
        if let Some(res) = done {
            let current = iface.ipv4.clone().unwrap_or_default();
            if self.public_ip_query_ipv4 != current {
                // The lease changed while the lookup was in flight; discard the stale result.
                return;
            }
            match res {
                Ok((ip, src)) => {
                    if self.status.public_ip != ip {
                        self.logger.info(format!("公网出口 IP: {ip}（via {src}）"));
                    }
                    self.status.public_ip = ip;
                    self.status.public_ip_at_ms = Utc::now().timestamp_millis();
                }
                Err(e) => self.logger.debug(format!("公网出口 IP 查询失败: {e}")),
            }
        }
        let cctp_online = {
            let g = self.state.read().unwrap();
            g.logged
        } && self.session.is_initialized;
        let external = self.external_online_iface.as_deref() == Some(iface.iface.as_str());
        if !(cctp_online || external) {
            return;
        }
        let now_ms = Utc::now().timestamp_millis();
        if self.public_ip_inflight.load(Ordering::SeqCst) {
            return;
        }
        if self.last_public_ip_query_ms > 0
            && now_ms - self.last_public_ip_query_ms < public_ip::PUBLIC_IP_REFRESH_SECS * 1000
        {
            return;
        }
        let client = match self.ensure_http_client(&iface.iface, iface.ipv4.as_deref()) {
            Ok(c) => c,
            Err(_) => return,
        };
        self.last_public_ip_query_ms = now_ms;
        self.public_ip_query_ipv4 = iface.ipv4.clone().unwrap_or_default();
        self.public_ip_inflight.store(true, Ordering::SeqCst);
        let slot = self.public_ip_slot.clone();
        let inflight = self.public_ip_inflight.clone();
        let url = self.cfg.public_ip_url.clone();
        thread::spawn(move || {
            let res = public_ip::query_public_ip(&client, &url);
            if let Ok(mut g) = slot.lock() {
                *g = Some(res);
            }
            inflight.store(false, Ordering::SeqCst);
        });
    }

    fn begin_authorization(&mut self, iface: &InterfaceSnapshot) {
        self.status.phase = "Authenticating".into();
        self.status.message = "正在初始化会话并认证".into();

        let was_logged = self.state.read().unwrap().logged;
        if (was_logged || !self.keep_url.is_empty() || !self.term_url.is_empty())
            && self.session.is_initialized
            && !self.term_url.is_empty()
        {
            if let Err(e) = self.send_term() {
                self.logger.warn(format!("重认证前 TERM 失败: {e}"));
            }
        }

        self.reset_session();
        {
            let mut g = self.state.write().unwrap();
            g.logged = false;
            g.rotate_client_id();
        }
        // A new CCTP attempt supersedes any earlier standalone-portal latch.
        self.clear_portal_latch();
        self.logger.info("已轮换新 Client-ID，开始 CCTP 完整认证");
        self.authorize(iface);
    }

    fn authorize(&mut self, iface: &InterfaceSnapshot) {
        let cfg_mac = self.cfg.mac.clone();
        self.sync_preferred_mac(iface.mac.as_deref(), Some(&cfg_mac));

        let client = match self.ensure_http_client(&iface.iface, iface.ipv4.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                self.logger.error(format!("HTTP 客户端初始化失败: {e}"));
                self.retry_count += 1;
                return;
            }
        };

        let mut sms_code = self.cfg.sms_code.trim().to_string();
        if sms_code.is_empty() {
            let sms_client = SmsClient::new(self.state.clone(), &client);
            if sms_client.check_verify_code_status(&self.cfg.user)
                && sms_client.get_verify_code(&self.cfg.user)
            {
                self.logger.warn(format!(
                    "需要短信验证码！请执行 `esurfing-dialer sms --leg {} <验证码>` 或写入 {}",
                    self.cfg.leg,
                    self.cfg.sms_path()
                ));
                self.status.phase = "WaitingSms".into();
                self.status.pending_sms = true;
                self.status.message = "等待通过 CLI / LuCI 提交短信验证码".into();
                self.flush_status();
                sms_code = self.wait_sms_file(Duration::from_secs(180));
                self.status.pending_sms = false;
                if sms_code.is_empty() {
                    self.logger.warn("短信验证码等待超时或已取消");
                    self.retry_count += 1;
                    return;
                }
            }
        }

        if let Err(e) = self.init_session(&client) {
            self.logger.error(format!("会话初始化失败: {e}"));
            self.retry_count += 1;
            return;
        }
        {
            let g = self.state.read().unwrap();
            self.logger.info(format!(
                "会话协商成功: algo={} ({}), userIP={}, acIP={}",
                self.session.algorithm_name(),
                if self.session.is_dynamic {
                    "动态ZSM v2"
                } else {
                    "固定ZSM"
                },
                g.user_ip,
                g.ac_ip
            ));
        }

        let ticket = match self.get_ticket(&client) {
            Ok(t) => t,
            Err(e) => {
                self.logger.error(format!("获取 Ticket 失败: {e}"));
                self.retry_count += 1;
                return;
            }
        };
        if ticket.trim().is_empty() {
            self.logger.error("获取 Ticket 失败：响应缺少 <ticket>");
            self.retry_count += 1;
            return;
        }
        self.state.write().unwrap().ticket = ticket;

        if let Err(e) = self.login(&client, &sms_code) {
            self.logger.error(format!("登录失败: {e}"));
            self.retry_count += 1;
            return;
        }

        let now_ms = Utc::now().timestamp_millis();
        self.retry_count = 0;
        self.link_unreachable_count = 0;
        self.last_keep_at_ms = now_ms;
        self.last_kick_probe_at_ms = now_ms;
        self.connected_since_ms = now_ms;
        self.next_keep_trigger = "自动";
        self.state.write().unwrap().logged = true;
        self.save_session_file();

        self.logger.info(format!(
            "认证成功！keep-retry={}s，实际保活间隔={}s{}，已开始周期保活",
            self.keep_retry_sec,
            self.effective_keep_sec(),
            if self.cfg.keep_interval_override().is_some() { "（自定义）" } else { "（跟随服务端）" }
        ));
        self.warn_if_keep_exceeds_server();
        self.sync_status_online();
    }

    fn wait_sms_file(&self, timeout: Duration) -> String {
        let path = self.cfg.sms_path();
        let _ = fs::remove_file(&path);
        let start = Instant::now();
        while start.elapsed() < timeout {
            if self.signals.stop.load(Ordering::SeqCst) {
                return String::new();
            }
            if let Ok(text) = fs::read_to_string(&path) {
                let code = text.trim().to_string();
                let _ = fs::remove_file(&path);
                if !code.is_empty() {
                    return code;
                }
            }
            thread::sleep(Duration::from_millis(500));
        }
        String::new()
    }

    fn init_session(&mut self, client: &DialerHttpClient) -> Result<(), String> {
        let (ticket_url, payload, current_ua) = {
            let g = self.state.read().unwrap();
            (g.ticket_url.clone(), g.algo_id.clone(), g.user_agent.clone())
        };
        match client.post_cctp(&ticket_url, &payload, &[]) {
            Ok(resp) => {
                let primary_err = {
                    let mut g = self.state.write().unwrap();
                    self.session.initialize(&resp.body, &mut g)
                };
                if primary_err.is_ok() {
                    return Ok(());
                }
                let legacy_ua = self.cfg.legacy_user_agent.clone();
                if legacy_ua.trim().is_empty() || legacy_ua == current_ua {
                    return primary_err;
                }
                self.logger.warn(format!(
                    "当前 UA ({current_ua}) 解析 ZSM 失败，尝试回退旧版 UA ({legacy_ua})"
                ));
                self.state.write().unwrap().user_agent = legacy_ua.clone();
                match client.post_cctp(&ticket_url, &payload, &[]) {
                    Ok(legacy_resp) => {
                        let res = {
                            let mut g = self.state.write().unwrap();
                            self.session.initialize(&legacy_resp.body, &mut g)
                        };
                        if res.is_ok() {
                            self.logger
                                .info(format!("已通过回退 UA ({legacy_ua}) 完成会话初始化"));
                            Ok(())
                        } else {
                            self.state.write().unwrap().user_agent = current_ua;
                            res
                        }
                    }
                    Err(HttpError::DynamicZsmModule(dyn_resp)) => {
                        let res = {
                            let mut g = self.state.write().unwrap();
                            self.session
                                .initialize_dynamic_module(&dyn_resp.body, &mut g)
                        };
                        if res.is_ok() {
                            self.logger.info("已通过回退 UA 完成动态 ZSM v2 初始化");
                            Ok(())
                        } else {
                            self.state.write().unwrap().user_agent = current_ua;
                            res
                        }
                    }
                    Err(HttpError::Message(m)) => {
                        self.state.write().unwrap().user_agent = current_ua;
                        Err(m)
                    }
                }
            }
            Err(HttpError::DynamicZsmModule(dyn_resp)) => {
                let mut g = self.state.write().unwrap();
                self.session
                    .initialize_dynamic_module(&dyn_resp.body, &mut g)
            }
            Err(HttpError::Message(m)) => Err(m),
        }
    }

    fn get_ticket(&self, client: &DialerHttpClient) -> Result<String, String> {
        let (ticket_url, xml) = {
            let g = self.state.read().unwrap();
            (g.ticket_url.clone(), build_ticket_payload(&g))
        };
        let enc = self.session.encrypt(&xml)?;
        let resp = client
            .post_cctp(&ticket_url, &enc, &[])
            .map_err(|e| e.to_string())?;
        let dec = self.session.decrypt(&String::from_utf8_lossy(&resp.body))?;
        Ok(extract_tag(&dec, "ticket"))
    }

    fn login(&mut self, client: &DialerHttpClient, sms_code: &str) -> Result<(), String> {
        let (auth_url, xml) = {
            let g = self.state.read().unwrap();
            (
                g.auth_url.clone(),
                build_login_payload(&g, &self.cfg.user, &self.cfg.password, sms_code),
            )
        };
        let enc = self.session.encrypt(&xml)?;
        let resp = client
            .post_cctp(&auth_url, &enc, &[])
            .map_err(|e| e.to_string())?;
        let dec = self.session.decrypt(&String::from_utf8_lossy(&resp.body))?;

        let parsed_keep = extract_tag(&dec, "keep-url");
        let parsed_term = extract_tag(&dec, "term-url");
        let parsed_retry = extract_tag(&dec, "keep-retry");

        if parsed_keep.is_empty() {
            self.keep_url.clear();
            self.term_url.clear();
            self.keep_retry_sec = 0;
            return Err(summarize_login_failure(&dec));
        }

        self.keep_url = parsed_keep;
        self.term_url = parsed_term;
        self.keep_retry_sec = parsed_retry
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|&v| v > 0)
            .unwrap_or(60);
        Ok(())
    }

    fn check_kicked_offline(&mut self, client: &DialerHttpClient) -> bool {
        let conn = ConnectivityClient::new(
            self.state.clone(),
            client,
            self.cfg.captive_url.clone(),
        );
        match conn
            .detect_connectivity(None)
            .unwrap_or(ConnectivityStatus::RequestError)
        {
            ConnectivityStatus::RequireAuthorization
            | ConnectivityStatus::RequirePortalLogin => {
                self.logger
                    .warn("检测到当前设备已被踢下线（网关要求重新认证），立即自动重连");
                self.state.write().unwrap().logged = false;
                self.clear_portal_latch();
                self.standalone_portal_probed = false;
                self.external_online_iface = None;
                self.clear_session_file();
                self.status.logged = false;
                self.status.phase = "Probing".into();
                self.status.message = "检测到被踢下线，正在自动重新认证".into();
                true
            }
            _ => false,
        }
    }

    fn maybe_heartbeat(&mut self) -> Duration {
        if self.keep_url.is_empty() || self.keep_retry_sec == 0 {
            self.state.write().unwrap().logged = false;
            return Duration::from_millis(200);
        }
        let now_ms = Utc::now().timestamp_millis();
        let elapsed_ms = (now_ms - self.last_keep_at_ms).max(0);
        let interval_ms = (self.effective_keep_sec() as i64) * 1000;
        let remaining_ms = (interval_ms - elapsed_ms).max(0);
        if remaining_ms > 0 {
            let rem_sec = ((remaining_ms + 999) / 1000) as u32;
            self.status.next_keep_remaining_sec = rem_sec.max(1);
            self.sync_status_online();
            return Duration::from_millis((remaining_ms as u64).min(1000));
        }

        let trigger = std::mem::replace(&mut self.next_keep_trigger, "自动");
        let t0 = Instant::now();
        match self.send_heartbeat() {
            Ok(()) => {
                let now = Utc::now().timestamp_millis();
                let latency = t0.elapsed().as_millis() as u64;
                self.last_keep_at_ms = now;
                self.last_keep_latency_ms = latency;
                self.keep_success_count += 1;
                self.save_session_file();
                self.logger.info(format!(
                    "KEEP 成功 (#{}, {trigger}, {latency}ms)，下次间隔={}s",
                    self.keep_success_count,
                    self.effective_keep_sec()
                ));
                self.sync_status_online();
                Duration::from_secs(1)
            }
            Err(e) => {
                self.logger
                    .error(format!("KEEP 失败 ({trigger})，清除登录态并重连: {e}"));
                self.state.write().unwrap().logged = false;
                self.clear_session_file();
                self.status.logged = false;
                self.status.phase = "Probing".into();
                self.status.message = "心跳失败，正在重新认证".into();
                Duration::from_millis(300)
            }
        }
    }

    fn send_keep_manual(&mut self) {
        if !self.session.is_initialized || self.keep_url.is_empty() {
            self.logger.warn("收到 SIGUSR2，但当前无活跃认证会话");
            return;
        }
        self.last_keep_at_ms = 0;
        self.next_keep_trigger = "手动";
        let _ = self.maybe_heartbeat();
    }

    fn send_heartbeat(&mut self) -> Result<(), String> {
        let Some(client) = self.bound_http.as_ref() else {
            return Err("HTTP client unavailable".into());
        };
        let xml = {
            let g = self.state.read().unwrap();
            build_heartbeat_payload(&g)
        };
        let enc = self.session.encrypt(&xml)?;
        let resp = client
            .post_cctp(&self.keep_url, &enc, &[])
            .map_err(|e| e.to_string())?;
        let dec = self.session.decrypt(&String::from_utf8_lossy(&resp.body))?;
        let parsed_retry = extract_tag(&dec, "keep-retry");
        if let Ok(v) = parsed_retry.trim().parse::<u32>() {
            if v > 0 {
                self.keep_retry_sec = v;
            }
        }
        Ok(())
    }

    fn send_term(&self) -> Result<(), String> {
        let Some(client) = self.bound_http.as_ref() else {
            return Ok(());
        };
        if self.term_url.is_empty() || !self.session.is_initialized {
            return Ok(());
        }
        let xml = {
            let g = self.state.read().unwrap();
            build_term_payload(&g)
        };
        let enc = self.session.encrypt(&xml)?;
        let _ = client
            .post_cctp_fast(&self.term_url, &enc)
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn handle_standalone_portal(&mut self, iface: &InterfaceSnapshot) {
        if !self.cfg.portal_auto_login {
            self.logger
                .warn("检测到独立 H3C Portal，但当前腿未开启 portal_auto_login");
            self.status.phase = "ErrorBackoff".into();
            self.status.message = "检测到网页 Portal，未开启自动登录".into();
            return;
        }
        if self.portal_logged {
            return;
        }
        self.status.phase = "Authenticating".into();
        self.status.message = "正在通过网页 Portal 自动登录".into();

        let client = match self.ensure_http_client(&iface.iface, iface.ipv4.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                self.logger.error(format!("HTTP 客户端初始化失败: {e}"));
                return;
            }
        };
        let (user_ip, cached_byod) = {
            let g = self.state.read().unwrap();
            let ip = if g.user_ip.is_empty() {
                iface.ipv4.clone().unwrap_or_default()
            } else {
                g.user_ip.clone()
            };
            (ip, g.last_captive_redirect_url.clone())
        };
        let log_clone = self.logger.clone();
        let portal = PortalClient::new(&client, self.cfg.captive_url.clone(), move |m| {
            log_clone.info(m)
        });
        let detected_mac = iface.mac.as_deref().unwrap_or("");
        match portal.portal_login(
            &self.cfg.portal_url,
            self.cfg.effective_portal_user(),
            self.cfg.effective_portal_password(),
            &user_ip,
            &self.cfg.mac,
            detected_mac,
            &cached_byod,
        ) {
            Ok(resolved_mac) => {
                if !resolved_mac.is_empty() {
                    self.state.write().unwrap().mac = resolved_mac.clone();
                    self.logger.info(format!(
                        "独立 H3C Portal 登录成功 (MAC={resolved_mac})，等待跳转 CCTP"
                    ));
                } else {
                    self.logger.info("独立 H3C Portal 登录成功，等待跳转 CCTP");
                }
                self.mark_portal_logged();
            }
            Err(e) => {
                self.logger.error(format!("独立 H3C Portal 登录失败: {e}"));
                if is_link_unreachable_error(&e) {
                    // The portal itself is unreachable at the link layer: surface that
                    // instead of blaming the portal credentials.
                    self.status.phase = "LinkUnreachable".into();
                    self.status.message = link_unreachable_message(
                        &iface.iface,
                        iface.ipv4.as_deref().unwrap_or(""),
                    );
                } else {
                    self.status.phase = "ErrorBackoff".into();
                    self.status.message = "网页 Portal 登录失败，稍后重试".into();
                }
            }
        }
    }

    /// Record a successful standalone-portal login with a fresh timestamp so the
    /// latch timeout is anchored to this login.
    fn mark_portal_logged(&mut self) {
        self.portal_logged = true;
        self.portal_logged_at_ms = Utc::now().timestamp_millis();
    }

    /// Forget the standalone-portal latch and its timestamp.
    fn clear_portal_latch(&mut self) {
        self.portal_logged = false;
        self.portal_logged_at_ms = 0;
    }

    fn ensure_http_client(
        &mut self,
        iface: &str,
        ipv4: Option<&str>,
    ) -> Result<DialerHttpClient, String> {
        if let Some(ref existing) = self.bound_http {
            if self.bound_iface.as_deref() == Some(iface) && self.bound_ipv4.as_deref() == ipv4 {
                return Ok(existing.clone());
            }
        }
        self.release_http_client();
        let ipv4_opt = if !self.cfg.bind_source_ip.trim().is_empty() {
            Some(self.cfg.bind_source_ip.trim())
        } else {
            ipv4
        };
        let c = DialerHttpClient::new(
            self.state.clone(),
            self.logger.clone(),
            ipv4_opt.map(str::to_string),
            Some(iface.to_string()),
            self.cfg.bind_fwmark,
        )?;
        self.bound_iface = Some(iface.to_string());
        self.bound_ipv4 = ipv4.map(str::to_string);
        self.bound_http = Some(c.clone());
        Ok(c)
    }

    fn release_http_client(&mut self) {
        self.bound_http = None;
        self.bound_iface = None;
        self.bound_ipv4 = None;
    }

    fn reset_session(&mut self) {
        self.session.reset();
        {
            let mut g = self.state.write().unwrap();
            g.algo_id = constants::INITIAL_ALGO_ID.to_string();
            g.ticket.clear();
            if !self.cfg.user_agent.trim().is_empty() {
                g.user_agent = self.cfg.user_agent.clone();
            }
        }
        self.keep_url.clear();
        self.term_url.clear();
        self.keep_retry_sec = 0;
        self.last_keep_at_ms = 0;
        self.connected_since_ms = 0;
    }

    fn sync_preferred_mac(&self, detected: Option<&str>, configured: Option<&str>) {
        let explicit = normalize_mac(configured);
        let det = normalize_mac(detected);
        let src = if explicit.is_some() {
            "手动配置"
        } else {
            "接口自动读取"
        };
        let Some(chosen) = explicit.or(det) else {
            return;
        };
        let changed = {
            let mut g = self.state.write().unwrap();
            if g.mac.eq_ignore_ascii_case(&chosen) {
                false
            } else {
                g.mac = chosen.clone();
                true
            }
        };
        if changed {
            self.logger.info(format!("已更新认证 MAC ({src}): {chosen}"));
        }
    }

    fn sync_status_online(&mut self) {
        let g = self.state.read().unwrap();
        let keep_host = Url::parse(&self.keep_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();
        self.status.logged = true;
        self.status.phase = "Online".into();
        self.status.message = format!("已认证 · 按 {}s 周期保活", self.effective_keep_sec());
        self.status.algo = self.session.algorithm_name().to_string();
        self.status.dynamic_zsm = self.session.is_dynamic;
        self.status.user_ip = g.user_ip.clone();
        self.status.ac_ip = g.ac_ip.clone();
        self.status.keep_host = keep_host;
        self.status.keep_interval_sec = self.effective_keep_sec();
        self.status.server_keep_sec = self.keep_retry_sec;
        self.status.keep_custom = self.cfg.keep_interval_override().is_some();
        self.status.keep_success_count = self.keep_success_count;
        self.status.last_keep_at_ms = self.last_keep_at_ms;
        self.status.last_keep_latency_ms = self.last_keep_latency_ms;
        self.status.connected_since_ms = self.connected_since_ms;
        self.status.retry_count = 0;
    }

    fn try_restore_session(&mut self) -> bool {
        let path = self.cfg.session_path();
        let Ok(text) = fs::read_to_string(&path) else {
            return false;
        };
        let Ok(p) = serde_json::from_str::<PersistedSession>(&text) else {
            return false;
        };
        if !p.active || p.keep_url.is_empty() || p.algo_id.is_empty() {
            return false;
        }
        let acc_hash = sha256_hex_lower(self.cfg.user.trim().as_bytes());
        if !p.account_hash.is_empty() && p.account_hash != acc_hash {
            return false;
        }
        let age = Utc::now().timestamp_millis() - p.saved_at_ms;
        if !(0..=MAX_SESSION_AGE_MS).contains(&age) {
            self.clear_session_file();
            return false;
        }
        let cur_ip = self.last_iface_snap.ipv4.as_deref().unwrap_or("");
        if !cur_ip.is_empty() && cur_ip != p.user_ip {
            return false;
        }
        let res = {
            let mut g = self.state.write().unwrap();
            let r = self.session.restore(&p.algo_id, p.is_dynamic, &mut g);
            if r.is_ok() {
                g.client_id = p.client_id;
                g.algo_id = p.algo_id;
                g.mac = p.mac;
                g.host_name = p.host_name;
                g.user_agent = if p.user_agent.trim().is_empty() {
                    self.cfg.user_agent.clone()
                } else {
                    p.user_agent
                };
                g.ticket = p.ticket;
                g.user_ip = p.user_ip;
                g.ac_ip = p.ac_ip;
                g.school_id = p.school_id;
                g.domain = p.domain;
                g.area = p.area;
                g.logged = true;
            }
            r
        };
        if res.is_err() {
            self.reset_session();
            self.clear_session_file();
            return false;
        }
        self.keep_url = p.keep_url;
        self.term_url = p.term_url;
        self.keep_retry_sec = p.keep_retry_sec.max(1);
        self.connected_since_ms = if p.connected_since_ms > 0 {
            p.connected_since_ms
        } else {
            Utc::now().timestamp_millis()
        };
        self.keep_success_count = p.keep_success_count;
        self.last_keep_at_ms = 0;
        self.next_keep_trigger = "恢复";
        true
    }

    fn save_session_file(&self) {
        let g = self.state.read().unwrap();
        if !g.logged || !self.session.is_initialized || self.keep_url.is_empty() {
            return;
        }
        let p = PersistedSession {
            active: true,
            account_hash: sha256_hex_lower(self.cfg.user.trim().as_bytes()),
            client_id: g.client_id.clone(),
            algo_id: g.algo_id.clone(),
            is_dynamic: self.session.is_dynamic,
            mac: g.mac.clone(),
            host_name: g.host_name.clone(),
            user_agent: g.user_agent.clone(),
            ticket: g.ticket.clone(),
            user_ip: g.user_ip.clone(),
            ac_ip: g.ac_ip.clone(),
            school_id: g.school_id.clone(),
            domain: g.domain.clone(),
            area: g.area.clone(),
            keep_url: self.keep_url.clone(),
            term_url: self.term_url.clone(),
            keep_retry_sec: self.keep_retry_sec,
            last_keep_at_ms: self.last_keep_at_ms,
            connected_since_ms: self.connected_since_ms,
            keep_success_count: self.keep_success_count,
            iface: self.last_iface_snap.iface.clone(),
            saved_at_ms: Utc::now().timestamp_millis(),
        };
        if let Ok(json) = serde_json::to_string(&p) {
            atomic_write(&self.cfg.session_path(), &json, true);
        }
    }

    fn clear_session_file(&self) {
        let _ = fs::remove_file(self.cfg.session_path());
    }

    fn flush_status(&mut self) {
        self.status.updated_at_ms = Utc::now().timestamp_millis();
        if let Ok(json) = serde_json::to_string(&self.status) {
            atomic_write(&self.cfg.status_path(), &json, false);
        }
    }

    fn write_pid(&self) {
        atomic_write(&self.cfg.pid_path(), &std::process::id().to_string(), false);
    }
}

fn auth_retry_delay_ms(retry_count: u32) -> u64 {
    match retry_count {
        0..=1 => 3_000,
        2 => 5_000,
        3 => 10_000,
        4 => 20_000,
        _ => 30_000,
    }
}

/// Consecutive hard link-unreachable probe cycles before the daemon automatically
/// bounces the leg's DHCP interface to obtain a fresh lease.
pub const AUTO_RENEW_AFTER_CYCLES: u32 = 2;

/// True when another leg's status JSON in the same run directory currently reports
/// `phase == "LinkUnreachable"` (upstream-wide failure, not this leg's stale lease).
pub fn other_leg_link_unreachable(current_leg: &str, own_status_path: &str) -> bool {
    let Some(dir) = Path::new(own_status_path).parent() else {
        return false;
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    let own_name = format!("esurfing-dialer-{}.json", crate::uci::sanitize_leg(current_leg));
    let mut statuses: Vec<(String, String)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == own_name || !name.starts_with("esurfing-dialer-") || !name.ends_with(".json") {
            continue;
        }
        if name.ends_with(".session.json") {
            continue;
        }
        let phase = fs::read_to_string(entry.path())
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| v.get("phase").and_then(|p| p.as_str()).map(str::to_string))
            .unwrap_or_default();
        statuses.push((name, phase));
    }
    any_other_leg_link_unreachable(&own_name, &statuses)
}

/// Pure helper for `other_leg_link_unreachable` (unit-tested).
pub fn any_other_leg_link_unreachable(own_name: &str, statuses: &[(String, String)]) -> bool {
    statuses
        .iter()
        .any(|(name, phase)| name != own_name && phase == "LinkUnreachable")
}

/// Escalating wait between automatic stale-lease renewals for one leg
/// (resets once the link stops reporting hard errors).
pub fn auto_renew_backoff_sec(attempts: u32) -> i64 {
    match attempts {
        0 => 300,
        1 => 600,
        2 => 1200,
        _ => 1800,
    }
}

/// Backoff for a link that cannot even reach its gateway (stale DHCP lease).
/// Keeps escalating to 30s so the log does not flood and the DHCP client has
/// time to renew on its own.
pub fn link_unreachable_backoff_sec(count: u32) -> u32 {
    match count {
        0..=1 => 5,
        2 => 10,
        3 => 20,
        _ => 30,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sibling_unreachable_guard_skips_only_other_legs() {
        let own = "esurfing-dialer-mv1.json";
        assert!(!any_other_leg_link_unreachable(own, &[]));
        assert!(!any_other_leg_link_unreachable(
            own,
            &[("esurfing-dialer-wan.json".into(), "Online".into())]
        ));
        assert!(any_other_leg_link_unreachable(
            own,
            &[("esurfing-dialer-wan.json".into(), "LinkUnreachable".into())]
        ));
        // Own leg being LinkUnreachable must not count as "another leg".
        assert!(!any_other_leg_link_unreachable(
            own,
            &[(own.into(), "LinkUnreachable".into())]
        ));
    }

    #[test]
    fn auto_renew_backoff_escalates_and_caps() {
        assert_eq!(auto_renew_backoff_sec(0), 300);
        assert_eq!(auto_renew_backoff_sec(1), 600);
        assert_eq!(auto_renew_backoff_sec(2), 1200);
        assert_eq!(auto_renew_backoff_sec(3), 1800);
        assert_eq!(auto_renew_backoff_sec(99), 1800);
    }

    #[test]
    fn link_unreachable_backoff_escalates_and_caps() {
        assert_eq!(link_unreachable_backoff_sec(1), 5);
        assert_eq!(link_unreachable_backoff_sec(2), 10);
        assert_eq!(link_unreachable_backoff_sec(3), 20);
        assert_eq!(link_unreachable_backoff_sec(4), 30);
        assert_eq!(link_unreachable_backoff_sec(99), 30);
    }
}

fn atomic_write(path: &str, content: &str, secret: bool) {
    let p = Path::new(path);
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = format!("{path}.tmp");
    if fs::write(&tmp, content).is_ok() {
        #[cfg(unix)]
        if secret {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        let _ = secret;
        let _ = fs::rename(&tmp, p);
    }
}
