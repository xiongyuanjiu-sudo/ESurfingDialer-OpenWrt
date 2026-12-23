//! Persistent state: keys, tokens, sessions, audit log, agent report.
//! A single JSON file guarded by an advisory lock (both the HTTP server and
//! the SSH agent rpc process read-modify-write it).

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::crypto;
use crate::util::{is_reserved_name, now, random_bytes, sha256_hex, valid_name};

pub const WG_PORT: u16 = 51820;
pub const DNS_SERVERS: &str = "119.29.29.29, 223.5.5.5";
pub const CLIENT_MTU: u16 = 1420;
pub const KEEPALIVE: u16 = 25;

#[derive(Serialize, Deserialize, Clone)]
pub struct AdminCred {
    pub salt: String,
    pub hash: String,
    pub iters: u32,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct KeyRec {
    pub name: String,
    pub address: String,
    pub private_key: String,
    pub public_key: String,
    pub psk: String,
    pub note: String,
    pub enabled: bool,
    /// Tunnel key expiry (unix seconds); None = never.
    pub expires_at: Option<u64>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct TokenRec {
    pub hash: String,
    pub key: String,
    pub label: String,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub revoked_at: Option<u64>,
    pub last_used_at: Option<u64>,
    pub uses: u64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct SessionRec {
    pub hash: String,
    pub csrf: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub flash: Option<String>,
    pub flash_kind: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct AuditRec {
    pub at: u64,
    pub actor: String,
    pub action: String,
    pub detail: String,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct PeerStat {
    pub latest_handshake: u64,
    pub rx: u64,
    pub tx: u64,
    pub endpoint: String,
    pub allowed_ips: String,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct AgentState {
    pub last_report_at: Option<u64>,
    pub endpoint: String,
    pub alt_endpoint: String,
    pub applied_synth: String,
    pub reported_peers: Vec<String>, // names present on the router
    pub peer_stats: BTreeMap<String, PeerStat>, // by public key
    pub last_error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct State {
    pub admin: AdminCred,
    pub server_public_key: String,
    pub keys: BTreeMap<String, KeyRec>,
    pub tokens: Vec<TokenRec>,
    pub sessions: Vec<SessionRec>,
    pub audit: Vec<AuditRec>,
    pub agent: AgentState,
    #[serde(default)]
    pub endpoint_override: String,
    #[serde(default)]
    pub last_change_at: u64,
    #[serde(default)]
    pub last_visible_synth: String,
}

impl State {
    pub fn new(admin_password: &str) -> State {
        let (salt, hash, iters) = crypto::hash_password(admin_password);
        State {
            admin: AdminCred { salt, hash, iters },
            server_public_key: String::new(),
            keys: BTreeMap::new(),
            tokens: Vec::new(),
            sessions: Vec::new(),
            audit: Vec::new(),
            agent: AgentState::default(),
            endpoint_override: String::new(),
            last_change_at: 0,
            last_visible_synth: String::new(),
        }
    }

    pub fn audit(&mut self, actor: &str, action: &str, detail: &str) {
        self.audit.push(AuditRec {
            at: now(),
            actor: actor.to_string(),
            action: action.to_string(),
            detail: detail.to_string(),
        });
        if self.audit.len() > 2000 {
            let drop = self.audit.len() - 2000;
            self.audit.drain(0..drop);
        }
    }

    /// Effective endpoint shown to clients.
    pub fn endpoint(&self) -> String {
        if !self.endpoint_override.is_empty() {
            return self.endpoint_override.clone();
        }
        if !self.agent.endpoint.is_empty() {
            return self.agent.endpoint.clone();
        }
        String::new()
    }

    pub fn key_active(&self, k: &KeyRec, t: u64) -> bool {
        k.enabled && k.expires_at.map(|e| e > t).unwrap_or(true)
    }

    /// Peers the router must have right now: sorted (name, pub, psk, allowed).
    pub fn desired_peers(&self, t: u64) -> Vec<(String, String, String, String)> {
        let mut v: Vec<_> = self
            .keys
            .values()
            .filter(|k| self.key_active(k, t))
            .map(|k| {
                (
                    k.name.clone(),
                    k.public_key.clone(),
                    k.psk.clone(),
                    k.address.clone(),
                )
            })
            .collect();
        v.sort();
        v
    }

    pub fn desired_synth(&self, t: u64) -> String {
        let mut s = String::new();
        for (name, pubk, psk, addr) in self.desired_peers(t) {
            s.push_str(&format!("{name}|{pubk}|{psk}|{addr}\n"));
        }
        sha256_hex(s.as_bytes())
    }

    pub fn client_config(&self, k: &KeyRec) -> String {
        format!(
            "[Interface]\nPrivateKey = {}\nAddress = {}\nDNS = {}\nMTU = {}\n\n[Peer]\nPublicKey = {}\nPresharedKey = {}\nEndpoint = {}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = {}\n",
            k.private_key,
            k.address,
            DNS_SERVERS,
            CLIENT_MTU,
            self.server_public_key,
            k.psk,
            self.endpoint(),
            KEEPALIVE
        )
    }

    /// Find the next free host octet in the configured /24 (starts at .2).
    pub fn next_address(&self) -> Option<String> {
        let mut used: Vec<u8> = self
            .keys
            .values()
            .filter_map(|k| {
                let a = k.address.split('/').next().unwrap_or("");
                let host = a.rsplit('.').next()?;
                host.parse::<u8>().ok()
            })
            .collect();
        used.sort();
        for h in 2u8..=254 {
            if !used.contains(&h) {
                return Some(format!("10.66.0.{h}/32"));
            }
        }
        None
    }

    pub fn find_token(&self, tok: &str) -> Option<&TokenRec> {
        let h = sha256_hex(tok.as_bytes());
        self.tokens.iter().find(|t| t.hash == h)
    }

    pub fn token_status(&self, t: &TokenRec, now: u64) -> &'static str {
        if t.revoked_at.is_some() {
            "已撤销"
        } else if t.expires_at.map(|e| e <= now).unwrap_or(false) {
            "已过期"
        } else if !self.keys.contains_key(&t.key) {
            "密钥已删除"
        } else {
            "有效"
        }
    }

    /// Resolve a token string to an active key, updating usage counters.
    pub fn redeem(&mut self, tok: &str) -> Result<(KeyRec, String), RedeemErr> {
        let t = now();
        let Some(ti) = self.tokens.iter().position(|x| x.hash == sha256_hex(tok.as_bytes())) else {
            return Err(RedeemErr::Unknown);
        };
        if self.tokens[ti].revoked_at.is_some() {
            return Err(RedeemErr::Revoked);
        }
        if self.tokens[ti].expires_at.map(|e| e <= t).unwrap_or(false) {
            return Err(RedeemErr::TokenExpired);
        }
        let key_name = self.tokens[ti].key.clone();
        let Some(k) = self.keys.get(&key_name).cloned() else {
            return Err(RedeemErr::Revoked);
        };
        if !k.enabled {
            return Err(RedeemErr::KeyDisabled);
        }
        if k.expires_at.map(|e| e <= t).unwrap_or(false) {
            return Err(RedeemErr::KeyExpired);
        }
        if self.endpoint().is_empty() {
            return Err(RedeemErr::NoEndpoint);
        }
        self.tokens[ti].last_used_at = Some(t);
        self.tokens[ti].uses += 1;
        Ok((k.clone(), self.client_config(&k)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RedeemErr {
    Unknown,
    Revoked,
    TokenExpired,
    KeyDisabled,
    KeyExpired,
    NoEndpoint,
}

impl RedeemErr {
    pub fn message(self) -> &'static str {
        match self {
            RedeemErr::Unknown => "令牌无效。请确认链接或令牌完整。",
            RedeemErr::Revoked => "该令牌已被撤销，请联系出借人重新获取。",
            RedeemErr::TokenExpired => "该令牌已过期，请联系出借人重新获取。",
            RedeemErr::KeyDisabled => "对应密钥已停用。",
            RedeemErr::KeyExpired => "对应密钥的有效期已到，隧道已失效，请联系出借人。",
            RedeemErr::NoEndpoint => "路由器尚未上报地址，请稍后再试。",
        }
    }
}

// 660: the web service (wgadmin) and the SSH agent process (wgsync) share the
// state file through the shared group and a setgid state directory.
#[cfg(unix)]
fn set_mode_660(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o660));
}

#[cfg(not(unix))]
fn set_mode_660(_path: &Path) {}

pub fn admin_create_key(
    st: &mut State,
    name: &str,
    note: &str,
    expires_at: Option<u64>,
) -> Result<KeyRec, String> {
    if !valid_name(name) {
        return Err("名字只能包含字母、数字、下划线，长度 1–40".into());
    }
    if is_reserved_name(name) {
        return Err(format!("名字 {name} 是路由器网络接口保留名，请换一个"));
    }
    if st.keys.contains_key(name) {
        return Err(format!("密钥 {name} 已存在"));
    }
    let addr = st.next_address().ok_or("10.66.0.0/24 地址已用尽")?;
    let (privk, pubk) = crypto::gen_keypair();
    let t = now();
    let k = KeyRec {
        name: name.to_string(),
        address: addr,
        private_key: privk,
        public_key: pubk,
        psk: crypto::gen_psk(),
        note: note.to_string(),
        enabled: true,
        expires_at,
        created_at: t,
        updated_at: t,
    };
    st.keys.insert(name.to_string(), k.clone());
    Ok(k)
}

pub fn new_token() -> String {
    crate::util::hex(&random_bytes(16))
}

pub fn admin_add_token(
    st: &mut State,
    key: &str,
    label: &str,
    expires_at: Option<u64>,
) -> Result<String, String> {
    if !st.keys.contains_key(key) {
        return Err("密钥不存在".into());
    }
    let tok = new_token();
    st.tokens.push(TokenRec {
        hash: sha256_hex(tok.as_bytes()),
        key: key.to_string(),
        label: label.to_string(),
        created_at: now(),
        expires_at,
        revoked_at: None,
        last_used_at: None,
        uses: 0,
    });
    Ok(tok)
}

pub fn admin_revoke_token(st: &mut State, hash_prefix: &str) -> bool {
    // full sha256 hex (64 chars) or at least an 8-char prefix; never empty/short
    if hash_prefix.len() < 8 || hash_prefix.len() > 64 || !hash_prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let mut hit = false;
    for t in st.tokens.iter_mut() {
        if t.hash.starts_with(hash_prefix) && t.revoked_at.is_none() {
            t.revoked_at = Some(now());
            hit = true;
        }
    }
    hit
}

pub fn admin_delete_key(st: &mut State, name: &str) -> bool {
    if st.keys.remove(name).is_none() {
        return false;
    }
    let t = now();
    for tok in st.tokens.iter_mut() {
        if tok.key == name && tok.revoked_at.is_none() {
            tok.revoked_at = Some(t);
        }
    }
    true
}

pub fn admin_create_session(st: &mut State) -> (String, SessionRec) {
    let id = crate::util::hex(&random_bytes(32));
    let t = now();
    let sess = SessionRec {
        hash: sha256_hex(id.as_bytes()),
        csrf: crate::util::hex(&random_bytes(16)),
        created_at: t,
        expires_at: t + 12 * 3600,
        flash: None,
        flash_kind: None,
    };
    // prune old sessions; cap the list so a long-running process can't grow it without bound
    st.sessions.retain(|s| s.expires_at > t);
    if st.sessions.len() >= 20 {
        let drop = st.sessions.len() - 19;
        st.sessions.drain(0..drop);
    }
    st.sessions.push(sess.clone());
    (id, sess)
}

// ---------- persistence with lock ----------

pub struct Store {
    pub path: PathBuf,
    lock_path: PathBuf,
}

pub struct Guard {
    _file: File,
    pub path: PathBuf,
}

impl Store {
    pub fn new(path: &Path) -> Store {
        let lock_path = path.with_extension("lock");
        Store {
            path: path.to_path_buf(),
            lock_path,
        }
    }

    pub fn lock(&self) -> Result<Guard, String> {
        if let Some(p) = self.path.parent() {
            fs::create_dir_all(p).map_err(|e| format!("mkdir state dir: {e}"))?;
        }
        let f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&self.lock_path)
            .map_err(|e| format!("open lock: {e}"))?;
        set_mode_660(&self.lock_path);
        f.lock_exclusive().map_err(|e| format!("lock: {e}"))?;
        Ok(Guard {
            _file: f,
            path: self.path.clone(),
        })
    }

    pub fn load(&self, g: &Guard) -> Result<State, String> {
        let data = fs::read_to_string(&g.path).map_err(|e| format!("read state: {e}"))?;
        serde_json::from_str(&data).map_err(|e| format!("parse state: {e}"))
    }

    pub fn save(&self, g: &Guard, st: &State) -> Result<(), String> {
        let data = serde_json::to_vec_pretty(st).map_err(|e| format!("serialize state: {e}"))?;
        let tmp = g.path.with_extension(format!("tmp.{}", std::process::id()));
        {
            let mut f = File::create(&tmp).map_err(|e| format!("create tmp: {e}"))?;
            f.write_all(&data).map_err(|e| format!("write tmp: {e}"))?;
            f.sync_all().map_err(|e| format!("sync tmp: {e}"))?;
        }
        set_mode_660(&tmp);
        fs::rename(&tmp, &g.path).map_err(|e| format!("rename state: {e}"))?;
        Ok(())
    }
}

/// Render the router-agent report and produce the desired peer list.
pub fn agent_exchange(st: &mut State, input: &str) -> String {
    let t = now();
    let mut endpoint = String::new();
    let mut alt = String::new();
    let mut synth = String::new();
    let mut peers_on_router: Vec<String> = Vec::new();
    let mut stats: BTreeMap<String, PeerStat> = BTreeMap::new();
    for line in input.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.is_empty() {
            continue;
        }
        match p[0] {
            "endpoint" if p.len() >= 2 => endpoint = p[1].to_string(),
            "alt_endpoint" if p.len() >= 2 => alt = p[1].to_string(),
            "synth" if p.len() >= 2 => synth = p[1].to_string(),
            "peer" if p.len() >= 4 => peers_on_router.push(format!("{} {}", p[1], p[2])),
            "peerstat" if p.len() >= 6 => {
                stats.insert(
                    p[1].to_string(),
                    PeerStat {
                        latest_handshake: p[2].parse().unwrap_or(0),
                        rx: p[3].parse().unwrap_or(0),
                        tx: p[4].parse().unwrap_or(0),
                        endpoint: p[5].to_string(),
                        allowed_ips: p.get(6).cloned().unwrap_or("").to_string(),
                    },
                );
            }
            "error" => {
                st.agent.last_error = Some(line.strip_prefix("error").unwrap_or("").trim().to_string());
            }
            _ => {}
        }
    }
    if !endpoint.is_empty() && endpoint != "-" {
        if st.agent.endpoint != endpoint {
            if st.endpoint_override.is_empty() {
                st.last_change_at = t;
            }
            st.agent.endpoint = endpoint;
        }
    }
    if !alt.is_empty() && alt != "-" {
        st.agent.alt_endpoint = alt;
    }
    st.agent.last_report_at = Some(t);
    st.agent.applied_synth = if synth == "-" { String::new() } else { synth };
    st.agent.reported_peers = peers_on_router;
    st.agent.peer_stats = stats;

    let desired = st.desired_peers(t);
    let mut out = String::new();
    out.push_str("ok\n");
    out.push_str(&format!("serverpub {}\n", st.server_public_key));
    out.push_str(&format!("synth {}\n", st.desired_synth(t)));
    for (name, pubk, psk, addr) in desired {
        out.push_str(&format!("peer {name} {pubk} {psk} {addr}\n"));
    }
    out.push_str("end\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_lifecycle_and_redeem() {
        let mut st = State::new("pw");
        st.server_public_key = "SERVERPUB=".into();
        st.agent.endpoint = "192.0.2.10:51820".into();
        let k = admin_create_key(&mut st, "alice", "note", None).unwrap();
        assert_eq!(k.address, "10.66.0.2/32");
        let tok = admin_add_token(&mut st, "alice", "main", None).unwrap();
        let (rk, conf) = st.redeem(&tok).unwrap();
        assert_eq!(rk.name, "alice");
        assert!(conf.contains("Endpoint = 192.0.2.10:51820"));
        assert!(conf.contains("Address = 10.66.0.2/32"));
        assert!(st.redeem("deadbeefdeadbeef").is_err());

        // expire key -> redeem fails & not in desired peers
        st.keys.get_mut("alice").unwrap().expires_at = Some(now() - 1);
        assert!(matches!(st.redeem(&tok), Err(RedeemErr::KeyExpired)));
        assert!(st.desired_peers(now()).is_empty());

        // renew
        st.keys.get_mut("alice").unwrap().expires_at = Some(now() + 3600);
        assert_eq!(st.desired_peers(now()).len(), 1);
        assert!(st.redeem(&tok).is_ok());

        // revoke token
        let h = sha256_hex(tok.as_bytes());
        assert!(admin_revoke_token(&mut st, &h[..8]));
        assert!(matches!(st.redeem(&tok), Err(RedeemErr::Revoked)));

        // delete key revokes tokens
        assert!(admin_delete_key(&mut st, "alice"));
        assert!(st.desired_peers(now()).is_empty());
        let k2 = admin_create_key(&mut st, "bob", "", None).unwrap();
        assert_eq!(k2.address, "10.66.0.2/32");
    }

    #[test]
    fn agent_exchange_reports_and_returns_desired() {
        let mut st = State::new("pw");
        st.server_public_key = "SERVERPUB=".into();
        let _ = admin_create_key(&mut st, "a", "", None).unwrap();
        let _ = admin_create_key(&mut st, "b", "", None).unwrap();
        st.keys.get_mut("b").unwrap().enabled = false;
        let out = agent_exchange(
            &mut st,
            "endpoint 192.0.2.10:51820\nalt_endpoint 192.0.2.11:51820\nsynth -\npeer a PUB a 10.66.0.2/32\npeer b PUB b 10.66.0.3/32\n",
        );
        assert!(out.contains("serverpub SERVERPUB="));
        let peer_lines: Vec<&str> = out.lines().filter(|l| l.starts_with("peer ")).collect();
        assert_eq!(peer_lines.len(), 1);
        assert!(peer_lines[0].starts_with("peer a "));
        assert_eq!(st.agent.endpoint, "192.0.2.10:51820");
        assert_eq!(st.agent.alt_endpoint, "192.0.2.11:51820");
    }

    #[test]
    fn reserved_names_and_short_prefix_rejected() {
        let mut st = State::new("pw");
        st.agent.endpoint = "1.2.3.4:51820".into();
        assert!(admin_create_key(&mut st, "wan", "", None).is_err());
        assert!(admin_create_key(&mut st, "wg0", "", None).is_err());
        let k = admin_create_key(&mut st, "alice", "", None).unwrap();
        assert!(admin_create_key(&mut st, "alice", "", None).is_err());
        let _ = k;
        let tok = admin_add_token(&mut st, "alice", "", None).unwrap();
        let h = sha256_hex(tok.as_bytes());
        let _ = st.redeem(&tok).unwrap();
        assert!(!admin_revoke_token(&mut st, ""));
        assert!(!admin_revoke_token(&mut st, &h[..4]));
        assert!(!admin_revoke_token(&mut st, &h[..8].to_uppercase()));
        assert!(admin_revoke_token(&mut st, &h[..8].to_lowercase()));
        assert!(matches!(st.redeem(&tok), Err(RedeemErr::Revoked)));
    }

    #[test]
    fn agent_error_line_any_length() {
        let mut st = State::new("pw");
        let out = agent_exchange(&mut st, "error\nendpoint 1.2.3.4:51820\n");
        assert!(out.starts_with("ok\n"));
        assert_eq!(st.agent.last_error.as_deref(), Some(""));
        agent_exchange(&mut st, "error   boom\n");
        assert_eq!(st.agent.last_error.as_deref(), Some("boom"));
    }
}
