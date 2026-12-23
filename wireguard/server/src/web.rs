//! HTTP admin + redemption UI (bound to 127.0.0.1, reverse-proxied by nginx
//! under /download/wg/). No external web framework: tiny_http + hand-written
//! HTML forms with CSRF tokens. The only script is the static same-origin
//! `/dl.js` (auto-download helper); CSP allows `script-src 'self'` only.

use qrcode::{render::svg, QrCode};
use std::collections::HashMap;
use std::io::Read;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tiny_http::{Header, Method, Request, Response, Server};

use crate::crypto;
use crate::store::{self, RedeemErr, State, Store};
use crate::util::{fmt_time, html_escape, now, parse_time, valid_endpoint};

const BASE: &str = "/download/wg";
const COOKIE: &str = "wgadm";

struct App {
    store: Store,
    login_fails: Mutex<HashMap<String, (u32, Instant)>>,
    /// One-shot flash messages keyed by session hash. Kept in process memory
    /// only, so messages that carry a plaintext token are never written to
    /// state.json (which the router-sync user can read).
    flashes: Mutex<HashMap<String, (String, String)>>,
}

pub fn serve(store: Store, addr: &str) -> Result<(), String> {
    let server = Server::http(addr).map_err(|e| format!("bind {addr}: {e}"))?;
    let app = App {
        store,
        login_fails: Mutex::new(HashMap::new()),
        flashes: Mutex::new(HashMap::new()),
    };
    for req in server.incoming_requests() {
        let app = &app;
        let resp = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(app, req)));
        if let Err(_) = resp {
            eprintln!("wg-admin: request handler panicked");
        }
    }
    Ok(())
}

fn html(status: u16, body: String) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut r = Response::from_data(body.into_bytes()).with_status_code(status);
    r.add_header(hdr("Content-Type", "text/html; charset=utf-8"));
    r.add_header(hdr("Cache-Control", "no-store"));
    r.add_header(hdr("X-Content-Type-Options", "nosniff"));
    r.add_header(hdr("Referrer-Policy", "no-referrer"));
    r.add_header(hdr(
        "Content-Security-Policy",
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'self'",
    ));
    r
}

/// Same-origin auto-download helper: clicks the `a[data-autodl]` link once per
/// session. Static file so CSP can stay `script-src 'self'` (no inline JS).
const DL_JS: &str = r#"(function(){
  var a=document.querySelector('a[data-autodl]');
  if(!a)return;
  var k='wg_autodl_'+(a.getAttribute('data-tok')||'');
  try{ if(sessionStorage.getItem(k))return; sessionStorage.setItem(k,'1'); }catch(e){}
  setTimeout(function(){ window.location.href=a.href; },300);
})();
"#;

fn js_resp(status: u16, body: String) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut r = Response::from_data(body.into_bytes()).with_status_code(status);
    r.add_header(hdr("Content-Type", "application/javascript; charset=utf-8"));
    r.add_header(hdr("Cache-Control", "no-store"));
    r.add_header(hdr("X-Content-Type-Options", "nosniff"));
    r
}

fn json_resp(status: u16, body: String) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut r = Response::from_data(body.into_bytes()).with_status_code(status);
    r.add_header(hdr("Content-Type", "application/json; charset=utf-8"));
    r.add_header(hdr("Cache-Control", "no-store"));
    r
}

fn hdr(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).unwrap()
}

fn redirect(loc: &str, cookie: Option<&str>) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut r = Response::from_data(Vec::new()).with_status_code(303);
    r.add_header(hdr("Location", loc));
    if let Some(c) = cookie {
        r.add_header(hdr("Set-Cookie", c));
    }
    r
}

const CSS: &str = r#"
:root{
  --bg:#f3f5f9;--card:#fff;--card-2:#f8fafc;--text:#18212f;--muted:#66748a;
  --border:#e2e8f0;--border-strong:#cbd5e1;--accent:#2563eb;--accent-hover:#1d4ed8;
  --accent-soft:#eff4ff;--ink-on-accent:#fff;
  --ok:#15803d;--ok-bg:#e6f5eb;--warn:#a15c07;--warn-bg:#fdf1d3;--bad:#b91c1c;--bad-bg:#fde8e8;
  --dim-bg:#edf1f6;--code-bg:#f1f4f8;--radius:14px;
  --shadow:0 1px 2px rgba(16,24,40,.05),0 1px 3px rgba(16,24,40,.06);
}
@media (prefers-color-scheme:dark){
  :root{
    --bg:#0e131a;--card:#161e2a;--card-2:#1b2534;--text:#e5edf6;--muted:#8b98ab;
    --border:#263244;--border-strong:#37465c;--accent:#5b93ff;--accent-hover:#7aa8ff;
    --accent-soft:#1a2740;--ink-on-accent:#0b1220;
    --ok:#5fd38a;--ok-bg:#133021;--warn:#f3b545;--warn-bg:#3a2c0b;--bad:#f78c8c;--bad-bg:#3d1717;
    --dim-bg:#1e2836;--code-bg:#1d2735;--shadow:none;
  }
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--text);line-height:1.6;font-size:15px;
  font-family:system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
a{color:var(--accent);text-decoration:none} a:hover{text-decoration:underline}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
code{background:var(--code-bg);border-radius:5px;padding:.08rem .38rem;font-size:.86em}
pre{background:var(--code-bg);border:1px solid var(--border);border-radius:10px;padding:.9rem 1rem;
  overflow:auto;white-space:pre-wrap;word-break:break-all;font-size:.84rem;line-height:1.55;margin:.5rem 0}
.top{position:sticky;top:0;z-index:10;background:var(--card);background:color-mix(in srgb,var(--card) 88%,transparent);
  -webkit-backdrop-filter:blur(10px);backdrop-filter:blur(10px);border-bottom:1px solid var(--border)}
.top .wrap{display:flex;align-items:center;gap:.75rem;min-height:56px}
.brand{display:flex;align-items:center;gap:.55rem;font-weight:700;font-size:1.02rem;color:var(--text);letter-spacing:.01em}
.brand:hover{text-decoration:none}
.brand .dot{width:10px;height:10px;border-radius:50%;background:var(--accent);box-shadow:0 0 0 4px var(--accent-soft)}
.top .spacer{flex:1}
.top nav{display:flex;align-items:center;gap:.5rem;flex-wrap:wrap}
.wrap{max-width:1040px;margin:0 auto;padding:0 1.1rem}
main.wrap{padding-top:1.4rem;padding-bottom:3rem}
.center{max-width:460px;margin:8vh auto 0;padding:0 1rem}
h1{font-size:1.45rem;margin:.2rem 0 .3rem;letter-spacing:-.01em}
h2{font-size:1.05rem;margin:1.7rem 0 .65rem;letter-spacing:.01em}
.hide-xs{display:inline} @media (max-width:640px){.hide-xs{display:none}}
h3{font-size:.95rem;margin:0 0 .4rem}
p{margin:.45rem 0}
.muted{color:var(--muted)} .small{font-size:.84rem}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.card{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);
  padding:1.05rem 1.15rem;box-shadow:var(--shadow);margin:.7rem 0}
.card.tight{padding:.8rem 1rem}
.box{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);
  padding:1rem 1.15rem;box-shadow:var(--shadow);margin:.7rem 0}
.grid{display:grid;gap:.7rem} .g2{grid-template-columns:repeat(2,minmax(0,1fr))}
.g4{grid-template-columns:repeat(4,minmax(0,1fr))}
@media (max-width:760px){.g4{grid-template-columns:repeat(2,minmax(0,1fr))}.g2{grid-template-columns:1fr}}
.tile{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);
  padding:.85rem 1rem;box-shadow:var(--shadow);min-width:0}
.tile .k{font-size:.78rem;color:var(--muted);letter-spacing:.03em;text-transform:none}
.tile .v{font-size:1.05rem;font-weight:650;margin-top:.15rem;overflow-wrap:anywhere}
.tile .s{font-size:.8rem;color:var(--muted);margin-top:.1rem;overflow-wrap:anywhere}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:.35rem;vertical-align:middle}
.dot.ok{background:var(--ok)} .dot.warn{background:#d97706} .dot.bad{background:var(--bad)}
.pill{display:inline-flex;align-items:center;padding:.08rem .5rem;border-radius:999px;font-size:.76rem;
  font-weight:600;line-height:1.5;white-space:nowrap;vertical-align:middle}
.pill.ok{background:var(--ok-bg);color:var(--ok)}
.pill.warn{background:var(--warn-bg);color:var(--warn)}
.pill.bad{background:var(--bad-bg);color:var(--bad)}
.pill.dim{background:var(--dim-bg);color:var(--muted)}
.chip{display:inline-block;background:var(--code-bg);border:1px solid var(--border);border-radius:999px;
  padding:.05rem .55rem;font-size:.8rem;color:var(--text)}
.ok{color:var(--ok);font-weight:600} .warn{color:var(--bad);font-weight:600} .dim{color:var(--warn)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:.3rem;padding:.42rem .82rem;
  border:1px solid var(--border-strong);border-radius:9px;background:var(--card);cursor:pointer;
  font-size:.86rem;font-weight:550;text-decoration:none;color:var(--text);line-height:1.35;
  transition:background .12s,border-color .12s,color .12s;white-space:nowrap;font-family:inherit}
.btn:hover{background:var(--card-2);text-decoration:none;border-color:var(--muted)}
.btn.primary{background:var(--accent);border-color:var(--accent);color:var(--ink-on-accent)}
.btn.primary:hover{background:var(--accent-hover);border-color:var(--accent-hover)}
.btn.danger{color:var(--bad);border-color:var(--border-strong);border-color:color-mix(in srgb,var(--bad) 45%,transparent);background:var(--card)}
.btn.danger:hover{background:var(--bad-bg)}
.btn.ghost{border-color:transparent;background:transparent}
.btn.ghost:hover{background:var(--dim-bg)}
.btn.sm{padding:.22rem .55rem;font-size:.8rem;border-radius:7px}
input[type=text],input[type=password],input[type=datetime-local],select{width:100%;
  padding:.5rem .65rem;border:1px solid var(--border-strong);border-radius:9px;font-size:.92rem;
  background:var(--card);color:var(--text);font-family:inherit;min-width:0}
input:focus{outline:2px solid var(--accent);outline:2px solid color-mix(in srgb,var(--accent) 45%,transparent);outline-offset:1px;border-color:var(--accent)}
label.f{display:block;font-size:.8rem;color:var(--muted);margin-bottom:.2rem;font-weight:550}
.field{min-width:0}
.row{display:flex;gap:.6rem;align-items:flex-end;flex-wrap:wrap}
.row>.field{flex:1 1 160px}
.msg{border-radius:11px;padding:.7rem .95rem;margin:.75rem 0;font-size:.9rem;overflow-wrap:anywhere;
  border:1px solid transparent}
.msg.ok{background:var(--ok-bg);border-color:var(--ok);border-color:color-mix(in srgb,var(--ok) 30%,transparent);color:var(--ok);font-weight:500}
.msg.err{background:var(--bad-bg);border-color:var(--bad);border-color:color-mix(in srgb,var(--bad) 30%,transparent);color:var(--bad);font-weight:500}
.msg.info{background:var(--accent-soft);border-color:var(--accent);border-color:color-mix(in srgb,var(--accent) 25%,transparent);color:var(--text)}
.key{padding:0;overflow:hidden}
.key-head{display:flex;align-items:center;gap:.55rem;flex-wrap:wrap;padding:.9rem 1.15rem;
  border-bottom:1px solid var(--border);background:var(--card-2)}
.key-head .name{font-weight:700;font-size:1.02rem;margin-right:.1rem}
.key-head .push{flex:1}
.key-body{padding:.9rem 1.15rem}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:.55rem .9rem;margin-bottom:.65rem}
.meta .k{font-size:.75rem;color:var(--muted);letter-spacing:.02em}
.meta .v{font-size:.9rem;overflow-wrap:anywhere}
.tokens{border-top:1px dashed var(--border);padding-top:.65rem;margin-top:.35rem;display:grid;gap:.4rem}
.tok{display:flex;align-items:center;gap:.45rem;flex-wrap:wrap;font-size:.86rem}
.tok .push{flex:1}
.actions{display:flex;gap:.5rem;align-items:center;flex-wrap:wrap;margin-top:.8rem;padding-top:.7rem;
  border-top:1px solid var(--border)}
details.pop{display:inline-block;position:relative}
details.pop>summary{list-style:none;cursor:pointer}
details.pop>summary::-webkit-details-marker{display:none}
details.pop[open]>summary{background:var(--card-2);border-color:var(--muted)}
details.pop .pop-body{margin-top:.5rem;padding:.7rem;border:1px solid var(--border);border-radius:11px;
  background:var(--card-2);display:flex;gap:.5rem;align-items:flex-end;flex-wrap:wrap;max-width:420px}
details.pop .pop-body .field{flex:1 1 170px}
table{border-collapse:separate;border-spacing:0;width:100%;background:var(--card);
  border:1px solid var(--border);border-radius:var(--radius);overflow:hidden;box-shadow:var(--shadow);font-size:.87rem}
th{font-size:.76rem;color:var(--muted);font-weight:600;text-align:left;padding:.55rem .8rem;
  background:var(--card-2);border-bottom:1px solid var(--border);white-space:nowrap}
td{padding:.55rem .8rem;border-bottom:1px solid var(--border);vertical-align:top;overflow-wrap:anywhere}
tr:last-child td{border-bottom:0}
.table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;border-radius:var(--radius)}
.table-wrap table{box-shadow:none}
.login-card{background:var(--card);border:1px solid var(--border);border-radius:18px;padding:1.8rem 1.6rem 1.6rem;
  box-shadow:0 10px 30px -12px rgba(16,24,40,.18)}
.login-card .logo{width:44px;height:44px;border-radius:12px;background:var(--accent-soft);color:var(--accent);
  display:flex;align-items:center;justify-content:center;margin-bottom:.9rem}
.login-card h1{font-size:1.3rem;margin:0 0 .15rem}
.login-card p.sub{color:var(--muted);font-size:.88rem;margin:0 0 1.1rem}
.login-card .btn{width:100%;padding:.6rem;font-size:.95rem;margin-top:.9rem}
.hero{text-align:center;padding:.4rem 0 .2rem}
.hero .badge{display:inline-flex;align-items:center;gap:.4rem;padding:.25rem .7rem;border-radius:999px;
  background:var(--accent-soft);color:var(--accent);font-size:.8rem;font-weight:600;margin-bottom:.6rem}
.hero h1{font-size:1.55rem;margin:.1rem 0 .35rem}
.hero p{color:var(--muted);margin:0 auto;max-width:460px}
.redeem-form{margin-top:1.2rem}
.redeem-form .row{gap:.5rem}
.redeem-form input{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.92rem}
.redeem-form .btn{padding:.52rem 1.1rem}
.steps{counter-reset:step}
.step{position:relative;padding-left:2.2rem}
.step::before{counter-increment:step;content:counter(step);position:absolute;left:0;top:.05rem;width:1.55rem;height:1.55rem;
  border-radius:50%;background:var(--accent-soft);color:var(--accent);font-weight:700;font-size:.82rem;
  display:flex;align-items:center;justify-content:center}
.step h3{margin:.2rem 0 .4rem}
.qr-wrap{display:flex;justify-content:center;padding:.4rem 0 .2rem}
.qr{background:#fff;padding:10px;border-radius:14px;border:1px solid var(--border);display:inline-block;line-height:0}
.qr img{width:230px;height:230px;display:block}
details.conf-fold{margin-top:.5rem}
details.conf-fold>summary{list-style:none;cursor:pointer;display:inline-flex;align-items:center;gap:.4rem;
  padding:.4rem .8rem;border:1px solid var(--border-strong);border-radius:9px;background:var(--card);
  font-size:.86rem;font-weight:550;color:var(--text);user-select:none}
details.conf-fold>summary::-webkit-details-marker{display:none}
details.conf-fold>summary:hover{background:var(--card-2);border-color:var(--muted)}
details.conf-fold[open]>summary{margin-bottom:.45rem}
.dl-row{display:flex;align-items:center;gap:.6rem;flex-wrap:wrap;margin:.7rem 0 .1rem}
.dl-row .btn{padding:.55rem 1.05rem;font-size:.95rem;font-weight:650}
.note{font-size:.83rem;color:var(--muted)}
.sec-head{display:flex;align-items:baseline;gap:.6rem;flex-wrap:wrap;margin:1.7rem 0 .65rem}
.sec-head h2{margin:0}
.sec-head .muted{font-size:.84rem}
.empty{text-align:center;color:var(--muted);padding:1.6rem 1rem;border:1px dashed var(--border-strong);border-radius:var(--radius)}
footer.foot{color:var(--muted);font-size:.78rem;text-align:center;margin-top:2.2rem}
@media (max-width:560px){
  .wrap{padding:0 .8rem} .card,.box{padding:.85rem .9rem}
  .key-head{padding:.75rem .9rem}.key-body{padding:.8rem .9rem}
  .top .wrap{min-height:50px}
  h1{font-size:1.25rem}
}
"#;

const FAVICON: &str =
    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%232563eb'/%3E%3Cpath d='M9 16.5l4.5 4.5L23 11.5' fill='none' stroke='%23fff' stroke-width='3' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E";

fn page(title: &str, body: &str) -> String {
    page_shell(title, None, body)
}

/// Generic shell. `top` is an optional sticky header bar (admin pages).
fn page_shell(title: &str, top: Option<&str>, body: &str) -> String {
    let header = match top {
        Some(t) => format!("<header class=\"top\"><div class=\"wrap\">{t}</div></header>"),
        None => String::new(),
    };
    format!(
        r#"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><link rel="icon" href="{FAVICON}"><title>{title}</title>
<style>{CSS}</style></head><body>{header}{body}</body></html>"#,
        title = html_escape(title),
        header = header,
        body = body
    )
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        m.insert(url_decode(k), url_decode(v));
    }
    m
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len() => {
                let hexpair = |b: u8| (b as char).to_digit(16);
                match (hexpair(b[i + 1]), hexpair(b[i + 2])) {
                    (Some(hi), Some(lo)) => {
                        out.push((hi * 16 + lo) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn cookie_of(req: &Request, name: &str) -> Option<String> {
    for h in req.headers() {
        if h.field.as_str().as_str().eq_ignore_ascii_case("cookie") {
            for part in h.value.as_str().split(';') {
                let part = part.trim();
                if let Some(v) = part.strip_prefix(&format!("{name}=")) {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

fn client_ip(req: &Request) -> String {
    for h in req.headers() {
        if h.field.as_str().as_str().eq_ignore_ascii_case("x-forwarded-for") {
            return h.value.as_str().split(',').next().unwrap_or("").trim().to_string();
        }
    }
    req.remote_addr().map(|a| a.ip().to_string()).unwrap_or_default()
}

fn read_body(req: &mut Request) -> HashMap<String, String> {
    let mut body = String::new();
    let _ = req.as_reader().take(64 * 1024).read_to_string(&mut body);
    parse_query(&body)
}

fn handle(app: &App, mut req: Request) {
    let method = req.method().clone();
    let raw_url = req.url().to_string();
    let (path, query) = match raw_url.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query(q)),
        None => (raw_url.clone(), HashMap::new()),
    };
    let _ = &query;
    // Strip nginx prefix.
    let rest = if path == BASE || path == "/" {
        "/".to_string()
    } else if let Some(r) = path.strip_prefix(BASE) {
        if r.is_empty() { "/".into() } else { r.to_string() }
    } else {
        path.clone()
    };

    if method == Method::Get && rest.starts_with("/c/") {
        let raw = rest.trim_start_matches("/c/");
        if let Some(tok) = raw.strip_suffix(".conf") {
            let _ = req.respond(redeem_conf(app, tok));
            return;
        }
        let tok = raw.trim_end_matches(".conf").to_string();
        let ua = header_of(&req, "user-agent").unwrap_or_default();
        let _ = req.respond(redeem_get(app, &tok, &ua));
        return;
    }
    if method == Method::Get && rest.starts_with("/qr/") {
        let tok = rest.trim_start_matches("/qr/").trim_end_matches(".svg").to_string();
        let _ = req.respond(redeem_qr(app, &tok));
        return;
    }
    let resp = match (method, rest.as_str()) {
        (Method::Get, "/dl.js") => js_resp(200, DL_JS.to_string()),
        (Method::Get, "/") => page_redeem_input(None),
        (Method::Post, "/redeem") => {
            let form = read_body(&mut req);
            let tok = form.get("token").cloned().unwrap_or_default();
            let ua = header_of(&req, "user-agent").unwrap_or_default();
            redeem_get(app, tok.trim(), &ua)
        }
        (Method::Get, "/status.json") => status_json(app),
        (Method::Get, "/admin/login") => page_login(app, None, false),
        (Method::Post, "/admin/login") => admin_login(app, &mut req),
        (Method::Post, "/admin/logout") => admin_logout(app, &mut req),
        (Method::Get, "/admin") | (Method::Get, "/admin/") => admin_dashboard(app, &req),
        (Method::Post, "/admin/action") => admin_action(app, &mut req),
        _ => html(404, page("404", "<div class=\"center\"><div class=\"login-card\"><h1>404</h1><p class=\"sub\">页面不存在。</p><a class=\"btn\" href=\"/download/wg/\">返回首页</a></div></div>")),
    };
    let _ = req.respond(resp);
}

// ---------------- redemption ----------------

fn redeem_page(status: u16, title: &str, content: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    let hero = r#"<div class="hero"><span class="badge">校园网借网 · WireGuard</span><h1>VPN 配置领取</h1>
<p>粘贴出借人发给你的令牌，即可获取你的专属 WireGuard 配置。</p></div>"#;
    let form = format!(
        r#"<div class="box redeem-form"><form method="post" action="{BASE}/redeem">
<label class="f" for="tok">领取令牌（32 位十六进制）</label>
<div class="row"><div class="field"><input id="tok" type="text" name="token" placeholder="例如 3f9a0c…" autocomplete="off" autocapitalize="off" spellcheck="false" autofocus></div><button class="btn primary" type="submit">获取配置</button></div>
</form></div>"#,
        BASE = BASE
    );
    let body = format!(
        "<div class=\"center\" style=\"max-width:620px;margin-top:5vh\">{hero}{content}{form}<footer class=\"foot\">仅限本人使用 · 配置含密钥，请勿外传</footer></div>"
    );
    html(status, page(title, &body))
}

fn page_redeem_input(msg: Option<(bool, String)>) -> Response<std::io::Cursor<Vec<u8>>> {
    let content = match msg {
        Some((ok, m)) => format!(
            "<div class=\"msg {}\">{}</div>",
            if ok { "ok" } else { "err" },
            html_escape(&m)
        ),
        None => String::new(),
    };
    redeem_page(200, "校园网借网 · VPN 配置领取", &content)
}

fn header_of(req: &Request, name: &str) -> Option<String> {
    for h in req.headers() {
        if h.field.as_str().as_str().eq_ignore_ascii_case(name) {
            return Some(h.value.as_str().to_string());
        }
    }
    None
}

/// Coarse client class from the User-Agent. Desktop browsers (Windows/macOS/
/// Linux) get file-import instructions matching the official WireGuard client
/// (desktop has no QR import); everything else (phones/tablets/unknown) gets
/// the QR-first instructions.
#[derive(Clone, Copy, PartialEq)]
enum ClientKind {
    Desktop,
    Mobile,
}

fn client_kind(ua: &str) -> ClientKind {
    let u = ua.to_ascii_lowercase();
    let mobile = u.contains("mobile") || u.contains("android") || u.contains("iphone") || u.contains("ipad") || u.contains("ipod");
    let desktop_os = u.contains("windows nt") || u.contains("macintosh") || u.contains("mac os x") || u.contains("x11") || u.contains("linux") || u.contains("cros");
    if mobile || !desktop_os {
        ClientKind::Mobile
    } else {
        ClientKind::Desktop
    }
}

fn redeem_result(status: u16, err_msg: Option<&str>, k: Option<(&store::KeyRec, &str)>, tok: &str, kind: ClientKind) -> Response<std::io::Cursor<Vec<u8>>> {
    match (err_msg, k) {
        (Some(e), _) => {
            let content = format!("<div class=\"msg err\" style=\"margin-top:1.2rem\">{}</div>", html_escape(e));
            redeem_page(status, "配置领取失败", &content)
        }
        (None, Some((key, conf))) => {
            let exp = match key.expires_at {
                Some(t) => format!("{}（{}后到期）", fmt_time(t), remain(t)),
                None => "长期有效".to_string(),
            };
            let dl_name = format!("wg-{}.conf", key.name);
            // Step 1 (import instructions) and step 3 wording differ by client class.
            let (import_title, import_note, copy_note, reconnect_note) = match kind {
                ClientKind::Desktop => (
                    "导入 Windows / 电脑 WireGuard 客户端".to_string(),
                    "1. 点开下载好的 <code>{dl_name}</code>，在 WireGuard 客户端点「导入隧道 → 从文件导入」选择它（或把文件直接拖进客户端窗口）。<br>2. 回到列表，点隧道旁的「连接」即可。",
                    "若客户端不方便选文件：把下面内容另存为 <code>{dl_name}</code> 再导入，或直接粘贴到 WireGuard 的「添加空隧道」中。",
                    "路由器更换公网地址后，重新打开本页面下载新的配置；在 WireGuard 客户端删除旧隧道后导入新文件（同名隧道不会覆盖）。若令牌失效请联系出借人。",
                ),
                ClientKind::Mobile => (
                    "导入 WireGuard 应用".to_string(),
                    "1. 点开下载好的 <code>{dl_name}</code>，选择用官方 <b>WireGuard</b> 应用打开即可导入（iPhone 也可用「文件」App 打开）。<br>2. 回到应用，打开隧道开关即可连接。",
                    "若无法点开文件：在 WireGuard 应用里「从文件导入」选择已保存的 <code>{dl_name}</code>，或直接粘贴下面内容到新隧道。",
                    "路由器更换公网地址后，用手机流量或已认证 Wi-Fi 重新打开本页面获取最新配置即可。若令牌失效请联系出借人。",
                ),
            };
            let import_note = import_note.replace("{dl_name}", &html_escape(&dl_name));
            let copy_note = copy_note.replace("{dl_name}", &html_escape(&dl_name));
            let steps = match kind {
                ClientKind::Desktop => format!(
                    r#"  <div class="step">
    <h3>自动下载配置文件</h3>
    <p class="note">本页会自动开始下载 <code>{dl_name}</code>；若没有反应，点下面的按钮。</p>
    <p class="dl-row"><a class="btn primary" href="{BASE}/c/{tok_attr}.conf" download="{dl_name}" data-autodl data-tok="{tok_attr}">↓ 下载 {dl_name}</a><span class="note">下载完成后直接导入，无需再复制内容。</span></p>
    <script src="{BASE}/dl.js" defer></script>
  </div>
  <div class="step" style="margin-top:1.1rem">
    <h3>{import_title}</h3>
    <p class="note">{import_note}</p>
    <p class="note">没装客户端？先从 <b>wireguard.com/install</b> 或 Microsoft Store 安装官方 <b>WireGuard</b>（Windows / macOS / Linux 均有官方客户端）。</p>
  </div>
  <div class="step" style="margin-top:1.1rem">
    <h3>或复制配置文本</h3>
    <p class="note">{copy_note}</p>
    <details class="conf-fold"><summary>显示配置文本（含私钥，请勿外传）</summary><pre id="conf">{conf}</pre></details>
  </div>
  <div class="step" style="margin-top:1.1rem">
    <h3>以后连不上怎么办</h3>
    <p class="note">{reconnect_note}</p>
  </div>"#,
                    dl_name = html_escape(&dl_name),
                    BASE = BASE,
                    tok_attr = html_escape(tok),
                    import_title = import_title,
                    import_note = import_note,
                    copy_note = copy_note,
                    conf = html_escape(conf),
                    reconnect_note = reconnect_note
                ),
                ClientKind::Mobile => format!(
                    r#"  <div class="step">
    <h3>自动下载配置文件</h3>
    <p class="note">本页会自动开始下载 <code>{dl_name}</code>；若没有反应，点下面的按钮。</p>
    <p class="dl-row"><a class="btn primary" href="{BASE}/c/{tok_attr}.conf" download="{dl_name}" data-autodl data-tok="{tok_attr}">↓ 下载 {dl_name}</a><span class="note">下载后点开该文件，选择用官方 <b>WireGuard</b> 应用打开即可导入。</span></p>
    <script src="{BASE}/dl.js" defer></script>
  </div>
  <div class="step" style="margin-top:1.1rem">
    <h3>{import_title}</h3>
    <p class="note">{import_note}</p>
  </div>
  <div class="step" style="margin-top:1.1rem">
    <h3>手机扫码导入</h3>
    <p class="note">也可以安装官方 <b>WireGuard</b> 应用，点右上角「+ → 从二维码导入」扫描下方二维码。</p>
    <div class="qr-wrap"><div class="qr"><img alt="配置二维码" src="data:image/svg+xml;base64,{qr_b64}"></div></div>
    <p class="note" style="text-align:center">二维码内容即下方配置文本（含私钥），请勿截图外传。</p>
  </div>
  <div class="step" style="margin-top:1.1rem">
    <h3>或复制配置文本导入</h3>
    <p class="note">{copy_note}</p>
    <details class="conf-fold"><summary>显示配置文本（含私钥，请勿外传）</summary><pre id="conf">{conf}</pre></details>
  </div>
  <div class="step" style="margin-top:1.1rem">
    <h3>以后连不上怎么办</h3>
    <p class="note">{reconnect_note}</p>
  </div>"#,
                    dl_name = html_escape(&dl_name),
                    BASE = BASE,
                    tok_attr = html_escape(tok),
                    import_title = import_title,
                    import_note = import_note,
                    copy_note = copy_note,
                    qr_b64 = conf_qr_base64(conf),
                    conf = html_escape(conf),
                    reconnect_note = reconnect_note
                ),
            };
            let content = format!(
                r#"<div class="msg ok" style="margin-top:1.2rem;text-align:left">已为 <b>{name}</b> 生成 WireGuard 配置 · 有效期：{exp}</div>
<div class="card steps" style="margin-top:.9rem;text-align:left">
{steps}
</div>
<p style="margin-top:1rem"><a class="btn ghost" href="{BASE}/">← 重新输入令牌</a></p>"#,
                name = html_escape(&key.name),
                exp = html_escape(&exp),
                steps = steps,
                BASE = BASE
            );
            redeem_page(200, "VPN 配置已生成", &content)
        }
        _ => redeem_page(400, "配置领取失败", "<div class=\"msg err\">请求无效。</div>"),
    }
}


fn redeem_get(app: &App, tok: &str, ua: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    if tok.is_empty() {
        return page_redeem_input(None);
    }
    let kind = client_kind(ua);
    let guard = match app.store.lock() {
        Ok(g) => g,
        Err(_) => return redeem_result(500, Some("服务器内部错误，请稍后再试"), None, tok, kind),
    };
    let mut st = match app.store.load(&guard) {
        Ok(s) => s,
        Err(_) => return redeem_result(500, Some("服务器内部错误，请稍后再试"), None, tok, kind),
    };
    let res = st.redeem(tok);
    match res {
        Ok((k, conf)) => {
            if let Err(e) = app.store.save(&guard, &st) {
                eprintln!("wg-admin: redeem save failed: {e}");
            }
            redeem_result(200, None, Some((&k, &conf)), tok, kind)
        }
        Err(e) => {
            // still persist last_used? no; single-use not enforced
            if let Err(se) = app.store.save(&guard, &st) {
                eprintln!("wg-admin: redeem save failed: {se}");
            }
            let status = match e {
                RedeemErr::Unknown => 404,
                RedeemErr::NoEndpoint => 503,
                _ => 410,
            };
            redeem_result(status, Some(e.message()), None, tok, kind)
        }
    }
}

/// `GET /c/<token>.conf` — the config as a file attachment (auto-download target).
fn redeem_conf(app: &App, tok: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    let guard = match app.store.lock() {
        Ok(g) => g,
        Err(_) => return html(500, "error".into()),
    };
    let mut st = match app.store.load(&guard) {
        Ok(s) => s,
        Err(_) => return html(500, "error".into()),
    };
    match st.redeem(tok) {
        Ok((k, conf)) => {
            if let Err(e) = app.store.save(&guard, &st) {
                eprintln!("wg-admin: conf save failed: {e}");
            }
            let mut r = Response::from_data(conf.into_bytes()).with_status_code(200);
            r.add_header(hdr("Content-Type", "text/plain; charset=utf-8"));
            r.add_header(hdr(
                "Content-Disposition",
                &format!("attachment; filename=\"wg-{}.conf\"", k.name),
            ));
            r.add_header(hdr("Cache-Control", "no-store"));
            r.add_header(hdr("X-Content-Type-Options", "nosniff"));
            r.add_header(hdr("Referrer-Policy", "no-referrer"));
            r
        }
        Err(e) => {
            let status = match e {
                RedeemErr::Unknown => 404,
                RedeemErr::NoEndpoint => 503,
                _ => 410,
            };
            let mut r = Response::from_data(e.message().as_bytes().to_vec()).with_status_code(status);
            r.add_header(hdr("Content-Type", "text/plain; charset=utf-8"));
            r.add_header(hdr("Cache-Control", "no-store"));
            r
        }
    }
}

fn redeem_qr(app: &App, tok: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    let guard = match app.store.lock() {
        Ok(g) => g,
        Err(_) => return html(500, "error".into()),
    };
    let mut st = match app.store.load(&guard) {
        Ok(s) => s,
        Err(_) => return html(500, "error".into()),
    };
    match st.redeem(tok) {
        Ok((_k, conf)) => {
            if let Err(e) = app.store.save(&guard, &st) {
                eprintln!("wg-admin: qr save failed: {e}");
            }
            let svg = render_qr(&conf).unwrap_or_default();
            let mut r = Response::from_string(svg).with_status_code(200);
            r.add_header(hdr("Content-Type", "image/svg+xml"));
            r.add_header(hdr("Cache-Control", "no-store"));
            r
        }
        Err(e) => {
            let status = match e {
                RedeemErr::Unknown => 404,
                RedeemErr::NoEndpoint => 503,
                _ => 410,
            };
            let msg = format!("{} {}\n", status, e.message());
            let mut r = Response::from_string(msg).with_status_code(status);
            r.add_header(hdr("Content-Type", "text/plain; charset=utf-8"));
            r.add_header(hdr("Cache-Control", "no-store"));
            r
        }
    }
}

fn status_json(app: &App) -> Response<std::io::Cursor<Vec<u8>>> {
    let guard = match app.store.lock() {
        Ok(g) => g,
        Err(_) => return json_resp(500, "{\"error\":\"lock\"}".into()),
    };
    let st = match app.store.load(&guard) {
        Ok(s) => s,
        Err(_) => return json_resp(500, "{\"error\":\"load\"}".into()),
    };
    let t = now();
    let peers = st.desired_peers(t).len();
    let mut out = String::new();
    out.push_str("{\"endpoint\":\"");
    out.push_str(&json_esc(&st.endpoint()));
    out.push_str("\",\"alt_endpoint\":\"");
    out.push_str(&json_esc(&st.agent.alt_endpoint));
    out.push_str("\",\"updated_at\":");
    out.push_str(&st.last_change_at.to_string());
    out.push_str(",\"synced_at\":");
    out.push_str(&st.agent.last_report_at.unwrap_or(0).to_string());
    out.push_str(",\"synth\":\"");
    out.push_str(&st.desired_synth(t));
    out.push('"');
    out.push_str(&format!(",\"peers\":{peers}}}\n"));
    json_resp(200, out)
}

fn json_esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn ago(t: u64) -> String {
    let now = now();
    if t >= now {
        return "刚刚".into();
    }
    let s = now - t;
    if s < 60 {
        format!(" {s} 秒前")
    } else if s < 3600 {
        format!(" {} 分钟前", s / 60)
    } else if s < 86400 {
        format!(" {} 小时前", s / 3600)
    } else {
        format!(" {} 天前", s / 86400)
    }
}

fn remain(t: u64) -> String {
    let now = now();
    if t <= now {
        return "已到期".into();
    }
    let s = t - now;
    if s < 3600 {
        format!("{} 分钟", s / 60 + 1)
    } else if s < 86400 {
        format!("{} 小时", s / 3600)
    } else {
        format!("{} 天", s / 86400)
    }
}

// ---------------- admin ----------------
// Note: the + in base64 must be percent-encoded inside data: URIs.

fn render_qr(text: &str) -> Option<String> {
    let code = QrCode::new(text.as_bytes()).ok()?;
    Some(
        code.render::<svg::Color>()
            .min_dimensions(240, 240)
            .dark_color(svg::Color("#000000"))
            .light_color(svg::Color("#ffffff"))
            .build(),
    )
}

fn conf_qr_base64(conf: &str) -> String {
    use base64::Engine;
    let svg = render_qr(conf).unwrap_or_default();
    base64::engine::general_purpose::STANDARD.encode(svg.as_bytes())
}

fn page_login(app: &App, msg: Option<&str>, _bad: bool) -> Response<std::io::Cursor<Vec<u8>>> {
    let _ = app;
    let m = msg
        .map(|x| format!("<div class=\"msg err\">{}</div>", html_escape(x)))
        .unwrap_or_default();
    let body = format!(
        r#"<div class="center">
<div class="login-card">
<div class="logo" aria-hidden="true"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/></svg></div>
<h1>WireGuard 管理后台</h1><p class="sub">借网密钥与令牌管理 · 请验证管理员身份</p>{m}
<form method="post" action="{BASE}/admin/login">
<label class="f" for="pw">管理员密码</label>
<input id="pw" type="password" name="password" autofocus autocomplete="current-password" placeholder="输入密码">
<button class="btn primary" type="submit">登录</button></form>
</div>
<footer class="foot"><a href="{BASE}/">← 返回配置领取页</a></footer></div>"#,
        BASE = BASE,
        m = m
    );
    html(200, page("管理后台登录", &body))
}

fn admin_login(app: &App, req: &mut Request) -> Response<std::io::Cursor<Vec<u8>>> {
    let ip = client_ip(req);
    {
        let mut fails = app.login_fails.lock().unwrap();
        if let Some((n, until)) = fails.get(&ip) {
            if *n >= 10 && Instant::now() < *until {
                return page_login(app, Some("尝试次数过多，请几分钟后再试"), true);
            }
        }
    }
    let form = read_body(req);
    let pw = form.get("password").cloned().unwrap_or_default();
    let guard = match app.store.lock() {
        Ok(g) => g,
        Err(_) => return html(500, "lock error".into()),
    };
    let mut st = match app.store.load(&guard) {
        Ok(s) => s,
        Err(_) => return html(500, "load error".into()),
    };
    if crypto::verify_password(&pw, &st.admin.salt, &st.admin.hash, st.admin.iters) {
        let (id, _sess) = store::admin_create_session(&mut st);
        st.audit("admin", "login", &ip);
        if let Err(e) = app.store.save(&guard, &st) {
            eprintln!("wg-admin: login save failed: {e}");
            return html(500, page("错误", "<div class=\"center\"><div class=\"login-card\"><h1>服务器错误</h1><p class=\"sub\">无法保存会话，请稍后再试。</p></div></div>"));
        }
        app.login_fails.lock().unwrap().remove(&ip);
        let cookie = format!(
            "{COOKIE}={id}; Path={BASE}; HttpOnly; Secure; SameSite=Lax; Max-Age=43200"
        );
        redirect(&format!("{BASE}/admin/"), Some(&cookie))
    } else {
        let mut fails = app.login_fails.lock().unwrap();
        let e = fails.entry(ip).or_insert((0, Instant::now()));
        e.0 += 1;
        e.1 = Instant::now() + Duration::from_secs(300);
        fails.retain(|_, (_, until)| Instant::now() < *until);
        drop(fails);
        st.audit("unknown", "login-failed", "");
        if let Err(e) = app.store.save(&guard, &st) {
            eprintln!("wg-admin: login audit save failed: {e}");
        }
        page_login(app, Some("密码错误，请重试"), true)
    }
}

fn admin_logout(app: &App, req: &mut Request) -> Response<std::io::Cursor<Vec<u8>>> {
    let sid = cookie_of(req, COOKIE);
    if let Some(id) = sid {
        if let Ok(guard) = app.store.lock() {
            if let Ok(mut st) = app.store.load(&guard) {
                let h = crate::util::sha256_hex(id.as_bytes());
                st.sessions.retain(|s| s.hash != h);
                if let Err(e) = app.store.save(&guard, &st) {
                    eprintln!("wg-admin: logout save failed: {e}");
                }
            }
        }
    }
    let cookie = format!("{COOKIE}=; Path={BASE}; HttpOnly; Secure; SameSite=Lax; Max-Age=0");
    redirect(&format!("{BASE}/admin/login"), Some(&cookie))
}

fn find_session(st: &mut State, req: &Request) -> Option<usize> {
    let id = cookie_of(req, COOKIE)?;
    let h = crate::util::sha256_hex(id.as_bytes());
    let t = now();
    st.sessions.retain(|s| s.expires_at > t);
    st.sessions.iter().position(|s| s.hash == h)
}

/// Hidden CSRF + op inputs shared by every admin action form.
fn op_fields(csrf: &str, op: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{c}\"><input type=\"hidden\" name=\"op\" value=\"{o}\">",
        c = html_escape(csrf),
        o = op
    )
}

fn admin_dashboard(app: &App, req: &Request) -> Response<std::io::Cursor<Vec<u8>>> {
    let guard = match app.store.lock() {
        Ok(g) => g,
        Err(_) => return html(500, "lock error".into()),
    };
    let mut st = match app.store.load(&guard) {
        Ok(s) => s,
        Err(_) => return html(500, "load error".into()),
    };
    let Some(si) = find_session(&mut st, req) else {
        return redirect(&format!("{BASE}/admin/login"), None);
    };
    let csrf = st.sessions[si].csrf.clone();
    let sess_hash = st.sessions[si].hash.clone();
    let (flash, flash_kind) = match app.flashes.lock().unwrap().remove(&sess_hash) {
        Some((msg, kind)) => (Some(msg), Some(kind)),
        None => (None, None),
    };
    let t = now();
    let ep = st.endpoint();
    let report_age = st.agent.last_report_at.map(|x| t.saturating_sub(x));
    let desired = st.desired_synth(t);
    let applied_ok = st.agent.applied_synth == desired;
    let router_pubs: Vec<String> = st.agent.peer_stats.keys().cloned().collect();

    // ---- top bar ----
    let top = format!(
        r#"<a class="brand" href="{BASE}/admin/"><span class="dot"></span>WireGuard 借网管理</a><span class="spacer"></span><nav><a class="btn ghost sm" href="{BASE}/" target="_blank" rel="noopener">兑换页 ↗</a><form class="inline" method="post" action="{BASE}/admin/logout"><button class="btn ghost sm" type="submit">退出登录</button></form></nav>"#,
        BASE = BASE
    );

    let mut body = String::new();
    body.push_str("<main class=\"wrap\">");

    // ---- overview tiles ----
    let (dot_cls, router_v, router_s) = match report_age {
        Some(a) if a < 180 => ("ok", "在线".to_string(), format!("路由器 {} 秒前上报", a)),
        Some(a) => ("warn", "离线？".to_string(), format!("已 {} 秒未上报，请检查路由器", a)),
        None => ("bad", "未上报".to_string(), "路由器尚未连接过".to_string()),
    };
    let active_keys = st.keys.values().filter(|k| st.key_active(k, t)).count();
    let valid_tokens = st.tokens.iter().filter(|x| st.token_status(x, t) == "有效").count();
    let (sync_cls, sync_v, sync_s) = if applied_ok {
        ("ok pill", "已一致", "路由器已应用最新配置")
    } else {
        ("warn pill", "等待同步", "路由器将在下个同步周期应用")
    };
    body.push_str(&format!(
        r#"<div class="sec-head"><h2>概览</h2><span class="muted hide-xs">服务器公钥 <code>{spub}</code></span></div>
<div class="grid g4">
  <div class="tile"><div class="k">路由器状态</div><div class="v"><span class="dot {dot}"></span>{rv}</div><div class="s">{rs}</div></div>
  <div class="tile"><div class="k">配置同步</div><div class="v"><span class="pill {sync_cls}">{sync_v}</span></div><div class="s">{sync_s}</div></div>
  <div class="tile"><div class="k">生效密钥</div><div class="v">{ak} / {tk}</div><div class="s">有效令牌 {vt} 枚</div></div>
  <div class="tile"><div class="k">当前端点</div><div class="v mono" style="font-size:.95rem;overflow-wrap:normal;word-break:break-word">{ep}</div><div class="s">备用 {alt}</div></div>
</div>"#,
        spub = html_escape(&st.server_public_key),
        dot = dot_cls,
        rv = router_v,
        rs = html_escape(&router_s),
        sync_cls = sync_cls,
        sync_v = sync_v,
        sync_s = sync_s,
        ak = active_keys,
        tk = st.keys.len(),
        vt = valid_tokens,
        ep = html_escape(if ep.is_empty() { "（未上报）" } else { &ep }),
        alt = html_escape(if st.agent.alt_endpoint.is_empty() { "-" } else { &st.agent.alt_endpoint }),
    ));

    if let Some(e) = &st.agent.last_error {
        body.push_str(&format!(
            "<div class=\"msg err\">路由器上报错误：{}</div>",
            html_escape(e)
        ));
    }

    if let Some(m) = flash {
        let cls = if flash_kind.as_deref() == Some("err") { "err" } else { "ok" };
        body.push_str(&format!("<div class=\"msg {}\">{}</div>", cls, html_escape(&m)));
    }

    // ---- new key ----
    body.push_str(&format!(
        r#"<div class="sec-head"><h2>密钥与令牌</h2><span class="muted">共 {n} 个密钥</span></div>
<div class="card tight"><form method="post" action="{BASE}/admin/action">
{hidden}
<div class="row">
  <div class="field" style="flex:1 1 150px"><label class="f" for="nk_name">名字</label><input id="nk_name" type="text" name="name" placeholder="alice_2" required></div>
  <div class="field" style="flex:2 1 220px"><label class="f" for="nk_note">备注（可选）</label><input id="nk_note" type="text" name="note" placeholder="借给谁 / 用途"></div>
  <div class="field" style="flex:1 1 190px"><label class="f" for="nk_exp">隧道有效期至（留空 = 长期）</label><input id="nk_exp" type="datetime-local" name="expires"></div>
  <button class="btn primary" type="submit">＋ 创建密钥</button>
</div>
<p class="note" style="margin:.5rem 0 0">创建后自动分配 10.66.0.x 地址并生成一枚令牌（令牌只显示一次）。</p>
</form></div>"#,
        n = st.keys.len(),
        BASE = BASE,
        hidden = op_fields(&csrf, "key_create")
    ));

    // ---- key cards ----
    if st.keys.is_empty() {
        body.push_str("<div class=\"empty\">还没有密钥。用上面的表单创建第一个吧。</div>");
    }
    for k in st.keys.values() {
        let key_expired = k.expires_at.map(|e| e <= t).unwrap_or(false);
        let (pill_cls, state) = if !k.enabled {
            ("dim", "已停用")
        } else if key_expired {
            ("warn", "已到期")
        } else if router_pubs.contains(&k.public_key) {
            ("ok", "生效中")
        } else {
            ("dim", "待生效")
        };
        let exp_html = match k.expires_at {
            Some(e) => format!(
                "{} <span class=\"muted\">· {}</span>",
                fmt_time(e),
                remain(e)
            ),
            None => "长期有效".to_string(),
        };
        let hs_html = match st.agent.peer_stats.get(&k.public_key) {
            Some(s) if s.latest_handshake > 0 => format!(
                "握手{} · 下行 {:.1} MB · 上行 {:.1} MB{}",
                ago(s.latest_handshake),
                s.rx as f64 / 1048576.0,
                s.tx as f64 / 1048576.0,
                if s.latest_handshake < t.saturating_sub(180) { " · 已离线" } else { "" }
            ),
            _ => "尚无握手记录".to_string(),
        };
        let mut tok_html = String::new();
        let mut any_tok = false;
        for tok in st.tokens.iter().filter(|x| x.key == k.name) {
            any_tok = true;
            let stt = st.token_status(tok, t);
            let cls = if stt == "有效" { "ok" } else { "warn" };
            let exp = match tok.expires_at {
                Some(e) => format!(" · 至 {}", fmt_time(e)),
                None => String::new(),
            };
            let label = if tok.label.is_empty() {
                String::new()
            } else {
                format!("<span>{}</span>", html_escape(&tok.label))
            };
            tok_html.push_str(&format!(
                "<div class=\"tok\">{label}<code>{hash8}</code><span class=\"pill {cls}\">{stt}</span><span class=\"muted small\">用 {uses} 次 · 最近 {last}{exp}</span><span class=\"push\"></span>{revoke}</div>",
                label = label,
                hash8 = &tok.hash[..8],
                cls = cls,
                stt = stt,
                uses = tok.uses,
                last = tok.last_used_at.map(fmt_time).unwrap_or_else(|| "从未".into()),
                exp = html_escape(&exp),
                revoke = if tok.revoked_at.is_none() {
                    format!(
                        "<form class=\"inline\" method=\"post\" action=\"{BASE}/admin/action\">{hidden}<input type=\"hidden\" name=\"hash\" value=\"{h}\"><button class=\"btn ghost sm\" type=\"submit\">撤销</button></form>",
                        BASE = BASE,
                        hidden = op_fields(&csrf, "token_revoke"),
                        h = html_escape(&tok.hash)
                    )
                } else {
                    String::new()
                }
            ));
        }
        if !any_tok {
            tok_html.push_str("<div class=\"tok muted small\">暂无令牌</div>");
        }
        let tok_form = format!(
            r#"<details class="pop"><summary class="btn sm">＋ 新增令牌</summary><div class="pop-body"><form method="post" action="{BASE}/admin/action" style="display:flex;gap:.5rem;align-items:flex-end;flex-wrap:wrap;width:100%">{hidden}<input type="hidden" name="key" value="{name}"><div class="field"><label class="f">标签</label><input type="text" name="label" placeholder="例如 手机号备注"></div><div class="field"><label class="f">有效期至（留空 = 长期）</label><input type="datetime-local" name="expires"></div><button class="btn primary sm" type="submit">生成令牌</button></form></div></details>"#,
            BASE = BASE,
            hidden = op_fields(&csrf, "token_create"),
            name = html_escape(&k.name)
        );
        let toggle = if k.enabled {
            format!(
                "<form class=\"inline\" method=\"post\" action=\"{BASE}/admin/action\">{hidden}<input type=\"hidden\" name=\"name\" value=\"{n}\"><button class=\"btn sm\" type=\"submit\">停用</button></form>",
                BASE = BASE,
                hidden = op_fields(&csrf, "key_disable"),
                n = html_escape(&k.name)
            )
        } else {
            format!(
                "<form class=\"inline\" method=\"post\" action=\"{BASE}/admin/action\">{hidden}<input type=\"hidden\" name=\"name\" value=\"{n}\"><button class=\"btn sm\" type=\"submit\">启用</button></form>",
                BASE = BASE,
                hidden = op_fields(&csrf, "key_enable"),
                n = html_escape(&k.name)
            )
        };
        let renew_pop = format!(
            r#"<details class="pop"><summary class="btn sm">改期</summary><div class="pop-body"><form method="post" action="{BASE}/admin/action" style="display:flex;gap:.5rem;align-items:flex-end;flex-wrap:wrap;width:100%">{hidden}<input type="hidden" name="name" value="{n}"><div class="field"><label class="f">新的到期时间（留空 = 改为长期）</label><input type="datetime-local" name="expires"></div><button class="btn primary sm" type="submit">保存</button></form></div></details>"#,
            BASE = BASE,
            hidden = op_fields(&csrf, "key_renew"),
            n = html_escape(&k.name)
        );
        let del_pop = format!(
            r#"<details class="pop"><summary class="btn danger sm">删除</summary><div class="pop-body"><form method="post" action="{BASE}/admin/action" style="display:flex;gap:.5rem;align-items:center;flex-wrap:wrap;width:100%">{hidden}<input type="hidden" name="name" value="{n}"><span class="small" style="flex:1 1 160px">删除后其全部令牌失效，路由器下个周期移除该 peer，不可恢复。</span><button class="btn danger sm" type="submit">确认删除</button></form></div></details>"#,
            BASE = BASE,
            hidden = op_fields(&csrf, "key_delete"),
            n = html_escape(&k.name)
        );
        let note_html = if k.note.is_empty() {
            "<span class=\"muted\">—</span>".to_string()
        } else {
            html_escape(&k.note)
        };
        body.push_str(&format!(
            r#"<section class="card key">
  <div class="key-head"><span class="name">{name}</span><span class="chip mono">{addr}</span><span class="pill {pill_cls}">{state}</span><span class="push"></span><span class="muted small">{hs}</span></div>
  <div class="key-body">
    <div class="meta">
      <div><div class="k">隧道有效期</div><div class="v">{exp}</div></div>
      <div><div class="k">备注</div><div class="v">{note}</div></div>
    </div>
    <div class="tokens">{tokens}{tok_form}</div>
    <div class="actions">{toggle}{renew_pop}{del_pop}</div>
  </div>
</section>"#,
            name = html_escape(&k.name),
            addr = html_escape(&k.address),
            pill_cls = pill_cls,
            state = state,
            hs = html_escape(&hs_html),
            exp = exp_html,
            note = note_html,
            tokens = tok_html,
            tok_form = tok_form,
            toggle = toggle,
            renew_pop = renew_pop,
            del_pop = del_pop
        ));
    }

    // ---- settings: endpoint override + password ----
    body.push_str(&format!(
        r#"<div class="sec-head"><h2>设置</h2></div>
<div class="grid g2">
<div class="card tight"><form method="post" action="{BASE}/admin/action">
{hidden_ep}
<h3>端点覆盖</h3>
<p class="note" style="margin:0 0 .45rem">默认使用路由器上报的地址（<code>{ep_now}</code>）。需要临时覆盖时填写 <code>IP:端口</code>，清空 = 恢复自动。</p>
<div class="row"><div class="field"><input type="text" name="value" value="{ep_override}" placeholder="例如 203.0.113.10:51820" aria-label="端点覆盖"></div><button class="btn" type="submit">保存</button></div>
</form></div>
<div class="card tight"><form method="post" action="{BASE}/admin/action">
{hidden_pw}
<h3>修改管理员密码</h3>
<p class="note" style="margin:0 0 .45rem">至少 8 位。修改后所有已登录会话会被强制退出。</p>
<div class="row"><div class="field"><input type="password" name="pw1" placeholder="新密码" autocomplete="new-password" aria-label="新密码"></div><div class="field"><input type="password" name="pw2" placeholder="再输一次" autocomplete="new-password" aria-label="确认新密码"></div><button class="btn" type="submit">修改</button></div>
</form></div>
</div>"#,
        BASE = BASE,
        hidden_ep = op_fields(&csrf, "endpoint_set"),
        hidden_pw = op_fields(&csrf, "password_set"),
        ep_now = html_escape(if ep.is_empty() { "未上报" } else { &ep }),
        ep_override = html_escape(&st.endpoint_override)
    ));

    // ---- audit ----
    body.push_str("<div class=\"sec-head\"><h2>最近操作</h2><span class=\"muted\">最近 30 条</span></div><div class=\"table-wrap\"><table><thead><tr><th>时间</th><th>操作者</th><th>动作</th><th>详情</th></tr></thead><tbody>");
    for a in st.audit.iter().rev().take(30) {
        body.push_str(&format!(
            "<tr><td class=\"mono small\" style=\"white-space:nowrap\">{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
            fmt_time(a.at),
            html_escape(&a.actor),
            html_escape(&a.action),
            html_escape(&a.detail)
        ));
    }
    body.push_str("</tbody></table></div>");
    body.push_str("<footer class=\"foot\">wg-admin · WireGuard 借网控制面</footer></main>");

    html(200, page_shell("WireGuard 管理后台", Some(&top), &body))
}

fn admin_action(app: &App, req: &mut Request) -> Response<std::io::Cursor<Vec<u8>>> {
    let guard = match app.store.lock() {
        Ok(g) => g,
        Err(_) => return html(500, "lock error".into()),
    };
    let mut st = match app.store.load(&guard) {
        Ok(s) => s,
        Err(_) => return html(500, "load error".into()),
    };
    let Some(si) = find_session(&mut st, req) else {
        return redirect(&format!("{BASE}/admin/login"), None);
    };
    let form = read_body(req);
    let csrf_ok = form.get("csrf").map(|x| x == &st.sessions[si].csrf).unwrap_or(false);
    if !csrf_ok {
        return html(403, page("403", "<div class=\"center\"><div class=\"login-card\"><h1>403</h1><p class=\"sub\">CSRF 校验失败，请返回重试。</p></div></div>"));
    }
    let op = form.get("op").cloned().unwrap_or_default();
    let raw_expires = form.get("expires").map(|s| s.trim().to_string()).unwrap_or_default();
    let expires = parse_time(&raw_expires);
    if !raw_expires.is_empty() && expires.is_none() {
        let sess_hash = st.sessions[si].hash.clone();
        app.flashes
            .lock()
            .unwrap()
            .insert(sess_hash, ("到期时间格式无效".into(), "err".into()));
        return redirect(&format!("{BASE}/admin/"), None);
    }
    if matches!(op.as_str(), "key_create" | "key_renew" | "token_create") {
        if let Some(e) = expires {
            if e <= now() {
                let sess_hash = st.sessions[si].hash.clone();
                app.flashes.lock().unwrap().insert(
                    sess_hash,
                    ("到期时间必须晚于当前时间（留空 = 长期有效）".into(), "err".into()),
                );
                return redirect(&format!("{BASE}/admin/"), None);
            }
        }
    }
    let msg;
    let mut kind = "ok";
    let t = now();
    match op.as_str() {
        "key_create" => {
            let name = form.get("name").cloned().unwrap_or_default().trim().to_string();
            let note = form.get("note").cloned().unwrap_or_default().trim().to_string();
            match store::admin_create_key(&mut st, &name, &note, expires) {
                Ok(k) => {
                    let tok = store::admin_add_token(&mut st, &name, "默认令牌", None).unwrap();
                    st.audit("admin", "key_create", &format!("{name} {} 到期={:?}", k.address, expires.map(fmt_time)));
                    msg = format!(
                        "已创建密钥 {name}（{}）。令牌只显示这一次，请复制发给借用者：令牌 {} —— 兑换页 {BASE}/ ，或其专属链接 {BASE}/c/{tok}",
                        k.address, tok
                    );
                }
                Err(e) => {
                    kind = "err";
                    msg = e;
                }
            }
        }
        "key_delete" => {
            let name = form.get("name").cloned().unwrap_or_default();
            if store::admin_delete_key(&mut st, &name) {
                st.audit("admin", "key_delete", &name);
                msg = format!("已删除密钥 {name}，其令牌全部撤销；路由器会在下个同步周期移除该 peer。");
            } else {
                kind = "err";
                msg = "密钥不存在".into();
            }
        }
        "key_disable" | "key_enable" => {
            let name = form.get("name").cloned().unwrap_or_default();
            let enable = op == "key_enable";
            if let Some(k) = st.keys.get_mut(&name) {
                k.enabled = enable;
                k.updated_at = t;
                st.audit("admin", &op, &name);
                msg = format!("已{} {name}", if enable { "启用" } else { "停用" });
            } else {
                kind = "err";
                msg = "密钥不存在".into();
            }
        }
        "key_renew" => {
            let name = form.get("name").cloned().unwrap_or_default();
            if let Some(k) = st.keys.get_mut(&name) {
                k.expires_at = expires;
                k.updated_at = t;
                st.audit("admin", "key_renew", &format!("{name} 到期={:?}", expires.map(fmt_time)));
                msg = match expires {
                    Some(e) => format!("{name} 的隧道有效期改为 {}", fmt_time(e)),
                    None => format!("{name} 改为长期有效"),
                };
            } else {
                kind = "err";
                msg = "密钥不存在".into();
            }
        }
        "token_create" => {
            let key = form.get("key").cloned().unwrap_or_default();
            let label = form.get("label").cloned().unwrap_or_default();
            match store::admin_add_token(&mut st, &key, &label, expires) {
                Ok(tok) => {
                    st.audit("admin", "token_create", &format!("{key} {}", expires.map(fmt_time).unwrap_or_else(|| "长期".into())));
                    msg = format!("已为 {key} 新增令牌（只显示这一次）：{tok} —— 链接 {BASE}/c/{tok}");
                }
                Err(e) => {
                    kind = "err";
                    msg = e;
                }
            }
        }
        "token_revoke" => {
            let h = form.get("hash").cloned().unwrap_or_default();
            if store::admin_revoke_token(&mut st, &h) {
                st.audit("admin", "token_revoke", &h);
                msg = format!("已撤销令牌 {h}…");
            } else {
                kind = "err";
                msg = "令牌不存在或已撤销".into();
            }
        }
        "endpoint_set" => {
            let v = form.get("value").cloned().unwrap_or_default().trim().to_string();
            if !v.is_empty() && !valid_endpoint(&v) {
                kind = "err";
                msg = "端点格式无效：应为 IP:端口 或 域名:端口，例如 203.0.113.10:51820".into();
            } else {
                st.endpoint_override = v.clone();
                st.audit("admin", "endpoint_set", if v.is_empty() { "(auto)" } else { &v });
                msg = if v.is_empty() { "已恢复自动端点".into() } else { format!("端点已覆盖为 {v}") };
            }
        }
        "password_set" => {
            let p1 = form.get("pw1").cloned().unwrap_or_default();
            let p2 = form.get("pw2").cloned().unwrap_or_default();
            if p1.len() < 8 {
                kind = "err";
                msg = "新密码至少 8 位".into();
            } else if p1 != p2 {
                kind = "err";
                msg = "两次输入不一致".into();
            } else {
                let (salt, hash, iters) = crypto::hash_password(&p1);
                st.admin = store::AdminCred { salt, hash, iters };
                st.sessions.clear();
                st.audit("admin", "password_set", "");
                if let Err(e) = app.store.save(&guard, &st) {
                    eprintln!("wg-admin: password_set save failed: {e}");
                    return html(500, page("错误", "<div class=\"center\"><div class=\"login-card\"><h1>服务器错误</h1><p class=\"sub\">保存失败，密码未修改。</p></div></div>"));
                }
                return redirect(&format!("{BASE}/admin/login"), None);
            }
        }
        _ => {
            kind = "err";
            msg = "未知操作".into();
        }
    }
    refresh_config_clock(&mut st);
    {
        let mut flashes = app.flashes.lock().unwrap();
        if flashes.len() > 200 {
            flashes.clear();
        }
        flashes.insert(st.sessions[si].hash.clone(), (msg.clone(), kind.to_string()));
    }
    if let Err(e) = app.store.save(&guard, &st) {
        eprintln!("wg-admin: action {op} save failed: {e}");
        return html(500, page("错误", "<div class=\"center\"><div class=\"login-card\"><h1>服务器错误</h1><p class=\"sub\">操作结果未能写入磁盘，请稍后重试并核对状态。</p></div></div>"));
    }
    redirect(&format!("{BASE}/admin/"), None)
}

/// Advance `last_change_at` whenever the client-visible config changes.
fn refresh_config_clock(st: &mut State) {
    let t = now();
    let vis = crate::util::sha256_hex(format!("{}|{}", st.endpoint(), st.desired_synth(t)).as_bytes());
    if vis != st.last_visible_synth {
        st.last_visible_synth = vis;
        st.last_change_at = t;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_kind_from_ua() {
        assert!(client_kind("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36") == ClientKind::Desktop);
        assert!(client_kind("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15") == ClientKind::Desktop);
        assert!(client_kind("Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0") == ClientKind::Desktop);
        assert!(client_kind("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1") == ClientKind::Mobile);
        assert!(client_kind("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36") == ClientKind::Mobile);
        assert!(client_kind("Mozilla/5.0 (Linux; Android 14; Tablet) AppleWebKit/537.36 Chrome/131.0 Safari/537.36") == ClientKind::Mobile);
        assert!(client_kind("") == ClientKind::Mobile);
        assert!(client_kind("curl/7.29") == ClientKind::Mobile);
    }

    #[test]
    fn url_decode_multibyte_does_not_panic() {
        // byte-wise percent decoding must tolerate '%' followed by multibyte UTF-8
        assert_eq!(url_decode("a%中文"), "a%中文");
        assert_eq!(url_decode("%e4%b8%ad"), "中");
        assert_eq!(url_decode("x%zz"), "x%zz");
        assert_eq!(url_decode("a+b"), "a b");
    }
}
