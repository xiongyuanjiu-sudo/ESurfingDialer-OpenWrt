mod connectivity;
mod daemon;
mod http;
mod ip_renew;
mod logger;
mod net_info;
mod portal;
mod public_ip;
mod sms;
mod uci;

use std::fs;
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::atomic::Ordering;
use std::sync::Arc;

use daemon::{DaemonRunner, SignalFlags};
use logger::{Level, Logger};
use uci::{parse_fwmark, sanitize_leg, LegConfig};

#[cfg(unix)]
static mut GLOBAL_SIGNALS: *const SignalFlags = std::ptr::null();

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return;
    }

    let cmd = args[0].as_str();
    match cmd {
        "version" | "--version" | "-v" => {
            println!(
                "esurfing-dialer {} (tls={})",
                env!("CARGO_PKG_VERSION"),
                cfg!(feature = "tls")
            );
        }
        "list-ifaces" => {
            let list = net_info::list_interfaces();
            if list.is_empty() {
                println!("[]");
            } else {
                println!("{}", serde_json::to_string_pretty(&list_to_json(&list)).unwrap());
            }
        }
        "status" => {
            let leg = flag_value(&args[1..], "--leg").unwrap_or_else(|| "wan".into());
            let path = format!("/tmp/run/esurfing-dialer-{}.json", sanitize_leg(&leg));
            match fs::read_to_string(&path) {
                Ok(text) => println!("{text}"),
                Err(_) => {
                    eprintln!("status not found: {path}");
                    std::process::exit(1);
                }
            }
        }
        "reauth" => send_signal_cmd(&args[1..], "USR1"),
        "keep" => send_signal_cmd(&args[1..], "USR2"),
        "reload" => send_signal_cmd(&args[1..], "HUP"),
        "change-ip" => change_ip_cmd(&args[1..]),
        "public-ip" => public_ip_cmd(&args[1..]),
        "set" => set_option_cmd(&args[1..]),
        "list-legs" => list_legs_cmd(),
        "stop" | "term" => send_signal_cmd(&args[1..], "TERM"),
        "sms" => {
            let leg = flag_value(&args[1..], "--leg").unwrap_or_else(|| "wan".into());
            let code = args[1..]
                .iter()
                .rev()
                .find(|a| !a.starts_with('-'))
                .cloned()
                .unwrap_or_default();
            if code.is_empty() {
                eprintln!("usage: esurfing-dialer sms --leg <name> <code>");
                std::process::exit(1);
            }
            let path = format!("/tmp/run/esurfing-dialer-{}.sms", sanitize_leg(&leg));
            if let Err(e) = fs::write(&path, code.trim()) {
                eprintln!("write sms code failed: {e}");
                std::process::exit(1);
            }
            println!("ok");
        }
        "daemon" | "run" => run_daemon(&args[1..]),
        _ => {
            // Compatibility: allow passing `-c config.json` directly without subcommand
            if cmd == "-c" || cmd == "--config" || cmd.starts_with("--") {
                run_daemon(&args);
            } else {
                eprintln!("unknown command: {cmd}");
                print_usage();
                std::process::exit(2);
            }
        }
    }
}

fn run_daemon(args: &[String]) {
    let leg_arg = flag_value(args, "--leg");
    let cfg_path = flag_value(args, "-c").or_else(|| flag_value(args, "--config"));

    let mut cfg = if let Some(ref p) = cfg_path {
        match LegConfig::load_json(&PathBuf::from(p)) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    } else if let Some(ref leg) = leg_arg {
        match LegConfig::load_uci(leg) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    } else {
        match LegConfig::load_uci("wan") {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    };

    if let Some(leg) = leg_arg {
        cfg.leg = leg;
    }
    if let Some(iface) = flag_value(args, "--iface").or_else(|| flag_value(args, "--bind-interface")) {
        cfg.iface = iface;
    }
    if let Some(mark) = flag_value(args, "--fwmark").or_else(|| flag_value(args, "--bind-fwmark")) {
        cfg.bind_fwmark = parse_fwmark(&mark);
    }
    if let Some(lvl) = flag_value(args, "--log-level") {
        cfg.debug = Level::parse(&lvl) == Level::Debug;
    }

    let level = if cfg.debug { Level::Debug } else { Level::Info };
    let logger = Logger::new(cfg.leg.clone(), level);
    let signals = Arc::new(SignalFlags::default());
    install_signal_handlers(signals.clone());

    let mut runner = DaemonRunner::new(cfg, logger, signals);
    runner.set_reloadable(cfg_path.is_none());
    runner.run();
}

/// `esurfing-dialer set --leg <name> <key> <value>` — safely edit one UCI option, commit, and apply it.
/// Runtime-hot keys (`keep_interval`, `kick_probe`) are applied via SIGHUP without re-authentication;
/// other keys trigger a procd reload (only affected legs restart).
fn set_option_cmd(args: &[String]) {
    const ALLOWED: &[&str] = &[
        "keep_interval",
        "kick_probe",
        "enabled",
        "debug",
        "reauth_on_ip_change",
        "auto_renew_lease",
    ];
    let leg = sanitize_leg(&flag_value(args, "--leg").unwrap_or_else(|| "wan".into()));
    let positional: Vec<&String> = {
        let mut skip = false;
        let mut v = Vec::new();
        for a in args {
            if skip {
                skip = false;
                continue;
            }
            if a == "--leg" {
                skip = true;
                continue;
            }
            if a.starts_with("--leg=") {
                continue;
            }
            v.push(a);
        }
        v
    };
    if positional.len() != 2 {
        eprintln!("usage: esurfing-dialer set --leg <name> <keep_interval|kick_probe|enabled|debug|reauth_on_ip_change|auto_renew_lease> <value>");
        std::process::exit(2);
    }
    let key = positional[0].as_str();
    let mut value = positional[1].trim().to_string();
    if !ALLOWED.contains(&key) {
        eprintln!("unsupported key '{key}', allowed: {}", ALLOWED.join(", "));
        std::process::exit(2);
    }
    if key == "keep_interval" {
        if value.eq_ignore_ascii_case("auto") {
            value = "0".into();
        }
        match value.parse::<u32>() {
            Ok(0) => {}
            Ok(v) if (uci::KEEP_INTERVAL_MIN..=uci::KEEP_INTERVAL_MAX).contains(&v) => {}
            _ => {
                eprintln!(
                    "keep_interval must be 0/auto (follow server) or {}..={} seconds",
                    uci::KEEP_INTERVAL_MIN,
                    uci::KEEP_INTERVAL_MAX
                );
                std::process::exit(2);
            }
        }
    } else if !matches!(value.as_str(), "0" | "1") {
        eprintln!("{key} must be 0 or 1");
        std::process::exit(2);
    }
    let exists = std::process::Command::new("uci")
        .args(["-q", "get", &format!("esurfing-dialer.{leg}")])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !exists {
        eprintln!("leg '{leg}' not found in /etc/config/esurfing-dialer");
        std::process::exit(1);
    }
    let run = |a: &[&str]| -> bool {
        std::process::Command::new(a[0])
            .args(&a[1..])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    let target = format!("esurfing-dialer.{leg}.{key}={value}");
    if !run(&["uci", "set", &target]) || !run(&["uci", "commit", "esurfing-dialer"]) {
        eprintln!("uci set/commit failed");
        std::process::exit(1);
    }
    if matches!(key, "keep_interval" | "kick_probe" | "auto_renew_lease") {
        send_signal_cmd(&["--leg".to_string(), leg.clone()], "HUP");
    } else if !run(&["/etc/init.d/esurfing-dialer", "reload"]) {
        eprintln!("saved, but /etc/init.d/esurfing-dialer reload failed");
        std::process::exit(1);
    }
    println!("ok: {leg}.{key}={value}");
}

/// `esurfing-dialer change-ip --leg <name>` — release the leg's DHCP lease and
/// re-discover (netifd ifdown/ifup), reporting whether the IPv4 changed. The
/// daemon then re-authenticates on its own via the normal IP-change/hotplug path.
fn change_ip_cmd(args: &[String]) {
    let leg = flag_value(args, "--leg").unwrap_or_else(|| "wan".into());
    match ip_renew::change_ip_for_leg(&leg) {
        Ok(outcome) => {
            println!("ok: {}", outcome.message());
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

/// `esurfing-dialer public-ip --leg <name>` — query the public egress IP through
/// the leg's bound interface/fwmark (one-shot; the daemon also refreshes it every
/// 60s into the status JSON `public_ip` field while the leg is online).
fn public_ip_cmd(args: &[String]) {
    let leg = sanitize_leg(&flag_value(args, "--leg").unwrap_or_else(|| "wan".into()));
    let cfg = match LegConfig::load_uci(&leg) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    let snap = net_info::query_interface(&cfg.iface);
    if !snap.connected {
        eprintln!("接口 {} 未就绪（无 IPv4）", cfg.iface);
        std::process::exit(1);
    }
    let logger = Logger::new(cfg.leg.clone(), Level::Warn);
    let state = Arc::new(std::sync::RwLock::new(esurfing_core::protocol::state::DialerState::default()));
    let client = match http::DialerHttpClient::new(
        state,
        logger,
        snap.ipv4.clone(),
        Some(snap.iface.clone()),
        cfg.bind_fwmark,
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    match public_ip::query_public_ip(&client, &cfg.public_ip_url) {
        Ok((ip, src)) => println!("{ip} (via {src})"),
        Err(e) => {
            eprintln!("公网出口 IP 查询失败: {e}");
            std::process::exit(1);
        }
    }
}

/// `esurfing-dialer list-legs` — print configured legs and key options as JSON (no secrets).
fn list_legs_cmd() {
    let out = std::process::Command::new("uci")
        .args(["-q", "show", "esurfing-dialer"])
        .output();
    let text = out.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    let mut legs: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("esurfing-dialer.") {
            if let Some((name, kind)) = rest.split_once('=') {
                if kind.trim() == "leg" && !name.contains('.') {
                    legs.push(name.to_string());
                }
            }
        }
    }
    let arr: Vec<serde_json::Value> = legs
        .iter()
        .map(|l| {
            let get = |k: &str| {
                std::process::Command::new("uci")
                    .args(["-q", "get", &format!("esurfing-dialer.{l}.{k}")])
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_default()
            };
            serde_json::json!({
                "leg": l,
                "enabled": get("enabled"),
                "iface": get("iface"),
                "fwmark": get("fwmark"),
                "keep_interval": get("keep_interval"),
                "kick_probe": get("kick_probe"),
            })
        })
        .collect();
    println!("{}", serde_json::to_string_pretty(&arr).unwrap());
}

fn send_signal_cmd(args: &[String], sig: &str) {
    let leg = flag_value(args, "--leg").unwrap_or_else(|| "wan".into());
    let pid_path = format!("/tmp/run/esurfing-dialer-{}.pid", sanitize_leg(&leg));
    let Ok(pid_str) = fs::read_to_string(&pid_path) else {
        eprintln!("pid file not found: {pid_path}");
        std::process::exit(1);
    };
    let Ok(pid) = pid_str.trim().parse::<i32>() else {
        eprintln!("invalid pid in {pid_path}");
        std::process::exit(1);
    };
    #[cfg(unix)]
    {
        let signum = match sig {
            "USR1" => libc::SIGUSR1,
            "USR2" => libc::SIGUSR2,
            "HUP" => libc::SIGHUP,
            _ => libc::SIGTERM,
        };
        let rc = unsafe { libc::kill(pid, signum) };
        if rc != 0 {
            eprintln!("kill({pid}, {sig}) failed");
            std::process::exit(1);
        }
        println!("sent {sig} to pid {pid}");
    }
    #[cfg(not(unix))]
    {
        let _ = (pid, sig);
        eprintln!("POSIX signals are not supported on this OS");
        std::process::exit(1);
    }
}

#[cfg(unix)]
fn install_signal_handlers(flags: Arc<SignalFlags>) {
    let ptr = Arc::into_raw(flags);
    unsafe {
        GLOBAL_SIGNALS = ptr;
        libc::signal(libc::SIGTERM, handle_sig as *const () as usize);
        libc::signal(libc::SIGINT, handle_sig as *const () as usize);
        libc::signal(libc::SIGUSR1, handle_sig as *const () as usize);
        libc::signal(libc::SIGUSR2, handle_sig as *const () as usize);
        libc::signal(libc::SIGHUP, handle_sig as *const () as usize);
    }
}

#[cfg(unix)]
extern "C" fn handle_sig(sig: libc::c_int) {
    unsafe {
        if GLOBAL_SIGNALS.is_null() {
            return;
        }
        let flags = &*GLOBAL_SIGNALS;
        match sig {
            libc::SIGTERM | libc::SIGINT => flags.stop.store(true, Ordering::SeqCst),
            libc::SIGUSR1 => flags.reauth.store(true, Ordering::SeqCst),
            libc::SIGUSR2 => flags.keep.store(true, Ordering::SeqCst),
            libc::SIGHUP => flags.reload.store(true, Ordering::SeqCst),
            _ => {}
        }
    }
}

#[cfg(not(unix))]
fn install_signal_handlers(_flags: Arc<SignalFlags>) {}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    for i in 0..args.len() {
        if args[i] == name {
            return args.get(i + 1).cloned();
        }
        if let Some(v) = args[i].strip_prefix(&format!("{name}=")) {
            return Some(v.to_string());
        }
    }
    None
}

fn list_to_json(list: &[net_info::InterfaceSnapshot]) -> serde_json::Value {
    serde_json::Value::Array(
        list.iter()
            .map(|s| {
                serde_json::json!({
                    "iface": s.iface,
                    "connected": s.connected,
                    "ipv4": s.ipv4,
                    "mac": s.mac,
                    "gateway_ip": s.gateway_ip,
                })
            })
            .collect(),
    )
}

fn print_usage() {
    println!(
        r#"esurfing-dialer {} - OpenWrt multi-leg campus network daemon

USAGE:
  esurfing-dialer daemon --leg <name> [--iface <dev>] [--fwmark <0x400>] [--log-level info|debug]
  esurfing-dialer daemon -c <config.json> [--iface <dev>] [--fwmark <0x400>]
  esurfing-dialer status --leg <name>
  esurfing-dialer reauth --leg <name>       # send SIGUSR1
  esurfing-dialer keep   --leg <name>       # send SIGUSR2
  esurfing-dialer reload --leg <name>       # send SIGHUP (hot-reload keep_interval/kick_probe from UCI)
  esurfing-dialer change-ip --leg <name>    # release DHCP lease + re-discover to get a new IPv4 (30s cooldown)
  esurfing-dialer public-ip --leg <name>    # query the public egress IP through this leg (one-shot)
  esurfing-dialer set    --leg <name> keep_interval <15..480|auto>   # custom KEEP interval, applied live
  esurfing-dialer set    --leg <name> <kick_probe|enabled|debug|reauth_on_ip_change> <0|1>
  esurfing-dialer list-legs                 # configured legs as JSON (no secrets)
  esurfing-dialer stop   --leg <name>       # send SIGTERM (fast logout)
  esurfing-dialer sms    --leg <name> <code>
  esurfing-dialer list-ifaces
  esurfing-dialer version"#,
        env!("CARGO_PKG_VERSION")
    );
}
