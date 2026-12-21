mod connectivity;
mod daemon;
mod http;
mod logger;
mod net_info;
mod portal;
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
    runner.run();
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
  esurfing-dialer stop   --leg <name>       # send SIGTERM (fast logout)
  esurfing-dialer sms    --leg <name> <code>
  esurfing-dialer list-ifaces
  esurfing-dialer version"#,
        env!("CARGO_PKG_VERSION")
    );
}
