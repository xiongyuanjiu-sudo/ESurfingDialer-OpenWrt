//! wg-admin — WireGuard borrower control plane.
//!
//! Modes:
//!   wg-admin serve  <state.json> --addr 127.0.0.1:49801
//!   wg-admin init   <state.json> --password-file <file> (--server-public-key K | --server-private-key-file <file>)
//!   wg-admin agent  <state.json>            (SSH forced command; stdin/stdout)
//!   wg-admin import-key <state.json> --name N --privkey-file F --psk-file F --address A [--note S] [--token T]
//!   wg-admin passwd <state.json> --password-file F
//!
//! `serve` hosts the redemption page and the admin backend (behind nginx on
//! 127.0.0.1). `agent` is the restricted-SSH endpoint the router polls: it
//! reads the router's report on stdin and prints the desired peer list.
//! `passwd` resets the admin password offline (clears sessions, logs to audit).

mod crypto;
mod store;
mod util;
mod web;

use std::env;
use std::fs;
use std::io::{self, Read, Write};

use store::{State, Store};
use util::{now, sha256_hex, valid_name};

fn die(msg: &str) -> ! {
    eprintln!("wg-admin: {msg}");
    std::process::exit(1);
}

fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let Some(cmd) = args.get(1).cloned() else {
        die("usage: wg-admin {serve|init|agent|import-key|passwd} ...");
    };
    let Some(state_path) = args.get(2) else {
        die("missing state path");
    };
    let store = Store::new(std::path::Path::new(state_path));
    let rest = &args[3..];
    match cmd.as_str() {
        "serve" => {
            let addr = opt(rest, "--addr").unwrap_or_else(|| "127.0.0.1:49801".to_string());
            if let Err(e) = web::serve(store, &addr) {
                die(&e);
            }
        }
        "init" => {
            let pw_file = opt(rest, "--password-file").unwrap_or_else(|| die("--password-file required"));
            let pw = fs::read_to_string(&pw_file).unwrap_or_else(|e| die(&format!("read password file: {e}")));
            let pw = pw.trim_end_matches(['\r', '\n']).to_string();
            if pw.len() < 8 {
                die("admin password must be at least 8 characters");
            }
            let pubk = if let Some(p) = opt(rest, "--server-public-key") {
                p
            } else {
                let key_file = opt(rest, "--server-private-key-file").unwrap_or_else(|| die("--server-public-key or --server-private-key-file required"));
                let privk = fs::read_to_string(&key_file).unwrap_or_else(|e| die(&format!("read server key: {e}")));
                crypto::pubkey_of(privk.trim()).unwrap_or_else(|| die("server private key is not a valid WireGuard key"))
            };
            if crypto::pubkey_of("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").is_none() {
                die("internal crypto self-check failed");
            }
            let g = store.lock().unwrap_or_else(|e| die(&e));
            if std::path::Path::new(state_path).exists() && opt(rest, "--force").is_none() {
                die("state file already exists (use --force to reinitialize)");
            }
            let mut st = State::new(&pw);
            st.server_public_key = pubk;
            st.last_change_at = now();
            st.audit("init", "init", "");
            if let Err(e) = store.save(&g, &st) {
                die(&e);
            }
            println!("initialized {state_path}");
        }
        "agent" => {
            let mut input = String::new();
            let _ = io::stdin().take(512 * 1024).read_to_string(&mut input);
            let g = store.lock().unwrap_or_else(|e| die(&e));
            let mut st = store.load(&g).unwrap_or_else(|e| die(&e));
            let out = store::agent_exchange(&mut st, &input);
            if let Err(e) = store.save(&g, &st) {
                die(&e);
            }
            let _ = io::stdout().write_all(out.as_bytes());
        }
        "import-key" => {
            let name = opt(rest, "--name").unwrap_or_else(|| die("--name required"));
            if !valid_name(&name) {
                die("invalid name");
            }
            let privk = fs::read_to_string(opt(rest, "--privkey-file").unwrap_or_else(|| die("--privkey-file required")))
                .unwrap_or_else(|e| die(&format!("read privkey: {e}")));
            let privk = privk.trim().to_string();
            let psk = fs::read_to_string(opt(rest, "--psk-file").unwrap_or_else(|| die("--psk-file required")))
                .unwrap_or_else(|e| die(&format!("read psk: {e}")));
            let psk = psk.trim().to_string();
            let address = opt(rest, "--address").unwrap_or_else(|| die("--address required"));
            let note = opt(rest, "--note").unwrap_or_default();
            let token = opt(rest, "--token").unwrap_or_else(|| store::new_token());
            let Some(pubk) = crypto::pubkey_of(&privk) else {
                die("invalid private key");
            };
            let g = store.lock().unwrap_or_else(|e| die(&e));
            let mut st = store.load(&g).unwrap_or_else(|e| die(&e));
            if st.keys.contains_key(&name) {
                die("key name already exists");
            }
            let t = now();
            st.keys.insert(
                name.clone(),
                store::KeyRec {
                    name: name.clone(),
                    address,
                    private_key: privk,
                    public_key: pubk,
                    psk,
                    note,
                    enabled: true,
                    expires_at: None,
                    created_at: t,
                    updated_at: t,
                },
            );
            st.tokens.push(store::TokenRec {
                hash: sha256_hex(token.as_bytes()),
                key: name.clone(),
                label: "默认令牌".into(),
                created_at: t,
                expires_at: None,
                revoked_at: None,
                last_used_at: None,
                uses: 0,
            });
            st.audit("init", "import-key", &name);
            if let Err(e) = store.save(&g, &st) {
                die(&e);
            }
            println!("imported {name}");
        }
        "passwd" => {
            let pw_file = opt(rest, "--password-file").unwrap_or_else(|| die("--password-file required"));
            let pw = fs::read_to_string(&pw_file).unwrap_or_else(|e| die(&format!("read password file: {e}")));
            let pw = pw.trim_end_matches(['\r', '\n']).to_string();
            if pw.len() < 8 {
                die("admin password must be at least 8 characters");
            }
            let g = store.lock().unwrap_or_else(|e| die(&e));
            let mut st = store.load(&g).unwrap_or_else(|e| die(&e));
            let (salt, hash, iters) = crypto::hash_password(&pw);
            st.admin = store::AdminCred { salt, hash, iters };
            st.sessions.clear();
            st.audit("cli", "passwd", "");
            if let Err(e) = store.save(&g, &st) {
                die(&e);
            }
            println!("password updated (all sessions signed out)");
        }
        other => die(&format!("unknown command: {other}")),
    }
}
