//! WireGuard key material and admin password hashing.

use x25519_dalek::{PublicKey, StaticSecret};

use crate::util::{b64, random_bytes};

/// Generate a WireGuard key pair in `wg genkey` format (base64 of 32 bytes).
pub fn gen_keypair() -> (String, String) {
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&random_bytes(32));
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    (b64(&secret.to_bytes()), b64(public.as_bytes()))
}

/// Preshared key (32 random bytes, base64).
pub fn gen_psk() -> String {
    b64(&random_bytes(32))
}

/// Derive a public key from a private key.
pub fn pubkey_of(private_b64: &str) -> Option<String> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(private_b64.trim())
        .ok()?;
    if raw.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    let secret = StaticSecret::from(arr);
    Some(b64(PublicKey::from(&secret).as_bytes()))
}

pub fn hash_password(password: &str) -> (String, String, u32) {
    let salt = random_bytes(16);
    let iters = 120_000u32;
    let hash = pbkdf2_hash(password, &salt, iters);
    (salt.iter().map(|b| format!("{b:02x}")).collect(), hash, iters)
}

pub fn verify_password(password: &str, salt_hex: &str, expected_hex: &str, iters: u32) -> bool {
    let Ok(salt) = hex_decode(salt_hex) else {
        return false;
    };
    let got = pbkdf2_hash(password, &salt, iters);
    // constant-time-ish compare
    if got.len() != expected_hex.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in got.bytes().zip(expected_hex.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn pbkdf2_hash(password: &str, salt: &[u8], iters: u32) -> String {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), salt, iters, &mut out);
    crate::util::hex(&out)
}

fn hex_decode(s: &str) -> Result<Vec<u8>, ()> {
    if s.len() % 2 != 0 {
        return Err(());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| ()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_pair_is_consistent() {
        let (priv_k, pub_k) = gen_keypair();
        assert_eq!(pubkey_of(&priv_k).unwrap(), pub_k);
        assert_eq!(priv_k.len(), 44);
        assert_eq!(pub_k.len(), 44);
    }

    #[test]
    fn password_roundtrip() {
        let (salt, hash, iters) = hash_password("s3cret-pass");
        assert!(verify_password("s3cret-pass", &salt, &hash, iters));
        assert!(!verify_password("wrong", &salt, &hash, iters));
    }
}
