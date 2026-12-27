//! Bản cài mới và token gỡ cài đặt: kiểm chữ ký trước, đọc nội dung sau.

use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD as BASE64};
use serde::Deserialize;

use crate::chain;

/// Phiên bản của bản build này. `dev.py msi --version` đặt để dựng bản cập nhật mà không phải sửa Cargo.toml.
pub const VERSION: &str = match option_env!("DLP_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

const UPDATE_SIGNED_AS: &[u8] = b"dlp-update-v1\n";
const UNINSTALL_SIGNED_AS: &[u8] = b"dlp-uninstall-v1\n";
pub const MAX_PACKAGE: u64 = 200 << 20;

#[derive(Clone, Debug, Deserialize)]
pub struct Manifest {
    schema: String,
    pub version: String,
    pub sha256: String,
    pub size: u64,
}

fn numbers(v: &str) -> Option<[u32; 3]> {
    let n = v.split('.').map(|p| p.parse().ok()).collect::<Option<Vec<u32>>>()?;
    n.try_into().ok()
}

/// Chỉ nhận bản mới hơn: gói cũ tuy ký đúng nhưng có thể còn lỗ hổng đã vá.
pub fn verify_manifest(payload: &[u8], signature: &[u8], release_key: &[u8], current: &str) -> Result<Manifest> {
    ensure!(chain::verify_ed25519(release_key, &[UPDATE_SIGNED_AS, payload].concat(), signature), "chữ ký bản cài sai");
    let m: Manifest = serde_json::from_slice(payload)?;
    ensure!(m.schema == "dlp.update.v1", "schema {}", m.schema);
    let (new, old) = (numbers(&m.version).context("phiên bản sai dạng")?, numbers(current).context("phiên bản đang chạy sai dạng")?);
    ensure!(new > old, "bản {} không mới hơn {current}", m.version);
    ensure!(m.size <= MAX_PACKAGE && m.sha256.len() == 64, "manifest không hợp lệ");
    Ok(m)
}

/// Token do server cấp cho đúng một máy, dạng `base64url(nội dung).base64url(chữ ký).mã khóa`.
pub fn verify_uninstall(token: &str, keys: &BTreeMap<String, Vec<u8>>, device_id: &str, now_unix: i64) -> Result<()> {
    #[derive(Deserialize)]
    struct Token {
        schema: String,
        device_id: String,
        expires_at: i64,
    }
    let mut parts = token.trim().splitn(3, '.');
    let mut part = || parts.next().filter(|p| !p.is_empty()).context("thiếu hoặc sai token gỡ cài đặt");
    let (payload, signature, key_id) = (BASE64.decode(part()?)?, BASE64.decode(part()?)?, part()?);
    let key = keys.get(key_id).context("token ký bằng khóa lạ")?;
    ensure!(chain::verify_ed25519(key, &[UNINSTALL_SIGNED_AS, &payload].concat(), &signature), "chữ ký token sai");
    let t: Token = serde_json::from_slice(&payload)?;
    ensure!(t.schema == "dlp.uninstall.v1", "schema {}", t.schema);
    ensure!(t.device_id == device_id, "token của máy khác");
    ensure!(now_unix < t.expires_at, "token đã hết hạn");
    Ok(())
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    fn key() -> (SigningKey, Vec<u8>) {
        let k = SigningKey::from_bytes(&[9; 32]);
        let public = k.verifying_key().to_bytes().to_vec();
        (k, public)
    }

    #[test]
    fn accepts_only_newer_signed_packages() {
        let (k, public) = key();
        let body = |v: &str| format!(r#"{{"schema":"dlp.update.v1","version":"{v}","sha256":"{}","size":9}}"#, "a".repeat(64)).into_bytes();
        let sign = |b: &[u8]| k.sign(&[UPDATE_SIGNED_AS, b].concat()).to_bytes().to_vec();
        let check = |v: &str, now: &str| verify_manifest(&body(v), &sign(&body(v)), &public, now);
        assert_eq!(check("0.10.0", "0.9.9").unwrap().version, "0.10.0");
        for (v, now) in [("0.2.0", "0.2.0"), ("0.1.9", "0.2.0"), ("1.0", "0.2.0"), ("../x", "0.2.0")] {
            assert!(check(v, now).is_err(), "{v}");
        }
        let forged = k.sign(&[b"dlp-command-v1\n", &body("9.9.9")[..]].concat()).to_bytes();
        assert!(verify_manifest(&body("9.9.9"), &forged, &public, "0.2.0").is_err());
        assert!(verify_manifest(&body("9.9.9"), &sign(&body("9.9.9")), &[1; 32], "0.2.0").is_err());
    }

    #[test]
    fn uninstall_token_is_bound_to_machine_and_time() {
        let (k, public) = key();
        let keys = BTreeMap::from([("k1".to_owned(), public)]);
        let body = br#"{"schema":"dlp.uninstall.v1","device_id":"may-a","expires_at":1000}"#;
        let token = |id: &str| format!("{}.{}.{id}", BASE64.encode(body), BASE64.encode(k.sign(&[UNINSTALL_SIGNED_AS, body].concat()).to_bytes()));
        assert!(verify_uninstall(&token("k1"), &keys, "may-a", 999).is_ok());
        assert!(verify_uninstall(&token("k1"), &keys, "may-a", 1000).is_err());
        assert!(verify_uninstall(&token("k1"), &keys, "may-b", 1).is_err());
        assert!(verify_uninstall(&token("k2"), &keys, "may-a", 1).is_err());
        for bad in ["", "a.b.k1", "..", "x"] {
            assert!(verify_uninstall(bad, &keys, "may-a", 1).is_err());
        }
    }
}
