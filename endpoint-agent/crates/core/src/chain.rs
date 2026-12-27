//! Mọi định dạng byte được hash hoặc ký. Phải ra cùng kết quả với `server/internal/chain`,
//! xem `shared-proto/testvectors`.

use anyhow::{Result, bail};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stream {
    Security,
    Web,
}

impl Stream {
    pub const ALL: [Stream; 2] = [Stream::Security, Stream::Web];

    pub fn as_str(self) -> &'static str {
        match self {
            Stream::Security => "SECURITY",
            Stream::Web => "WEB",
        }
    }
}

pub fn sha256(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn genesis(device_id: &str, stream: Stream) -> Hash {
    sha256(&[format!("dlp-genesis-v1\n{device_id}\n{}", stream.as_str()).as_bytes()])
}

pub fn event_hash(prev: &Hash, payload_hash: &Hash) -> Hash {
    sha256(&[b"dlp-event-v1\n", prev, payload_hash])
}

pub fn batch_message(device_id: &str, stream: Stream, first: u64, last: u64, head: &Hash) -> Vec<u8> {
    format!("dlp-batch-v1\n{device_id}\n{}\n{first}\n{last}\n{}", stream.as_str(), hex::encode(head)).into_bytes()
}

pub fn command_message(payload: &[u8]) -> Vec<u8> {
    [b"dlp-command-v1\n", payload].concat()
}

pub fn verify_ed25519(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let key = public.try_into().ok().and_then(|k| ed25519_dalek::VerifyingKey::from_bytes(k).ok());
    let signature = ed25519_dalek::Signature::from_slice(signature).ok();
    // `strict` từ chối khóa bậc nhỏ và chữ ký không chuẩn tắc.
    key.zip(signature).is_some_and(|(k, s)| k.verify_strict(message, &s).is_ok())
}

/// Nhận diện khóa thiết bị theo SPKI dạng DER.
pub fn device_key_id(spki_der: &[u8]) -> String {
    format!("dev-{}", hex::encode(&sha256(&[spki_der])[..8]))
}

/// RFC 8785, chỉ nhận số nguyên: cách in số thực khác nhau giữa các ngôn ngữ sẽ làm lệch hash.
/// Tự sắp khóa vì feature `preserve_order` của serde_json có thể bị một thư viện khác bật lên.
pub fn canonical(v: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(512);
    write_canonical(&mut out, v)?;
    Ok(out)
}

fn write_canonical(out: &mut Vec<u8>, v: &Value) -> Result<()> {
    match v {
        Value::Number(n) => match n.as_i64() {
            Some(i) if (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&i) => out.extend_from_slice(i.to_string().as_bytes()),
            _ => bail!("số {n} không phải số nguyên an toàn"),
        },
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(out, item)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            out.push(b'{');
            for (i, k) in keys.into_iter().enumerate() {
                // RFC 8785 sắp theo UTF-16; với khóa ASCII thì trùng thứ tự byte.
                if !k.is_ascii() {
                    bail!("tên trường phải là ASCII: {k}");
                }
                if i > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, k)?;
                out.push(b':');
                write_canonical(out, &map[k])?;
            }
            out.push(b'}');
        }
        // serde_json escape chuỗi đúng như RFC 8785.
        Value::Null | Value::Bool(_) | Value::String(_) => serde_json::to_writer(out, v)?,
    }
    Ok(())
}

/// Tám ký tự ngẫu nhiên, 40 bit.
pub fn random_challenge() -> String {
    // UUID v4 lấy từ bộ sinh ngẫu nhiên của hệ điều hành; bỏ byte 6 và 8 vì có bit cố định.
    let r = uuid::Uuid::new_v4().into_bytes();
    [0, 1, 2, 3, 4, 5, 9, 10].map(|i| CROCKFORD[(r[i] & 31) as usize] as char).iter().collect()
}

/// Chấp nhận chữ thường, dấu gạch và các ký tự dễ đọc nhầm.
pub fn normalize_base32(s: &str, len: usize) -> Option<String> {
    let out: String = s
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect();
    (out.len() == len && out.bytes().all(|b| CROCKFORD.contains(&b))).then_some(out)
}

/// 50 bit đầu của HMAC dưới dạng 10 ký tự. `challenge` phải đã chuẩn hóa.
pub fn unlock_code(recovery_key: &[u8], device_id: &str, challenge: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(recovery_key).expect("HMAC nhận khóa mọi độ dài");
    mac.update(format!("dlp-unlock-v1\n{device_id}\n{challenge}").as_bytes());
    let tag = mac.finalize().into_bytes();
    let bits = u64::from_be_bytes(tag[..8].try_into().unwrap()) >> 14;
    (0..10).rev().map(|i| CROCKFORD[(bits >> (i * 5) & 31) as usize] as char).collect()
}
