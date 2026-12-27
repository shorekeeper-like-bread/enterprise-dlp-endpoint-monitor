//! Trạng thái khóa và luật vào ra của nó: kiểm lệnh đã ký, mã mở khóa offline, bản ghi bền trên đĩa.
//!
//! Bản ghi chỉ giữ dấu kiểm của mã mở khóa, không giữ khóa khôi phục. Nhờ vậy màn hình khóa, `dlp-guard` và
//! `dlp-rescue` mở được máy mà không cần TPM hay `dlp-agentd`.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::chain;

const SIGNED_AS: &[u8] = b"dlp-command-v1\n";
const MAX_WRONG: u32 = 5;
const WAIT: Duration = Duration::from_secs(15 * 60);
/// Làm chậm việc dò mã khi ai đó đọc được file: 50 bit nhân số vòng này.
const ROUNDS: u32 = 50_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LockState {
    #[default]
    Unlocked,
    SoftLocked,
    HardIsolated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Action {
    SoftLock,
    HardIsolate,
    Unlock,
}

impl Action {
    pub fn target(self) -> LockState {
        match self {
            Action::SoftLock => LockState::SoftLocked,
            Action::HardIsolate => LockState::HardIsolated,
            Action::Unlock => LockState::Unlocked,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Params {
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub contact: String,
    #[serde(default)]
    pub disconnect_session: bool,
    #[serde(default)]
    pub deny_logon: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Command {
    pub schema: String,
    pub command_id: Uuid,
    pub command_seq: u64,
    pub device_id: String,
    pub action: Action,
    pub lock_id: Uuid,
    pub incident_id: Option<Uuid>,
    pub origin: String,
    pub reason: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    pub params: Params,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Signature,
    Malformed,
    WrongDevice,
    Expired,
    Replayed,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::Signature => "chữ ký không hợp lệ",
            Refusal::Malformed => "không đọc được lệnh",
            Refusal::WrongDevice => "lệnh của máy khác",
            Refusal::Expired => "lệnh đã hết hạn",
            Refusal::Replayed => "lệnh cũ hơn lệnh đã thi hành",
        }
    }
}

/// Kiểm chữ ký trên byte gốc trước, đọc sau. `now` phải là giờ server, không phải giờ máy.
/// Lệnh trùng seq với lệnh vừa làm vẫn được trả về để bên gọi gửi lại ACK cũ.
pub fn verify(payload: &[u8], signature: &[u8], key: Option<&[u8]>, device_id: &str, now: OffsetDateTime, last_seq: u64) -> Result<Command, Refusal> {
    if !key.is_some_and(|k| chain::verify_ed25519(k, &[SIGNED_AS, payload].concat(), signature)) {
        return Err(Refusal::Signature);
    }
    let c: Command = serde_json::from_slice(payload).map_err(|_| Refusal::Malformed)?;
    if c.schema != "dlp.command.v1" {
        return Err(Refusal::Malformed);
    }
    if c.device_id != device_id {
        return Err(Refusal::WrongDevice);
    }
    if c.command_seq < last_seq {
        return Err(Refusal::Replayed);
    }
    if c.expires_at <= now {
        return Err(Refusal::Expired);
    }
    Ok(c)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    pub state: LockState,
    pub lock_id: Option<Uuid>,
    pub last_seq: u64,
    pub last_command: Option<Uuid>,
    /// ACK của lệnh gần nhất, để nhận lại cùng lệnh thì trả lời y như cũ.
    pub last_ack: Option<Value>,
    pub machine: String,
    pub message: String,
    pub contact: String,
    pub challenge: String,
    verifier: String,
    wrong: u32,
    wait_until_ms: i64,
    pub locked_at: Option<String>,
    /// Giữ tới khi server xác nhận đã biết, vì server phải hủy các lệnh khóa cũ hơn mốc này.
    pub unlocked_offline_at: Option<String>,
    /// Lần mở offline đã được ghi thành event hay chưa.
    pub unlock_logged: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attempt {
    Unlocked,
    Wrong { left: u32 },
    Wait { seconds: u64 },
    NotLocked,
}

fn verifier(code: &str, challenge: &str) -> String {
    let mac = || Hmac::<Sha256>::new_from_slice(code.as_bytes()).expect("HMAC nhận khóa mọi độ dài");
    // PBKDF2 một khối.
    let mut m = mac();
    m.update(challenge.as_bytes());
    m.update(&1u32.to_be_bytes());
    let mut u = m.finalize().into_bytes();
    let mut out = u;
    for _ in 1..ROUNDS {
        let mut m = mac();
        m.update(&u);
        u = m.finalize().into_bytes();
        out.iter_mut().zip(&u).for_each(|(o, x)| *o ^= x);
    }
    hex::encode(out)
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

impl Record {
    /// Chuyển sang trạng thái khóa. Khóa chồng lên khóa cũ thì giữ mã thử thách cũ, vì người ta có thể đang đọc nó cho admin.
    pub fn lock(&mut self, state: LockState, lock_id: Uuid, device_id: &str, recovery_key: &[u8], now: OffsetDateTime) {
        if self.state == LockState::Unlocked {
            self.challenge = chain::random_challenge();
            self.verifier = verifier(&chain::unlock_code(recovery_key, device_id, &self.challenge), &self.challenge);
            (self.wrong, self.wait_until_ms) = (0, 0);
            self.locked_at = now.format(&Rfc3339).ok();
        }
        self.state = state;
        self.lock_id = Some(lock_id);
    }

    pub fn unlock(&mut self) {
        self.state = LockState::Unlocked;
        self.lock_id = None;
        // Bỏ luôn mã thử thách: mã đã dùng không mở được lần khóa sau.
        self.challenge.clear();
        self.verifier.clear();
        self.locked_at = None;
    }

    pub fn try_code(&mut self, code: &str, now: OffsetDateTime) -> Attempt {
        let now_ms = (now.unix_timestamp_nanos() / 1_000_000) as i64;
        if self.state == LockState::Unlocked {
            return Attempt::NotLocked;
        }
        if now_ms < self.wait_until_ms {
            return Attempt::Wait { seconds: ((self.wait_until_ms - now_ms) as u64).div_ceil(1000).min(WAIT.as_secs()) };
        }
        let right = chain::normalize_base32(code, 10).is_some_and(|c| same(&verifier(&c, &self.challenge), &self.verifier));
        if right {
            self.unlock();
            self.unlocked_offline_at = now.format(&Rfc3339).ok();
            self.unlock_logged = false;
            return Attempt::Unlocked;
        }
        self.wrong += 1;
        if self.wrong >= MAX_WRONG {
            self.wrong = 0;
            self.wait_until_ms = now_ms + WAIT.as_millis() as i64;
            return Attempt::Wait { seconds: WAIT.as_secs() };
        }
        Attempt::Wrong { left: MAX_WRONG - self.wrong }
    }

    /// Dạng `7K3Q-M9TX` để đọc qua điện thoại.
    pub fn spoken_challenge(&self) -> String {
        let (a, b) = self.challenge.split_at(self.challenge.len().min(4));
        format!("{a}-{b}")
    }
}

/// File trạng thái, dùng chung giữa các tiến trình.
#[derive(Clone, Debug)]
pub struct Store {
    file: PathBuf,
}

impl Store {
    pub fn new(dir: &Path) -> Store {
        Store { file: dir.join("lock.json") }
    }

    pub fn read(&self) -> Result<Record> {
        match fs::read(&self.file) {
            Ok(b) => serde_json::from_slice(&b).context("file trạng thái khóa hỏng"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Record::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Đọc, sửa, ghi trong một lần giữ khóa file, để màn hình khóa và agent không ghi đè nhau.
    pub fn update<T>(&self, f: impl FnOnce(&mut Record) -> T) -> Result<T> {
        let guard = fs::File::options().create(true).truncate(false).write(true).open(self.file.with_extension("lck"))?;
        guard.lock()?;
        let mut r = self.read()?;
        let out = f(&mut r);
        let tmp = self.file.with_extension("tmp");
        let mut w = fs::File::create(&tmp)?;
        w.write_all(&serde_json::to_vec_pretty(&r)?)?;
        w.sync_all()?;
        drop(w);
        fs::rename(&tmp, &self.file)?;
        Ok(out)
    }

    /// File hỏng thì cất đi và coi như chưa khóa: phải luôn có đường mở máy.
    pub fn quarantine(&self) -> Result<()> {
        Ok(fs::rename(&self.file, self.file.with_extension("hong"))?)
    }
}

#[cfg(test)]
mod tests {
    use base64::prelude::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    use super::*;

    const DEVICE: &str = "0194c1f0-7a10-7c3e-9b52-3f6d2a90e417";

    fn at(s: &str) -> OffsetDateTime {
        OffsetDateTime::parse(s, &Rfc3339).unwrap()
    }

    fn command(device: &str, seq: u64) -> Vec<u8> {
        serde_json::to_vec(&json!({"schema": "dlp.command.v1", "command_id": Uuid::nil(), "command_seq": seq, "device_id": device, "action": "HARD_ISOLATE", "lock_id": Uuid::nil(),
            "incident_id": null, "origin": "admin", "requested_by": Uuid::nil(), "reason": "r", "issued_at": "2027-01-18T03:32:05.000Z", "expires_at": "2027-01-25T03:32:05.000Z",
            "params": {"message": "m", "contact": "c", "disconnect_session": true, "deny_logon": false}}))
        .unwrap()
    }

    #[test]
    fn accepts_the_vector_and_refuses_everything_else() {
        let v: Value = serde_json::from_str(include_str!("../../../../shared-proto/testvectors/v1.json")).unwrap();
        let key = SigningKey::from_bytes(&hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap().try_into().unwrap());
        let public = key.verifying_key().to_bytes();
        let now = at("2027-01-18T03:32:06Z");
        let vector = |k: &str| BASE64_STANDARD.decode(v["command_envelope"][k].as_str().unwrap()).unwrap();
        let c = verify(&vector("payload_b64"), &vector("signature_b64"), Some(&public), DEVICE, now, 11).unwrap();
        assert_eq!((c.action, c.command_seq), (Action::HardIsolate, 12));
        let sign = |p: &[u8], tag: &[u8]| key.sign(&[tag, p].concat()).to_bytes().to_vec();
        let check = |p: &[u8], sig: &[u8], now, last| verify(p, sig, Some(&public), DEVICE, now, last).map(|c| c.command_seq);
        let good = command(DEVICE, 12);
        let sig = sign(&good, SIGNED_AS);
        assert_eq!(check(&good, &sig, now, 12), Ok(12));
        assert_eq!(check(&good, &sig, now, 13), Err(Refusal::Replayed));
        assert_eq!(check(&good, &sig, at("2027-01-25T03:32:05Z"), 0), Err(Refusal::Expired));
        assert_eq!(check(&good, &sign(&good, b"dlp-policy-v1\n"), now, 0), Err(Refusal::Signature));
        let mut changed = good.clone();
        changed[20] ^= 1;
        assert_eq!(check(&changed, &sig, now, 0), Err(Refusal::Signature));
        assert_eq!(verify(&good, &sig, None, DEVICE, now, 0).unwrap_err(), Refusal::Signature);
        let other = command("0194c1f0-7a10-7c3e-9b52-3f6d2a90e418", 12);
        assert_eq!(check(&other, &sign(&other, SIGNED_AS), now, 0), Err(Refusal::WrongDevice));
    }

    #[test]
    fn code_opens_once_and_only_on_its_machine() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let (key, now) = ([9; 32], at("2027-01-18T03:32:06Z"));
        store.update(|r| r.lock(LockState::SoftLocked, Uuid::nil(), DEVICE, &key, now)).unwrap();
        let first = store.read().unwrap();
        store.update(|r| r.lock(LockState::HardIsolated, Uuid::nil(), DEVICE, &key, now)).unwrap();
        let r = store.read().unwrap();
        assert_eq!((r.state, &r.challenge), (LockState::HardIsolated, &first.challenge), "nâng mức khóa không đổi mã thử thách");
        let code = chain::unlock_code(&key, DEVICE, &r.challenge);
        let other = chain::unlock_code(&key, "may-khac", &r.challenge);
        assert!(!fs::read_to_string(&store.file).unwrap().contains(&code));
        assert_eq!(store.update(|r| r.try_code(&other, now)).unwrap(), Attempt::Wrong { left: 4 });
        // Chữ thường, dấu gạch đều được.
        let spoken = format!("{}-{}", &code[..5], &code[5..]).to_lowercase();
        assert_eq!(store.update(|r| r.try_code(&spoken, now)).unwrap(), Attempt::Unlocked);
        assert!(store.read().unwrap().unlocked_offline_at.is_some());
        store.update(|r| r.lock(LockState::SoftLocked, Uuid::nil(), DEVICE, &key, now)).unwrap();
        assert!(matches!(store.update(|r| r.try_code(&code, now)).unwrap(), Attempt::Wrong { .. }), "mã cũ không mở được lần khóa mới");
    }

    #[test]
    fn five_wrong_codes_wait_even_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (key, now) = ([9; 32], at("2027-01-18T03:32:06Z"));
        Store::new(dir.path()).update(|r| r.lock(LockState::SoftLocked, Uuid::nil(), DEVICE, &key, now)).unwrap();
        let attempt = |c: &str, now| Store::new(dir.path()).update(|r| r.try_code(c, now)).unwrap();
        for left in (1..5).rev() {
            assert_eq!(attempt("0000000000", now), Attempt::Wrong { left });
        }
        assert_eq!(attempt("0000000000", now), Attempt::Wait { seconds: 900 });
        let right = chain::unlock_code(&key, DEVICE, &Store::new(dir.path()).read().unwrap().challenge);
        assert!(matches!(attempt(&right, now + Duration::from_secs(899)), Attempt::Wait { seconds: 1 }), "đang chờ thì mã đúng cũng chưa nhận");
        assert_eq!(attempt(&right, now + Duration::from_secs(901)), Attempt::Unlocked);
    }
}
