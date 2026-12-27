//! Thi hành khóa. Thứ tự cố định: kiểm lệnh → ghi trạng thái xuống đĩa → cắt mạng → khóa màn hình → ngắt phiên → ACK.
//! Bước nào lỗi vẫn chạy tiếp bước sau và báo PARTIAL, vì dữ liệu đang chảy ra là thứ khẩn cấp nhất.

use std::{
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering::Relaxed},
        mpsc::{Receiver, RecvTimeoutError},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use dlp_core::{
    lock::{self, Action, Command, LockState, Record, Refusal, Store},
    rules::LockLevel,
};
use dlp_link::{Identity, Routes, pb};
use dlp_platform::{
    lockdown::{self, Screens},
    sys, wfp,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::Notify;
use uuid::Uuid;

use crate::{
    policy::Policies,
    record::{AutoOrder, Recorder},
};

const COVER_LIMIT: Duration = Duration::from_secs(3);
/// Nhịp canh màn hình khóa; đặc tả đòi dựng lại trong 1 giây.
const WATCH: Duration = Duration::from_millis(400);
const DRY_RUN: &str = "agent đang ở chế độ chạy thử (dry_run), không khóa thật";

/// Những việc đụng tới Windows. Test thay bằng bản giả nên không bao giờ khóa máy đang phát triển.
pub trait Machine: Send + Sync {
    /// `Err` nghĩa là mạng chưa bị cắt đúng như yêu cầu.
    fn isolate(&self, state: LockState) -> Result<String>;
    fn release(&self) -> Result<String>;
    fn server_reachable(&self) -> bool;
    fn cover(&self) -> Result<String>;
    fn lock_workstation(&self);
    fn disconnect(&self) -> Result<String>;
    /// Dựng lại màn hình khóa nếu bị mất.
    fn keep_covered(&self);
}

pub struct Windows {
    pub install: PathBuf,
    pub policy: Arc<Policies>,
    pub routes: Routes,
    pub screens: Mutex<Screens>,
}

impl Windows {
    fn servers(&self) -> Vec<SocketAddr> {
        let mut all = self.routes.known();
        if let Some(port) = all.first().map(SocketAddr::port) {
            all.extend(self.policy.get().isolation.server_ips.iter().map(|ip| SocketAddr::new(*ip, port)));
        }
        all.sort();
        all.dedup();
        all
    }
}

impl Machine for Windows {
    fn isolate(&self, state: LockState) -> Result<String> {
        let servers = self.servers();
        // Cô lập mà không chừa đường về server thì chỉ còn mở được bằng mã offline.
        ensure!(!servers.is_empty(), "chưa biết địa chỉ máy chủ DLP nên không cắt mạng");
        let internal = match state {
            LockState::SoftLocked => self.policy.get().isolation.internal_cidrs.iter().map(|c| wfp::parse_cidr(c)).collect::<Result<_>>()?,
            _ => Vec::new(),
        };
        let n = wfp::isolate(&wfp::Rules { agent: self.install.join("dlp-agentd.exe"), servers, internal })?;
        Ok(format!("{n} filters, {}", lockdown::probe(&self.install)?))
    }

    fn release(&self) -> Result<String> {
        wfp::release().map(|n| format!("gỡ {n} filters"))
    }

    fn server_reachable(&self) -> bool {
        self.servers().iter().any(|a| (0..2).any(|_| TcpStream::connect_timeout(a, Duration::from_secs(2)).is_ok()))
    }

    fn cover(&self) -> Result<String> {
        let mut screens = self.screens.lock().unwrap();
        let (n, errors) = screens.keep();
        if !errors.is_empty() {
            bail!("{}", errors.join("; "));
        }
        screens.confirm(COVER_LIMIT)?;
        Ok(if n == 0 { "chưa ai đăng nhập; sẽ khóa ngay khi có phiên".into() } else { format!("{n} phiên") })
    }

    fn lock_workstation(&self) {
        let exe = self.install.join("dlp-session.exe");
        for s in sys::sessions().iter().filter(|s| s.active) {
            let asked = sys::spawn_in_session(s.id, &exe, "--lock", sys::URGENT).ok().and_then(|c| c.wait(Duration::from_millis(500)));
            if asked != Some(0) {
                let _ = sys::disconnect_session(s.id);
            }
        }
    }

    fn disconnect(&self) -> Result<String> {
        let sessions = sys::sessions();
        for s in sessions.iter().filter(|s| s.active) {
            sys::disconnect_session(s.id).with_context(|| format!("phiên {}", s.id))?;
        }
        Ok(String::new())
    }

    fn keep_covered(&self) {
        for e in self.screens.lock().unwrap().keep().1 {
            log::error!("màn hình khóa: {e}");
        }
    }
}

struct Steps {
    done: Vec<pb::CommandStep>,
    since: Instant,
}

impl Default for Steps {
    fn default() -> Steps {
        Steps { done: Vec::new(), since: Instant::now() }
    }
}

impl Steps {
    fn add(&mut self, name: &str, r: Result<String>) -> bool {
        self.add_timed(name, r, self.since.elapsed())
    }

    fn add_timed(&mut self, name: &str, r: Result<String>, took: Duration) -> bool {
        let ok = r.is_ok();
        let (status, detail) = match r {
            Ok(d) => ("ok", d),
            Err(e) => ("error", format!("{e:#}")),
        };
        let took_ms = took.as_millis() as u32;
        self.since = Instant::now();
        self.done.push(pb::CommandStep { name: name.into(), status: status.into(), detail, took_ms });
        ok
    }

    fn skip(&mut self, name: &str, why: &str) {
        self.done.push(pb::CommandStep { name: name.into(), status: "skipped".into(), detail: why.into(), took_ms: 0 });
    }

    fn failed(&self) -> bool {
        self.done.iter().any(|s| s.status == "error")
    }

    fn json(&self) -> Value {
        self.done.iter().map(|s| json!({"name": s.name, "status": s.status, "detail": s.detail, "took_ms": s.took_ms})).collect()
    }
}

pub struct Enforcer {
    pub store: Store,
    /// `None` là chạy thử: ghi "sẽ khóa" và không đụng gì tới máy.
    pub machine: Option<Box<dyn Machine>>,
    pub recorder: Arc<Recorder>,
    pub policy: Arc<Policies>,
    pub identity: Arc<RwLock<Identity>>,
    /// Trạng thái khóa đổi mà không do lệnh vừa nhận: phải nối lại để gửi hello mới.
    pub changed: Notify,
    /// Chỉ thi hành một việc khóa hay mở tại một thời điểm.
    pub busy: Mutex<()>,
}

struct Order<'a> {
    target: LockState,
    lock_id: Uuid,
    disconnect: bool,
    message: &'a str,
    contact: &'a str,
    /// Kênh server đang sống lúc ra lệnh; mất nó sau khi cô lập thì phải lùi lại.
    connected: bool,
}

pub fn proto_state(s: LockState) -> pb::LockState {
    match s {
        LockState::Unlocked => pb::LockState::Unlocked,
        LockState::SoftLocked => pb::LockState::SoftLocked,
        LockState::HardIsolated => pb::LockState::HardIsolated,
    }
}

fn timestamp(t: OffsetDateTime) -> prost_types::Timestamp {
    prost_types::Timestamp { seconds: t.unix_timestamp(), nanos: t.nanosecond() as i32 }
}

fn stored_steps(v: &Value) -> Vec<pb::CommandStep> {
    let text = |s: &Value, k: &str| s[k].as_str().unwrap_or_default().to_owned();
    v["steps"].as_array().into_iter().flatten().map(|s| pb::CommandStep { name: text(s, "name"), status: text(s, "status"), detail: text(s, "detail"), took_ms: s["took_ms"].as_u64().unwrap_or_default() as u32 }).collect()
}

impl Enforcer {
    pub fn record(&self) -> Record {
        self.store.read().unwrap_or_default()
    }

    /// Đưa máy về đúng trạng thái đã ghi: gọi lúc khởi động, trước khi nối server.
    pub fn restore(&self) {
        let _one = self.busy.lock().unwrap();
        let r = match self.store.read() {
            Ok(r) => r,
            Err(e) => {
                self.recorder.event("agent.tamper", "AGENT", json!({"what": "lock_state_unreadable", "error": format!("{e:#}")}));
                let _ = self.store.quarantine();
                Record::default()
            }
        };
        let Some(m) = &self.machine else { return };
        if r.state == LockState::Unlocked {
            if let Err(e) = m.release() {
                log::error!("gỡ bộ lọc mạng: {e:#}");
            }
            return;
        }
        let mut steps = Steps::default();
        steps.add("network_isolation", m.isolate(r.state));
        steps.add("lock_desktop", m.cover());
        self.recorder.event("lock.restored", "LOCK_ACTION", json!({"state": r.state, "lock_id": r.lock_id, "steps": steps.json()}));
    }

    /// Canh màn hình khóa và nhận tin từ những nơi khác: tự khóa theo luật, mở bằng mã offline.
    pub fn watch(&self, auto: Receiver<AutoOrder>, stop: &AtomicBool) {
        while !stop.load(Relaxed) {
            match auto.recv_timeout(WATCH) {
                Ok(o) => self.auto(&o),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => std::thread::sleep(WATCH),
            }
            let Ok(r) = self.store.read() else { continue };
            if r.state != LockState::Unlocked {
                if let Some(m) = &self.machine {
                    m.keep_covered();
                }
            } else if r.unlocked_offline_at.is_some() && !r.unlock_logged {
                let _one = self.busy.lock().unwrap();
                if let Some(Err(e)) = self.machine.as_ref().map(|m| m.release()) {
                    log::error!("gỡ bộ lọc mạng: {e:#}");
                    continue;
                }
                self.recorder.event("lock.unlocked_offline", "LOCK_ACTION", json!({"at": r.unlocked_offline_at}));
                let _ = self.store.update(|r| r.unlock_logged = true);
                self.changed.notify_one();
            }
        }
    }

    fn auto(&self, o: &AutoOrder) {
        let target = match o.level {
            LockLevel::Soft => LockState::SoftLocked,
            LockLevel::Hard => LockState::HardIsolated,
        };
        let _one = self.busy.lock().unwrap();
        if self.record().state >= target {
            return;
        }
        let rules: Vec<_> = o.verdict.rules.iter().map(|r| json!({"rule_id": r.rule_id, "version": r.version})).collect();
        let details = json!({"state": target, "risk_score": o.verdict.score, "incident_id": o.verdict.incident_id, "rules": rules});
        if self.machine.is_none() {
            self.recorder.event("lock.would_lock", "LOCK_ACTION", details);
            return;
        }
        let isolation = self.policy.get().isolation.clone();
        let lock_id = Uuid::now_v7();
        let (steps, state) = self.apply(&Order { target, lock_id, disconnect: target == LockState::HardIsolated, message: &isolation.message, contact: &isolation.contact, connected: false });
        let mut details = details;
        details["state"] = json!(state);
        details["lock_id"] = json!(lock_id);
        details["steps"] = steps.json();
        self.recorder.event("lock.auto_locked", "LOCK_ACTION", details);
        self.changed.notify_one();
    }

    /// Thi hành và trả các bước cùng trạng thái thật sau đó.
    fn apply(&self, o: &Order) -> (Steps, LockState) {
        let m = self.machine.as_ref().expect("đã kiểm chế độ chạy thử");
        let _urgent = sys::Raised::urgent();
        let mut steps = Steps::default();
        let mut state = o.target;
        if state == LockState::Unlocked {
            let saved = self.store.update(Record::unlock);
            steps.add("persist_lock_state", saved.map(|()| String::new()));
            steps.add("network_release", m.release());
            // Màn hình khóa tự đóng khi đọc thấy trạng thái đã mở.
            return (steps, state);
        }
        let persist = |state| {
            self.store.update(|r| {
                let id = self.identity.read().unwrap();
                r.lock(state, o.lock_id, &id.device_id, &id.recovery_key, OffsetDateTime::now_utc());
                r.message = o.message.into();
                r.contact = o.contact.into();
                r.machine = sys::hostname();
            })
        };
        steps.add("persist_lock_state", persist(state).map(|()| String::new()));
        // Phủ màn hình và cắt mạng không chờ nhau, nên làm cùng lúc cho nhanh.
        let since = Instant::now();
        let (network, network_took, (covered, cover_took)) = std::thread::scope(|scope| {
            let cover = scope.spawn(|| {
                let _urgent = sys::Raised::urgent();
                m.lock_workstation();
                (m.cover(), since.elapsed())
            });
            let mut network = m.isolate(state);
            if state == LockState::HardIsolated && (network.is_err() || (o.connected && !m.server_reachable())) {
                let why = network.err().map_or_else(|| "mất kênh tới máy chủ DLP".to_owned(), |e| format!("{e:#}"));
                state = LockState::SoftLocked;
                let _ = persist(state);
                let fallback = m.isolate(state).unwrap_or_else(|e| format!("{e:#}"));
                network = Err(anyhow::anyhow!("{why}; đã hạ về mức khóa mềm ({fallback})"));
            }
            let took = since.elapsed();
            let covered = cover.join().unwrap_or_else(|_| (Err(anyhow::anyhow!("luồng phủ màn hình bị panic")), Duration::ZERO));
            (network, took, covered)
        });
        steps.add_timed("network_isolation", network, network_took);
        steps.add_timed("lock_desktop", covered, cover_took);
        if o.disconnect {
            steps.add("disconnect_session", m.disconnect());
        } else {
            steps.skip("disconnect_session", "");
        }
        steps.skip("deny_logon", "");
        (steps, state)
    }

    /// `server_now` là giờ server, vì giờ máy có thể sai.
    pub fn command(&self, e: &pb::SignedEnvelope, server_now: OffsetDateTime) -> Option<pb::CommandAck> {
        let received_at = OffsetDateTime::now_utc();
        let _one = self.busy.lock().unwrap();
        let before = self.record();
        let verdict = {
            let id = self.identity.read().unwrap();
            lock::verify(&e.payload, &e.signature, id.signing_keys.get(&e.key_id).map(Vec::as_slice), &id.device_id, server_now, before.last_seq)
        };
        let c = match verdict {
            Ok(c) => c,
            Err(why) => return self.refuse(e, why, &before, received_at),
        };
        if before.last_command == Some(c.command_id)
            && let Some(old) = &before.last_ack
        {
            return Some(self.ack(&c, old["result"].as_i64().unwrap_or(3) as i32, stored_steps(old), old["error"].as_str().unwrap_or_default(), &before, received_at, 0));
        }
        if c.command_seq == before.last_seq {
            return self.refuse(e, Refusal::Replayed, &before, received_at);
        }
        let mut steps = Steps::default();
        steps.add("verify_signature", Ok(String::new()));
        let (result, error) = if self.machine.is_none() {
            (pb::CommandResult::Failed, DRY_RUN)
        } else {
            let (done, _) = self.apply(&Order {
                target: c.action.target(),
                lock_id: c.lock_id,
                disconnect: c.params.disconnect_session,
                message: &c.params.message,
                contact: &c.params.contact,
                connected: true,
            });
            steps.done.extend(done.done);
            (if steps.failed() { pb::CommandResult::Partial } else { pb::CommandResult::Applied }, "")
        };
        let after = self.record();
        let event = match (self.machine.is_some(), c.action) {
            (false, _) => "lock.would_lock",
            (true, Action::Unlock) => "lock.released",
            (true, _) => "lock.applied",
        };
        let seq = self.recorder.event(
            event,
            "LOCK_ACTION",
            json!({"command_id": c.command_id, "command_seq": c.command_seq, "action": c.action, "lock_id": c.lock_id, "incident_id": c.incident_id, "origin": c.origin, "reason": c.reason,
                   "state": after.state, "steps": steps.json()}),
        );
        let kept = json!({"result": result as i32, "steps": steps.json(), "error": error});
        if let Err(e) = self.store.update(|r| (r.last_seq, r.last_command, r.last_ack) = (c.command_seq, Some(c.command_id), Some(kept))) {
            log::error!("ghi lệnh đã làm: {e:#}");
        }
        Some(self.ack(&c, result as i32, steps.done, error, &after, received_at, seq.unwrap_or(0)))
    }

    #[expect(clippy::too_many_arguments, reason = "các trường của một ACK")]
    fn ack(&self, c: &Command, result: i32, steps: Vec<pb::CommandStep>, error: &str, r: &Record, received_at: OffsetDateTime, audit_seq: u64) -> pb::CommandAck {
        pb::CommandAck {
            command_id: c.command_id.to_string(),
            command_seq: c.command_seq,
            lock_id: r.lock_id.map(|i| i.to_string()).unwrap_or_default(),
            result,
            received_at: Some(timestamp(received_at)),
            applied_at: Some(timestamp(OffsetDateTime::now_utc())),
            lock_state: proto_state(r.state) as i32,
            steps,
            error: error.into(),
            audit_seq,
        }
    }

    /// Báo lại cho người ra lệnh biết vì sao máy không làm. Mã lệnh chỉ dùng để trả lời, không tin nội dung.
    fn refuse(&self, e: &pb::SignedEnvelope, why: Refusal, r: &Record, received_at: OffsetDateTime) -> Option<pb::CommandAck> {
        #[derive(serde::Deserialize)]
        struct Address {
            command_id: Uuid,
            command_seq: u64,
        }
        let to: Option<Address> = serde_json::from_slice(&e.payload).ok();
        self.recorder.event("lock.command_rejected", "LOCK_ACTION", json!({"reason": why.as_str(), "key_id": e.key_id, "command_id": to.as_ref().map(|t| t.command_id)}));
        let to = to?;
        Some(pb::CommandAck {
            command_id: to.command_id.to_string(),
            command_seq: to.command_seq,
            lock_id: r.lock_id.map(|i| i.to_string()).unwrap_or_default(),
            result: pb::CommandResult::Failed as i32,
            received_at: Some(timestamp(received_at)),
            applied_at: None,
            lock_state: proto_state(r.state) as i32,
            steps: vec![pb::CommandStep { name: "verify_signature".into(), status: "error".into(), detail: why.as_str().into(), took_ms: 0 }],
            error: why.as_str().into(),
            audit_seq: 0,
        })
    }

    pub fn hello(&self) -> pb::CommandHello {
        let r = self.record();
        let at = r.unlocked_offline_at.and_then(|t| OffsetDateTime::parse(&t, &time::format_description::well_known::Rfc3339).ok());
        pb::CommandHello {
            last_applied_command_seq: r.last_seq,
            lock_state: proto_state(r.state) as i32,
            lock_id: r.lock_id.map(|i| i.to_string()).unwrap_or_default(),
            unlocked_offline_at: at.map(timestamp),
            sent_at: Some(timestamp(OffsetDateTime::now_utc())),
        }
    }

    /// Server đã nhận hello, tức đã hủy các lệnh khóa cũ hơn lần mở offline.
    pub fn welcomed(&self, sent: &pb::CommandHello) {
        if sent.unlocked_offline_at.is_some() {
            let _ = self.store.update(|r| {
                if r.unlock_logged {
                    r.unlocked_offline_at = None;
                }
            });
        }
    }
}

#[cfg(test)]
pub mod tests {
    use std::collections::BTreeMap;

    use dlp_core::{chain, spool::{Limits, Spool}};
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;
    use crate::policy::Policy;

    #[derive(Default)]
    pub struct Fake {
        pub calls: Mutex<Vec<String>>,
        pub fail: Mutex<Vec<&'static str>>,
        pub cut_off: AtomicBool,
    }

    impl Fake {
        /// Phủ màn hình chạy song song với cắt mạng nên thứ tự giữa hai việc không cố định.
        fn sorted(&self) -> Vec<String> {
            let mut c = self.calls.lock().unwrap().clone();
            c.sort();
            c
        }

        fn call(&self, name: &'static str, detail: String) -> Result<String> {
            self.calls.lock().unwrap().push(format!("{name}{detail}"));
            ensure!(!self.fail.lock().unwrap().contains(&name), "hỏng");
            Ok(String::new())
        }
    }

    impl Machine for Arc<Fake> {
        fn isolate(&self, s: LockState) -> Result<String> {
            self.call("isolate", format!(" {s:?}"))
        }
        fn release(&self) -> Result<String> {
            self.call("release", String::new())
        }
        fn server_reachable(&self) -> bool {
            !self.cut_off.load(Relaxed)
        }
        fn cover(&self) -> Result<String> {
            self.call("cover", String::new())
        }
        fn lock_workstation(&self) {}
        fn disconnect(&self) -> Result<String> {
            self.call("disconnect", String::new())
        }
        fn keep_covered(&self) {}
    }

    const DEVICE: &str = "0194c1f0-7a10-7c3e-9b52-3f6d2a90e417";

    fn rig(live: bool) -> (tempfile::TempDir, Arc<Fake>, Enforcer, SigningKey) {
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[3; 32]);
        let fake = Arc::new(Fake::default());
        let e = Enforcer {
            store: Store::new(dir.path()),
            machine: live.then(|| Box::new(fake.clone()) as _),
            recorder: Recorder::quiet(Spool::open(&dir.path().join("s.db"), &[1; 32], DEVICE, Limits::default()).unwrap()),
            policy: Policies::fixed(Policy::load(std::path::Path::new("khong-co")).unwrap()),
            identity: Identity { device_id: DEVICE.into(), certificate_chain: Vec::new(), signing_keys: BTreeMap::from([("k".into(), key.verifying_key().to_bytes().to_vec())]), recovery_key: vec![4; 32], ca_pins: Vec::new(), issuer: String::new(), trust_version: 0 }.shared(),
            changed: Notify::new(),
            busy: Mutex::new(()),
        };
        (dir, fake, e, key)
    }

    fn envelope(key: &SigningKey, seq: u64, action: &str) -> pb::SignedEnvelope {
        let payload = serde_json::to_vec(&json!({"schema": "dlp.command.v1", "command_id": Uuid::from_u128(seq.into()), "command_seq": seq, "device_id": DEVICE, "action": action, "lock_id": Uuid::from_u128(7),
            "incident_id": null, "origin": "admin", "reason": "r", "expires_at": "2999-01-01T00:00:00Z", "params": {"message": "m", "contact": "c", "disconnect_session": action == "HARD_ISOLATE"}})).unwrap();
        let signature = key.sign(&[b"dlp-command-v1\n".as_slice(), &payload].concat()).to_bytes().to_vec();
        pb::SignedEnvelope { payload, signature, key_id: "k".into() }
    }

    fn send(e: &Enforcer, env: &pb::SignedEnvelope) -> pb::CommandAck {
        e.command(env, OffsetDateTime::now_utc()).unwrap()
    }

    #[test]
    fn cuts_network_first_and_answers_repeats_without_acting() {
        let (_d, fake, e, key) = rig(true);
        let lock = envelope(&key, 5, "HARD_ISOLATE");
        let a = send(&e, &lock);
        assert_eq!((a.result(), a.lock_state(), a.lock_id.as_str()), (pb::CommandResult::Applied, pb::LockState::HardIsolated, Uuid::from_u128(7).to_string().as_str()));
        assert_eq!(fake.sorted(), ["cover", "disconnect", "isolate HardIsolated"]);
        assert_eq!(fake.calls.lock().unwrap().last().unwrap(), "disconnect");
        assert!(a.audit_seq > 0);
        let again = send(&e, &lock);
        assert_eq!((again.result(), again.steps == a.steps), (pb::CommandResult::Applied, true));
        assert_eq!(fake.calls.lock().unwrap().len(), 3, "nhận lại lệnh cũ thì không làm lại");
        assert_eq!(send(&e, &envelope(&key, 4, "UNLOCK")).result(), pb::CommandResult::Failed, "lệnh cũ hơn bị từ chối");
        assert_eq!(e.record().state, LockState::HardIsolated);
        let open = send(&e, &envelope(&key, 6, "UNLOCK"));
        assert_eq!((open.result(), open.lock_state()), (pb::CommandResult::Applied, pb::LockState::Unlocked));
    }

    #[test]
    fn losing_the_server_steps_back_to_soft_lock() {
        let (_d, fake, e, key) = rig(true);
        fake.cut_off.store(true, Relaxed);
        let a = send(&e, &envelope(&key, 1, "HARD_ISOLATE"));
        assert_eq!((a.result(), a.lock_state()), (pb::CommandResult::Partial, pb::LockState::SoftLocked));
        assert_eq!(fake.sorted(), ["cover", "disconnect", "isolate HardIsolated", "isolate SoftLocked"]);
    }

    #[test]
    fn a_failed_step_does_not_stop_the_rest() {
        let (_d, fake, e, key) = rig(true);
        fake.fail.lock().unwrap().push("cover");
        let a = send(&e, &envelope(&key, 1, "HARD_ISOLATE"));
        assert_eq!((a.result(), a.lock_state()), (pb::CommandResult::Partial, pb::LockState::HardIsolated));
        assert_eq!(fake.calls.lock().unwrap().last().unwrap(), "disconnect");
        assert_eq!(a.steps.iter().filter(|s| s.status == "error").map(|s| s.name.as_str()).collect::<Vec<_>>(), ["lock_desktop"]);
    }

    #[test]
    fn dry_run_never_claims_to_have_locked() {
        let (_d, fake, e, key) = rig(false);
        let a = send(&e, &envelope(&key, 1, "HARD_ISOLATE"));
        assert_eq!((a.result(), a.lock_state(), a.error.as_str()), (pb::CommandResult::Failed, pb::LockState::Unlocked, DRY_RUN));
        assert!(fake.calls.lock().unwrap().is_empty());
        assert_eq!(e.record().state, LockState::Unlocked);
    }

    #[test]
    fn offline_unlock_is_told_to_the_server_until_it_answers() {
        let (_d, _fake, e, key) = rig(true);
        send(&e, &envelope(&key, 1, "SOFT_LOCK"));
        let code = chain::unlock_code(&[4; 32], DEVICE, &e.record().challenge);
        e.store.update(|r| r.try_code(&code, OffsetDateTime::now_utc())).unwrap();
        let hello = e.hello();
        assert!(hello.unlocked_offline_at.is_some() && hello.lock_state() == pb::LockState::Unlocked);
        e.welcomed(&hello);
        assert!(e.hello().unlocked_offline_at.is_some(), "chưa ghi event thì chưa được quên");
        let stop = Arc::new(AtomicBool::new(false));
        std::thread::scope(|s| {
            let (_send, auto) = std::sync::mpsc::channel();
            s.spawn(|| e.watch(auto, &stop));
            for _ in 0..50 {
                if e.record().unlock_logged {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            stop.store(true, Relaxed);
        });
        e.welcomed(&hello);
        assert!(e.hello().unlocked_offline_at.is_none());
    }
}
