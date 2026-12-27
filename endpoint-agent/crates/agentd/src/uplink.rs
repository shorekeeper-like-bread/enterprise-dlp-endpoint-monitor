//! Đẩy spool lên server và giữ heartbeat. Event chỉ rời spool sau khi server báo đã COMMIT.

use std::{
    path::PathBuf,
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::{Context, Result};
use dlp_core::{chain::Stream, spool::Spool};
use dlp_link::{DeviceKey, Identity, Link, Machine, Routes, Server, UploadError, certificate_expiry, pb};
use dlp_platform::sys;
use serde_json::json;
use tokio::{
    sync::{mpsc, watch},
    time::Instant,
};

use crate::{
    enforce::{Enforcer, proto_state},
    health::Health,
    live::{Activity, Sampler},
    policy::Policies,
    record::Recorder,
    update,
};

/// Trần của server: 500 event và 4 MB mỗi batch.
const MAX_EVENTS: usize = 500;
const MAX_BYTES: usize = 3 << 20;
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(60);
const HEARTBEAT: Duration = Duration::from_secs(15);
const LIVE_MIN: Duration = Duration::from_secs(1);
const LIVE_MAX: Duration = Duration::from_secs(2);
/// Server gia hạn mỗi 15 giây; mất liên lạc thì agent tự thôi sau tối đa từng này.
const MAX_LIVE_TTL: Duration = Duration::from_secs(60);
const POLICY_EVERY: Duration = Duration::from_secs(300);
/// Tên người dùng có thể chưa có ngay lúc vừa đăng nhập nên thỉnh thoảng đọc lại.
const MACHINE_EVERY: Duration = Duration::from_secs(300);
/// Chứng chỉ sống 30 ngày.
const RENEW_BEFORE_S: i64 = 10 * 86_400;

/// Ngẫu nhiên ±25% để cả công ty không gửi lại cùng lúc khi server vừa sống lại.
pub fn jitter(d: Duration) -> Duration {
    let mut b = [0; 1];
    let _ = getrandom::fill(&mut b);
    d.mul_f64(0.75 + f64::from(b[0]) / 510.0)
}

const JOIN_MIN: Duration = Duration::from_secs(5);
const JOIN_MAX: Duration = Duration::from_secs(300);

/// Ghi danh, thử lại tới khi được. `read` đọc lại thông tin máy mỗi lần thử.
pub async fn join(server: &Server, token: &str, key: &dyn DeviceKey, read: impl Fn() -> Machine) -> Identity {
    let mut wait = JOIN_MIN;
    loop {
        match dlp_link::enroll(server, token, key, read()).await {
            Ok((id, _)) => return id,
            Err(e) => log::warn!("chưa ghi danh được, thử lại sau {wait:?}: {e:#}"),
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(JOIN_MAX);
    }
}

/// Máy còn hồ sơ cũ mà bộ cài vừa đưa mã ghi danh mới: gỡ rồi cài lại, hoặc chủ đã cho máy nghỉ. Server còn nhận hồ sơ
/// cũ thì trả `None`, không thì ghi danh lại như một máy mới.
pub async fn rejoin(server: &Server, mut old: Identity, token: &str, key: Arc<dyn DeviceKey>, read: impl Fn() -> Machine) -> Option<Identity> {
    let mut wait = JOIN_MIN;
    // Chứng chỉ gốc khác hẳn là server khác, nó không đọc được hồ sơ này nên hỏi cũng vô ích.
    while same_server(server, &old) {
        // Server có thể đã đổi chứng chỉ gốc sau khi máy bị gỡ; bộ cài biết cái đang dùng.
        old.ca_pins.clear();
        let accepted = match Link::new(server, &old, key.clone(), Routes::default()) {
            Ok(l) => l.accepted(read().info).await,
            Err(e) => Err(e),
        };
        match accepted {
            Ok(true) => return None,
            Ok(false) => break,
            Err(e) => log::warn!("chưa hỏi được hồ sơ cũ còn dùng được không: {e:#}"),
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(JOIN_MAX);
    }
    Some(join(server, token, &*key, read).await)
}

fn same_server(server: &Server, id: &Identity) -> bool {
    id.ca_pins.is_empty() || id.ca_pins.iter().any(|p| server.ca_pins.iter().any(|q| p.eq_ignore_ascii_case(q)))
}

type SaveIdentity = Box<dyn Fn(&Identity) -> Result<()> + Send + Sync>;

pub struct Uplink {
    pub data: PathBuf,
    pub recorder: Arc<Recorder>,
    pub health: Arc<Health>,
    pub activity: Arc<Activity>,
    pub server: Server,
    pub key: Arc<dyn DeviceKey>,
    pub identity: Arc<RwLock<Identity>>,
    pub save_identity: SaveIdentity,
    pub routes: Routes,
    pub policy: Arc<Policies>,
    pub enforcer: Arc<Enforcer>,
    pub policy_changed: tokio::sync::Notify,
    pub trust_changed: tokio::sync::Notify,
    /// Có người vừa đăng nhập, đăng xuất hoặc đổi phiên.
    pub user_changed: tokio::sync::Notify,
}

impl Uplink {
    pub fn link(&self) -> Result<Link> {
        Link::new(&self.server, &self.identity.read().unwrap(), self.key.clone(), self.routes.clone())
    }

    /// Một stream log; hai stream chạy song song để web không chặn bằng chứng bảo mật.
    pub async fn upload(self: Arc<Self>, stream: Stream) {
        let mut link = self.link();
        let mut wait = RETRY_MIN;
        let mut reported_fork = false;
        loop {
            let batch = self.recorder.spool().batch(stream, MAX_EVENTS, MAX_BYTES);
            let batch = match batch {
                Ok(Some(b)) => b,
                Ok(None) => {
                    // Notify đánh thức một luồng; hết giờ thì luồng kia cũng tự kiểm lại.
                    let _ = tokio::time::timeout(Duration::from_secs(1), self.recorder.wake.notified()).await;
                    continue;
                }
                Err(e) => {
                    log::error!("đọc spool: {e:#}");
                    tokio::time::sleep(RETRY_MAX).await;
                    continue;
                }
            };
            let result = match &link {
                Ok(l) => l.upload(&batch).await,
                Err(e) => {
                    log::error!("không dựng được kết nối: {e:#}");
                    tokio::time::sleep(RETRY_MAX).await;
                    link = self.link();
                    continue;
                }
            };
            match result {
                Ok(through) => {
                    wait = RETRY_MIN;
                    if let Err(e) = self.recorder.spool().ack(stream, through) {
                        log::error!("ghi nhận ACK: {e:#}");
                    }
                    continue;
                }
                // Server đã giữ tới expected-1 nhưng ACK bị mất trên đường.
                Err(UploadError::OutOfOrder { expected: Some(n) }) if n > batch.entries[0].seq => {
                    if let Err(e) = self.recorder.spool().ack(stream, n - 1) {
                        log::error!("tua spool: {e:#}");
                    }
                    continue;
                }
                Err(UploadError::Throttled(d)) => tokio::time::sleep(jitter(d)).await,
                Err(e) => {
                    log::warn!("gửi {}: {e:?}", stream.as_str());
                    let broken = matches!(e, UploadError::Forked | UploadError::OutOfOrder { .. });
                    if broken && !reported_fork {
                        reported_fork = true;
                        self.recorder.event("agent.chain_rejected", "AGENT", json!({"stream": stream.as_str(), "first_seq": batch.entries[0].seq}));
                    }
                    tokio::time::sleep(jitter(if broken { RETRY_MAX } else { wait })).await;
                    wait = (wait * 2).min(RETRY_MAX);
                    link = self.link(); // chứng chỉ có thể vừa được gia hạn
                }
            }
        }
    }

    pub async fn heartbeat(self: Arc<Self>) {
        let mut wait = RETRY_MIN;
        loop {
            let (send, beats) = mpsc::channel(1);
            let (set_live, live_until) = watch::channel(None);
            let feeder = tokio::spawn(self.clone().feed(send, live_until));
            let started = Instant::now();
            if let Ok(l) = self.link() {
                // Mất server một lúc thì có thể đã lỡ tin báo policy hoặc khóa mới.
                self.policy_changed.notify_one();
                let on_control = |m| match m {
                    pb::telemetry_control::Msg::SetLiveMode(l) => {
                        let ttl = Duration::from_secs(l.ttl_s.into()).min(MAX_LIVE_TTL);
                        let _ = set_live.send((!ttl.is_zero()).then(|| Instant::now() + ttl));
                    }
                    pb::telemetry_control::Msg::PolicyChanged(_) => self.policy_changed.notify_one(),
                    pb::telemetry_control::Msg::UninstallPermit(p) => {
                        let id = self.identity.read().unwrap();
                        let before = update::permitted(&self.data, &id);
                        if let Err(e) = update::keep_permit(&self.data, &id, &p.token) {
                            log::warn!("quyền gỡ: {e:#}");
                        }
                        if update::permitted(&self.data, &id) != before {
                            set_live.send_modify(|_| ()); // gửi heartbeat ngay để trang quản trị biết máy đã nhận
                        }
                    }
                };
                if let Err(e) = l.telemetry(beats, on_control).await {
                    log::warn!("heartbeat: {e:#}");
                }
            }
            feeder.abort();
            wait = if started.elapsed() > HEARTBEAT { RETRY_MIN } else { (wait * 2).min(RETRY_MAX) };
            tokio::time::sleep(jitter(wait)).await;
        }
    }

    /// Bình thường 15 giây một nhịp. Có người xem thì gửi ngay khi đổi cửa sổ, nhưng không quá một gói mỗi giây.
    async fn feed(self: Arc<Self>, send: mpsc::Sender<pb::Heartbeat>, mut live_until: watch::Receiver<Option<Instant>>) {
        let mut sampler = None;
        loop {
            let live = live_until.borrow_and_update().is_some_and(|t| t > Instant::now());
            let activity = if live {
                self.activity.full(sampler.get_or_insert_with(Sampler::default).top())
            } else {
                sampler = None;
                self.activity.brief()
            };
            if send.send(self.beat(activity)).await.is_err() {
                return;
            }
            // Server bỏ gói tới sớm hơn mức này, nên tin gấp cũng phải chờ cho đủ, nếu không sẽ mất tới nhịp sau.
            tokio::time::sleep(LIVE_MIN).await;
            if live {
                tokio::select! {
                    () = self.activity.changed.notified() => {}
                    _ = live_until.wait_for(Option::is_none) => {}
                    () = tokio::time::sleep(LIVE_MAX - LIVE_MIN) => {}
                }
            } else {
                let _ = tokio::time::timeout(HEARTBEAT - LIVE_MIN, live_until.changed()).await;
            }
        }
    }

    /// Kênh lệnh khóa. Mỗi lần nối đều khai trạng thái thật trước, để máy vừa mở offline không bị lệnh cũ khóa lại.
    pub async fn commands(self: Arc<Self>) {
        let mut wait = RETRY_MIN;
        loop {
            let started = Instant::now();
            if let Err(e) = self.command_stream().await {
                log::warn!("kênh lệnh: {e:#}");
            }
            // Máy bị khóa phải nối lại thật nhanh thì mới nhận được lệnh mở.
            wait = if started.elapsed() > HEARTBEAT { RETRY_MIN } else { (wait * 2).min(RETRY_MAX / 4) };
            tokio::select! {
                () = tokio::time::sleep(jitter(wait)) => {}
                () = self.enforcer.changed.notified() => self.enforcer.changed.notify_one(),
            }
        }
    }

    async fn command_stream(&self) -> Result<()> {
        use pb::{agent_command_msg::Msg as Up, server_command_msg::Msg as Down};
        let link = self.link()?;
        loop {
            let (send, replies) = mpsc::channel(8);
            let hello = self.enforcer.hello();
            send.send(pb::AgentCommandMsg { msg: Some(Up::Hello(hello.clone())) }).await?;
            let mut inbound = link.commands(replies).await?;
            let mut offset = time::Duration::ZERO;
            loop {
                let m = tokio::select! {
                    m = inbound.message() => m?.context("server đóng kênh lệnh")?,
                    // Trạng thái vừa đổi tại máy: nối lại để khai hello mới.
                    () = self.enforcer.changed.notified() => break,
                };
                match m.msg {
                    Some(Down::Welcome(w)) => {
                        if let Some(t) = w.server_time {
                            offset = time::OffsetDateTime::from_unix_timestamp(t.seconds)? - time::OffsetDateTime::now_utc();
                        }
                        self.enforcer.welcomed(&hello);
                    }
                    Some(Down::Command(c)) => {
                        #[derive(serde::Deserialize)]
                        struct Id {
                            command_id: String,
                        }
                        if let Ok(Id { command_id }) = serde_json::from_slice(&c.payload) {
                            send.send(pb::AgentCommandMsg { msg: Some(Up::Received(pb::CommandReceived { command_id })) }).await?;
                        }
                        let (enforcer, now) = (self.enforcer.clone(), time::OffsetDateTime::now_utc() + offset);
                        // Thi hành mất tới vài giây; heartbeat và log vẫn phải chạy.
                        if let Some(ack) = tokio::task::spawn_blocking(move || enforcer.command(&c, now)).await? {
                            send.send(pb::AgentCommandMsg { msg: Some(Up::Ack(ack)) }).await?;
                        }
                    }
                    None => {}
                }
            }
        }
    }

    pub async fn policies(self: Arc<Self>) {
        let mut refused = 0;
        loop {
            match self.fetch_policy(&mut refused).await {
                Ok(()) => {}
                Err(e) => log::warn!("tải policy: {e:#}"),
            }
            let _ = tokio::time::timeout(jitter(POLICY_EVERY), self.policy_changed.notified()).await;
        }
    }

    async fn fetch_policy(&self, refused: &mut u64) -> Result<()> {
        #[derive(serde::Deserialize)]
        struct Version {
            version: u64,
        }
        let keys = self.identity.read().unwrap().signing_keys.clone();
        if let Some(p) = self.policy.expire(&keys)? {
            self.recorder.use_policy(&p)?;
        }
        let (have, trusted) = (self.policy.get().version, self.identity.read().unwrap().trust_version);
        let mut got = self.link()?.policy(have, trusted).await?;
        // Nối được tới server là bằng chứng bản vừa cập nhật chạy được.
        dlp_platform::update::confirm(&dlp_platform::lockdown::update_dir());
        while let Some(t) = got.trust.take() {
            got = self.trust(&t, have).await?;
        }
        let keys = self.identity.read().unwrap().signing_keys.clone();
        let Some(e) = got.bundle else { return Ok(()) };
        match self.policy.install(&e.payload, &e.signature, &e.key_id, &keys).and_then(|p| self.recorder.use_policy(&p).map(|()| p)) {
            Ok(p) => {
                self.recorder.event("agent.policy_applied", "AGENT", json!({"version": p.version}));
            }
            Err(err) => {
                // Báo một lần cho mỗi gói, vì server sẽ gửi lại nó ở mỗi lần hỏi.
                let version = serde_json::from_slice::<Version>(&e.payload).map_or(u64::MAX, |v| v.version);
                if version != *refused {
                    *refused = version;
                    self.recorder.event("agent.policy_rejected", "AGENT", json!({"version": version, "error": format!("{err:#}")}));
                }
            }
        }
        Ok(())
    }

    /// Nhận bộ khóa tin cậy mới, rồi hỏi tiếp xem còn bản nào sau nó.
    async fn trust(&self, e: &pb::SignedEnvelope, policy_version: u64) -> Result<pb::GetBundleResponse> {
        let next = self.identity.read().unwrap().trusting(e)?;
        // Chỉ lưu sau khi pin mới đã nối được tới server: pin sai mà lưu lại là máy mất liên lạc vĩnh viễn.
        let more = Link::new(&self.server, &next, self.key.clone(), self.routes.clone())?.policy(policy_version, next.trust_version).await.context("bộ pin mới không nối được tới server")?;
        let version = next.trust_version;
        self.update_identity(|id| *id = Identity { certificate_chain: id.certificate_chain.clone(), ..next })?;
        self.recorder.event("agent.trust_updated", "AGENT", json!({"version": version}));
        self.trust_changed.notify_one();
        Ok(more)
    }

    /// Ghi xuống đĩa trước, rồi mới đổi bản đang dùng.
    fn update_identity(&self, change: impl FnOnce(&mut Identity)) -> Result<()> {
        let mut current = self.identity.write().unwrap();
        let mut next = current.clone();
        change(&mut next);
        (self.save_identity)(&next).context("lưu hồ sơ ghi danh")?;
        *current = next;
        Ok(())
    }

    fn beat(&self, activity: pb::LiveActivity) -> pb::Heartbeat {
        let lock = self.enforcer.record();
        let stats = self.recorder.spool().stats().unwrap_or_default();
        let uninstall_allowed = update::permitted(&self.data, &self.identity.read().unwrap());
        pb::Heartbeat {
            sent_at: Some(std::time::SystemTime::now().into()),
            boot_id: self.recorder.boot_id().to_string(),
            uptime_s: sys::uptime_ms() / 1000,
            agent_version: dlp_core::release::VERSION.into(),
            policy_version: self.policy.get().version,
            lock_state: proto_state(lock.state) as i32,
            lock_id: lock.lock_id.map(|i| i.to_string()).unwrap_or_default(),
            last_applied_command_seq: lock.last_seq,
            risk_score: self.recorder.risk(),
            capabilities: crate::CAPABILITIES.iter().map(|c| c.to_string()).collect(),
            health: Some(pb::AgentHealth { uninstall_allowed, ..self.health.report() }),
            pending_events: stats.pending,
            oldest_pending_at: stats.oldest_ms.map(|ms| prost_types::Timestamp { seconds: ms.div_euclid(1000), nanos: ms.rem_euclid(1000) as i32 * 1_000_000 }),
            buffer_bytes: stats.bytes as u64,
            live: Some(activity),
            ..Default::default()
        }
    }

    pub async fn renew(self: Arc<Self>) {
        loop {
            if let Err(e) = self.renew_if_due().await {
                log::warn!("gia hạn chứng chỉ: {e:#}");
            }
            let _ = tokio::time::timeout(jitter(Duration::from_secs(6 * 3600)), self.trust_changed.notified()).await;
        }
    }

    async fn renew_if_due(&self) -> Result<()> {
        let (expiry, reissue) = {
            let id = self.identity.read().unwrap();
            (certificate_expiry(&id.certificate_chain)?, id.reissue_due())
        };
        if !reissue && expiry - time::OffsetDateTime::now_utc().unix_timestamp() > RENEW_BEFORE_S {
            return Ok(());
        }
        let chain = self.link()?.renew().await?;
        self.update_identity(|id| id.certificate_chain = chain)?;
        self.recorder.event("agent.certificate_renewed", "AGENT", json!({}));
        Ok(())
    }
}

impl Uplink {
    /// Báo máy là loại nào, ai đang dùng: lúc khởi động và mỗi khi thay đổi. Chạy cả khi máy đang chờ duyệt,
    /// vì lúc cài thường chưa có ai đăng nhập.
    pub async fn report_machine(self: Arc<Self>, read: impl Fn() -> pb::MachineInfo + Send + 'static) {
        let mut sent = None;
        let mut retry = RETRY_MIN;
        loop {
            let now = read();
            let mut wait = MACHINE_EVERY;
            if sent.as_ref() != Some(&now) {
                let result = match self.link() {
                    Ok(l) => l.report_machine(now.clone()).await,
                    Err(e) => Err(e),
                };
                if let Err(e) = result {
                    log::warn!("báo thông tin máy: {e:#}");
                    (wait, retry) = (retry, (retry * 2).min(MACHINE_EVERY));
                } else {
                    (sent, retry) = (Some(now), RETRY_MIN);
                }
            }
            let _ = tokio::time::timeout(jitter(wait), self.user_changed.notified()).await;
        }
    }
}

/// Dọn event quá 30 ngày và nén chỗ trống.
pub async fn housekeeping(recorder: Arc<Recorder>) {
    loop {
        let stamp = recorder.stamp();
        if let Err(e) = Spool::expire(&mut recorder.spool(), stamp) {
            log::error!("dọn spool: {e:#}");
        }
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

/// Chạy với `dlp-server` thật do bộ test Go dựng (`TestRustAgent`), dùng khóa phần mềm nên không cài gì lên máy.
#[cfg(test)]
mod tests {
    use std::io::BufRead;

    use dlp_core::spool::{Draft, Limits};
    use p256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};
    use p256::pkcs8::EncodePublicKey;

    use super::*;

    struct Stderr;

    impl log::Log for Stderr {
        fn enabled(&self, _: &log::Metadata) -> bool {
            true
        }

        fn log(&self, r: &log::Record) {
            if r.target().starts_with("dlp_") {
                eprintln!("{} {}", r.level(), r.args());
            }
        }

        fn flush(&self) {}
    }

    #[derive(Debug)]
    struct SoftKey(SigningKey, Vec<u8>);

    impl DeviceKey for SoftKey {
        fn spki_der(&self) -> &[u8] {
            &self.1
        }

        fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>> {
            let s: p256::ecdsa::Signature = self.0.sign_prehash(digest)?;
            Ok(s.to_der().as_bytes().to_vec())
        }
    }

    fn soft_key() -> SoftKey {
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).unwrap();
        let key = SigningKey::from_slice(&seed).unwrap();
        let spki = key.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
        SoftKey(key, spki)
    }

    fn machine() -> dlp_link::Machine {
        dlp_link::Machine { serial_number: "RUST-1".into(), info: pb::MachineInfo { hostname: "PC-RUST".into(), manufacturer: "Dell Inc.".into(), ..Default::default() }, os_version: "10.0".into(), agent_version: "0".into(), capabilities: vec!["etw_kernel".into()] }
    }

    async fn drained(r: &Recorder) {
        for _ in 0..600 {
            if r.spool().stats().unwrap().pending == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("còn {} event sau 60 giây", r.spool().stats().unwrap().pending);
    }

    /// Báo cho phía Go rồi chờ nó làm xong bước của mình.
    async fn step(name: &str) {
        println!("STEP {name}");
        // Đọc ở luồng khác để heartbeat vẫn chạy trong lúc chờ.
        let read = tokio::task::spawn_blocking(|| std::io::stdin().lock().lines().next().unwrap().unwrap());
        assert_eq!(read.await.unwrap().trim(), "OK");
    }

    #[tokio::test]
    #[ignore = "do TestRustAgent phía Go gọi"]
    async fn against_real_server() {
        log::set_logger(&Stderr).unwrap();
        log::set_max_level(log::LevelFilter::Info);
        let var = |n: &str| std::env::var(n).unwrap();
        let server = Server { addr: var("DLP_ADDR"), name: var("DLP_NAME"), ca_pins: vec!["ab".repeat(32), var("DLP_PIN")] };
        let key = soft_key();
        let token = var("DLP_TOKEN");

        let fake = Server { ca_pins: vec!["ab".repeat(32)], ..server.clone() };
        assert!(dlp_link::enroll(&fake, &token, &key, machine()).await.is_err(), "pin sai phải bị từ chối trước khi gửi token");
        let (identity, active) = dlp_link::enroll(&server, &token, &key, machine()).await.unwrap();
        assert!(active);

        let dir = tempfile::tempdir().unwrap();
        let policy = Arc::new(Policies::open(dir.path(), &identity.signing_keys).unwrap());
        let (auto, orders) = std::sync::mpsc::channel();
        let recorder = Recorder::new(Spool::open(&dir.path().join("s.db"), &[7; 32], &identity.device_id, Limits::default()).unwrap(), &policy.get(), auto).unwrap();
        let old = identity.certificate_chain[0].clone();
        let device_id = identity.device_id.clone();
        let identity = identity.shared();
        let body = Arc::new(crate::enforce::tests::Fake::default());
        let enforcer = Arc::new(Enforcer {
            store: dlp_core::lock::Store::new(dir.path()),
            machine: Some(Box::new(body.clone())),
            recorder: recorder.clone(),
            policy: policy.clone(),
            identity: identity.clone(),
            changed: Default::default(),
            busy: Default::default(),
        });
        let up = Arc::new(Uplink {
            data: dir.path().to_owned(),
            recorder: recorder.clone(),
            health: Arc::default(),
            activity: Arc::default(),
            server,
            key: Arc::new(key),
            identity,
            save_identity: Box::new(|_| Ok(())),
            routes: Routes::default(),
            policy,
            enforcer: enforcer.clone(),
            policy_changed: Default::default(),
            trust_changed: Default::default(),
            user_changed: Default::default(),
        });
        for t in [Stream::Security, Stream::Web] {
            tokio::spawn(up.clone().upload(t));
        }
        let title = |t: &str| pb::ForegroundApp { process_name: "Code.exe".into(), pid: 1, window_title: t.into(), ..Default::default() };
        up.activity.focus(title("truoc-khi-xem"));
        tokio::spawn(up.clone().heartbeat());
        recorder.event("agent.started", "AGENT", json!({"n": 0}));
        drained(&recorder).await;

        // Mất ACK: server đã có batch nhưng agent tưởng chưa gửi.
        let link = up.link().unwrap();
        recorder.event("git.push", "GIT", json!({"command_line": "git push https://dat:mat-khau-gia-01@github.com/a/b"}));
        let unsent = recorder.spool().batch(Stream::Security, 500, 1 << 20).unwrap();
        if let Some(b) = unsent {
            let _ = link.upload(&b).await;
        }
        drained(&recorder).await;
        assert_ne!(link.renew().await.unwrap()[0], old, "gia hạn phải ra chứng chỉ mới");
        assert!(link.policy(0, 0).await.is_ok());

        // Lúc ghi danh chưa có ai đăng nhập; người đầu tiên vào máy thì server phải biết ngay.
        let user = Arc::new(RwLock::new(String::new()));
        let reading = user.clone();
        tokio::spawn(up.clone().report_machine(move || pb::MachineInfo { logon_account: reading.read().unwrap().clone(), logon_name: "Nguyễn Văn An".into(), hardware: Some(pb::Hardware { ram_mb: 16384, ..Default::default() }), ..Default::default() }));
        step("no-user").await;
        *user.write().unwrap() = r"CTY\an".into();
        up.user_changed.notify_one();
        step("user").await;

        step("live").await;
        up.activity.focus(title("dang-xem"));
        step("live-off").await;

        step("stop-server").await;
        for i in 0..100 {
            let drafts = (0..50).map(|j| Draft::new("file.archive_created", "FILE", json!({"path": format!(r"D:\src\{i}-{j}.zip"), "command_line": format!("mysql --password=mat-khau-gia-{j:02}")}))).collect();
            assert_eq!(recorder.write(drafts).len(), 50);
        }
        recorder.write((0..20).map(|i| Draft::new("web.visit", "WEB_ACCESS", json!({"host": format!("trang{i}.vn")}))).collect());
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(recorder.spool().stats().unwrap().pending, 5020, "server chết thì phải giữ đủ trong spool");
        step("start-server").await;
        drained(&recorder).await;

        tokio::spawn(up.clone().commands());
        tokio::spawn(up.clone().policies());
        step("lock").await;
        assert_eq!(up.policy.get().version, 1);
        assert_eq!(*body.calls.lock().unwrap(), ["isolate SoftLocked", "cover", "release"]);
        std::thread::spawn(move || enforcer.watch(orders, &std::sync::atomic::AtomicBool::new(false)));
        recorder.event("git.push", "GIT", json!({"destination_allowed": false, "repo_class": "protected"}));
        drained(&recorder).await;
        step("auto-lock").await;
        assert_eq!(up.enforcer.record().state, dlp_core::lock::LockState::Unlocked);
        drained(&recorder).await;

        // Server đổi cả CA lẫn khóa ký rồi khởi động lại; agent tự nhận khóa mới và xin chứng chỉ của CA mới.
        tokio::spawn(up.clone().renew());
        let before = up.identity.read().unwrap().clone();
        step("rotate").await;
        let after = up.identity.read().unwrap().clone();
        assert_eq!((after.device_id.as_str(), &after.recovery_key), (device_id.as_str(), &before.recovery_key));
        assert!(after.trust_version > before.trust_version && after.ca_pins != before.ca_pins && !after.reissue_due());
        assert_ne!(after.certificate_chain[1], before.certificate_chain[1]);
        drained(&recorder).await;

        // Bản cài mới: đúng khóa phát hành thì tải và khớp hash; ký bằng khóa khác thì bỏ.
        let release_key = hex::decode(var("DLP_RELEASE_KEY")).unwrap();
        let link = up.link().unwrap();
        assert!(crate::update::offer(&link, &release_key).await.unwrap().is_none());
        step("release").await;
        let m = crate::update::offer(&link, &release_key).await.unwrap().unwrap();
        let msi = crate::update::download(&link, &m, dir.path()).await.unwrap();
        assert_eq!((m.version.as_str(), std::fs::metadata(&msi).unwrap().len()), ("99.0.0", 3 << 20 | 7));
        let command_key = after.signing_keys.values().next().unwrap();
        assert!(crate::update::offer(&link, command_key).await.unwrap_err().to_string().contains("chữ ký"));
        // Token gỡ do server thật ký phải qua được bước kiểm của agent.
        dlp_core::release::verify_uninstall(&std::fs::read_to_string(var("DLP_UNINSTALL_FILE")).unwrap(), &after.signing_keys, &device_id, time::OffsetDateTime::now_utc().unix_timestamp()).unwrap();

        // Chủ bật nút trên web thì máy gỡ được mà không cần token; tắt thì hết.
        let refused = |why: &str| assert!(update::may_uninstall(dir.path(), "").unwrap_err().to_string().contains(why));
        std::fs::write(dir.path().join("identity.bin"), dlp_platform::keystore::wrap_large(&serde_json::to_vec(&after).unwrap()).unwrap()).unwrap();
        refused("chưa cho phép");
        assert!(!update::leaving(dir.path()), "bị từ chối thì không được coi là đang gỡ");
        step("permit").await;
        update::may_uninstall(dir.path(), "").unwrap();
        assert!(update::leaving(dir.path()));
        step("forbid").await;
        refused("chưa cho phép");

        // Gỡ rồi cài lại: hồ sơ cũ còn trên máy. Server còn nhận thì giữ, máy đã nghỉ thì mã mới phải đưa được máy vào lại.
        let token = |f: &str| std::fs::read_to_string(var(f)).unwrap();
        let server = Server { ca_pins: after.ca_pins.iter().map(|p| p.to_uppercase()).collect(), ..up.server.clone() };
        assert!(rejoin(&server, after.clone(), "ma-khong-dung-toi", up.key.clone(), machine).await.is_none(), "máy đang chạy thì không được ghi danh lại");
        step("retire").await;
        let again = tokio::time::timeout(Duration::from_secs(30), rejoin(&server, after.clone(), &token("DLP_UNINSTALL_FILE"), up.key.clone(), machine)).await.unwrap().unwrap();
        assert_ne!(again.device_id, device_id);
        let link = Link::new(&server, &again, up.key.clone(), Routes::default()).unwrap();
        assert!(link.accepted(machine().info).await.unwrap());
        assert!(same_server(&server, &after) && !same_server(&Server { ca_pins: vec!["00".repeat(32)], ..server }, &after));
        println!("STEP done");
    }
}
