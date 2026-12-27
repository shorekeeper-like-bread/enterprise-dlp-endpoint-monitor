//! Lắp các bộ phận lại với nhau và giữ chúng sống tới khi được yêu cầu dừng.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed},
        mpsc::{self, Receiver, RecvTimeoutError},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use dlp_core::{
    chain::Stream,
    release::VERSION,
    spool::{Limits, OTHER_DEVICE, Spool},
};
use dlp_link::{Identity, Machine, Routes, Server};
use dlp_platform::{
    etw::{Session, Sink},
    keystore::{self, DeviceKey},
    lockdown::{self, CONFIG_KEY, Screens},
    pipe, sys, usb,
};
use serde_json::json;

use crate::{
    CAPABILITIES, Signal,
    enforce::{Enforcer, Machine as Body, Windows},
    engine::{self, Engine},
    health::Health,
    live::Activity,
    inspector::{Inspector, Job},
    policy::Policies,
    record::Recorder,
    reports::Reports,
    supervise, sysmon, update,
    uplink::{self, Uplink},
};

const DEVICE_KEY: &str = "DLP-Agent-Device";
const SPOOL_KEY: &str = "DLP-Agent-Spool";
const LAST_WORDS: Duration = Duration::from_secs(5);

fn load_config() -> Result<(Server, Option<String>)> {
    let get = |name| sys::read_config(CONFIG_KEY, name);
    let need = |name| get(name).with_context(|| format!(r"thiếu HKLM\{CONFIG_KEY}\{name}"));
    let ca_pins = need("ca_pins")?.split([',', ';']).map(|p| p.trim().to_owned()).filter(|p| !p.is_empty()).collect();
    Ok((Server { addr: need("server_addr")?, name: need("server_name")?, ca_pins }, get("enroll_token")))
}

struct Paths {
    data: PathBuf,
    install: PathBuf,
}

/// Ghi ra file tạm rồi đổi tên, để mất điện không để lại file cụt.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::File::options().write(true).open(&tmp)?.sync_all()?;
    Ok(fs::rename(&tmp, path)?)
}

struct FileLog(std::sync::Mutex<fs::File>);

impl log::Log for FileLog {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= log::Level::Info
    }

    fn log(&self, r: &log::Record) {
        use std::io::Write;
        if self.enabled(r.metadata()) && r.target().starts_with("dlp_") {
            // Log gỡ lỗi cũng phải qua bộ che: thông báo lỗi có thể trích dòng lệnh hay URL.
            let line = format!("{} {} {}", time::OffsetDateTime::now_utc(), r.level(), r.args());
            let _ = writeln!(self.0.lock().unwrap(), "{}", dlp_core::redact::redact(&line));
        }
    }

    fn flush(&self) {}
}

fn start_log(dir: &Path) {
    let path = dir.join("agentd.log");
    if fs::metadata(&path).is_ok_and(|m| m.len() > 5 << 20) {
        let _ = fs::rename(&path, dir.join("agentd.old.log"));
    }
    if let Ok(f) = fs::File::options().create(true).append(true).open(path)
        && log::set_boxed_logger(Box::new(FileLog(f.into()))).is_ok()
    {
        log::set_max_level(log::LevelFilter::Info);
    }
}

fn machine() -> Machine {
    Machine {
        serial_number: sys::serial_number(),
        info: sys::machine_info(),
        os_version: sys::os_version(),
        agent_version: VERSION.into(),
        capabilities: CAPABILITIES.iter().map(|c| c.to_string()).collect(),
    }
}

fn save_identity(data: &Path, id: &Identity) -> Result<()> {
    write_atomic(&data.join("identity.bin"), &keystore::wrap_large(&serde_json::to_vec(id)?)?)
}

async fn identity(paths: &Paths, server: &Server, token: Option<&str>, key: &DeviceKey) -> Result<Identity> {
    if let Ok(b) = fs::read(paths.data.join("identity.bin")) {
        return serde_json::from_slice(&keystore::unwrap_large(&b)?).context("hồ sơ ghi danh hỏng");
    }
    let id = uplink::join(server, token.unwrap_or_default(), key, machine).await;
    save_identity(&paths.data, &id)?;
    sys::delete_config(CONFIG_KEY, "enroll_token");
    Ok(id)
}

/// Còn mã ghi danh trong cấu hình nghĩa là vừa cài lại. Ghi danh lại được thì chạy lại từ đầu với hồ sơ mới.
async fn rejoin(up: Arc<Uplink>, token: String, restart: mpsc::Sender<Signal>) {
    let old = up.identity.read().unwrap().clone();
    if let Some(id) = uplink::rejoin(&up.server, old, &token, up.key.clone(), machine).await {
        if let Err(e) = save_identity(&up.data, &id) {
            return log::error!("lưu hồ sơ ghi danh mới: {e:#}");
        }
        log::info!("hồ sơ cũ không còn dùng được, đã ghi danh lại");
        let _ = restart.send(Signal::Restart);
    }
    sys::delete_config(CONFIG_KEY, "enroll_token");
}

/// Trả thêm `true` nếu phải bỏ spool cũ vì không mở được khóa. Spool của lần ghi danh trước cũng để riêng ra, nhưng
/// đó không phải dấu hiệu bị phá.
fn open_spool(dir: &Path, device_id: &str) -> Result<(Spool, bool)> {
    let (db, key_file) = (dir.join("spool.db"), dir.join("spool.key"));
    let open = |key: Vec<u8>| -> Result<Spool> { Spool::open(&db, &key.as_slice().try_into().context("khóa spool sai độ dài")?, device_id, Limits::default()) };
    let mut broken = false;
    if key_file.exists() {
        match fs::read(&key_file).map_err(Into::into).and_then(|b| keystore::unwrap(SPOOL_KEY, &b)).and_then(open) {
            Ok(s) => return Ok((s, false)),
            Err(e) => {
                log::error!("không mở được spool cũ: {e:#}");
                broken = e.to_string() != OTHER_DEVICE;
            }
        }
        // Giữ lại để điều tra thay vì xóa.
        let suffix = time::OffsetDateTime::now_utc().unix_timestamp();
        for f in ["spool.db", "spool.db-wal", "spool.db-shm", "spool.key"] {
            let _ = fs::rename(dir.join(f), dir.join(format!("{f}.hong-{suffix}")));
        }
    }
    let mut key = vec![0; 32];
    getrandom::fill(&mut key).map_err(|e| anyhow::anyhow!("sinh khóa: {e}"))?;
    write_atomic(&key_file, &keystore::wrap(SPOOL_KEY, &key)?)?;
    Ok((open(key)?, broken))
}

pub fn run(restart: mpsc::Sender<Signal>, signals: Receiver<Signal>) -> Result<()> {
    let paths = Paths { data: PathBuf::from(lockdown::DATA), install: std::env::current_exe()?.parent().context("thư mục cài đặt")?.to_owned() };
    start_log(&paths.data);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let (server, token) = load_config()?;
    let key = DeviceKey::open_or_create(DEVICE_KEY)?;

    // Chờ ghi danh nhưng vẫn dừng được service.
    let identity = {
        let work = identity(&paths, &server, token.as_deref(), &key);
        let stopped = async {
            loop {
                match signals.try_recv() {
                    Ok(Signal::Stop) | Err(mpsc::TryRecvError::Disconnected) => return,
                    _ => tokio::time::sleep(Duration::from_millis(500)).await,
                }
            }
        };
        rt.block_on(async {
            tokio::select! { id = work => id.map(Some), () = stopped => Ok(None) }
        })?
    };
    let Some(identity) = identity else { return Ok(()) };
    // Vừa ghi danh xong thì mã đã bị xóa khỏi cấu hình.
    let token = token.filter(|_| sys::read_config(CONFIG_KEY, "enroll_token").is_some());

    let (mut spool, replaced) = open_spool(&paths.data, &identity.device_id)?;
    let boot = sys::boot_id().to_string();
    // Còn dấu "đang chạy" của cùng lần khởi động: tiến trình trước bị kill hoặc crash.
    let killed = spool.get("running")?.is_some_and(|b| b == json!(boot));
    spool.put("running", &json!(boot))?;
    let policy = Arc::new(Policies::open(&paths.data, &identity.signing_keys)?);
    let identity = identity.shared();
    let (auto_send, auto_orders) = mpsc::channel();
    let recorder = Recorder::new(spool, &policy.get(), auto_send)?;
    let user_is_admin = sys::sessions().first().map(|s| s.user.clone());
    recorder.event("agent.started", "AGENT", json!({"version": VERSION, "key_in_tpm": key.in_tpm, "logged_on_user": user_is_admin}));
    if killed {
        recorder.event("agent.tamper", "AGENT", json!({"what": "agentd_terminated"}));
    }
    if replaced {
        recorder.event("agent.tamper", "AGENT", json!({"what": "spool_unreadable"}));
    }

    let health = Arc::new(Health::default());
    let activity = Arc::new(Activity::default());
    let stop = Arc::new(AtomicBool::new(false));

    // Dựng lại trạng thái khóa trước mọi thứ khác: máy bị khóa rồi khởi động lại thì không được có khoảng hở.
    let routes = Routes::new(recorder.spool().get("routes")?.and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default());
    let live = lockdown::live();
    let body = Windows { install: paths.install.clone(), policy: policy.clone(), routes: routes.clone(), screens: Screens::new(&paths.install).into() };
    let enforcer = Arc::new(Enforcer {
        store: dlp_core::lock::Store::new(&paths.data),
        machine: live.then(|| Box::new(body) as Box<dyn Body>),
        recorder: recorder.clone(),
        policy: policy.clone(),
        identity: identity.clone(),
        changed: Default::default(),
        busy: Default::default(),
    });
    recorder.event("agent.enforcement", "AGENT", json!({"mode": if live { "live" } else { "dry_run" }}));
    enforcer.restore();
    if live {
        let install = paths.install.clone();
        std::thread::spawn(move || {
            if let Err(e) = lockdown::warm_up(&install) {
                log::warn!("chạy mồi: {e:#}");
            }
        });
    }
    let external = Arc::new(AtomicU32::new(0));
    let (jobs, job_queue) = mpsc::channel::<Job>();
    let report_jobs = jobs.clone();
    let (dns_send, dns) = tokio::sync::mpsc::channel(1024);
    let (pipe_send, pipe_reports) = tokio::sync::mpsc::channel(1024);
    let (stop_send, stop_watch) = tokio::sync::watch::channel(false);
    let mut threads = Vec::new();
    let mut spawn = |name: &str, f: Box<dyn FnOnce() + Send>| -> Result<()> {
        threads.push(std::thread::Builder::new().name(name.into()).stack_size(1 << 20).spawn(f)?);
        Ok(())
    };

    let inspector = Inspector::new(policy.clone(), recorder.clone(), dns_send, external.clone());
    spawn("inspector", Box::new(move || inspector.run(job_queue)))?;
    {
        let (r, h, p, s) = (recorder.clone(), health.clone(), policy.clone(), stop.clone());
        spawn("engine", Box::new(move || trace(&r, &h, p, jobs, &s)))?;
        let (r, p, s) = (recorder.clone(), policy.clone(), stop.clone());
        spawn("usb", Box::new(move || watch_usb(&r, &p, &external, &s)))?;
        let (r, s) = (recorder.clone(), stop.clone());
        spawn(
            "sysmon",
            Box::new(move || {
                if let Err(e) = sysmon::Monitor::new(r).run(s) {
                    log::error!("sysmon: {e:#}");
                }
            }),
        )?;
        let (e, s) = (enforcer.clone(), stop.clone());
        spawn("enforce", Box::new(move || e.watch(auto_orders, &s)))?;
        let (r, s, routes) = (recorder.clone(), stop.clone(), routes.clone());
        spawn("network", Box::new(move || watch_network(&r, &routes, &s)))?;
        let (r, h, s, dir) = (recorder.clone(), health.clone(), stop.clone(), paths.install.clone());
        spawn("supervise", Box::new(move || supervise::run(&r, &h, &dir, &s)))?;
    }

    let (data, home) = (paths.data.clone(), paths.data.clone());
    let uplink = Arc::new(Uplink {
        data: paths.data.clone(),
        recorder: recorder.clone(),
        health: health.clone(),
        activity: activity.clone(),
        server,
        key: Arc::new(key),
        identity,
        save_identity: Box::new(move |id| save_identity(&data, id)),
        routes,
        policy: policy.clone(),
        enforcer,
        policy_changed: Default::default(),
        trust_changed: Default::default(),
        user_changed: Default::default(),
    });
    let reports = Reports::new(policy, recorder.clone(), health.clone(), activity.clone(), report_jobs);
    let link = uplink.clone();
    let network = std::thread::Builder::new().name("network".into()).spawn(move || {
        // Lệnh khóa tới bằng luồng này; nó gần như chỉ chờ mạng nên không giành CPU của ai.
        let _urgent = sys::Raised::urgent();
        rt.block_on(async {
            tokio::spawn(uplink.clone().upload(Stream::Security));
            tokio::spawn(uplink.clone().upload(Stream::Web));
            tokio::spawn(uplink.clone().heartbeat());
            tokio::spawn(uplink.clone().commands());
            tokio::spawn(uplink.clone().policies());
            tokio::spawn(uplink.clone().renew());
            tokio::spawn(uplink.clone().report_machine(sys::machine_info));
            tokio::spawn(update::run(uplink.clone(), paths.install.clone()));
            if let Some(token) = token {
                tokio::spawn(rejoin(uplink.clone(), token, restart));
            }
            tokio::spawn(uplink::housekeeping(uplink.recorder.clone()));
            let watched = uplink.recorder.clone();
            tokio::spawn(pipe::serve(paths.install, pipe_send, move |e| {
                log::error!("named pipe: {e:#}");
                watched.event("agent.tamper", "AGENT", json!({"what": "pipe_unavailable", "error": format!("{e:#}")}));
            }));
            reports.run(pipe_reports, dns, stop_watch).await;
        });
    })?;

    let mut again = false;
    while let Ok(s) = signals.recv() {
        match s {
            Signal::Stop => break,
            Signal::Restart => {
                again = true;
                break;
            }
            Signal::Session { id, what } => {
                activity.session(what);
                link.user_changed.notify_one();
                recorder.event(&format!("session.{what}"), "SYSTEM_CHANGE", json!({"session_id": id, "os_user": sys::session_user(id)}));
            }
        }
    }
    if update::leaving(&home) {
        // Sau lần dừng này không còn dịp nào gửi nữa, nên báo xong mới dừng. Mất mạng thì thôi, không giữ việc gỡ lại.
        recorder.event("agent.uninstalled", "AGENT", json!({"version": VERSION}));
        let until = Instant::now() + LAST_WORDS;
        while recorder.spool().stats().is_ok_and(|s| s.pending > 0) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    stop.store(true, Relaxed);
    let _ = stop_send.send(true);
    let _ = network.join();
    drop(health.etw.lock().unwrap().take());
    for t in threads {
        let _ = t.join();
    }
    recorder.event("agent.stopped", "AGENT", json!({"reason": "requested"}));
    recorder.spool().put("running", &json!(null))?;
    anyhow::ensure!(!again, "chạy lại với hồ sơ ghi danh mới");
    Ok(())
}

/// Đọc ETW trên một luồng. Phiên bị ai đó đóng (`logman stop`) thì mở lại.
fn trace(recorder: &Recorder, health: &Health, policy: Arc<Policies>, jobs: mpsc::Sender<Job>, stop: &AtomicBool) {
    let _priority = sys::Raised::above_normal();
    let mut engine = Engine::new(policy, jobs);
    let (mut tick, mut drives) = (Instant::now(), usb::letters());
    while !stop.load(Relaxed) {
        let (send, events) = mpsc::sync_channel(65_536);
        let sink = Arc::new(Sink { send, want_file: engine::want_file, dropped: AtomicU64::new(0) });
        let sessions = Session::system(sink.clone()).and_then(|a| Ok(vec![a, Session::providers(sink.clone())?]));
        match sessions {
            Ok(s) => *health.etw.lock().unwrap() = Some((sink, s)),
            Err(e) => {
                recorder.event("agent.source_unavailable", "AGENT", json!({"channel": "etw", "error": format!("{e:#}")}));
                for _ in 0..60 {
                    if stop.load(Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                continue;
            }
        }
        loop {
            match events.recv_timeout(Duration::from_secs(1)) {
                Ok(e) => {
                    recorder.write(engine.on_event(e));
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            if stop.load(Relaxed) {
                return;
            }
            if tick.elapsed() > Duration::from_secs(5) {
                tick = Instant::now();
                engine.tick();
                let now = usb::letters();
                if now != drives {
                    drives = now;
                    engine.reload_drives();
                }
                let alive = health.etw.lock().unwrap().as_ref().is_some_and(|(_, s)| s.iter().all(Session::running));
                if !alive {
                    break;
                }
            }
        }
        // Luồng chính tự đóng phiên khi agent dừng; đó không phải can thiệp.
        if stop.load(Relaxed) {
            return;
        }
        health.etw_restarts_lost.fetch_add(health.etw_lost(), Relaxed);
        drop(health.etw.lock().unwrap().take());
        recorder.event("agent.tamper", "AGENT", json!({"what": "etw_session_stopped"}));
    }
}

/// Theo dõi máy còn mạng không, và nhớ địa chỉ server qua các lần khởi động.
fn watch_network(recorder: &Recorder, routes: &Routes, stop: &AtomicBool) {
    let mut saved = Vec::new();
    while !stop.load(Relaxed) {
        recorder.network(sys::online());
        let known = routes.known();
        if known != saved && recorder.spool().put("routes", &json!(known)).is_ok() {
            saved = known;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn watch_usb(recorder: &Recorder, policy: &Policies, external: &AtomicU32, stop: &AtomicBool) {
    let mut known = std::collections::HashMap::new();
    let mut seen = 0;
    while !stop.load(Relaxed) {
        let now = usb::letters();
        if now != seen {
            let changed = now ^ seen;
            seen = now;
            for letter in ('A'..='Z').filter(|l| changed & 1 << (*l as u8 - b'A') != 0) {
                if let Some(d) = usb::external(letter) {
                    external.fetch_or(1 << (letter as u8 - b'A'), Relaxed);
                    recorder.event(
                        "usb.connected",
                        "USB",
                        json!({"volume": d.volume, "label": d.label, "vendor_id": d.vendor_id, "product_id": d.product_id, "serial": d.serial, "product": d.product, "bus": d.bus, "size_bytes": d.size_bytes,
                               "device_allowed": policy.get().usb_allow_serials.contains(&d.serial), "os_user": sys::sessions().into_iter().find(|s| s.active).map(|s| s.user)}),
                    );
                    known.insert(letter, d);
                } else if let Some(d) = known.remove(&letter) {
                    // Giữ cờ ổ ngoài thêm một lúc để file vừa ghi trước khi rút vẫn được tính là USB.
                    std::thread::sleep(Duration::from_secs(5));
                    external.fetch_and(!(1 << (letter as u8 - b'A')), Relaxed);
                    recorder.event("usb.disconnected", "USB", json!({"volume": d.volume, "vendor_id": d.vendor_id, "product_id": d.product_id, "serial": d.serial}));
                }
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}
