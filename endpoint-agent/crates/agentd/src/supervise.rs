//! Giữ `dlp-session` sống trong mỗi phiên đăng nhập và canh service `dlp-guard`.

use std::{
    collections::HashMap,
    path::Path,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    time::{Duration, Instant},
};

use dlp_platform::{
    protect,
    sys::{self, Child},
    watchdog::{self, Backoff, Health as Service, Pulse, Watch},
};
use serde_json::json;

use crate::{GUARD, health::Health, record::Recorder};

struct Helper {
    child: Option<Child>,
    backoff: Backoff,
    user: String,
}

pub fn run(recorder: &Recorder, health: &Health, install: &Path, stop: &AtomicBool) {
    for s in [crate::SERVICE, GUARD] {
        if let Err(e) = watchdog::set_recovery(s) {
            log::warn!("đặt chế độ tự chạy lại cho {s}: {e:#}");
        }
        if let Err(e) = protect::service(s) {
            log::warn!("đặt quyền cho service {s}: {e:#}");
        }
    }
    let exe = install.join("dlp-session.exe");
    let mut helpers: HashMap<u32, Helper> = HashMap::new();
    let (mut guard_backoff, mut guard_was, mut looping) = (Backoff::default(), Service::Running, false);
    let (mut pulse, mut watch) = (Pulse::new(crate::SERVICE), Watch::default());
    while !stop.load(Relaxed) {
        // Có nhịp nghĩa là còn mở được spool: mọi luồng đều phải qua khóa đó, nên nó kẹt là agent coi như chết.
        drop(recorder.spool());
        pulse.beat();
        let now = Instant::now();
        let sessions = sys::sessions();
        helpers.retain(|id, _| sessions.iter().any(|s| s.id == *id));
        for s in &sessions {
            let h = helpers.entry(s.id).or_insert_with(|| Helper { child: None, backoff: Backoff::default(), user: s.user.clone() });
            if h.child.as_ref().is_some_and(Child::running) || !h.backoff.allow(now) {
                continue;
            }
            // Đăng xuất cũng làm helper chết; phiên còn đây mà helper mất mới là bị kill.
            if h.child.take().is_some() {
                recorder.event("agent.tamper", "AGENT", json!({"what": "session_helper_terminated", "os_user": h.user}));
            }
            match sys::spawn_in_session(s.id, &exe, "", 0) {
                Ok(c) => h.child = Some(c),
                Err(e) => log::warn!("dlp-session ở phiên {}: {e:#}", s.id),
            }
        }
        let missing = helpers.values().any(|h| h.child.is_none());
        *health.session_helper.lock().unwrap() = if missing { "restarting" } else { "ok" };

        let guard = watchdog::check(GUARD);
        *health.guard.lock().unwrap() = guard.as_str();
        if guard != Service::Running && guard != guard_was {
            recorder.event("agent.tamper", "AGENT", json!({"what": format!("guard_{}", guard.as_str())}));
        }
        guard_was = guard;
        if guard == Service::Running && watch.hung(GUARD) {
            recorder.event("agent.tamper", "AGENT", json!({"what": "guard_hung"}));
            watchdog::kill(GUARD);
        }
        if guard == Service::Crashed {
            if guard_backoff.allow(now) {
                let _ = watchdog::start(GUARD);
            } else if !std::mem::replace(&mut looping, true) {
                recorder.event("agent.tamper", "AGENT", json!({"what": "guard_restart_loop"}));
            }
        } else {
            looping = false;
        }
        // Vòng đầy đủ mỗi giây, nhưng helper chết thì dựng lại ngay.
        for _ in 0..5 {
            std::thread::sleep(Duration::from_millis(200));
            if helpers.values().any(|h| h.child.as_ref().is_some_and(|c| !c.running())) {
                break;
            }
        }
    }
    for h in helpers.values() {
        if let Some(c) = &h.child {
            c.kill();
        }
    }
}
