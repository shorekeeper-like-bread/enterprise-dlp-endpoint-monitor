//! Tình trạng các bộ phận, gửi kèm heartbeat.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use dlp_link::pb;
use dlp_platform::etw::{Session, Sink};

/// Extension báo mỗi phút; im lâu hơn thế thì coi như trình duyệt đó không có extension.
const EXTENSION_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Default)]
pub struct Health {
    pub guard: Mutex<&'static str>,
    pub session_helper: Mutex<&'static str>,
    pub etw: Mutex<Option<(Arc<Sink>, Vec<Session>)>>,
    pub etw_restarts_lost: AtomicU64,
    extensions: Mutex<HashMap<String, Instant>>,
}

impl Health {
    pub fn extension_seen(&self, browser: &str) {
        self.extensions.lock().unwrap().insert(browser.to_owned(), Instant::now());
    }

    pub fn has_extension(&self, browser: &str) -> bool {
        self.extensions.lock().unwrap().get(browser).is_some_and(|t| t.elapsed() < EXTENSION_TIMEOUT)
    }

    pub fn etw_lost(&self) -> u64 {
        let live = self.etw.lock().unwrap().as_ref().map_or(0, |(sink, s)| sink.dropped.load(Relaxed) + s.iter().map(Session::lost).sum::<u64>());
        self.etw_restarts_lost.load(Relaxed) + live
    }

    pub fn report(&self) -> pb::AgentHealth {
        let extensions: BTreeMap<_, _> = self.extensions.lock().unwrap().iter().map(|(b, t)| (b.clone(), if t.elapsed() < EXTENSION_TIMEOUT { "connected" } else { "lost" }.to_owned())).collect();
        pb::AgentHealth {
            guard: self.guard.lock().unwrap().to_string(),
            session_helper: self.session_helper.lock().unwrap().to_string(),
            etw_events_lost: self.etw_lost(),
            browser_ext: extensions.into_iter().collect(),
            uninstall_allowed: false, // uplink điền
        }
    }
}
