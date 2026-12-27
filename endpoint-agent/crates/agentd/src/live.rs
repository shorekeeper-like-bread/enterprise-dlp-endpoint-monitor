//! Ảnh chụp "đang làm gì" cho chế độ live. Chỉ nằm trong RAM; tiêu đề cửa sổ chỉ rời máy khi có người đang xem.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant, SystemTime},
};

use dlp_core::redact::redact;
use dlp_link::pb;
use dlp_platform::sys;
use tokio::sync::Notify;

/// Không chạm bàn phím, chuột lâu hơn thế thì coi là đang rảnh.
const IDLE_AFTER_S: u32 = 300;
const TOP: usize = 5;

#[derive(Default)]
struct State {
    foreground: Option<pb::ForegroundApp>,
    idle: Option<(u32, Instant)>,
    locked: bool,
}

#[derive(Default)]
pub struct Activity {
    state: Mutex<State>,
    /// Báo khi đổi cửa sổ, để chế độ live gửi ngay thay vì chờ nhịp sau.
    pub changed: Notify,
}

impl Activity {
    pub fn focus(&self, mut app: pb::ForegroundApp) {
        let mut s = self.state.lock().unwrap();
        app.window_title = redact(&app.window_title).into();
        let same_app = s.foreground.as_ref().filter(|f| f.pid == app.pid);
        app.focused_since = same_app.and_then(|f| f.focused_since).or_else(|| Some(SystemTime::now().into()));
        if s.foreground.as_ref() != Some(&app) {
            s.foreground = Some(app);
            self.changed.notify_one();
        }
    }

    pub fn idle(&self, seconds: u32) {
        self.state.lock().unwrap().idle = Some((seconds, Instant::now()));
    }

    pub fn session(&self, what: &str) {
        let mut s = self.state.lock().unwrap();
        match what {
            "lock" => s.locked = true,
            "unlock" | "logon" => s.locked = false,
            "logoff" => *s = State::default(),
            _ => return,
        }
        self.changed.notify_one();
    }

    /// Heartbeat thường: chỉ tên chương trình.
    pub fn brief(&self) -> pb::LiveActivity {
        let s = self.state.lock().unwrap();
        let foreground = s.foreground.as_ref().map(|f| pb::ForegroundApp { process_name: f.process_name.clone(), ..Default::default() });
        pb::LiveActivity { foreground, ..Default::default() }
    }

    pub fn full(&self, top_processes: Vec<pb::ProcessSample>) -> pb::LiveActivity {
        let s = self.state.lock().unwrap();
        // Trình trợ giúp trong phiên báo mỗi vài giây; im lâu hơn thì cộng thêm khoảng im đó.
        let idle_s = s.idle.map_or(0, |(n, at)| n + at.elapsed().as_secs() as u32);
        let state = match () {
            () if s.locked => "locked",
            () if s.foreground.is_none() => "none",
            () if idle_s >= IDLE_AFTER_S => "idle",
            () => "active",
        };
        pb::LiveActivity { session_state: state.into(), idle_s, foreground: s.foreground.clone(), top_processes, ..Default::default() }
    }
}

/// Đo CPU bằng hiệu giữa hai lần gọi.
#[derive(Default)]
pub struct Sampler {
    last: Option<(Instant, HashMap<u32, u64>)>,
}

impl Sampler {
    pub fn top(&mut self) -> Vec<pb::ProcessSample> {
        let (now, all) = (Instant::now(), sys::processes());
        let cores = std::thread::available_parallelism().map_or(1, usize::from) as f64;
        let mut rows = Vec::new();
        if let Some((then, old)) = &self.last {
            let span = now.duration_since(*then).max(Duration::from_millis(1)).as_secs_f64() * 1e7 * cores;
            for p in &all {
                let used = old.get(&p.pid).map_or(0, |o| p.cpu_100ns.saturating_sub(*o));
                let permille = (used as f64 / span * 1000.0).round().min(1000.0) as u32;
                if permille > 0 {
                    rows.push(pb::ProcessSample { process_name: p.name.clone(), pid: p.pid, cpu_permille: permille, rss_mb: (p.rss_bytes >> 20) as u32 });
                }
            }
        }
        self.last = Some((now, all.into_iter().map(|p| (p.pid, p.cpu_100ns)).collect()));
        rows.sort_by_key(|r| std::cmp::Reverse(r.cpu_permille));
        rows.truncate(TOP);
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(pid: u32, title: &str) -> pb::ForegroundApp {
        pb::ForegroundApp { process_name: "Code.exe".into(), pid, window_title: title.into(), ..Default::default() }
    }

    #[test]
    fn title_stays_home_until_live() {
        let a = Activity::default();
        a.focus(app(7, "main.rs - core-banking"));
        let brief = a.brief();
        assert_eq!(brief.foreground, Some(pb::ForegroundApp { process_name: "Code.exe".into(), ..Default::default() }));
        assert_eq!(brief.session_state, "", "server hiểu trạng thái rỗng là chưa vào live");
        a.focus(app(7, "export TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789"));
        let live = a.full(vec![]);
        assert_eq!(live.session_state, "active");
        assert!(!live.foreground.unwrap().window_title.contains("ghp_"), "tiêu đề phải qua bộ che");
        a.session("lock");
        assert_eq!(a.full(vec![]).session_state, "locked");
        a.session("unlock");
        a.idle(600);
        assert_eq!(a.full(vec![]).session_state, "idle");
    }

    #[test]
    fn sampler_sees_a_busy_process() {
        let mut s = Sampler::default();
        assert!(s.top().is_empty());
        let end = Instant::now() + Duration::from_millis(400);
        while Instant::now() < end {
            std::hint::spin_loop();
        }
        let me = sys::processes().into_iter().find(|p| p.pid == std::process::id()).expect("phải thấy chính mình");
        assert!(me.cpu_100ns > 0 && me.rss_bytes > 0);
        let top = s.top();
        assert!(!top.is_empty() && top.len() <= TOP);
    }
}
