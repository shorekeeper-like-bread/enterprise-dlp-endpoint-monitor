//! Tin từ `dlp-session`, extension và DNS: thành event bảo mật hoặc dòng nhật ký web.

use std::{collections::HashMap, sync::Arc, time::Duration};

use dlp_core::{
    ipc::{Report, TextClass},
    spool::Draft,
    web::{self, Aggregator, Visit},
};
use dlp_link::pb;
use dlp_platform::{pipe::Peer, sys};
use serde_json::{Value, json};
use tokio::sync::mpsc::Receiver;

use crate::{
    health::Health,
    live::Activity,
    inspector::Job,
    policy::{App, Policies},
    record::Recorder,
};

const DNS: &str = "dns";
const EXTENSION: &str = "browser_ext";

pub struct Reports {
    policy: Arc<Policies>,
    recorder: Arc<Recorder>,
    health: Arc<Health>,
    activity: Arc<Activity>,
    jobs: std::sync::mpsc::Sender<Job>,
    web: Aggregator,
    publishers: HashMap<String, Option<String>>,
    /// Cửa sổ đang focus theo phiên, để không ghi lại khi chỉ đổi tiêu đề.
    foreground: HashMap<u32, String>,
}

/// Tên file viết thường không đuôi → tên trình duyệt dùng trong log.
fn browser_name(program: &str) -> String {
    program.replace("msedge", "edge")
}

impl Reports {
    pub fn new(policy: Arc<Policies>, recorder: Arc<Recorder>, health: Arc<Health>, activity: Arc<Activity>, jobs: std::sync::mpsc::Sender<Job>) -> Reports {
        Reports { policy, recorder, health, activity, jobs, web: Aggregator::default(), publishers: HashMap::new(), foreground: HashMap::new() }
    }

    pub async fn run(mut self, mut pipe: Receiver<(Peer, Report)>, mut dns: Receiver<(bool, Report)>, mut stop: tokio::sync::watch::Receiver<bool>) {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        loop {
            tokio::select! {
                Some((peer, r)) = pipe.recv() => self.accept(&peer, r),
                Some((_, r)) = dns.recv() => self.dns(r),
                _ = tick.tick() => self.flush(sys::uptime_ms()),
                _ = stop.changed() => break,
            }
        }
        self.flush(u64::MAX);
    }

    fn flush(&mut self, now: u64) {
        // Một dòng gom tới 5 phút nên giờ của event là lúc chốt dòng; `first_at` mới là lúc mở trang.
        let (clock, uptime) = (time::OffsetDateTime::now_utc(), sys::uptime_ms());
        let rows = self.web.take_ready(now).into_iter().map(|(first, mut d)| {
            let at = clock - Duration::from_millis(uptime.saturating_sub(first));
            d["first_at"] = json!(at.format(&time::format_description::well_known::Rfc3339).unwrap_or_default());
            Draft::new("web.visit", "WEB_ACCESS", d)
        });
        self.recorder.write(rows.collect());
    }

    fn dns(&mut self, r: Report) {
        let Report::Visit { browser, url, .. } = r else { return };
        let browser = browser_name(&browser);
        if !self.health.has_extension(&browser) {
            self.web.add(Visit { source: DNS, browser, url, title: String::new(), active_s: 0 }, &self.policy.get().web, sys::uptime_ms());
        }
    }

    /// Trang đích không query, kèm loại trang và whitelist. Trang nhạy cảm chỉ còn loại trang.
    fn site(&self, url: &str) -> Value {
        let Some((host, path)) = web::strip(url) else { return json!({"site_category": "unknown"}) };
        let policy = self.policy.get();
        let (category, level) = policy.web.lookup(&host);
        let allowed = policy.transfer_hosts_allow.iter().chain(&policy.git_remotes_allow).any(|a| {
            let (h, p) = a.split_once('/').unwrap_or((a, ""));
            host == h.to_lowercase() && path.trim_start_matches('/').to_lowercase().starts_with(&p.to_lowercase())
        });
        match level {
            web::DetailLevel::CategoryOnly => json!({"site_category": category, "destination_allowed": allowed}),
            web::DetailLevel::HostOnly => json!({"site_category": category, "destination_host": host, "destination_allowed": allowed}),
            web::DetailLevel::FullPath => json!({"site_category": category, "destination_host": host, "destination_path": path, "destination_allowed": allowed}),
        }
    }

    fn publisher(&mut self, pid: u32) -> Option<String> {
        let path = sys::image_path(pid)?;
        self.publishers.entry(path).or_insert_with_key(|p| sys::publisher(p)).clone()
    }

    fn accept(&mut self, peer: &Peer, r: Report) {
        let user = || sys::process_owner(peer.pid).map(|o| o.name);
        // Mỗi loại tin chỉ được đến từ đúng chương trình của nó.
        let from_session = matches!(r, Report::Foreground { .. } | Report::Idle { .. } | Report::Copied { .. });
        if peer.program != if from_session { "dlp-session.exe" } else { "dlp-browser-host.exe" } {
            return;
        }
        match r {
            Report::Hello { browser, .. } => self.health.extension_seen(&browser),
            Report::Visit { browser, url, title, active_s } => {
                self.health.extension_seen(&browser);
                self.web.add(Visit { source: EXTENSION, browser, url, title, active_s: active_s.into() }, &self.policy.get().web, sys::uptime_ms());
            }
            Report::Upload { browser, url, how, files } => {
                let mut d = self.site(&url);
                let source = files.iter().filter(|f| dlp_core::files::is_source(&f.name)).count();
                let secret = files.iter().filter(|f| dlp_core::files::is_secret(&f.name)).count();
                let total: u64 = files.iter().map(|f| f.size).sum();
                let listed: Vec<_> = files.iter().take(50).map(|f| json!({"name": f.name, "size_bytes": f.size})).collect();
                merge(&mut d, json!({"source": EXTENSION, "browser": browser, "method": how, "file_count": files.len(), "source_file_count": source, "secret_file_count": secret, "size_bytes": total, "files": listed, "blocked": false, "os_user": user()}));
                // Inspector tra xem file lấy từ kho nào rồi mới ghi event.
                let _ = self.jobs.send(Job::Upload { files: files.into_iter().take(200).map(|f| (f.name, f.size)).collect(), details: d });
            }
            Report::Pasted { browser, url, class, lines } => {
                let mut d = self.site(&url);
                merge(&mut d, json!({"source": EXTENSION, "browser": browser, "content_class": class, "line_count": lines, "os_user": user()}));
                self.recorder.event("clipboard.pasted_to_web", "CLIPBOARD", d);
            }
            Report::Copied { class, lines, program } => {
                if class != TextClass::Other {
                    self.recorder.event("clipboard.copied", "CLIPBOARD", json!({"source": "session", "content_class": class, "line_count": lines, "process_name": program, "os_user": user()}));
                }
            }
            Report::Foreground { program, pid, title } => self.focused(peer.pid, program, pid, title, user()),
            Report::Idle { seconds } => self.activity.idle(seconds),
        }
    }

    fn focused(&mut self, session: u32, program: String, pid: u32, title: String, user: Option<String>) {
        let policy = self.policy.get();
        let browser = matches!(policy.app(&program), Some(App::ManagedBrowser | App::OtherBrowser));
        let private = policy.is_private_app(&program);
        let title = match (browser, private) {
            (true, _) => None,
            (_, true) => Some("[đã ẩn]".to_owned()),
            _ => Some(title.chars().take(300).collect()),
        };
        let publisher = self.publisher(pid);
        self.activity.focus(pb::ForegroundApp {
            process_name: program.clone(),
            pid,
            publisher: publisher.clone().unwrap_or_default(),
            window_title: title.clone().unwrap_or_default(),
            title_redacted: browser || private,
            ..Default::default()
        });
        // Log chỉ ghi khi đổi chương trình; tiêu đề đổi thì chỉ chế độ live cần.
        if self.foreground.insert(session, program.clone()).as_ref() == Some(&program) {
            return;
        }
        self.recorder.event("process.foreground", "PROCESS", json!({"source": "session", "process_name": program, "pid": pid, "publisher": publisher, "window_title": title, "title_redacted": browser || private, "os_user": user}));
    }
}

fn merge(into: &mut Value, from: Value) {
    if let (Some(a), Value::Object(b)) = (into.as_object_mut(), from) {
        a.extend(b);
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use dlp_core::{
        chain::Stream,
        ipc::PickedFile,
        spool::{Limits, Spool},
    };

    use super::*;
    use crate::policy::Policy;

    fn rig() -> (tempfile::TempDir, Reports) {
        rig_with_jobs(std::sync::mpsc::channel().0)
    }

    fn rig_with_jobs(jobs: std::sync::mpsc::Sender<Job>) -> (tempfile::TempDir, Reports) {
        let dir = tempfile::tempdir().unwrap();
        let spool = Spool::open(&dir.path().join("s.db"), &[1; 32], "may", Limits::default()).unwrap();
        (dir, Reports::new(Policies::fixed(Policy::load(Path::new("khong-co")).unwrap()), Recorder::quiet(spool), Arc::default(), Arc::default(), jobs))
    }

    fn details(r: &Reports, s: Stream) -> Vec<Value> {
        let b = r.recorder.spool().batch(s, 999, usize::MAX).unwrap();
        b.map(|b| b.entries.iter().map(|e| serde_json::from_slice::<Value>(e.payload.as_ref().unwrap()).unwrap()["details"].clone()).collect()).unwrap_or_default()
    }

    fn host() -> Peer {
        Peer { pid: std::process::id(), program: "dlp-browser-host.exe".into() }
    }

    fn visit(url: &str) -> Report {
        Report::Visit { browser: "chrome".into(), url: url.into(), title: "t".into(), active_s: 0 }
    }

    #[test]
    fn twenty_pages_give_twenty_visits_without_queries() {
        let (_d, mut r) = rig();
        for i in 0..20 {
            r.accept(&host(), visit(&format!("https://trang{i}.example.com/a?token=bi-mat-{i}#x")));
        }
        r.accept(&host(), visit("https://www.vietcombank.com.vn/tai-khoan/123"));
        r.dns(Report::Visit { browser: "firefox".into(), url: "https://example.org/".into(), title: String::new(), active_s: 0 });
        r.dns(Report::Visit { browser: "chrome".into(), url: "https://example.org/".into(), title: String::new(), active_s: 0 });
        r.flush(u64::MAX);
        let rows = details(&r, Stream::Web);
        assert!(rows.iter().all(|d| d["first_at"].as_str().is_some_and(|t| t.ends_with('Z'))));
        assert_eq!(rows.len(), 22, "Chrome đã có extension nên bỏ DNS của nó");
        let all = serde_json::to_string(&rows).unwrap();
        assert!(!all.contains("bi-mat") && !all.contains("vietcombank") && !all.contains('?'));
        assert!(rows.iter().any(|d| d["source"] == "dns" && d["host"] == "example.org" && d["browser"] == "firefox"));
        assert!(rows.iter().any(|d| d["site_category"] == "banking" && d.get("host").is_none()));
    }

    #[test]
    fn upload_says_where_and_what() {
        let (jobs, got) = std::sync::mpsc::channel();
        let (_d, mut r) = rig_with_jobs(jobs);
        let file = |n: &str| PickedFile { name: n.into(), size: 10 };
        for url in ["https://drive.google.com/x?id=1", "https://github.com/ten-cong-ty/repo/upload"] {
            r.accept(&host(), Report::Upload { browser: "edge".into(), url: url.into(), how: "input".into(), files: vec![file("a.rs"), file(".env"), file("b.pdf")] });
        }
        let d: Vec<_> = got.try_iter().filter_map(|j| if let Job::Upload { details, .. } = j { Some(details) } else { None }).collect();
        assert_eq!((&d[0]["source_file_count"], &d[0]["secret_file_count"], &d[0]["destination_allowed"]), (&json!(1), &json!(1), &json!(false)));
        assert_eq!(d[1]["destination_allowed"], json!(true));
    }

    #[test]
    fn user_process_cannot_speak_for_another_helper() {
        let (_d, mut r) = rig();
        r.accept(&Peer { pid: 1, program: "dlp-session.exe".into() }, visit("https://a.vn/"));
        r.flush(u64::MAX);
        assert!(details(&r, Stream::Web).is_empty());
    }
}
