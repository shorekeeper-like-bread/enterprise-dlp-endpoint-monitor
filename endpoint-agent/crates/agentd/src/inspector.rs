//! Việc chạm đĩa: đọc kho Git, chờ file ổn định rồi nhận dạng, hash và đối chiếu dòng dõi.

use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering::Relaxed},
        mpsc::{Receiver, RecvTimeoutError},
    },
    time::{Duration, Instant},
};

use dlp_core::{
    archive::{self, Kind, Listing},
    cmdline::Action,
    files,
    giturl::{self, Remote},
    ipc::Report,
};
use dlp_platform::{sys, usb};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    policy::Policies,
    record::Recorder,
    repo::{Class, Info, Repos},
};

const SETTLE: Duration = Duration::from_secs(2);
/// USB có thể bị rút ngay sau khi chép, và tự khóa phải xong trong 5 giây.
const SETTLE_USB: Duration = Duration::from_millis(500);
/// Chương trình chép còn giữ file trên USB thì chờ, nhưng không chờ mãi: giữ file mở không được giấu nổi việc chép.
const USB_BUSY_MAX: Duration = Duration::from_secs(30);
const SHARING_VIOLATION: i32 = 32;
const TICK: Duration = Duration::from_millis(250);
/// Mỗi nhịp chỉ soi file chừng này lâu rồi quay lại nhận việc mới; file trên USB và file nén luôn được soi trước.
const TICK_BUDGET: Duration = Duration::from_millis(200);
const PENDING_MAX: usize = 50_000;
const PARTIAL_HASH_ABOVE: u64 = 512 << 20;
const EDGE: u64 = 1 << 20;
/// Cùng một lần push sinh vài tiến trình con mang cùng URL.
const OWNER_TTL: Duration = Duration::from_secs(60);
const OPENED_WINDOW: Duration = Duration::from_secs(600);
const SAME_PUSH: Duration = Duration::from_secs(20);

pub enum Job {
    Git { action: Action, pids: Vec<u32>, git_dir: Option<String>, details: Value },
    /// `origin` là file tiến trình đó vừa mở trước khi ghi.
    File { path: String, renamed: bool, process: String, user: Option<String>, origin: Option<String> },
    /// Tiến trình tạo `path` rồi mới mở `source`: chương trình nén nào cũng làm theo thứ tự này.
    ReadAfter { path: String, source: String },
    /// Trình duyệt mở một file nguồn, bí mật hoặc archive.
    Opened { path: String },
    Upload { files: Vec<(String, u64)>, details: Value },
    AppUpload { path: String, details: Value },
    Dns { browser: String, managed: bool, host: String },
}

struct Pending {
    since: Instant,
    due: Instant,
    size: u64,
    renamed: bool,
    process: String,
    user: Option<String>,
    origin: Option<String>,
}

pub struct Inspector {
    policy: Arc<Policies>,
    recorder: Arc<Recorder>,
    web: tokio::sync::mpsc::Sender<(bool, Report)>,
    /// Bitmask chữ cái ổ đĩa ngoài, do luồng USB cập nhật.
    external: Arc<AtomicU32>,
    repos: Repos,
    pending: HashMap<String, Pending>,
    pushes: HashMap<String, Instant>,
    /// Kho chứa một thư mục; hỏi lại sau một phút.
    owners: HashMap<PathBuf, (Instant, Option<Info>)>,
    /// Tên file viết thường → đường dẫn trình duyệt vừa mở.
    opened: HashMap<String, (String, Instant)>,
}

fn is_external(mask: u32, path: &str) -> bool {
    path.bytes().next().is_some_and(|b| b.is_ascii_alphabetic() && mask & 1 << (b.to_ascii_uppercase() - b'A') != 0)
}

/// `(sha256, phạm vi)`. File rất lớn chỉ hash hai đầu để không chiếm đĩa của người dùng.
fn hash(f: &mut File, size: u64) -> std::io::Result<(String, &'static str)> {
    let mut h = Sha256::new();
    let mut feed = |f: &mut File, mut left: u64| -> std::io::Result<()> {
        let mut buf = vec![0; 128 << 10];
        while left > 0 {
            let n = f.read(&mut buf[..left.min(128 << 10) as usize])?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            left -= n as u64;
        }
        Ok(())
    };
    f.seek(SeekFrom::Start(0))?;
    let scope = if size > PARTIAL_HASH_ABOVE {
        feed(f, EDGE)?;
        f.seek(SeekFrom::End(-(EDGE as i64)))?;
        feed(f, EDGE)?;
        "partial"
    } else {
        feed(f, u64::MAX)?;
        "full"
    };
    Ok((hex::encode(h.finalize()), scope))
}

fn archive_details(d: &mut Value, path: &str, kind: Kind, listing: Option<&Listing>) {
    d["detected_type"] = json!(kind.as_str());
    d["extension_mismatch"] = json!(!kind.matches_extension(path));
    if let Some(l) = listing {
        d["entry_count"] = json!(l.entries);
        d["source_file_count"] = json!(l.source_files);
        d["archive_header_encrypted"] = json!(l.header_encrypted);
    }
}

impl Inspector {
    pub fn new(policy: Arc<Policies>, recorder: Arc<Recorder>, web: tokio::sync::mpsc::Sender<(bool, Report)>, external: Arc<AtomicU32>) -> Inspector {
        Inspector { policy, recorder, web, external, repos: Repos::default(), pending: HashMap::new(), pushes: HashMap::new(), owners: HashMap::new(), opened: HashMap::new() }
    }

    pub fn run(mut self, jobs: Receiver<Job>) {
        let _priority = sys::Raised::above_normal();
        let mut next = Instant::now() + TICK;
        loop {
            match jobs.recv_timeout(next.saturating_duration_since(Instant::now())) {
                Ok(j) => self.job(j),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            // Duyệt danh sách chờ theo nhịp, không phải sau mỗi việc: khi có hàng chục nghìn file mới thì cách kia chậm bình phương.
            if Instant::now() >= next {
                self.settle(Instant::now());
                next = Instant::now() + TICK;
            }
        }
    }

    fn job(&mut self, j: Job) {
        match j {
            Job::Dns { browser, managed, host } => {
                let visit = Report::Visit { browser, url: format!("https://{host}/"), title: String::new(), active_s: 0 };
                let _ = self.web.blocking_send((managed, visit));
            }
            Job::Opened { path } => {
                self.opened.retain(|_, (_, at)| at.elapsed() < OPENED_WINDOW);
                if self.opened.len() < 5_000 {
                    self.opened.insert(file_name(&path), (path, Instant::now()));
                }
            }
            Job::Upload { files, details } => self.upload(&files, details),
            Job::AppUpload { path, mut details } => {
                self.describe_asset(&mut details, Some(&path));
                if let Some((seq, info)) = self.recorder.spool().tainted_named(&file_name(&path), details["size_bytes"].as_u64().unwrap_or(0)).ok().flatten() {
                    matched(&mut details, seq, info);
                }
                self.recorder.event("network.app_upload", "NETWORK", details);
            }
            Job::File { path, renamed, process, user, origin } => {
                if self.pending.len() < PENDING_MAX || self.rank(&path) < 2 {
                    let (since, wait) = (Instant::now(), self.wait(&path));
                    self.pending.insert(path, Pending { since, due: since + wait, size: u64::MAX, renamed, process, user, origin });
                }
            }
            Job::ReadAfter { path, source } => {
                let known = |i: &mut Inspector, f: &str| i.owner(f).is_some();
                let had = self.pending.get(&path).map(|p| p.origin.clone());
                if let Some(had) = had
                    && !had.is_some_and(|o| known(self, &o))
                    && known(self, &source)
                    && let Some(p) = self.pending.get_mut(&path)
                {
                    p.origin = Some(source);
                }
            }
            Job::Git { action, pids, git_dir, details } => self.git(action, &pids, git_dir, details),
        }
    }

    fn owner(&mut self, file: &str) -> Option<Info> {
        let dir = Path::new(file).parent()?;
        if let Some((at, info)) = self.owners.get(dir)
            && at.elapsed() < OWNER_TTL
        {
            return info.clone();
        }
        let info = self.repos.inspect(dir, &self.policy.get());
        self.owners.retain(|_, (at, _)| at.elapsed() < OWNER_TTL);
        self.owners.insert(dir.to_owned(), (Instant::now(), info.clone()));
        info
    }

    /// Ghi kho gốc và loại kho của file; luật dựa vào đó để tính hệ số tài sản.
    fn describe_asset(&mut self, d: &mut Value, origin: Option<&str>) {
        if let Some(i) = origin.and_then(|o| self.owner(o)) {
            d["repo"] = json!(i.name);
            d["repo_class"] = json!(i.class.as_str());
        }
    }

    fn upload(&mut self, files: &[(String, u64)], mut d: Value) {
        let (mut protected, mut personal, mut known) = (false, 0, None);
        for (name, size) in files {
            if let Some((path, _)) = self.opened.get(&name.to_lowercase()).cloned()
                && let Some(i) = self.owner(&path)
            {
                protected |= i.class == Class::Protected;
                personal += usize::from(i.class == Class::Personal);
                d["repo"] = json!(i.name);
            }
            known = known.or_else(|| self.recorder.spool().tainted_named(name, *size).ok().flatten());
        }
        if protected {
            d["repo_class"] = json!("protected");
        } else if personal == files.len() && personal > 0 {
            d["repo_class"] = json!("personal");
        }
        if let Some((seq, info)) = known {
            matched(&mut d, seq, info);
        }
        self.recorder.event("web.upload", "WEB_UPLOAD", d);
    }

    fn git(&mut self, action: Action, pids: &[u32], git_dir: Option<String>, mut d: Value) {
        let cwd = pids.iter().find_map(|p| sys::current_dir(*p));
        let dir = match (git_dir, &cwd) {
            (Some(g), Some(c)) => Some(c.join(g)),
            (Some(g), None) => Some(PathBuf::from(g)),
            (None, c) => c.clone(),
        };
        let repo = dir.as_deref().and_then(|d| self.repos.inspect(d, &self.policy.get()));
        d["repo"] = json!(repo.as_ref().map(|r| &r.name));
        d["repo_path"] = json!(repo.as_ref().map(|r| r.root.to_string_lossy()));
        d["repo_class"] = json!(repo.as_ref().map_or("unknown", |r| r.class.as_str()));
        d["protected_overlap_pct"] = json!(repo.as_ref().and_then(|r| r.overlap_pct));
        let event_type = match action {
            Action::GitPush { url } | Action::GitRemoteAdd { url } => {
                let push = d["command_line"].as_str().is_some_and(|c| c.contains("receive-pack") || c.contains("remote-http"));
                let home = pids.iter().find_map(|p| sys::profile_dir(&sys::process_owner(*p)?.sid));
                let remote = resolve(&url, home.as_deref());
                let target = remote.as_ref().map_or_else(|| "không đọc được".to_owned(), Remote::to_string);
                if push {
                    let now = Instant::now();
                    self.pushes.retain(|_, at| now.duration_since(*at) < SAME_PUSH);
                    if self.pushes.insert(format!("{target}|{}", d["repo_path"]), now).is_some() {
                        return;
                    }
                }
                d["destination"] = json!(target);
                d["destination_host"] = json!(remote.as_ref().map(|r| &r.host));
                d["destination_allowed"] = json!(remote.is_some_and(|r| r.allowed_by(&self.policy.get().git_remotes_allow)));
                if push { "git.push" } else { "git.remote_changed" }
            }
            Action::GitExport { kind, output } => {
                d["export_kind"] = json!(kind);
                d["outside_workspace"] = json!(output.as_deref().map(|o| {
                    let full = cwd.map_or_else(|| PathBuf::from(o), |c| c.join(o));
                    !self.policy.get().in_workspace(&full.to_string_lossy())
                }));
                d["output"] = json!(output);
                "git.export"
            }
            Action::Transfer { .. } => return,
        };
        self.recorder.event(event_type, "GIT", d);
    }

    /// Thứ tự soi: file trên USB, rồi file nén, rồi các file khác.
    fn rank(&self, path: &str) -> u8 {
        if is_external(self.external.load(Relaxed), path) { 0 } else { 2 - u8::from(files::is_archive_name(path)) }
    }

    fn wait(&self, path: &str) -> Duration {
        if is_external(self.external.load(Relaxed), path) { SETTLE_USB } else { SETTLE }
    }

    fn settle(&mut self, now: Instant) {
        let mut due: Vec<(u8, Instant, String)> = self.pending.iter().filter(|(_, p)| p.due <= now).map(|(k, p)| (self.rank(k), p.due, k.clone())).collect();
        due.sort_unstable();
        let started = Instant::now();
        for (rank, _, path) in due {
            if rank == 2 && started.elapsed() > TICK_BUDGET {
                break;
            }
            let external = is_external(self.external.load(Relaxed), &path);
            let wait = self.wait(&path);
            let Some(p) = self.pending.get_mut(&path) else { continue };
            match std::fs::metadata(&path) {
                Ok(m) if m.is_file() => {
                    // Còn lớn dần nghĩa là đang ghi: chờ thêm một nhịp.
                    if m.len() != p.size {
                        p.size = m.len();
                        p.due = now + wait;
                        continue;
                    }
                    if external && now - p.since < USB_BUSY_MAX && sys::open_shared(Path::new(&path)).is_err_and(|e| e.raw_os_error() == Some(SHARING_VIOLATION)) {
                        p.due = now + wait;
                        continue;
                    }
                }
                Err(_) if external && !p.renamed => {} // USB đã bị rút: vẫn phải ghi lại
                _ => {
                    self.pending.remove(&path);
                    continue;
                }
            }
            let p = self.pending.remove(&path).expect("vừa đọc");
            if external { self.usb_file(&path, p) } else { self.local_file(&path, p) }
        }
    }

    fn usb_file(&mut self, path: &str, p: Pending) {
        // Chép ngay sau khi nén: file gốc còn đang chờ soi. Soi nó trước để biết bản trên USB thuộc kho nào.
        let mut before = None;
        if let Some(o) = &p.origin
            && !is_external(self.external.load(Relaxed), o)
            && let Ok(m) = std::fs::metadata(o)
            && let Some(source) = self.pending.remove(o)
        {
            before.clone_from(&source.origin);
            self.local_file(o, Pending { size: m.len(), ..source });
        }
        let drive = path.chars().next().and_then(usb::external);
        let mut d = json!({
            "process_name": p.process, "os_user": p.user, "volume": &path[..2], "path": path,
            "file_name": Path::new(path).file_name().unwrap_or_default().to_string_lossy(),
            "size_bytes": if p.size == u64::MAX { Value::Null } else { json!(p.size) },
            "is_source_file": files::is_source(path), "is_secret_file": files::is_secret(path), "blocked": false,
            "usb": drive.map(|u| json!({"vendor_id": u.vendor_id, "product_id": u.product_id, "serial": u.serial})),
        });
        self.describe_asset(&mut d, before.as_deref());
        self.describe_asset(&mut d, p.origin.as_deref());
        match sys::open_shared(Path::new(path)).and_then(|mut f| hash(&mut f, p.size)) {
            Ok((sha, scope)) => {
                if let Ok(Some((seq, info))) = self.recorder.spool().tainted(&sha) {
                    matched(&mut d, seq, info);
                }
                d["sha256"] = json!(sha);
                d["hash_scope"] = json!(scope);
            }
            Err(_) => d["hash_scope"] = json!("unavailable"),
        }
        if let Ok(Some((kind, l))) = archive::inspect(Path::new(path)) {
            archive_details(&mut d, path, kind, Some(&l));
        }
        self.recorder.event("usb.file_written", "USB", d);
    }

    fn local_file(&mut self, path: &str, p: Pending) {
        let base = || json!({"process_name": p.process, "os_user": p.user, "path": path, "size_bytes": p.size});
        let outside = !self.policy.get().in_workspace(path);
        if outside && files::is_git_internal(path) {
            // `git clone` và `git init` cũng tạo .git; chỉ quan tâm khi chương trình khác chép nó.
            if p.process != "git" {
                self.recorder.event("file.git_dir_copied", "FILE", base());
            }
            return;
        }
        if outside && files::is_secret(path) && !path.to_ascii_lowercase().contains(r"\.ssh\") {
            let mut d = base();
            self.describe_asset(&mut d, p.origin.as_deref());
            self.recorder.event("file.secret_outside_workspace", "FILE", d);
            return;
        }
        if files::is_source(path) || p.size < 64 {
            return;
        }
        let Ok(mut f) = sys::open_shared(Path::new(path)) else { return };
        let mut head = Vec::with_capacity(512);
        if f.by_ref().take(512).read_to_end(&mut head).is_err() {
            return;
        }
        let Some(kind) = archive::detect(&head) else { return };
        let listing = archive::inspect(Path::new(path)).ok().flatten().map(|(_, l)| l);
        let suspicious = listing.as_ref().is_none_or(|l| l.source_files > 0 || l.header_encrypted) || !kind.matches_extension(path);
        // Tài liệu Office, gói cài đặt… cũng là zip nhưng không chứa mã nguồn.
        if !suspicious {
            return;
        }
        let Ok((sha, scope)) = hash(&mut f, p.size) else { return };
        let mut d = base();
        archive_details(&mut d, path, kind, listing.as_ref());
        self.describe_asset(&mut d, p.origin.as_deref());
        d["sha256"] = json!(sha);
        d["hash_scope"] = json!(scope);
        let known = self.recorder.spool().tainted(&sha).ok().flatten();
        if let Some((seq, info)) = &known {
            matched(&mut d, *seq, info.clone());
        }
        // Trình duyệt ghi file .tmp rồi đổi tên; cùng nội dung và cùng chỗ thì chỉ báo một lần.
        let event_type = if known.is_some() && p.renamed { "file.archive_renamed" } else { "file.archive_created" };
        let has_source = listing.is_none_or(|l| l.source_files > 0 || l.header_encrypted);
        let (repo, class) = (d["repo"].clone(), d["repo_class"].clone());
        let seq = self.recorder.event(event_type, "FILE", d);
        if let (Some(seq), true, None) = (seq, has_source, known) {
            let info = json!({"path": path, "process_name": p.process, "size_bytes": p.size, "repo": repo, "repo_class": class});
            if let Err(e) = self.recorder.spool().taint(&sha, seq, &info, self.recorder.stamp()) {
                log::error!("không đánh dấu được archive: {e:#}");
            }
        }
    }
}

fn file_name(path: &str) -> String {
    path.rsplit('\\').next().unwrap_or(path).to_lowercase()
}

/// File trùng với archive đã đánh dấu: lấy luôn kho gốc của archive đó.
fn matched(d: &mut Value, seq: u64, info: Value) {
    for k in ["repo", "repo_class"] {
        if !info[k].is_null() {
            d[k] = info[k].clone();
        }
    }
    d["matched_archive_seq"] = json!(seq);
    d["matched_archive"] = info;
}

/// Áp cấu hình git và ssh của người dùng để biết máy chủ thật đằng sau alias.
fn resolve(url: &str, home: Option<&Path>) -> Option<Remote> {
    let read = |name: &str| home.and_then(|h| std::fs::read_to_string(h.join(name)).ok()).unwrap_or_default();
    let url = giturl::apply_instead_of(url, &giturl::parse_instead_of(&read(".gitconfig")));
    let mut r = Remote::parse(&url)?;
    if let Some(real) = giturl::parse_ssh_config(&read(r".ssh\config")).remove(&r.host) {
        r.host = real;
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use dlp_core::{
        chain::Stream,
        spool::{Limits, Spool},
    };

    use super::*;

    struct Rig {
        dir: tempfile::TempDir,
        inspector: Inspector,
        recorder: Arc<Recorder>,
    }

    fn rig() -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let recorder = Recorder::quiet(Spool::open(&dir.path().join("s.db"), &[1; 32], "may", Limits::default()).unwrap());
        let (web, _) = tokio::sync::mpsc::channel(1);
        let inspector = Inspector::new(Policies::fixed(crate::policy::Policy::load(Path::new("khong-co")).unwrap()), recorder.clone(), web, Arc::new(AtomicU32::new(0)));
        Rig { dir, inspector, recorder }
    }

    impl Rig {
        fn file(&mut self, name: &str, bytes: &[u8], renamed: bool) {
            let path = self.dir.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            self.inspector.job(Job::File { path: path.to_string_lossy().into_owned(), renamed, process: "7z".into(), user: None, origin: None });
            let later = Instant::now() + SETTLE * 2;
            self.inspector.settle(later);
            self.inspector.settle(later + SETTLE * 2);
        }

        fn events(&self) -> Vec<Value> {
            let b = self.recorder.spool().batch(Stream::Security, 99, usize::MAX).unwrap();
            b.map(|b| b.entries.iter().map(|e| serde_json::from_slice(e.payload.as_ref().unwrap()).unwrap()).collect()).unwrap_or_default()
        }
    }

    fn zip(name: &str) -> Vec<u8> {
        use std::io::Write;
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        z.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(&[b'x'; 200]).unwrap();
        z.finish().unwrap().into_inner()
    }

    #[test]
    fn tracks_archive_through_rename() {
        let mut r = rig();
        r.file("src.zip", &zip("a.rs"), false);
        r.file("anh.jpg", &zip("a.rs"), true);
        r.file("bao-cao.docx", &zip("word/document.xml"), false);
        r.file("anh-that.jpg", &[0xFF; 300], false);
        let e = r.events();
        assert_eq!(e.iter().map(|e| e["event_type"].as_str().unwrap()).collect::<Vec<_>>(), ["file.archive_created", "file.archive_renamed"]);
        assert_eq!((&e[0]["details"]["extension_mismatch"], &e[0]["details"]["source_file_count"]), (&json!(false), &json!(1)));
        assert_eq!((&e[1]["details"]["extension_mismatch"], &e[1]["details"]["matched_archive_seq"]), (&json!(true), &json!(1)));
    }

    #[test]
    fn archive_opened_before_its_sources_still_finds_the_repo() {
        let mut r = rig();
        let repo = r.dir.path().join("kho");
        std::fs::create_dir(&repo).unwrap();
        let git = |args: &[&str]| assert!(std::process::Command::new("git").current_dir(&repo).args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]).args(args).output().unwrap().status.success());
        std::fs::write(repo.join("a.rs"), "fn a() {}").unwrap();
        for args in [&["init", "-q"][..], &["add", "."], &["commit", "-qm", "a"]] {
            git(args);
        }
        let (zip_path, source) = (r.dir.path().join("ma.zip"), repo.join("a.rs").to_string_lossy().into_owned());
        std::fs::write(&zip_path, zip("a.rs")).unwrap();
        let path = zip_path.to_string_lossy().into_owned();
        // Trước đó tiến trình có mở một file không thuộc kho nào.
        r.inspector.job(Job::File { path: path.clone(), renamed: false, process: "powershell".into(), user: None, origin: Some(r"C:\khong-co\x.rs".into()) });
        r.inspector.job(Job::ReadAfter { path, source });
        let later = Instant::now() + SETTLE * 2;
        r.inspector.settle(later);
        r.inspector.settle(later + SETTLE * 2);
        let e = r.events();
        assert_eq!((&e[0]["details"]["repo"], &e[0]["details"]["repo_class"]), (&json!("kho"), &json!("personal")));
    }

    #[test]
    fn external_drive_logs_every_file() {
        let mut r = rig();
        r.file("src.zip", &zip("a.rs"), false);
        let letter = r.dir.path().to_string_lossy().bytes().next().unwrap().to_ascii_uppercase();
        r.inspector.external.store(1 << (letter - b'A'), Relaxed);
        r.file("doi-ten.bin", &zip("a.rs"), false);
        r.file("ghi-chu.txt", b"xin chao", false);
        let e = r.events();
        assert_eq!(e.len(), 3);
        assert_eq!((&e[1]["event_type"], &e[1]["details"]["matched_archive_seq"], &e[1]["details"]["hash_scope"]), (&json!("usb.file_written"), &json!(1), &json!("full")));
        assert_eq!(e[2]["details"]["size_bytes"], json!(8));
    }

    #[test]
    fn usb_file_is_reported_within_a_second_but_waits_for_the_copier() {
        use std::os::windows::fs::OpenOptionsExt;
        let mut r = rig();
        let letter = r.dir.path().to_string_lossy().bytes().next().unwrap().to_ascii_uppercase();
        r.inspector.external.store(1 << (letter - b'A'), Relaxed);
        let path = r.dir.path().join("lon.bin");
        std::fs::write(&path, b"noi dung").unwrap();
        let put = |r: &mut Rig| r.inspector.job(Job::File { path: path.to_string_lossy().into_owned(), renamed: false, process: "explorer".into(), user: None, origin: None });
        let start = Instant::now();
        let after = |r: &mut Rig, ms: &[u64]| ms.iter().for_each(|ms| r.inspector.settle(start + Duration::from_millis(*ms)));

        put(&mut r);
        after(&mut r, &[600, 1_200]);
        assert_eq!(r.events().len(), 1);

        let copier = std::fs::OpenOptions::new().write(true).share_mode(0).open(&path).unwrap();
        put(&mut r);
        after(&mut r, &[2_000, 3_000, 20_000]);
        assert_eq!(r.events().len(), 1, "đang chép dở");
        after(&mut r, &[31_000]);
        let e = r.events();
        assert_eq!((e.len(), &e[1]["details"]["hash_scope"]), (2, &json!("unavailable")), "giữ file mở không giấu được");
        drop(copier);
    }

    #[test]
    fn archive_copied_to_usb_at_once_is_still_matched() {
        let mut r = rig();
        let usb = tempfile::tempdir_in(std::env::current_exe().unwrap().parent().unwrap()).unwrap();
        let (from, to) = (r.dir.path().join("ma.zip"), usb.path().join("ma.zip").to_string_lossy().into_owned());
        let letter = |p: &str| p.as_bytes()[0].to_ascii_uppercase();
        let from = from.to_string_lossy().into_owned();
        if letter(&from) == letter(&to) {
            return; // máy build chỉ có một ổ
        }
        std::fs::write(&from, zip("a.rs")).unwrap();
        std::fs::write(&to, zip("a.rs")).unwrap();
        let job = |path: &str, origin: Option<&str>| Job::File { path: path.into(), renamed: false, process: "x".into(), user: None, origin: origin.map(Into::into) };
        r.inspector.job(job(&from, None));
        r.inspector.external.store(1 << (letter(&to) - b'A'), Relaxed);
        r.inspector.job(job(&to, Some(&from)));
        let start = Instant::now();
        for ms in [600, 1_200] {
            r.inspector.settle(start + Duration::from_millis(ms));
        }
        let e = r.events();
        assert_eq!(e.iter().map(|e| e["event_type"].as_str().unwrap()).collect::<Vec<_>>(), ["file.archive_created", "usb.file_written"]);
        assert_eq!(e[1]["details"]["matched_archive_seq"], json!(1));
    }

    #[test]
    fn flood_of_new_files_does_not_delay_the_usb_copy() {
        let Rig { dir, inspector, recorder } = rig();
        let letter = dir.path().to_string_lossy().bytes().next().unwrap().to_ascii_uppercase();
        inspector.external.store(1 << (letter - b'A'), Relaxed);
        let usb = dir.path().join("ma.zip");
        std::fs::write(&usb, zip("a.rs")).unwrap();
        let (send, jobs) = std::sync::mpsc::channel();
        let file = |path: String| Job::File { path, renamed: false, process: "x".into(), user: None, origin: None };
        // Windows Update hay `npm ci` tạo hàng chục nghìn file trong lúc người dùng chép ra USB.
        for i in 0..40_000 {
            send.send(file(format!(r"Q:\khong-co\{i}.dat"))).unwrap();
        }
        send.send(file(usb.to_string_lossy().into_owned())).unwrap();
        let start = Instant::now();
        let t = std::thread::spawn(move || inspector.run(jobs));
        while recorder.spool().batch(Stream::Security, 99, usize::MAX).unwrap().is_none_or(|b| b.entries.is_empty()) {
            assert!(start.elapsed() < Duration::from_secs(20), "chờ quá lâu");
            std::thread::sleep(Duration::from_millis(20));
        }
        let took = start.elapsed();
        drop(send);
        t.join().unwrap();
        assert!(took < Duration::from_secs(4), "{took:?}");
    }

    #[test]
    fn push_target_uses_user_config() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir(home.path().join(".ssh")).unwrap();
        std::fs::write(home.path().join(".ssh/config"), "Host congty\n HostName github.com\n").unwrap();
        assert_eq!(resolve("ssh://git@congty/dat/x.git", Some(home.path())).unwrap().to_string(), "github.com/dat/x");
    }
}
