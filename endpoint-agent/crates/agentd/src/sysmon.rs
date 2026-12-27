//! Thay đổi cấu hình hệ thống. Registry và event log chỉ là tiếng chuông; giá trị cũ và mới luôn lấy từ
//! việc so hai ảnh chụp, còn event log cho biết ai làm.

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
        mpsc::{Receiver, sync_channel},
    },
    time::{Duration, Instant},
};

use anyhow::Result;
use dlp_core::spool::Draft;
use dlp_platform::{
    evtlog::{self, Record},
    regwatch::Watcher,
    snapshot::{self, Change, Group, State},
    sys,
};
use serde_json::{Value, json};

use crate::record::Recorder;

/// Một thao tác cài đặt ghi hàng chục khóa; chờ yên rồi mới chụp.
const SETTLE: Duration = Duration::from_secs(2);
/// Trần chờ, để thay đổi liên tục không hoãn mãi.
const SETTLE_MAX: Duration = Duration::from_secs(6);
const FULL_EVERY: Duration = Duration::from_secs(6 * 3600);
/// Tài khoản và file hosts không có thông báo registry.
const POLL_EVERY: Duration = Duration::from_secs(60);
const MAX_PER_GROUP: usize = 200;

struct Source {
    channel: &'static str,
    query: &'static str,
}

const SOURCES: &[Source] = &[
    Source { channel: "Security", query: "*[System[(EventID=4720 or EventID=4722 or EventID=4724 or EventID=4725 or EventID=4726 or EventID=4732 or EventID=4733 or EventID=4616 or EventID=1102)]]" },
    Source {
        channel: "System",
        query: "*[System[(EventID=7045 or EventID=7040 or EventID=104 or EventID=6008) or (Provider[@Name='Microsoft-Windows-Kernel-General'] and (EventID=12 or EventID=13)) or (Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=41 or EventID=42 or EventID=107)) or (Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and EventID=19)]]",
    },
    Source { channel: "Application", query: "*[System[Provider[@Name='MsiInstaller'] and (EventID=1033 or EventID=1034 or EventID=11707 or EventID=11724)]]" },
    Source { channel: "Microsoft-Windows-Windows Defender/Operational", query: "*[System[(EventID=5000 or EventID=5001 or EventID=5004 or EventID=5007 or EventID=5010 or EventID=5012 or EventID=5013)]]" },
    Source { channel: "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", query: "*" },
    Source { channel: "Microsoft-Windows-TaskScheduler/Operational", query: "*[System[(EventID=106 or EventID=140 or EventID=141)]]" },
    Source { channel: "Microsoft-Windows-BitLocker/BitLocker Management", query: "*[System[Level<=4]]" },
];

/// Event log đã đọc ra các trường cần dùng.
#[derive(Debug, Default)]
struct Entry {
    channel: String,
    id: u32,
    at: String,
    user_sid: String,
    data: BTreeMap<String, String>,
}

fn parse(channel: &str, xml: &str) -> Option<Entry> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let mut e = Entry { channel: channel.to_owned(), ..Default::default() };
    let mut unnamed = 0;
    for n in doc.descendants().filter(|n| n.is_element()) {
        let text = || n.text().unwrap_or_default().trim().to_owned();
        match n.tag_name().name() {
            "EventID" => e.id = text().parse().ok()?,
            "TimeCreated" => e.at = n.attribute("SystemTime").unwrap_or_default().to_owned(),
            "Security" => e.user_sid = n.attribute("UserID").unwrap_or_default().to_owned(),
            "Data" => {
                let name = n.attribute("Name").map(str::to_owned).unwrap_or_else(|| {
                    unnamed += 1;
                    format!("param{unnamed}")
                });
                e.data.insert(name, text());
            }
            // UserData dùng tên thẻ riêng, ví dụ SubjectUserName của 1102.
            name if n.ancestors().any(|a| a.tag_name().name() == "UserData") && !n.children().any(|c| c.is_element()) => {
                e.data.insert(name.to_owned(), text());
            }
            _ => {}
        }
    }
    Some(e)
}

impl Entry {
    fn get(&self, name: &str) -> &str {
        self.data.get(name).map_or("", String::as_str)
    }

    fn group(&self) -> Option<Group> {
        Some(match (self.channel.as_str(), self.id) {
            ("Security", 4720..=4733) => Group::Account,
            ("System", 7045 | 7040) => Group::Service,
            ("Application", _) => Group::Software,
            (c, _) if c.contains("Defender") => Group::Defense,
            (c, _) if c.contains("Firewall") => Group::Firewall,
            (c, _) if c.contains("TaskScheduler") => Group::Task,
            _ => return None,
        })
    }

    fn actor(&self) -> Option<Value> {
        let sid = [self.get("SubjectUserSid"), self.get("ModifyingUser"), &self.user_sid].into_iter().find(|s| s.starts_with("S-1-"))?;
        let name = match (self.get("SubjectDomainName"), self.get("SubjectUserName")) {
            (_, "") => sys::sid_to_name(sid),
            (d, u) => Some(format!("{d}\\{u}")),
        };
        Some(json!({"sid": sid, "name": name, "confidence": "event"}))
    }

    /// Bản ghi tự nó đã đủ ý nghĩa dù ảnh chụp không đổi (đổi mật khẩu, xóa log, bật tắt máy…).
    fn standalone(&self) -> Option<(&'static str, Value)> {
        let d = |object: &str, old: &str, new: &str| json!({"object": object, "old_value": (!old.is_empty()).then_some(old), "new_value": (!new.is_empty()).then_some(new)});
        let who = format!("{}\\{}", self.get("TargetDomainName"), self.get("TargetUserName"));
        Some(match (self.channel.as_str(), self.id) {
            ("Security", 1102) => ("system.event_log_cleared", d("Security", "", "cleared")),
            ("System", 104) => ("system.event_log_cleared", d(self.get("Channel"), "", "cleared")),
            ("Security", 4616) => {
                let (old, new) = (self.get("PreviousTime"), self.get("NewTime"));
                // Dịch vụ giờ của Windows chỉnh vài mili giây liên tục.
                if seconds_apart(old, new).is_some_and(|s| s < 30) {
                    return None;
                }
                ("system.time_changed", d("clock", old, new))
            }
            ("Security", 4720) => ("system.account_changed", d(&format!("user:{who}"), "", "created")),
            ("Security", 4722) => ("system.account_changed", d(&format!("user:{who}"), "disabled", "enabled")),
            ("Security", 4724) => ("system.account_changed", d(&format!("user:{who}"), "", "password_reset")),
            ("Security", 4725) => ("system.account_changed", d(&format!("user:{who}"), "enabled", "disabled")),
            ("Security", 4726) => ("system.account_changed", d(&format!("user:{who}"), "", "deleted")),
            ("Security", 4732 | 4733) => {
                let member = sys::sid_to_name(self.get("MemberSid")).unwrap_or_else(|| self.get("MemberSid").to_owned());
                ("system.account_changed", d(&format!("group:{who}"), "", &format!("{} {member}", if self.id == 4732 { "added" } else { "removed" })))
            }
            ("System", 7045) => ("system.service_changed", d(self.get("ServiceName"), "", self.get("ImagePath"))),
            ("System", 12) => ("system.power", d("power", "", "boot")),
            ("System", 13) => ("system.power", d("power", "", "shutdown")),
            ("System", 41 | 6008) => ("system.power", d("power", "", "unexpected_shutdown")),
            ("System", 42) => ("system.power", d("power", "", "sleep")),
            ("System", 107) => ("system.power", d("power", "", "resume")),
            ("System", 19) => ("system.update_installed", d(self.get("updateTitle"), "", "installed")),
            (c, 5001) if c.contains("Defender") => ("system.defender_config_changed", d("defender.realtime_protection", "on", "off")),
            (c, 5000) if c.contains("Defender") => ("system.defender_config_changed", d("defender.realtime_protection", "off", "on")),
            (c, 5010 | 5012) if c.contains("Defender") => ("system.defender_config_changed", d("defender.scanning", "on", "off")),
            (c, 5007 | 5013) if c.contains("Defender") => ("system.defender_config_changed", d("defender.setting", self.get("Old Value"), self.get("New Value"))),
            (c, id) if c.contains("BitLocker") => ("system.bitlocker", d(&format!("bitlocker.event_{id}"), "", &self.data.values().cloned().collect::<Vec<_>>().join(" "))),
            _ => return None,
        })
    }

    /// Có nhắc tới đối tượng vừa đổi không.
    fn mentions(&self, object: &str) -> bool {
        let o = object.to_lowercase();
        self.data.values().any(|v| v.len() >= 3 && o.contains(&v.trim_start_matches('\\').to_lowercase()))
            || self.get("New Value").to_lowercase().contains(&o)
    }
}

fn seconds_apart(a: &str, b: &str) -> Option<i64> {
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};
    let t = |s: &str| OffsetDateTime::parse(s.trim_matches(|c: char| !c.is_ascii_alphanumeric()), &Rfc3339).ok();
    Some((t(a)? - t(b)?).whole_seconds().abs())
}

fn event_type(g: Group) -> &'static str {
    match g {
        Group::Software => "system.software_changed",
        Group::Service => "system.service_changed",
        Group::Autorun => "system.autorun_changed",
        Group::Task => "system.task_changed",
        Group::Account => "system.account_changed",
        Group::Defense => "system.defender_config_changed",
        Group::Firewall => "system.firewall_changed",
        Group::Network => "system.network_changed",
        Group::Certificate => "system.certificate_changed",
        Group::Os => "system.os_changed",
    }
}

struct Dirty {
    first: Instant,
    last: Instant,
    by_registry: bool,
    hints: Vec<Entry>,
}

pub struct Monitor {
    recorder: Arc<Recorder>,
    states: BTreeMap<Group, State>,
    dirty: BTreeMap<Group, Dirty>,
}

impl Monitor {
    pub fn new(recorder: Arc<Recorder>) -> Monitor {
        Monitor { recorder, states: BTreeMap::new(), dirty: BTreeMap::new() }
    }

    fn mark(&mut self, g: Group, hint: Option<Entry>) {
        let now = Instant::now();
        let d = self.dirty.entry(g).or_insert(Dirty { first: now, last: now, by_registry: false, hints: Vec::new() });
        d.last = now;
        match hint {
            Some(h) => d.hints.push(h),
            None => d.by_registry = true,
        }
    }

    fn inferred_actor() -> Value {
        let active: Vec<_> = sys::sessions().into_iter().filter(|s| s.active).collect();
        match active.as_slice() {
            [one] => json!({"name": one.user, "confidence": "inferred"}),
            _ => json!({"confidence": "unknown"}),
        }
    }

    fn compare(&mut self, g: Group, new: State, hints: Vec<Entry>, detected_by: &str) {
        let stored = || serde_json::from_value(self.recorder.spool().get(&format!("state.{}", g.as_str())).ok()??).ok();
        let old: Option<State> = self.states.get(&g).cloned().or_else(stored);
        let changes = old.as_ref().map(|o| snapshot::diff(o, &new)).unwrap_or_default();
        let mut drafts = Vec::new();
        let mut used = vec![false; hints.len()];
        let actor = if changes.is_empty() || detected_by == "snapshot_diff" { json!({"confidence": "unknown"}) } else { Self::inferred_actor() };
        for Change { object, old, new } in changes.iter().take(MAX_PER_GROUP) {
            let hit = hints.iter().position(|h| h.mentions(object));
            let mut d = json!({"group": g.as_str(), "object": object, "old_value": old, "new_value": new, "detected_by": detected_by, "actor": actor});
            if let Some(i) = hit {
                used[i] = true;
                describe(&mut d, &hints[i]);
            }
            drafts.push(Draft::new(event_type(g), "SYSTEM_CHANGE", d));
        }
        if changes.len() > MAX_PER_GROUP {
            drafts.push(Draft::new(event_type(g), "SYSTEM_CHANGE", json!({"group": g.as_str(), "object": "*", "total_changes": changes.len(), "logged_changes": MAX_PER_GROUP, "detected_by": detected_by})));
        }
        drafts.extend(hints.iter().zip(used).filter(|(_, u)| !u).filter_map(|(h, _)| standalone(h)));
        if old.as_ref() != Some(&new) {
            // Ghi event trước rồi mới lưu ảnh mới: mất điện giữa chừng thì báo lặp chứ không mất.
            self.recorder.write(drafts);
            let saved = serde_json::to_value(&new).map_err(Into::into).and_then(|v| self.recorder.spool().put(&format!("state.{}", g.as_str()), &v));
            if let Err(e) = saved {
                log::error!("không lưu được ảnh chụp {}: {e:#}", g.as_str());
            }
        } else {
            self.recorder.write(drafts);
        }
        self.states.insert(g, new);
    }

    pub fn scan_all(&mut self) {
        for g in Group::ALL {
            let state = g.capture();
            self.compare(g, state, Vec::new(), "snapshot_diff");
        }
    }

    fn settle(&mut self) {
        let now = Instant::now();
        let ready: Vec<Group> = self.dirty.iter().filter(|(_, d)| now - d.last >= SETTLE || now - d.first >= SETTLE_MAX).map(|(g, _)| *g).collect();
        for g in ready {
            let d = self.dirty.remove(&g).expect("vừa đọc");
            self.compare(g, g.capture(), d.hints, if d.by_registry { "registry" } else { "event_log" });
        }
    }

    fn log_entry(&mut self, r: Record) {
        if r.xml.is_empty() {
            self.recorder.event("agent.event_log_gap", "AGENT", json!({"channel": r.channel}));
            return;
        }
        if let Some(e) = parse(&r.channel, &r.xml) {
            match e.group() {
                Some(g) => self.mark(g, Some(e)),
                None => {
                    self.recorder.write(standalone(&e).into_iter().collect());
                }
            }
        }
        let _ = self.recorder.spool().put(&format!("bookmark.{}", r.channel), &json!(r.bookmark));
    }

    pub fn run(mut self, stop: Arc<AtomicBool>) -> Result<()> {
        self.scan_all();
        audit::enable(&self.recorder);
        let (send, records): (_, Receiver<Record>) = sync_channel(256);
        let _subscriptions: Vec<_> = SOURCES
            .iter()
            .filter_map(|s| {
                let mark = self.recorder.spool().get(&format!("bookmark.{}", s.channel)).ok().flatten();
                evtlog::subscribe(s.channel, s.query, mark.as_ref().and_then(Value::as_str), send.clone())
                    .inspect_err(|e| {
                        self.recorder.event("agent.source_unavailable", "AGENT", json!({"channel": s.channel, "error": format!("{e:#}")}));
                    })
                    .ok()
            })
            .collect();
        let watcher = Watcher::new(Group::ALL.into_iter().flat_map(|g| g.watch_keys().iter().map(move |k| (*k, g))));
        let (mut full, mut poll) = (Instant::now(), Instant::now());
        while !stop.load(Relaxed) {
            if let Some(g) = watcher.wait(Duration::from_millis(500)) {
                self.mark(g, None);
            }
            while let Ok(r) = records.try_recv() {
                self.log_entry(r);
            }
            self.settle();
            if poll.elapsed() >= POLL_EVERY {
                poll = Instant::now();
                for g in [Group::Account, Group::Network] {
                    if !self.dirty.contains_key(&g) {
                        self.compare(g, g.capture(), Vec::new(), "poll");
                    }
                }
            }
            if full.elapsed() >= FULL_EVERY {
                full = Instant::now();
                self.scan_all();
                audit::enable(&self.recorder);
            }
        }
        Ok(())
    }
}

fn describe(d: &mut Value, e: &Entry) {
    d["detected_by"] = json!("event_log");
    d["channel"] = json!(e.channel);
    d["record_event_id"] = json!(e.id);
    d["recorded_at"] = json!(e.at);
    if let Some(a) = e.actor() {
        d["actor"] = a;
    }
}

fn standalone(e: &Entry) -> Option<Draft> {
    let (kind, mut d) = e.standalone()?;
    d["actor"] = json!({"confidence": "unknown"});
    describe(&mut d, e);
    Some(Draft::new(kind, "SYSTEM_CHANGE", d))
}

/// Bật những nguồn mà Windows mặc định tắt. Dùng GUID vì tên hiển thị đổi theo ngôn ngữ.
mod audit {
    use std::{os::windows::process::CommandExt, process::Command};

    use super::*;

    const SUBCATEGORIES: [&str; 3] = [
        "{0CCE9235-69AE-11D9-BED3-505054503030}", // quản lý tài khoản
        "{0CCE9237-69AE-11D9-BED3-505054503030}", // quản lý nhóm
        "{0CCE9210-69AE-11D9-BED3-505054503030}", // đổi trạng thái bảo mật, gồm đổi giờ
    ];

    fn run(exe: &str, args: &[&str]) -> bool {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        // Đường dẫn tuyệt đối: service không được tìm chương trình qua PATH.
        Command::new(format!(r"C:\Windows\System32\{exe}")).args(args).creation_flags(CREATE_NO_WINDOW).output().is_ok_and(|o| o.status.success())
    }

    /// Bit thành công trong cột cuối của `auditpol /backup`.
    pub fn disabled(csv: &str) -> Vec<&'static str> {
        SUBCATEGORIES
            .into_iter()
            .filter(|g| !csv.lines().any(|l| l.to_ascii_uppercase().contains(g) && l.rsplit(',').next().and_then(|v| v.trim().parse::<u32>().ok()).is_some_and(|v| v & 1 == 1)))
            .collect()
    }

    pub fn enable(r: &Recorder) {
        let file = std::env::temp_dir().join(format!("dlp-audit-{}.csv", uuid::Uuid::new_v4()));
        let off = if run("auditpol.exe", &["/backup", &format!("/file:{}", file.display())]) {
            disabled(&String::from_utf8_lossy(&std::fs::read(&file).unwrap_or_default()).replace('\0', ""))
        } else {
            SUBCATEGORIES.to_vec()
        };
        let _ = std::fs::remove_file(&file);
        if !off.is_empty() {
            let failed: Vec<_> = off.iter().filter(|g| !run("auditpol.exe", &["/set", &format!("/subcategory:{g}"), "/success:enable"])).collect();
            r.event("agent.audit_policy_repaired", "AGENT", json!({"was_disabled": off, "failed": failed}));
        }
        run("wevtutil.exe", &["sl", "Microsoft-Windows-TaskScheduler/Operational", "/e:true"]);
    }
}

#[cfg(test)]
mod tests {
    use dlp_core::{
        chain::Stream,
        spool::{Limits, Spool},
    };

    use super::*;

    const ADD_ADMIN: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4732</EventID><TimeCreated SystemTime="2027-01-18T03:31:02.1Z"/><Security/></System><EventData><Data Name="MemberSid">S-1-5-18</Data><Data Name="TargetUserName">Administrators</Data><Data Name="TargetDomainName">Builtin</Data><Data Name="SubjectUserSid">S-1-5-21-1-2-3-1001</Data><Data Name="SubjectUserName">dat</Data><Data Name="SubjectDomainName">PC</Data></EventData></Event>"#;

    fn monitor() -> (tempfile::TempDir, Monitor) {
        let dir = tempfile::tempdir().unwrap();
        let spool = Spool::open(&dir.path().join("s.db"), &[1; 32], "may", Limits::default()).unwrap();
        (dir, Monitor::new(Recorder::quiet(spool)))
    }

    fn events(m: &Monitor) -> Vec<Value> {
        let b = m.recorder.spool().batch(Stream::Security, 999, usize::MAX).unwrap();
        b.map(|b| b.entries.iter().map(|e| serde_json::from_slice(e.payload.as_ref().unwrap()).unwrap()).collect()).unwrap_or_default()
    }

    fn state(v: &[(&str, &str)]) -> State {
        v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn event_log_names_the_actor_and_snapshot_gives_values() {
        let (_d, mut m) = monitor();
        m.compare(Group::Account, state(&[("admin:S-1-5-32", "a")]), vec![], "snapshot_diff");
        assert!(events(&m).is_empty(), "lần chụp đầu chỉ là mốc");
        let hint = parse("Security", ADD_ADMIN).unwrap();
        m.compare(Group::Account, state(&[("admin:S-1-5-32", "a"), ("admin:S-1-5-18", "SYSTEM")]), vec![hint], "event_log");
        let e = events(&m);
        assert_eq!(e.len(), 1, "một thay đổi chỉ ghi một event");
        let d = &e[0]["details"];
        assert_eq!((&d["old_value"], &d["new_value"], &d["record_event_id"]), (&Value::Null, &json!("SYSTEM"), &json!(4732)));
        assert_eq!(d["actor"], json!({"sid": "S-1-5-21-1-2-3-1001", "name": "PC\\dat", "confidence": "event"}));
    }

    #[test]
    fn unmatched_log_entry_is_still_recorded() {
        let (_d, mut m) = monitor();
        m.compare(Group::Account, State::new(), vec![], "snapshot_diff");
        m.compare(Group::Account, State::new(), vec![parse("Security", &ADD_ADMIN.replace("4732", "4724")).unwrap()], "event_log");
        assert_eq!(events(&m)[0]["details"]["new_value"], json!("password_reset"));
    }

    #[test]
    fn change_made_while_agent_was_off_is_found_after_restart() {
        let (dir, mut m) = monitor();
        m.compare(Group::Service, state(&[("a", "start=2")]), vec![], "snapshot_diff");
        drop(m);
        let spool = Spool::open(&dir.path().join("s.db"), &[1; 32], "may", Limits::default()).unwrap();
        let mut m = Monitor::new(Recorder::quiet(spool));
        m.compare(Group::Service, state(&[("a", "start=4")]), vec![], "snapshot_diff");
        let d = &events(&m)[0]["details"];
        assert_eq!((&d["old_value"], &d["new_value"], &d["detected_by"]), (&json!("start=2"), &json!("start=4"), &json!("snapshot_diff")));
    }

    #[test]
    fn reads_user_data_and_ignores_clock_drift() {
        let cleared = r#"<Event xmlns="x"><System><EventID>1102</EventID><TimeCreated SystemTime="t"/></System><UserData><LogFileCleared xmlns="y"><SubjectUserSid>S-1-5-21-9</SubjectUserSid><SubjectUserName>dat</SubjectUserName><SubjectDomainName>PC</SubjectDomainName></LogFileCleared></UserData></Event>"#;
        let d = standalone(&parse("Security", cleared).unwrap()).unwrap();
        assert_eq!((d.event_type.as_str(), &d.details["actor"]["name"]), ("system.event_log_cleared", &json!("PC\\dat")));
        let clock = |new: &str| {
            let xml = format!(r#"<Event><System><EventID>4616</EventID></System><EventData><Data Name="PreviousTime">2027-01-18T03:00:00.0000000Z</Data><Data Name="NewTime">{new}</Data></EventData></Event>"#);
            standalone(&parse("Security", &xml).unwrap()).is_some()
        };
        assert!(clock("2027-01-19T03:00:00.0000000Z") && !clock("2027-01-18T03:00:01.0000000Z"));
    }

    #[test]
    fn finds_disabled_audit_subcategories() {
        let row = |g: &str, v: u32| format!("PC,System,X,{g},Text,,{v}\n");
        let csv = row("{0cce9235-69ae-11d9-bed3-505054503030}", 1) + &row("{0cce9237-69ae-11d9-bed3-505054503030}", 0) + &row("{0cce9210-69ae-11d9-bed3-505054503030}", 3);
        assert_eq!(audit::disabled(&csv), ["{0CCE9237-69AE-11D9-BED3-505054503030}"]);
    }
}
