//! Bộ chấm điểm. Đây là bản cài đặt duy nhất: server chỉ lưu và phân phối luật, không tính lại điểm.

use std::collections::{HashMap, VecDeque};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::spool::Severity;

/// Sau chừng này điểm còn 1/e.
const FADE_MS: f64 = 30.0 * 60_000.0;
const NETWORK_CUT_MS: i64 = 10 * 60_000;
/// Điểm còn dưới mức này thì quên, không ảnh hưởng tổng đã làm tròn.
const FORGET: f64 = 0.05;
const MAX_COUNTED: u32 = 1000;
pub const HIGH: u32 = 60;
pub const CRITICAL: u32 = 85;
const HARD: u32 = 95;
/// Dưới mức này thì sự cố đang mở coi như lắng xuống; lần sau mở sự cố mới.
const CALM: u32 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Off,
    Observe,
    Enforce,
}

/// Điều kiện trên `details` của event. `field` là đường dẫn có dấu chấm.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum When {
    All { all: Vec<When> },
    Any { any: Vec<When> },
    /// Đúng từ lần thứ `count` trở đi trong cửa sổ, đếm riêng theo giá trị của `group_by`.
    Count { count: u32, within_s: u32, group_by: String },
    Eq { field: String, eq: Value },
    Gte { field: String, gte: i64 },
    Exists { field: String, exists: bool },
    Contains { field: String, contains: String },
    InList { field: String, in_list: String },
    ContainsList { field: String, contains_list: String },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub rule_id: String,
    pub version: u32,
    pub mode: Mode,
    pub on: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<When>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unless: Option<When>,
    pub base: u32,
    #[serde(default)]
    pub confirmed_exfil: bool,
    pub message: String,
}

impl When {
    fn check(&self, depth: u32, lists: &HashMap<String, Vec<String>>) -> Result<()> {
        ensure!(depth < 8, "điều kiện lồng quá sâu");
        match self {
            When::All { all: l } | When::Any { any: l } => {
                ensure!(!l.is_empty() && l.len() <= 20, "all/any phải có từ 1 đến 20 điều kiện");
                l.iter().try_for_each(|w| w.check(depth + 1, lists))
            }
            When::Count { count, within_s, .. } => {
                ensure!((1..=MAX_COUNTED).contains(count) && (1..=3600).contains(within_s), "count hoặc within_s ngoài khoảng");
                Ok(())
            }
            When::InList { in_list: l, .. } | When::ContainsList { contains_list: l, .. } => {
                ensure!(lists.contains_key(l), "không có danh sách {l}");
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

impl Rule {
    pub fn check(&self, lists: &HashMap<String, Vec<String>>) -> Result<()> {
        ensure!(!self.rule_id.is_empty() && !self.on.is_empty() && (1..=100).contains(&self.base), "luật {} thiếu rule_id, on, hoặc base ngoài 1–100", self.rule_id);
        self.when.iter().chain(&self.unless).try_for_each(|w| w.check(0, lists))
    }
}

/// Cách máy tự khóa. Mặc định không tự khóa.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoLock {
    pub auto_lock: bool,
    pub auto_hard: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LockLevel {
    Soft,
    Hard,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Match {
    pub rule_id: String,
    pub version: u32,
    pub mode: Mode,
    pub points_x100: u32,
}

/// Kết quả chấm một event.
#[derive(Clone, Debug, PartialEq)]
pub struct Verdict {
    pub severity: Severity,
    pub score: u32,
    pub rules: Vec<Match>,
    pub incident_id: Option<Uuid>,
    pub lock: Option<LockLevel>,
    /// Luật đủ điều kiện khóa nhưng còn ở `observe`: số liệu để quyết định có bật `enforce` không.
    pub would_lock: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Hit {
    version: u32,
    points: f64,
    at: i64,
    watcher: String,
    confirmed: bool,
    /// Tin do tiến trình quyền người dùng gửi thì giả được, không đủ căn cứ khóa cứng.
    trusted: bool,
    enforce: bool,
}

/// Phần phải còn sau khi agent bị kill hay máy khởi động lại, nếu không kill agent sẽ xóa được điểm.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct State {
    hits: HashMap<String, Hit>,
    incident: Option<Uuid>,
}

pub struct Scorer {
    rules: Vec<Rule>,
    lists: HashMap<String, Vec<String>>,
    auto: AutoLock,
    state: State,
    counts: HashMap<(String, String), VecDeque<i64>>,
    network_cut_at: Option<i64>,
}

fn lookup<'a>(details: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(details, |v, k| v.get(k)).filter(|v| !v.is_null())
}

fn text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or_default().to_lowercase()
}

pub fn level(score: u32) -> Severity {
    match score {
        CRITICAL.. => Severity::Critical,
        HIGH.. => Severity::High,
        CALM.. => Severity::Warning,
        _ => Severity::Info,
    }
}

impl Scorer {
    pub fn new(rules: Vec<Rule>, lists: HashMap<String, Vec<String>>, auto: AutoLock, state: State) -> Result<Scorer> {
        rules.iter().try_for_each(|r| r.check(&lists))?;
        let lists = lists.into_iter().map(|(k, v)| (k, v.into_iter().map(|s| s.to_lowercase()).collect())).collect();
        Ok(Scorer { rules, lists, auto, state, counts: HashMap::new(), network_cut_at: None })
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// Đổi luật mà giữ điểm đang có.
    pub fn replace(&mut self, rules: Vec<Rule>, lists: HashMap<String, Vec<String>>, auto: AutoLock) -> Result<()> {
        let mut state = self.state.clone();
        for (id, h) in &mut state.hits {
            // Luật vừa bị hạ xuống observe thì điểm cũ của nó cũng không được khóa máy nữa.
            h.enforce &= rules.iter().any(|r| r.rule_id == *id && r.mode == Mode::Enforce);
        }
        let cut = self.network_cut_at;
        *self = Scorer { network_cut_at: cut, ..Scorer::new(rules, lists, auto, state)? };
        Ok(())
    }

    pub fn network(&mut self, up: bool, now: i64) {
        // Có mạng lại vẫn tính trong 10 phút: rút cáp, chép, rồi cắm lại cho kín.
        if !up {
            self.network_cut_at = Some(now);
        }
    }

    pub fn score(&self, now: i64) -> u32 {
        // Đồng hồ bị chỉnh lùi thì coi như chưa trôi, không để điểm phình lên.
        let sum: f64 = self.state.hits.values().map(|h| h.points * decay(now - h.at)).sum();
        sum.round().min(100.0) as u32
    }

    fn holds(counts: &mut HashMap<(String, String), VecDeque<i64>>, lists: &HashMap<String, Vec<String>>, rule: &str, w: &When, d: &Value, now: i64) -> bool {
        match w {
            When::All { all } => all.iter().all(|w| Self::holds(counts, lists, rule, w, d, now)),
            When::Any { any } => any.iter().any(|w| Self::holds(counts, lists, rule, w, d, now)),
            When::Count { count, within_s, group_by } => {
                let seen = counts.entry((rule.into(), text(lookup(d, group_by)))).or_default();
                seen.push_back(now);
                while seen.len() > *count as usize || seen.front().is_some_and(|t| now - t > i64::from(*within_s) * 1000) {
                    seen.pop_front();
                }
                seen.len() >= *count as usize
            }
            When::Eq { field, eq } => lookup(d, field) == Some(eq),
            When::Gte { field, gte } => lookup(d, field).and_then(Value::as_i64).is_some_and(|n| n >= *gte),
            When::Exists { field, exists } => lookup(d, field).is_some() == *exists,
            When::Contains { field, contains } => text(lookup(d, field)).contains(&contains.to_lowercase()),
            When::InList { field, in_list } => {
                let v = text(lookup(d, field));
                !v.is_empty() && lists[in_list].contains(&v)
            }
            When::ContainsList { field, contains_list } => {
                let v = text(lookup(d, field));
                lists[contains_list].iter().any(|x| v.contains(x.as_str()))
            }
        }
    }

    /// `None` nếu event không khớp luật nào. `now` là mili giây Unix.
    pub fn judge(&mut self, event_type: &str, category: &str, details: &Value, now: i64) -> Option<Verdict> {
        let asset = match details.get("repo_class").and_then(Value::as_str) {
            Some("protected") => 1.5,
            Some("personal") => 0.2,
            _ => 1.0,
        };
        let context = if self.network_cut_at.is_some_and(|t| now - t <= NETWORK_CUT_MS) { 1.3 } else { 1.0 };
        let before = self.score(now);
        let mut matched = Vec::new();
        for r in &self.rules {
            if r.mode == Mode::Off || !r.on.iter().any(|t| t == event_type) {
                continue;
            }
            let mut holds = |w: &Option<When>, missing| w.as_ref().map_or(missing, |w| Self::holds(&mut self.counts, &self.lists, &r.rule_id, w, details, now));
            // Xét ngoại lệ trước để file ghi ra USB công ty không bị đếm.
            if holds(&r.unless, false) || !holds(&r.when, true) {
                continue;
            }
            let points = f64::from(r.base) * asset * context;
            let hit = Hit { version: r.version, points, at: now, watcher: category.into(), confirmed: r.confirmed_exfil, trusted: details.get("source").is_none(), enforce: r.mode == Mode::Enforce };
            matched.push(Match { rule_id: r.rule_id.clone(), version: r.version, mode: r.mode, points_x100: (points * 100.0).round() as u32 });
            // Mỗi luật chỉ giữ lần khớp nặng nhất, để 500 file không thành 500 lần cộng.
            let old = self.state.hits.get(&r.rule_id).map_or(0.0, |h| h.points * decay(now - h.at));
            if points >= old {
                self.state.hits.insert(r.rule_id.clone(), hit);
            }
        }
        if matched.is_empty() {
            return None;
        }
        self.state.hits.retain(|_, h| h.points * decay(now - h.at) >= FORGET);
        self.counts.retain(|_, seen| seen.back().is_some_and(|t| now - t < 3_600_000));
        let score = self.score(now);
        if before < CALM {
            self.state.incident = None;
        }
        if score >= HIGH && self.state.incident.is_none() {
            self.state.incident = Some(Uuid::now_v7());
        }
        let (lock, would_lock) = self.lock_level(score);
        Some(Verdict { severity: level(score), score, rules: matched, incident_id: self.state.incident, lock, would_lock })
    }

    fn lock_level(&self, score: u32) -> (Option<LockLevel>, bool) {
        let hits = || self.state.hits.values();
        let confirmed = hits().any(|h| h.confirmed);
        let two_watchers = hits().any(|a| hits().any(|b| a.watcher != b.watcher));
        if score < CRITICAL || !(confirmed || two_watchers) {
            return (None, false);
        }
        if !hits().all(|h| h.enforce) || !self.auto.auto_lock {
            return (None, true);
        }
        let hard = self.auto.auto_hard && score >= HARD && hits().any(|h| h.confirmed && h.trusted);
        (Some(if hard { LockLevel::Hard } else { LockLevel::Soft }), false)
    }
}

fn decay(elapsed_ms: i64) -> f64 {
    (-(elapsed_ms.max(0) as f64) / FADE_MS).exp()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const MIN: i64 = 60_000;

    fn scorer(mode: Mode, auto: AutoLock) -> Scorer {
        let mut rules: Vec<Rule> = serde_json::from_str(include_str!("../../../../shared-proto/rules/default-rules.json")).unwrap();
        rules.iter_mut().for_each(|r| r.mode = mode);
        let lists = [("usb_allow_serials", "USB-CONG-TY"), ("remote_tools", "teamviewer"), ("sync_software", "dropbox")].map(|(k, v)| (k.to_owned(), vec![v.to_owned()]));
        Scorer::new(rules, lists.into(), auto, State::default()).unwrap()
    }

    const SOFT: AutoLock = AutoLock { auto_lock: true, auto_hard: false };

    fn push(allowed: bool, class: &str) -> Value {
        json!({"destination_allowed": allowed, "repo_class": class})
    }

    /// Bảng ví dụ ở mục 5.2 của đặc tả.
    #[test]
    fn matches_the_specification_table() {
        let new = || scorer(Mode::Enforce, SOFT);
        let git = |allowed, class| new().judge("git.push", "GIT", &push(allowed, class), 0).map(|v| (v.score, v.severity));
        assert_eq!(git(true, "protected"), None, "đẩy lên máy chủ công ty");
        assert_eq!(git(false, "personal"), Some((12, Severity::Info)));
        assert_eq!(git(false, "protected"), Some((90, Severity::Critical)));

        let mut s = new();
        let zip = s.judge("file.archive_created", "FILE", &json!({"source_file_count": 300, "repo_class": "protected", "extension_mismatch": false}), 0).unwrap();
        assert_eq!((zip.score, zip.severity, zip.incident_id), (38, Severity::Warning, None));
        let usb = s.judge("usb.file_written", "USB", &json!({"matched_archive_seq": 7, "repo_class": "protected", "volume": "E:"}), 10 * MIN).unwrap();
        assert_eq!((usb.score, usb.severity, usb.lock), (94, Severity::Critical, Some(LockLevel::Soft)));
        assert!(usb.incident_id.is_some());
        let direct = |files| new().judge("usb.file_written", "USB", &json!({"source_file_count": files, "repo_class": "protected", "volume": "E:"}), 0).map(|v| v.score);
        assert_eq!((direct(19), direct(20)), (None, Some(68)), "nén thẳng ra USB cũng là ghi 20 file nguồn");

        let mut s = new();
        s.network(false, 0);
        s.network(true, MIN);
        let file = json!({"is_source_file": true, "repo_class": "protected", "volume": "E:"});
        let got: Vec<_> = (0..200).filter_map(|i| s.judge("usb.file_written", "USB", &file, 2 * MIN + i * 10)).collect();
        assert_eq!(got.len(), 181, "19 file đầu chưa đủ ngưỡng");
        assert!(got.iter().all(|v| v.score == 88 && v.severity == Severity::Critical), "200 file không được cộng 200 lần");
    }

    #[test]
    fn score_fades_and_incidents_close() {
        let mut s = scorer(Mode::Observe, SOFT);
        let first = s.judge("git.push", "GIT", &push(false, "protected"), 0).unwrap();
        assert_eq!(s.score(30 * MIN), 33);
        let again = s.judge("git.push", "GIT", &push(false, "protected"), 20 * MIN).unwrap();
        assert_eq!(again.incident_id, first.incident_id, "cùng một đợt là cùng sự cố");
        let later = s.judge("git.push", "GIT", &push(false, "protected"), 200 * MIN).unwrap();
        assert_ne!(later.incident_id, first.incident_id);
        assert_eq!(s.score(-1000 * MIN), 90, "chỉnh giờ lùi không làm điểm phình lên");
    }

    #[test]
    fn auto_lock_needs_every_condition() {
        let mut s = scorer(Mode::Observe, SOFT);
        let v = s.judge("git.push", "GIT", &push(false, "protected"), 0).unwrap();
        assert_eq!((v.lock, v.would_lock), (None, true), "observe chỉ ghi lại là sẽ khóa");
        let mut s = scorer(Mode::Enforce, AutoLock::default());
        assert_eq!(s.judge("git.push", "GIT", &push(false, "protected"), 0).unwrap().lock, None);
        // Một mình việc can thiệp agent, dù nặng, không đủ hai nguồn độc lập.
        let mut s = scorer(Mode::Enforce, AutoLock { auto_lock: true, auto_hard: true });
        s.network(false, 0);
        for w in ["system.event_log_cleared", "system.account_changed"] {
            let d = json!({"object": "admin:S-1", "new_value": if w.ends_with("cleared") { "cleared" } else { "x" }});
            let v = s.judge(w, "SYSTEM_CHANGE", &d, 0).unwrap();
            assert_eq!(v.lock, None);
        }
        assert!(s.score(0) >= CRITICAL);
        assert_eq!(s.judge("git.push", "GIT", &push(false, "protected"), 0).unwrap().lock, Some(LockLevel::Hard));
    }

    #[test]
    fn demoted_rule_cannot_lock_with_old_points() {
        let mut s = scorer(Mode::Enforce, SOFT);
        s.judge("file.archive_created", "FILE", &json!({"source_file_count": 300, "repo_class": "protected"}), 0);
        let mut rules = s.rules.clone();
        rules.iter_mut().find(|r| r.rule_id == "R-FILE-01").unwrap().mode = Mode::Observe;
        s.replace(rules, s.lists.clone(), SOFT).unwrap();
        let v = s.judge("usb.file_written", "USB", &json!({"matched_archive_seq": 7, "repo_class": "protected"}), 0).unwrap();
        assert!(v.score >= CRITICAL && v.lock.is_none() && v.would_lock);
    }

    #[test]
    fn exceptions_lists_and_system_rules() {
        let mut s = scorer(Mode::Observe, SOFT);
        let company = json!({"matched_archive_seq": 7, "usb": {"serial": "usb-cong-ty"}});
        assert_eq!(s.judge("usb.file_written", "USB", &company, 0), None);
        let id = |s: &mut Scorer, t: &str, d: Value| s.judge(t, "SYSTEM_CHANGE", &d, 0).map(|v| v.rules[0].rule_id.clone());
        assert_eq!(id(&mut s, "system.software_changed", json!({"object": "TeamViewer 15 [x]", "new_value": "15"})).as_deref(), Some("R-SYS-02"));
        assert_eq!(id(&mut s, "system.software_changed", json!({"object": "TeamViewer 15 [x]", "old_value": "14", "new_value": "15"})), None, "cập nhật không phải cài mới");
        assert_eq!(id(&mut s, "system.software_changed", json!({"object": "7-Zip", "new_value": "24"})), None);
        assert_eq!(id(&mut s, "system.firewall_changed", json!({"object": "StandardProfile.EnableFirewall", "old_value": "1", "new_value": "0"})).as_deref(), Some("R-SYS-01"));
        assert_eq!(id(&mut s, "system.firewall_changed", json!({"object": "StandardProfile.EnableFirewall", "old_value": "0", "new_value": "1"})), None);
    }

    #[test]
    fn state_survives_restart_and_bad_rules_are_refused() {
        let mut s = scorer(Mode::Enforce, SOFT);
        s.judge("git.push", "GIT", &push(false, "protected"), 0);
        let saved = serde_json::to_value(s.state()).unwrap();
        let back = Scorer::new(s.rules.clone(), s.lists.clone(), SOFT, serde_json::from_value(saved).unwrap()).unwrap();
        assert_eq!(back.score(0), 90);
        for bad in [
            json!({"rule_id": "X", "version": 1, "mode": "observe", "on": ["a"], "base": 10, "message": "", "when": {"field": "a", "in_list": "khong-co"}}),
            json!({"rule_id": "X", "version": 1, "mode": "observe", "on": ["a"], "base": 0, "message": ""}),
        ] {
            assert!(Scorer::new(vec![serde_json::from_value(bad).unwrap()], HashMap::new(), SOFT, State::default()).is_err());
        }
        assert!(serde_json::from_value::<When>(json!({"field": "a", "equals": 1})).is_err(), "viết sai tên phép so thì phải từ chối");
    }
}
