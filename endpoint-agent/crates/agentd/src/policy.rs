//! Policy giám sát và luật. Bản mặc định đóng trong chương trình; bản ký từ server thay thế nó.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

use anyhow::{Context, Result, bail, ensure};
use dlp_core::{
    chain, cmdline,
    rules::{AutoLock, Rule},
    web::{Categories, Category},
};
use serde::Deserialize;
use time::OffsetDateTime;

const DEFAULT: &str = include_str!("../../../../shared-proto/rules/default-policy.json");
const DEFAULT_RULES: &str = include_str!("../../../../shared-proto/rules/default-rules.json");
/// Nhãn nằm trong thông điệp được ký, để chữ ký policy không dùng lại được làm chữ ký lệnh khóa.
const SIGNED_AS: &[u8] = b"dlp-policy-v1\n";

/// Cách khóa máy, do policy_admin đặt.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Isolation {
    pub message: String,
    pub contact: String,
    /// Dải mạng còn được đi khi khóa mềm.
    pub internal_cidrs: Vec<String>,
    /// Địa chỉ server DLP: khi cô lập không có DNS.
    pub server_ips: Vec<IpAddr>,
}

/// Gói policy trên đường truyền, sau khi đã kiểm chữ ký.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    schema: String,
    version: u64,
    #[expect(dead_code, reason = "chỉ để người đọc gói biết, không dùng để quyết định")]
    issued_at: String,
    monitor: File,
    rules: Vec<Rule>,
    auto_lock: AutoLock,
    isolation: Isolation,
    #[serde(default)]
    exceptions: Vec<Exception>,
}

/// Mục được nới có thời hạn. Agent tự bỏ khi hết hạn để máy mất mạng cũng không được nới mãi.
#[derive(Deserialize)]
struct Exception {
    list: String,
    value: String,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

#[derive(Deserialize)]
struct File {
    git_remotes_allow: Vec<String>,
    transfer_hosts_allow: Vec<String>,
    workspaces: Vec<String>,
    protected_root_commits: HashSet<String>,
    usb_allow_serials: HashSet<String>,
    managed_browsers: Vec<String>,
    other_browsers: Vec<String>,
    private_apps: Vec<String>,
    exfil_apps: Vec<String>,
    remote_tools: Vec<String>,
    #[serde(default)]
    sync_software: Vec<String>,
    web_categories: Vec<Category>,
}

pub struct Policy {
    pub version: u64,
    /// Lúc ngoại lệ gần nhất hết hạn.
    next_expiry: Option<OffsetDateTime>,
    pub rules: Vec<Rule>,
    /// Danh sách mà luật tra được bằng `in_list`, `contains_list`.
    pub lists: HashMap<String, Vec<String>>,
    pub auto_lock: AutoLock,
    pub isolation: Isolation,
    pub git_remotes_allow: Vec<String>,
    pub transfer_hosts_allow: Vec<String>,
    pub protected_root_commits: HashSet<String>,
    pub usb_allow_serials: HashSet<String>,
    pub web: Categories,
    workspaces: Vec<String>,
    managed_browsers: Vec<String>,
    other_browsers: Vec<String>,
    private_apps: Vec<String>,
    exfil_apps: Vec<String>,
    remote_tools: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum App {
    ManagedBrowser,
    OtherBrowser,
    Exfil,
    RemoteTool,
}

impl Policy {
    pub fn parse(json: &str) -> Result<Policy> {
        Policy::build(serde_json::from_str(json)?, serde_json::from_str(DEFAULT_RULES)?)
    }

    fn from_bundle(payload: &[u8], now: OffsetDateTime) -> Result<Policy> {
        let mut b: Bundle = serde_json::from_slice(payload)?;
        ensure!(b.schema == "dlp.policy.v1", "không hiểu định dạng {}", b.schema);
        for c in &b.isolation.internal_cidrs {
            dlp_platform::wfp::parse_cidr(c)?;
        }
        let mut next_expiry = None;
        for e in b.exceptions.into_iter().filter(|e| e.expires_at > now) {
            next_expiry = next_expiry.into_iter().chain([e.expires_at]).min();
            match e.list.as_str() {
                "usb_allow_serials" => drop(b.monitor.usb_allow_serials.insert(e.value)),
                "git_remotes_allow" => b.monitor.git_remotes_allow.push(e.value),
                "transfer_hosts_allow" => b.monitor.transfer_hosts_allow.push(e.value),
                other => bail!("không nới được danh sách {other}"),
            }
        }
        Ok(Policy { next_expiry, version: b.version, auto_lock: b.auto_lock, isolation: b.isolation, ..Policy::build(b.monitor, b.rules)? })
    }

    fn build(f: File, rules: Vec<Rule>) -> Result<Policy> {
        let lists: HashMap<_, _> = [
            ("usb_allow_serials", f.usb_allow_serials.iter().cloned().collect()),
            ("remote_tools", f.remote_tools.clone()),
            ("sync_software", f.sync_software),
            ("git_remotes_allow", f.git_remotes_allow.clone()),
        ]
        .map(|(k, v)| (k.to_owned(), v))
        .into();
        rules.iter().try_for_each(|r| r.check(&lists))?;
        let lower = |v: Vec<String>| v.into_iter().map(|s| s.to_lowercase()).collect::<Vec<_>>();
        Ok(Policy {
            version: 0,
            next_expiry: None,
            rules,
            lists,
            auto_lock: AutoLock::default(),
            isolation: Isolation::default(),
            git_remotes_allow: f.git_remotes_allow,
            transfer_hosts_allow: f.transfer_hosts_allow,
            protected_root_commits: f.protected_root_commits,
            usb_allow_serials: f.usb_allow_serials,
            web: Categories::new(&f.web_categories),
            workspaces: lower(f.workspaces).into_iter().map(|w| w.trim_end_matches('\\').to_owned() + "\\").collect(),
            managed_browsers: lower(f.managed_browsers),
            other_browsers: lower(f.other_browsers),
            private_apps: lower(f.private_apps),
            exfil_apps: lower(f.exfil_apps),
            remote_tools: lower(f.remote_tools),
        })
    }

    /// Bản đặt trong thư mục dữ liệu (chỉ quản trị viên ghi được) thắng bản mặc định.
    pub fn load(override_file: &Path) -> Result<Policy> {
        match std::fs::read_to_string(override_file) {
            Ok(text) => Policy::parse(text.trim_start_matches('\u{feff}')),
            Err(_) => Policy::parse(DEFAULT),
        }
    }

    pub fn in_workspace(&self, path: &str) -> bool {
        let p = path.to_lowercase();
        self.workspaces.iter().any(|w| p.starts_with(w))
    }

    /// Phân loại theo tên file chạy. Đổi tên là lách được, nên chỉ dùng để ghi log, không để chặn.
    pub fn app(&self, image: &str) -> Option<App> {
        let p = cmdline::program(image);
        let exact = |l: &[String]| l.contains(&p);
        // Tên công cụ điều khiển từ xa hay kèm phiên bản: `TeamViewer_Setup_x64`, `vncviewer`.
        if self.remote_tools.iter().any(|t| p.contains(t.as_str())) {
            Some(App::RemoteTool)
        } else if exact(&self.managed_browsers) {
            Some(App::ManagedBrowser)
        } else if exact(&self.other_browsers) {
            Some(App::OtherBrowser)
        } else if exact(&self.exfil_apps) {
            Some(App::Exfil)
        } else {
            None
        }
    }

    pub fn is_private_app(&self, image: &str) -> bool {
        self.private_apps.contains(&cmdline::program(image))
    }
}

/// Policy đang dùng, đổi được khi agent đang chạy.
pub struct Policies {
    current: RwLock<Arc<Policy>>,
    file: PathBuf,
}

impl Policies {
    #[cfg(test)]
    pub fn fixed(p: Policy) -> Arc<Policies> {
        Arc::new(Policies { current: RwLock::new(Arc::new(p)), file: PathBuf::new() })
    }

    /// Mở gói đã nhận lần trước; chữ ký được kiểm lại vì file nằm trên đĩa. Không có hoặc hỏng thì dùng bản mặc định.
    pub fn open(dir: &Path, keys: &BTreeMap<String, Vec<u8>>) -> Result<Policies> {
        let file = dir.join("policy.bundle");
        let saved = std::fs::read(&file).ok().and_then(|b| {
            reread(&b, keys).inspect_err(|e| log::error!("gói policy trên đĩa: {e:#}")).ok()
        });
        let first = match saved {
            Some(p) => p,
            None => Policy::load(&dir.join("policy.json"))?,
        };
        Ok(Policies { current: RwLock::new(Arc::new(first)), file })
    }

    pub fn get(&self) -> Arc<Policy> {
        self.current.read().unwrap().clone()
    }

    /// Đọc lại gói đang dùng khi có ngoại lệ vừa hết hạn.
    pub fn expire(&self, keys: &BTreeMap<String, Vec<u8>>) -> Result<Option<Arc<Policy>>> {
        if self.get().next_expiry.is_none_or(|t| t > OffsetDateTime::now_utc()) {
            return Ok(None);
        }
        let p = Arc::new(reread(&std::fs::read(&self.file)?, keys)?);
        *self.current.write().unwrap() = p.clone();
        Ok(Some(p))
    }

    /// Nhận gói mới. Bản cũ hơn bị từ chối để không ai phát lại gói nới lỏng trước đây.
    pub fn install(&self, payload: &[u8], signature: &[u8], key_id: &str, keys: &BTreeMap<String, Vec<u8>>) -> Result<Arc<Policy>> {
        let p = Arc::new(verified(payload, signature, key_id, keys)?);
        let have = self.get().version;
        ensure!(p.version > have, "bản {} không mới hơn bản {have} đang dùng", p.version);
        crate::runtime::write_atomic(&self.file, &serde_json::to_vec(&(key_id, signature, payload))?)?;
        *self.current.write().unwrap() = p.clone();
        Ok(p)
    }
}

fn reread(saved: &[u8], keys: &BTreeMap<String, Vec<u8>>) -> Result<Policy> {
    let (key_id, signature, payload): (String, Vec<u8>, Vec<u8>) = serde_json::from_slice(saved)?;
    verified(&payload, &signature, &key_id, keys)
}

fn verified(payload: &[u8], signature: &[u8], key_id: &str, keys: &BTreeMap<String, Vec<u8>>) -> Result<Policy> {
    let key = keys.get(key_id).with_context(|| format!("không biết khóa ký {key_id}"))?;
    ensure!(chain::verify_ed25519(key, &[SIGNED_AS, payload].concat(), signature), "chữ ký policy sai");
    Policy::from_bundle(payload, OffsetDateTime::now_utc())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn only_newer_signed_bundles_are_accepted() {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[5; 32]);
        let keys = BTreeMap::from([("k1".to_owned(), key.verifying_key().to_bytes().to_vec())]);
        let bundle = |version: u64, rules: serde_json::Value| {
            serde_json::to_vec(&json!({"schema": "dlp.policy.v1", "version": version, "issued_at": "", "monitor": serde_json::from_str::<serde_json::Value>(DEFAULT).unwrap(), "rules": rules,
                "auto_lock": {"auto_lock": true, "auto_hard": false}, "isolation": {"message": "m", "contact": "c", "internal_cidrs": ["10.0.0.0/8"], "server_ips": ["10.0.0.5"]}}))
            .unwrap()
        };
        let sign = |p: &[u8], tag: &[u8]| key.sign(&[tag, p].concat()).to_bytes().to_vec();
        let dir = tempfile::tempdir().unwrap();
        let store = Policies::open(dir.path(), &keys).unwrap();
        assert_eq!(store.get().version, 0);
        let rules: serde_json::Value = serde_json::from_str(DEFAULT_RULES).unwrap();
        let two = bundle(2, rules.clone());
        assert!(store.install(&two, &sign(&two, b"dlp-command-v1\n"), "k1", &keys).is_err(), "chữ ký của lệnh không dùng được cho policy");
        assert!(store.install(&two, &sign(&two, SIGNED_AS), "k2", &keys).is_err());
        assert!(store.install(&two, &sign(&two, SIGNED_AS), "k1", &keys).unwrap().auto_lock.auto_lock);
        let one = bundle(1, rules);
        assert!(store.install(&one, &sign(&one, SIGNED_AS), "k1", &keys).is_err(), "không được quay về bản cũ");
        let bad = bundle(3, json!([{"rule_id": "X", "version": 1, "mode": "enforce", "on": ["a"], "base": 10, "message": "", "when": {"field": "a", "in_list": "khong-co"}}]));
        assert!(store.install(&bad, &sign(&bad, SIGNED_AS), "k1", &keys).is_err());
        assert_eq!(Policies::open(dir.path(), &keys).unwrap().get().version, 2, "khởi động lại vẫn giữ bản đã nhận");
        assert_eq!(Policies::open(dir.path(), &BTreeMap::new()).unwrap().get().version, 0, "file bị sửa hoặc khóa bị thu hồi thì về bản mặc định");
    }

    #[test]
    fn exceptions_end_on_time() {
        let at = |s: i64| OffsetDateTime::from_unix_timestamp(s).unwrap();
        let bundle = serde_json::to_vec(&json!({"schema": "dlp.policy.v1", "version": 1, "issued_at": "", "monitor": serde_json::from_str::<serde_json::Value>(DEFAULT).unwrap(), "rules": [],
            "auto_lock": {"auto_lock": false, "auto_hard": false}, "isolation": {"message": "", "contact": "", "internal_cidrs": [], "server_ips": []},
            "exceptions": [{"list": "usb_allow_serials", "value": "USB1", "reason": "bàn giao", "expires_at": "2026-01-01T00:00:00Z"}, {"list": "git_remotes_allow", "value": "git.doitac.vn", "reason": "", "expires_at": "2026-02-01T00:00:00Z"}]}))
        .unwrap();
        let new_year = 1_767_225_600;
        let before = Policy::from_bundle(&bundle, at(new_year - 1)).unwrap();
        assert!(before.usb_allow_serials.contains("USB1") && before.lists["usb_allow_serials"].contains(&"USB1".to_owned()));
        assert_eq!(before.next_expiry, Some(at(new_year)));
        let after = Policy::from_bundle(&bundle, at(new_year)).unwrap();
        assert!(!after.usb_allow_serials.contains("USB1") && after.git_remotes_allow.contains(&"git.doitac.vn".to_owned()));
    }

    #[test]
    fn default_policy_is_valid() {
        let p = Policy::parse(DEFAULT).unwrap();
        assert!(p.in_workspace(r"d:\SRC\a.rs") && !p.in_workspace(r"D:\src2\a.rs"));
        assert_eq!(p.app(r"C:\x\Telegram.exe"), Some(App::Exfil));
        assert_eq!(p.app("firefox.exe"), Some(App::OtherBrowser));
        assert_eq!(p.app("TeamViewer_Setup.exe"), Some(App::RemoteTool));
        assert_eq!(p.app("cargo.exe"), None);
        assert_eq!(p.web.lookup("www.vietcombank.com.vn").0, "banking");
        assert_eq!(p.web.lookup("gist.github.com").0, "paste_site");
        assert_eq!(p.web.lookup("notx.com").0, "uncategorized");
    }
}
