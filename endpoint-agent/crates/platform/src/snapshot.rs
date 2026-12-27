//! Ảnh chụp cấu hình hệ thống theo nhóm. So hai ảnh cho ra giá trị cũ và mới, kể cả với thay đổi xảy
//! ra lúc agent không chạy (Safe Mode, ổ đĩa gắn sang máy khác).

use std::{collections::BTreeMap, path::Path};

use windows::{
    Win32::{
        NetworkManagement::NetManagement::{
            FILTER_NORMAL_ACCOUNT, LOCALGROUP_MEMBERS_INFO_2, MAX_PREFERRED_LENGTH, NetApiBufferFree, NetLocalGroupGetMembers, NetUserEnum, UF_ACCOUNTDISABLE, USER_INFO_1,
        },
        Security::{
            Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW},
            LookupAccountSidW, PSID, SID_NAME_USE,
        },
    },
    core::{HSTRING, PWSTR, w},
};
use winreg::{
    HKEY, RegKey, RegValue,
    enums::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, RegType},
};

use crate::str::from_pwstr;

/// Tên đối tượng → giá trị ở dạng chữ.
pub type State = BTreeMap<String, String>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Group {
    Software,
    Service,
    Autorun,
    Task,
    Account,
    Defense,
    Firewall,
    Network,
    Certificate,
    Os,
}

impl Group {
    pub const ALL: [Group; 10] = [
        Group::Software,
        Group::Service,
        Group::Autorun,
        Group::Task,
        Group::Account,
        Group::Defense,
        Group::Firewall,
        Group::Network,
        Group::Certificate,
        Group::Os,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Group::Software => "software",
            Group::Service => "service",
            Group::Autorun => "autorun",
            Group::Task => "scheduled_task",
            Group::Account => "account",
            Group::Defense => "defender",
            Group::Firewall => "firewall",
            Group::Network => "network",
            Group::Certificate => "certificate",
            Group::Os => "os",
        }
    }

    /// Khóa registry dưới HKLM mà thay đổi ở đó nghĩa là nên chụp lại nhóm này ngay.
    pub fn watch_keys(self) -> &'static [&'static str] {
        match self {
            Group::Software => &[UNINSTALL, UNINSTALL32],
            Group::Service => &[SERVICES],
            Group::Autorun => &[RUN, RUN_ONCE, RUN32, RUN_ONCE32],
            Group::Task => &[r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree"],
            Group::Account => &[],
            Group::Defense => &[DEFENDER, DEFENDER_POLICY],
            Group::Firewall => &[FIREWALL],
            Group::Network => &[r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", r"SYSTEM\CurrentControlSet\Control\Terminal Server"],
            Group::Certificate => &[r"SOFTWARE\Microsoft\SystemCertificates\ROOT", r"SOFTWARE\Microsoft\EnterpriseCertificates\Root", r"SOFTWARE\Policies\Microsoft\SystemCertificates\Root"],
            Group::Os => &[r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation", r"SYSTEM\CurrentControlSet\Control\ComputerName"],
        }
    }

    pub fn capture(self) -> State {
        let mut s = State::new();
        match self {
            Group::Software => software(&mut s),
            Group::Service => services(&mut s),
            Group::Autorun => autoruns(&mut s),
            Group::Task => tasks(&mut s),
            Group::Account => accounts(&mut s),
            Group::Defense => defense(&mut s),
            Group::Firewall => firewall(&mut s),
            Group::Network => network(&mut s),
            Group::Certificate => certificates(&mut s),
            Group::Os => os(&mut s),
        }
        s
    }
}

const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const UNINSTALL32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
const RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
const RUN32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce";
const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";
const DEFENDER: &str = r"SOFTWARE\Microsoft\Windows Defender";
const DEFENDER_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";
const FIREWALL: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";

fn open(root: HKEY, path: &str) -> Option<RegKey> {
    RegKey::predef(root).open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY).ok()
}

fn hklm(path: &str) -> Option<RegKey> {
    open(HKEY_LOCAL_MACHINE, path)
}

fn text(v: &RegValue) -> String {
    match v.vtype {
        RegType::REG_BINARY | RegType::REG_NONE => hex::encode(&v.bytes[..v.bytes.len().min(64)]),
        _ => v.to_string().trim_matches('"').to_owned(),
    }
}

fn value(k: &RegKey, name: &str) -> Option<String> {
    k.get_raw_value(name).ok().map(|v| text(&v)).filter(|v| !v.is_empty())
}

fn copy(s: &mut State, prefix: &str, key: Option<RegKey>, names: &[&str]) {
    let Some(k) = key else { return };
    for n in names {
        if let Some(v) = value(&k, n) {
            s.insert(format!("{prefix}{n}"), v);
        }
    }
}

fn copy_all(s: &mut State, prefix: &str, key: Option<RegKey>) {
    let Some(k) = key else { return };
    for (n, v) in k.enum_values().flatten() {
        s.insert(format!("{prefix}{n}"), text(&v));
    }
}

fn subkeys(k: &RegKey) -> impl Iterator<Item = (String, RegKey)> {
    k.enum_keys().flatten().filter_map(|n| k.open_subkey_with_flags(&n, KEY_READ).ok().map(|s| (n, s)))
}

/// Hive của người dùng thật đang nạp: S-1-5-21-… hoặc S-1-12-1-… (Entra ID), bỏ `_Classes`.
fn users() -> impl Iterator<Item = String> {
    let is_user = |s: &String| (s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-")) && !s.ends_with("_Classes");
    RegKey::predef(HKEY_USERS).enum_keys().flatten().filter(is_user).collect::<Vec<_>>().into_iter()
}

fn software(s: &mut State) {
    let mut add = |root: Option<RegKey>, scope: &str| {
        let Some(root) = root else { return };
        for (id, k) in subkeys(&root) {
            // Bản vá và thành phần ẩn không phải phần mềm người dùng cài.
            if value(&k, "ParentKeyName").is_some() || value(&k, "SystemComponent").as_deref() == Some("1") {
                continue;
            }
            if let Some(name) = value(&k, "DisplayName") {
                let detail = [value(&k, "DisplayVersion"), value(&k, "Publisher")].into_iter().flatten().collect::<Vec<_>>().join(" | ");
                s.insert(format!("{scope}{name} [{id}]"), detail);
            }
        }
    };
    add(hklm(UNINSTALL), "");
    add(hklm(UNINSTALL32), "");
    for sid in users() {
        add(open(HKEY_USERS, &format!("{sid}\\{UNINSTALL}")), &format!("{sid}: "));
    }
}

fn services(s: &mut State) {
    let Some(root) = hklm(SERVICES) else { return };
    for (name, k) in subkeys(&root) {
        let Some(kind) = value(&k, "Type") else { continue };
        // Dịch vụ theo phiên có đuôi ngẫu nhiên (`_1a2b3`) đổi sau mỗi lần đăng nhập.
        if kind.parse::<u32>().is_ok_and(|t| t & 0x80 != 0) {
            continue;
        }
        let path = value(&k, "ImagePath").unwrap_or_default();
        let dll = k.open_subkey_with_flags("Parameters", KEY_READ).ok().and_then(|p| value(&p, "ServiceDll")).map(|d| format!(" dll={d}")).unwrap_or_default();
        s.insert(name, format!("start={} type={kind} account={} path={path}{dll}", value(&k, "Start").unwrap_or_default(), value(&k, "ObjectName").unwrap_or_default()));
    }
}

fn autoruns(s: &mut State) {
    for p in [RUN, RUN_ONCE, RUN32, RUN_ONCE32] {
        copy_all(s, &format!("HKLM\\{p}\\"), hklm(p));
    }
    let winlogon = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    copy(s, &format!("HKLM\\{winlogon}\\"), hklm(winlogon), &["Shell", "Userinit"]);
    let mut folders = vec![r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp".to_owned()];
    for sid in users() {
        for p in [RUN, RUN_ONCE] {
            copy_all(s, &format!("{sid}\\{p}\\"), open(HKEY_USERS, &format!("{sid}\\{p}")));
        }
        if let Some(profile) = hklm(&format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}")).and_then(|k| value(&k, "ProfileImagePath")) {
            folders.push(format!(r"{profile}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
        }
    }
    for f in folders {
        for e in std::fs::read_dir(&f).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.eq_ignore_ascii_case("desktop.ini") {
                s.insert(format!("{f}\\{name}"), e.metadata().map(|m| format!("{} byte", m.len())).unwrap_or_default());
            }
        }
    }
}

fn tasks(s: &mut State) {
    fn walk(dir: &Path, prefix: &str, s: &mut State) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = format!("{prefix}\\{}", e.file_name().to_string_lossy());
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                walk(&e.path(), &name, s);
            } else if let Ok(raw) = std::fs::read(e.path()) {
                s.insert(name, task_summary(&raw));
            }
        }
    }
    walk(Path::new(r"C:\Windows\System32\Tasks"), "", s);
}

/// Chỉ giữ thứ task sẽ chạy và dưới quyền ai; phần còn lại (lần chạy cuối, trigger) đổi liên tục.
fn task_summary(raw: &[u8]) -> String {
    let xml = if raw.starts_with(&[0xFF, 0xFE]) {
        String::from_utf16_lossy(&raw[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect::<Vec<_>>())
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };
    let all = |tag: &str| {
        let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
        xml.split(&open).skip(1).filter_map(|p| p.split_once(&close)).map(|(v, _)| v.trim().to_owned()).collect::<Vec<_>>().join("; ")
    };
    ["Command", "Arguments", "ClassId", "UserId", "RunLevel"].iter().map(|t| (t, all(t))).filter(|(_, v)| !v.is_empty()).map(|(t, v)| format!("{t}={v}")).collect::<Vec<_>>().join(" ")
}

fn accounts(s: &mut State) {
    unsafe {
        let (mut buf, mut read, mut total) = (std::ptr::null_mut(), 0, 0);
        if NetUserEnum(None, 1, FILTER_NORMAL_ACCOUNT, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, None) == 0 && !buf.is_null() {
            for u in std::slice::from_raw_parts(buf.cast::<USER_INFO_1>(), read as usize) {
                let state = if u.usri1_flags.0 & UF_ACCOUNTDISABLE.0 != 0 { "disabled" } else { "enabled" };
                s.insert(format!("user:{}", from_pwstr(u.usri1_name)), state.into());
            }
        }
        if !buf.is_null() {
            NetApiBufferFree(Some(buf.cast_const().cast()));
        }
        // Tên nhóm đổi theo ngôn ngữ Windows nên phải tra từ SID.
        for (sid, label) in [(w!("S-1-5-32-544"), "admin"), (w!("S-1-5-32-555"), "remote_desktop_user")] {
            let mut group = PSID::default();
            if ConvertStringSidToSidW(sid, &mut group).is_err() {
                continue;
            }
            let Some((_, name)) = account_name(group) else { continue };
            let mut buf = std::ptr::null_mut();
            if NetLocalGroupGetMembers(None, &HSTRING::from(name), 2, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, None) == 0 && !buf.is_null() {
                for m in std::slice::from_raw_parts(buf.cast::<LOCALGROUP_MEMBERS_INFO_2>(), read as usize) {
                    s.insert(format!("{label}:{}", sid_string(m.lgrmi2_sid)), from_pwstr(m.lgrmi2_domainandname));
                }
            }
            if !buf.is_null() {
                NetApiBufferFree(Some(buf.cast_const().cast()));
            }
        }
    }
}

/// `(miền, tên)` của một SID.
pub fn account_name(sid: PSID) -> Option<(String, String)> {
    let (mut name, mut domain, mut kind) = ([0u16; 256], [0u16; 256], SID_NAME_USE::default());
    let (mut n, mut d) = (name.len() as u32, domain.len() as u32);
    unsafe { LookupAccountSidW(None, sid, Some(PWSTR(name.as_mut_ptr())), &mut n, Some(PWSTR(domain.as_mut_ptr())), &mut d, &mut kind) }.ok()?;
    Some((crate::str::wide(&domain), crate::str::wide(&name)))
}

pub fn sid_string(sid: PSID) -> String {
    let mut p = PWSTR::null();
    unsafe {
        if ConvertSidToStringSidW(sid, &mut p).is_err() {
            return String::new();
        }
        from_pwstr(p)
    }
}

fn defense(s: &mut State) {
    for (scope, root) in [("", DEFENDER), ("policy.", DEFENDER_POLICY)] {
        copy(s, scope, hklm(root), &["DisableAntiSpyware", "DisableAntiVirus"]);
        copy(
            s,
            &format!("{scope}realtime."),
            hklm(&format!(r"{root}\Real-Time Protection")),
            &["DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableOnAccessProtection", "DisableIOAVProtection", "DisableScriptScanning"],
        );
        copy(s, &format!("{scope}features."), hklm(&format!(r"{root}\Features")), &["TamperProtection"]);
        for kind in ["Paths", "Extensions", "Processes"] {
            copy_all(s, &format!("{scope}exclusion.{kind}."), hklm(&format!(r"{root}\Exclusions\{kind}")));
        }
    }
}

fn firewall(s: &mut State) {
    for p in ["DomainProfile", "StandardProfile", "PublicProfile"] {
        copy(s, &format!("{p}."), hklm(&format!(r"{FIREWALL}\{p}")), &["EnableFirewall", "DefaultInboundAction", "DefaultOutboundAction"]);
    }
    copy_all(s, "rule.", hklm(&format!(r"{FIREWALL}\FirewallRules")));
    // Ứng dụng Store tự thêm và gỡ luật mỗi lần cập nhật.
    s.retain(|_, v| !v.contains("|PFN=") && !v.contains("|LUOwn="));
}

fn network(s: &mut State) {
    let hosts = std::fs::read_to_string(r"C:\Windows\System32\drivers\etc\hosts").unwrap_or_default();
    for line in hosts.lines().map(|l| l.split('#').next().unwrap_or_default().split_whitespace().collect::<Vec<_>>().join(" ")).filter(|l| !l.is_empty()) {
        s.insert(format!("hosts:{line}"), "present".into());
    }
    copy(s, "remote_desktop.", hklm(r"SYSTEM\CurrentControlSet\Control\Terminal Server"), &["fDenyTSConnections"]);
    let class = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}";
    if let Some(root) = hklm(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces") {
        for (guid, k) in subkeys(&root) {
            let Some(name) = hklm(&format!(r"{class}\{guid}\Connection")).and_then(|c| value(&c, "Name")) else { continue };
            s.insert(format!("adapter:{name}"), "present".into());
            // IP do DHCP cấp đổi liên tục nên không tính; chỉ cấu hình tay mới là thay đổi hệ thống.
            for n in ["NameServer", "IPAddress", "DefaultGateway", "EnableDHCP"] {
                if let Some(v) = value(&k, n) {
                    s.insert(format!("adapter:{name}.{n}"), v);
                }
            }
        }
    }
    let internet = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    for sid in users() {
        copy(s, &format!("{sid}: proxy."), open(HKEY_USERS, &format!("{sid}\\{internet}")), &["ProxyEnable", "ProxyServer", "AutoConfigURL"]);
    }
}

fn certificates(s: &mut State) {
    let mut add = |scope: &str, key: Option<RegKey>| {
        let Some(k) = key else { return };
        for (thumb, c) in subkeys(&k) {
            let subject = c.get_raw_value("Blob").ok().and_then(|b| certificate_subject(&b.bytes)).unwrap_or_default();
            s.insert(format!("{scope}:{thumb}"), subject);
        }
    };
    add("machine", hklm(r"SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates"));
    add("enterprise", hklm(r"SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates"));
    add("policy", hklm(r"SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates"));
    for sid in users() {
        add(&sid, open(HKEY_USERS, &format!(r"{sid}\Software\Microsoft\SystemCertificates\Root\Certificates")));
    }
}

/// Blob là dãy (id u32, dự trữ u32, độ dài u32, dữ liệu); id 32 là chứng chỉ DER.
fn certificate_subject(mut b: &[u8]) -> Option<String> {
    let int = |b: &[u8], at: usize| Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?));
    loop {
        let (id, len) = (int(b, 0)?, int(b, 8)? as usize);
        let data = b.get(12..12 + len)?;
        if id == 32 {
            return x509_parser::parse_x509_certificate(data).ok().map(|(_, c)| c.subject().to_string());
        }
        b = &b[12 + len..];
    }
}

fn os(s: &mut State) {
    copy(s, "windows.", hklm(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"), &["DisplayVersion", "CurrentBuild", "UBR", "EditionID"]);
    copy(s, "computer.", hklm(r"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName"), &["ComputerName"]);
    copy(s, "timezone.", hklm(r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation"), &["TimeZoneKeyName"]);
    copy(s, "secureboot.", hklm(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State"), &["UEFISecureBootEnabled"]);
}

#[derive(Debug, PartialEq, Eq)]
pub struct Change {
    pub object: String,
    pub old: Option<String>,
    pub new: Option<String>,
}

pub fn diff(old: &State, new: &State) -> Vec<Change> {
    let changed = new.iter().filter(|(k, v)| old.get(*k) != Some(v)).map(|(k, v)| Change { object: k.clone(), old: old.get(k).cloned(), new: Some(v.clone()) });
    let removed = old.iter().filter(|(k, _)| !new.contains_key(*k)).map(|(k, v)| Change { object: k.clone(), old: Some(v.clone()), new: None });
    changed.chain(removed).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_old_and_new() {
        let s = |v: &[(&str, &str)]| v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<State>();
        let got = diff(&s(&[("a", "1"), ("b", "2"), ("c", "3")]), &s(&[("a", "1"), ("b", "9"), ("d", "4")]));
        let want = |o: &str, old: Option<&str>, new: Option<&str>| Change { object: o.into(), old: old.map(Into::into), new: new.map(Into::into) };
        assert_eq!(got, [want("b", Some("2"), Some("9")), want("d", None, Some("4")), want("c", Some("3"), None)]);
    }

    /// Chỉ đọc cấu hình máy đang chạy test, không sửa gì. Hai lần chụp liền nhau phải giống nhau,
    /// nếu không agent sẽ báo thay đổi giả liên tục.
    #[test]
    fn capture_is_stable() {
        for g in Group::ALL {
            let first = g.capture();
            assert_eq!(diff(&first, &g.capture()), [], "{g:?}");
            if !matches!(g, Group::Autorun | Group::Task | Group::Defense) {
                assert!(!first.is_empty(), "{g:?} rỗng");
            }
        }
    }

    #[test]
    fn reads_task_command() {
        let xml = "<Task><Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals><Actions><Exec><Command>a.exe</Command><Arguments>-x</Arguments></Exec></Actions></Task>";
        let utf16: Vec<u8> = [0xFF, 0xFE].into_iter().chain(xml.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        assert_eq!(task_summary(&utf16), "Command=a.exe Arguments=-x UserId=S-1-5-18");
        assert_eq!(task_summary(xml.as_bytes()), task_summary(&utf16));
    }
}
