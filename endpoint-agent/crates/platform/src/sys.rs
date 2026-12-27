//! Các truy vấn hệ thống nhỏ: phiên đăng nhập, tiến trình, serial máy, chữ ký file, đường dẫn.

use std::{
    collections::HashMap,
    mem::size_of,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use dlp_link::pb::{Disk, Hardware, MachineInfo};
use windows::{
    Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation},
    Win32::{
        Foundation::{CloseHandle, HANDLE, HLOCAL, HWND, LocalFree, WAIT_OBJECT_0},
        NetworkManagement::{
            IpHelper::{GetBestInterfaceEx, GetIfEntry2, MIB_IF_ROW2},
            Ndis::IfOperStatusUp,
        },
        Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6},
        Security::{
            Authorization::ConvertStringSidToSidW,
            Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW},
            DuplicateTokenEx, GetTokenInformation, PSID, SecurityImpersonation, SetTokenInformation, TokenSessionId, TOKEN_ALL_ACCESS, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenPrimary,
            TokenUser,
            WinTrust::{
                WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE,
                WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
                WTHelperProvDataFromStateData, WinVerifyTrust,
            },
        },
        Storage::FileSystem::QueryDosDeviceW,
        System::{
            Diagnostics::{
                Debug::ReadProcessMemory,
                ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS},
            },
            Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
            ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
            RemoteDesktop::{
                WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS, WTS_SESSION_INFOW, WTSActive, WTSDisconnectSession, WTSDomainName, WTSEnumerateSessionsW, WTSFreeMemory,
                WTSQuerySessionInformationW, WTSQueryUserToken, WTSUserName,
            },
            SystemInformation::{GetPhysicallyInstalledSystemMemory, GetSystemFirmwareTable, GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX, RSMB},
            Threading::{
                CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, GetCurrentThread, GetThreadPriority, HIGH_PRIORITY_CLASS, PROCESS_CREATION_FLAGS, SetThreadPriority, THREAD_PRIORITY,
                THREAD_PRIORITY_ABOVE_NORMAL, THREAD_PRIORITY_HIGHEST, GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_BASIC_INFORMATION,
                PROCESS_INFORMATION, PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, PROCESS_VM_READ, QueryFullProcessImageNameW, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
            },
        },
    },
    core::{HSTRING, PCWSTR, PWSTR},
};

use crate::{
    snapshot::{account_name, sid_string},
    str::wide,
};

pub struct Handle(pub HANDLE);

unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}

pub fn uptime_ms() -> u64 {
    unsafe { GetTickCount64() }
}

fn hklm(path: &str) -> Option<winreg::RegKey> {
    winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE).open_subkey_with_flags(path, winreg::enums::KEY_READ | winreg::enums::KEY_WOW64_64KEY).ok()
}

pub fn read_config(key: &str, name: &str) -> Option<String> {
    hklm(key)?.get_value::<String, _>(name).ok().filter(|v| !v.is_empty())
}

pub fn delete_config(key: &str, name: &str) {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY};
    if let Ok(k) = winreg::RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(key, KEY_SET_VALUE | KEY_WOW64_64KEY) {
        let _ = k.delete_value(name);
    }
}

fn machine_guid() -> String {
    hklm(r"SOFTWARE\Microsoft\Cryptography").and_then(|k| k.get_value("MachineGuid").ok()).unwrap_or_default()
}

/// Cố định trong một lần khởi động, khác nhau giữa các lần: Windows tăng bộ đếm `BootId` mỗi lần bật máy.
pub fn boot_id() -> uuid::Uuid {
    let n: u32 = hklm(r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters").and_then(|k| k.get_value("BootId").ok()).unwrap_or(0);
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, format!("{}/{n}", machine_guid()).as_bytes())
}

pub fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

pub fn os_version() -> String {
    let Some(k) = hklm(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") else { return String::new() };
    let build: String = k.get_value("CurrentBuild").unwrap_or_default();
    format!("10.0.{build}.{}", k.get_value::<u32, _>("UBR").unwrap_or(0))
}

/// Hãng, đời máy và người đang dùng, để người quản lý nhận ra máy mà không phải tự nhập.
pub fn machine_info() -> MachineInfo {
    let (manufacturer, model) = make_and_model(|name| read_config(r"HARDWARE\DESCRIPTION\System\BIOS", name).unwrap_or_default());
    let mut all = sessions();
    all.sort_by_key(|s| !s.active);
    // Windows ghi lại người đăng nhập gần nhất kèm tên hiển thị, kể cả tài khoản domain khi máy không nối được domain.
    let last = |name| read_config(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI", name).unwrap_or_default();
    let (last_account, last_name) = (last("LastLoggedOnSAMUser"), last("LastLoggedOnDisplayName"));
    let logon_account = all.into_iter().next().map_or_else(|| last_account.clone(), |s| s.user);
    let logon_name = if logon_account.eq_ignore_ascii_case(&last_account) { last_name } else { String::new() };
    MachineInfo { hostname: hostname(), manufacturer, model, logon_account, logon_name, hardware: Some(hardware()) }
}

fn hardware() -> Hardware {
    let windows = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let get = |name| read_config(windows, name).unwrap_or_default();
    Hardware {
        cpu: read_config(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString").unwrap_or_default().trim().to_owned(),
        threads: std::thread::available_parallelism().map_or(0, |n| n.get() as u32),
        ram_mb: ram_mb(),
        disks: crate::usb::internal_disks().into_iter().map(|(model, size_gb)| Disk { model, size_gb }).collect(),
        gpus: gpus(),
        os_name: windows_name(&get("ProductName"), get("CurrentBuild").parse().unwrap_or(0), &get("DisplayVersion")),
    }
}

/// Dung lượng ghi trên thanh RAM. Máy ảo và vài BIOS không khai báo thanh nào thì lấy phần Windows dùng được, thấp hơn một chút.
fn ram_mb() -> u32 {
    let mut kb = 0;
    if unsafe { GetPhysicallyInstalledSystemMemory(&mut kb) }.is_ok() && kb > 0 {
        return (kb / 1024) as u32;
    }
    usable_mb()
}

fn usable_mb() -> u32 {
    let mut m = MEMORYSTATUSEX { dwLength: size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
    if unsafe { GlobalMemoryStatusEx(&mut m) }.is_ok() { (m.ullTotalPhys >> 20) as u32 } else { 0 }
}

/// Windows 11 vẫn tự ghi `ProductName` là "Windows 10", phải nhìn số build.
fn windows_name(product: &str, build: u32, release: &str) -> String {
    let product = if build >= 22000 { product.replacen("Windows 10", "Windows 11", 1) } else { product.to_owned() };
    format!("{product} {release}").trim().to_owned()
}

fn gpus() -> Vec<String> {
    let Some(class) = hklm(r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}") else { return Vec::new() };
    let mut names: Vec<String> = class
        .enum_keys()
        .flatten()
        .filter_map(|k| class.open_subkey(k).ok())
        // Card thật nằm trên bus PCI; màn hình ảo của phần mềm điều khiển từ xa thì không.
        .filter(|k| k.get_value::<String, _>("MatchingDeviceId").is_ok_and(|id| id.to_ascii_lowercase().starts_with("pci")))
        .filter_map(|k| k.get_value("DriverDesc").ok())
        .collect();
    names.sort();
    names.dedup();
    names
}

fn make_and_model(read: impl Fn(&str) -> String) -> (String, String) {
    let get = |name| Some(read(name).trim().to_owned()).filter(|v| !placeholder(v));
    let make = get("SystemManufacturer").or_else(|| get("BaseBoardManufacturer")).unwrap_or_default();
    // Lenovo ghi mã số vào tên sản phẩm, còn tên bán hàng nằm ở `SystemVersion`.
    let lenovo = make.eq_ignore_ascii_case("lenovo").then(|| get("SystemVersion")).flatten();
    let model = lenovo.or_else(|| get("SystemProductName")).or_else(|| get("BaseBoardProduct")).unwrap_or_default();
    (make, model)
}

/// Chữ mẫu nhà sản xuất quên thay.
fn placeholder(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    s.is_empty() || ["to be filled", "default string", "system manufacturer", "system product name", "system version", "system serial", "not specified", "not applicable", "o.e.m", "none"].iter().any(|p| l.contains(p))
}

/// Serial trong SMBIOS; máy ráp thường để trống hoặc ghi chữ mẫu, khi đó dùng MachineGuid.
pub fn serial_number() -> String {
    let len = unsafe { GetSystemFirmwareTable(RSMB, 0, None) } as usize;
    let mut buf = vec![0u8; len];
    unsafe { GetSystemFirmwareTable(RSMB, 0, Some(&mut buf)) };
    smbios_serial(buf.get(8..).unwrap_or_default()).unwrap_or_else(|| format!("GUID-{}", machine_guid()))
}

fn smbios_serial(mut t: &[u8]) -> Option<String> {
    while t.len() >= 4 {
        let (kind, len) = (t[0], usize::from(t[1]));
        let strings = t.get(len..)?;
        let end = strings.windows(2).position(|w| w == [0, 0])? + 2;
        if kind == 1 {
            let index = usize::from(*t.get(7)?);
            let s = strings[..end].split(|b| *b == 0).nth(index.checked_sub(1)?)?;
            let s = String::from_utf8_lossy(s).trim().to_owned();
            let junk = s.len() < 4 || placeholder(&s) || s.contains("123456789") || s.bytes().all(|b| b == b'0');
            return (!junk).then_some(s);
        }
        t = &t[len + end..];
    }
    None
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserSession {
    pub id: u32,
    pub user: String,
    pub active: bool,
}

fn session_text(id: u32, class: WTS_INFO_CLASS) -> String {
    let (mut p, mut n) = (PWSTR::null(), 0);
    unsafe {
        if WTSQuerySessionInformationW(Some(WTS_CURRENT_SERVER_HANDLE), id, class, &mut p, &mut n).is_err() {
            return String::new();
        }
        let s = crate::str::from_pwstr(p);
        WTSFreeMemory(p.0.cast());
        s
    }
}

pub fn session_user(id: u32) -> Option<String> {
    let user = session_text(id, WTSUserName);
    (!user.is_empty()).then(|| format!("{}\\{user}", session_text(id, WTSDomainName)))
}

/// Các phiên có người đăng nhập, kể cả phiên đang khóa hoặc ngắt kết nối.
pub fn sessions() -> Vec<UserSession> {
    let (mut p, mut n) = (std::ptr::null_mut::<WTS_SESSION_INFOW>(), 0);
    unsafe {
        if WTSEnumerateSessionsW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut p, &mut n).is_err() {
            return Vec::new();
        }
        let out = std::slice::from_raw_parts(p, n as usize)
            .iter()
            .filter_map(|s| Some(UserSession { id: s.SessionId, user: session_user(s.SessionId)?, active: s.State == WTSActive }))
            .collect();
        WTSFreeMemory(p.cast());
        out
    }
}

pub struct Child {
    process: Handle,
    pub pid: u32,
}

impl Child {
    pub fn running(&self) -> bool {
        unsafe { WaitForSingleObject(self.process.0, 0) != WAIT_OBJECT_0 }
    }

    /// Mã thoát, hoặc `None` nếu quá giờ vẫn chưa xong.
    pub fn wait(&self, limit: std::time::Duration) -> Option<u32> {
        let mut code = 0;
        unsafe {
            if WaitForSingleObject(self.process.0, limit.as_millis() as u32) != WAIT_OBJECT_0 {
                return None;
            }
            GetExitCodeProcess(self.process.0, &mut code).ok()?;
        }
        Some(code)
    }

    pub fn kill(&self) {
        let _ = unsafe { TerminateProcess(self.process.0, 0) };
    }
}

/// Chạy `exe` bằng tài khoản của người đang ngồi ở phiên đó. Chỉ gọi được từ SYSTEM.
pub fn spawn_in_session(session: u32, exe: &Path, args: &str, priority: u32) -> Result<Child> {
    let mut token = HANDLE::default();
    unsafe { WTSQueryUserToken(session, &mut token) }.context("lấy token người dùng")?;
    let token = primary(&Handle(token))?;
    spawn_as(&token, exe, args, priority)
}

/// Máy có đường ra mạng không: có tuyến, và cổng mạng của tuyến đó đang cắm. Rút cáp xong Windows còn giữ
/// bảng định tuyến hơn 20 giây, nên chỉ hỏi tuyến thì không thấy cáp vừa bị rút.
pub fn online() -> bool {
    // Địa chỉ dành cho tài liệu. UDP `connect` chỉ tra bảng định tuyến, không gửi gói nào.
    let v4 = SOCKADDR_IN { sin_family: AF_INET, sin_addr: std::net::Ipv4Addr::new(192, 0, 2, 1).into(), ..Default::default() };
    let v6 = SOCKADDR_IN6 { sin6_family: AF_INET6, sin6_addr: std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(), ..Default::default() };
    let routed = |to: &str, from: &str| std::net::UdpSocket::bind(from).and_then(|s| s.connect(to)).is_ok();
    (routed("192.0.2.1:9", "0.0.0.0:0") && plugged((&raw const v4).cast())) || (routed("[2001:db8::1]:9", "[::]:0") && plugged((&raw const v6).cast()))
}

/// Không hỏi được thì coi như đang cắm, để không tính oan là rút mạng.
fn plugged(to: *const SOCKADDR) -> bool {
    unsafe {
        let mut row = MIB_IF_ROW2::default();
        if GetBestInterfaceEx(to, &mut row.InterfaceIndex) != 0 || GetIfEntry2(&mut row).0 != 0 {
            return true;
        }
        row.OperStatus == IfOperStatusUp
    }
}

/// Nâng ưu tiên của luồng đang chạy cho tới khi biến này bị bỏ.
pub struct Raised(i32);

impl Raised {
    /// Cho việc khóa máy và cô lập mạng.
    pub fn urgent() -> Raised {
        Raised::to(THREAD_PRIORITY_HIGHEST)
    }

    /// Cho các luồng theo dõi: máy bận không được làm chúng bỏ sót hay báo trễ.
    pub fn above_normal() -> Raised {
        Raised::to(THREAD_PRIORITY_ABOVE_NORMAL)
    }

    fn to(p: THREAD_PRIORITY) -> Raised {
        unsafe {
            let old = GetThreadPriority(GetCurrentThread());
            let _ = SetThreadPriority(GetCurrentThread(), p);
            Raised(old)
        }
    }
}

impl Drop for Raised {
    fn drop(&mut self) {
        let _ = unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY(self.0)) };
    }
}

/// Việc khóa máy phải chen được trước chương trình đang chiếm hết CPU.
pub const URGENT: u32 = HIGH_PRIORITY_CLASS.0;

/// Chạy `exe` bằng chính quyền SYSTEM của tiến trình này, nhưng trong phiên của người dùng.
pub fn spawn_system_in_session(session: u32, exe: &Path, args: &str) -> Result<Child> {
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut token) }?;
    let token = primary(&Handle(token))?;
    unsafe { SetTokenInformation(token.0, TokenSessionId, (&raw const session).cast(), size_of::<u32>() as u32) }.context("đặt phiên cho token SYSTEM")?;
    spawn_as(&token, exe, args, URGENT)
}

fn primary(token: &Handle) -> Result<Handle> {
    let mut out = HANDLE::default();
    unsafe { DuplicateTokenEx(token.0, TOKEN_ALL_ACCESS, None, SecurityImpersonation, TokenPrimary, &mut out) }?;
    Ok(Handle(out))
}

fn spawn_as(token: &Handle, exe: &Path, args: &str, priority: u32) -> Result<Child> {
    unsafe {
        let mut env = std::ptr::null_mut();
        CreateEnvironmentBlock(&mut env, Some(token.0), false)?;
        let mut desktop: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();
        let startup = STARTUPINFOW { cb: size_of::<STARTUPINFOW>() as u32, lpDesktop: PWSTR(desktop.as_mut_ptr()), ..Default::default() };
        let mut info = PROCESS_INFORMATION::default();
        let mut line: Vec<u16> = format!("\"{}\" {args}\0", exe.display()).encode_utf16().collect();
        // Đường dẫn truyền riêng nên dấu cách trong "Program Files" không bị hiểu nhầm.
        let r = CreateProcessAsUserW(
            Some(token.0),
            &HSTRING::from(exe),
            Some(PWSTR(line.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | PROCESS_CREATION_FLAGS(priority),
            Some(env),
            PCWSTR::null(),
            &startup,
            &mut info,
        );
        let _ = DestroyEnvironmentBlock(env);
        r.context("chạy tiến trình trong phiên người dùng")?;
        drop(Handle(info.hThread));
        Ok(Child { process: Handle(info.hProcess), pid: info.dwProcessId })
    }
}

pub fn terminate(pid: u32) -> Result<()> {
    let p = Handle(unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }?);
    Ok(unsafe { TerminateProcess(p.0, 1) }?)
}

pub fn disconnect_session(id: u32) -> Result<()> {
    Ok(unsafe { WTSDisconnectSession(Some(WTS_CURRENT_SERVER_HANDLE), id, false) }?)
}

fn open_process(pid: u32) -> Option<Handle> {
    unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok().map(Handle)
}

pub fn image_path(pid: u32) -> Option<String> {
    let h = open_process(pid)?;
    let mut buf = [0u16; 1024];
    let mut n = buf.len() as u32;
    unsafe { QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut n) }.ok()?;
    Some(String::from_utf16_lossy(&buf[..n as usize]))
}

/// Thư mục hiện hành của tiến trình khác, đọc từ PEB của nó. Cần để biết `git push` chạy trong kho nào.
pub fn current_dir(pid: u32) -> Option<PathBuf> {
    /// Vị trí trong PEB 64 bit, không đổi từ Windows Vista tới 11.
    const PROCESS_PARAMETERS: usize = 0x20;
    const CURRENT_DIRECTORY: usize = 0x38;
    unsafe {
        let h = Handle(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid).ok()?);
        let (mut info, mut n) = (PROCESS_BASIC_INFORMATION::default(), 0);
        NtQueryInformationProcess(h.0, ProcessBasicInformation, (&raw mut info).cast(), size_of::<PROCESS_BASIC_INFORMATION>() as u32, &mut n).ok().ok()?;
        let read = |at: usize, buf: &mut [u8]| ReadProcessMemory(h.0, at as *const _, buf.as_mut_ptr().cast(), buf.len(), None).ok();
        let mut ptr = [0; 8];
        read(info.PebBaseAddress as usize + PROCESS_PARAMETERS, &mut ptr)?;
        // UNICODE_STRING: độ dài u16, sức chứa u16, đệm 4 byte, con trỏ.
        let mut text = [0; 16];
        read(usize::from_le_bytes(ptr) + CURRENT_DIRECTORY, &mut text)?;
        let mut path = vec![0; usize::from(u16::from_le_bytes([text[0], text[1]]))];
        read(usize::from_le_bytes(text[8..].try_into().ok()?), &mut path)?;
        let units: Vec<u16> = path.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        (!units.is_empty()).then(|| PathBuf::from(String::from_utf16_lossy(&units)))
    }
}

pub fn profile_dir(sid: &str) -> Option<PathBuf> {
    let k = hklm(&format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"))?;
    k.get_value::<String, _>("ProfileImagePath").ok().map(PathBuf::from)
}

#[derive(Clone, Debug)]
pub struct Process {
    pub pid: u32,
    pub name: String,
    pub cpu_100ns: u64,
    pub rss_bytes: u64,
}

/// Mọi tiến trình mở được. Tiến trình hệ thống được bảo vệ thì bỏ qua.
pub fn processes() -> Vec<Process> {
    let mut out = Vec::new();
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).map(Handle) else { return out };
        let mut e = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut more = Process32FirstW(snapshot.0, &mut e).is_ok();
        while more {
            if let Some(h) = open_process(e.th32ProcessID)
                && let Some(cpu_100ns) = handle_cpu_time(&h)
            {
                let mut m = PROCESS_MEMORY_COUNTERS::default();
                let _ = K32GetProcessMemoryInfo(h.0, &mut m, size_of::<PROCESS_MEMORY_COUNTERS>() as u32);
                out.push(Process { pid: e.th32ProcessID, name: wide(&e.szExeFile), cpu_100ns, rss_bytes: m.WorkingSetSize as u64 });
            }
            more = Process32NextW(snapshot.0, &mut e).is_ok();
        }
    }
    out
}

/// Tổng thời gian CPU đã dùng, đơn vị 100 ns.
pub fn cpu_time(pid: u32) -> Option<u64> {
    handle_cpu_time(&open_process(pid)?)
}

fn handle_cpu_time(h: &Handle) -> Option<u64> {
    let mut t = [Default::default(); 4];
    let [created, exited, kernel, user] = &mut t;
    unsafe { GetProcessTimes(h.0, created, exited, kernel, user) }.ok()?;
    Some(t[2..].iter().map(|f| u64::from(f.dwHighDateTime) << 32 | u64::from(f.dwLowDateTime)).sum())
}

#[derive(Clone, Debug)]
pub struct Owner {
    pub sid: String,
    pub name: String,
    pub elevated: bool,
}

pub fn process_owner(pid: u32) -> Option<Owner> {
    unsafe {
        let h = open_process(pid)?;
        let mut token = HANDLE::default();
        OpenProcessToken(h.0, TOKEN_QUERY, &mut token).ok()?;
        let token = Handle(token);
        // u64 để TOKEN_USER được căn lề đúng.
        let (mut buf, mut n) = ([0u64; 32], 0);
        GetTokenInformation(token.0, TokenUser, Some(buf.as_mut_ptr().cast()), size_of_val(&buf) as u32, &mut n).ok()?;
        let sid = (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let mut elevation = TOKEN_ELEVATION::default();
        let _ = GetTokenInformation(token.0, TokenElevation, Some((&raw mut elevation).cast()), size_of::<TOKEN_ELEVATION>() as u32, &mut n);
        let name = account_name(sid).map(|(d, u)| format!("{d}\\{u}")).unwrap_or_default();
        Some(Owner { sid: sid_string(sid), name, elevated: elevation.TokenIsElevated != 0 })
    }
}

pub fn sid_to_name(sid: &str) -> Option<String> {
    let mut p = PSID::default();
    unsafe {
        ConvertStringSidToSidW(&HSTRING::from(sid), &mut p).ok()?;
        let name = account_name(p).map(|(d, u)| format!("{d}\\{u}"));
        LocalFree(Some(HLOCAL(p.0)));
        name
    }
}

/// Tên nhà phát hành nếu chữ ký Authenticode hợp lệ. Không gọi mạng để kiểm thu hồi.
pub fn publisher(path: &str) -> Option<String> {
    let file = HSTRING::from(path);
    let mut info = WINTRUST_FILE_INFO { cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: PCWSTR(file.as_ptr()), ..Default::default() };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe {
        let valid = WinVerifyTrust(HWND::default(), &mut action, (&raw mut data).cast()) == 0;
        let name = valid.then(|| {
            let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
            if provider.is_null() {
                return None;
            }
            let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
            if signer.is_null() {
                return None;
            }
            let cert = WTHelperGetProvCertFromChain(signer, 0);
            if cert.is_null() {
                return None;
            }
            let mut buf = [0u16; 256];
            CertGetNameStringW((*cert).pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf));
            Some(wide(&buf))
        });
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(HWND::default(), &mut action, (&raw mut data).cast());
        name.flatten().filter(|n| !n.is_empty())
    }
}

/// Đổi `\Device\HarddiskVolume3\a` thành `C:\a`. Dựng lại khi có ổ mới.
#[derive(Debug, Default)]
pub struct DriveMap(HashMap<String, char>);

impl DriveMap {
    pub fn load() -> DriveMap {
        let mut map = HashMap::new();
        for letter in 'A'..='Z' {
            let mut buf = [0u16; 512];
            if unsafe { QueryDosDeviceW(&HSTRING::from(format!("{letter}:")), Some(&mut buf)) } != 0 {
                map.insert(wide(&buf).to_ascii_lowercase(), letter);
            }
        }
        DriveMap(map)
    }

    pub fn resolve(&self, path: &str) -> Option<String> {
        if let Some(p) = path.strip_prefix(r"\??\") {
            return Some(p.to_owned());
        }
        // `\Device\HarddiskVolume3` kết thúc trước dấu `\` thứ ba.
        let end = path.match_indices('\\').nth(2).map_or(path.len(), |(i, _)| i);
        self.0.get(&path[..end].to_ascii_lowercase()).map(|d| format!("{d}:{}", &path[end..]))
    }
}

/// Mở file mà không cản chương trình khác đổi tên hay xóa nó.
pub fn open_shared(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().read(true).share_mode(7).open(path)
}

pub fn ensure_system() -> Result<()> {
    let me = process_owner(std::process::id()).context("đọc token")?;
    ensure!(me.sid == "S-1-5-18", "phải chạy bằng tài khoản SYSTEM");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_this_machine() {
        let me = std::process::id();
        assert!(image_path(me).unwrap().ends_with(".exe"));
        assert!(process_owner(me).unwrap().sid.starts_with("S-1-"));
        assert!(cpu_time(me).is_some());
        let same = |a: &Path, b: &Path| a.canonicalize().unwrap() == b.canonicalize().unwrap();
        assert!(same(&current_dir(me).unwrap(), &std::env::current_dir().unwrap()));
        assert!(profile_dir(&process_owner(me).unwrap().sid).unwrap().is_dir());
        assert_eq!(boot_id(), boot_id());
        assert!(serial_number().len() >= 4 && os_version().starts_with("10.0."));
        assert_eq!(publisher(r"C:\Windows\explorer.exe").as_deref(), Some("Microsoft Windows"));
        assert_eq!(publisher(&image_path(me).unwrap()), None);
    }

    #[test]
    fn resolves_device_paths() {
        let mut buf = [0u16; 512];
        unsafe { QueryDosDeviceW(windows::core::w!("C:"), Some(&mut buf)) };
        let map = DriveMap::load();
        assert_eq!(map.resolve(&format!(r"{}\Windows\a.txt", wide(&buf))).unwrap(), r"C:\Windows\a.txt");
        assert_eq!(map.resolve(r"\Device\Mup\server\share\a"), None);
    }

    #[test]
    fn names_this_machine() {
        let m = machine_info();
        assert!(!m.hostname.is_empty() && !m.manufacturer.is_empty() && !m.model.is_empty(), "{m:?}");
        assert!(m.logon_account.contains('\\'), "{m:?}");
        let h = m.hardware.unwrap();
        assert!(!h.cpu.is_empty() && h.threads > 0 && h.ram_mb > 512 && h.os_name.starts_with("Windows"), "{h:?}");
        assert!(h.disks.iter().any(|d| d.size_gb > 0), "{h:?}");
        assert!(usable_mb() <= h.ram_mb && usable_mb() > h.ram_mb * 8 / 10, "{} / {}", usable_mb(), h.ram_mb);
        println!("{h:?}");
        assert_eq!(windows_name("Windows 10 Pro", 26100, "24H2"), "Windows 11 Pro 24H2");
        assert_eq!(windows_name("Windows 10 Pro", 19045, "22H2"), "Windows 10 Pro 22H2");
        let bios = |pairs: &'static [(&str, &str)]| make_and_model(move |n| pairs.iter().find(|(k, _)| *k == n).map(|(_, v)| v.to_string()).unwrap_or_default());
        let pair = |a: &str, b: &str| (a.to_owned(), b.to_owned());
        assert_eq!(bios(&[("SystemManufacturer", "LENOVO"), ("SystemProductName", "20XW004AVN"), ("SystemVersion", "ThinkPad X1 Carbon Gen 9")]), pair("LENOVO", "ThinkPad X1 Carbon Gen 9"));
        assert_eq!(bios(&[("SystemManufacturer", "Dell Inc."), ("SystemProductName", "Latitude 5440 "), ("SystemVersion", "1.2")]), pair("Dell Inc.", "Latitude 5440"));
        assert_eq!(
            bios(&[("SystemManufacturer", "System manufacturer"), ("SystemProductName", "To Be Filled By O.E.M."), ("BaseBoardManufacturer", "ASUSTeK"), ("BaseBoardProduct", "PRIME B660M")]),
            pair("ASUSTeK", "PRIME B660M")
        );
    }

    #[test]
    fn rejects_placeholder_serials() {
        let table = |serial: &str| [&[0, 4, 0, 0, b'x', 0, 0][..], &[1, 8, 0, 0, 1, 2, 3, 2], b"ACME\0", serial.as_bytes(), b"\0v1\0\0"].concat();
        assert_eq!(smbios_serial(&table("PF3ABCDE")).unwrap(), "PF3ABCDE");
        assert!(smbios_serial(&table("To be filled by O.E.M.")).is_none() && smbios_serial(&table("00000000")).is_none());
    }
}
