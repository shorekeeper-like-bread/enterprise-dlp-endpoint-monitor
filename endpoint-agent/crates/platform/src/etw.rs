//! Hai phiên ETW riêng của agent: nhân hệ thống (tiến trình, mạng) và provider có manifest (file, DNS).
//! Không đụng phiên `NT Kernel Logger` dùng chung.

use std::{
    ffi::c_void,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc::{SyncSender, TrySendError},
    },
};

use anyhow::{Context, Result};
use windows::{
    Win32::{
        Foundation::{ERROR_SUCCESS, ERROR_WMI_INSTANCE_NOT_FOUND},
        System::Diagnostics::Etw::{
            CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_QUERY,
            EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_FLAG_NETWORK_TCPIP, EVENT_TRACE_FLAG_PROCESS, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
            EVENT_TRACE_REAL_TIME_MODE, EVENT_TRACE_SYSTEM_LOGGER_MODE, EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
            PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE, ProcessTrace, StartTraceW, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
        },
    },
    core::{GUID, HSTRING, PWSTR},
};

use crate::str::{until_nul_a, until_nul_w};

const SYSTEM_SESSION: (&str, GUID) = ("DLP-Agent-System", GUID::from_u128(0x6d1c5a3e_70b4_4f3a_9b7a_2d9b8f1e4c01));
const PROVIDER_SESSION: (&str, GUID) = ("DLP-Agent-Providers", GUID::from_u128(0x6d1c5a3e_70b4_4f3a_9b7a_2d9b8f1e4c02));

const PROCESS: GUID = GUID::from_u128(0x3d6fa8d0_fe05_11d0_9dda_00c04fd7ba7c);
const TCP: GUID = GUID::from_u128(0x9a280ac0_c8e0_11d1_84e2_00c04fb998a2);
const UDP: GUID = GUID::from_u128(0xbf3a50c5_a9c9_4988_a005_2df0b7c80f80);
const KERNEL_FILE: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
const DNS_CLIENT: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);

/// CREATE | DELETE_PATH | RENAME_SETLINK_PATH | CREATE_NEW_FILE. Không bật READ/WRITE: quá nhiều.
const FILE_KEYWORDS: u64 = 0x80 | 0x400 | 0x800 | 0x1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileOp {
    Open,
    Create,
    Rename,
    Delete,
}

#[derive(Debug)]
pub enum Event {
    /// `running` = đã chạy từ trước khi agent khởi động.
    ProcessStart { pid: u32, parent: u32, session: u32, image: String, command_line: String, running: bool },
    ProcessEnd { pid: u32 },
    Sent { pid: u32, to: IpAddr, port: u16, bytes: u32 },
    /// `path` ở dạng thiết bị NT, ví dụ `\Device\HarddiskVolume3\a`.
    File { pid: u32, op: FileOp, path: String },
    Dns { pid: u32, name: String, results: String },
}

pub struct Sink {
    pub send: SyncSender<Event>,
    /// Bỏ sớm những file không ai quan tâm, trước khi cấp phát hàng đợi.
    pub want_file: fn(FileOp, &str) -> bool,
    pub dropped: AtomicU64,
}

impl Sink {
    fn push(&self, e: Event) {
        if let Err(TrySendError::Full(_)) = self.send.try_send(e) {
            self.dropped.fetch_add(1, Relaxed);
        }
    }
}

#[repr(C)]
struct Properties {
    head: EVENT_TRACE_PROPERTIES,
    name: [u16; 64],
}

fn properties(guid: GUID) -> Properties {
    let mut p = Properties { head: Default::default(), name: [0; 64] };
    p.head.Wnode.BufferSize = size_of::<Properties>() as u32;
    p.head.Wnode.Guid = guid;
    p.head.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p.head.Wnode.ClientContext = 1;
    p.head.LoggerNameOffset = std::mem::offset_of!(Properties, name) as u32;
    p
}

pub struct Session {
    name: HSTRING,
    guid: GUID,
    handle: CONTROLTRACE_HANDLE,
    trace: PROCESSTRACE_HANDLE,
    thread: Option<std::thread::JoinHandle<()>>,
    /// Phải sống lâu hơn luồng `ProcessTrace`, vì callback giữ con trỏ trần tới nó.
    _sink: Arc<Sink>,
}

unsafe impl Send for Session {}

impl Session {
    pub fn system(sink: Arc<Sink>) -> Result<Session> {
        Session::start(SYSTEM_SESSION, sink, true)
    }

    pub fn providers(sink: Arc<Sink>) -> Result<Session> {
        let s = Session::start(PROVIDER_SESSION, sink, false)?;
        for (guid, keywords) in [(KERNEL_FILE, FILE_KEYWORDS), (DNS_CLIENT, 0)] {
            unsafe {
                EnableTraceEx2(s.handle, &guid, EVENT_CONTROL_CODE_ENABLE_PROVIDER.0, TRACE_LEVEL_INFORMATION as u8, keywords, 0, 0, None).ok().context("bật provider ETW")?;
            }
        }
        Ok(s)
    }

    fn start((name, guid): (&str, GUID), sink: Arc<Sink>, system: bool) -> Result<Session> {
        let name = HSTRING::from(name);
        stop(&name, guid); // còn sót nếu lần trước agent bị kill
        let mut p = properties(guid);
        p.head.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        // Kích thước bộ đệm tính bằng KB; trần 64 bộ đệm giữ RAM nhân ở mức vài MB.
        p.head.BufferSize = 64;
        p.head.MinimumBuffers = 8;
        p.head.MaximumBuffers = 64;
        p.head.FlushTimer = 1;
        if system {
            p.head.LogFileMode |= EVENT_TRACE_SYSTEM_LOGGER_MODE;
            p.head.EnableFlags = EVENT_TRACE_FLAG_PROCESS | EVENT_TRACE_FLAG_NETWORK_TCPIP;
        }
        let mut handle = CONTROLTRACE_HANDLE::default();
        unsafe { StartTraceW(&mut handle, &name, &mut p.head).ok().context("mở phiên ETW")? };

        let mut log = EVENT_TRACE_LOGFILEW { LoggerName: PWSTR(name.as_ptr().cast_mut()), Context: Arc::as_ptr(&sink).cast_mut().cast::<c_void>(), ..Default::default() };
        log.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        log.Anonymous2.EventRecordCallback = Some(on_event);
        let trace = unsafe { OpenTraceW(&mut log) };
        if trace.Value == u64::MAX {
            let e = windows::core::Error::from_thread();
            stop(&name, guid);
            return Err(e).context("đọc phiên ETW");
        }
        let thread = std::thread::Builder::new().name("etw".into()).spawn(move || unsafe {
            let _priority = crate::sys::Raised::above_normal();
            let _ = ProcessTrace(&[trace], None, None);
        })?;
        Ok(Session { name, guid, handle, trace, thread: Some(thread), _sink: sink })
    }

    /// Luồng đọc kết thúc khi phiên bị đóng từ bên ngoài.
    pub fn running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// Số event nhân hệ thống phải bỏ vì agent đọc không kịp.
    pub fn lost(&self) -> u64 {
        let mut p = properties(self.guid);
        match unsafe { ControlTraceW(self.handle, &self.name, &mut p.head, EVENT_TRACE_CONTROL_QUERY) } {
            ERROR_SUCCESS => u64::from(p.head.EventsLost) + u64::from(p.head.RealTimeBuffersLost),
            _ => 0,
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        stop(&self.name, self.guid);
        unsafe {
            let _ = CloseTrace(self.trace);
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn stop(name: &HSTRING, guid: GUID) {
    let mut p = properties(guid);
    let r = unsafe { ControlTraceW(CONTROLTRACE_HANDLE::default(), name, &mut p.head, EVENT_TRACE_CONTROL_STOP) };
    debug_assert!(r == ERROR_SUCCESS || r == ERROR_WMI_INSTANCE_NOT_FOUND || r.0 != 0);
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    let r = unsafe { &*record };
    let sink = unsafe { &*r.UserContext.cast::<Sink>() };
    let data = match r.UserDataLength {
        0 => &[][..],
        n => unsafe { std::slice::from_raw_parts(r.UserData.cast::<u8>(), usize::from(n)) },
    };
    let d = &r.EventHeader.EventDescriptor;
    // Panic không được vượt qua ranh giới FFI.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Some(e) = parse(r.EventHeader.ProviderId, d.Id, d.Opcode, r.EventHeader.ProcessId, data, sink.want_file) {
            sink.push(e);
        }
    }));
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

fn port_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

/// Bố cục lấy từ các lớp MOF `Process_TypeGroup1`, `TcpIp_SendIPV4/6` và manifest Kernel-File, bản 64 bit.
fn parse(provider: GUID, id: u16, opcode: u8, pid: u32, d: &[u8], want_file: fn(FileOp, &str) -> bool) -> Option<Event> {
    match provider {
        PROCESS => {
            let pid = u32_at(d, 8)?;
            match opcode {
                1 | 3 => {
                    let mut at = 36;
                    // UserSID: con trỏ 0 nghĩa là không có SID; ngược lại là TOKEN_USER 16 byte rồi tới SID.
                    at += if u32_at(d, at)? == 0 { 4 } else { 16 + 8 + 4 * usize::from(*d.get(at + 17)?) };
                    let (image, next) = until_nul_a(d, at)?;
                    let (command_line, _) = until_nul_w(d, next)?;
                    Some(Event::ProcessStart { pid, parent: u32_at(d, 12)?, session: u32_at(d, 16)?, image, command_line, running: opcode == 3 })
                }
                2 => Some(Event::ProcessEnd { pid }),
                _ => None,
            }
        }
        TCP | UDP => {
            let (pid, bytes) = (u32_at(d, 0)?, u32_at(d, 4)?);
            let (to, port): (IpAddr, _) = match opcode {
                10 => (Ipv4Addr::from(<[u8; 4]>::try_from(d.get(8..12)?).ok()?).into(), port_at(d, 16)?),
                26 => (Ipv6Addr::from(<[u8; 16]>::try_from(d.get(8..24)?).ok()?).into(), port_at(d, 40)?),
                _ => return None,
            };
            (!to.is_loopback()).then_some(Event::Sent { pid, to, port, bytes })
        }
        KERNEL_FILE => {
            let (op, at) = match id {
                // Irp, FileObject, thread, CreateOptions, CreateAttributes, ShareAccess, FileName
                12 => (FileOp::Open, 32),
                30 => (FileOp::Create, 32),
                // Irp, FileObject, FileKey, ExtraInformation, thread, InfoClass, FilePath
                26 => (FileOp::Delete, 40),
                27 => (FileOp::Rename, 40),
                _ => return None,
            };
            let (path, _) = until_nul_w(d, at)?;
            (path.starts_with('\\') && want_file(op, &path)).then_some(Event::File { pid, op, path })
        }
        DNS_CLIENT if id == 3008 => {
            // QueryName, QueryType u32, QueryOptions u64, QueryStatus u32, QueryResults
            let (name, next) = until_nul_w(d, 0)?;
            let ok = u32_at(d, next + 12)? == 0;
            let (results, _) = until_nul_w(d, next + 16)?;
            ok.then_some(Event::Dns { pid, name, results })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn parses_process_start() {
        let head = |sid: Vec<u8>| [vec![0; 8], 77u32.to_le_bytes().into(), 5u32.to_le_bytes().into(), 1u32.to_le_bytes().into(), vec![0; 16], sid, b"git.exe\0".into(), wide("git push ổ")].concat();
        let sid = [vec![1; 16], vec![1, 2, 0, 0, 0, 0, 0, 5], vec![0; 8]].concat();
        for d in [head(sid), head(vec![0; 4])] {
            match parse(PROCESS, 0, 1, 0, &d, |_, _| true) {
                Some(Event::ProcessStart { pid: 77, parent: 5, session: 1, image, command_line, running: false }) => assert_eq!((image.as_str(), command_line.as_str()), ("git.exe", "git push ổ")),
                e => panic!("{e:?}"),
            }
        }
        assert!(parse(PROCESS, 0, 1, 0, &[0; 20], |_, _| true).is_none(), "dữ liệu cụt không được làm hỏng agent");
    }

    #[test]
    fn parses_network_dns_and_file() {
        let v4 = [9u32.to_le_bytes(), 1400u32.to_le_bytes(), [1, 2, 3, 4], [10, 0, 0, 1], [0x01, 0xBB, 0, 80]].concat();
        assert!(matches!(parse(TCP, 0, 10, 0, &v4, |_, _| true), Some(Event::Sent { pid: 9, port: 443, bytes: 1400, to: IpAddr::V4(ip) }) if ip == Ipv4Addr::new(1, 2, 3, 4)));
        let dns = [wide("a.vn"), vec![0; 4], vec![0; 8], vec![0; 4], wide("1.2.3.4;")].concat();
        assert!(matches!(parse(DNS_CLIENT, 3008, 0, 3, &dns, |_, _| true), Some(Event::Dns { pid: 3, name, results }) if name == "a.vn" && results == "1.2.3.4;"));
        let file = [vec![0; 32], wide(r"\Device\X\a.rs")].concat();
        assert!(matches!(parse(KERNEL_FILE, 30, 0, 4, &file, |_, _| true), Some(Event::File { op: FileOp::Create, .. })));
        assert!(parse(KERNEL_FILE, 30, 0, 4, &file, |_, _| false).is_none());
    }
}
