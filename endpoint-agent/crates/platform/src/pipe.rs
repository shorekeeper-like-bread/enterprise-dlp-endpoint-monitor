//! Named pipe một chiều: `dlp-session` và `dlp-browser-host` (quyền người dùng) gửi JSON từng dòng cho `agentd`.

use std::{
    ffi::c_void,
    io::Write,
    mem::size_of,
    os::windows::io::AsRawHandle,
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use serde::{Serialize, de::DeserializeOwned};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader},
    net::windows::named_pipe::{NamedPipeServer, ServerOptions},
    sync::mpsc::Sender,
};
use windows::{
    Win32::{
        Foundation::{HANDLE, HLOCAL, LocalFree},
        Security::{
            Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
        System::Pipes::GetNamedPipeClientProcessId,
    },
    core::{PCWSTR, w},
};

use crate::sys;

pub const PIPE: &str = r"\\.\pipe\dlp-agent-events";
/// Phải lớn hơn tin dài nhất `dlp-browser-host` nhận (1 MiB), vì nó chép tin ra lại hơi dài hơn: tin vượt mức này bị
/// bỏ trong khi extension tưởng đã gửi xong. 500 file tên dài có dấu là quá 100 KB.
const MAX_LINE: u64 = 2 << 20;
const BUFFER: u32 = 64 << 10;
const RETRY: Duration = Duration::from_secs(1);
const REPORT_EVERY: Duration = Duration::from_secs(600);
/// SYSTEM toàn quyền; người đăng nhập tại máy chỉ đọc, ghi; chặn đăng nhập qua mạng. 0x12019b là đọc + ghi
/// trừ FILE_CREATE_PIPE_INSTANCE, để không ai chen được vào làm phía nhận.
const ACCESS: PCWSTR = w!("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;0x12019b;;;IU)");

/// Tiến trình ở đầu kia, đã kiểm là một file trong thư mục cài đặt.
#[derive(Clone, Debug)]
pub struct Peer {
    pub pid: u32,
    /// Tên file viết thường, ví dụ `dlp-session.exe`.
    pub program: String,
}

/// Phía nhận: tên pipe, quyền của nó và đầu đang chờ người nối vào.
struct Door {
    name: String,
    access: PCWSTR,
    next: Option<NamedPipeServer>,
}

// PCWSTR ở đây luôn trỏ tới chuỗi hằng.
unsafe impl Send for Door {}
unsafe impl Sync for Door {}

impl Door {
    async fn accept(&mut self) -> Result<NamedPipeServer> {
        if self.next.is_none() {
            // Lỗi ở đây là có chương trình khác đã chiếm tên này.
            self.next = Some(create(&self.name, self.access, true)?);
        }
        let waiting = self.next.as_ref().unwrap();
        let connected = waiting.connect().await;
        // Dựng đầu mới trước khi giao đầu cũ, để tên pipe không lúc nào trống cho kẻ khác chiếm. Không dựng được thì
        // giữ nguyên đầu cũ, lần sau làm tiếp.
        let fresh = create(&self.name, self.access, false)?;
        let pipe = self.next.replace(fresh).unwrap();
        connected.context("chờ kết nối")?;
        Ok(pipe)
    }
}

fn create(name: &str, access: PCWSTR, first: bool) -> Result<NamedPipeServer> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(access, SDDL_REVISION_1, &mut sd, None)? };
    let mut attributes = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: false.into() };
    let server = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .in_buffer_size(BUFFER)
            .create_with_security_attributes_raw(name, (&raw mut attributes).cast::<c_void>())
    };
    unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    server.context("tạo named pipe")
}

fn identify(pipe: &NamedPipeServer, install_dir: &std::path::Path) -> Option<Peer> {
    let mut pid = 0;
    unsafe { GetNamedPipeClientProcessId(HANDLE(pipe.as_raw_handle()), &mut pid) }.ok()?;
    let image = PathBuf::from(sys::image_path(pid)?);
    // Chỉ quản trị viên ghi được vào thư mục cài đặt, nên đúng thư mục là đúng chương trình của mình.
    let same = image.parent()?.as_os_str().eq_ignore_ascii_case(install_dir.as_os_str());
    same.then(|| Peer { pid, program: image.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase() })
}

/// Nhận kết nối mãi mãi; mỗi dòng JSON đọc được gửi vào `send`. Hỏng thì báo qua `broken` rồi thử lại: người dùng
/// không được làm mất cả nguồn log này chỉ bằng cách phá pipe một lần.
pub async fn serve<T: DeserializeOwned + Send + 'static>(install_dir: PathBuf, send: Sender<(Peer, T)>, broken: impl FnMut(&anyhow::Error)) {
    listen(Door { name: PIPE.into(), access: ACCESS, next: None }, install_dir, send, broken).await
}

async fn listen<T: DeserializeOwned + Send + 'static>(mut door: Door, install_dir: PathBuf, send: Sender<(Peer, T)>, mut broken: impl FnMut(&anyhow::Error)) {
    let mut reported: Option<Instant> = None;
    loop {
        let pipe = match door.accept().await {
            Ok(p) => p,
            Err(e) => {
                if reported.is_none_or(|t| t.elapsed() > REPORT_EVERY) {
                    reported = Some(Instant::now());
                    broken(&e);
                }
                tokio::time::sleep(RETRY).await;
                continue;
            }
        };
        let Some(peer) = identify(&pipe, &install_dir) else { continue };
        let send = send.clone();
        tokio::spawn(async move {
            let mut lines = Lines::new(pipe);
            while let Some(m) = lines.next().await {
                if send.send((peer.clone(), m)).await.is_err() {
                    return;
                }
            }
        });
    }
}

/// Mỗi dòng một JSON. Dòng không đọc được thì bỏ qua.
struct Lines<R> {
    reader: BufReader<R>,
    line: Vec<u8>,
}

impl<R: AsyncRead + Unpin> Lines<R> {
    fn new(r: R) -> Self {
        Lines { reader: BufReader::new(r), line: Vec::new() }
    }

    async fn next<T: DeserializeOwned>(&mut self) -> Option<T> {
        loop {
            self.line.clear();
            match (&mut self.reader).take(MAX_LINE).read_until(b'\n', &mut self.line).await {
                Ok(0) | Err(_) => return None,
                // Dòng quá dài: phía kia không phải chương trình của mình hoặc bị lỗi.
                Ok(n) if n as u64 == MAX_LINE && self.line.last() != Some(&b'\n') => return None,
                Ok(_) => {}
            }
            if let Ok(m) = serde_json::from_slice(&self.line) {
                return Some(m);
            }
        }
    }
}

/// Đầu gửi, dùng trong các tiến trình quyền người dùng. Tự nối lại; mất kết nối thì bỏ tin.
#[derive(Default)]
pub struct Client(Option<std::fs::File>);

impl Client {
    pub fn send(&mut self, m: &impl Serialize) -> bool {
        let Ok(mut line) = serde_json::to_vec(m) else { return false };
        line.push(b'\n');
        for _ in 0..2 {
            if self.0.is_none() {
                self.0 = std::fs::OpenOptions::new().write(true).open(PIPE).ok();
            }
            let Some(f) = &mut self.0 else { return false };
            if f.write_all(&line).is_ok() {
                return true;
            }
            self.0 = None;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use dlp_core::{fuzz, ipc::Report, web};

    use super::*;

    fn read(bytes: &[u8]) -> usize {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async {
            let (mut lines, mut n) = (Lines::new(bytes), 0);
            while let Some(r) = lines.next::<Report>().await {
                n += 1;
                if let Report::Visit { url, .. } | Report::Upload { url, .. } | Report::Pasted { url, .. } = r {
                    // Địa chỉ ghi vào log không bao giờ được còn query.
                    assert!(web::strip(&url).is_none_or(|(host, path)| !host.contains('?') && !path.contains(['?', '#'])), "{url}");
                }
            }
            n
        })
    }

    const TALK: &str = concat!(
        r#"{"type":"foreground","program":"Code.exe","pid":4,"title":"main.rs"}"#, "\n",
        r#"{"type":"visit","browser":"chrome","url":"https://a.vn/x?token=1#y","title":"A","active_s":3}"#, "\n",
        r#"{"type":"upload","browser":"edge","url":"https://u:p@b.vn:8443/up","how":"drop","files":[{"name":"a.zip","size":9}]}"#, "\n",
        r#"{"type":"pasted","browser":"edge","url":"u","class":"source_code","lines":3}"#, "\n",
        r#"{"type":"idle","seconds":4294967295}"#, "\n",
    );

    #[test]
    fn skips_garbage_and_drops_endless_lines() {
        assert_eq!(read(TALK.as_bytes()), 5);
        assert_eq!(read([b"{\"type\":\"xoa\"}\n\xff\n", TALK.as_bytes()].concat().as_slice()), 5);
        assert_eq!(read([&vec![b' '; MAX_LINE as usize], TALK.as_bytes()].concat().as_slice()), 0);
    }

    #[test]
    fn keeps_biggest_upload() {
        let files = (0..500).map(|_| dlp_core::ipc::PickedFile { name: "ữ".repeat(255), size: u64::MAX }).collect();
        let mut line = serde_json::to_vec(&Report::Upload { browser: "chrome".into(), url: "https://a.vn/".into(), how: "drop".into(), files }).unwrap();
        line.push(b'\n');
        assert!(line.len() < 1 << 20);
        assert_eq!(read(&line), 1);
    }

    fn block_on(f: impl Future) {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f);
    }

    /// Dựng phía nhận dưới một tên khác, vì quyền thật chỉ cho SYSTEM mở.
    async fn attacked(name: &str, attack: impl Future<Output = ()>) -> usize {
        let door = Door { name: name.into(), access: w!("D:P(A;;GA;;;WD)"), next: None };
        let (send, mut got) = tokio::sync::mpsc::channel::<(Peer, serde_json::Value)>(4);
        let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
        let here = std::env::current_exe().unwrap().parent().unwrap().to_owned();
        let server = tokio::spawn(listen(door, here, send, move |e| tell.send(format!("{e:#}")).unwrap()));
        attack.await;
        let mut heard = None;
        for _ in 0..50 {
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(name)
                && f.write_all(b"{\"n\":1}\n").is_ok()
            {
                heard = tokio::time::timeout(Duration::from_secs(2), got.recv()).await.ok().flatten();
                if heard.is_some() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(heard.expect("agent phải nhận lại được tin").1["n"], 1);
        server.abort();
        std::iter::from_fn(|| told.try_recv().ok()).count()
    }

    #[test]
    fn survives_clients_that_vanish() {
        let name = format!(r"\\.\pipe\dlp-test-vanish-{}", std::process::id());
        let n = name.clone();
        block_on(async {
            // Đếm lần nối được chứ không đếm lần thử: máy bận thì hàng nghìn lần thử trôi qua trước khi phía nhận kịp chạy.
            let hammer = move || {
                let end = std::time::Instant::now() + Duration::from_secs(10);
                std::iter::repeat_with(|| std::fs::OpenOptions::new().write(true).open(&n).is_ok()).take_while(|_| std::time::Instant::now() < end).filter(|ok| *ok).take(500).count()
            };
            let reports = attacked(&name, async { assert_eq!(tokio::task::spawn_blocking(hammer).await.unwrap(), 500) }).await;
            assert_eq!(reports, 0);
        });
    }

    #[test]
    fn reports_and_outlives_a_squatter() {
        let name = format!(r"\\.\pipe\dlp-test-squat-{}", std::process::id());
        block_on(async {
            let squatter = ServerOptions::new().create(&name).unwrap();
            let attack = async {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                drop(squatter);
            };
            assert_eq!(attacked(&name, attack).await, 1, "chỉ báo một lần dù thử lại nhiều lần");
        });
    }

    #[test]
    #[ignore = "chạy lâu: dev.py agent fuzz"]
    fn fuzz_pipe() {
        fuzz::run("pipe", &[TALK.as_bytes().to_vec()], &["\n", "{", "}", "\"", "\\u0000", "\\ud800", "[", "]", "https://", "?", "#", "@", "\u{202e}", "1e999", "-1", "null"], |b| {
            read(b);
        });
    }
}
