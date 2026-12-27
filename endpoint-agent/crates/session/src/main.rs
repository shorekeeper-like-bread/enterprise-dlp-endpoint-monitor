//! `dlp-session`: chạy bằng quyền người dùng trong từng phiên. Báo cửa sổ đang dùng, phân loại clipboard
//! ngay trong RAM, và hiện biểu tượng khay để người dùng luôn biết máy được giám sát.
#![windows_subsystem = "windows"]

use std::cell::RefCell;

use dlp_core::{
    cmdline,
    ipc::{Report, classify_text},
};
use dlp_platform::{pipe::Client, sys};
use windows::{
    Win32::{
        Foundation::{HGLOBAL, HWND, LPARAM, LRESULT, WPARAM},
        System::{
            DataExchange::{AddClipboardFormatListener, CloseClipboard, GetClipboardData, GetClipboardOwner, IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW},
            LibraryLoader::GetModuleHandleW,
            Memory::{GlobalLock, GlobalSize, GlobalUnlock},
            Shutdown::LockWorkStation,
            SystemInformation::GetTickCount,
        },
        UI::{
            Accessibility::{HWINEVENTHOOK, SetWinEventHook},
            Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO},
            Shell::{NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW},
            WindowsAndMessaging::{
                CreateWindowExW, DefWindowProcW, DispatchMessageW, EVENT_SYSTEM_FOREGROUND, GetForegroundWindow, GetMessageW, GetWindowTextW, GetWindowThreadProcessId, IDI_SHIELD,
                LoadIconW, MB_ICONINFORMATION, MB_OK, MSG, MessageBoxW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SetTimer, WINDOW_EX_STYLE, WINEVENT_OUTOFCONTEXT, WM_APP,
                WM_CLIPBOARDUPDATE, WM_DESTROY, WM_LBUTTONUP, WM_TIMER, WNDCLASSW, WS_OVERLAPPED,
            },
        },
    },
    core::{PCWSTR, w},
};

const TRAY: u32 = WM_APP + 1;
const CF_UNICODETEXT: u32 = 13;
const TICK_MS: u32 = 1000;
const IDLE_EVERY: u32 = 5;
/// Quá cỡ này thì chỉ phân loại phần đầu.
const MAX_CLIPBOARD_BYTES: usize = 1 << 20;

#[derive(Default)]
struct State {
    agent: Client,
    foreground: (u32, String),
    ticks: u32,
    taskbar_created: u32,
    exclude_format: u32,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
}

/// `(pid, tên chương trình)` của một cửa sổ.
fn owner(w: HWND) -> Option<(u32, String)> {
    let mut pid = 0;
    unsafe { GetWindowThreadProcessId(w, Some(&mut pid)) };
    if pid == 0 {
        return None;
    }
    Some((pid, sys::image_path(pid).map(|p| cmdline::program(&p)).unwrap_or_default()))
}

fn report_foreground() {
    let w = unsafe { GetForegroundWindow() };
    let Some((pid, program)) = owner(w).filter(|(_, p)| !p.is_empty()) else { return };
    let mut title = [0; 512];
    let n = unsafe { GetWindowTextW(w, &mut title) };
    let title = String::from_utf16_lossy(&title[..n as usize]);
    STATE.with_borrow_mut(|s| {
        if s.foreground.0 != pid || s.foreground.1 != title {
            s.agent.send(&Report::Foreground { program, pid, title: title.clone() });
            s.foreground = (pid, title);
        }
    });
}

unsafe extern "system" fn on_foreground(_: HWINEVENTHOOK, _: u32, _: HWND, _: i32, _: i32, _: u32, _: u32) {
    report_foreground();
}

/// Đọc văn bản, phân loại rồi bỏ ngay. Chỉ loại và số dòng rời khỏi hàm này.
fn classify_clipboard(window: HWND, exclude_format: u32) -> Option<Report> {
    unsafe {
        // Trình quản lý mật khẩu đánh dấu nội dung không được giám sát.
        if IsClipboardFormatAvailable(exclude_format).is_ok() || IsClipboardFormatAvailable(CF_UNICODETEXT).is_err() {
            return None;
        }
        let program = GetClipboardOwner().ok().and_then(owner).map(|(_, p)| p).unwrap_or_default();
        OpenClipboard(Some(window)).ok()?;
        let text = GetClipboardData(CF_UNICODETEXT).ok().and_then(|h| {
            let h = HGLOBAL(h.0);
            let len = GlobalSize(h).min(MAX_CLIPBOARD_BYTES) / 2;
            let p = GlobalLock(h).cast::<u16>();
            if p.is_null() {
                return None;
            }
            let text = dlp_platform::str::wide(std::slice::from_raw_parts(p, len));
            let _ = GlobalUnlock(h);
            Some(text)
        });
        let _ = CloseClipboard();
        let (class, lines) = classify_text(&text?);
        Some(Report::Copied { class, lines, program })
    }
}

fn tray(window: HWND, add: bool) {
    let mut n = NOTIFYICONDATAW { cbSize: size_of::<NOTIFYICONDATAW>() as u32, hWnd: window, uID: 1, uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP, uCallbackMessage: TRAY, ..Default::default() };
    for (to, from) in n.szTip.iter_mut().zip("Máy công ty: đang được giám sát bảo mật\0".encode_utf16()) {
        *to = from;
    }
    unsafe {
        n.hIcon = LoadIconW(None, IDI_SHIELD).unwrap_or_default();
        let _ = Shell_NotifyIconW(if add { NIM_ADD } else { NIM_DELETE }, &n);
    }
}

const NOTICE: PCWSTR = w!(
    "Máy tính này do công ty cấp và đang được giám sát để chống rò rỉ mã nguồn.\n\nCó ghi: hãng, đời và cấu hình máy, tài khoản Windows đang đăng nhập, tiến trình và lệnh đã chạy, file nén, file chép ra USB, Git push, trang web đã mở (không ghi tham số sau dấu ?), file tải lên web, thay đổi cấu hình hệ thống.\n\nKhông ghi: phím gõ, màn hình, camera, micro, nội dung tin nhắn, email hay clipboard.\n\nTrang ngân hàng, y tế, tôn giáo, công đoàn, tuyển dụng chỉ ghi loại trang. Bạn có quyền yêu cầu xem dữ liệu về mình; hãy liên hệ bộ phận IT."
);

unsafe extern "system" fn window_proc(w: HWND, message: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match message {
        WM_CLIPBOARDUPDATE => {
            let exclude = STATE.with_borrow(|s| s.exclude_format);
            if let Some(r) = classify_clipboard(w, exclude) {
                STATE.with_borrow_mut(|s| s.agent.send(&r));
            }
        }
        WM_TIMER => {
            // Hook có thể lỡ cửa sổ của tiến trình quyền cao; mỗi giây kiểm lại một lần.
            report_foreground();
            STATE.with_borrow_mut(|s| {
                s.ticks += 1;
                if s.ticks.is_multiple_of(IDLE_EVERY) {
                    let mut last = LASTINPUTINFO { cbSize: size_of::<LASTINPUTINFO>() as u32, dwTime: 0 };
                    let now = unsafe {
                        let _ = GetLastInputInfo(&mut last);
                        GetTickCount()
                    };
                    s.agent.send(&Report::Idle { seconds: now.wrapping_sub(last.dwTime) / 1000 });
                }
            });
        }
        TRAY if lp.0 as u32 == WM_LBUTTONUP => {
            unsafe { MessageBoxW(Some(w), NOTICE, w!("Giám sát bảo mật"), MB_OK | MB_ICONINFORMATION) };
        }
        WM_DESTROY => {
            tray(w, false);
            unsafe { PostQuitMessage(0) };
        }
        // Explorer khởi động lại thì khay trống, phải thêm biểu tượng lại.
        m if m != 0 && m == STATE.with_borrow(|s| s.taskbar_created) => tray(w, true),
        _ => return unsafe { DefWindowProcW(w, message, wp, lp) },
    }
    LRESULT(0)
}

fn main() -> windows::core::Result<()> {
    // Service không tự khóa được màn hình của người dùng nên nhờ chính phiên đó gọi.
    if std::env::args().nth(1).as_deref() == Some("--lock") {
        return unsafe { LockWorkStation() };
    }
    unsafe {
        STATE.with_borrow_mut(|s| {
            s.taskbar_created = RegisterWindowMessageW(w!("TaskbarCreated"));
            s.exclude_format = RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing"));
        });
        let instance = GetModuleHandleW(None)?.into();
        let class = WNDCLASSW { lpfnWndProc: Some(window_proc), hInstance: instance, lpszClassName: w!("DlpSession"), ..Default::default() };
        RegisterClassW(&class);
        // Cửa sổ thường nhưng không bao giờ hiện: cửa sổ message-only không nhận được `TaskbarCreated`.
        let window = CreateWindowExW(WINDOW_EX_STYLE(0), class.lpszClassName, w!("DLP"), WS_OVERLAPPED, 0, 0, 0, 0, None, None, Some(instance), None)?;
        tray(window, true);
        AddClipboardFormatListener(window)?;
        SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, None, Some(on_foreground), 0, 0, WINEVENT_OUTOFCONTEXT);
        SetTimer(Some(window), 1, TICK_MS, None);
        let mut m = MSG::default();
        while GetMessageW(&mut m, None, 0, 0).as_bool() {
            DispatchMessageW(&m);
        }
    }
    Ok(())
}
