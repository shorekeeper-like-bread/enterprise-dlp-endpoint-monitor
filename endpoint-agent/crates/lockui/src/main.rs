//! `dlp-lockui`: màn hình khóa. Chạy quyền SYSTEM trong phiên người dùng, trên desktop riêng, nên cố ý chỉ có
//! chữ, một ô nhập và một nút. Mọi thứ thêm vào đây là một đường leo quyền.
#![windows_subsystem = "windows"]

use std::{cell::RefCell, path::Path};

use dlp_core::lock::{Attempt, LockState, Store};
use dlp_platform::{lockdown, wfp};
use windows::{
    Win32::{
        Foundation::{COLORREF, CloseHandle, HANDLE, HWND, LPARAM, LRESULT, RECT, WPARAM},
        Graphics::Gdi::{
            BeginPaint, CLEARTYPE_QUALITY, CreateFontW, CreateSolidBrush, DT_CALCRECT, DT_CENTER, DT_NOPREFIX, DT_WORDBREAK, DrawTextW, EndPaint, FillRect, HBRUSH, HDC, HFONT, InvalidateRect, RDW_ALLCHILDREN, RDW_ERASE,
            RDW_INVALIDATE, RedrawWindow,
            PAINTSTRUCT, SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
        },
        Security::{Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES},
        System::{
            LibraryLoader::GetModuleHandleW,
            StationsAndDesktops::{
                CreateDesktopW, DESKTOP_ACCESS_FLAGS, DESKTOP_CONTROL_FLAGS, DESKTOP_SWITCHDESKTOP, GetUserObjectInformationW, HDESK, OpenDesktopW, OpenInputDesktop, SetThreadDesktop,
                SwitchDesktop, UOI_NAME, CloseDesktop,
            },
            Threading::{CreateEventW, CreateMutexW, INFINITE, OpenEventW, SYNCHRONIZATION_ACCESS_RIGHTS, WaitForSingleObject},
        },
        UI::{
            Controls::EM_SETLIMITTEXT,
            HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForSystem, SetProcessDpiAwarenessContext},
            Input::KeyboardAndMouse::{SetFocus, VK_RETURN},
            WindowsAndMessaging::{
                BN_CLICKED, BS_PUSHBUTTON, CreateWindowExW, DefWindowProcW, DispatchMessageW, ES_CENTER, ES_UPPERCASE, GetMessageW, GetSystemMetrics, GetWindowTextW, HMENU, IDC_ARROW,
                LoadCursorW, MSG, PostQuitMessage, RegisterClassW, SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SWP_NOZORDER,
                SendMessageW, SetTimer, SetWindowPos, SetWindowTextW, TranslateMessage, WINDOW_STYLE, WM_CLOSE, WM_COMMAND, WM_DISPLAYCHANGE, WM_ERASEBKGND, WM_KEYDOWN, WM_PAINT, WM_SETFONT,
                WM_TIMER, WNDCLASSW, WS_BORDER, WS_CHILD, WS_CLIPCHILDREN, WS_EX_TOPMOST, WS_POPUP, WS_TABSTOP, WS_VISIBLE,
            },
        },
    },
    core::{HSTRING, PCWSTR, w},
};

const PREFIX: &str = "DLP-";
const PAINTED: &str = r"Local\DLPLockUIPainted";
/// Bị kéo khỏi màn hình khóa ngần này lần trong `FIGHT_MS` thì có chương trình đang cố chuyển desktop.
const FIGHT_LIMIT: u32 = 4;
const FIGHT_MS: u64 = 10_000;
const ALL: u32 = 0x1000_0000;
const TICK_MS: u32 = 200;
const BACKGROUND: COLORREF = COLORREF(0x00_2a_1f_17);
const INK: COLORREF = COLORREF(0x00_f5_f2_ee);
const MUTED: COLORREF = COLORREF(0x00_c4_b8_ac);

struct Ui {
    store: Store,
    desktop: HDESK,
    desktop_name: String,
    pulled: u32,
    pulled_since: u64,
    input: HWND,
    button: HWND,
    heading: HFONT,
    text: HFONT,
    code: HFONT,
    background: HBRUSH,
    lines: Vec<(String, HFONT, COLORREF)>,
    status: String,
    painted: Option<HANDLE>,
    front: bool,
}

thread_local! {
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
}

fn desktop_name(d: HDESK) -> String {
    let mut buf = [0u16; 64];
    let ok = unsafe { GetUserObjectInformationW(HANDLE(d.0), UOI_NAME, Some(buf.as_mut_ptr().cast()), size_of_val(&buf) as u32, None) };
    if ok.is_err() { String::new() } else { dlp_platform::str::wide(&buf) }
}

fn input_desktop() -> String {
    unsafe {
        let Ok(d) = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_ACCESS_FLAGS(1)) else { return String::new() };
        let name = desktop_name(d);
        let _ = CloseDesktop(d);
        name
    }
}

/// Màn hình đăng nhập của Windows cũng là che: đăng nhập xong sẽ gặp lại màn hình khóa này.
fn covered(is_ours: impl Fn(&str) -> bool) -> bool {
    let now = input_desktop();
    now == "Winlogon" || is_ours(&now)
}

/// Màn hình khóa đang chạy đã vẽ xong lần đầu. Nó chết thì dấu này mất theo.
fn painted() -> bool {
    match unsafe { OpenEventW(SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0000), false, &HSTRING::from(PAINTED)) } {
        Ok(h) => {
            let _ = unsafe { CloseHandle(h) };
            true
        }
        Err(_) => false,
    }
}

/// Giành lại màn hình. Chương trình của người dùng có thể chuyển desktop liên tục để thắng nhịp kiểm;
/// khi đó đẩy phiên về màn hình đăng nhập, nơi nó không chuyển được.
/// Trả `true` khi màn hình khóa vừa hiện trở lại và cần vẽ lại.
fn hold(ui: &mut Ui) -> bool {
    let current = input_desktop();
    let front = current == ui.desktop_name;
    let back = front && !std::mem::replace(&mut ui.front, front);
    ui.front = front;
    if front || current == "Winlogon" {
        return back;
    }
    let now = dlp_platform::sys::uptime_ms();
    if now - ui.pulled_since > FIGHT_MS {
        (ui.pulled, ui.pulled_since) = (0, now);
    }
    ui.pulled += 1;
    if ui.pulled > FIGHT_LIMIT {
        ui.pulled = 0;
        let _ = dlp_platform::sys::disconnect_session(u32::MAX);
    }
    let _ = unsafe { SwitchDesktop(ui.desktop) };
    false
}

/// Chỉ SYSTEM mở được desktop này, nên chương trình của người dùng không vẽ hay gửi phím vào được.
fn create_desktop(name: &str) -> windows::core::Result<HDESK> {
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(w!("D:P(A;;GA;;;SY)"), 1, &mut sd, None)?;
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: false.into() };
        CreateDesktopW(&HSTRING::from(name), None, None, DESKTOP_CONTROL_FLAGS(0), ALL, Some(&sa))
    }
}

fn leave() {
    unsafe {
        if let Ok(d) = OpenDesktopW(w!("Default"), DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_SWITCHDESKTOP.0) {
            let _ = SwitchDesktop(d);
        }
        PostQuitMessage(0);
    }
}

fn describe(ui: &mut Ui) {
    let r = ui.store.read().unwrap_or_default();
    let or = |s: String, d: &str| if s.trim().is_empty() { d.to_owned() } else { s };
    ui.lines = vec![
        (or(r.message.clone(), "Máy tính đã bị khóa bởi bộ phận An ninh thông tin."), ui.heading, INK),
        ("Công việc đang mở của bạn vẫn được giữ nguyên.".into(), ui.text, INK),
        (format!("Liên hệ: {}", or(r.contact.clone(), "bộ phận IT")), ui.text, INK),
        (format!("Máy: {}\nMã thử thách", r.machine), ui.text, MUTED),
        (r.spoken_challenge(), ui.code, INK),
        ("Đọc mã thử thách cho người trực để nhận mã mở khóa.".into(), ui.text, MUTED),
    ];
}

fn submit(w: HWND) {
    let done = UI.with_borrow_mut(|u| {
        let Some(ui) = u else { return false };
        let mut buf = [0u16; 32];
        let n = unsafe { GetWindowTextW(ui.input, &mut buf) } as usize;
        let code = String::from_utf16_lossy(&buf[..n]);
        if code.trim().is_empty() {
            return false;
        }
        let attempt = ui.store.update(|r| r.try_code(&code, time::OffsetDateTime::now_utc()));
        ui.status = match attempt {
            Ok(Attempt::Unlocked) => {
                // agentd cũng sẽ gỡ; làm ở đây để máy mở được cả khi agentd đã chết.
                let _ = wfp::release();
                return true;
            }
            Ok(Attempt::NotLocked) => return true,
            Ok(Attempt::Wrong { left }) => format!("Mã không đúng. Còn {left} lần thử."),
            Ok(Attempt::Wait { seconds }) => format!("Nhập sai nhiều lần. Thử lại sau {} phút.", seconds.div_ceil(60)),
            Err(e) => format!("Không ghi được trạng thái khóa: {e:#}"),
        };
        unsafe {
            let _ = SetWindowTextW(ui.input, w!(""));
        }
        false
    });
    if done {
        leave();
    }
    let _ = unsafe { InvalidateRect(Some(w), None, true) };
}

fn paint(w: HWND) {
    UI.with_borrow_mut(|u| unsafe {
        let mut ps = PAINTSTRUCT::default();
        let dc = BeginPaint(w, &mut ps);
        if let Some(ui) = u {
            draw(dc, &ps.rcPaint, ui);
            if ui.painted.is_none() {
                ui.painted = CreateEventW(None, true, true, &HSTRING::from(PAINTED)).ok();
            }
        }
        let _ = EndPaint(w, &ps);
    });
}

fn draw(dc: HDC, area: &RECT, ui: &Ui) {
    unsafe {
        FillRect(dc, area, ui.background);
        SetBkMode(dc, TRANSPARENT);
        let dpi = GetDpiForSystem() as i32;
        let px = |n: i32| n * dpi / 96;
        // Vẽ ở giữa màn hình chính; các màn hình khác chỉ có nền.
        let (left, top) = (-GetSystemMetrics(SM_XVIRTUALSCREEN), -GetSystemMetrics(SM_YVIRTUALSCREEN));
        let (width, height) = (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
        let column = px(760).min(width - px(48));
        let x = left + (width - column) / 2;
        let mut y = top + height / 5;
        let draw = |text: &str, font: HFONT, color: COLORREF, y: i32| {
            // Chuỗi rỗng cho con trỏ không trỏ vào đâu, DrawTextW vẫn đọc nó và làm sập cả màn hình khóa.
            if text.is_empty() {
                return y;
            }
            SelectObject(dc, font.into());
            SetTextColor(dc, color);
            let mut chars: Vec<u16> = text.encode_utf16().collect();
            let mut r = RECT { left: x, top: y, right: x + column, bottom: y };
            DrawTextW(dc, &mut chars, &mut r, DT_CENTER | DT_WORDBREAK | DT_NOPREFIX | DT_CALCRECT);
            (r.left, r.right) = (x, x + column);
            DrawTextW(dc, &mut chars, &mut r, DT_CENTER | DT_WORDBREAK | DT_NOPREFIX);
            r.bottom
        };
        for (text, font, color) in &ui.lines {
            y = draw(text, *font, *color, y) + px(14);
        }
        y += px(6);
        let (iw, bw, h, gap) = (px(240), px(130), px(40), px(12));
        let ix = x + (column - iw - gap - bw) / 2;
        let _ = SetWindowPos(ui.input, None, ix, y, iw, h, SWP_NOZORDER);
        let _ = SetWindowPos(ui.button, None, ix + iw + gap, y, bw, h, SWP_NOZORDER);
        draw(&ui.status, ui.text, INK, y + h + px(14));
    }
}

unsafe extern "system" fn window_proc(w: HWND, message: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match message {
        WM_PAINT => paint(w),
        WM_ERASEBKGND => return LRESULT(1),
        // Alt+F4 không được đóng màn hình khóa.
        WM_CLOSE => {}
        WM_COMMAND if (wp.0 >> 16) as u32 == BN_CLICKED && lp.0 != 0 => submit(w),
        WM_DISPLAYCHANGE => cover_screens(w),
        WM_TIMER => {
            let unlocked = UI.with_borrow(|u| u.as_ref().is_some_and(|ui| ui.store.read().is_ok_and(|r| r.state == LockState::Unlocked)));
            if unlocked {
                leave();
            } else {
                let back = UI.with_borrow_mut(|u| u.as_mut().is_some_and(hold));
                if back {
                    // Lúc desktop này bị che, ô nhập và nút không được vẽ; Windows không tự vẽ bù khi nó hiện lại.
                    let _ = unsafe { RedrawWindow(Some(w), None, None, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN) };
                }
            }
        }
        _ => return unsafe { DefWindowProcW(w, message, wp, lp) },
    }
    LRESULT(0)
}

fn cover_screens(w: HWND) {
    unsafe {
        let m = |i| GetSystemMetrics(i);
        let _ = SetWindowPos(w, None, m(SM_XVIRTUALSCREEN), m(SM_YVIRTUALSCREEN), m(SM_CXVIRTUALSCREEN), m(SM_CYVIRTUALSCREEN), SWP_NOZORDER);
        let _ = InvalidateRect(Some(w), None, true);
    }
}

fn font(px: i32, weight: i32, face: PCWSTR) -> HFONT {
    unsafe {
        let dpi = GetDpiForSystem() as i32;
        CreateFontW(-px * dpi / 96, 0, 0, 0, weight, 0, 0, 0, Default::default(), Default::default(), Default::default(), CLEARTYPE_QUALITY, 0, face)
    }
}

fn show() -> windows::core::Result<()> {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        // Tên ngẫu nhiên để không ai tạo sẵn một desktop trùng tên với quyền của họ.
        let desktop_name = format!("{PREFIX}{}", uuid::Uuid::new_v4().simple());
        let desktop = create_desktop(&desktop_name)?;
        SetThreadDesktop(desktop)?;
        let instance = GetModuleHandleW(None)?.into();
        let class = WNDCLASSW { lpfnWndProc: Some(window_proc), hInstance: instance, hCursor: LoadCursorW(None, IDC_ARROW)?, lpszClassName: w!("DlpLock"), ..Default::default() };
        RegisterClassW(&class);
        let window = CreateWindowExW(WS_EX_TOPMOST, class.lpszClassName, w!("Máy tính đã bị khóa"), WS_POPUP | WS_VISIBLE | WS_CLIPCHILDREN, 0, 0, 100, 100, None, None, Some(instance), None)?;
        let child = |class: PCWSTR, text: PCWSTR, style: i32, id: usize| {
            CreateWindowExW(Default::default(), class, text, WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(style as u32), 0, 0, 10, 10, Some(window), Some(HMENU(id as *mut _)), Some(instance), None)
        };
        let input = child(w!("EDIT"), w!(""), ES_CENTER | ES_UPPERCASE | WS_BORDER.0 as i32, 1)?;
        let button = child(w!("BUTTON"), w!("Mở khóa"), BS_PUSHBUTTON, 2)?;
        let ui_font = w!("Segoe UI");
        let mut ui = Ui {
            store: Store::new(Path::new(lockdown::DATA)),
            desktop,
            desktop_name,
            pulled: 0,
            pulled_since: 0,
            input,
            button,
            heading: font(28, 600, ui_font),
            text: font(18, 400, ui_font),
            code: font(44, 600, w!("Consolas")),
            background: CreateSolidBrush(BACKGROUND),
            lines: Vec::new(),
            status: String::new(),
            painted: None,
            front: false,
        };
        SendMessageW(input, EM_SETLIMITTEXT, Some(WPARAM(14)), None);
        SendMessageW(input, WM_SETFONT, Some(WPARAM(font(22, 600, w!("Consolas")).0 as usize)), None);
        SendMessageW(button, WM_SETFONT, Some(WPARAM(ui.text.0 as usize)), None);
        describe(&mut ui);
        UI.set(Some(ui));
        cover_screens(window);
        let _ = SwitchDesktop(desktop);
        let _ = SetFocus(Some(input));
        SetTimer(Some(window), 1, TICK_MS, None);
        let mut m = MSG::default();
        while GetMessageW(&mut m, None, 0, 0).as_bool() {
            if m.message == WM_KEYDOWN && m.wParam.0 == VK_RETURN.0 as usize {
                submit(window);
                continue;
            }
            let _ = TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    Ok(())
}

fn main() -> windows::core::Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("--warm") => return Ok(()),
        Some("--probe") => std::process::exit(lockdown::probe_exit_code()),
        // Đợi bản đang chạy phủ xong và vẽ xong; bên gọi giới hạn thời gian.
        Some("--check") => loop {
            if covered(|d| d.starts_with(PREFIX) && painted()) {
                std::process::exit(0);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        },
        _ => {}
    }
    // Mỗi phiên chỉ một màn hình khóa. Bản thứ hai (agentd và guard cùng dựng) chờ sẵn để thế chỗ khi bản kia chết.
    let one = unsafe { CreateMutexW(None, false, &HSTRING::from(r"Local\DLPLockUI"))? };
    unsafe { WaitForSingleObject(one, INFINITE) };
    if Store::new(Path::new(lockdown::DATA)).read().is_ok_and(|r| r.state == LockState::Unlocked) {
        return Ok(());
    }
    show()
}

#[cfg(test)]
mod tests {
    use windows::Win32::Graphics::Gdi::{CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, GetDC, GetPixel, HGDIOBJ, ReleaseDC};

    use super::*;

    /// Vẽ vào bộ nhớ, không tạo cửa sổ hay desktop nào, nên chạy được trên máy phát triển.
    #[test]
    fn draws_with_and_without_status() {
        let dir = std::env::temp_dir().join(format!("dlp-lockui-{}", uuid::Uuid::new_v4()));
        let mut ui = Ui {
            store: Store::new(&dir),
            desktop: HDESK::default(),
            desktop_name: String::new(),
            pulled: 0,
            pulled_since: 0,
            input: HWND::default(),
            button: HWND::default(),
            heading: font(28, 600, w!("Segoe UI")),
            text: font(18, 400, w!("Segoe UI")),
            code: font(44, 600, w!("Consolas")),
            background: unsafe { CreateSolidBrush(BACKGROUND) },
            lines: Vec::new(),
            status: String::new(),
            painted: None,
            front: false,
        };
        describe(&mut ui);
        unsafe {
            let screen = GetDC(None);
            let (dc, bitmap) = (CreateCompatibleDC(Some(screen)), CreateCompatibleBitmap(screen, 1920, 1080));
            SelectObject(dc, HGDIOBJ(bitmap.0));
            for status in ["", "Mã không đúng. Còn 4 lần thử."] {
                ui.status = status.into();
                draw(dc, &RECT { left: 0, top: 0, right: 1920, bottom: 1080 }, &ui);
                assert_eq!(GetPixel(dc, 1, 1), BACKGROUND);
            }
            let _ = DeleteDC(dc);
            ReleaseDC(None, screen);
        }
    }
}
