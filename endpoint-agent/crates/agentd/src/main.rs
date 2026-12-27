//! `dlp-agentd`: service thu thập log, chạy bằng tài khoản SYSTEM.
//!
//! `dlp-agentd run` chạy ngay trong console để gỡ lỗi; chỉ dùng trên máy ảo.

mod enforce;
mod engine;
mod health;
mod inspector;
mod live;
mod policy;
mod record;
mod repo;
mod reports;
mod runtime;
mod supervise;
mod sysmon;
mod update;
mod uplink;

use std::{
    ffi::OsString,
    path::Path,
    sync::{OnceLock, mpsc},
};

use dlp_platform::{lockdown, protect, sys, watchdog};
use windows_service::{
    define_windows_service,
    service::{ServiceControl, ServiceControlAccept, ServiceState, SessionChangeReason},
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
};

pub const SERVICE: &str = "dlp-agentd";
pub const GUARD: &str = "dlp-guard";
pub const CAPABILITIES: [&str; 9] = ["wfp", "lock_desktop", "etw_kernel", "git_watch", "file_watch", "usb_audit", "browser_ext", "system_change", "session_helper"];

/// Tín hiệu từ Windows cho service.
pub enum Signal {
    Stop,
    /// Hồ sơ ghi danh vừa đổi: dừng gọn rồi để SCM dựng lại.
    Restart,
    Session { id: u32, what: &'static str },
}

static STATUS: OnceLock<ServiceStatusHandle> = OnceLock::new();

define_windows_service!(ffi_main, service_main);

fn main() -> anyhow::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("uninstall-check") {
        return update::may_uninstall(Path::new(lockdown::DATA), &std::env::args().nth(2).unwrap_or_default());
    }
    if std::env::args().nth(1).as_deref() == Some("run") {
        sys::ensure_system()?;
        let (send, signals) = mpsc::channel();
        let restart = send.clone();
        std::thread::spawn(move || {
            let _ = std::io::stdin().read_line(&mut String::new());
            let _ = send.send(Signal::Stop);
        });
        return runtime::run(restart, signals);
    }
    Ok(service_dispatcher::start(SERVICE, ffi_main)?)
}

fn service_main(_: Vec<OsString>) {
    let (send, signals) = mpsc::channel();
    let restart = send.clone();
    let handler = move |c| {
        let signal = match c {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if let Some(s) = STATUS.get() {
                    watchdog::report(s, ServiceState::StopPending, ServiceControlAccept::empty(), 0);
                }
                Signal::Stop
            }
            ServiceControl::SessionChange(p) => {
                let what = match p.reason {
                    SessionChangeReason::SessionLogon => "logon",
                    SessionChangeReason::SessionLogoff => "logoff",
                    SessionChangeReason::SessionLock => "lock",
                    SessionChangeReason::SessionUnlock => "unlock",
                    SessionChangeReason::RemoteConnect => "remote_connect",
                    SessionChangeReason::RemoteDisconnect => "remote_disconnect",
                    _ => return ServiceControlHandlerResult::NoError,
                };
                Signal::Session { id: p.notification.session_id, what }
            }
            ServiceControl::Interrogate => return ServiceControlHandlerResult::NoError,
            _ => return ServiceControlHandlerResult::NotImplemented,
        };
        let _ = send.send(signal);
        ServiceControlHandlerResult::NoError
    };
    let Ok(status) = service_control_handler::register(SERVICE, handler) else { return };
    let accepted = ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN | ServiceControlAccept::SESSION_CHANGE;
    let set = |state| watchdog::report(&status, state, accepted, 0);
    let _ = STATUS.set(status);
    set(ServiceState::Running);
    let _ = protect::this_process();
    match runtime::run(restart, signals) {
        Ok(()) => set(ServiceState::Stopped),
        // Chết như bị kill để SCM và guard dựng lại, thay vì báo "đã dừng".
        Err(e) => {
            log::error!("agentd dừng vì lỗi: {e:#}");
            std::process::exit(1);
        }
    }
}
