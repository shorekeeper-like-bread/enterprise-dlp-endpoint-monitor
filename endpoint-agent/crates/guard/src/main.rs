//! `dlp-guard`: service nhỏ dựng lại `dlp-agentd` khi nó bị kill, và giữ màn hình khóa trong lúc agentd chưa sống lại.
//! Cố ý không có mạng, không đọc dữ liệu, để gần như không có lý do gì tự nó chết.

use std::{
    ffi::OsString,
    path::Path,
    sync::{
        OnceLock,
        mpsc::{self, RecvTimeoutError},
    },
    time::{Duration, Instant},
};

use dlp_core::lock::{LockState, Store};
use dlp_platform::{
    lockdown::{self, Screens},
    protect, update,
    watchdog::{self, Backoff, Health, Pulse, Watch},
};
use windows_service::{
    define_windows_service,
    service::{ServiceControl, ServiceControlAccept, ServiceState},
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
};

static STATUS: OnceLock<ServiceStatusHandle> = OnceLock::new();

define_windows_service!(ffi_main, service_main);

fn main() -> anyhow::Result<()> {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if let [flag, dir] = &args[..]
        && flag == "--update"
    {
        return update::run(Path::new(dir));
    }
    Ok(service_dispatcher::start("dlp-guard", ffi_main)?)
}

fn service_main(_: Vec<OsString>) {
    let (send, stop) = mpsc::channel();
    let handler = move |c| match c {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(s) = STATUS.get() {
                watchdog::report(s, ServiceState::StopPending, ServiceControlAccept::empty(), 0);
            }
            let _ = send.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(status) = service_control_handler::register("dlp-guard", handler) else { return };
    let set = |state| watchdog::report(&status, state, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN, 0);
    let _ = STATUS.set(status);
    set(ServiceState::Running);
    let _ = protect::this_process();
    let _ = update::resume(&lockdown::update_dir());
    let (mut pulse, mut watch) = (Pulse::new("dlp-guard"), Watch::default());
    let mut backoff = Backoff::default();
    let store = Store::new(Path::new(lockdown::DATA));
    let mut screens = std::env::current_exe().ok().and_then(|p| p.parent().map(Screens::new));
    while let Err(RecvTimeoutError::Timeout) = stop.recv_timeout(Duration::from_secs(1)) {
        pulse.beat();
        let agent = watchdog::check("dlp-agentd");
        if agent == Health::Running {
            if watch.hung("dlp-agentd") {
                watchdog::kill("dlp-agentd");
            }
            continue;
        }
        if let Some(s) = &mut screens
            && lockdown::live()
            && store.read().is_ok_and(|r| r.state != LockState::Unlocked)
        {
            s.keep();
        }
        if agent == Health::Crashed && backoff.allow(Instant::now()) {
            let _ = watchdog::start("dlp-agentd");
        }
    }
    set(ServiceState::Stopped);
}
