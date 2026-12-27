//! Hai service canh nhau. Service bị dừng đúng cách (quyền quản trị, mã thoát 0) thì để yên, nếu không
//! IT không gỡ hay nâng cấp được; bị kill thì Windows ghi mã thoát khác 0 và phải dựng lại.

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use windows_service::{
    service::{ServiceAccess, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType},
    service_control_handler::ServiceStatusHandle,
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use winreg::{
    RegKey,
    enums::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_OPTION_VOLATILE},
};

const WINDOW: Duration = Duration::from_secs(600);
const SLOW: Duration = Duration::from_secs(300);
/// Khóa registry chỉ nằm trong bộ nhớ, thừa hưởng quyền của `SOFTWARE\DLP` nên tài khoản thường không giả nhịp được.
const PULSES: &str = r"SOFTWARE\DLP\pulse";
/// Số lần thăm liên tiếp, cách nhau một giây, không thấy nhịp mới. Máy ngủ thì cả hai bên cùng ngừng đếm.
const HUNG_AFTER: u32 = 60;

/// Quá 5 lần trong 10 phút thì chỉ thử lại mỗi 5 phút: vòng lặp crash còn hại hơn mất giám sát tạm thời.
#[derive(Default)]
pub struct Backoff(VecDeque<Instant>);

impl Backoff {
    pub fn allow(&mut self, now: Instant) -> bool {
        while self.0.front().is_some_and(|t| now.duration_since(*t) > WINDOW) {
            self.0.pop_front();
        }
        if self.0.len() >= 5 && self.0.back().is_some_and(|t| now.duration_since(*t) < SLOW) {
            return false;
        }
        self.0.push_back(now);
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Running,
    /// Bị dừng qua Service Control Manager.
    Stopped,
    Crashed,
    Missing,
}

impl Health {
    pub fn as_str(self) -> &'static str {
        match self {
            Health::Running => "ok",
            Health::Stopped => "stopped",
            Health::Crashed => "crashed",
            Health::Missing => "missing",
        }
    }
}

pub fn check(service: &str) -> Health {
    let status = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service(service, ServiceAccess::QUERY_STATUS))
        .and_then(|s| s.query_status());
    match status {
        Err(_) => Health::Missing,
        Ok(s) if s.current_state != ServiceState::Stopped => Health::Running,
        Ok(s) if matches!(s.exit_code, ServiceExitCode::Win32(0)) => Health::Stopped,
        Ok(_) => Health::Crashed,
    }
}

/// Báo trạng thái của chính service này. Phải báo `StopPending` ngay khi nhận lệnh dừng: `Restart-Service` thấy service
/// vẫn "đang chạy" sau hai giây thì coi như lệnh hỏng và không bật lại nữa.
pub fn report(handle: &ServiceStatusHandle, state: ServiceState, accepted: ServiceControlAccept, exit: u32) {
    let _ = handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accepted,
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: 0,
        wait_hint: if state == ServiceState::StopPending { Duration::from_secs(30) } else { Duration::ZERO },
        process_id: None,
    });
}

pub fn start(service: &str) -> anyhow::Result<()> {
    let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    Ok(m.open_service(service, ServiceAccess::START)?.start::<&str>(&[])?)
}

/// Dừng cho đàng hoàng, quá giờ thì kill.
pub fn stop(service: &str, limit: Duration) {
    let open = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).and_then(|m| m.open_service(service, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS));
    let Ok(s) = open else { return };
    let _ = s.stop();
    let end = Instant::now() + limit;
    while Instant::now() < end {
        if s.query_status().is_ok_and(|s| s.current_state == ServiceState::Stopped) {
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    kill(service);
}

/// Service treo: kill để nó mang mã thoát khác 0, từ đó Windows và bên canh dựng lại như khi bị crash.
pub fn kill(service: &str) {
    let pid = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service(service, ServiceAccess::QUERY_STATUS))
        .and_then(|s| s.query_status())
        .ok()
        .and_then(|s| s.process_id);
    if let Some(pid) = pid.filter(|p| *p != 0) {
        let _ = crate::sys::terminate(pid);
    }
}

/// Nhịp của chính service này.
pub struct Pulse {
    key: Option<RegKey>,
    service: &'static str,
    count: u32,
}

impl Pulse {
    /// Ghi 0 để bên canh biết nhịp cũ là của lần chạy trước.
    pub fn new(service: &'static str) -> Pulse {
        let key = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey_with_options_flags(PULSES, REG_OPTION_VOLATILE, KEY_SET_VALUE | KEY_WOW64_64KEY).ok().map(|(k, _)| k);
        let mut p = Pulse { key, service, count: 0 };
        p.write();
        p
    }

    fn write(&mut self) {
        if let Some(k) = &self.key {
            let _ = k.set_value(self.service, &self.count);
        }
    }

    pub fn beat(&mut self) {
        self.count = self.count.wrapping_add(1).max(1);
        self.write();
    }
}

/// Canh nhịp của service bên kia.
#[derive(Default)]
pub struct Watch {
    last: u32,
    silent: u32,
}

impl Watch {
    pub fn hung(&mut self, service: &str) -> bool {
        let now = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(PULSES, KEY_QUERY_VALUE | KEY_WOW64_64KEY).and_then(|k| k.get_value(service)).unwrap_or(0);
        self.missed(now)
    }

    /// 0 là chưa vào nhịp, ví dụ đang chờ ghi danh.
    fn missed(&mut self, now: u32) -> bool {
        if now == 0 || now != self.last {
            (self.last, self.silent) = (now, 0);
            return false;
        }
        self.silent += 1;
        if self.silent < HUNG_AFTER {
            return false;
        }
        self.silent = 0;
        true
    }
}

/// Windows tự chạy lại service sau 1, 5 rồi 30 giây; hết một ngày êm thì đếm lại từ đầu.
pub fn set_recovery(service: &str) -> anyhow::Result<()> {
    use windows_service::service::{ServiceAction, ServiceActionType, ServiceFailureActions, ServiceFailureResetPeriod};
    let restart = |s| ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(s) };
    let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    m.open_service(service, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)?.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart(1), restart(5), restart(30)]),
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slows_down_after_five() {
        let (mut b, t) = (Backoff::default(), Instant::now());
        assert!((0..5).all(|i| b.allow(t + Duration::from_secs(i))));
        assert!(!b.allow(t + Duration::from_secs(6)));
        assert!(b.allow(t + Duration::from_secs(305)));
        assert!(!b.allow(t + Duration::from_secs(306)));
        assert!(b.allow(t + Duration::from_secs(1300)));
    }

    #[test]
    fn notices_a_stuck_counter() {
        let mut w = Watch::default();
        assert!((0..200).all(|_| !w.missed(0)));
        assert!((1..200).all(|n| !w.missed(n)));
        assert_eq!((0..HUNG_AFTER).position(|_| w.missed(199)), Some(HUNG_AFTER as usize - 1));
        assert!(!w.missed(199));
    }

    #[test]
    fn unknown_service_is_missing() {
        assert_eq!(check("dlp-khong-ton-tai"), Health::Missing);
        assert_eq!(check("EventLog"), Health::Running);
    }
}
