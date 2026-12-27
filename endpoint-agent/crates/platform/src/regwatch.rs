//! Báo khi một khóa registry dưới HKLM thay đổi, kể cả khóa con.

use std::time::Duration;

use windows::{
    Win32::{
        Foundation::{ERROR_SUCCESS, HANDLE, WAIT_OBJECT_0},
        System::{
            Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_NOTIFY, KEY_WOW64_64KEY, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME, RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW},
            Threading::{CreateEventW, WaitForMultipleObjects},
        },
    },
    core::HSTRING,
};

use crate::sys::Handle;

struct Watch<T> {
    key: HKEY,
    event: Handle,
    tag: T,
}

/// Tối đa 64 khóa, giới hạn của `WaitForMultipleObjects`.
pub struct Watcher<T>(Vec<Watch<T>>);

impl<T: Copy> Watcher<T> {
    /// Khóa không tồn tại thì bỏ qua: lần chụp định kỳ vẫn thấy khi nó xuất hiện.
    pub fn new(keys: impl IntoIterator<Item = (&'static str, T)>) -> Watcher<T> {
        let mut v = Vec::new();
        for (path, tag) in keys {
            let mut key = HKEY::default();
            unsafe {
                if RegOpenKeyExW(HKEY_LOCAL_MACHINE, &HSTRING::from(path), None, KEY_NOTIFY | KEY_WOW64_64KEY, &mut key) != ERROR_SUCCESS {
                    continue;
                }
                match CreateEventW(None, false, false, None) {
                    Ok(e) => v.push(Watch { key, event: Handle(e), tag }),
                    Err(_) => {
                        let _ = RegCloseKey(key);
                    }
                }
            }
        }
        assert!(v.len() <= 64);
        v.iter().for_each(arm);
        Watcher(v)
    }

    pub fn wait(&self, timeout: Duration) -> Option<T> {
        let handles: Vec<HANDLE> = self.0.iter().map(|w| w.event.0).collect();
        if handles.is_empty() {
            std::thread::sleep(timeout);
            return None;
        }
        let r = unsafe { WaitForMultipleObjects(&handles, false, timeout.as_millis() as u32) };
        let w = self.0.get(r.0.checked_sub(WAIT_OBJECT_0.0)? as usize)?;
        arm(w); // đăng ký chỉ có giá trị một lần
        Some(w.tag)
    }
}

fn arm<T>(w: &Watch<T>) {
    let _ = unsafe { RegNotifyChangeKeyValue(w.key, true, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET, Some(w.event.0), true) };
}

impl<T> Drop for Watcher<T> {
    fn drop(&mut self) {
        for w in &self.0 {
            let _ = unsafe { RegCloseKey(w.key) };
        }
    }
}
