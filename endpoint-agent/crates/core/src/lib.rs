//! Phần của agent không phụ thuộc hệ điều hành.

pub mod archive;
pub mod chain;
pub mod cmdline;
pub mod files;
#[doc(hidden)]
pub mod fuzz;
pub mod giturl;
pub mod ipc;
pub mod redact;
pub mod lock;
pub mod release;
pub mod rules;
pub mod spool;
pub mod web;

/// OpenSSL bản tĩnh cần `BCryptGenRandom` nhưng `openssl-sys` không khai báo thư viện này khi dùng GCC.
/// Tham chiếu ở đây để trình liên kết nạp nó trước khi gặp OpenSSL.
#[cfg(all(windows, target_env = "gnu"))]
mod bcrypt {
    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(algorithm: *mut core::ffi::c_void, buffer: *mut u8, len: u32, flags: u32) -> i32;
    }

    #[used]
    static KEEP: unsafe extern "system" fn(*mut core::ffi::c_void, *mut u8, u32, u32) -> i32 = BCryptGenRandom;
}
