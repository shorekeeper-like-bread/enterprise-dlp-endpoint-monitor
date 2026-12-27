//! Lớp Windows của agent. Linux và macOS sẽ là module riêng cùng tên hàm (SPEC 4.12).
#![cfg(windows)]

pub mod etw;
pub mod evtlog;
pub mod keystore;
pub mod lockdown;
pub mod pipe;
pub mod protect;
pub mod regwatch;
pub mod snapshot;
pub mod str;
pub mod sys;
pub mod update;
pub mod usb;
pub mod watchdog;
pub mod wfp;
