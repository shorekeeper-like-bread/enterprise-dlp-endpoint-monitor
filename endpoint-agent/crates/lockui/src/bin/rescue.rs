//! `dlp-rescue`: cứu máy đang khóa khi agent hỏng. Chạy bằng quyền Administrator, dùng được trong Safe Mode.

use std::path::Path;

use anyhow::{Result, bail};
use dlp_core::lock::{Attempt, LockState, Store};
use dlp_platform::{lockdown, wfp};

const USAGE: &str = "dlp-rescue status          xem trạng thái khóa và mã thử thách
dlp-rescue unlock <mã>     mở bằng mã khôi phục 10 ký tự
dlp-rescue cleanup         gỡ bộ lọc mạng còn sót khi máy đã được mở";

fn release() {
    match wfp::release() {
        Ok(n) => println!("Đã gỡ {n} bộ lọc mạng."),
        // Safe Mode không chạy Base Filtering Engine.
        Err(e) => println!("Chưa gỡ được bộ lọc mạng ({e:#}).\nKhởi động lại Windows bình thường: agent sẽ tự gỡ, hoặc chạy `dlp-rescue cleanup`."),
    }
}

fn main() -> Result<()> {
    let store = Store::new(Path::new(lockdown::DATA));
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["status"] => {
            let r = store.read()?;
            match r.state {
                LockState::Unlocked => println!("Máy không bị khóa."),
                s => println!("Đang khóa: {s:?} từ {}\nMã máy: {}\nMã thử thách: {}", r.locked_at.as_deref().unwrap_or("?"), r.machine, r.spoken_challenge()),
            }
            if let Ok(n) = wfp::count() {
                println!("Bộ lọc mạng đang đặt: {n}");
            }
        }
        ["unlock", code] => match store.update(|r| r.try_code(code, time::OffsetDateTime::now_utc()))? {
            Attempt::Unlocked => {
                println!("Đã mở khóa.");
                release();
            }
            Attempt::NotLocked => println!("Máy không bị khóa. Nếu mạng vẫn bị chặn, chạy `dlp-rescue cleanup`."),
            Attempt::Wrong { left } => bail!("mã không đúng, còn {left} lần"),
            Attempt::Wait { seconds } => bail!("nhập sai nhiều lần, chờ {} phút", seconds.div_ceil(60)),
        },
        ["cleanup"] => {
            if store.read()?.state != LockState::Unlocked {
                bail!("máy đang khóa; dùng `dlp-rescue unlock <mã>`");
            }
            release();
        }
        _ => println!("{USAGE}"),
    }
    Ok(())
}
