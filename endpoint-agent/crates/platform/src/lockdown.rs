//! Phần thi hành khóa dùng chung cho `dlp-agentd`, `dlp-guard`, màn hình khóa và `dlp-rescue`.

use std::{
    collections::HashMap,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};

use crate::{
    sys::{self, Child},
    wfp,
};

pub const DATA: &str = r"C:\ProgramData\DLP";
pub const CONFIG_KEY: &str = r"SOFTWARE\DLP";
pub const LOCKUI: &str = "dlp-lockui.exe";

pub fn update_dir() -> PathBuf {
    Path::new(DATA).join("update")
}

/// Cổng an toàn hai lớp: thiếu một trong hai thì chỉ ghi log "sẽ khóa".
pub fn live() -> bool {
    sys::read_config(CONFIG_KEY, "enforcement").is_some_and(|v| v == "live") && Path::new(DATA).join("ALLOW_ENFORCEMENT").exists()
}

/// Màn hình khóa của từng phiên đăng nhập.
pub struct Screens {
    exe: PathBuf,
    children: HashMap<u32, Child>,
    /// Lần dựng gần nhất và số lần liền nhau nó chết ngay.
    tries: HashMap<u32, (Instant, u32)>,
}

/// Chết sớm hơn ngần này là hỏng, không phải bị đóng.
const EARLY: Duration = Duration::from_secs(5);

/// Màn hình khóa cứ dựng lên là sập thì dựng lại thưa dần, để không làm nghẽn cả máy. Hai lần đầu vẫn làm ngay.
fn pause(deaths: u32) -> Duration {
    Duration::from_millis(if deaths < 3 { 0 } else { 500 << (deaths - 3).min(3) })
}

impl Screens {
    pub fn new(install: &Path) -> Screens {
        Screens { exe: install.join(LOCKUI), children: HashMap::new(), tries: HashMap::new() }
    }

    /// Dựng màn hình khóa ở phiên nào chưa có. Trả số phiên đang được che và lỗi gặp phải.
    /// Hai nơi cùng gọi cũng không sao: bản thứ hai trong một phiên chờ sẵn để thế chỗ.
    pub fn keep(&mut self) -> (usize, Vec<String>) {
        let sessions = sys::sessions();
        self.children.retain(|id, c| {
            // Thoát với mã 0 là vì đã mở khóa, không phải sập.
            if c.wait(Duration::ZERO) == Some(0) {
                self.tries.remove(id);
            }
            sessions.iter().any(|s| s.id == *id) && c.running()
        });
        let mut errors = Vec::new();
        for s in &sessions {
            if self.children.contains_key(&s.id) {
                continue;
            }
            let deaths = match self.tries.get(&s.id) {
                Some((at, n)) if at.elapsed() < EARLY => n + 1,
                _ => 0,
            };
            if self.tries.get(&s.id).is_some_and(|(at, _)| at.elapsed() < pause(deaths)) {
                errors.push(format!("phiên {}: màn hình khóa chết ngay sau khi dựng, {deaths} lần liền", s.id));
                continue;
            }
            self.tries.insert(s.id, (Instant::now(), deaths));
            match sys::spawn_system_in_session(s.id, &self.exe, "") {
                Ok(c) => {
                    self.children.insert(s.id, c);
                }
                Err(e) => errors.push(format!("phiên {}: {e:#}", s.id)),
            }
        }
        (self.children.len(), errors)
    }

    /// Hỏi từng phiên xem màn hình khóa đã phủ lên chưa.
    pub fn confirm(&self, limit: Duration) -> Result<()> {
        for id in self.children.keys() {
            let c = sys::spawn_system_in_session(*id, &self.exe, "--check")?;
            match c.wait(limit) {
                Some(0) => {}
                Some(_) => bail!("màn hình khóa chưa phủ lên ở phiên {id}"),
                None => {
                    c.kill();
                    bail!("không hỏi được màn hình khóa ở phiên {id}");
                }
            }
        }
        Ok(())
    }
}

/// Chạy thử các chương trình của lúc khóa khi còn mạng. Lần chạy đầu của file lạ, antivirus có thể giữ lại để
/// hỏi máy chủ của nó; nếu chuyện đó rơi vào lúc đã cắt mạng thì lần khóa đầu chậm hàng chục giây.
pub fn warm_up(install: &Path) -> Result<()> {
    for (exe, arg) in [(LOCKUI, "--warm"), ("dlp-rescue.exe", "status")] {
        Command::new(install.join(exe)).arg(arg).output().context(exe)?;
    }
    Ok(())
}

/// Nhờ một tiến trình không phải agent thử nối ra ngoài. Trả mô tả nếu đúng là không ra được.
pub fn probe(install: &Path) -> Result<&'static str> {
    let s = Command::new(install.join(LOCKUI)).arg("--probe").creation_flags(sys::URGENT).status().context("chạy phép thử mạng")?;
    match s.code() {
        Some(0) => Ok("probe blocked"),
        Some(3) => Ok("probe: máy không có đường mạng để thử"),
        _ => bail!("phép thử cho thấy mạng chưa bị chặn"),
    }
}

/// Mã thoát của `--probe`, để `probe` đọc lại.
pub fn probe_exit_code() -> i32 {
    match wfp::blocked() {
        Ok(true) => 0,
        Ok(false) => 3,
        Err(_) => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_loop_slows_down_but_never_stops() {
        assert_eq!([0, 2, 3, 4, 6, 99].map(|n| pause(n).as_millis()), [0, 0, 500, 1000, 4000, 4000]);
        assert!(pause(u32::MAX) < EARLY, "chờ lâu hơn EARLY thì số lần chết bị đếm lại từ đầu");
    }
}
