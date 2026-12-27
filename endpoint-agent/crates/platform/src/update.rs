//! Cài bản mới và quay lui. Phần này chạy trong một bản sao của `dlp-guard.exe` đặt ngoài thư mục cài đặt, vì
//! Windows Installer dừng và thay cả hai service trong lúc cài.
//!
//! Bản mới chỉ được giữ lại khi chính nó nối được tới server; quá năm phút thì chép lại các file cũ.

use std::{
    fs,
    os::windows::{fs::OpenOptionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use dlp_core::release::VERSION;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{lockdown::CONFIG_KEY, sys, watchdog};

const JOB: &str = "job.json";
const CONFIRMED: &str = "confirmed";
const RESULT: &str = "result.json";
const UPDATER: &str = "dlp-updater.exe";
const BUSY: i32 = 1618; // ERROR_INSTALL_ALREADY_RUNNING
const DETACHED: u32 = 0x0000_0008; // DETACHED_PROCESS
/// Đếm số giây máy thật sự thức, để gập máy giữa chừng không thành cập nhật hỏng.
const PATIENCE: u32 = 300;

#[derive(Debug, Serialize, Deserialize)]
pub struct Job {
    pub version: String,
    pub msi: PathBuf,
    pub install: PathBuf,
    /// Chính bản này đã cài một lần rồi quay lui, nên Windows Installer tưởng nó vẫn đang có mặt.
    pub again: bool,
    #[serde(default)]
    pub installed: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub version: String,
    pub ok: bool,
    pub detail: String,
    /// Windows Installer đã ghi nhận bản này.
    pub installed: bool,
}

fn save(dir: &Path, name: &str, v: &impl Serialize) -> Result<()> {
    let tmp = dir.join(format!("{name}.tmp"));
    fs::write(&tmp, serde_json::to_vec(v)?)?;
    Ok(fs::rename(tmp, dir.join(name))?)
}

fn load<T: serde::de::DeserializeOwned>(dir: &Path, name: &str) -> Option<T> {
    serde_json::from_slice(&fs::read(dir.join(name)).ok()?).ok()
}

fn copy_all(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir_all(to)?;
    for e in fs::read_dir(from)? {
        let e = e?;
        if e.file_type()?.is_file() {
            fs::copy(e.path(), to.join(e.file_name())).with_context(|| format!("chép {}", e.path().display()))?;
        }
    }
    Ok(())
}

pub fn pending(dir: &Path) -> bool {
    dir.join(JOB).exists()
}

/// Sao lưu bản đang chạy rồi giao việc cho trình cập nhật.
pub fn begin(dir: &Path, job: &Job) -> Result<()> {
    let backup = dir.join("backup");
    let _ = fs::remove_dir_all(&backup);
    copy_all(&job.install, &backup)?;
    fs::copy(job.install.join("dlp-guard.exe"), dir.join(UPDATER))?;
    let _ = fs::remove_file(dir.join(CONFIRMED));
    save(dir, JOB, job)?;
    resume(dir)
}

/// Gọi thêm lúc khởi động: máy có thể tắt giữa lúc đang cập nhật. Đang có bản khác chạy thì bản sau tự thoát.
pub fn resume(dir: &Path) -> Result<()> {
    if pending(dir) {
        Command::new(dir.join(UPDATER)).arg("--update").arg(dir).creation_flags(DETACHED).spawn()?;
    }
    Ok(())
}

/// Bản đang chạy đã nối được tới server.
pub fn confirm(dir: &Path) {
    if pending(dir) {
        let _ = save(dir, CONFIRMED, &VERSION);
    }
}

/// Kết quả lần cập nhật vừa rồi, trả đúng một lần.
pub fn outcome(dir: &Path) -> Option<Outcome> {
    let o = load(dir, RESULT)?;
    let _ = fs::remove_file(dir.join(RESULT));
    Some(o)
}

/// Những việc đụng tới Windows, tách ra để thử được phần quyết định.
trait Host {
    fn install(&mut self, job: &Job) -> Result<()>;
    fn stop(&mut self) -> Result<()>;
    fn start(&mut self);
    fn tick(&mut self);
}

pub fn run(dir: &Path) -> Result<()> {
    // Giữ file mở độc quyền: chỉ một trình cập nhật chạy tại một thời điểm.
    let Ok(_only) = fs::File::options().create(true).write(true).truncate(false).share_mode(0).open(dir.join("lock")) else { return Ok(()) };
    drive(dir, &mut Windows { dir: dir.to_owned() })
}

fn drive(dir: &Path, host: &mut dyn Host) -> Result<()> {
    let Some(mut job) = load::<Job>(dir, JOB) else { return Ok(()) };
    let finish = |job: &Job, ok: bool, detail: String| -> Result<()> {
        save(dir, RESULT, &Outcome { version: job.version.clone(), ok, detail, installed: job.installed })?;
        for f in [JOB.as_ref(), CONFIRMED.as_ref(), job.msi.as_path()] {
            let _ = fs::remove_file(dir.join(f));
        }
        Ok(())
    };
    if !job.installed {
        // Cài hỏng thì Windows Installer đã tự trả lại bản cũ.
        if let Err(e) = host.install(&job) {
            finish(&job, false, format!("{e:#}"))?;
            host.start();
            return Ok(());
        }
        job.installed = true;
        save(dir, JOB, &job)?;
    }
    for _ in 0..PATIENCE {
        if load::<String>(dir, CONFIRMED).is_some_and(|v| v == job.version) {
            return finish(&job, true, String::new());
        }
        host.tick();
    }
    host.stop()?;
    restore(&dir.join("backup"), &job.install)?;
    // Ghi kết quả trước khi bật lại, để bản cũ vừa lên đã đọc được.
    finish(&job, false, "bản mới không nối được tới server trong 5 phút, đã quay về bản cũ".into())?;
    host.start();
    Ok(())
}

/// File đang chạy không ghi đè được nhưng đổi tên được.
fn restore(backup: &Path, install: &Path) -> Result<()> {
    ensure!(backup.join("dlp-agentd.exe").exists(), "không còn bản sao lưu");
    for e in fs::read_dir(install)? {
        let p = e?.path();
        if p.extension().is_some_and(|x| x == "hong") {
            let _ = fs::remove_file(p);
        }
    }
    for e in fs::read_dir(backup)? {
        let name = e?.file_name();
        let target = install.join(&name);
        if fs::remove_file(&target).is_err() && target.exists() {
            fs::rename(&target, install.join(format!("{}.hong", name.to_string_lossy())))?;
        }
    }
    copy_all(backup, install)
}

struct Windows {
    dir: PathBuf,
}

const SERVICES: [&str; 2] = ["dlp-guard", "dlp-agentd"];

impl Host for Windows {
    fn install(&mut self, job: &Job) -> Result<()> {
        let mut c = Command::new(r"C:\Windows\System32\msiexec.exe");
        c.arg("/i").arg(&job.msi).args(["/qn", "/norestart", "/l*v"]).arg(self.dir.join("msi.log"));
        if job.again {
            c.args(["REINSTALL=ALL", "REINSTALLMODE=amus"]);
        }
        // Component này không giữ lại khi nâng cấp nên phải truyền lại, nếu không trình duyệt mất extension.
        if let Some(x) = sys::read_config(CONFIG_KEY, "browser_extension") {
            c.arg(format!("BROWSER_EXTENSION={x}"));
        }
        let mut run = || anyhow::Ok(c.status().context("chạy msiexec")?.code().unwrap_or(-1));
        let mut code = run()?;
        // Windows đang cài thứ khác, thường là Windows Update: chờ tới lượt, tối đa 30 phút.
        for _ in 0..60 {
            if code != BUSY {
                break;
            }
            std::thread::sleep(Duration::from_secs(30));
            code = run()?;
        }
        // 3010 và 1641: xong, còn file chờ khởi động lại mới thay.
        ensure!(matches!(code, 0 | 3010 | 1641), "msiexec trả mã {code}");
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        for s in SERVICES {
            watchdog::stop(s, Duration::from_secs(30));
        }
        Ok(())
    }

    fn start(&mut self) {
        for s in SERVICES {
            let _ = watchdog::start(s);
        }
    }

    fn tick(&mut self) {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Để ghi vào nhật ký.
pub fn describe(o: &Outcome) -> (&'static str, serde_json::Value) {
    if o.ok { ("agent.updated", json!({"version": o.version})) } else { ("agent.update_failed", json!({"version": o.version, "error": o.detail})) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        dir: PathBuf,
        install: PathBuf,
        fails: bool,
        confirms: Option<(u32, &'static str)>,
        ticks: u32,
        calls: Vec<&'static str>,
    }

    impl Host for Fake {
        fn install(&mut self, _: &Job) -> Result<()> {
            self.calls.push("install");
            ensure!(!self.fails, "msiexec trả mã 1603");
            fs::write(self.install.join("dlp-agentd.exe"), "moi")?;
            Ok(())
        }
        fn stop(&mut self) -> Result<()> {
            self.calls.push("stop");
            Ok(())
        }
        fn start(&mut self) {
            assert!(self.dir.join(RESULT).exists(), "phải ghi kết quả trước khi bật lại");
            self.calls.push("start");
        }
        fn tick(&mut self) {
            self.ticks += 1;
            if let Some((at, v)) = self.confirms
                && at == self.ticks
            {
                save(&self.dir, CONFIRMED, &v).unwrap();
            }
        }
    }

    fn drill(set: impl FnOnce(&mut Fake)) -> (Fake, Outcome, String) {
        let tmp = tempfile::tempdir().unwrap();
        let (dir, install) = (tmp.path().join("u"), tmp.path().join("i"));
        fs::create_dir_all(dir.join("backup")).unwrap();
        fs::create_dir_all(&install).unwrap();
        fs::write(install.join("dlp-agentd.exe"), "cu").unwrap();
        copy_all(&install, &dir.join("backup")).unwrap();
        save(&dir, JOB, &Job { version: "2.0.0".into(), msi: "a.msi".into(), install: install.clone(), again: false, installed: false }).unwrap();
        let mut f = Fake { dir: dir.clone(), install: install.clone(), ..Default::default() };
        set(&mut f);
        drive(&dir, &mut f).unwrap();
        assert!(!pending(&dir));
        let o = outcome(&dir).unwrap();
        assert!(outcome(&dir).is_none());
        (f, o, fs::read_to_string(install.join("dlp-agentd.exe")).unwrap())
    }

    #[test]
    fn keeps_a_version_that_reaches_the_server() {
        let (f, o, exe) = drill(|f| f.confirms = Some((7, "2.0.0")));
        assert!(o.ok && f.calls == ["install"] && f.ticks == 7 && exe == "moi");
    }

    #[test]
    fn rolls_back_a_silent_version() {
        // Bản cũ báo "nối được" trước khi bị thay thì không tính.
        let (f, o, exe) = drill(|f| f.confirms = Some((1, "1.0.0")));
        assert!(!o.ok && o.installed && f.ticks == PATIENCE && exe == "cu");
        assert_eq!(f.calls, ["install", "stop", "start"]);
    }

    #[test]
    fn failed_install_is_reported() {
        let (f, o, exe) = drill(|f| f.fails = true);
        assert!(!o.ok && !o.installed && o.detail.contains("1603") && f.ticks == 0 && exe == "cu");
    }

    #[test]
    fn restores_over_a_running_exe() {
        let tmp = tempfile::tempdir().unwrap();
        let (backup, install) = (tmp.path().join("b"), tmp.path().join("i"));
        fs::create_dir_all(&backup).unwrap();
        fs::create_dir_all(&install).unwrap();
        fs::write(backup.join("dlp-agentd.exe"), "cu").unwrap();
        let running = install.join("dlp-agentd.exe");
        fs::copy(r"C:\Windows\System32\ping.exe", &running).unwrap();
        let mut child = Command::new(&running).args(["-n", "20", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        restore(&backup, &install).unwrap();
        assert_eq!(fs::read_to_string(&running).unwrap(), "cu");
        child.kill().unwrap();
        child.wait().unwrap();
        restore(&backup, &install).unwrap();
    }
}
