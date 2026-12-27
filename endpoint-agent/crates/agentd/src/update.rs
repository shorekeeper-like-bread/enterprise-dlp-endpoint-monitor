//! Tự cập nhật và quyền gỡ cài đặt.

use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use dlp_core::{
    lock::{LockState, Store},
    release::{self, Manifest, VERSION},
};
use dlp_link::{Identity, Link};
use dlp_platform::{
    keystore,
    lockdown::{self, CONFIG_KEY},
    sys,
    update::{self, Job},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{
    runtime::write_atomic,
    uplink::{Uplink, jitter},
};

const EVERY: Duration = Duration::from_secs(3600);
const POLL: Duration = Duration::from_secs(60);
const RETRY_AFTER_S: i64 = 24 * 3600;
const FAILED: &str = "update_failed";
/// Quyền gỡ đang có, server gửi xuống khi chủ bật "Cho phép gỡ".
const PERMIT: &str = "uninstall-permit";
/// Đặt khi Windows Installer sắp gỡ, để agent báo server trước lúc bị dừng.
const LEAVING: &str = "uninstalling";
const LEAVING_FOR: Duration = Duration::from_secs(300);

#[derive(Serialize, Deserialize)]
struct Failed {
    version: String,
    at: i64,
    installed: bool,
}

pub async fn run(up: Arc<Uplink>, install: PathBuf) {
    let dir = lockdown::update_dir();
    let mut refused = String::new();
    let mut wait = Duration::ZERO;
    loop {
        tokio::time::sleep(POLL).await;
        if let Some(o) = update::outcome(&dir) {
            let (name, details) = update::describe(&o);
            up.recorder.event(name, "AGENT", details);
            let failed = (!o.ok).then(|| Failed { version: o.version, at: up.recorder.stamp().at.unix_timestamp(), installed: o.installed });
            if let Err(e) = up.recorder.spool().put(FAILED, &json!(failed)) {
                log::error!("ghi kết quả cập nhật: {e:#}");
            }
        }
        wait = wait.saturating_sub(POLL);
        if !wait.is_zero() || update::pending(&dir) {
            continue;
        }
        wait = jitter(EVERY);
        if let Err(e) = check(&up, &dir, &install).await {
            log::warn!("cập nhật: {e:#}");
            let text = format!("{e:#}");
            if e.is::<Rejected>() && text != refused {
                up.recorder.event("agent.update_rejected", "AGENT", json!({"error": text}));
                refused = text;
            }
        }
    }
}

/// Gói không đúng chữ ký hoặc nội dung, khác với lỗi mạng.
#[derive(Debug)]
struct Rejected(String);

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Rejected {}

async fn check(up: &Uplink, dir: &Path, install: &Path) -> Result<()> {
    // Không có khóa phát hành thì máy này không tự cập nhật.
    let Some(key) = sys::read_config(CONFIG_KEY, "release_key") else { return Ok(()) };
    let link = up.link()?;
    let Some(m) = offer(&link, &hex::decode(key.trim())?).await? else { return Ok(()) };
    let failed: Option<Failed> = up.recorder.spool().get(FAILED)?.and_then(|v| serde_json::from_value(v).ok()).filter(|f: &Failed| f.version == m.version);
    if failed.as_ref().is_some_and(|f| up.recorder.stamp().at.unix_timestamp() - f.at < RETRY_AFTER_S) {
        return Ok(());
    }
    // Cài đặt dừng agent vài giây; máy đang khóa thì để mở xong đã.
    if up.enforcer.record().state != LockState::Unlocked {
        return Ok(());
    }
    std::fs::create_dir_all(dir)?;
    let msi = download(&link, &m, dir).await?;
    up.recorder.event("agent.update_started", "AGENT", json!({"from": VERSION, "version": m.version}));
    update::begin(dir, &Job { version: m.version, msi, install: install.to_owned(), again: failed.is_some_and(|f| f.installed), installed: false })
}

pub async fn offer(link: &Link, release_key: &[u8]) -> Result<Option<Manifest>> {
    let Some(e) = link.check_update(VERSION).await? else { return Ok(None) };
    Ok(Some(release::verify_manifest(&e.payload, &e.signature, release_key, VERSION).map_err(|e| Rejected(format!("{e:#}")))?))
}

/// Tải về và đối chiếu với manifest đã ký; sai thì không để lại file.
pub async fn download(link: &Link, m: &Manifest, dir: &Path) -> Result<PathBuf> {
    let msi = dir.join(format!("dlp-agent-{}.msi", m.version));
    let (mut file, mut hash, mut size) = (std::fs::File::create(&msi)?, Sha256::new(), 0u64);
    link.download(&m.version, |b| {
        size += b.len() as u64;
        ensure!(size <= m.size, Rejected("file cài đặt dài hơn manifest".into()));
        hash.update(b);
        Ok(file.write_all(b)?)
    })
    .await?;
    file.sync_all()?;
    drop(file);
    if size != m.size || hex::encode(hash.finalize()) != m.sha256 {
        let _ = std::fs::remove_file(&msi);
        bail!(Rejected("file cài đặt không khớp manifest".into()));
    }
    Ok(msi)
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Giữ quyền gỡ server vừa gửi, thay quyền cũ. Rỗng hoặc sai thì máy không còn quyền nào.
pub fn keep_permit(data: &Path, id: &Identity, token: &str) -> Result<()> {
    let checked = if token.is_empty() { Ok(false) } else { release::verify_uninstall(token, &id.signing_keys, &id.device_id, now()).map(|()| true) };
    match checked {
        Ok(true) => write_atomic(&data.join(PERMIT), token.as_bytes()),
        other => match std::fs::remove_file(data.join(PERMIT)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => other.map(drop),
        },
    }
}

pub fn permitted(data: &Path, id: &Identity) -> bool {
    std::fs::read_to_string(data.join(PERMIT)).is_ok_and(|t| release::verify_uninstall(&t, &id.signing_keys, &id.device_id, now()).is_ok())
}

/// Agent đang bị dừng để gỡ chứ không phải để tắt máy. Dấu cũ là của lần gỡ bị hủy giữa chừng, bỏ qua.
pub fn leaving(data: &Path) -> bool {
    let mark = data.join(LEAVING);
    let fresh = std::fs::metadata(&mark).and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|d| d < LEAVING_FOR));
    let _ = std::fs::remove_file(mark);
    fresh
}

/// Windows Installer gọi trước khi gỡ; trả lỗi thì việc gỡ bị hủy và mọi thứ giữ nguyên. Không có token thì xét quyền
/// chủ đang cho.
pub fn may_uninstall(data: &Path, token: &str) -> Result<()> {
    if Store::new(data).read().is_ok_and(|r| r.state != LockState::Unlocked) {
        bail!("máy đang khóa, mở khóa trước khi gỡ");
    }
    // Chưa ghi danh hoặc hồ sơ hỏng thì không có gì để đối chiếu, và agent cũng không hoạt động được.
    let Ok(raw) = std::fs::read(data.join("identity.bin")) else { return Ok(()) };
    let Ok(id) = keystore::unwrap_large(&raw).and_then(|b| serde_json::from_slice::<Identity>(&b).context("hồ sơ ghi danh hỏng")) else { return Ok(()) };
    if token.is_empty() {
        ensure!(permitted(data, &id), "chủ hệ thống chưa cho phép gỡ phần mềm trên máy này");
    } else {
        release::verify_uninstall(token, &id.signing_keys, &id.device_id, now())?;
    }
    Ok(std::fs::write(data.join(LEAVING), "")?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_recent_mark_means_uninstalling() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!leaving(dir.path()));
        let mark = dir.path().join(LEAVING);
        std::fs::write(&mark, "").unwrap();
        assert!(leaving(dir.path()));
        assert!(!mark.exists(), "dấu chỉ dùng một lần");
        std::fs::File::create(&mark).unwrap().set_modified(std::time::SystemTime::now() - 2 * LEAVING_FOR).unwrap();
        assert!(!leaving(dir.path()));
    }
}
