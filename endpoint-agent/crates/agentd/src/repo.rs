//! Nhận diện kho Git bằng cách đọc `.git` trực tiếp. Không gọi `git.exe` dưới quyền SYSTEM vì cấu hình
//! trong kho có thể khiến nó chạy chương trình tùy ý.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

use dlp_core::giturl::Remote;
use gix::ObjectId;

use crate::policy::Policy;

/// Kho rất lớn: dừng tìm commit gốc sau chừng này commit và trả "không rõ".
const MAX_COMMITS: usize = 500_000;
const MAX_BLOBS: usize = 200_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Protected,
    Personal,
    Unknown,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Protected => "protected",
            Class::Personal => "personal",
            Class::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Info {
    pub name: String,
    pub root: PathBuf,
    pub class: Class,
    /// Phần trăm blob trùng với các kho được bảo vệ trên máy này.
    pub overlap_pct: Option<u32>,
}

#[derive(Default)]
pub struct Repos {
    /// Kết quả theo thư mục `.git` và commit HEAD, để push liên tục không phải duyệt lại lịch sử.
    cache: HashMap<PathBuf, (Option<ObjectId>, Info)>,
    protected_blobs: HashSet<ObjectId>,
    /// Đổi policy thì xếp loại lại: admin có thể vừa thêm kho cần bảo vệ.
    policy_version: u64,
}

struct Facts {
    head: Option<ObjectId>,
    remotes: Vec<String>,
    roots: Option<Vec<String>>,
    blobs: Vec<ObjectId>,
}

fn read(repo: &gix::Repository) -> Facts {
    let head = repo.head_id().ok().map(|id| id.detach());
    let remotes = repo
        .remote_names()
        .iter()
        .filter_map(|n| repo.find_remote(&**n).ok()?.url(gix::remote::Direction::Fetch).map(|u| u.to_bstring().to_string()))
        .collect();
    let roots = head.filter(|_| !repo.is_shallow().unwrap_or(true)).and_then(|h| {
        let mut roots = Vec::new();
        for (i, c) in repo.rev_walk([h]).all().ok()?.enumerate() {
            let c = c.ok()?;
            if i > MAX_COMMITS {
                return None;
            }
            if c.parent_ids.is_empty() {
                roots.push(c.id.to_string());
            }
        }
        Some(roots)
    });
    let blobs = (|| {
        let tree = repo.head_commit().ok()?.tree().ok()?;
        let files = tree.traverse().breadthfirst.files().ok()?;
        Some(files.into_iter().filter(|e| e.mode.is_blob()).map(|e| e.oid).take(MAX_BLOBS).collect())
    })()
    .unwrap_or_default();
    Facts { head, remotes, roots, blobs }
}

impl Repos {
    /// `dir` là thư mục bất kỳ bên trong kho.
    pub fn inspect(&mut self, dir: &Path, policy: &Policy) -> Option<Info> {
        let git_dir = dir.ancestors().map(|d| d.join(".git")).find(|g| g.exists()).or_else(|| dir.join("HEAD").exists().then(|| dir.to_owned()))?;
        let repo = gix::open_opts(&git_dir, gix::open::Options::isolated()).ok()?;
        let head = repo.head_id().ok().map(|id| id.detach());
        if self.policy_version != policy.version {
            self.policy_version = policy.version;
            self.cache.clear();
        }
        if let Some((cached, info)) = self.cache.get(&git_dir)
            && *cached == head
        {
            return Some(info.clone());
        }
        let facts = read(&repo);
        let (class, overlap_pct) = self.classify(&facts, policy);
        if class == Class::Protected {
            self.protected_blobs.extend(&facts.blobs);
        }
        let root = repo.workdir().unwrap_or(&git_dir).to_owned();
        let name = facts
            .remotes
            .iter()
            .find_map(|r| Remote::parse(r)?.path.rsplit('/').next().map(str::to_owned))
            .unwrap_or_else(|| root.file_name().unwrap_or_default().to_string_lossy().into_owned());
        let info = Info { name, root, class, overlap_pct };
        self.cache.insert(git_dir, (facts.head, info.clone()));
        Some(info)
    }

    fn classify(&self, f: &Facts, policy: &Policy) -> (Class, Option<u32>) {
        let known_root = f.roots.as_ref().is_some_and(|r| r.iter().any(|c| policy.protected_root_commits.contains(c)));
        let company_remote = f.remotes.iter().any(|r| Remote::parse(r).is_some_and(|r| r.allowed_by(&policy.git_remotes_allow)));
        // Blob SHA chỉ phụ thuộc nội dung, nên xóa .git rồi init lại vẫn bị nhận ra.
        let overlap = (!f.blobs.is_empty() && !self.protected_blobs.is_empty())
            .then(|| (f.blobs.iter().filter(|b| self.protected_blobs.contains(*b)).count() * 100 / f.blobs.len()) as u32);
        let class = if known_root || company_remote || overlap.is_some_and(|p| p >= 30) {
            Class::Protected
        } else if f.roots.is_some() && overlap.unwrap_or(0) < 5 {
            Class::Personal
        } else {
            Class::Unknown
        };
        (class, overlap)
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        let ok = Command::new("git").current_dir(dir).args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]).args(args).output().unwrap();
        assert!(ok.status.success(), "{args:?}: {}", String::from_utf8_lossy(&ok.stderr));
    }

    fn repo(files: &[(&str, &str)], remote: Option<&str>) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        git(d.path(), &["init", "-q"]);
        for (n, c) in files {
            std::fs::write(d.path().join(n), c).unwrap();
        }
        git(d.path(), &["add", "."]);
        git(d.path(), &["commit", "-qm", "x"]);
        if let Some(r) = remote {
            git(d.path(), &["remote", "add", "origin", r]);
        }
        d
    }

    #[test]
    fn recognises_company_code_after_history_is_erased() {
        let policy = Policy::load(Path::new("khong-co")).unwrap();
        let mut repos = Repos::default();
        let code = [("a.rs", "fn a() {}"), ("b.rs", "fn b() {}"), ("c.rs", "fn c() {}")];
        let company = repo(&code, Some("git@github.com:ten-cong-ty/core-banking.git"));
        std::fs::create_dir(company.path().join("sub")).unwrap();
        let i = repos.inspect(&company.path().join("sub"), &policy).unwrap();
        assert_eq!((i.name.as_str(), i.class), ("core-banking", Class::Protected));

        let copied = repo(&code, Some("https://github.com/dat/hobby.git"));
        let i = repos.inspect(copied.path(), &policy).unwrap();
        assert_eq!((i.class, i.overlap_pct), (Class::Protected, Some(100)));

        let own = repo(&[("x.py", "print(1)")], Some("https://github.com/dat/hobby.git"));
        assert_eq!(repos.inspect(own.path(), &policy).unwrap().class, Class::Personal);
        assert!(repos.inspect(Path::new(r"C:\Windows"), &policy).is_none());

        let mut newer = Policy::load(Path::new("khong-co")).unwrap();
        newer.version = policy.version + 1;
        let head = Command::new("git").current_dir(own.path()).args(["rev-parse", "HEAD"]).output().unwrap().stdout;
        newer.protected_root_commits.insert(String::from_utf8(head).unwrap().trim().to_owned());
        assert_eq!(repos.inspect(own.path(), &newer).unwrap().class, Class::Protected, "policy mới thêm kho này");
    }
}
