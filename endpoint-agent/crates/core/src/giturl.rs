//! Chuẩn hóa URL kho Git và so danh sách cho phép.

use std::collections::HashMap;

use url::Url;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Remote {
    pub host: String,
    /// `to-chuc/kho`, không có `/` đầu và `.git` cuối.
    pub path: String,
}

impl Remote {
    /// Nhận URL đầy đủ và dạng `git@host:org/repo`. Tên người dùng và mật khẩu bị bỏ.
    pub fn parse(raw: &str) -> Option<Remote> {
        let raw = raw.trim();
        let (host, path) = if raw.contains("://") {
            let u = Url::parse(raw).ok()?;
            (u.host_str()?.to_owned(), u.path().to_owned())
        } else {
            let (host, path) = raw.split_once(':')?;
            if host.len() < 2 || host.contains(['\\', '/']) {
                return None;
            }
            (host.rsplit('@').next()?.to_owned(), path.to_owned())
        };
        let path = path.trim_matches('/');
        Some(Remote { host: host.trim_end_matches('.').to_ascii_lowercase(), path: path.strip_suffix(".git").unwrap_or(path).to_owned() })
    }

    /// Mỗi mục là `host` hoặc `host/to-chuc[/kho]`. So nguyên từng đoạn, không so chuỗi con:
    /// `git.congty.vn.evil.com` và `github.com/congty-gia` phải trượt.
    pub fn allowed_by(&self, allow: &[String]) -> bool {
        allow.iter().any(|entry| {
            let (host, prefix) = entry.trim().trim_matches('/').split_once('/').unwrap_or((entry.trim().trim_matches('/'), ""));
            host.eq_ignore_ascii_case(&self.host) && {
                let mut have = self.path.split('/');
                prefix.split('/').filter(|p| !p.is_empty()).all(|want| have.next().is_some_and(|h| h.eq_ignore_ascii_case(want)))
            }
        })
    }
}

impl std::fmt::Display for Remote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.host, self.path)
    }
}

/// `url.<base>.insteadOf` và `pushInsteadOf` trong cấu hình git. Cặp (tiền tố cũ, tiền tố thật).
pub fn parse_instead_of(git_config: &str) -> Vec<(String, String)> {
    let (mut base, mut out) = (None::<String>, Vec::new());
    for line in git_config.lines().map(str::trim) {
        if let Some(section) = line.strip_prefix('[') {
            base = section
                .split_once('"')
                .filter(|(name, _)| name.trim().eq_ignore_ascii_case("url"))
                .and_then(|(_, rest)| rest.rsplit_once('"'))
                .map(|(b, _)| b.to_owned());
        } else if let (Some(base), Some((key, value))) = (&base, line.split_once('='))
            && matches!(key.trim().to_ascii_lowercase().as_str(), "insteadof" | "pushinsteadof")
        {
            out.push((value.trim().trim_matches('"').to_owned(), base.clone()));
        }
    }
    out
}

/// Git chọn tiền tố dài nhất khớp.
pub fn apply_instead_of(url: &str, rules: &[(String, String)]) -> String {
    match rules.iter().filter(|(from, _)| url.starts_with(from.as_str())).max_by_key(|(from, _)| from.len()) {
        Some((from, to)) => format!("{to}{}", &url[from.len()..]),
        None => url.to_owned(),
    }
}

/// Alias `Host` → `HostName` trong `~/.ssh/config`, chỉ alias viết đích danh.
pub fn parse_ssh_config(text: &str) -> HashMap<String, String> {
    let (mut hosts, mut out) = (Vec::<String>::new(), HashMap::new());
    for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        let Some((key, value)) = line.split_once(|c: char| c.is_whitespace() || c == '=') else { continue };
        let value = value.trim_start_matches(|c: char| c.is_whitespace() || c == '=').trim_matches('"');
        match key.to_ascii_lowercase().as_str() {
            "host" => hosts = value.split_whitespace().map(str::to_ascii_lowercase).collect(),
            "match" => hosts.clear(),
            "hostname" => {
                for h in &hosts {
                    // OpenSSH lấy giá trị xuất hiện đầu tiên.
                    out.entry(h.clone()).or_insert_with(|| value.replace("%h", h).to_ascii_lowercase());
                }
            }
            _ => {}
        }
    }
    out
}
