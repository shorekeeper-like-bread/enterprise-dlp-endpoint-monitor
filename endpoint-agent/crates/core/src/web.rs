//! Nhật ký truy cập web: bỏ query string, áp mức chi tiết theo loại trang, gom lượt trùng.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

const MERGE_WINDOW_MS: u64 = 5 * 60 * 1000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetailLevel {
    #[default]
    FullPath,
    HostOnly,
    CategoryOnly,
}

/// Danh mục trang. `hosts` khớp chính nó và mọi tên miền con.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Category {
    pub name: String,
    #[serde(default)]
    pub detail_level: DetailLevel,
    pub hosts: Vec<String>,
}

pub struct Categories(HashMap<String, (String, DetailLevel)>);

impl Categories {
    pub fn new(list: &[Category]) -> Categories {
        Categories(list.iter().flat_map(|c| c.hosts.iter().map(|h| (h.to_ascii_lowercase(), (c.name.clone(), c.detail_level)))).collect())
    }

    pub fn lookup(&self, host: &str) -> (&str, DetailLevel) {
        let mut rest = host;
        loop {
            if let Some((name, level)) = self.0.get(rest) {
                return (name, *level);
            }
            match rest.split_once('.') {
                Some((_, parent)) => rest = parent,
                None => return ("uncategorized", DetailLevel::FullPath),
            }
        }
    }
}

/// Host và path, không bao giờ có query, fragment hay thông tin đăng nhập. `None` với trang nội bộ trình duyệt.
pub fn strip(url: &str) -> Option<(String, String)> {
    let u = Url::parse(url).ok()?;
    if !matches!(u.scheme(), "http" | "https") {
        return None;
    }
    // Vài trang nhét tham số vào path sau dấu ';'.
    let path = u.path().split(';').next().unwrap_or("/");
    Some((u.host_str()?.trim_end_matches('.').to_ascii_lowercase(), path.chars().take(512).collect()))
}

pub struct Visit {
    pub source: &'static str,
    pub browser: String,
    pub url: String,
    pub title: String,
    pub active_s: u64,
}

struct Open {
    details: Value,
    first_ms: u64,
    active_s: u64,
    count: u64,
}

/// `active_s` = 0 là một lượt mở trang; lớn hơn 0 là báo thêm thời gian xem của lượt đã mở, có thể rơi
/// vào dòng sau với `visit_count` = 0.
///
/// Gom các lượt cùng trình duyệt, host, path trong 5 phút thành một dòng.
#[derive(Default)]
pub struct Aggregator {
    open: HashMap<(String, String, String), Open>,
}

impl Aggregator {
    pub fn add(&mut self, v: Visit, categories: &Categories, now_ms: u64) {
        let Some((host, path)) = strip(&v.url) else { return };
        let (category, level) = categories.lookup(&host);
        let level = if v.source == "dns" { level.max(DetailLevel::HostOnly) } else { level };
        let mut d = json!({
            "source": v.source, "browser": v.browser, "query_stripped": true, "site_category": category, "detail_level": level,
        });
        let mut key = (v.browser, category.to_owned(), String::new());
        if level != DetailLevel::CategoryOnly {
            d["host"] = json!(host);
            key.1 = host;
        }
        if level == DetailLevel::FullPath {
            d["path"] = json!(path);
            d["title"] = json!(v.title.chars().take(300).collect::<String>());
            key.2 = path;
        }
        let e = self.open.entry(key).or_insert(Open { details: Value::Null, first_ms: now_ms, active_s: 0, count: 0 });
        // Tiêu đề của trang SPA thường có sau lượt đầu, nên giữ bản mới nhất không rỗng.
        if e.details.is_null() || !v.title.is_empty() {
            e.details = d;
        }
        e.active_s += v.active_s;
        e.count += u64::from(v.active_s == 0);
    }

    /// Các dòng đã đủ 5 phút kèm lúc mở trang lần đầu, hoặc tất cả khi `now_ms` là `u64::MAX` (lúc dừng service).
    pub fn take_ready(&mut self, now_ms: u64) -> Vec<(u64, Value)> {
        self.open
            .extract_if(|_, o| now_ms.saturating_sub(o.first_ms) >= MERGE_WINDOW_MS)
            .map(|(_, mut o)| {
                o.details["active_s"] = json!(o.active_s);
                o.details["visit_count"] = json!(o.count);
                (o.first_ms, o.details)
            })
            .collect()
    }
}
