//! Hàng đợi bền và chuỗi hash. Event được ghi, nối chuỗi trong một transaction, và chỉ bị xóa khi
//! server xác nhận đã COMMIT.

use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::BorrowedFormatItem, macros::format_description};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    chain::{self, Hash, Stream},
    redact,
    rules::Verdict,
};

pub const TIME_FORMAT: &[BorrowedFormatItem] = format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z");
const DAY_MS: i64 = 86_400_000;
/// Dung lượng ước tính của phần không phải payload trong mỗi dòng.
const ROW_OVERHEAD: i64 = 150;
const MAX_DETAILS: usize = 60 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Info,
    Warning,
    High,
    Critical,
}

/// Thời điểm lấy từ cả đồng hồ hệ thống lẫn đồng hồ đơn điệu, để lộ việc chỉnh giờ.
#[derive(Clone, Copy, Debug)]
pub struct Stamp {
    pub at: OffsetDateTime,
    pub boot_id: Uuid,
    pub mono_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Draft {
    pub event_type: String,
    pub category: String,
    pub severity: Severity,
    pub details: Value,
    /// Kết quả chấm điểm, nếu event khớp luật.
    #[serde(skip)]
    pub verdict: Option<Verdict>,
}

impl Draft {
    /// `category` là một trong các giá trị của cột `audit_logs.category`.
    pub fn new(event_type: &str, category: &str, details: Value) -> Draft {
        Draft { event_type: event_type.into(), category: category.into(), severity: Severity::Info, details, verdict: None }
    }

    fn stream(&self) -> Stream {
        if self.category == "WEB_ACCESS" { Stream::Web } else { Stream::Security }
    }
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub seq: u64,
    /// `None` là tombstone: event đã bị bỏ khi spool đầy, chỉ còn hash.
    pub payload: Option<Vec<u8>>,
    pub payload_hash: Hash,
    pub event_hash: Hash,
}

#[derive(Clone, Debug)]
pub struct Batch {
    pub stream: Stream,
    pub prev_hash: Hash,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_bytes: i64,
    pub max_age_days: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_bytes: 500 << 20, max_age_days: 30 }
    }
}

#[derive(Default)]
pub struct Stats {
    pub pending: u64,
    pub oldest_ms: Option<i64>,
    pub bytes: i64,
}

pub struct Spool {
    db: Connection,
    device_id: String,
    limits: Limits,
    bytes: i64,
    /// Ghi vào từng event để biết nó được chấm theo bản luật nào.
    pub policy_version: u64,
}

fn ms(t: OffsetDateTime) -> i64 {
    (t.unix_timestamp_nanos() / 1_000_000) as i64
}

/// Lỗi khi mở spool của một lần ghi danh trước.
pub const OTHER_DEVICE: &str = "spool thuộc về thiết bị khác";

impl Spool {
    pub fn open(path: &Path, key: &Hash, device_id: &str, limits: Limits) -> Result<Spool> {
        let db = Connection::open(path)?;
        let pragma = Zeroizing::new(format!("PRAGMA key = \"x'{}'\"", *Zeroizing::new(hex::encode(key))));
        db.execute_batch(&pragma)?;
        // synchronous=FULL: event đã ghi phải còn sau khi mất điện, vì hành động chặn chạy ngay sau nó.
        db.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA temp_store = MEMORY; PRAGMA cache_size = -2000;
             CREATE TABLE IF NOT EXISTS events (
                stream TEXT NOT NULL, seq INTEGER NOT NULL, payload BLOB, payload_hash BLOB NOT NULL, event_hash BLOB NOT NULL,
                severity INTEGER NOT NULL, created_ms INTEGER NOT NULL, PRIMARY KEY (stream, seq)) WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS events_evict ON events (stream, severity, seq) WHERE payload IS NOT NULL;
             CREATE TABLE IF NOT EXISTS heads (
                stream TEXT PRIMARY KEY, last_seq INTEGER NOT NULL, last_hash BLOB NOT NULL, acked_seq INTEGER NOT NULL, acked_hash BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS tainted (
                sha256 TEXT PRIMARY KEY, seq INTEGER NOT NULL, info TEXT NOT NULL, created_ms INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )
        .context("không mở được spool (sai khóa hoặc file hỏng)")?;
        for s in Stream::ALL {
            let g = chain::genesis(device_id, s);
            db.execute("INSERT OR IGNORE INTO heads VALUES (?1, 0, ?2, 0, ?2)", params![s.as_str(), g])?;
        }
        match db.query_row("SELECT value FROM kv WHERE key = 'device_id'", [], |r| r.get::<_, String>(0)).optional()? {
            Some(owner) => ensure!(owner == device_id, OTHER_DEVICE),
            None => {
                db.execute("INSERT INTO kv VALUES ('device_id', ?1)", [device_id])?;
            }
        }
        let bytes = db.query_row("SELECT coalesce(sum(length(payload)), 0) + count(*) * ?1 FROM events", [ROW_OVERHEAD], |r| r.get(0))?;
        Ok(Spool { db, device_id: device_id.into(), limits, bytes, policy_version: 0 })
    }

    pub fn append(&mut self, draft: Draft, stamp: Stamp) -> Result<u64> {
        Ok(self.append_all(vec![draft], stamp)?[0])
    }

    /// Ghi nhiều event trong một transaction; mỗi COMMIT là một lần chờ đĩa.
    pub fn append_all(&mut self, drafts: Vec<Draft>, stamp: Stamp) -> Result<Vec<u64>> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut bytes = self.bytes;
        let seqs = drafts.into_iter().map(|d| insert(&tx, &self.device_id, self.policy_version, d, stamp, &mut bytes)).collect::<Result<Vec<_>>>()?;
        if bytes > self.limits.max_bytes {
            evict(&tx, &self.device_id, self.policy_version, self.limits, stamp, &mut bytes)?;
        }
        tx.commit()?;
        self.bytes = bytes;
        Ok(seqs)
    }

    /// Bỏ event quá tuổi. Gọi định kỳ; High và Critical không bao giờ bị bỏ.
    pub fn expire(&mut self, stamp: Stamp) -> Result<()> {
        let cutoff = ms(stamp.at) - self.limits.max_age_days * DAY_MS;
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut bytes = self.bytes;
        let (n, freed): (i64, i64) = tx.query_row(
            "SELECT count(*), coalesce(sum(length(payload)), 0) FROM events WHERE payload IS NOT NULL AND severity <= 1 AND created_ms < ?1",
            [cutoff],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if n > 0 {
            tx.execute("UPDATE events SET payload = NULL WHERE payload IS NOT NULL AND severity <= 1 AND created_ms < ?1", [cutoff])?;
            bytes -= freed;
            insert(&tx, &self.device_id, self.policy_version, overflow("age", n), stamp, &mut bytes)?;
        }
        tx.execute("DELETE FROM tainted WHERE created_ms < ?1", [ms(stamp.at) - 7 * DAY_MS])?;
        tx.commit()?;
        self.bytes = bytes;
        Ok(())
    }

    /// Các event cũ nhất chưa được xác nhận, giới hạn cả số lượng lẫn dung lượng.
    pub fn batch(&self, stream: Stream, max_events: usize, max_bytes: usize) -> Result<Option<Batch>> {
        let prev_hash = self.db.query_row("SELECT acked_hash FROM heads WHERE stream = ?1", [stream.as_str()], |r| r.get(0))?;
        let mut stmt = self.db.prepare_cached("SELECT seq, payload, payload_hash, event_hash FROM events WHERE stream = ?1 ORDER BY seq LIMIT ?2")?;
        let mut rows = stmt.query(params![stream.as_str(), max_events as i64])?;
        let (mut entries, mut size) = (Vec::new(), 0);
        while let Some(r) = rows.next()? {
            let e = Entry { seq: r.get::<_, i64>(0)? as u64, payload: r.get(1)?, payload_hash: r.get(2)?, event_hash: r.get(3)? };
            size += e.payload.as_ref().map_or(0, Vec::len) + 100;
            if size > max_bytes && !entries.is_empty() {
                break;
            }
            entries.push(e);
        }
        Ok((!entries.is_empty()).then_some(Batch { stream, prev_hash, entries }))
    }

    pub fn ack(&mut self, stream: Stream, through: u64) -> Result<()> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (last, acked): (i64, i64) =
            tx.query_row("SELECT last_seq, acked_seq FROM heads WHERE stream = ?1", [stream.as_str()], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let through = through as i64;
        if through <= acked {
            return Ok(());
        }
        if through > last {
            bail!("server xác nhận seq {through} chưa từng gửi (đang ở {last})");
        }
        let freed: i64 = tx.query_row(
            "SELECT coalesce(sum(length(payload)), 0) + count(*) * ?3 FROM events WHERE stream = ?1 AND seq <= ?2",
            params![stream.as_str(), through, ROW_OVERHEAD],
            |r| r.get(0),
        )?;
        tx.execute(
            "UPDATE heads SET acked_seq = ?2, acked_hash = (SELECT event_hash FROM events WHERE stream = ?1 AND seq = ?2) WHERE stream = ?1",
            params![stream.as_str(), through],
        )?;
        tx.execute("DELETE FROM events WHERE stream = ?1 AND seq <= ?2", params![stream.as_str(), through])?;
        tx.commit()?;
        self.bytes -= freed;
        Ok(())
    }

    pub fn head(&self, stream: Stream) -> Result<(u64, Hash)> {
        Ok(self.db.query_row("SELECT last_seq, last_hash FROM heads WHERE stream = ?1", [stream.as_str()], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))?)
    }

    pub fn stats(&self) -> Result<Stats> {
        let (pending, oldest_ms) = self.db.query_row("SELECT count(*), min(created_ms) FROM events", [], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))?;
        Ok(Stats { pending, oldest_ms, bytes: self.bytes })
    }

    /// Đánh dấu dòng dõi: archive chứa mã nguồn vẫn nhận ra được sau khi đổi tên.
    pub fn taint(&mut self, sha256: &str, seq: u64, info: &Value, stamp: Stamp) -> Result<()> {
        self.db.execute("INSERT OR REPLACE INTO tainted VALUES (?1, ?2, ?3, ?4)", params![sha256, seq as i64, info.to_string(), ms(stamp.at)])?;
        Ok(())
    }

    pub fn tainted(&self, sha256: &str) -> Result<Option<(u64, Value)>> {
        let row = self.db.query_row("SELECT seq, info FROM tainted WHERE sha256 = ?1", [sha256], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))).optional()?;
        row.map(|(seq, info)| Ok((seq as u64, serde_json::from_str(&info)?))).transpose()
    }

    /// Trình duyệt chỉ cho biết tên và cỡ file, không cho đường dẫn.
    pub fn tainted_named(&self, name: &str, size: u64) -> Result<Option<(u64, Value)>> {
        let mut stmt = self.db.prepare_cached("SELECT seq, info FROM tainted ORDER BY created_ms DESC LIMIT 500")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let info: Value = serde_json::from_str(&r.get::<_, String>(1)?)?;
            let same_name = info["path"].as_str().and_then(|p| p.rsplit('\\').next()).is_some_and(|n| n.eq_ignore_ascii_case(name));
            if same_name && info["size_bytes"].as_u64() == Some(size) {
                return Ok(Some((r.get::<_, i64>(0)? as u64, info)));
            }
        }
        Ok(None)
    }

    /// Trạng thái nhỏ của agent, ví dụ snapshot hệ thống. Giá trị cũng đi qua bộ che.
    pub fn put(&mut self, key: &str, value: &Value) -> Result<()> {
        let mut value = value.clone();
        redact::redact_value(&mut value);
        self.db.execute("INSERT OR REPLACE INTO kv VALUES (?1, ?2)", params![key, value.to_string()])?;
        Ok(())
    }

    pub fn get(&self, key: &str) -> Result<Option<Value>> {
        let raw = self.db.query_row("SELECT value FROM kv WHERE key = ?1", [key], |r| r.get::<_, String>(0)).optional()?;
        raw.map(|s| Ok(serde_json::from_str(&s)?)).transpose()
    }
}

fn insert(tx: &Transaction, device_id: &str, policy_version: u64, mut d: Draft, stamp: Stamp, bytes: &mut i64) -> Result<u64> {
    let stream = d.stream();
    let (last, prev): (i64, Hash) =
        tx.query_row("SELECT last_seq, last_hash FROM heads WHERE stream = ?1", [stream.as_str()], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let seq = last + 1;
    redact::redact_value(&mut d.details);
    if serde_json::to_vec(&d.details)?.len() > MAX_DETAILS {
        // Server từ chối payload trên 64 KB, và một event bị từ chối sẽ chặn mọi event sau nó.
        d.details = json!({"truncated": true, "summary": d.details.to_string().chars().take(MAX_DETAILS / 8).collect::<String>()});
    }
    let v = d.verdict.as_ref();
    let severity = v.map_or(d.severity, |v| v.severity.max(d.severity));
    let rules: Vec<_> = v.iter().flat_map(|v| &v.rules).map(|m| json!({"rule_id": m.rule_id, "version": m.version, "points_x100": m.points_x100})).collect();
    let payload = chain::canonical(&json!({
        "schema": "dlp.audit_event.v1", "event_id": Uuid::now_v7(), "device_id": device_id, "user_id": null,
        "stream": stream.as_str(), "seq": seq, "occurred_at": stamp.at.format(TIME_FORMAT)?, "boot_id": stamp.boot_id, "mono_ms": stamp.mono_ms,
        "event_type": d.event_type, "category": d.category, "severity": severity, "policy_version": policy_version, "rules": rules,
        "risk_score": v.map_or(0, |v| v.score), "incident_id": v.and_then(|v| v.incident_id), "details": d.details,
    }))?;
    let payload_hash = chain::sha256(&[&payload]);
    let event_hash = chain::event_hash(&prev, &payload_hash);
    *bytes += payload.len() as i64 + ROW_OVERHEAD;
    tx.prepare_cached("INSERT INTO events VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")?
        .execute(params![stream.as_str(), seq, payload, payload_hash, event_hash, severity as i64, ms(stamp.at)])?;
    tx.execute("UPDATE heads SET last_seq = ?2, last_hash = ?3 WHERE stream = ?1", params![stream.as_str(), seq, event_hash])?;
    Ok(seq as u64)
}

fn overflow(why: &str, dropped: i64) -> Draft {
    Draft { severity: Severity::Warning, ..Draft::new("agent.buffer_overflow", "AGENT", json!({"reason": why, "dropped_events": dropped})) }
}

/// WEB cũ nhất trước, rồi SECURITY mức Info, rồi Warning. Hạ xuống 90% để không phải chạy lại ở mỗi event.
fn evict(tx: &Transaction, device_id: &str, policy_version: u64, limits: Limits, stamp: Stamp, bytes: &mut i64) -> Result<()> {
    let target = limits.max_bytes / 10 * 9;
    let mut dropped = 0;
    for (stream, max_severity) in [("WEB", 3), ("SECURITY", 0), ("SECURITY", 1)] {
        let mut stmt = tx.prepare("SELECT seq, length(payload) FROM events WHERE stream = ?1 AND payload IS NOT NULL AND severity <= ?2 ORDER BY seq")?;
        let mut rows = stmt.query(params![stream, max_severity])?;
        let mut through = 0;
        while *bytes > target
            && let Some(r) = rows.next()?
        {
            through = r.get(0)?;
            *bytes -= r.get::<_, i64>(1)?;
            dropped += 1;
        }
        drop(rows);
        tx.execute(
            "UPDATE events SET payload = NULL WHERE stream = ?1 AND severity <= ?2 AND seq <= ?3 AND payload IS NOT NULL",
            params![stream, max_severity, through],
        )?;
    }
    if dropped > 0 {
        insert(tx, device_id, policy_version, overflow("size", dropped), stamp, bytes)?;
    }
    Ok(())
}
