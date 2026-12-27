use dlp_core::{
    chain::{self, Hash, Stream},
    spool::{Batch, Draft, Limits, Severity, Spool, Stamp},
};
use serde_json::json;
use tempfile::TempDir;
use time::OffsetDateTime;
use uuid::Uuid;

const DEVICE: &str = "0194c1f0-7a10-7c3e-9b52-3f6d2a90e417";
const KEY: Hash = [7; 32];

fn stamp() -> Stamp {
    Stamp { at: OffsetDateTime::now_utc(), boot_id: Uuid::nil(), mono_ms: 5 }
}

fn open(dir: &TempDir, limits: Limits) -> Spool {
    Spool::open(&dir.path().join("s.db"), &KEY, DEVICE, limits).unwrap()
}

fn file(n: usize, severity: Severity) -> Draft {
    Draft { severity, ..Draft::new("file.created", "FILE", json!({"path": format!("D:\\src\\{n}.rs"), "pad": "x".repeat(300)})) }
}

/// Kiểm như server: nối hash từ prev_hash, seq liền nhau, payload đúng hash.
fn verify(b: &Batch) -> Hash {
    let mut head = b.prev_hash;
    for (i, e) in b.entries.iter().enumerate() {
        assert_eq!(e.seq, b.entries[0].seq + i as u64);
        if let Some(p) = &e.payload {
            assert_eq!(chain::sha256(&[p]), e.payload_hash);
        }
        head = chain::event_hash(&head, &e.payload_hash);
        assert_eq!(head, e.event_hash);
    }
    head
}

#[test]
fn survives_reopen_and_acks_in_order() {
    let dir = TempDir::new().unwrap();
    let mut s = open(&dir, Limits::default());
    s.append_all((0..10).map(|n| file(n, Severity::Info)).collect(), stamp()).unwrap();
    s.append(Draft::new("web.visit", "WEB_ACCESS", json!({"host": "a.vn"})), stamp()).unwrap();
    drop(s);
    let mut s = open(&dir, Limits::default());
    let b = s.batch(Stream::Security, 4, usize::MAX).unwrap().unwrap();
    assert_eq!((b.entries.len(), b.prev_hash), (4, chain::genesis(DEVICE, Stream::Security)));
    let head = verify(&b);
    s.ack(Stream::Security, 4).unwrap();
    s.ack(Stream::Security, 2).unwrap(); // ACK cũ đến muộn
    assert!(s.ack(Stream::Security, 99).is_err());
    let b = s.batch(Stream::Security, 100, usize::MAX).unwrap().unwrap();
    assert_eq!((b.entries[0].seq, b.prev_hash), (5, head));
    assert_eq!(verify(&b), s.head(Stream::Security).unwrap().1);
    assert_eq!(s.batch(Stream::Security, 100, 1).unwrap().unwrap().entries.len(), 1);
    assert_eq!(s.batch(Stream::Web, 9, usize::MAX).unwrap().unwrap().entries.len(), 1);
    s.ack(Stream::Security, 10).unwrap();
    s.ack(Stream::Web, 1).unwrap();
    let st = s.stats().unwrap();
    assert_eq!((st.pending, st.bytes), (0, 0));
}

#[test]
fn file_is_unreadable_without_the_key() {
    let dir = TempDir::new().unwrap();
    let mut s = open(&dir, Limits::default());
    s.append(Draft::new("x", "FILE", json!({"path": "DAU-HIEU-RIENG"})), stamp()).unwrap();
    s.append(Draft::new("x", "PROCESS", json!({"command_line": "app --password MatKhauThat1"})), stamp()).unwrap();
    let b = s.batch(Stream::Security, 9, usize::MAX).unwrap().unwrap();
    let text: String = b.entries.iter().map(|e| String::from_utf8_lossy(e.payload.as_ref().unwrap()).into_owned()).collect();
    assert!(text.contains("DAU-HIEU-RIENG") && !text.contains("MatKhauThat1"), "{text}");
    for f in std::fs::read_dir(dir.path()).unwrap() {
        let raw = std::fs::read(f.unwrap().path()).unwrap();
        for needle in [&b"DAU-HIEU-RIENG"[..], b"MatKhauThat1", b"SQLite format 3", b"CREATE TABLE"] {
            assert!(!raw.windows(needle.len()).any(|w| w == needle));
        }
    }
    drop(s);
    assert!(Spool::open(&dir.path().join("s.db"), &[8; 32], DEVICE, Limits::default()).is_err());
    assert!(Spool::open(&dir.path().join("s.db"), &KEY, "may-khac", Limits::default()).is_err());
}

#[test]
fn oversized_event_is_cut_to_what_the_server_accepts() {
    let dir = TempDir::new().unwrap();
    let mut s = open(&dir, Limits::default());
    s.append(Draft::new("x", "FILE", json!({"names": vec!["\u{1}é"; 40_000]})), stamp()).unwrap();
    let b = s.batch(Stream::Security, 9, usize::MAX).unwrap().unwrap();
    assert!(b.entries[0].payload.as_ref().unwrap().len() < 64 << 10);
}

#[test]
fn full_spool_keeps_high_events_and_the_chain() {
    let dir = TempDir::new().unwrap();
    let mut s = open(&dir, Limits { max_bytes: 100_000, max_age_days: 30 });
    for n in 0..60 {
        s.append(Draft::new("web.visit", "WEB_ACCESS", json!({"host": "a.vn", "pad": "x".repeat(300)})), stamp()).unwrap();
        s.append(file(n, [Severity::Info, Severity::Warning, Severity::High][n % 3]), stamp()).unwrap();
        s.append(file(n, Severity::High), stamp()).unwrap();
    }
    assert!(s.stats().unwrap().bytes <= 101_000);
    let (web, sec) = (s.batch(Stream::Web, 999, usize::MAX).unwrap().unwrap(), s.batch(Stream::Security, 999, usize::MAX).unwrap().unwrap());
    verify(&web);
    verify(&sec);
    let text: Vec<String> = sec.entries.iter().filter_map(|e| e.payload.as_ref()).map(|p| String::from_utf8_lossy(p).into_owned()).collect();
    assert_eq!(text.iter().filter(|t| t.contains("\"HIGH\"")).count(), 80, "High không được bỏ");
    assert!(text.iter().any(|t| t.contains("agent.buffer_overflow")));
    assert!(web.entries.iter().any(|e| e.payload.is_none()));
    s.ack(Stream::Security, sec.entries.last().unwrap().seq).unwrap();
    s.ack(Stream::Web, 60).unwrap();
    assert_eq!(s.stats().unwrap().bytes, 0);
}

#[test]
fn expires_old_events_and_taint() {
    let dir = TempDir::new().unwrap();
    let mut s = open(&dir, Limits::default());
    let old = Stamp { at: OffsetDateTime::now_utc() - time::Duration::days(31), ..stamp() };
    s.append_all(vec![file(1, Severity::Info), file(2, Severity::Critical)], old).unwrap();
    s.taint("aa", 1, &json!({"repo": "x"}), old).unwrap();
    s.taint("bb", 2, &json!({"repo": "y"}), stamp()).unwrap();
    s.expire(stamp()).unwrap();
    let b = s.batch(Stream::Security, 9, usize::MAX).unwrap().unwrap();
    verify(&b);
    assert_eq!(b.entries.iter().map(|e| e.payload.is_some()).collect::<Vec<_>>(), [false, true, true]);
    assert!(s.tainted("aa").unwrap().is_none());
    assert_eq!(s.tainted("bb").unwrap().unwrap(), (2, json!({"repo": "y"})));
}
