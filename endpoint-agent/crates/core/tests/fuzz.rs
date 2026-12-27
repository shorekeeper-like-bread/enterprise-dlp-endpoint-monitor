//! Chạy: `python scripts/dev.py agent fuzz [giây]`.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    io::{Cursor, Write},
    path::Path,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use dlp_core::{archive, fuzz, redact};

/// File nén độc không được làm agent phình bộ nhớ: vượt trần là cấp phát thất bại và tiến trình chết.
struct Capped;

const CAP: usize = 256 << 20;
static USED: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Capped {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if USED.fetch_add(l.size(), Relaxed) + l.size() > CAP {
            USED.fetch_sub(l.size(), Relaxed);
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        USED.fetch_sub(l.size(), Relaxed);
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static ALLOCATOR: Capped = Capped;

fn archives() -> Vec<Vec<u8>> {
    let mut tar = tar::Builder::new(Vec::new());
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for name in ["src/a.rs", "src/b.go", "README", &"d/".repeat(80)] {
        let mut h = tar::Header::new_gnu();
        h.set_size(1);
        tar.append_data(&mut h, format!("{name}x"), &b"x"[..]).unwrap();
        zip.start_file(format!("{name}x"), zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(b"x").unwrap();
    }
    let tar = tar.into_inner().unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar).unwrap();
    let block5 = |body: &[u8]| [&[0, 0, 0, 0, body.len() as u8][..], body].concat();
    let rar5 = [&b"Rar!\x1A\x07\x01\x00"[..], &block5(&[1, 0, 0]), &block5(&[2, 0, 0, 1, 0, 0, 0, 4, b'a', b'.', b'r', b's']), &block5(&[5, 0, 0])].concat();
    let block4 = |kind: u8, flags: u16, body: &[u8]| [&[0, 0, kind][..], &flags.to_le_bytes(), &(body.len() as u16 + 7).to_le_bytes(), body].concat();
    let mut file = vec![0; 25];
    (file[0], file[19]) = (3, 4);
    file.extend(b"a.rsxyz");
    let rar4 = [&b"Rar!\x1A\x07\x00"[..], &block4(0x73, 0, &[0; 6]), &block4(0x74, 0x8000, &file), &block4(0x7B, 0, &[])].concat();
    vec![
        zip.finish().unwrap().into_inner(),
        tar,
        gz.finish().unwrap(),
        rar5,
        rar4,
        include_bytes!("samples/a.7z").to_vec(),
        include_bytes!("samples/b.7z").to_vec(),
        include_bytes!("samples/a.tar.zst").to_vec(),
    ]
}

#[test]
#[ignore = "chạy lâu: dev.py agent fuzz"]
fn fuzz_archive() {
    fuzz::run("archive", &archives(), &["PK\x01\x02", "PK\x05\x06", "PK\x06\x06", "ustar", "\0\0\0\0"], |b| {
        let _ = archive::inspect_reader(Cursor::new(b), Path::new("a.gz"));
    });
}

#[test]
#[ignore = "chạy lâu: dev.py agent fuzz"]
fn fuzz_redact() {
    let seeds = [
        "mysql -u root -pmat-khau --password=\"a b\" https://u:p@h.vn/x?sig=1&token=eyJhbGciOi.eyJzdWIi.abc",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\ncurl -u a:b --header 'Authorization: Bearer abcdefghijkl'",
        r#"{"password": "x\\\"y", "AccountKey": "k=="} net user dat MatKhau1 /add & 7z a -pabc x.7z 4111 1111 1111 1111"#,
        "docker login -u x -p y; ssh -p 22 h; set GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789; AKIAIOSFODNN7EXAMPLE",
    ]
    .map(|s| s.as_bytes().to_vec());
    let words = ["\"", "'", "\\\"", "=", ":", "@", "://", "password=", "-p", "--token ", "-----BEGIN ", "PRIVATE KEY-----", "eyJ", " ", "\n", "&", "4", "\u{1ea1}"];
    fuzz::run("redact", &seeds, &words, |b| {
        let text = String::from_utf8_lossy(b);
        let once = redact::redact(&text).into_owned();
        assert!(once.len() <= text.len() * 8 + 64, "phình ra {} byte", once.len());
    });
}
