//! Nhận dạng file nén bằng magic bytes và đếm mã nguồn trong danh mục, không ghi gì ra đĩa.

use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    path::Path,
};

use anyhow::{Result, bail, ensure};

use crate::files;

/// Chặn trên khi phải giải nén luồng để đọc danh mục tar, tránh bom nén.
const MAX_STREAM: u64 = 4 << 30;
const MAX_ENTRIES: u64 = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Zip,
    SevenZ,
    Rar4,
    Rar5,
    Tar,
    Gzip,
    Zstd,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Zip => "zip",
            Kind::SevenZ => "7z",
            Kind::Rar4 | Kind::Rar5 => "rar",
            Kind::Tar => "tar",
            Kind::Gzip => "gz",
            Kind::Zstd => "zst",
        }
    }

    fn extensions(self) -> &'static [&'static str] {
        match self {
            // Nhiều định dạng tài liệu và gói cài đặt thực chất là zip.
            Kind::Zip => &[
                "zip", "jar", "war", "ear", "apk", "aab", "ipa", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "dotx", "xltx", "potx", "odt", "ods", "odp",
                "epub", "nupkg", "snupkg", "vsix", "whl", "msix", "appx", "msixbundle", "appxbundle", "xpi", "crx", "xpt", "npz", "pt", "vsdx", "kmz", "3mf", "sketch", "fig", "cbz",
            ],
            Kind::SevenZ => &["7z", "cb7"],
            Kind::Rar4 | Kind::Rar5 => &["rar", "cbr"],
            Kind::Tar => &["tar", "crate", "gem", "ova"],
            Kind::Gzip => &["gz", "tgz", "crate", "svgz", "emz"],
            Kind::Zstd => &["zst", "tzst"],
        }
    }

    pub fn matches_extension(self, path: &str) -> bool {
        files::extension(path).is_some_and(|e| self.extensions().contains(&e.as_str()) || (e.len() == 3 && e.bytes().all(|b| b.is_ascii_digit())))
    }
}

/// Cần ít nhất 262 byte đầu để nhận ra tar.
pub fn detect(head: &[u8]) -> Option<Kind> {
    const MAGIC: &[(&[u8], Kind)] = &[
        (b"PK\x03\x04", Kind::Zip),
        (b"PK\x05\x06", Kind::Zip),
        (b"7z\xBC\xAF\x27\x1C", Kind::SevenZ),
        (b"Rar!\x1A\x07\x01\x00", Kind::Rar5),
        (b"Rar!\x1A\x07\x00", Kind::Rar4),
        (b"\x1F\x8B\x08", Kind::Gzip),
        (b"\x28\xB5\x2F\xFD", Kind::Zstd),
    ];
    MAGIC.iter().find(|(m, _)| head.starts_with(m)).map(|(_, k)| *k).or_else(|| (head.get(257..262) == Some(b"ustar")).then_some(Kind::Tar))
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Listing {
    pub entries: u64,
    pub source_files: u64,
    /// Danh mục bị mã hóa nên không biết bên trong có gì.
    pub header_encrypted: bool,
}

impl Listing {
    fn add(&mut self, name: &str) {
        self.entries += 1;
        self.source_files += u64::from(files::is_source(name));
    }
}

pub fn inspect(path: &Path) -> Result<Option<(Kind, Listing)>> {
    inspect_reader(BufReader::new(File::open(path)?), path)
}

/// `path` chỉ để đặt tên cho file nằm trong gz và zst.
pub fn inspect_reader(mut f: impl BufRead + Seek, path: &Path) -> Result<Option<(Kind, Listing)>> {
    let mut head = Vec::with_capacity(512);
    f.by_ref().take(512).read_to_end(&mut head)?;
    let Some(kind) = detect(&head) else { return Ok(None) };
    f.seek(SeekFrom::Start(0))?;
    Ok(Some((kind, list(kind, f, path)?)))
}

fn list(kind: Kind, mut f: impl BufRead + Seek, path: &Path) -> Result<Listing> {
    let mut out = Listing::default();
    match kind {
        Kind::Zip => {
            let zip = zip::ZipArchive::new(f)?;
            zip.file_names().flatten().filter(|n| !n.ends_with('/')).for_each(|n| out.add(&n));
        }
        Kind::SevenZ => match sevenz_rust2::Archive::read(&mut f, &sevenz_rust2::Password::empty()) {
            Ok(a) => a.files.iter().filter(|e| !e.is_directory()).for_each(|e| out.add(e.name())),
            Err(sevenz_rust2::Error::PasswordRequired | sevenz_rust2::Error::MaybeBadPassword(_)) => out.header_encrypted = true,
            Err(e) => return Err(e.into()),
        },
        Kind::Rar4 => rar4(&mut f, &mut out)?,
        Kind::Rar5 => rar5(&mut f, &mut out)?,
        Kind::Tar => tar_entries(f, &mut out)?,
        Kind::Gzip => compressed(flate2::bufread::MultiGzDecoder::new(f).take(MAX_STREAM), path, &mut out)?,
        Kind::Zstd => compressed(ruzstd::decoding::StreamingDecoder::new(f)?.take(MAX_STREAM), path, &mut out)?,
    }
    Ok(out)
}

fn tar_entries(r: impl Read, out: &mut Listing) -> Result<()> {
    for e in tar::Archive::new(r).entries()? {
        let e = e?;
        if e.header().entry_type().is_file() {
            out.add(&String::from_utf8_lossy(&e.path_bytes()));
            ensure!(out.entries < MAX_ENTRIES, "quá nhiều mục");
        }
    }
    Ok(())
}

/// gz và zst thường bọc một file tar; nếu không thì chỉ có đúng một file.
fn compressed(mut r: impl Read, path: &Path, out: &mut Listing) -> Result<()> {
    let mut head = Vec::with_capacity(512);
    r.by_ref().take(512).read_to_end(&mut head)?;
    if detect(&head) == Some(Kind::Tar) {
        return tar_entries(head.as_slice().chain(r), out);
    }
    out.add(&path.file_stem().unwrap_or_default().to_string_lossy());
    Ok(())
}

fn u16le(b: &[u8]) -> u64 {
    u64::from(u16::from_le_bytes([b[0], b[1]]))
}

fn u32le(b: &[u8]) -> u64 {
    u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn rar4(f: &mut (impl Read + Seek), out: &mut Listing) -> Result<()> {
    let end = f.seek(SeekFrom::End(0))?;
    let mut pos = 7;
    while pos + 7 <= end {
        f.seek(SeekFrom::Start(pos))?;
        let mut base = [0; 7];
        f.read_exact(&mut base)?;
        let (kind, flags, size) = (base[2], u16le(&base[3..]), u16le(&base[5..]));
        ensure!(size >= 7, "khối RAR hỏng");
        let mut body = vec![0; size as usize - 7];
        f.read_exact(&mut body)?;
        let mut data = 0;
        match kind {
            0x73 if flags & 0x80 != 0 => {
                out.header_encrypted = true;
                return Ok(());
            }
            0x74 => {
                ensure!(body.len() >= 25, "khối RAR hỏng");
                let high = if flags & 0x100 != 0 && body.len() >= 33 { u32le(&body[25..]) << 32 } else { 0 };
                data = u32le(&body) | high;
                let at = if flags & 0x100 != 0 { 33 } else { 25 };
                let name = body.get(at..at + u16le(&body[19..]) as usize).unwrap_or_default();
                // Tên Unicode nằm sau byte 0; phần đầu đủ để lấy đuôi file.
                if flags & 0xE0 != 0xE0 {
                    out.add(&String::from_utf8_lossy(name.split(|b| *b == 0).next().unwrap_or_default()));
                }
            }
            0x7B => return Ok(()),
            _ if flags & 0x8000 != 0 && body.len() >= 4 => data = u32le(&body),
            _ => {}
        }
        pos = pos.checked_add(size + data).unwrap_or(end);
        ensure!(out.entries < MAX_ENTRIES, "quá nhiều mục");
    }
    Ok(())
}

fn vint(b: &mut &[u8]) -> Result<u64> {
    let mut v = 0;
    for shift in (0..64).step_by(7) {
        let Some((first, rest)) = b.split_first() else { bail!("khối RAR hỏng") };
        *b = rest;
        v |= u64::from(first & 0x7F) << shift;
        if first & 0x80 == 0 {
            return Ok(v);
        }
    }
    bail!("số vint quá dài")
}

fn rar5(f: &mut (impl Read + Seek), out: &mut Listing) -> Result<()> {
    let end = f.seek(SeekFrom::End(0))?;
    let mut pos = 8;
    while pos + 7 <= end {
        f.seek(SeekFrom::Start(pos))?;
        let mut head = Vec::new();
        f.by_ref().take(4 + 3).read_to_end(&mut head)?;
        let mut rest = &head[4..];
        let size = vint(&mut rest)?;
        ensure!((1..=2 << 20).contains(&size), "khối RAR hỏng");
        let start = pos + 4 + (3 - rest.len() as u64);
        f.seek(SeekFrom::Start(start))?;
        let mut body = Vec::new();
        f.by_ref().take(size).read_to_end(&mut body)?;
        let mut b = body.as_slice();
        let (kind, flags) = (vint(&mut b)?, vint(&mut b)?);
        if flags & 1 != 0 {
            vint(&mut b)?;
        }
        let data = if flags & 2 != 0 { vint(&mut b)? } else { 0 };
        match kind {
            2 => {
                let file_flags = vint(&mut b)?;
                vint(&mut b)?;
                vint(&mut b)?;
                let skip = if file_flags & 2 != 0 { 4 } else { 0 } + if file_flags & 4 != 0 { 4 } else { 0 };
                b = b.get(skip..).unwrap_or_default();
                vint(&mut b)?;
                vint(&mut b)?;
                let len = vint(&mut b)? as usize;
                if file_flags & 1 == 0 {
                    out.add(&String::from_utf8_lossy(b.get(..len).unwrap_or_default()));
                }
            }
            4 => {
                out.header_encrypted = true;
                return Ok(());
            }
            5 => return Ok(()),
            _ => {}
        }
        pos = (start + size).checked_add(data).unwrap_or(end);
        ensure!(out.entries < MAX_ENTRIES, "quá nhiều mục");
    }
    Ok(())
}
