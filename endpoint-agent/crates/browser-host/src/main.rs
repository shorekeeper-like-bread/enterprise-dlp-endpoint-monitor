//! `dlp-browser-host`: trình duyệt chạy nó và nói chuyện qua stdin (native messaging: độ dài u32 rồi JSON).
//! Chỉ chuyển những tin đúng kiểu `Report` sang `agentd`; tin khác bị bỏ.
#![windows_subsystem = "windows"]

use std::io::{Read, Write};

use dlp_core::ipc::Report;
use dlp_platform::pipe::Client;

const MAX: usize = 1 << 20;

fn read(input: &mut impl Read) -> Option<Vec<u8>> {
    let mut len = [0; 4];
    input.read_exact(&mut len).ok()?;
    let len = u32::from_ne_bytes(len) as usize;
    if len > MAX {
        return None;
    }
    let mut body = vec![0; len];
    input.read_exact(&mut body).ok()?;
    Some(body)
}

/// Những loại tin extension được phép gửi. `dlp-session` có đường riêng.
fn accept(body: &[u8]) -> Option<Report> {
    serde_json::from_slice(body).ok().filter(|r| matches!(r, Report::Hello { .. } | Report::Visit { .. } | Report::Upload { .. } | Report::Pasted { .. }))
}

fn main() {
    let (mut input, mut output) = (std::io::stdin().lock(), std::io::stdout().lock());
    let mut agent = Client::default();
    while let Some(body) = read(&mut input) {
        // Extension giữ tin lại và gửi lại nếu agent chưa nhận.
        let reply = match accept(&body) {
            Some(r) if agent.send(&r) => &br#"{"ok":true}"#[..],
            Some(_) => br#"{"ok":false}"#,
            None => br#"{"ok":true,"ignored":true}"#,
        };
        if output.write_all(&(reply.len() as u32).to_ne_bytes()).and_then(|()| output.write_all(reply)).and_then(|()| output.flush()).is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_and_filters() {
        let msg = br#"{"type":"hello","browser":"chrome","version":"1"}"#;
        let framed = [&(msg.len() as u32).to_ne_bytes()[..], msg].concat();
        assert_eq!(read(&mut &framed[..]).unwrap(), msg);
        assert!(read(&mut &framed[..10]).is_none() && read(&mut &u32::MAX.to_ne_bytes()[..]).is_none());
        assert!(accept(msg).is_some());
        assert!(accept(br#"{"type":"idle","seconds":1}"#).is_none() && accept(b"{}").is_none());
    }
}
