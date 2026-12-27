//! Tin nhắn từ các tiến trình quyền người dùng gửi `agentd`. Người dùng giả được chúng, nên event sinh ra
//! luôn ghi `source` và không dùng một mình làm căn cứ khóa máy.

use serde::{Deserialize, Serialize};

use crate::chain;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextClass {
    SourceCode,
    Secret,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PickedFile {
    pub name: String,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Report {
    // Từ dlp-session
    Foreground { program: String, pid: u32, title: String },
    Idle { seconds: u32 },
    Copied { class: TextClass, lines: u32, program: String },
    // Từ extension, qua dlp-browser-host
    Hello { browser: String, version: String },
    /// `active_s` = 0 khi vừa mở trang, lớn hơn 0 khi báo thêm thời gian xem.
    Visit { browser: String, url: String, #[serde(default)] title: String, #[serde(default)] active_s: u32 },
    Upload { browser: String, url: String, how: String, files: Vec<PickedFile> },
    Pasted { browser: String, url: String, class: TextClass, lines: u32 },
}

/// ID extension suy từ khóa công khai, để `browser-host` chỉ nhận đúng extension của mình.
pub fn extension_id(public_key_der: &[u8]) -> String {
    hex::encode(&chain::sha256(&[public_key_der])[..16]).bytes().map(|b| (b'a' + if b <= b'9' { b - b'0' } else { b - b'a' + 10 }) as char).collect()
}

/// Phân loại ngay trong RAM; văn bản không rời khỏi tiến trình đọc clipboard.
pub fn classify_text(text: &str) -> (TextClass, u32) {
    let sample: String = text.chars().take(200_000).collect();
    let lines = sample.lines().filter(|l| !l.trim().is_empty()).count() as u32;
    if crate::redact::redact(&sample).contains("[REDACTED:") {
        return (TextClass::Secret, lines);
    }
    let code = sample
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .filter(|l| {
            l.ends_with([';', '{', '}', ')', ':', ',']) && l.contains(['(', '{', '}', '=', ';', '<'])
                || ["fn ", "def ", "class ", "import ", "from ", "#include", "using ", "func ", "public ", "private ", "const ", "let ", "var ", "return", "//", "/*", "* ", "if (", "for ", "SELECT ", "@"]
                    .iter()
                    .any(|p| l.starts_with(p))
                || matches!(*l, "}" | "{" | "end" | "});")
        })
        .count() as u32;
    // Một nửa số dòng trông như mã; đoạn quá ngắn thì không đủ căn cứ.
    (if lines >= 3 && code * 2 >= lines { TextClass::SourceCode } else { TextClass::Other }, lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_without_keeping_text() {
        let code = "use std::io;\n\nfn main() {\n    let x = 1;\n    println!(\"{x}\");\n}\n";
        assert_eq!(classify_text(code), (TextClass::SourceCode, 5));
        assert_eq!(classify_text("Chào anh,\nEm gửi báo cáo tuần này.\nCảm ơn anh.\n").0, TextClass::Other);
        assert_eq!(classify_text("export TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789").0, TextClass::Secret);
    }

    #[test]
    fn wire_format_matches_extension() {
        let r: Report = serde_json::from_str(r#"{"type":"visit","browser":"chrome","url":"https://a.vn/"}"#).unwrap();
        assert_eq!(r, Report::Visit { browser: "chrome".into(), url: "https://a.vn/".into(), title: String::new(), active_s: 0 });
        assert!(serde_json::from_str::<Report>(r#"{"type":"pasted","browser":"edge","url":"u","class":"source_code","lines":3}"#).is_ok());
        assert_eq!(extension_id(b"x").len(), 32);
    }
}
