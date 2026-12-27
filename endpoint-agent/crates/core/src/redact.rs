//! Bộ che dữ liệu nhạy cảm. Mọi chuỗi đi qua đây trước khi chạm đĩa: `Spool::append` gọi
//! `redact_value` cho toàn bộ `details`, nên watcher không thể quên.

use std::{borrow::Cow, sync::LazyLock};

use regex::{Captures, Regex};
use serde_json::Value;

const SECRET_WORD: &str = r"(?:password|passwd|passphrase|passwort|pwd|secret|token|api[-_]?key|access[-_]?key|account[-_]?key|private[-_]?key|client[-_]?key|shared[-_]?key|credentials?|mat[-_]?khau)";
/// Giá trị có thể nằm trong nháy, có thể có ký tự nháy thoát kiểu dòng lệnh Windows (`\"`).
const VALUE: &str = r#"(?:\\"(?:[^"\\]|\\[^"])*(?:\\"|$)|"(?:[^"\\]|\\.)*(?:"|$)|'[^']*(?:'|$)|[^\s"'&;,]+)"#;

struct Rule {
    re: Regex,
    with: fn(&Captures) -> String,
}

fn rule(pattern: &str, with: fn(&Captures) -> String) -> Rule {
    Rule { re: Regex::new(pattern).expect("biểu thức che hợp lệ"), with }
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    vec![
        // Khối PEM bị cắt giữa chừng vẫn phải che tới hết.
        rule(r"(?s)-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|SECRET)[A-Z0-9 ]*-----.*?(?:-----END [A-Z0-9 ]*-----|$)", |_| "[REDACTED:pem]".into()),
        // http(s)/ftp: cả phần trước @, vì token hay được đặt làm tên người dùng.
        rule(r#"(?i)\b((?:https?|ftps?)://)[^/\s"'<>?#]*@"#, |c| format!("{}[REDACTED:url]@", &c[1])),
        rule(r#"(?i)\b([a-z][a-z0-9+.-]*://[^/\s"'<>:@]*):[^/\s"'<>]*@"#, |c| format!("{}:[REDACTED:url]@", &c[1])),
        rule(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)*", |_| "[REDACTED:jwt]".into()),
        rule(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16}\b", |_| "[REDACTED:aws]".into()),
        rule(r"\bAIza[0-9A-Za-z_-]{30,}|\bya29\.[0-9A-Za-z_-]+|\bGOCSPX-[0-9A-Za-z_-]+", |_| "[REDACTED:gcp]".into()),
        rule(r"\bgh[pousr]_[0-9A-Za-z]{20,}|\bgithub_pat_[0-9A-Za-z_]{20,}", |_| "[REDACTED:github]".into()),
        rule(
            r"\bglpat-[0-9A-Za-z_-]{16,}|\bxox[abeoprs]-[0-9A-Za-z-]{8,}|\bsk-[0-9A-Za-z_-]{16,}|\b[rs]k_(?:live|test)_[0-9A-Za-z]{8,}|\bnpm_[0-9A-Za-z]{20,}|\bpypi-[0-9A-Za-z_-]{16,}|\bhf_[0-9A-Za-z]{16,}|\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]+",
            |_| "[REDACTED:token]".into(),
        ),
        rule(r"(?i)\b(bearer|basic|digest|negotiate)\s+[A-Za-z0-9+/=._~-]{8,}", |c| format!("{} [REDACTED:auth]", &c[1])),
        // -pw của PuTTY, --password x, /password:x, --db-password=x
        rule(
            &format!(r#"(?i)(^|[\s"'])((?:--?|/)(?:[a-z0-9]+[-_])*(?:pass|pw|auth|{SECRET_WORD})(?:[-_][a-z0-9]+)*)(\s+|\s*[=:]\s*){VALUE}"#),
            |c| format!("{}{}{}[REDACTED:secret]", &c[1], &c[2], &c[3]),
        ),
        // TOKEN=x, "password": "x", AccountKey=x;
        rule(
            &format!(r#"(?i)([a-z0-9_.-]*{SECRET_WORD}[a-z0-9_-]*\\?["']?\s*[=:]\s*|\bsig=|\bpass(?:wd)?\s*[=:]\s*){VALUE}"#),
            |c| format!("{}[REDACTED:secret]", &c[1]),
        ),
        // -p mang nghĩa mật khẩu chỉ ở vài chương trình; ở ssh hay docker run nó là cổng.
        rule(
            r#"(?i)(\b(?:mysql\w*|mariadb\S*|sshpass|7z\w*|7-zip|rar|unrar|winrar|psexec\w*|docker(?:\.exe)?["']?\s+login)\b[^\r\n|&]*?\s-(?:hp|p))(\s*)([^\s"']+|"[^"]*(?:"|$)|'[^']*(?:'|$))"#,
            |c| format!("{}{}[REDACTED:secret]", &c[1], &c[2]),
        ),
        rule(
            r#"(?i)(\b(?:curl|wget)\b[^\r\n|]*?\s(?:-u|--user|--proxy-user)[\s=]*)("[^"]*(?:"|$)|'[^']*(?:'|$)|[^\s"']+)"#,
            |c| format!("{}[REDACTED:secret]", &c[1]),
        ),
        rule(r#"(?i)(\b(?:sqlcmd|osql|bcp)\b[^\r\n|]*?\s-P\s*|\bredis-cli\b[^\r\n|]*?\s-a\s+)("[^"]*(?:"|$)|[^\s"']+)"#, |c| format!("{}[REDACTED:secret]", &c[1])),
        rule(r#"(?i)(\bnet1?(?:\.exe)?["']?\s+user\s+(?:"[^"]+"|[^\s"/]+)\s+)("[^"]*(?:"|$)|[^\s"/*][^\s"]*)"#, |c| format!("{}[REDACTED:secret]", &c[1])),
        rule(r"\d(?:[ -]?\d){12,18}", |c| if luhn(&c[0]) { "[REDACTED:card]".into() } else { c[0].into() }),
    ]
});

fn luhn(s: &str) -> bool {
    let sum: u32 = s
        .bytes()
        .rev()
        .filter(u8::is_ascii_digit)
        .enumerate()
        .map(|(i, b)| {
            let d = u32::from(b - b'0') << (i % 2);
            if d > 9 { d - 9 } else { d }
        })
        .sum();
    sum > 0 && sum.is_multiple_of(10)
}

pub fn redact(s: &str) -> Cow<'_, str> {
    let mut out = Cow::Borrowed(s);
    for r in RULES.iter() {
        if let Cow::Owned(next) = r.re.replace_all(&out, |c: &Captures| (r.with)(c)) {
            out = Cow::Owned(next);
        }
    }
    out
}

/// Che mọi chuỗi trong cây JSON. Hash và số serial thiết bị giữ nguyên vì cần để đối chiếu.
pub fn redact_value(v: &mut Value) {
    match v {
        Value::String(s) => {
            if let Cow::Owned(r) = redact(s) {
                *s = r;
            }
        }
        Value::Array(a) => a.iter_mut().for_each(redact_value),
        Value::Object(m) => {
            for (k, v) in m.iter_mut() {
                if !k.ends_with("sha256") && k != "serial" {
                    redact_value(v);
                }
            }
        }
        _ => {}
    }
}
