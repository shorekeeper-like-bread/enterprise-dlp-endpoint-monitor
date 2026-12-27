use dlp_core::redact::{redact, redact_value};
use proptest::prelude::*;
use serde_json::json;

/// Mọi giá trị giả bắt đầu bằng cụm riêng để dò xem có lọt không. Cùng bộ này dùng lại khi nghiệm thu trên máy ảo.
const LEAKS: &[(&str, &str)] = &[
    ("git push https://dat:S3cretPw1@github.com/x/y.git", "S3cretPw1"),
    ("git push https://ghp_abcdefghijklmnopqrstuvwxyz0123456789@github.com/x/y", "ghp_abc"),
    ("curl https://u:p@ss:S3cretPw2@host.vn/x", "S3cretPw2"),
    ("postgres://app:S3cretPw3@db:5432/x", "S3cretPw3"),
    ("mysql -uroot -pS3cretPw4 db", "S3cretPw4"),
    ("mysqldump.exe --password=S3cretPw5 db", "S3cretPw5"),
    (r#"app --password "S3cret Pw6" --x"#, "Pw6"),
    (r#"app --db-password 'S3cret Pw7'"#, "Pw7"),
    ("app /password:S3cretPw8", "S3cretPw8"),
    ("7z a -pS3cretPw9 -mhe=on a.7z src", "S3cretPw9"),
    (r#""C:\Program Files\WinRAR\Rar.exe" a -hpS3cretPw10 a.rar src"#, "S3cretPw10"),
    ("curl -u admin:S3cretPw11 https://x.vn", "S3cretPw11"),
    ("curl -H \"Authorization: Bearer abcdefS3cretPw12\" https://x.vn", "S3cretPw12"),
    ("curl -H \"Authorization: Basic dXNlcjpTM2NyZXQ=\" https://x.vn", "dXNlcjpT"),
    ("set AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUt"),
    ("aws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE", "AKIAIOSF"),
    ("key AIzaSyA1234567890abcdefghijklmnopqrstuvw", "AIzaSyA1"),
    ("ya29.a0AfH6SMBx1234567", "a0AfH6"),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.SflKxwRJSMeKKF2QT4", "eyJzdWIi"),
    ("github_pat_11ABCDEFG0abcdefghijkl_mnopqrstuvwxyz", "11ABCDEFG0"),
    ("glpat-abcdefghij1234567890", "abcdefghij"),
    ("xoxb-123456789012-abcdefGHIJK", "abcdefGHIJK"),
    ("sk-ant-api03-abcdefghijklmnopqrst", "api03"),
    ("https://x.vn/cb?token=S3cretPw13&a=1", "S3cretPw13"),
    (r#"{"password": "S3cretPw14", "a": 1}"#, "S3cretPw14"),
    (r#"cmd /c "app.exe --api-key \"S3cret Pw15\"""#, "Pw15"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nS3cretPw16", "S3cretPw16"),
    ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNz\n-----END OPENSSH PRIVATE KEY-----", "b3BlbnNz"),
    ("the 4111 1111 1111 1111 het", "4111 1111"),
    ("plink -pw S3cretPw17 user@host", "S3cretPw17"),
    ("net user dat S3cretPw18 /add", "S3cretPw18"),
    ("sshpass -p S3cretPw19 ssh a@b", "S3cretPw19"),
    ("redis-cli -h x -a S3cretPw20", "S3cretPw20"),
    ("DefaultEndpointsProtocol=https;AccountKey=S3cretPw21==;", "S3cretPw21"),
    ("docker login -u dat -p S3cretPw22 reg.vn", "S3cretPw22"),
    ("sqlcmd -S db -U sa -P S3cretPw23", "S3cretPw23"),
];

#[test]
fn hides_every_planted_secret() {
    for (input, secret) in LEAKS {
        let out = redact(input);
        assert!(!out.contains(secret), "lọt {secret}: {out}");
        assert!(out.contains("[REDACTED:"), "{out}");
    }
}

#[test]
fn keeps_what_investigators_need() {
    for s in [
        "git push git@github.com:org/repo.git main",
        "ssh -p 2222 deploy@git.congty.vn",
        "docker run -p 8080:80 nginx",
        "mkdir -p a/b",
        r"D:\src\token_parser.rs",
        r"C:\Users\dat\password-reset\main.go",
        "cargo test --package auth",
        "7z a out.7z src",
        "invoice 1234 5678 9012 3456",
        "net user dat /delete",
    ] {
        assert_eq!(redact(s), s);
    }
    assert!(redact("git push https://dat:x@github.com/org/repo").contains("github.com/org/repo"));
}

#[test]
fn walks_json_but_keeps_hashes() {
    let mut v = json!({"cmd": ["a --token abc123"], "sha256": "4111111111111111", "usb": {"serial": "4111111111111111"}, "n": 4111111111111111u64});
    redact_value(&mut v);
    assert_eq!(v, json!({"cmd": ["a --token [REDACTED:secret]"], "sha256": "4111111111111111", "usb": {"serial": "4111111111111111"}, "n": 4111111111111111u64}));
}

proptest! {
    #[test]
    fn never_panics(s in "\\PC{0,200}") { redact(&s); }

    #[test]
    fn hides_password_in_any_context(before in "[a-zA-Z0-9 ./:\\\\-]{0,40}", pw in "Zq9[a-zA-Z0-9!#$%^*()_+./~-]{5,30}", after in "( [a-z ]{0,20})?") {
        for s in [format!("{before} --password {pw}{after}"), format!("{before} --password={pw}{after}"), format!("{before} DB_PASSWORD=\"{pw}\"{after}")] {
            let out = redact(&s);
            prop_assert!(!out.contains(&pw), "{} -> {}", s, out);
        }
    }

    #[test]
    fn hides_url_credentials(user in "[a-z]{1,10}", pw in "Zq9[a-zA-Z0-9!$^*()_+.~@:-]{3,20}", scheme in "(https|http|ssh|postgres|ftp)") {
        let out = redact(&format!("x {scheme}://{user}:{pw}@host.vn/p")).into_owned();
        prop_assert!(!out.contains(&pw), "{}", out);
        prop_assert!(out.contains("host.vn/p"), "{}", out);
    }
}
