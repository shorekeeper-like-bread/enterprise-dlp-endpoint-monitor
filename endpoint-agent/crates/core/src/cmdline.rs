//! Đọc ý định từ dòng lệnh: push, bundle, scp, curl -T… Chỉ phân tích chuỗi, không chạy gì.

use crate::giturl::Remote;

/// Tách dòng lệnh theo quy tắc của `CommandLineToArgvW`.
pub fn split(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = line.trim_start().chars().peekable();
    while chars.peek().is_some() {
        let (mut arg, mut quoted) = (String::new(), false);
        while let Some(&c) = chars.peek() {
            match c {
                ' ' | '\t' if !quoted => break,
                '\\' => {
                    let mut n = 0;
                    while chars.next_if_eq(&'\\').is_some() {
                        n += 1;
                    }
                    if chars.peek() == Some(&'"') {
                        arg.extend(std::iter::repeat_n('\\', n / 2));
                        if n % 2 == 1 {
                            arg.push('"');
                            chars.next();
                        }
                    } else {
                        arg.extend(std::iter::repeat_n('\\', n));
                    }
                }
                '"' => {
                    chars.next();
                    if quoted && chars.next_if_eq(&'"').is_some() {
                        arg.push('"');
                    } else {
                        quoted = !quoted;
                    }
                }
                c => {
                    arg.push(c);
                    chars.next();
                }
            }
        }
        out.push(arg);
        while chars.next_if(|c| matches!(c, ' ' | '\t')).is_some() {}
    }
    out
}

/// Tên chương trình viết thường, bỏ đường dẫn và `.exe`.
pub fn program(image: &str) -> String {
    let n = image.rsplit(['\\', '/']).next().unwrap_or(image).to_ascii_lowercase();
    n.strip_suffix(".exe").map(str::to_owned).unwrap_or(n)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// `url` là đích chưa giải alias; người gọi áp `insteadOf` và `~/.ssh/config`.
    GitPush { url: String },
    GitRemoteAdd { url: String },
    GitExport { kind: &'static str, output: Option<String> },
    Transfer { tool: String, dest: String },
}

/// Lệnh con của git và phần tham số sau nó, bỏ qua các tùy chọn toàn cục.
pub fn git_subcommand(argv: &[String]) -> Option<(&str, &[String])> {
    let mut i = 1;
    while let Some(a) = argv.get(i) {
        match a.as_str() {
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--exec-path" | "--config-env" => i += 2,
            a if a.starts_with('-') => i += 1,
            sub => return Some((sub, &argv[i + 1..])),
        }
    }
    None
}

/// Thư mục làm việc do `git -C` chỉ định, nếu có.
pub fn git_dir_override(argv: &[String]) -> Option<&str> {
    argv.iter().position(|a| a == "-C").and_then(|i| argv.get(i + 1)).map(String::as_str)
}

fn positionals<'a>(args: &'a [String], with_value: &[&str]) -> Vec<&'a str> {
    let (mut out, mut i, mut only) = (Vec::new(), 0, false);
    while i < args.len() {
        let a = args[i].as_str();
        if only || !a.starts_with('-') || a == "-" {
            out.push(a);
        } else if a == "--" {
            only = true;
        } else if with_value.contains(&a) {
            i += 1;
        }
        i += 1;
    }
    out
}

fn option<'a>(args: &'a [String], names: &[&str]) -> Option<&'a str> {
    args.iter().enumerate().find_map(|(i, a)| {
        names.iter().find_map(|n| {
            if a == n {
                return args.get(i + 1).map(String::as_str);
            }
            let rest = a.strip_prefix(n)?;
            match n.strip_prefix("--") {
                Some(_) => rest.strip_prefix('='),
                None => (!rest.is_empty()).then_some(rest),
            }
        })
    })
}

const SSH_VALUE_OPTS: &[&str] = &[
    "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o", "-P", "-p", "-Q", "-R", "-S", "-W", "-w", "-B",
];

/// `ancestors` là dòng lệnh đã tách của các tiến trình tổ tiên, gần nhất trước.
pub fn classify(image: &str, argv: &[String], ancestors: &[Vec<String>]) -> Option<Action> {
    let args = argv.get(1..).unwrap_or_default();
    match program(image).as_str() {
        "ssh" | "plink" | "tortoiseplink" | "tortoisegitplink" => ssh_push(args),
        "git" => match git_subcommand(argv)? {
            ("remote-http" | "remote-https", rest) => https_push(rest, ancestors),
            ("remote", rest) => match rest.first()?.as_str() {
                "add" => Some(Action::GitRemoteAdd { url: positionals(&rest[1..], &["-t", "-m"]).get(1)?.to_string() }),
                "set-url" => Some(Action::GitRemoteAdd { url: positionals(&rest[1..], &[]).get(1)?.to_string() }),
                _ => None,
            },
            ("bundle", rest) if rest.first().is_some_and(|a| a == "create") => {
                Some(Action::GitExport { kind: "bundle", output: positionals(&rest[1..], &["--version"]).first().map(|s| s.to_string()) })
            }
            ("archive", rest) => Some(Action::GitExport { kind: "archive", output: option(rest, &["--output", "-o"]).map(str::to_owned) }),
            ("format-patch", rest) => Some(Action::GitExport { kind: "format_patch", output: option(rest, &["--output-directory", "-o"]).map(str::to_owned) }),
            _ => None,
        },
        "git-remote-http" | "git-remote-https" => https_push(args, ancestors),
        tool => transfer(tool, args).map(|dest| Action::Transfer { tool: tool.to_owned(), dest }),
    }
}

fn ssh_push(args: &[String]) -> Option<Action> {
    let at = args.iter().position(|a| a.contains("git-receive-pack") || a.contains("git receive-pack"))?;
    let host = *positionals(&args[..at], SSH_VALUE_OPTS).first()?;
    // Phần sau tên lệnh là đường dẫn kho, git luôn bọc trong nháy đơn.
    let remote_cmd = args[at..].join(" ");
    let path = remote_cmd.split_once("receive-pack")?.1.trim().trim_matches('\'').trim_start_matches('/');
    let port = option(&args[..at], &["-p", "-P"]).filter(|p| *p != "22").map(|p| format!(":{p}")).unwrap_or_default();
    Some(Action::GitPush { url: format!("ssh://{host}{port}/{path}") })
}

fn https_push(rest: &[String], ancestors: &[Vec<String>]) -> Option<Action> {
    // Fetch cũng chạy đúng tiến trình này, chỉ lệnh git gọi nó mới phân biệt được.
    let caller = ancestors.iter().find_map(|a| {
        let (sub, _) = (program(a.first()?) == "git").then(|| git_subcommand(a))??;
        (!sub.starts_with("remote-http")).then_some(sub)
    })?;
    if !matches!(caller, "push" | "send-pack") {
        return None;
    }
    Some(Action::GitPush { url: positionals(rest, &[]).last()?.to_string() })
}

/// `host:path` hoặc `user@host:path`; `C:\x` là ổ đĩa, không phải máy chủ.
fn remote_spec(s: &str) -> Option<&str> {
    if s.contains("://") {
        return Some(s);
    }
    let (host, _) = s.split_once(':')?;
    (host.len() > 1 && !host.contains(['\\', '/'])).then_some(s)
}

fn transfer(tool: &str, args: &[String]) -> Option<String> {
    match tool {
        "scp" | "pscp" | "rsync" => {
            let pos = positionals(args, if tool == "rsync" { &["-e", "--rsh", "-f", "-M"] } else { SSH_VALUE_OPTS });
            let (dest, sources) = pos.split_last()?;
            (!sources.is_empty()).then(|| remote_spec(dest)).flatten().map(str::to_owned)
        }
        // Chiều truyền nằm trong phiên tương tác nên không biết được từ dòng lệnh.
        "sftp" | "psftp" => positionals(args, SSH_VALUE_OPTS).first().map(|s| s.to_string()),
        "ftp" => positionals(args, &[]).first().map(|s| s.to_string()),
        "rclone" => {
            let pos = positionals(args, &["--config", "--transfers", "--checkers", "--bwlimit"]);
            matches!(*pos.first()?, "copy" | "copyto" | "sync" | "move" | "moveto" | "rcat" | "bisync").then_some(())?;
            remote_spec(pos.last()?).map(str::to_owned)
        }
        "curl" => {
            let file_body = |names: &[&str]| option(args, names).is_some_and(|v| v.contains('@'));
            let uploads = option(args, &["-T", "--upload-file"]).is_some()
                || file_body(&["-F", "--form"])
                || file_body(&["--data-binary", "--data", "-d", "--data-raw", "--json"]);
            uploads.then_some(())?;
            option(args, &["--url"]).map(str::to_owned).or_else(|| {
                let mut hosts = args.iter().filter(|a| !a.starts_with('-') && !a.starts_with('@'));
                hosts.clone().find(|a| a.contains("://")).or_else(|| hosts.rfind(|a| a.contains('.'))).cloned()
            })
        }
        _ => None,
    }
}

/// Máy chủ của đích truyền file, để so danh sách cho phép.
pub fn transfer_remote(dest: &str) -> Option<Remote> {
    Remote::parse(dest).or_else(|| Remote::parse(&format!("ssh://{dest}")))
}
