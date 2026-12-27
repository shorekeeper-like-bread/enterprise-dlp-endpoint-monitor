//! Phân loại file theo tên và đường dẫn.

const SOURCE_EXT: &[&str] = &[
    "rs", "go", "c", "h", "cc", "cpp", "cxx", "hpp", "cs", "vb", "fs", "java", "kt", "kts", "scala", "groovy", "py", "pyi", "ipynb", "rb", "php",
    "pl", "pm", "lua", "r", "jl", "dart", "swift", "m", "mm", "js", "jsx", "mjs", "cjs", "ts", "tsx", "vue", "svelte", "html", "css", "scss",
    "less", "sql", "sh", "bash", "ps1", "psm1", "bat", "cmd", "asm", "s", "proto", "graphql", "tf", "hcl", "csproj", "sln", "gradle", "cmake",
    "ex", "exs", "erl", "hs", "ml", "clj", "zig", "sol", "vhd", "vhdl", "v", "sv", "cshtml", "razor", "xaml", "jsp",
];

const GENERATED_DIRS: &[&str] = &[
    "node_modules", "target", "dist", "build", "bin", "obj", ".gradle", ".nuget", ".venv", "venv", "__pycache__", ".idea", ".vs", ".vscode",
    ".cache", ".next", ".turbo", ".cargo", ".rustup", ".m2", ".npm", ".tox", ".mypy_cache", "site-packages",
];

fn name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

pub fn extension(path: &str) -> Option<String> {
    let (stem, ext) = name(path).rsplit_once('.')?;
    (!stem.is_empty()).then(|| ext.to_ascii_lowercase())
}

pub fn is_source(path: &str) -> bool {
    extension(path).is_some_and(|e| SOURCE_EXT.contains(&e.as_str()))
}

pub fn is_archive_name(path: &str) -> bool {
    matches!(extension(path).as_deref(), Some("zip" | "7z" | "rar" | "tar" | "gz" | "tgz" | "zst"))
}

/// File chứa bí mật nên không được rời workspace.
pub fn is_secret(path: &str) -> bool {
    let n = name(path).to_ascii_lowercase();
    if n.ends_with(".pub") || n.ends_with(".example") || n.ends_with(".sample") || n.ends_with(".template") {
        return false;
    }
    n == ".env" || n.starts_with(".env.") || n.starts_with("id_rsa") || n.starts_with("id_ed25519") || n.starts_with("id_ecdsa") || n.starts_with("id_dsa")
        || matches!(extension(&n).as_deref(), Some("pem" | "key" | "pfx" | "p12" | "kdbx" | "ppk" | "jks" | "keystore"))
}

/// Thư mục do công cụ build sinh ra, hàng nghìn file mỗi lần chạy và không phải tài sản.
pub fn is_generated(path: &str) -> bool {
    let mut parts = path.split(['\\', '/']);
    parts.next_back();
    parts.any(|p| GENERATED_DIRS.iter().any(|d| p.eq_ignore_ascii_case(d)))
}

pub fn is_git_internal(path: &str) -> bool {
    path.split(['\\', '/']).any(|p| p.eq_ignore_ascii_case(".git"))
}
