"""Công cụ phát triển. Cần Go và PostgreSQL 17+ trong PATH, hoặc đặt PG_BIN / GO_BIN.

  python scripts/dev.py gen              sinh lại code từ .proto và .sql
  python scripts/dev.py test [go args]   vet + toàn bộ test, trên PostgreSQL tạm
  python scripts/dev.py agent [cargo args] test phần agent (mặc định: clippy + test), cần GCC MinGW-w64
  python scripts/dev.py ext              test extension: giả lập, rồi Edge và Chrome thật (hồ sơ tạm)
  python scripts/dev.py msi [--company Tên] build release, extension và gói MSI
  python scripts/dev.py ui [e2e]         build dashboard và nhúng vào server; e2e: chạy thêm test Playwright
  python scripts/dev.py demo [-devices 40] dashboard với máy giả lập ở https://127.0.0.1:8444
  python scripts/dev.py lab              chạy server cho máy ảo thử (Ctrl+C để dừng)
  python scripts/dev.py search [số dòng] đo tìm chuỗi con, mặc định 10 triệu dòng, dữ liệu ở D:/dlp-build/search
  python scripts/dev.py load [--devices 1000 --rate 5000 --seconds 600 --kills 5 --db-kills 0 --outages 0]
"""
import argparse, base64, contextlib, hashlib, json, os, pathlib, random, shutil, socket, subprocess, sys, tempfile, threading, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
SERVER = ROOT / "server"
AGENT = ROOT / "endpoint-agent"
EXE = ".exe" if os.name == "nt" else ""
sys.stdout.reconfigure(encoding="utf-8")


def tool(name, env, *fallbacks):
    for d in filter(None, [os.environ.get(env), *fallbacks]):
        p = pathlib.Path(d) / (name + EXE)
        if p.exists():
            return str(p)
    found = shutil.which(name)
    if not found:
        sys.exit(f"không tìm thấy {name}; thêm vào PATH hoặc đặt {env}")
    return found


GO = tool("go", "GO_BIN", r"E:\DevTools\Go\go\bin")
# Go đặt cạnh gopath của nó thì dùng luôn, để không tải lại mọi module vào ~/go.
if (gopath := pathlib.Path(GO).parents[2] / "gopath").is_dir():
    os.environ.setdefault("GOPATH", str(gopath))


def pg(name):
    return tool(name, "PG_BIN", r"E:\DevTools\PostgreSQL17\bin")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Postgres:
    """Cluster riêng trong thư mục tạm, tự xóa khi xong. Không đụng PostgreSQL đang cài trên máy."""

    def __init__(self, durable, keep=None):
        self.keep = keep
        # Không dùng mkdtemp: Python trên Windows khóa quyền thư mục đó, mà initdb tự bỏ quyền admin nên không ghi được khi chạy từ cửa sổ admin.
        self.dir = keep or pathlib.Path(tempfile.gettempdir()) / f"dlp-pg-{os.urandom(6).hex()}"
        self.dir.mkdir(exist_ok=bool(keep))
        self.port = free_port()
        self.durable = durable
        self.log = self.dir / "postgres.log"

    def __enter__(self):
        fresh = not (self.dir / "data").exists()
        if fresh:
            subprocess.run([pg("initdb"), "-D", self.dir / "data", "-U", "postgres", "-A", "trust", "-E", "UTF8", "--no-locale", "-N"],
                           check=True, stdout=subprocess.DEVNULL)
        self.start()
        if fresh:
            self.sql("CREATE ROLE dlp_app NOLOGIN; CREATE ROLE dlp_server_test LOGIN IN ROLE dlp_app; "
                     "CREATE ROLE dlp_scoped NOLOGIN; GRANT dlp_scoped TO dlp_app WITH INHERIT FALSE, SET TRUE")
        return self

    def start(self):
        opts = [f"-p {self.port}", "-c listen_addresses=127.0.0.1", "-c max_connections=400", "-c timezone=UTC"]
        opts += ["-c shared_buffers=1GB", "-c max_wal_size=4GB"] if self.durable else ["-c fsync=off", "-c synchronous_commit=off"]
        subprocess.run([pg("pg_ctl"), "-s", "-D", self.dir / "data", "-o", " ".join(opts), "-l", self.log, "-w", "start"],
                       check=True, stdout=subprocess.DEVNULL)

    def crash(self):
        """Giết cả cây tiến trình của cluster tạm này, không cho dọn dẹp."""
        pid = (self.dir / "data/postmaster.pid").read_text().split()[0]
        subprocess.run(["taskkill", "/F", "/T", "/PID", pid] if os.name == "nt" else ["kill", "-9", pid], check=False, capture_output=True)

    def __exit__(self, *_):
        subprocess.run([pg("pg_ctl"), "-D", self.dir / "data", "-m", "fast" if self.keep else "immediate", "-w", "stop"], stdout=subprocess.DEVNULL)
        if not self.keep:
            shutil.rmtree(self.dir, ignore_errors=True)

    def url(self, db="postgres", user="postgres"):
        return f"postgres://{user}@127.0.0.1:{self.port}/{db}?sslmode=disable"

    def sql(self, q, db="postgres"):
        # Lệnh đi qua stdin: tham số dòng lệnh trên Windows làm hỏng tiếng Việt.
        r = subprocess.run([pg("psql"), self.url(db), "-v", "ON_ERROR_STOP=1", "-Atq"], input=q, capture_output=True, encoding="utf-8", env={**os.environ, "PGCLIENTENCODING": "UTF8"})
        if r.returncode:
            sys.exit("psql: " + r.stderr)
        return r.stdout.strip()


def gen():
    for name in ["default-rules.json", "default-policy.json"]:
        shutil.copyfile(ROOT / "shared-proto/rules" / name, SERVER / "internal/policy" / name)
    gobin = subprocess.run([GO, "env", "GOPATH"], capture_output=True, text=True).stdout.strip() + os.sep + "bin"
    env = {**os.environ, "PATH": gobin + os.pathsep + os.path.dirname(GO) + os.pathsep + os.environ["PATH"]}
    for mod in ["github.com/bufbuild/buf/cmd/buf@v1.76.0", "github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1",
                "google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12", "google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.2"]:
        if not (pathlib.Path(gobin) / (mod.split("@")[0].split("/")[-1] + EXE)).exists():
            subprocess.run([GO, "install", mod], check=True, env=env)
    for cmd, cwd in [(["buf", "lint"], ROOT / "shared-proto"), (["buf", "generate"], ROOT / "shared-proto"), (["sqlc", "generate"], SERVER)]:
        subprocess.run([shutil.which(cmd[0], path=env["PATH"]), *cmd[1:]], cwd=cwd, check=True, env=env)


def test(args):
    with Postgres(durable=False) as db:
        env = {**os.environ, "DLP_TEST_PG": db.url(), "DLP_TEST_PG_DUMP": pg("pg_dump"), "DLP_TEST_PG_RESTORE": pg("pg_restore")}
        vet = subprocess.Popen([GO, "vet", "./..."], cwd=SERVER, env=env)
        code = subprocess.run([GO, "test", *(args or ["./..."])], cwd=SERVER, env=env).returncode
        sys.exit(vet.wait() or code)


def cargo_env():
    """GCC và script build của OpenSSL không chịu được đường dẫn có dấu tiếng Việt nên target nằm ngoài repo."""
    dirs = [os.environ.get("MINGW_BIN", r"E:\DevTools\mingw64\bin"), str(pathlib.Path.home() / ".cargo" / "bin"), r"E:\DevTools\Git\usr\bin"]
    env = {**os.environ, "PATH": os.pathsep.join([*dirs, os.environ["PATH"]])}
    env.setdefault("CARGO_TARGET_DIR", "D:/dlp-build/target")
    env.setdefault("MAKEFLAGS", f"-j{max(1, (os.cpu_count() or 2) // 2)}")  # openssl-src mặc định biên dịch từng file trên Windows
    work = pathlib.Path(env["CARGO_TARGET_DIR"]).parent
    # Trình liên kết LLVM đi kèm Rust nhanh hơn ld của GCC nhiều lần; GCC tìm `ld` trong COMPILER_PATH trước.
    root = subprocess.run(["rustc", "--print", "sysroot"], capture_output=True, text=True, env=env, shell=os.name == "nt").stdout.strip()
    lld = pathlib.Path(root) / "lib/rustlib/x86_64-pc-windows-gnu/bin/rust-lld.exe"
    if lld.exists():
        (work / "lld").mkdir(parents=True, exist_ok=True)
        if not (work / "lld/ld.exe").exists():
            shutil.copy2(lld, work / "lld/ld.exe")
        env["COMPILER_PATH"] = (work / "lld").as_posix()
    shim = work / "perl"
    shutil.copytree(AGENT / "build-support" / "perl", shim, dirs_exist_ok=True)
    env["PERL5LIB"] = "/" + shim.as_posix().replace(":", "", 1)  # perl của MSYS dùng ':' để ngăn đường dẫn
    env["MSYS2_ENV_CONV_EXCL"] = "PERL5LIB"  # chạy từ Git Bash thì MSYS đổi nó về dạng D:/ khi gọi make
    return env


def agent(args):
    env = cargo_env()
    cargo = shutil.which("cargo", path=env["PATH"]) or sys.exit("không tìm thấy cargo")
    if args == ["link"]:
        sys.exit(agent_link(cargo, env))
    if args[:1] == ["fuzz"]:
        sys.exit(agent_fuzz(cargo, env, args[1] if len(args) > 1 else "60"))
    if args:
        sys.exit(subprocess.run([cargo, *args], cwd=AGENT, env=env).returncode)
    # Nối tiếp vì hai lệnh dùng chung khóa của thư mục target.
    if shutil.which("cargo-clippy", path=env["PATH"]) and subprocess.run([cargo, "clippy", "--version"], cwd=AGENT, env=env, capture_output=True).returncode == 0:
        lint = subprocess.run([cargo, "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"], cwd=AGENT, env=env).returncode
    else:
        print("Chưa có clippy (rustup component add clippy), chỉ kiểm bằng trình biên dịch.")
        lint = 0
    code = subprocess.run([cargo, "test", "--workspace"], cwd=AGENT, env=env).returncode
    sys.exit(lint or code or agent_link(cargo, env))


def agent_fuzz(cargo, env, seconds):
    """Ba bộ đọc dữ liệu không tin được, mỗi bộ một tiến trình chạy trong `seconds` giây. Log ở <build>/fuzz."""
    built = subprocess.run([cargo, "test", "--profile", "fuzz", "-p", "dlp-core", "-p", "dlp-platform", "--no-run", "--message-format=json-render-diagnostics"], cwd=AGENT, env=env, stdout=subprocess.PIPE, text=True, encoding="utf-8")
    if built.returncode:
        return built.returncode
    exes = {m["target"]["name"]: m["executable"] for m in map(json.loads, built.stdout.splitlines()) if m.get("executable")}
    logs = pathlib.Path(os.environ.get("DLP_BUILD", "D:/dlp-build")) / "fuzz"
    logs.mkdir(parents=True, exist_ok=True)
    jobs = {}
    for name, exe in [("fuzz_archive", exes["fuzz"]), ("fuzz_redact", exes["fuzz"]), ("fuzz_pipe", exes["dlp_platform"])]:
        out = open(logs / f"{name}.log", "w", encoding="utf-8")
        jobs[name] = subprocess.Popen([exe, "--ignored", "--nocapture", name], stdout=out, stderr=out, env={**env, "FUZZ_SECONDS": seconds})
    failed = 0
    for name, p in jobs.items():
        code = p.wait()
        print(name, "ĐẠT" if code == 0 else f"HỎNG (mã {code})", *(logs / f"{name}.log").read_text("utf-8", "replace").replace("\r", "\n").splitlines()[-6:], sep="\n  ")
        failed |= code != 0
    return int(failed)


def agent_link(cargo, env):
    """Agent Rust thật nói chuyện với server Go thật, trên PostgreSQL tạm."""
    built = subprocess.run([cargo, "test", "-p", "dlp-agentd", "--no-run", "--message-format=json-render-diagnostics"], cwd=AGENT, env=env, capture_output=True, text=True, encoding="utf-8")
    if built.returncode:
        print(built.stderr)
        return built.returncode
    exe = next(m["executable"] for m in map(json.loads, built.stdout.splitlines()) if m.get("executable") and m["target"]["name"] == "dlp-agentd")
    with Postgres(durable=False) as db:
        return subprocess.run([GO, "test", "./internal/app", "-run", "TestRustAgent", "-count=1", "-v"], cwd=SERVER, env={**os.environ, "DLP_TEST_PG": db.url(), "DLP_AGENT_TEST": exe}).returncode


def extension():
    """Chép extension ra ngoài repo kèm khóa công khai, để ID không đổi giữa các máy thử. Store tự cấp khóa riêng nên bản nộp store không có trường `key`."""
    out = pathlib.Path(os.environ.get("DLP_BUILD", "D:/dlp-build")) / "extension"
    pem = out.parent / "extension-dev.pem"
    openssl = shutil.which("openssl") or r"E:\DevTools\Git\usr\bin\openssl.exe"
    if not pem.exists():
        subprocess.run([openssl, "genrsa", "-out", str(pem), "2048"], check=True, capture_output=True)
    der = subprocess.run([openssl, "rsa", "-in", str(pem), "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
    shutil.rmtree(out, ignore_errors=True)
    shutil.copytree(ROOT / "browser-extension" / "src", out)
    manifest = json.loads((out / "manifest.json").read_text("utf-8"))
    manifest["key"] = base64.b64encode(der).decode()
    (out / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), "utf-8")
    return "".join(chr(ord("a") + int(c, 16)) for c in hashlib.sha256(der).hexdigest()[:32])


def ext():
    folder = ROOT / "browser-extension" / "test"
    exe = tool("node", "NODE_HOME", r"E:\DevTools\NodeJS")
    sys.exit(max(subprocess.run([exe, *a]).returncode for a in (["--test", str(folder / "extension.test.mjs")], [str(folder / "real-browser.mjs")])))


def msi(args):
    """Bản release của agent, extension và gói MSI, đặt trong thư mục build ngoài repo. `--version 1.2.3` dựng bản cập nhật."""
    env = cargo_env()
    name = "dlp-agent"
    if "--version" in args:
        env["DLP_VERSION"] = args[args.index("--version") + 1]
        name += "-" + env["DLP_VERSION"]
    cargo = shutil.which("cargo", path=env["PATH"]) or sys.exit("không tìm thấy cargo")
    subprocess.run([cargo, "build", "--release", "--workspace"], cwd=AGENT, env=env, check=True)
    release = pathlib.Path(env["CARGO_TARGET_DIR"]) / "release"
    ext = extension()
    subprocess.run([release / ("dlp-installer" + EXE), release, release.parents[1] / f"{name}.msi", "--extension-id", ext, *args], check=True)
    print("ID extension:", ext)


def node(*args):
    home = pathlib.Path(os.environ.get("NODE_HOME") or pathlib.Path(shutil.which("node") or r"E:\DevTools\NodeJS\node.exe").parent)
    npm = str(home / ("npm.cmd" if os.name == "nt" else "npm"))
    code = subprocess.run([npm, *args], cwd=ROOT / "dashboard-ui", env={**os.environ, "PATH": str(home) + os.pathsep + os.environ["PATH"]}).returncode
    if code:
        sys.exit(code)


def ui(argv):
    """Build dashboard rồi nhúng vào dlp-server. `ui e2e [tham số]` chạy Playwright trên bản demo."""
    if not (ROOT / "dashboard-ui/node_modules").exists():
        node("ci")
    node("run", "types")
    shutil.rmtree(SERVER / "internal/webui/dist/assets", ignore_errors=True)
    node("run", "build")
    if argv[:1] == ["e2e"]:
        # Hai bản demo: một bản nhiều vai trò như khi chưa có chủ, một bản đã có chủ.
        states = [ROOT / "dashboard-ui/e2e" / name for name in (".demo.json", ".owner.json")]
        for s in states:
            s.unlink(missing_ok=True)
        exe = build_demo("dlp-demo-e2e")  # tên riêng để không đụng bản demo đang mở
        with running_demo(exe, ["-roles", "-devices", "1000", "-http", "127.0.0.1:8454", "-state", str(states[0])]) as a, \
             running_demo(exe, ["-arrive", "0", "-http", "127.0.0.1:8455", "-state", str(states[1])]) as b:
            while not all(s.exists() for s in states):
                if a.poll() is not None or b.poll() is not None:
                    sys.exit("dlp-demo dừng sớm")
                time.sleep(0.5)
            node("run", "e2e", "--", *argv[1:])


def build_demo(name="dlp-demo"):
    exe = pathlib.Path(os.environ.get("DLP_BUILD", "D:/dlp-build")) / (name + EXE)
    subprocess.run([GO, "build", "-o", str(exe), "./cmd/dlp-demo"], cwd=SERVER, check=True)
    return exe


@contextlib.contextmanager
def running_demo(exe, argv):
    with Postgres(durable=False) as db:
        db.sql("CREATE DATABASE dlp")
        p = subprocess.Popen([str(exe), *argv], env={**os.environ, "DLP_DATABASE_URL": db.url("dlp")})
        try:
            yield p
        finally:
            p.kill()
            p.wait()


def demo(argv):
    """Dashboard với IdP giả và đội máy giả lập. Tùy chọn: -devices N, -http ĐỊA_CHỈ, -state FILE, -roles, -arrive 1m."""
    with running_demo(build_demo(), argv) as p:
        try:
            sys.exit(p.wait())
        except KeyboardInterrupt:
            pass


def search(argv):
    """Đo tìm chuỗi con trên 10 triệu dòng trong 7 ngày. Dữ liệu giữ ở D:/dlp-build/search để đo lại nhanh; xóa thư mục đó là dựng lại."""
    rows = int(argv[0]) if argv else 10_000_000
    keep = pathlib.Path(os.environ.get("DLP_BUILD", "D:/dlp-build")) / "search"
    keep.mkdir(parents=True, exist_ok=True)
    out = ROOT / "bin"
    subprocess.run([GO, "build", "-o", str(out) + os.sep, "./cmd/dlpctl"], cwd=SERVER, check=True)
    with Postgres(durable=True, keep=keep) as db:
        if not (keep / "ready").exists():
            db.sql("DROP DATABASE IF EXISTS dlp")
            db.sql("CREATE DATABASE dlp")
            subprocess.run([str(out / ("dlpctl" + EXE)), "migrate"], env={**os.environ, "DLP_DATABASE_URL": db.url("dlp")}, check=True)
            db.sql(SEARCH_SETUP, "dlp")
            began, step = time.monotonic(), 500_000
            for i in range(0, rows, step):
                db.sql(SEARCH_ROWS.format(first=i + 1, last=i + step, rows=rows), "dlp")
                print(f"  {i + step:,} dòng, {time.monotonic() - began:.0f} giây", flush=True)
            db.sql("SET maintenance_work_mem='1GB'; CREATE INDEX audit_logs_search_idx ON audit_logs USING gin (search_text gin_trgm_ops)", "dlp")
            db.sql("VACUUM ANALYZE", "dlp")
            (keep / "ready").touch()
            print(f"  dựng xong sau {time.monotonic() - began:.0f} giây", flush=True)
        print("  dòng:", db.sql("SELECT count(*) FROM audit_logs", "dlp"), " dung lượng:", db.sql("SELECT pg_size_pretty(pg_database_size('dlp'))", "dlp"), flush=True)
        sys.exit(subprocess.run([GO, "test", "-count=1", "-run", "TestSearchLatency", "-v", "./internal/store/db"], cwd=SERVER,
                                env={**os.environ, "DLP_SEARCH_URL": db.url("dlp", "dlp_server_test")}).returncode)


SEARCH_SETUP = """
DROP INDEX audit_logs_search_idx;
INSERT INTO users (id, kind, display_name) SELECT gen_random_uuid(), 'employee', 'Nhan vien ' || i FROM generate_series(1, 1000) i;
INSERT INTO devices (id, hostname, serial_number, owner_user_id, os_platform, os_version, agent_version, enroll_state)
  SELECT gen_random_uuid(), 'DEV-' || row_number() OVER (), 'SN-' || row_number() OVER (), id, 'windows', '11', '1.0', 'active' FROM users;
CREATE TABLE d AS SELECT row_number() OVER () - 1 AS n, id FROM devices;
CREATE UNIQUE INDEX ON d (n);
"""
# Tỷ lệ loại event gần với máy lập trình viên: chủ yếu là chuyển cửa sổ và file, một ít git, USB, tải lên.
SEARCH_ROWS = """
INSERT INTO audit_logs (stream, received_at, device_id, seq, event_id, batch_id, occurred_at, event_type, category, severity, risk_score, rule_ids, search_text, details, payload_raw, prev_hash, event_hash)
SELECT 'SECURITY', t, d.id, i, gen_random_uuid(), gen_random_uuid(), t, kind[1], kind[2], CASE WHEN i % 500 = 0 THEN 2 ELSE 0 END, 0, '{{}}', txt,
  jsonb_build_object('text', txt), convert_to(repeat(md5(i::text), 20), 'UTF8'), decode(md5(i::text) || md5(i::text), 'hex'), decode(md5(i::text) || md5(i::text), 'hex')
FROM (
  SELECT i, now() - interval '7 days' * (1 - i::float / {rows}) AS t,
    CASE i % 10 WHEN 0 THEN ARRAY['git.push','GIT'] WHEN 1 THEN ARRAY['usb.file_written','USB'] WHEN 2 THEN ARRAY['web.upload','WEB_UPLOAD'] WHEN 3 THEN ARRAY['file.archive_created','FILE'] ELSE ARRAY['process.foreground','PROCESS'] END AS kind,
    CASE i % 10 WHEN 0 THEN 'git.exe https://github.com/' || CASE WHEN i % 100 = 0 THEN 'nguoi-dung-' || (i / 100 % 2000) || '/repo-' || i % 977 ELSE 'cong-ty/kho-' || i % 300 END || '.git'
      WHEN 1 THEN 'explorer.exe E: bao-cao-' || i || '.7z' WHEN 2 THEN 'chrome drive.google.com tai-lieu-' || i || '.docx' WHEN 3 THEN '7z.exe D:\\work\\du-an-' || i % 5000 || '\\ban-giao-' || i || '.zip'
      ELSE 'Code.exe ' || substr(md5((i % 200000)::text), 1, 12) || '.rs - core-banking - Visual Studio Code' END AS txt
  FROM generate_series({first}::bigint, {last}) i
) x JOIN d ON d.n = (i * 7919) % 1000;
"""


def lab(args):
    """Server cho máy ảo thử, dữ liệu giữ lại giữa các lần chạy. Chỉ nghe 127.0.0.1; máy ảo tới qua 10.0.2.2. Tự duyệt máy mới ghi danh, trừ khi có `cho-duyet` (để xác nhận trên web)."""
    home = pathlib.Path(os.environ.get("DLP_BUILD", "D:/dlp-build")) / "lab"
    home.mkdir(parents=True, exist_ok=True)
    subprocess.run([GO, "build", "-o", str(home) + os.sep, "./cmd/..."], cwd=SERVER, check=True)
    exe = lambda n: str(home / (n + EXE))
    with Postgres(durable=True, keep=home) as db:
        base = {**os.environ, "DLP_KEY_DIR": str(home / "keys"), "DLP_KEY_PASSPHRASE": "chi-dung-cho-may-ao-thu", "DLP_DATABASE_URL": db.url("dlp")}
        ctl = lambda *a: subprocess.run([exe("dlpctl"), *a], env=base, check=True, capture_output=True, text=True, encoding="utf-8").stdout.strip()
        state = home / "lab.json"
        if not state.exists():
            db.sql("CREATE DATABASE dlp")
            made = dict(l.split("=", 1) for l in ctl("init-keys", "-hosts", "dlp.congty.local,127.0.0.1").splitlines() if "=" in l)
            ctl("migrate")
            actor = ctl("admin-add", "-subject", "lab", "-name", "Lab", "-role", "policy_admin")
            for who in ("viewer", "analyst", "responder", "responder2", "policy_admin", "auditor"):
                ctl("admin-add", "-subject", who, "-name", who, "-role", who.rstrip("2"))
            state.write_text(json.dumps({"pins": made["CA_PINS"], "release_key": made["RELEASE_KEY"], "actor": actor, "employee": ctl("employee-add", "-actor", actor, "-code", "NV1", "-name", "Lab", "-notice-acked")}))
        ctl("migrate")  # dữ liệu giữ từ lần chạy trước có thể thiếu bảng mới
        s = json.loads(state.read_text())
        s |= {"db": db.url("dlp"), "msi": {"SERVER_ADDR": "10.0.2.2:18443", "SERVER_NAME": "dlp.congty.local", "CA_PINS": s["pins"], "RELEASE_KEY": s["release_key"], "ENROLL_TOKEN": ctl("enroll-token", "-actor", s["actor"], "-uses", "20")}}
        state.write_text(json.dumps(s, indent=2))
        idp = subprocess.Popen([exe("fake-idp")], stdout=subprocess.PIPE, text=True)
        issuer = idp.stdout.readline().strip()
        env = {**base, "DLP_DATABASE_URL": db.url("dlp", "dlp_server_test"), "DLP_AGENT_ADDR": "127.0.0.1:18443", "DLP_HTTP_ADDR": "127.0.0.1:18444",
               "DLP_PUBLIC_URL": "https://127.0.0.1:18444", "DLP_OIDC_ISSUER": issuer, "DLP_OIDC_CLIENT_ID": "lab", "DLP_OIDC_CLIENT_SECRET": "lab"}
        with open(home / "server.log", "ab") as log:
            server = subprocess.Popen([exe("dlp-server")], env=env, stdout=log, stderr=log)
        print("Lab đang chạy, tham số cài agent ở", state, flush=True)
        try:
            while server.poll() is None:
                time.sleep(3)
                if "cho-duyet" not in args and (n := ctl("approve-pending", "-actor", s["actor"], "-owner", s["employee"])) != "0":
                    print("đã duyệt", n, "máy", flush=True)
            sys.exit("dlp-server dừng, xem " + str(home / "server.log"))
        except KeyboardInterrupt:
            pass
        finally:
            for p in (server, idp):
                p.kill()
                p.wait()


def load(argv):
    p = argparse.ArgumentParser()
    p.add_argument("--devices", type=int, default=1000)
    p.add_argument("--rate", type=int, default=5000)
    p.add_argument("--seconds", type=int, default=600)
    p.add_argument("--kills", type=int, default=5, help="số lần giết dlp-server")
    p.add_argument("--db-kills", type=int, default=0, help="số lần giết PostgreSQL")
    p.add_argument("--outages", type=int, default=0, help="số lần giết cả hai, rồi bật server trước, PostgreSQL sau, như máy chủ mất điện rồi lên lại")
    a = p.parse_args(argv)
    out = ROOT / "bin"
    out.mkdir(exist_ok=True)
    subprocess.run([GO, "build", "-o", str(out) + os.sep, "./cmd/..."], cwd=SERVER, check=True)
    exe = lambda n: str(out / (n + EXE))
    with Postgres(durable=True) as db:
        db.sql("CREATE DATABASE dlp")
        agent_port, http_port = free_port(), free_port()
        base = {**os.environ, "DLP_KEY_DIR": str(db.dir / "keys"), "DLP_KEY_PASSPHRASE": "chi-dung-cho-load-test"}
        owner = {**base, "DLP_DATABASE_URL": db.url("dlp")}
        server_env = {**base, "DLP_DATABASE_URL": db.url("dlp", "dlp_server_test") + "&pool_max_conns=48", "DLP_AGENT_ADDR": f"127.0.0.1:{agent_port}",
                      "DLP_HTTP_ADDR": f"127.0.0.1:{http_port}", "DLP_PUBLIC_URL": f"https://127.0.0.1:{http_port}",
                      "DLP_OIDC_ISSUER": "http://127.0.0.1:1", "DLP_OIDC_CLIENT_ID": "load"}
        ctl = lambda *args: subprocess.run([exe("dlpctl"), *args], env=owner, check=True, capture_output=True, text=True, encoding="utf-8").stdout.strip()
        ctl("init-keys")
        ctl("migrate")
        actor = ctl("admin-add", "-subject", "load", "-name", "Load", "-role", "policy_admin")
        employee = ctl("employee-add", "-actor", actor, "-code", "NV1", "-name", "Load", "-notice-acked")
        token = ctl("enroll-token", "-actor", actor, "-uses", str(a.devices))
        server_log = open(out / "load-server.log", "wb")
        start = lambda: subprocess.Popen([exe("dlp-server")], env=server_env, stdout=server_log, stderr=server_log)
        server = [start()]
        while server[0].poll() is None:
            with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", agent_port), 1):
                break
            time.sleep(0.1)
        sim = subprocess.Popen([exe("agent-sim"), "-addr", f"127.0.0.1:{agent_port}", "-token", token, "-devices", str(a.devices),
                                "-rate", str(a.rate), "-duration", f"{a.seconds}s"], env=owner, stdout=subprocess.PIPE, text=True, encoding="utf-8")
        kinds = ["server"] * a.kills + ["db"] * a.db_kills + ["both"] * a.outages
        random.shuffle(kinds)
        kill_at, stop = sorted(random.uniform(0.05, 0.9) * a.seconds for _ in kinds), threading.Event()
        died = []

        def killer(began):
            for t, kind in zip(kill_at, kinds):
                if stop.wait(max(0, began + t - time.monotonic())):
                    return
                if server[0].poll() is not None:
                    died.append(f"trước giây {t:.0f}")
                if kind != "db":
                    server[0].kill()  # không cho dọn dẹp, giống mất điện tiến trình
                    server[0].wait()
                if kind != "server":
                    db.crash()
                print(f"  kill {kind} ở giây {t:.0f}", flush=True)
                time.sleep(random.uniform(0.5, 3))
                if kind != "db":
                    server[0] = start()
                if kind != "server":
                    time.sleep(random.uniform(2, 6))
                    db.start()
            while not stop.wait(1):
                if server[0].poll() is not None:  # không còn ai nhận log, chờ xả spool cũng vô ích
                    died.append("sau lần kill cuối")
                    sim.kill()
                    return

        result, thread = None, None
        try:
            for line in sim.stdout:
                line = line.strip()
                if line.startswith("ENROLLED"):
                    print("  đã duyệt", ctl("approve-pending", "-actor", actor, "-owner", employee), "máy", flush=True)
                elif line == "STARTED":
                    thread = threading.Thread(target=killer, args=(time.monotonic(),), daemon=True)
                    thread.start()
                elif line.startswith("RESULT "):
                    result = json.loads(line[7:])
                print(" ", line, flush=True)
            code = sim.wait()
        finally:
            stop.set()
            if thread:
                thread.join()
            sim.kill()
            server[0].kill()
            server[0].wait()
            server_log.close()
        independent = db.sql("SELECT count(*), count(DISTINCT (device_id, stream, seq)), (SELECT sum(last_seq) FROM audit_chain_heads) FROM audit_logs", "dlp").split("|")
        size = db.sql("SELECT sum(pg_total_relation_size(relid)) FROM pg_partition_tree('audit_logs') WHERE isleaf", "dlp")
        print("  SQL độc lập: dòng, dòng không trùng, tổng seq cuối =", independent)
        if result and result["generated"]:
            print(f"  dung lượng: {int(size) / result['generated']:.0f} byte/event (gồm index)")
        began = time.monotonic()
        check = subprocess.run([exe("dlpctl"), "verify-chain"], env=owner, capture_output=True, text=True, encoding="utf-8")
        report = json.loads(check.stdout)
        print(f"  verify-chain: {report['events']} event, {report['batches']} batch, {len(report['problems'])} lỗi, {time.monotonic() - began:.0f} giây")
        ok = code == 0 and check.returncode == 0 and result and len({str(result["generated"]), *independent}) == 1 and result["ack_p95_ms"] <= 2000
        if died:
            print("  dlp-server tự chết:", ", ".join(died))
        print("ĐẠT" if ok and not died else "KHÔNG ĐẠT")
        sys.exit(0 if ok and not died else 1)


if __name__ == "__main__":
    cmd, rest = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    {"gen": gen, "test": lambda: test(rest), "load": lambda: load(rest), "agent": lambda: agent(rest), "ext": ext, "msi": lambda: msi(rest), "lab": lambda: lab(rest),
     "ui": lambda: ui(rest), "demo": lambda: demo(rest), "search": lambda: search(rest)}.get(cmd, lambda: sys.exit(__doc__))()
