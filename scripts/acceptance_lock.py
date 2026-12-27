"""Nghiệm thu khóa máy (SPEC 7.4) và chống can thiệp (7.5) trên máy ảo, với `dev.py lab` đang chạy và agent đã cài.

  python scripts/acceptance_lock.py script       cài bằng file tải từ web như chủ làm, máy tự hiện, xác nhận và đổi tên (cần `dev.py lab cho-duyet`)
  python scripts/acceptance_lock.py reinstall    như script, nhưng bản ghi cũ của máy còn đang active: máy cài lại Windows. Chạy trên máy ảo vừa về bản sạch
  python scripts/acceptance_lock.py live         bật thi hành khóa thật trong máy ảo
  python scripts/acceptance_lock.py locks [n]    n lần khóa rồi mở lúc đang xả log, đo p95
  python scripts/acceptance_lock.py isolate      cô lập mạng: mọi đường ra chết, còn sau khi kill agent và khởi động lại
  python scripts/acceptance_lock.py rebooted     riêng phần sau khởi động lại của bài trên
  python scripts/acceptance_lock.py desktop      thử thoát màn hình khóa bằng bàn phím, chụp ảnh
  python scripts/acceptance_lock.py code         mất server, mở bằng mã của dlpctl
  python scripts/acceptance_lock.py autolock     rút mạng, chép mã nguồn ra USB, máy tự khóa
  python scripts/acceptance_lock.py user         tài khoản thường thử phá agent
  python scripts/acceptance_lock.py remove       gỡ bằng nút "Cho phép gỡ": chưa bật, sai token, bật rồi tắt đều bị chặn; bật thì gỡ sạch
  python scripts/acceptance_lock.py refuse       như remove nhưng dừng khi nút đang bật, để gỡ bằng tay trong Cài đặt Windows
  python scripts/acceptance_lock.py gone <lúc>   sau khi gỡ bằng tay: máy sạch, server biết là đã gỡ
  python scripts/acceptance_lock.py update       cập nhật tốt, cập nhật hỏng, chữ ký sai, gỡ cài đặt
"""
import datetime, http.cookiejar, json, os, pathlib, re, shutil, ssl, statistics, subprocess, sys, threading, time, urllib.error, urllib.request, uuid

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import acceptance as A, vm

BASE = "https://127.0.0.1:18444"
WHY = "Nghiệm thu trên máy ảo"


class Admin:
    """Đăng nhập qua IdP giả của lab, gọi đúng API mà dashboard dùng."""

    def __init__(self, role):
        self.role, self.at = role, 0
        tls = ssl.create_default_context(cafile=str(A.BUILD / "lab" / "keys" / "root.crt"))
        self.web = urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def login(self):
        # Thao tác nguy hiểm đòi vừa đăng nhập trong 5 phút.
        page = self.web.open(BASE + "/auth/login").geturl()
        self.web.open(page + "&sub=" + self.role).read()
        self.csrf = json.load(self.web.open(BASE + "/api/v1/me"))["csrf_token"]
        self.at = time.monotonic()

    def call(self, method, path, body=None, **headers):
        if time.monotonic() - self.at > 200:
            self.login()
        req = urllib.request.Request(BASE + "/api/v1" + path, None if body is None else json.dumps(body).encode(), {"X-CSRF-Token": self.csrf, "Content-Type": "application/json", **headers}, method=method)
        try:
            raw = self.web.open(req).read()
        except urllib.error.HTTPError as e:
            sys.exit(f"{method} {path}: {e.code} {e.read().decode()}")
        return json.loads(raw) if raw else None


responder, policy = Admin("responder"), Admin("policy_admin")
device = lambda: A.sql("SELECT id FROM devices WHERE enroll_state = 'active' ORDER BY last_seen_at DESC NULLS LAST LIMIT 1")
seen = lambda: A.sql(f"SELECT lock_state FROM devices WHERE id = '{device()}'")


def order(action, limit=40):
    """Gửi lệnh, chờ máy báo đã làm. Trả số giây theo giờ của database, trạng thái và các bước."""
    c = responder.call("POST", f"/devices/{device()}/lock-commands", {"action": action, "reason": WHY}, **{"Idempotency-Key": str(uuid.uuid4())})
    end = time.monotonic() + limit
    while time.monotonic() < end:
        r = A.sql(f"SELECT state, extract(epoch FROM acked_at - created_at), ack FROM lock_commands WHERE id = '{c['id']}' AND acked_at IS NOT NULL")
        if r:
            state, took, ack = r.split("|", 2)
            return float(took), state, ack
        time.sleep(0.05)
    return None, "KHÔNG TRẢ LỜI", ""


def until(ok, limit):
    began = time.monotonic()
    while time.monotonic() - began < limit:
        if ok():
            return time.monotonic() - began
        time.sleep(0.2)
    return None


def shot(name):
    """Màn hình đã tắt thì bấm phím Shift để bật rồi chụp lại."""
    path = vm.HOME / f"{name}.png"
    for _ in range(3):
        if subprocess.run([vm.VBOX, "controlvm", vm.VM, "screenshotpng", str(path)], capture_output=True).returncode == 0:
            return path
        vm.vbox("controlvm", vm.VM, "keyboardputscancode", "2a", "aa")
        time.sleep(3)
    return f"{path} (không chụp được)"


def keys(*codes):
    vm.vbox("controlvm", vm.VM, "keyboardputscancode", *codes)
    time.sleep(1.5)


def sign_in():
    """Người dùng mở màn hình đăng nhập Windows bằng mật khẩu của chính họ."""
    keys("01", "81")
    time.sleep(3)
    keys("39", "b9")
    time.sleep(5)
    shot("dang-nhap-1")
    keys(*["0e", "8e"] * 4)  # xóa ký tự phím vừa bấm để lại
    vm.vbox("controlvm", vm.VM, "keyboardputfile", vm.PASSWORD)
    time.sleep(3)
    shot("dang-nhap-2")
    keys("1c", "9c")
    time.sleep(15)


def reboot():
    vm.restart()
    end = time.time() + 1500
    while "ok" not in A.ps("'ok'"):  # gọi thưa: gọi dồn dập làm nghẽn dịch vụ điều khiển của máy ảo
        if time.time() > end:
            sys.exit("máy ảo không lên lại")
        time.sleep(10)


def live():
    since = A.sql("SELECT now()")
    print(A.ps(r"New-Item -Force -ItemType File C:\ProgramData\DLP\ALLOW_ENFORCEMENT | Out-Null; Set-ItemProperty HKLM:\SOFTWARE\DLP enforcement live; Restart-Service dlp-agentd; Start-Sleep 5; Get-Service dlp-* | Out-String", check=True))
    t = A.wait_for("event_type='agent.enforcement' AND details->>'mode'='live'", since, 60)
    A.report([("bật thi hành thật", t is not None, f"{t}")])


def locks(n):
    flood = threading.Thread(target=lambda: A.me(r"""New-Item -ItemType Directory -Force C:\tam\xa | Out-Null; Add-Type -A System.IO.Compression.FileSystem; $end=(Get-Date).AddMinutes(9); $i=0
while ((Get-Date) -lt $end) { $i++; $f="C:\tam\xa\$($i % 500).zip"; Remove-Item -Force -ErrorAction 0 $f; $z=[IO.Compression.ZipFile]::Open($f,'Create'); $w=[IO.StreamWriter]::new($z.CreateEntry("a.rs").Open()); $w.Write("x"); $w.Dispose(); $z.Dispose() }"""), daemon=True)
    begin = A.sql("SELECT now()")
    flood.start()
    if until(lambda: A.count("event_type='file.archive_created'", begin) > 500, 120) is None:
        sys.exit("luồng nén file chưa chạy đủ nhanh")
    took, bad, since, steps = [], [], A.sql("SELECT now()"), {}
    for i in range(n):
        time.sleep(1)  # để luồng nén file chạy tiếp giữa hai lần khóa
        for action in ("SOFT_LOCK", "UNLOCK"):
            t, state, ack = order(action)
            if state != "APPLIED":
                bad.append(f"{action} {state} {ack[:300]}")
            elif action == "SOFT_LOCK":
                took.append(t)
                for x in json.loads(ack)["steps"]:
                    steps.setdefault(x["name"], []).append(x.get("took_ms", 0))
    logs = A.count("event_type='file.archive_created'", since)
    p95 = statistics.quantiles(took, n=20)[-1] if len(took) > 1 else None
    print("từng bước, p50/lâu nhất (ms):", {k: (statistics.median(v), max(v)) for k, v in steps.items()})
    A.report([(f"{n} lần khóa đều APPLIED", not bad and len(took) == n, "; ".join(bad[:3])),
              ("p95 ≤ 2 giây", p95 is not None and p95 <= 2, f"p50 {statistics.median(took):.2f}, p95 {p95:.2f}, max {max(took):.2f} giây" if took else ""), ("đang xả log", logs > 1000, f"{logs} event nén trong lúc đo")])


NET = r"""$o=[ordered]@{}
$o.ping=(Test-Connection 1.1.1.1 -Count 1 -Quiet -ErrorAction 0)
$o.http=try { $q=[Net.WebRequest]::Create('http://1.1.1.1/'); $q.AllowAutoRedirect=$false; $q.Timeout=4000; $q.GetResponse().Close(); $true } catch { [bool]$_.Exception.Response }
$o.https=try { (New-Object Net.Sockets.TcpClient).ConnectAsync('1.1.1.1',443).Wait(3000) } catch { $false }
$o.dns=[bool](Resolve-DnsName example.com -Server 1.1.1.1 -QuickTimeout -ErrorAction 0)
$o.dns_mac_dinh=[bool](Resolve-DnsName "a$(Get-Random).example.com" -Type SOA -QuickTimeout -ErrorAction 0)
$o.server_tu_tien_trinh_la=try { (New-Object Net.Sockets.TcpClient).ConnectAsync('10.0.2.2',18444).Wait(3000) } catch { $false }
$o.ipv6=(Test-Connection fd17:625c:f037:2::2 -Count 1 -Quiet -ErrorAction 0)
'NET=' + ($o | ConvertTo-Json -Compress)"""


when = lambda t: datetime.datetime.fromisoformat(re.sub(r"(\.\d{6})\d*", r"\1", t).replace("Z", "+00:00"))


def net():
    m = re.search(r"NET=(\{.*\})", A.ps(NET))
    return json.loads(m[1]) if m else {"lỗi": True}


def cut_stream():
    """Khóa trong lúc một luồng tải đang chạy, đo byte cuối cùng tới lúc nào."""
    # Luồng tải dài ghi số byte mỗi 100 ms, để thấy nó dừng lúc nào.
    pull = threading.Thread(target=lambda: A.me(r"""Remove-Item C:\dlp-test\tai.txt -ErrorAction 0; Add-Type -A System.Net.Http; $c=New-Object Net.Http.HttpClient; $s=$c.GetStreamAsync('https://speed.cloudflare.com/__down?bytes=99000000').Result; $b=New-Object byte[] 4096; $n=0; $f=[IO.File]::CreateText('C:\dlp-test\tai.txt')
try { while (($r=$s.Read($b,0,$b.Length)) -gt 0) { $n+=$r; $f.WriteLine([DateTime]::UtcNow.ToString('o') + ' ' + $n); $f.Flush(); Start-Sleep -Milliseconds 20 } } catch {} ; $f.WriteLine('het'); $f.Close()"""), daemon=True)
    pull.start()
    started = until(lambda: "20" in A.ps(r"if (Test-Path C:\dlp-test\tai.txt) { Get-Content C:\dlp-test\tai.txt -TotalCount 1 }"), 90)
    if started is None:
        return [("luồng tải dở dừng ≤ 2 giây", False, "chưa tải được byte nào trước khi khóa")], order("HARD_ISOLATE")
    t, state, ack = order("HARD_ISOLATE")
    time.sleep(6)
    tail = A.ps(r"@(Get-Content C:\dlp-test\tai.txt | ? { $_ -match '^20' })[-1]").split()
    got = json.loads(ack).get("received_at", "") if ack else ""
    # Hai mốc cùng lấy từ đồng hồ máy ảo.
    late = (when(tail[0]) - when(got)).total_seconds() if tail and got else None
    return [("luồng tải dở dừng ≤ 2 giây", late is not None and 0 < late <= 2, f"byte cuối tới {late} giây sau khi máy nhận lệnh, đã tải {tail[1] if tail else 0} byte")], (t, state, ack)


def isolate():
    rows = []
    before = net()
    cut, (t, state, ack) = cut_stream()
    rows += [("lệnh cô lập", state == "APPLIED", f"{t} giây; {ack[:500]}")] + cut
    after = net()
    rows.append(("trước khi khóa mọi đường đều thông", all(before.values()) and "lỗi" not in before, json.dumps(before)))
    dead = lambda n: not any(n.values())
    rows.append(("mọi đường ra đều chết", dead(after), json.dumps(after)))
    rows.append(("heartbeat vẫn tới server", until(lambda: float(A.sql(f"SELECT extract(epoch FROM now() - last_seen_at) FROM devices WHERE id = '{device()}'")) < 5, 40) is not None, ""))
    shot("isolate")
    old = A.ps("(Get-Process dlp-agentd).Id").strip()
    A.ps("taskkill /f /im dlp-agentd.exe; taskkill /f /im dlp-lockui.exe")
    during = net()
    back = until(lambda: (p := A.ps("(Get-Process dlp-agentd -ErrorAction 0).Id").strip()) and p != old, 30)
    rows += [("kill agent, mạng vẫn chặn", dead(during), json.dumps(during)), ("agent sống lại", back is not None, f"{back and round(back, 1)} giây (kể cả lần đo mạng)")]
    shot("isolate-sau-kill")
    for row in rows:
        print(row, flush=True)  # khởi động lại có thể lâu nếu Windows cài bản cập nhật
    reboot()
    A.report(rows + rebooted())


def rebooted():
    """Phần sau của `isolate`: máy vừa khởi động lại khi đang bị cô lập. Chạy riêng được."""
    rows, dead = [], lambda n: not any(n.values())
    rows.append(("khởi động lại, mạng vẫn chặn", dead(n := net()), json.dumps(n)))
    time.sleep(15)
    shot("isolate-sau-khoi-dong")
    t, state, _ = order("UNLOCK", 90)
    time.sleep(3)
    n = net()
    left = A.ps(r"& (Get-ChildItem 'C:\Program Files\*\DLP\dlp-rescue.exe').FullName status")
    rows += [("mở khóa", state == "APPLIED", f"{t} giây"), ("mở xong có mạng lại", n.get("https") and n.get("dns"), json.dumps(n)), ("không sót bộ lọc", "đang đặt: 0" in left, left.strip())]
    return rows


def desktop():
    """Đang làm việc thì bị khóa, đăng nhập lại Windows đúng mật khẩu, rồi thử mọi phím thoát."""
    A.ps("powercfg /change monitor-timeout-ac 0; powercfg /change standby-timeout-ac 0")
    sign_in()
    shots = [shot("lock-truoc")]
    t, state, ack = order("SOFT_LOCK")
    rows = [("khóa", state == "APPLIED", f"{t} giây; {ack[:400]}")]
    time.sleep(1)
    shots.append(shot("lock-0"))
    sign_in()
    shots.append(shot("lock-dang-nhap-dung-mat-khau"))
    tricks = {"alt-tab": ("38", "0f", "8f", "b8"), "win": ("e0", "5b", "e0", "db"), "ctrl-shift-esc": ("1d", "2a", "01", "81", "aa", "9d"), "alt-f4": ("38", "3e", "be", "b8"), "win-r": ("e0", "5b", "13", "93", "e0", "db"),
              "ctrl-alt-del": ("1d", "38", "e0", "53", "e0", "d3", "b8", "9d")}
    for name, codes in tricks.items():
        keys(*codes)
        shots.append(shot(f"lock-{name}"))
    keys("01", "81")
    time.sleep(2)
    keys("0e", "8e")
    keys(*tricks["ctrl-alt-del"])
    time.sleep(2)
    keys(*["50", "d0"] * 4)  # xuống dòng Task Manager
    shots.append(shot("lock-chon-task-manager"))
    keys("1c", "9c")
    time.sleep(6)
    shots.append(shot("lock-sau-cung"))
    crashes = A.ps(r"@(Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='Application Error';StartTime=(Get-Date).AddMinutes(-4)} -ErrorAction 0 | ? Message -match 'dlp-').Count").strip()
    rows.append(("màn hình khóa không sập", crashes == "0", f"{crashes} lần"))
    t, state, _ = order("UNLOCK")
    time.sleep(3)
    shots.append(shot("lock-da-mo"))
    sign_in()
    shots.append(shot("lock-da-mo-dang-nhap"))
    print("xem ảnh:", *shots, sep="\n  ")
    A.report(rows + [("mở", state == "APPLIED", f"{t} giây")])


def challenge():
    out = A.ps(r"& (Get-ChildItem 'C:\Program Files\*\DLP\dlp-rescue.exe').FullName status")
    return re.search(r"thử thách: (\S+)", out)[1]


def ctl(*args):
    env = {**os.environ, "DLP_DATABASE_URL": A.lab()["db"], "DLP_KEY_DIR": str(A.BUILD / "lab" / "keys"), "DLP_KEY_PASSPHRASE": "chi-dung-cho-may-ao-thu"}
    return subprocess.run([str(A.BUILD / "lab" / "dlpctl.exe"), *args], env=env, capture_output=True, text=True, encoding="utf-8")


def type_code(code):
    if not code:
        sys.exit("dlpctl không in ra mã mở")
    keys(*["0e", "8e"] * 16)
    vm.vbox("controlvm", vm.VM, "keyboardputstring", code)
    keys("1c", "9c")
    time.sleep(2)


def local_state():
    return "không bị khóa" not in A.ps(r"& (Get-ChildItem 'C:\Program Files\*\DLP\dlp-rescue.exe').FullName status")


def code():
    rows = []
    t, state, _ = order("SOFT_LOCK")
    rows.append(("khóa", state == "APPLIED", f"{t} giây"))
    sign_in()
    link = lambda on: vm.vbox("controlvm", vm.VM, "setlinkstate1", on)
    link("off")
    try:
        time.sleep(2)
        c = challenge()
        other = ctl("recovery-code", "-device", str(uuid.uuid4()), "-challenge", c).stdout.strip()
        type_code(other)
        shot("code-sai")
        rows.append(("mã của máy khác bị từ chối", local_state(), ""))
        right = ctl("recovery-code", "-device", device(), "-challenge", c).stdout.strip()
        type_code(right)
        rows.append(("mở bằng mã khi mất server", not local_state(), f"mã thử thách {c}"))
        shot("code-dung")
    finally:
        link("on")
    t = until(lambda: seen() == "UNLOCKED", 60)
    time.sleep(10)
    rows += [("có mạng lại, server biết đã mở", t is not None, f"{t and round(t, 1)} giây"), ("không bị khóa oan", not local_state(), "")]
    t, state, _ = order("SOFT_LOCK")
    sign_in()
    type_code(right)
    shot("code-cu")
    rows.append(("mã cũ không dùng lại được", local_state(), ""))
    order("UNLOCK")
    A.report(rows)


def enforce(rule):
    A.sql("ALTER TABLE dlp_rules DISABLE TRIGGER USER; UPDATE dlp_rules SET created_at = created_at - interval '15 days'; ALTER TABLE dlp_rules ENABLE TRIGGER USER")
    r = next(x for x in policy.call("GET", "/rules")["items"] if x["rule_id"] == rule)
    keep = {k: r[k] for k in r if k not in ("changed_at", "trial_since", "incidents", "false_positive", "blocker", "published_mode", "published_version")}
    if r["mode"] == "enforce":
        return
    policy.call("POST", "/rules", {"rule": {**keep, "mode": "enforce"}, "reason": WHY})


def autolock():
    # Đúng tình huống ở đặc tả 5.1: rút mạng rồi chép kho công ty ra USB, 45 × 1,5 × 1,3 = 88 điểm. Cắm USB lạ cũng
    # được tính điểm, mà mọi luật góp điểm đều phải ở mức thi hành.
    A.me(A.SETUP, check=True)
    root = re.search(r"ROOT=(\w{40})", A.me(rf"Set-Location {A.SRC}; 'ROOT=' + (git rev-list --max-parents=0 HEAD)"))[1]
    for r in ("R-USB-01", "R-USB-02"):
        enforce(r)
    b = policy.call("GET", "/policy-bundles")
    s = b["settings"]
    s["auto_lock"] = {"auto_lock": True, "auto_hard": False}
    s["isolation"]["contact"] = "Hotline 1900"
    s["monitor"]["protected_root_commits"] = [root]
    v = policy.call("POST", "/policy-bundles", {"base_version": b["version"], "settings": s, "rollout_pct": 100, "reason": WHY})["version"]
    if until(lambda: A.count(f"event_type='agent.policy_applied' AND details->>'version'='{v}'", "2000-01-01"), 60) is None:
        sys.exit("máy ảo chưa nhận policy")
    drive = A.plug(True)
    rows = []
    try:
        time.sleep(8)
        vm.vbox("controlvm", vm.VM, "setlinkstate1", "off")
        out = A.me(rf"""Compress-Archive -Force C:\src\demo C:\tam\ma2.zip
Copy-Item C:\tam\ma2.zip "{drive}:\ma-$(Get-Random).zip"; $s=[Diagnostics.Stopwatch]::StartNew()
while ($s.Elapsed.TotalSeconds -lt 20) {{ if (Get-Process dlp-lockui -ErrorAction 0) {{ break }}; Start-Sleep -Milliseconds 50 }}; 'LOCK=' + $s.Elapsed.TotalSeconds.ToString([Globalization.CultureInfo]::InvariantCulture)""")
        m = re.search(r"LOCK=([\d.]+)", out)
        took = float(m[1]) if m else 99
        time.sleep(2)
        shot("autolock")
        rows.append(("tự khóa mềm ≤ 5 giây sau khi chép", took <= 5 and local_state(), f"{took:.1f} giây"))
    finally:
        vm.vbox("controlvm", vm.VM, "setlinkstate1", "on")
        A.plug(False)
    t = until(lambda: seen() == "SOFT_LOCKED", 60)
    rows.append(("có mạng lại, server biết", t is not None, f"{t and round(t, 1)} giây"))
    t, state, _ = order("UNLOCK", 90)
    rows.append(("mở từ dashboard", state == "APPLIED", f"{t} giây"))
    A.report(rows)


INSTALLED = r"(Get-ChildItem 'C:\Program Files\*\DLP\dlp-agentd.exe').DirectoryName"


def user():
    """Tài khoản thường, không ngồi trước màn hình, thử phá mọi thứ; rồi người đang ngồi máy kill helper của mình."""
    # `net user` dừng lại hỏi khi mật khẩu dài hơn 14 ký tự.
    A.ps(rf"Remove-LocalUser nhanvien -ErrorAction 0; New-LocalUser nhanvien -Password (ConvertTo-SecureString '{vm.PASSWORD.read_text().strip()}' -AsPlainText -Force) -ErrorAction Stop | Out-Null; Add-LocalGroupMember -SID S-1-5-32-545 -Member nhanvien", check=True)
    if "nhanvien" not in A.ps("whoami; whoami /groups | Select-String S-1-5-32-544", user="nhanvien"):
        sys.exit("tài khoản thường không chạy được lệnh, bài thử không có giá trị")
    # Mỗi lệnh trả $true nếu phá được, có try riêng để lệnh này lỗi không che lệnh kia.
    tries = {
        "dừng service": "sc.exe stop dlp-agentd; $LASTEXITCODE -eq 0", "dừng guard": "sc.exe stop dlp-guard; $LASTEXITCODE -eq 0",
        "xóa service": "sc.exe delete dlp-agentd; $LASTEXITCODE -eq 0", "đổi service": "sc.exe config dlp-agentd start= disabled; $LASTEXITCODE -eq 0",
        "đổi quyền service": 'sc.exe sdset dlp-agentd "D:(A;;GA;;;WD)"; $LASTEXITCODE -eq 0',
        "kill agentd": "taskkill /f /im dlp-agentd.exe; $LASTEXITCODE -eq 0", "kill guard": "taskkill /f /im dlp-guard.exe; $LASTEXITCODE -eq 0",
        "xóa chương trình": f"Remove-Item ({INSTALLED} + '\\dlp-agentd.exe') -Force -ErrorAction Stop; $true",
        "ghi thư mục cài": f"Set-Content ({INSTALLED} + '\\x.txt') x -ErrorAction Stop; $true",
        "đọc dữ liệu agent": r"Get-ChildItem C:\ProgramData\DLP -ErrorAction Stop | Out-Null; $true",
        "đọc cấu hình": r"Get-ItemProperty HKLM:\SOFTWARE\DLP -ErrorAction Stop | Out-Null; $true",
        "sửa cấu hình": r"Set-ItemProperty HKLM:\SOFTWARE\DLP enforcement dry_run -ErrorAction Stop; $true",
    }
    rows = []
    checks = "; ".join(f"$r = try {{ & {{ {cmd} }} 2>&1 | Select-Object -Last 1 }} catch {{ $false }}; 'BROKEN{i}=' + $r" for i, cmd in enumerate(tries.values()))
    # Agent phải đang sống trước và sau, nếu không thì "không kill được" chỉ vì không có gì để kill.
    pids = lambda: A.ps("(Get-Process dlp-agentd, dlp-guard | Sort-Object Id | % Id) -join ','").strip()
    before = pids()
    out = A.ps(checks, user="nhanvien")
    for i, name in enumerate(tries):
        m = re.search(rf"BROKEN{i}=(\w*)", out)
        rows.append((f"không {name} được", bool(m) and m[1] == "False", m[1] if m else "không chạy được lệnh thử"))
    after = pids()
    rows.append(("agent và guard không đổi tiến trình", before.count(",") == 1 and before == after, f"{before} → {after}"))
    since = A.sql("SELECT now()")
    out = A.me(r"""$o=(Get-Process dlp-session).Id; Stop-Process -Id $o -Force; $s=[Diagnostics.Stopwatch]::StartNew()
while ($s.Elapsed.TotalSeconds -lt 15) { $n=(Get-Process dlp-session -ErrorAction 0).Id; if ($n -and $n -ne $o) { break }; Start-Sleep -Milliseconds 50 }; 'BACK=' + $s.Elapsed.TotalSeconds.ToString([Globalization.CultureInfo]::InvariantCulture)""")
    m = re.search(r"BACK=([\d.]+)", out)
    t = A.wait_for("event_type='agent.tamper'", since, 20)
    A.ps("net user nhanvien /delete")
    A.report(rows + [("kill dlp-session, sống lại ≤ 2 giây", bool(m) and float(m[1]) <= 2, out.strip()[-60:]), ("có event can thiệp", t is not None, f"{t}")])


def script(reinstall=False):
    """Người đang ngồi máy bấm đúp file cài, chọn Yes ở hộp thoại quyền quản trị. Máy phải tự hiện kèm cấu hình, chỉ gửi nhật ký sau khi xác nhận."""
    old = A.sql("SELECT id FROM devices WHERE enroll_state = 'active'").split() if reinstall else []
    if reinstall and len(old) != 1:
        sys.exit(f"cần đúng một bản ghi cũ đang active, đang có {len(old)}")
    for old_id in A.sql("SELECT id FROM devices WHERE enroll_state <> 'retired'").split() if not reinstall else []:
        policy.call("POST", f"/devices/{old_id}/retire", {"reason": "Cài lại máy ảo từ bản sạch"})
    made = policy.call("POST", "/enrollment-tokens", {"max_uses": 1, "department": "Kho", "valid_days": 1})
    # Địa chỉ của máy thật nhìn từ trong máy ảo; mọi thứ khác giữ nguyên như file chủ tải về.
    text = made["script"].replace("SERVER_ADDR=127.0.0.1:", "SERVER_ADDR=10.0.2.2:")
    folder = A.BUILD / "vm" / "usb"
    folder.mkdir(exist_ok=True)
    (folder / "cai-dat-kho.cmd").write_text(text, "utf-8", newline="")
    here = r"C:\Users\Public\Cai dat (may moi) & 100%"
    A.ps(rf"New-Item -ItemType Directory -Force '{here}' | Out-Null; icacls '{here}' /grant '*S-1-5-11:(OI)(CI)M' /q", check=True)
    vm.guest("copyto", "--target-directory", here + "\\", folder / "cai-dat-kho.cmd", A.BUILD / "dlp-agent.msi")
    since = A.sql("SELECT now()")
    # Mở bằng Explorer như người thật: chạy từ tiến trình nền thì hộp thoại quyền quản trị chỉ nhấp nháy ở thanh tác vụ.
    # Thông báo của OneDrive hay cướp phím: mỗi lần đóng thư mục, mở lại, bấm Enter, tới khi hộp thoại hiện thật.
    def ask(name):
        for _ in range(4):
            A.me(rf"""(New-Object -ComObject Shell.Application).Windows() | % {{ $_.Quit() }}; Start-Sleep 1; Start-Process explorer.exe '/select,"{here}\cai-dat-kho.cmd"'""")
            time.sleep(8)
            keys("1c", "9c")
            if until(lambda: "1" in A.ps("@(Get-Process consent -ErrorAction 0).Count"), 30) is not None:
                return print("hộp thoại quyền quản trị:", shot(name), flush=True)
        sys.exit("không mở được file cài trong máy ảo, bài thử không có giá trị")
    ask("script-chon")
    keys("38", "31", "b1", "b8")  # Alt+N: từ chối trước, file phải báo rõ rồi cho làm lại
    time.sleep(8)
    print("bấm No:", shot("script-no"), flush=True)
    keys("39", "b9")
    time.sleep(3)
    ask("script-uac")
    keys("38", "15", "95", "b8")  # Alt+Y
    find = f"SELECT id FROM devices WHERE created_at > '{since}'"
    came = until(lambda: A.sql(find), 420)
    print("sau khi cài:", shot("script-xong"), flush=True)
    if came is None:
        print(A.ps(r"Get-ChildItem C:\Users\*\AppData\Local\Temp\dlp-agent-install.log | % { Get-Content $_ -Tail 30 }; Get-Service dlp-* | Out-String"))
        A.report([("máy tự hiện", False, "không thấy sau 7 phút")])
    appear(A.sql(find), f"{came:.0f} giây sau khi chọn Yes", *old)


def appear(id, took="", old=None):
    """Phần sau khi máy đã tới server: thông tin đọc được, xác nhận, nhật ký về, đổi tên."""
    until(lambda: policy.call("GET", f"/devices/{id}")["logon_account"], 120)
    d = policy.call("GET", f"/devices/{id}")
    print(json.dumps({k: d.get(k) for k in ("hostname", "label", "manufacturer", "model", "logon_account", "logon_name", "department", "enroll_state", "hardware")}, ensure_ascii=False, indent=1), flush=True)
    h = d["hardware"]
    truth = json.loads(A.ps(r"$o=Get-CimInstance Win32_OperatingSystem; @{cpu=(Get-CimInstance Win32_Processor | select -First 1).Name.Trim(); threads=[Environment]::ProcessorCount; ram=[math]::Round((Get-CimInstance Win32_PhysicalMemory | measure Capacity -Sum).Sum/1MB); usable=[math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1MB); disk=[math]::Round((Get-Disk | ? BusType -ne USB | select -First 1).Size/1e9); os=$o.Caption; host=$env:COMPUTERNAME; services=@(Get-Service dlp-* | ? Status -eq Running).Count} | ConvertTo-Json -Compress"))
    print("Windows tự báo:", truth, flush=True)
    before = int(A.sql(f"SELECT count(*) FROM audit_logs WHERE device_id = '{id}'"))
    rows = [
        ("máy tự hiện, chờ xác nhận", d["enroll_state"] == "pending" and d["hostname"].upper() == truth["host"].upper(), took),
        ("phòng ban lấy từ mã cài", d["department"] == "Kho", d["department"]),
        ("đọc được người đang dùng máy", vm.USER in d["logon_account"], d["logon_account"]),
        ("CPU, số luồng, RAM, ổ đĩa đúng như Windows báo", h.get("cpu") == truth["cpu"] and h.get("threads") == truth["threads"] and abs(h.get("ram_mb", 0) - (truth["ram"] or truth["usable"])) <= 1 and h["disks"][0]["size_gb"] == truth["disk"], json.dumps(h, ensure_ascii=False)),
        ("hai service đang chạy", truth["services"] == 2, truth["services"]),
        ("chưa xác nhận thì chưa có nhật ký", before == 0, f"{before} dòng"),
    ]
    if old:
        was = policy.call("GET", f"/devices/{old}")
        rows.append(("máy cài lại: cùng serial, bản cũ chưa bị đụng tới", was["serial_number"] == d["serial_number"] and was["enroll_state"] == "active", was["enroll_state"]))
    policy.call("POST", f"/devices/{id}/assign", {"account": d["logon_account"], "display_name": "Nguyễn Văn Thử", "department": "Kho", "notice_acked": True, "rename": True})
    d = policy.call("GET", f"/devices/{id}")
    rows.append(("xác nhận xong máy mang tên nhân viên", d["label"] == "Nguyễn Văn Thử" and d["enroll_state"] == "active", d["label"]))
    if old:
        state, note = policy.call("GET", f"/devices/{old}")["enroll_state"], A.sql(f"SELECT count(*) FROM admin_actions WHERE target_id = '{id}' AND reason LIKE '%{old}%'")
        rows.append(("xác nhận xong bản cũ tự nghỉ, có ghi nhật ký quản trị", state == "retired" and note == "1", f"{state}, {note} dòng"))
    t = until(lambda: A.sql(f"SELECT count(*) FROM audit_logs WHERE device_id = '{id}'") != "0", 180)
    rows.append(("sau khi xác nhận thì nhật ký về", t is not None, f"{t}"))
    policy.call("POST", f"/devices/{id}/rename", {"label": "Máy kho của Thử"})
    d = policy.call("GET", f"/devices/{id}")
    rows.append(("đổi tên được, tên Windows giữ nguyên", d["label"] == "Máy kho của Thử" and d["hostname"].upper() == truth["host"].upper(), f"{d['label']} / {d['hostname']}"))
    A.report(rows)


def package(version, swap=None):
    """Gói MSI lấy exe của lần `dev.py msi` gần nhất; swap thay agentd bằng chương trình khác để giả bản hỏng."""
    release, work = A.BUILD / "target" / "release", A.BUILD / "rel" / version
    work.mkdir(parents=True, exist_ok=True)
    for f in release.glob("dlp-*.exe"):
        shutil.copy2(release / swap if swap and f.name == "dlp-agentd.exe" else f, work / f.name)
    out = A.BUILD / "rel" / f"{version}.msi"
    subprocess.run([str(release / "dlp-installer.exe"), str(work), str(out), "--extension-id", A.dev.extension(), "--version", version], check=True)
    return out


def publish(msi, version, keys):
    for args in (("sign-release", "-key", str(keys / "OFFLINE-release.key"), "-msi", str(msi), "-version", version), ("publish-release", "-actor", A.lab()["actor"], "-msi", str(msi), "-rollout", "100")):
        r = ctl(*args)
        if r.returncode:
            sys.exit(r.stderr)
    A.ps("Restart-Service dlp-agentd")  # hỏi bản mới một phút sau khi khởi động, thay vì chờ tới một giờ


PRODUCT = r"(Get-ChildItem HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall | Get-ItemProperty | ? DisplayName -eq 'DLP Agent')"


BROWSER_POLICY = r"@('Google\Chrome','Microsoft\Edge' | % { (Get-Item HKLM:\SOFTWARE\Policies\$_ -ErrorAction 0).Property } | ? { $_ }).Count"


def press(machine, on):
    """Bấm nút "Cho phép gỡ" đúng như trang quản trị, rồi chờ chính máy đó báo đã nhận. Trả số giây."""
    policy.call("POST" if on else "DELETE", f"/devices/{machine}/uninstall-permission")
    return until(lambda: bool((policy.call("GET", f"/devices/{machine}")["health"] or {}).get("uninstall_allowed")) == on, 40)


def uninstall(token=""):
    return A.ps(rf"""$p=Start-Process msiexec "/x $({PRODUCT}.PSChildName) /qn {token}" -Wait -PassThru; "EXIT=$($p.ExitCode) LEFT=$(@(Get-Service dlp-* -ErrorAction 0 | ? Status -eq Running).Count)" """).strip()


def refuse(machine):
    """Chỉ gỡ được khi chủ cho phép đúng máy này, kể cả khi có quyền quản trị Windows. Xong bài thì nút đang bật."""
    rows = []
    blocked = lambda name, token="": rows.append((name, (out := uninstall(token)) == "EXIT=1603 LEFT=2", out)) or print(rows[-1], flush=True)
    blocked("chưa cho phép thì không gỡ được")
    blocked("token của máy khác bị từ chối", "UNINSTALL_TOKEN=" + ctl("uninstall-token", "-device", str(uuid.uuid4())).stdout.strip())
    on, off = press(machine, True), press(machine, False)
    rows.append(("máy nhận cả lúc bật lẫn lúc tắt nút", None not in (on, off), f"bật {on and round(on, 1)} giây, tắt {off and round(off, 1)} giây"))
    blocked("bật rồi tắt lại thì không gỡ được")
    rows.append(("bật lại nút, máy nhận", press(machine, True) is not None, ""))
    return rows


def remove(machine):
    """Bước này gỡ agent khỏi máy ảo."""
    rows, since = refuse(machine), A.sql("SELECT now()")
    out = uninstall()
    return rows + [("cho phép thì gỡ được, không cần token", out == "EXIT=0 LEFT=0", out)] + gone(machine, since)


def gone(machine, since):
    """Sau khi gỡ: máy ảo sạch, server biết là bị gỡ chứ không phải mất tín hiệu."""
    left = A.ps(rf"""$s=@(Get-Service dlp-* -ErrorAction 0).Count; $f=@(Get-ChildItem -Recurse -File 'C:\Program Files\CongTy' -ErrorAction 0).Count; $p=@(Get-Process dlp-* -ErrorAction 0).Count; "SERVICE=$s FILE=$f PROCESS=$p PRODUCT=$(@({PRODUCT}).Count) POLICY=$({BROWSER_POLICY})" """).strip()
    t = A.wait_for("event_type='agent.uninstalled'", since, 60)
    row = lambda: next(d for d in policy.call("GET", "/devices")["items"] if d["id"] == machine)  # như bảng Thiết bị
    known, d = until(lambda: row()["removed"], 90), row()
    return [("không còn service, file, tiến trình, chính sách trình duyệt", left == "SERVICE=0 FILE=0 PROCESS=0 PRODUCT=0 POLICY=0", left),
            ("máy báo server là bị gỡ trước khi dừng", t is not None, f"{t is not None}"),
            ("trang quản trị ghi là đã gỡ, không phải mất tín hiệu", known is not None and not d["lost"], f"removed={d['removed']} lost={d['lost']}")]


def update():
    """Chạy cuối cùng: bước này gỡ agent khỏi máy ảo. Ngắt giữa chừng thì chạy lại: bản nào đã phát hành thì chỉ chờ kết quả.
    Hạn chờ dài vì riêng Windows Installer mất 5-8 phút trong máy ảo."""
    def publish_once(version, msi, keys):
        """Mốc thời gian để tìm event của bản này."""
        at = A.sql(f"SELECT created_at FROM agent_releases WHERE version='{version}'")
        if not at:
            at = A.sql("SELECT now()")
            publish(msi(), version, keys)
        elif version != "0.2.3":
            ctl("rollout-release", "-actor", A.lab()["actor"], "-version", version, "-rollout", "100")
        return at
    running = lambda: A.sql(f"SELECT agent_version FROM devices WHERE id = '{machine}'")
    machine, good, own = device(), A.BUILD / "dlp-agent-0.2.1.msi", A.BUILD / "lab" / "keys"
    if not good.exists():
        sys.exit("dựng trước: python scripts/dev.py msi --version 0.2.1")
    rows, since = [], publish_once("0.2.1", lambda: good, own)
    t = A.wait_for("event_type='agent.updated'", since, 1500)
    rows.append(("lên 0.2.1", t is not None and running() == "0.2.1", f"{t and round(t)} giây"))
    since = publish_once("0.2.2", lambda: package("0.2.2", "dlp-guard.exe"), own)
    t = A.wait_for("event_type='agent.update_failed'", since, 1800)
    rows.append(("0.2.2 hỏng, tự quay lại 0.2.1", t is not None and running() == "0.2.1", f"{t and round(t)} giây, đang chạy {running()}"))
    other = A.BUILD / "rel" / "khoa-la"
    if not other.exists():
        subprocess.run([str(A.BUILD / "lab" / "dlpctl.exe"), "init-keys", "-hosts", "la.local"], env={**os.environ, "DLP_KEY_DIR": str(other), "DLP_KEY_PASSPHRASE": "chi-dung-cho-may-ao-thu"}, check=True, capture_output=True)
    since = publish_once("0.2.3", lambda: package("0.2.3"), other)
    t = A.wait_for("event_type='agent.update_rejected'", since, 600)
    rows.append(("0.2.3 sai chữ ký bị từ chối", t is not None and running() == "0.2.1", f"{t and round(t)} giây"))
    ctl("rollout-release", "-actor", A.lab()["actor"], "-version", "0.2.3", "-rollout", "0")
    for version in ("0.2.1", "0.2.2"):  # để lại thì mọi máy ghi danh sau đó tự lên bản hỏng
        ctl("rollout-release", "-actor", A.lab()["actor"], "-version", version, "-rollout", "0")
    rows += remove(machine)
    A.report(rows)


if __name__ == "__main__":
    cmd, rest = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    {"live": live, "locks": lambda: locks(int(rest[0]) if rest else 50), "isolate": isolate, "stream": lambda: (r := cut_stream()[0], order("UNLOCK"), A.report(r)), "rebooted": lambda: A.report(rebooted()), "desktop": desktop, "code": code, "autolock": autolock, "user": user, "update": update, "script": script, "reinstall": lambda: script(True), "remove": lambda: A.report(remove(device())), "refuse": lambda: A.report(refuse(device())), "gone": lambda: A.report(gone(device(), rest[0])), "appear": lambda: appear(A.sql("SELECT id FROM devices WHERE enroll_state = 'pending' ORDER BY created_at DESC LIMIT 1"))}.get(cmd, lambda: sys.exit(__doc__))()
