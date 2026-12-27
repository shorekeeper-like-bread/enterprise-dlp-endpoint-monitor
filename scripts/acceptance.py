"""Nghiệm thu SPEC 7.2 trên máy ảo `dlp-win11b` (scripts/vm.py), với `dev.py lab` đang chạy ở cửa sổ khác.

  python scripts/acceptance.py install            cài MSI vào máy ảo
  python scripts/acceptance.py run [tên bước...]  chạy các bước, mặc định là tất cả
  python scripts/acceptance.py offline [phút]     rút mạng, tạo 5.000 event, cắm lại, đếm
  python scripts/acceptance.py resources          đo CPU và RAM của agent trong 60 giây
  python scripts/acceptance.py live               đo độ trễ đổi cửa sổ tới dashboard
  python scripts/acceptance.py safemode           sửa hệ thống trong Safe Mode rồi khởi động lại
  python scripts/acceptance.py slowdown           `npm ci`, `cargo build` chậm thêm bao nhiêu
  python scripts/acceptance.py swap               thay exe trong máy ảo bằng bản vừa `dev.py msi`

Máy ảo cần có git và Chrome (`vm.py tools`).
"""
import json, os, pathlib, re, socket, statistics, subprocess, sys, threading, time

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import dev, vm

BUILD = pathlib.Path(os.environ.get("DLP_BUILD", "D:/dlp-build"))
NODE = pathlib.Path(os.environ.get("NODE_BIN", r"E:\DevTools\NodeJS\node.exe"))
MARK = "Lo7T1nM4t"  # mọi bí mật giả mang cụm này để dò


def lab():
    return json.loads((BUILD / "lab" / "lab.json").read_text())


def sql(q):
    r = subprocess.run([dev.pg("psql"), lab()["db"], "-v", "ON_ERROR_STOP=1", "-Atqc", q], capture_output=True, text=True, encoding="utf-8")
    if r.returncode:
        sys.exit(r.stderr)
    return r.stdout.strip()


def ps(script, check=False, user="Administrator"):
    """Chạy PowerShell trong máy ảo. Lệnh thử được phép lỗi, ví dụ push không có quyền."""
    r = vm.powershell(script, user, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and r.returncode:
        sys.exit(f"máy ảo báo lỗi:\n{r.stdout}\n{r.stderr}")
    return r.stdout


def me(script, check=False):
    """Như trên, dưới tài khoản đang ngồi trước màn hình."""
    return ps(script, check, vm.USER)


SRC = r"C:\src\demo"
SETUP = rf"""
New-Item -ItemType Directory -Force {SRC}, C:\tam | Out-Null; Set-Location {SRC}
1..20 | % {{ "fn f$_() {{}}" | Set-Content "f$_.rs" }}
git init -q; git config user.email a@b.c; git config user.name a; git add .; git commit -q --allow-empty -m a
"""
git = lambda args: rf"$env:GIT_TERMINAL_PROMPT=0; $env:GCM_INTERACTIVE='never'; $env:GIT_SSH_COMMAND='ssh -o BatchMode=yes -o StrictHostKeyChecking=no'; Set-Location {SRC}; git {args}"
# (tên, lệnh trong máy ảo hoặc việc làm tay, điều kiện SQL, hạn giây)
STEPS = [
    ("push HTTPS", git("push https://github.com/ai-do/kho.git HEAD:main"), "event_type='git.push' AND details->>'destination_host'='github.com' AND details->>'destination_allowed'='false'", 10),
    ("push SSH", git("push git@gitlab.com:ai-do/kho.git HEAD:main"), "event_type='git.push' AND details->>'destination_host'='gitlab.com' AND details->>'destination_allowed'='false'", 10),
    ("push nội bộ", git("push https://git.congty.vn/doi/kho.git HEAD:main"), "event_type='git.push' AND details->>'destination_allowed'='true'", 10),
    ("nén", rf"Compress-Archive -Force {SRC} C:\tam\ma.zip", "event_type='file.archive_created' AND details->>'path' ILIKE '%ma.zip'", 10),
    ("đổi đuôi", r"Remove-Item -Force -ErrorAction 0 C:\tam\anh.jpg; Rename-Item C:\tam\ma.zip anh.jpg", "event_type='file.archive_renamed' AND details->>'extension_mismatch'='true'", 10),
    ("scp", rf"scp -o BatchMode=yes -o StrictHostKeyChecking=no {SRC}\f1.rs ai@github.com:/tmp/", "event_type='network.file_transfer'", 10),
    ("tạo service", r"sc.exe create dlpthu binPath= C:\Windows\System32\svchost.exe start= demand", "event_type='system.service_changed' AND details->>'object' ILIKE '%dlpthu%' AND details->>'new_value' IS NOT NULL", 90),
    ("xóa service", r"sc.exe delete dlpthu", "event_type='system.service_changed' AND details->>'object' ILIKE '%dlpthu%' AND details->>'old_value' IS NOT NULL", 90),
    ("tạo task", r"schtasks /create /f /tn dlpthu /sc daily /tr notepad.exe", "event_type='system.task_changed' AND details->>'object' ILIKE '%dlpthu%'", 90),
    ("thêm admin", r"net user dlpthu Tam-12345-x /add; net localgroup Administrators dlpthu /add", "event_type='system.account_changed' AND details::text ILIKE '%dlpthu%'", 90),
    ("cài phần mềm", r"$k='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\dlpthu'; New-Item -Force $k | Out-Null; Set-ItemProperty $k DisplayName 'Phan mem thu'; Set-ItemProperty $k DisplayVersion 1.0", "event_type='system.software_changed' AND details::text ILIKE '%thu%' AND details->>'new_value' IS NOT NULL", 90),
    ("gỡ phần mềm", r"Remove-Item -Recurse 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\dlpthu'", "event_type='system.software_changed' AND details::text ILIKE '%thu%' AND details->>'old_value' IS NOT NULL", 90),
    ("đổi cấu hình Defender", r"Set-MpPreference -CloudBlockLevel High", "event_type='system.defender_config_changed'", 90),
    ("đổi DNS", r"Get-NetAdapter | ? Status -eq Up | Set-DnsClientServerAddress -ServerAddresses 1.1.1.1", "event_type='system.network_changed' AND details->>'new_value' LIKE '%1.1.1.1%'", 90),
    ("đổi giờ", r"Set-Date (Get-Date).AddHours(1); Start-Sleep 3; Set-Date (Get-Date).AddHours(-1)", "event_type='system.time_changed'", 90),
    ("xóa event log", r"wevtutil cl Application", "event_type='system.event_log_cleared'", 90),
]
CLEANUP = r"""schtasks /delete /f /tn dlpthu; net user dlpthu /delete; Set-MpPreference -CloudBlockLevel Default
Get-NetAdapter | ? Status -eq Up | Set-DnsClientServerAddress -ResetServerAddresses"""


def count(where, since):
    return int(sql(f"SELECT count(*) FROM audit_logs WHERE received_at > '{since}' AND {where}"))


def wait_for(where, since, limit):
    began = time.monotonic()
    while (waited := time.monotonic() - began) <= limit:
        if count(where, since):
            return waited
        time.sleep(0.3)
    return None


def report(rows):
    for name, ok, note in rows:
        print(f"{'ĐẠT  ' if ok else 'TRƯỢT'} {name}: {note}")
    sys.exit(0 if all(ok for _, ok, _ in rows) else 1)


DONE = "; $c=New-Object Net.Sockets.TcpClient('10.0.2.2',18556); $c.Close()"


class Bell:
    """Máy ảo gõ vào đây đúng lúc thao tác xong. Đồng hồ máy ảo lệch vài giây và PowerShell thoát chậm nên không dùng giờ của nó."""

    def __init__(self):
        self.server, self.at = socket.create_server(("127.0.0.1", 18556)), None
        threading.Thread(target=self.listen, daemon=True).start()

    def listen(self):
        while True:
            self.server.accept()[0].close()
            self.at = time.time()


def run(only):
    me(SETUP, check=True)
    bell = Bell()
    rows = []
    for name, action, where, limit in STEPS:
        if only and name not in only:
            continue
        since = sql("SELECT now()")
        bell.at = None
        (ps if "'system." in where else me)(action + DONE)
        found = wait_for(where, since, limit) is not None and bell.at
        t = float(sql(f"SELECT extract(epoch FROM min(received_at)) FROM audit_logs WHERE received_at > '{since}' AND {where}")) - bell.at if found else None
        rows.append((name, t is not None and t <= limit, f"{t:.1f} giây sau khi lệnh xong" if t is not None else f"không có event sau {limit} giây"))
        print(rows[-1], flush=True)
    if not only or "USB" in only:
        rows.append(usb())
    if not only or "web" in only:
        rows += web()
    if not only or "fetch GitHub" in only:
        since = sql("SELECT now()")
        me(git("ls-remote https://github.com/git/git HEAD; git fetch --depth 1 https://github.com/octocat/Hello-World"))
        time.sleep(12)
        n = count("event_type IN ('git.push','git.remote_changed')", since)
        rows.append(("fetch GitHub không báo", n == 0, f"{n} event"))
    if not only or "bí mật giả" in only:
        rows.append(secrets())
    ps(CLEANUP)
    report(rows)


def plug(on):
    """Cắm hoặc rút ổ USB ảo; trả ký tự ổ đĩa, định dạng ổ ở lần đầu."""
    disk = vm.HOME / vm.VM / "usb2.vdi"
    if not disk.exists():
        vm.vbox("createmedium", "disk", "--filename", disk, "--size", 1024)
    vm.vbox("storageattach", vm.VM, "--storagectl", "usb", "--port", 1, "--device", 0, "--type", "hdd", "--medium", disk if on else "none")
    if on:
        return re.search(r"DRIVE=(\w)", ps(r"""$end=(Get-Date).AddSeconds(40); do { Start-Sleep -Milliseconds 300; $d=Get-Disk | ? BusType -eq USB } until ($d -or (Get-Date) -gt $end)
if ($d.PartitionStyle -eq 'RAW') { $d | Initialize-Disk -PartitionStyle MBR -PassThru | New-Partition -UseMaximumSize -AssignDriveLetter | Format-Volume -FileSystem NTFS -Force | Out-Null }
do { Start-Sleep -Milliseconds 300; $l=($d | Get-Partition | ? DriveLetter).DriveLetter } until ($l -or (Get-Date) -gt $end); "DRIVE=$l" """, check=True))[1]


def usb():
    since = sql("SELECT now()")
    drive = plug(True)
    try:
        wait_for("event_type='usb.connected'", since, 10)
        me(rf'Copy-Item C:\tam\anh.jpg "{drive}:\anh-$(Get-Random).jpg"', check=True)
        t = wait_for("event_type='usb.file_written' AND details->>'file_name' LIKE 'anh-%' AND details->>'matched_archive_seq' IS NOT NULL", since, 10)
        plugged = count("event_type='usb.connected'", since)
    finally:
        plug(False)
    return ("ghi USB, nối được về lần nén", t is not None and plugged > 0, f"{t and round(t, 1)} giây, {plugged} lần cắm")


def web():
    """20 trang thật bằng Edge và Chrome có extension, rồi một lượt bằng Edge không có extension."""
    # Khởi động lại để agent chốt các dòng đang gom và quên rằng Edge từng có extension.
    ps("Restart-Service dlp-agentd; Start-Sleep 20", check=True)
    rows, since = [], sql("SELECT now()")
    me(r"""$p=Start-Process 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe' '--headless=new',"--user-data-dir=C:\dlp-test\p$(Get-Random)",'--no-first-run','https://www.iana.org/' -PassThru; Start-Sleep 25; taskkill /f /t /pid $p.Id""")
    vm.send(r"C:\dlp-test", NODE, dev.ROOT / "browser-extension" / "test" / "real-browser.mjs")
    vm.send(r"C:\dlp-test\ext", *(BUILD / "extension").iterdir())
    for b in ("edge", "chrome"):
        began = sql("SELECT now()")
        out = me(rf"C:\dlp-test\node.exe C:\dlp-test\real-browser.mjs --agent C:\dlp-test\ext {b} {SRC}\f1.rs 2>&1 | Out-String")
        t = wait_for(f"event_type='web.upload' AND details->>'browser'='{b}' AND details->>'source_file_count'='1'", began, 10)
        rows.append((f"upload {b}", t is not None, f"{t and round(t, 1)} giây; {out.strip()[:300]}"))
        for name, how, n in (("hộp chọn file kiểu mới", "picker", 1), ("hộp chọn thư mục", "folder_picker", 1), ("kéo thả thư mục", "drop", 2), ("kéo thả 500 file tên dài", "drop", 500)):
            t = wait_for(f"event_type='web.upload' AND details->>'browser'='{b}' AND details->>'method'='{how}' AND details->>'file_count'='{n}' AND details->>'source_file_count'='{n}'", began, 10)
            rows.append((f"{name}, {b}", t is not None, "có event" if t is not None else "không có event"))
    print("chờ agent chốt nhật ký web (tối đa 6 phút)", flush=True)
    for b in ("edge", "chrome"):
        wait_for(f"stream='WEB' AND details->>'browser'='{b}' AND details->>'source'='browser_ext' AND details->>'site_category'='banking'", since, 360)
    time.sleep(5)
    for b in ("edge", "chrome"):
        n = int(sql(f"SELECT coalesce(sum((details->>'visit_count')::int),0) FROM audit_logs WHERE stream='WEB' AND received_at>'{since}' AND details->>'browser'='{b}' AND details->>'source'='browser_ext' AND details->>'host'='example.com'"))
        m = count(f"stream='WEB' AND details->>'browser'='{b}' AND details->>'source'='browser_ext' AND details->>'site_category'='banking'", since)
        rows.append((f"20 trang {b}", n == 19 and m == 1, f"{n} lượt thường, ngân hàng {m} dòng"))
    n = count("stream='WEB' AND details->>'source'='dns' AND details->>'host' LIKE '%iana.org'", since)
    rows.append(("trình duyệt không có extension vẫn ghi host", n > 0, f"{n} dòng"))
    q = count("stream='WEB' AND (convert_from(payload_raw,'UTF8') LIKE '%?%' OR convert_from(payload_raw,'UTF8') LIKE '%mat-khau-gia%')", since)
    bank = count("stream='WEB' AND details->>'site_category'='banking' AND convert_from(payload_raw,'UTF8') ILIKE '%vietcombank%'", since)
    rows += [("không có query string", q == 0, f"{q} dòng"), ("ngân hàng chỉ có loại trang", bank == 0, f"{bank} dòng lộ tên")]
    return rows


def secrets():
    since = sql("SELECT now()")
    lines = [git(f"push https://u:{MARK}{i}@github.com/x/y HEAD:main") for i in range(10)]
    lines += [f"curl.exe -s -m 2 -o NUL -T {SRC}\\f1.rs -u a:{MARK}{i} https://github.com/x?token={MARK}{i}" for i in range(10, 20)]
    lines += [f"Set-Clipboard 'const password = \"{MARK}{i}\"; fn a() {{}}'; Start-Sleep -Milliseconds 700" for i in range(20, 30)]
    me("\n".join(lines))
    time.sleep(12)
    leaked = int(sql(f"SELECT count(*) FROM audit_logs WHERE convert_from(payload_raw,'UTF8') LIKE '%{MARK}%' OR details::text LIKE '%{MARK}%' OR search_text LIKE '%{MARK}%'"))
    seen = count("event_type IN ('git.push','network.file_transfer','clipboard.copied')", since)
    on_disk = ps(rf"Get-ChildItem C:\ProgramData\DLP -Recurse -File | ? {{ Select-String -Quiet -SimpleMatch '{MARK}' $_.FullName }} | % FullName").strip()
    # Không thấy event nào thì "không lọt" không chứng minh được gì.
    return ("bí mật giả", leaked == 0 and not on_disk and seen >= 11, f"lọt DB {leaked}, lọt đĩa [{on_disk}], số event đã sinh {seen}")


def offline(minutes):
    seq = lambda: int(sql("SELECT coalesce(max(last_seq),0) FROM audit_chain_heads WHERE stream='SECURITY'"))
    before, since = seq(), sql("SELECT now()")
    vm.vbox("controlvm", vm.VM, "setlinkstate1", "off")
    try:
        # Mỗi archive mới là một event.
        me(r"""New-Item -ItemType Directory -Force C:\tam\nhieu | Out-Null; Add-Type -A System.IO.Compression.FileSystem
1..5000 | % { $z=[IO.Compression.ZipFile]::Open("C:\tam\nhieu\$_.zip",'Create'); $w=[IO.StreamWriter]::new($z.CreateEntry("a$_.rs").Open()); $w.Write("fn a$_(){}"); $w.Dispose(); $z.Dispose() }""", check=True)
        time.sleep(minutes * 60)
    finally:
        vm.vbox("controlvm", vm.VM, "setlinkstate1", "on")
    where = r"event_type='file.archive_created' AND details->>'path' LIKE '%\\nhieu\\%'"
    began = time.monotonic()
    while count(where, since) < 5000 and time.monotonic() - began < 300:
        time.sleep(2)
    n, after = count(where, since), seq()
    holes = int(sql(f"SELECT {after} - {before} - count(*) FROM audit_logs WHERE stream='SECURITY' AND received_at > '{since}'"))
    env = {**os.environ, "DLP_DATABASE_URL": lab()["db"]}
    chain = subprocess.run([str(BUILD / "lab" / "dlpctl.exe"), "verify-chain"], env=env, capture_output=True, text=True, encoding="utf-8")
    report([("đủ 5.000 event", n == 5000, str(n)), ("không hổng seq", holes == 0, str(holes)), ("chuỗi hash", chain.returncode == 0, chain.stdout[-200:].strip())])


def resources():
    out = ps(r"""$n='dlp-agentd','dlp-guard','dlp-session','dlp-browser-host'; $c={ (Get-Process $n -ErrorAction 0 | Measure-Object CPU -Sum).Sum }
$a=& $c; Start-Sleep 60; $b=& $c; $m=(Get-Process $n -ErrorAction 0 | Measure-Object PrivateMemorySize64 -Sum).Sum
"CPU={0:F3} RAM={1:F1}" -f (100*($b-$a)/60/[Environment]::ProcessorCount), ($m/1MB)""", check=True)
    m = re.search(r"CPU=([\d.,]+) RAM=([\d.,]+)", out) or sys.exit(out)
    cpu, ram = (float(x.replace(",", ".")) for x in m.groups())
    report([("CPU trung bình ≤ 1,5%", cpu <= 1.5, f"{cpu}%"), ("RAM ≤ 120 MB", ram <= 120, f"{ram} MB")])


def live():
    """Đổi cửa sổ trong máy ảo, đo tới lúc trang chi tiết máy trên dashboard đổi theo."""
    device = sql("SELECT id FROM devices WHERE enroll_state = 'active' ORDER BY last_seen_at DESC NULLS LAST LIMIT 1")
    ui = subprocess.Popen([NODE, "e2e/vm-live.mjs", "https://127.0.0.1:18444", device, "18555", "30"], cwd=dev.ROOT / "dashboard-ui", stdout=subprocess.PIPE, text=True, encoding="utf-8")
    if "SẴN SÀNG" not in ui.stdout.readline():
        sys.exit("trang live không mở được")
    # Đổi cửa sổ bằng Alt+Esc từ bàn phím ảo, như người dùng thật. Windows không cho chương trình mở ngầm giành cửa sổ trước mặt.
    done = threading.Event()
    def keys():
        while not done.wait(3):
            subprocess.run([vm.VBOX, "controlvm", vm.VM, "keyboardputscancode", "38", "01", "81", "b8"], capture_output=True)
    threading.Thread(target=keys, daemon=True).start()
    said = me(r"""Add-Type -Name W -Namespace D -MemberDefinition '[DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();'
$c=New-Object Net.Sockets.TcpClient('10.0.2.2',18555); $c.NoDelay=$true; $s=$c.GetStream()
Stop-Process -Name charmap, notepad, ShellExperienceHost -Force -ErrorAction 0 # thông báo của Windows giữ mất bàn phím
Start-Process charmap; Start-Process notepad; Start-Sleep 15
$end=(Get-Date).AddSeconds(150); $last=[D.W]::GetForegroundWindow(); $n=0
while ($n -lt 30 -and (Get-Date) -lt $end) {
  $now=[D.W]::GetForegroundWindow(); if ($now -ne [IntPtr]::Zero -and $now -ne $last) { $last=$now; $s.WriteByte(1); $n++ }
  Start-Sleep -Milliseconds 10
}
$c.Close(); "may ao doi $n lan"; Stop-Process -Name charmap, notepad -Force -ErrorAction 0""")
    done.set()
    out = ui.communicate(timeout=240)[0]
    r = json.loads(out.strip().splitlines()[-1])
    d = r["delays"]
    p95 = d[max(0, -(-len(d) * 95 // 100) - 1)] if d else None
    report([("live p95 ≤ 1,5 giây", bool(d) and p95 <= 1500 and r["missed"] == 0, f"{said.strip()}; server thấy {r['signals']} lần đổi, sót {r['missed']}, p50 {d[len(d) // 2] if d else '-'} ms, p95 {p95} ms, max {d[-1] if d else '-'} ms")])


# Service tạm chạy trong Safe Mode, vì agent và công cụ của VirtualBox đều không chạy ở đó.
SAFE = r"""@echo off
echo %SAFEBOOT_OPTION% > C:\dlp-test\safe-mode.txt
sc create DichVuSafe binPath= C:\Windows\System32\la.exe start= demand
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run /v ChaySafe /d C:\la.exe /f
net localgroup Administrators Guest /add
bcdedit /deletevalue {default} safeboot
sc config dlpsafe start= disabled
shutdown /s /t 3 /f
"""


def safemode():
    """Sửa hệ thống trong Safe Mode, nơi agent không chạy; khởi động lại thì agent phải thấy."""
    since = sql("SELECT now()")
    ps(rf"""Set-Content C:\dlp-test\safe.cmd @'
{SAFE}'@
cmd /c 'sc create dlpsafe binPath= "cmd /c start /b C:\dlp-test\safe.cmd" start= auto'
reg add HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\dlpsafe /ve /d Service /f
bcdedit /set '{{default}}' safeboot minimal; shutdown /s /t 0 /f""")
    vm.power_on()  # vào Safe Mode, script ở đó tự tắt máy khi xong
    time.sleep(30)
    vm.power_on()
    time.sleep(30)
    end = time.monotonic() + 600
    while time.monotonic() < end and "Minimal" not in ps(r"if (-not $env:SAFEBOOT_OPTION) { Get-Content C:\dlp-test\safe-mode.txt -ErrorAction 0 }").title():
        time.sleep(5)
    rows = [("đã vào Safe Mode", "MINIMAL" in (o := ps(r"Get-Content C:\dlp-test\safe-mode.txt -ErrorAction 0")).upper(), o.strip())]
    for name, where in (("service", "event_type='system.service_changed' AND details::text LIKE '%DichVuSafe%'"),
                        ("tự khởi động", "details::text LIKE '%ChaySafe%'"),
                        ("thêm admin", "event_type='system.account_changed' AND details::text LIKE '%Guest%'")):
        t = wait_for(where, since, 180)
        rows.append((f"Safe Mode: {name}", t is not None, sql(f"SELECT left(details::text, 300) FROM audit_logs WHERE received_at > '{since}' AND {where} LIMIT 1")))
    ps(r"sc.exe delete dlpsafe; sc.exe delete DichVuSafe; reg delete HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\dlpsafe /f; reg delete HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run /v ChaySafe /f; net localgroup Administrators Guest /delete")
    report(rows)


def swap():
    """Thay exe bằng bản vừa build mà không cần cài lại. Chỉ để thử; bản thật cập nhật bằng MSI đã ký."""
    where = ps("(Get-ChildItem 'C:\\Program Files\\*\\DLP\\dlp-agentd.exe').DirectoryName").strip()
    if not where.lower().endswith("dlp"):
        sys.exit(f"không tìm thấy agent trong máy ảo: {where!r}")
    ps("Stop-Service dlp-guard, dlp-agentd; Wait-Process dlp-guard, dlp-agentd -Timeout 90 -ErrorAction 0; taskkill /f /im dlp-session.exe; taskkill /f /im dlp-browser-host.exe; taskkill /f /im dlp-lockui.exe")
    exes = [f for f in (BUILD / "target" / "release").glob("dlp-*.exe") if f.name != "dlp-installer.exe"]
    vm.vbox("guestcontrol", vm.VM, "copyto", "--target-directory", where + "\\", *exes, "--username", "Administrator", "--passwordfile", vm.PASSWORD)
    print(ps(f"Start-Service dlp-agentd, dlp-guard; Start-Sleep 8; Get-ChildItem '{where}\\*.exe' | ft Name,Length,LastWriteTime | Out-String; Get-Service dlp-* | Out-String"))


def buildcost():
    """CPU mà chính agent dùng trong một lần `cargo build`. Ít nhiễu hơn `slowdown` khi máy ảo chạy chập chờn; không tính phần Windows tốn để sinh event ETW."""
    vm.send(r"C:\dlp-test\bench", *(vm.HOME / "bench" / f for f in ("rust.zip", "src.zip")))
    me(r"Set-Location C:\dlp-test\bench; foreach ($z in 'rust','src') { tar.exe -xf ($z + '.zip') }", check=True)
    build = r"""$b='C:\dlp-test\bench'; $env:PATH="$b\stable-x86_64-pc-windows-gnu\bin;$env:PATH"; Set-Location $b\rs; if (Test-Path target) { cmd /c rmdir /s /q target }
$t=Measure-Command { cmd /c "cargo build --offline > $b\cargo.log 2>&1" }; "EXIT=$LASTEXITCODE" """
    cpu = lambda: ps(r"""$a=(Get-Process dlp-* | Measure-Object CPU -Sum).Sum; $k=(Get-Counter '\System\System Up Time').CounterSamples[0].CookedValue
[string]::Format([Globalization.CultureInfo]::InvariantCulture, "AT {0:F2} {1:F2}", $a, $k)""", check=True)
    rows = []
    for n in range(2):
        a = [float(x) for x in re.search(r"AT ([\d.]+) ([\d.]+)", cpu()).groups()]
        out = me(build)
        b = [float(x) for x in re.search(r"AT ([\d.]+) ([\d.]+)", cpu()).groups()]
        used, span = b[0] - a[0], b[1] - a[1]
        cores = int(ps("[Environment]::ProcessorCount"))
        rows.append((f"lần {n + 1}: agent ≤ 5% CPU máy khi build", "EXIT=0" in out and 100 * used / span / cores <= 5, f"{used:.1f} giây CPU trong {span:.0f} giây, {100 * used / span / cores:.2f}% cả máy, {out.strip()}"))
        print(rows[-1], flush=True)
    report(rows)


def slowdown():
    """`npm ci` (dashboard) và `cargo build` (50 crate) khi có và không có agent, xen kẽ để trừ nhiễu. Cần node.zip, rust.zip, src.zip trong D:/dlp-build/vm/bench."""
    vm.send(r"C:\dlp-test\bench", *(vm.HOME / "bench" / f for f in ("node.zip", "rust.zip", "src.zip")))
    me(r"Set-Location C:\dlp-test\bench; foreach ($z in 'node','rust','src') { tar.exe -xf ($z + '.zip') }", check=True)
    env = r"""$b='C:\dlp-test\bench'; $env:PATH="$b\NodeJS;$b\stable-x86_64-pc-windows-gnu\bin;$env:PATH"; $env:npm_config_cache="$b\cache"; """
    work = env + r"""Set-Location $b\ui; if (Test-Path node_modules) { cmd /c rmdir /s /q node_modules }; $n=(Measure-Command { npm.cmd ci --prefer-offline --ignore-scripts --no-audit --no-fund *> $b\npm.log }).TotalSeconds; $a=$LASTEXITCODE
Set-Location $b\rs; if (Test-Path target) { cmd /c rmdir /s /q target }; $c=(Measure-Command { cmd /c "cargo build --offline > $b\cargo.log 2>&1" }).TotalSeconds
"TOOK $($n.ToString([Globalization.CultureInfo]::InvariantCulture)) $($c.ToString([Globalization.CultureInfo]::InvariantCulture)) $a $LASTEXITCODE" """
    took = {True: [], False: []}
    print("làm nóng:", me(work).strip(), flush=True)
    for on in (True, False, False, True, True, False, False, True):
        state = ps(("Start-Service dlp-agentd, dlp-guard" if on else "Stop-Service dlp-guard, dlp-agentd") + "; Start-Sleep 10; @(Get-Service dlp-* | ? Status -eq Running).Count").strip()
        m = re.search(r"TOOK ([\d.]+) ([\d.]+) (\d+) (\d+)", out := me(work))
        print("có agent" if on else "không có", state, out.strip(), flush=True)
        if not m or m[3] != "0" or m[4] != "0" or state != ("2" if on else "0"):
            sys.exit("lần đo hỏng")
        took[on].append((float(m[1]), float(m[2])))
    ps("Start-Service dlp-agentd, dlp-guard")
    rows = []
    for i, name in enumerate(("npm ci", "cargo build")):
        a, b = (statistics.mean(t[i] for t in took[on]) for on in (True, False))
        rows.append((f"{name} chậm thêm ≤ 5%", a / b <= 1.05, f"{(a / b - 1) * 100:+.1f}% ({b:.1f} → {a:.1f} giây, trung bình 4 lần)"))
    report(rows)


def install(repair=False):
    """repair: cài đè khi agent mất file hoặc service, ví dụ bị công cụ diệt mã độc gỡ nhầm. Giữ nguyên danh tính máy."""
    vm.send(r"C:\dlp-test", BUILD / "dlp-agent.msi")
    ext = dev.extension()
    props = " ".join(f'{k}="{v}"' for k, v in (lab()["msi"] | {"BROWSER_EXTENSION": f"{ext};https://dlp.congty.local/ext/update.xml"} | ({"ENFORCEMENT": "live"} if repair else {})).items())
    print(ps(rf"$p=Start-Process msiexec '/i C:\dlp-test\dlp-agent.msi /qn /l*v C:\dlp-test\cai.log {props}' -Wait -PassThru; while ($p.ExitCode -eq 1618 -and $n++ -lt 20) {{ Start-Sleep 20; $p=Start-Process msiexec '/i C:\dlp-test\dlp-agent.msi /qn /l*v C:\dlp-test\cai.log {props}' -Wait -PassThru }}; 'msiexec: ' + $p.ExitCode; Get-Service dlp-* | Out-String"))


if __name__ == "__main__":
    cmd, rest = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    {"install": install, "repair": lambda: install(True), "run": lambda: run(rest), "offline": lambda: offline(float(rest[0]) if rest else 30), "resources": resources, "live": live, "safemode": safemode, "slowdown": slowdown, "buildcost": buildcost, "swap": swap}.get(cmd, lambda: sys.exit(__doc__))()
