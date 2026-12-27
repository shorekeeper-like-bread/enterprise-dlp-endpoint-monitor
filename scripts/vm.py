"""Máy ảo Windows 11 để thử agent. Chỉ đụng tới máy ảo tên `dlp-win11b` (đổi bằng DLP_VM) do chính script này tạo.

  python scripts/vm.py create D:/Win11.iso [--image 6]   tạo máy và cài Windows tự động
  python scripts/vm.py tools                             tải và cài Git, Chrome bên trong máy ảo
  python scripts/vm.py snapshot sach                     chụp lại
  python scripts/vm.py restore sach                      quay về
  DLP_VM=ten-moi python scripts/vm.py clone may-cu.vdi     dựng lại từ ổ gốc của máy cũ khi VirtualBox làm kẹt máy đó
  python scripts/vm.py push FILE...                      chép vào C:\\dlp-test của máy ảo
  python scripts/vm.py run -- powershell -File C:\\dlp-test\\a.ps1

`--image` là số thứ tự bản Windows trong ISO (bản Pro thường là 6, bản Enterprise Evaluation là 1).
Lần đầu, trong máy ảo, bật tài khoản quản trị dựng sẵn từ cửa sổ quản trị: net user administrator /active:yes
Từ trong máy ảo, 127.0.0.1 của máy thật là 10.0.2.2.
"""
import argparse, base64, os, pathlib, secrets, shutil, subprocess, sys, time

VM = os.environ.get("DLP_VM", "dlp-win11b")
USER = "itadmin"
HOME = pathlib.Path(os.environ.get("DLP_VM_DIR", "D:/dlp-build/vm"))
PASSWORD = HOME / "password.txt"  # mật khẩu ngẫu nhiên, chỉ dùng cho máy ảo thử
VBOX = shutil.which("VBoxManage") or r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
sys.stdout.reconfigure(encoding="utf-8")


def vbox(*args, **kw):
    return subprocess.run([VBOX, *map(str, args)], check=True, **kw)


def shell():
    """Máy ảo trống, có bộ điều khiển ổ đĩa nhưng chưa có ổ."""
    names = vbox("list", "vms", capture_output=True, text=True).stdout
    if f'"{VM}"' in names:
        sys.exit(f"đã có máy ảo {VM}; xóa bằng tay trong VirtualBox nếu muốn làm lại")
    if shutil.disk_usage(HOME.anchor).free < 60 << 30:
        sys.exit(f"ổ {HOME.anchor} cần trống ít nhất 60 GB")
    HOME.mkdir(parents=True, exist_ok=True)
    vbox("createvm", "--name", VM, "--ostype", "Windows11_64", "--basefolder", HOME, "--register")
    # Một CPU: khi Hyper-V đang bật, VirtualBox làm treo máy nhiều CPU, có lúc ngay trong EFI.
    vbox("modifyvm", VM, "--cpus", 1, "--memory", os.environ.get("DLP_VM_MB", "4096"), "--vram", 128, "--graphicscontroller", "vboxsvga", "--firmware", "efi64", "--tpm-type", "2.0",
         "--nic1", "nat", "--nat-localhostreachable1", "on", "--usb-xhci", "on", "--clipboard-mode", "disabled", "--audio-enabled", "off")
    vbox("modifynvram", VM, "inituefivarstore")
    vbox("modifynvram", VM, "enrollmssignatures")
    vbox("modifynvram", VM, "enrollorclpk")
    vbox("modifynvram", VM, "secureboot", "--enable")
    vbox("storagectl", VM, "--name", "sata", "--add", "sata", "--portcount", 4)
    # Ổ ảo gắn qua bộ điều khiển USB: Windows thấy đúng như một USB vừa cắm.
    vbox("storagectl", VM, "--name", "usb", "--add", "usb", "--controller", "USB", "--portcount", 8, "--hostiocache", "on")
    return HOME / VM / f"{VM}.vdi"


def attach(disk):
    vbox("storageattach", VM, "--storagectl", "sata", "--port", 0, "--type", "hdd", "--nonrotational", "on", "--medium", disk)


def clone(source):
    """Máy ảo mới từ file ổ gốc của máy có sẵn, tức trạng thái lúc chụp snapshot đầu tiên. Dùng khi VirtualBox làm kẹt máy cũ."""
    disk = shell()
    print("đang chép", source, flush=True)
    shutil.copyfile(source, disk)
    vbox("internalcommands", "sethduuid", disk)
    attach(disk)
    vbox("snapshot", VM, "take", "sach")
    vbox("startvm", VM, "--type", "headless")


def create(iso, image):
    disk = shell()
    PASSWORD.write_text(secrets.token_urlsafe(12) + "aA1!")
    vbox("createmedium", "disk", "--filename", disk, "--size", 80 * 1024)
    attach(disk)
    vbox("unattended", "install", VM, "--iso", iso, "--user", USER, "--user-password-file", PASSWORD, "--admin-password-file", PASSWORD, "--full-user-name", USER,
         "--hostname", "dlp-win11.test.local", "--image-index", image, "--locale", "en_US", "--country", "VN", "--install-additions", "--start-vm", "headless")
    print("Đang cài Windows trong máy ảo, khoảng 20–40 phút.")


SHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def powershell(script, user="Administrator", **kw):
    """Administrator có token đầy đủ nhưng chạy ở session 0; `itadmin` là người đang ngồi máy, token đã bị UAC lọc."""
    code = base64.b64encode(("$ProgressPreference='SilentlyContinue';" + script).encode("utf-16-le")).decode()
    return subprocess.run([VBOX, "guestcontrol", VM, "run", "--username", user, "--passwordfile", str(PASSWORD), "--wait-stdout", "--wait-stderr", "--timeout", "2400000", "--exe", SHELL,  # lệnh treo mà không tự thoát sẽ giữ khóa máy ảo
                           "--", "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", code], **kw)


def guest(*args):
    return vbox("guestcontrol", VM, *args, "--username", USER, "--passwordfile", PASSWORD)


def send(target, *files):
    """Chép file vào một thư mục trong máy ảo; mọi tài khoản ghi được vào đó."""
    powershell(rf"New-Item -ItemType Directory -Force {target} | Out-Null; icacls {target} /grant '*S-1-5-11:(OI)(CI)M' /q", check=True, capture_output=True)
    guest("copyto", "--target-directory", target + "\\", *files)


def restart():
    """Tắt hẳn rồi bật. Khởi động lại nóng làm máy ảo treo khi VirtualBox chạy qua Hyper-V."""
    powershell("shutdown /s /t 0 /f", capture_output=True)
    power_on()


def power_on():
    """Đợi máy tắt xong rồi bật."""
    for _ in range(360):
        if 'VMState="poweroff"' in subprocess.run([VBOX, "showvminfo", VM, "--machinereadable"], capture_output=True, text=True).stdout:
            break
        time.sleep(5)
    else:
        sys.exit("máy ảo không tắt được")
    vbox("startvm", VM, "--type", "headless")


# Tải từ trang chính thức, chỉ chạy file có chữ ký số hợp lệ của đúng nhà phát hành.
TOOLS = r"""
$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; New-Item -ItemType Directory -Force C:\dlp-test | Out-Null
$git=(Invoke-RestMethod https://api.github.com/repos/git-for-windows/git/releases/latest).assets | ? name -match '^Git-[\d.]+-64-bit\.exe$' | select -First 1
function Get-Signed($url,$file,$signer) {
  Invoke-WebRequest -UseBasicParsing $url -OutFile $file
  $s=Get-AuthenticodeSignature $file
  if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch $signer) { throw "chu ky so khong dung: $file ($($s.Status), $($s.SignerCertificate.Subject))" }
}
Get-Signed $git.browser_download_url C:\dlp-test\git.exe 'Johannes Schindelin|Git for Windows'
Get-Signed https://dl.google.com/chrome/install/googlechromestandaloneenterprise64.msi C:\dlp-test\chrome.msi 'Google LLC'
$a=Start-Process C:\dlp-test\git.exe '/VERYSILENT /NORESTART' -Wait -PassThru; $b=Start-Process msiexec '/i C:\dlp-test\chrome.msi /qn' -Wait -PassThru
"git: $($a.ExitCode), chrome: $($b.ExitCode)"
"""


def main():
    p = argparse.ArgumentParser(usage=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create")
    c.add_argument("iso", type=pathlib.Path)
    c.add_argument("--image", type=int, default=1)
    for name in ("snapshot", "restore"):
        sub.add_parser(name).add_argument("name")
    sub.add_parser("clone").add_argument("disk", type=pathlib.Path)
    sub.add_parser("tools")
    sub.add_parser("push").add_argument("files", nargs="+")
    sub.add_parser("run").add_argument("argv", nargs=argparse.REMAINDER)
    a = p.parse_args()
    if a.cmd == "create":
        create(a.iso.resolve(strict=True), a.image)
    elif a.cmd == "clone":
        clone(a.disk.resolve(strict=True))
    elif a.cmd == "snapshot":
        vbox("snapshot", VM, "take", a.name)
    elif a.cmd == "restore":
        subprocess.run([VBOX, "controlvm", VM, "poweroff"], capture_output=True)
        vbox("snapshot", VM, "restore", a.name)
        vbox("startvm", VM, "--type", "headless")
        time.sleep(60)  # gọi guestcontrol ngay lúc máy vừa thức thì dịch vụ điều khiển trong máy ảo lệch luôn
    elif a.cmd == "tools":
        powershell(TOOLS, check=True)
    elif a.cmd == "push":
        send(r"C:\dlp-test", *a.files)
    else:
        argv = a.argv[1:] if a.argv[:1] == ["--"] else a.argv
        vbox("guestcontrol", VM, "run", "--username", USER, "--passwordfile", PASSWORD, "--wait-stdout", "--wait-stderr", "--", *argv)


if __name__ == "__main__":
    main()
