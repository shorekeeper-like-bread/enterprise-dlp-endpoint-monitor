"""Quét lỗ hổng đã công bố của mọi thư viện đang khóa phiên bản, tra ở OSV (osv.dev, Google vận hành).

  python scripts/vulns.py        thoát mã 1 nếu có lỗ hổng chưa được ghi trong ACCEPTED

Chỉ gửi tên và phiên bản thư viện công khai. Tên gói nội bộ không được gửi đi.
"""
import json
import pathlib
import re
import subprocess
import sys
import tomllib
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
OSV = "https://api.osv.dev/v1/"

# Lỗ hổng đã xem và kết luận không ảnh hưởng: mã -> lý do. Bỏ dòng khi nâng phiên bản.
ACCEPTED = {}


def go():
    run = lambda *a: subprocess.run(["go", *a], cwd=ROOT / "server", capture_output=True, text=True, encoding="utf-8", check=True).stdout
    mods = {tuple(l.split()) for l in run("list", "-deps", "-test", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}", "./...").splitlines() if l.strip()}
    mods.add(("stdlib", run("env", "GOVERSION").strip().removeprefix("go")))
    return [("Go", n, v.removeprefix("v")) for n, v in mods]


def cargo():
    lock = tomllib.loads((ROOT / "endpoint-agent" / "Cargo.lock").read_text(encoding="utf-8"))
    # Gói nội bộ không có "source".
    return [("crates.io", p["name"], p["version"]) for p in lock["package"] if p.get("source", "").startswith("registry+")]


def npm():
    lock = json.loads((ROOT / "dashboard-ui" / "package-lock.json").read_text(encoding="utf-8"))
    return [("npm", p.get("name") or path.rpartition("node_modules/")[2], p["version"]) for path, p in lock["packages"].items() if path and not p.get("link")]


def post(path, body=None):
    req = urllib.request.Request(OSV + path, data=body and json.dumps(body).encode(), headers={"Content-Type": "application/json", "User-Agent": "osv-check"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    found, bad = {}, 0
    for read in (go, cargo, npm):
        packages = sorted(set(read()))
        if not packages:
            sys.exit(f"{read.__name__}: không đọc được thư viện nào")
        for i in range(0, len(packages), 500):
            part = packages[i:i + 500]
            results = post("querybatch", {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in part]})["results"]
            if len(results) != len(part):
                sys.exit("OSV trả thiếu kết quả")
            for package, r in zip(part, results):
                if r.get("next_page_token"):
                    sys.exit(f"{package}: quá nhiều kết quả, cần đọc trang sau")
                for v in r.get("vulns", []):
                    found.setdefault(v["id"], []).append(package)
        print(f"{read.__name__}: đã tra {len(packages)} thư viện")
    for id, packages in sorted(found.items()):
        v = post("vulns/" + id)
        fixed = sorted({e["fixed"] for a in v.get("affected", []) for r in a.get("ranges", []) for e in r.get("events", []) if "fixed" in e})
        reason = next((ACCEPTED[x] for x in [id, *v.get("aliases", [])] if x in ACCEPTED), None)
        bad += reason is None
        text = re.sub(r"\s+", " ", v.get("summary") or v.get("details", ""))[:160]
        print(f"{'BỎ QUA' if reason else 'LỖ HỔNG'} {id} {', '.join(f'{n} {ver}' for _, n, ver in packages)}; sửa ở {', '.join(fixed) or 'chưa có'}: {reason or text}")
    print(f"{bad} lỗ hổng cần xử lý" if bad else "Không có lỗ hổng cần xử lý")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
