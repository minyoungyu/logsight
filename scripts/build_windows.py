"""윈도우용 확인판 묶기: 파이썬(NuGet 'python' 패키지)과 부품(win_amd64 휠)을 폴더에 함께 넣어 설치 없이 돈다.

    python scripts/build_windows.py --out dist/windows

결과: dist/windows/LogFinder-windows.zip. 압축을 풀고 LogFinder.bat를 두 번 누르면 이 컴퓨터(127.0.0.1)에서만 열리는
대시보드가 엣지 앱 창으로 뜬다. 샘플 경보 5개는 저장소 샘플 로그로 만든다(AI 안 씀). 부품 버전은 시험한 버전으로 고정한다.
"""
from __future__ import annotations

import argparse
import copy
import json
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = "3.12.10"
PINS = ["fastapi==0.165.0", "starlette==1.7.0", "pydantic==2.13.5", "pydantic_core==2.46.5", "uvicorn==0.54.0",
        "python-multipart==0.0.32", "anyio==4.15.1", "h11==0.16.0", "anthropic==2.14.0", "networkx==3.7",
        "boto3==1.44.12", "botocore==1.44.12", "colorama==0.4.6"]
# (샘플 폴더, 경보 제목, GuardDuty 등급)
SAMPLES = [("demo", None, 8), ("injection", "Web server: admin area accessed after credential guessing (sample)", 5),
           ("web", "Web shell execution detected on web server (sample)", 8),
           ("combined", "Suspicious API calls from external IP address (sample)", 5),
           ("free", "SQL injection attempts against web application (sample)", 4)]


def python_runtime(dst: Path, cache: Path) -> None:
    nupkg = cache / f"python.{PY}.nupkg"
    if not nupkg.is_file():
        url = f"https://api.nuget.org/v3-flatcontainer/python/{PY}/python.{PY}.nupkg"
        with urllib.request.urlopen(url) as r, open(nupkg, "wb") as f:  # noqa: S310 (고정 https 주소)
            shutil.copyfileobj(r, f)
    tmp = cache / "nupkg"
    shutil.rmtree(tmp, ignore_errors=True)
    with zipfile.ZipFile(nupkg) as z:
        z.extractall(tmp)
    shutil.move(str(tmp / "tools"), str(dst))
    subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--target", str(dst / "Lib" / "site-packages"),
                    "--platform", "win_amd64", "--python-version", PY[:4], "--implementation", "cp", "--abi", "cp312",
                    "--only-binary=:all:", *PINS], check=True)
    shutil.rmtree(dst / "Lib" / "site-packages" / "bin", ignore_errors=True)


def sample_alerts(dst: Path) -> None:
    sys.path.insert(0, str(ROOT))
    from logsight import alert as al
    from logsight import normalize, pipeline
    normalize.SYSLOG["year"] = 2026
    base = json.loads((ROOT / "samples/alerts/guardduty_event.json").read_text(encoding="utf-8"))
    for i, (s, title, sev) in enumerate(SAMPLES):
        logs = str(ROOT / "samples" / s)
        r = pipeline.run_paths([logs], use_ai=False)
        end = max((x["end"] for x in r.get("incident_index") or []), default=None)
        ev = copy.deepcopy(base)
        if title and end:  # 경보 시각을 그 샘플 로그의 사건 끝 무렵으로
            ev["time"] = ev["detail"]["createdAt"] = ev["detail"]["updatedAt"] = end[:19] + "Z"
        ev["id"], ev["detail"]["id"], ev["detail"]["severity"] = f"sample-{i}", f"{i:032x}", sev
        if title:
            ev["detail"]["title"] = title
        res = al.handle(al.parse_event(ev), al.Options(logs=[logs], out=str(dst), use_ai=False))
        print(s, res.get("status"), Path(res.get("out", "")).name)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="dist/windows")
    a = ap.parse_args()
    out = Path(a.out).resolve()
    app = out / "LogFinder"
    shutil.rmtree(app, ignore_errors=True)
    app.mkdir(parents=True)
    cache = out / "cache"
    cache.mkdir(exist_ok=True)
    python_runtime(app / "python", cache)
    ign = shutil.ignore_patterns("__pycache__", "*.pyc")
    for name in ("logsight", "samples"):
        shutil.copytree(ROOT / name, app / name, ignore=ign)
    for f in ("app.py", "LICENSE", "README.md"):
        shutil.copy2(ROOT / f, app / f)
    (app / "docs").mkdir()
    shutil.copy2(ROOT / "docs" / "관리자_대시보드.md", app / "docs")
    for f in (ROOT / "deploy" / "windows").iterdir():
        shutil.copy2(f, app / f.name)
    sample_alerts(app / "data" / "alerts")
    z = out / "LogFinder-windows.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for p in sorted(app.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                zf.write(p, p.relative_to(out))
    print(f"{z} ({z.stat().st_size // 1024 // 1024}MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
