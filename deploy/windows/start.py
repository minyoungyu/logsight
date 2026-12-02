"""LogFinder 윈도우 실행기: 이 컴퓨터 안에서만 열리는 대시보드를 띄우고 브라우저 창을 연다."""
import os
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
os.chdir(HERE)
sys.path.insert(0, str(HERE))
os.environ.setdefault("LOGSIGHT_ALERTS_DIR", str(HERE / "data" / "alerts"))
os.environ.setdefault("LOGSIGHT_ORG_NAME", "샘플 조직")
(HERE / "data" / "alerts").mkdir(parents=True, exist_ok=True)


def free_port(start: int = 8765) -> int:
    for p in range(start, start + 50):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", p)) != 0:
                return p
    raise SystemExit("빈 포트를 찾지 못했습니다.")


def open_window(url: str) -> None:
    for _ in range(100):  # 서버가 뜰 때까지 기다린다
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", PORT)) == 0:
                break
        time.sleep(0.1)
    if "--no-browser" in sys.argv:
        return
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"), os.environ.get("LOCALAPPDATA")):
        edge = Path(base or "") / "Microsoft" / "Edge" / "Application" / "msedge.exe"
        if base and edge.is_file():  # 엣지 앱 창(주소창 없는 프로그램 모양)으로 연다
            subprocess.Popen([str(edge), f"--app={url}"])
            return
    webbrowser.open(url)


PORT = free_port()
URL = f"http://127.0.0.1:{PORT}/app"
print("LogFinder 대시보드를 켭니다.")
print(f"  주소: {URL}")
print("  이 컴퓨터에서만 열립니다. 이 검은 창을 닫으면 대시보드도 꺼집니다.")
threading.Thread(target=open_window, args=(URL,), daemon=True).start()

import uvicorn  # noqa: E402

from app import app  # noqa: E402

uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="warning")
