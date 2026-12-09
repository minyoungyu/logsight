"""
관리자 대시보드의 데이터 쪽: 경보 폴더를 읽고, 사람이 누른 처리(경보 끝내기·할 일 완료)를 남긴다.
화면은 console.py, 조직 분리는 tenants.py.

    알림 → /alerts/<경보 폴더> → /o/<조직>/alerts/<경보 폴더>  (결론 한 문장 · 먼저 할 일 3개와 명령 · 경보 끝내기)
         → /o/<조직>/alerts/<경보 폴더>/report  (기존 상세 보고서 report.html)

대상은 보안 담당자가 없는 소규모 팀의 개발자다(docs/사양서.md 2절). 휴대폰으로 알림을 열어도(NFR-22)
첫 화면에서 '공격인가, 지금 무엇을 하나'를 알 수 있게 결론과 먼저 할 일을 맨 위에 둔다.

데이터는 `logsight watch`·`on-alert`가 경보마다 만드는 폴더(reports/alerts/<id>/)의 report.json·run.json·alert.json
에서만 읽는다. 결론 문장과 먼저 할 일은 상세 보고서와 같은 코드(briefing.py)로 report.json에서 만든다.
없는 값은 지어내지 않고 '기록 없음'으로 보인다. 사람이 누른 것만 쓴다: 경보 끝내기는 triage.json, 할 일 완료는 tasks.json.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import briefing as bf
from .report import _explain_mode, _uses_ai

# alert.handle()이 만드는 폴더 이름: 20261104_142606_guardduty_2019c894
FOLDER_RE = re.compile(r"^\d{8}_\d{6}_[a-z]+_[0-9a-f]{8}$")
SEV_KO = {"high": "높음", "medium": "중간", "low": "낮음"}
SEV_ORDER = {"low": 0, "medium": 1, "high": 2}
SOURCE_KO = {"guardduty": "GuardDuty", "cloudwatch": "CloudWatch 경보", "cloudtrail": "위험 API 호출",
             "securityhub": "Security Hub", "unknown": "기타"}
KST = timezone(timedelta(hours=9))
NONE = "<span class=dim>기록 없음</span>"
# 사람이 경보를 끝낼 때 고르는 것. 담당자·처리 단계는 두지 않는다(받는 사람이 한두 명인 팀)
CLOSE = {"resolved": "해결함", "ours": "우리 팀이 한 일", "unsure": "잘 모르겠음"}
TONE = {"attack": ("공격이 있었습니다", "t-attack"), "medium": ("확인이 필요합니다", "t-medium"),
        "low": ("급하지 않습니다", "t-low")}


def folder(root: str | Path, name: str) -> Path | None:
    """이름이 경보 폴더 형식이고 root 바로 아래에 있으며 report.json이 있으면 그 경로. 아니면 None(경로 조작 차단)."""
    if not FOLDER_RE.match(name or ""):
        return None
    p = Path(root) / name
    return p if (p / "report.json").is_file() else None


def _read(p: Path) -> dict:
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _read_text(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8") if p.is_file() and p.stat().st_size < 20_000_000 else ""
    except (OSError, UnicodeDecodeError):
        return ""


def load(path: Path) -> dict:
    """경보 폴더 하나를 읽는다. report: 분석 결과, run: 처리 기록, alert: 받은 경보, triage: 사람이 끝낸 기록."""
    report = _read(path / "report.json")
    run = _read(path / "run.json")
    alert = report.get("alert") or run.get("alert") or _read(path / "alert.json")
    return {"id": path.name, "report": report, "run": run, "alert": alert or {}, "triage": _read(path / "triage.json"),
            "tasks": _read(path / "tasks.json"), "report_html": _read_text(path / "report.html"),
            "response": _read(path / "response.json")}  # 자동 격리 기록(없으면 빈 것)


def _write(path: Path, name: str, data: dict) -> None:
    fd, tmp = tempfile.mkstemp(dir=path, prefix=f".{name}_", suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path / name)  # 쓰다 끊겨도 반쯤 쓴 파일이 남지 않게


def _now(now: datetime | None) -> str:
    return (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def save_triage(path: Path, verdict: str, now: datetime | None = None, by: str | None = None) -> dict:
    """사람이 고른 '경보 끝내기'를 triage.json에 남긴다. 바꿀 때마다 history에 쌓는다(누가 언제 무엇을 골랐나)."""
    if verdict not in CLOSE:
        raise ValueError(verdict)
    t = _read(path / "triage.json")
    at = _now(now)
    hist = t.get("history") if isinstance(t.get("history"), list) else []
    rec = {"verdict": verdict, "at": at, **({"by": by} if by else {})}
    t = {**rec, "history": [*hist, rec][-50:]}
    _write(path, "triage.json", t)
    return t


def save_task(path: Path, key: str, done: bool, now: datetime | None = None, by: str | None = None) -> dict:
    """'먼저 할 일' 하나의 완료 표시를 tasks.json에 남긴다. key는 '사건 id:수정안 id'."""
    t = _read(path / "tasks.json")
    d = t.get("done") if isinstance(t.get("done"), dict) else {}
    if done:
        d[key] = {"at": _now(now), **({"by": by} if by else {})}
    else:
        d.pop(key, None)
    t = {"done": d}
    _write(path, "tasks.json", t)
    return t


def task_keys(r: dict) -> set[str]:
    """이 경보의 '먼저 할 일' 키들(완료 표시로 받을 수 있는 값)."""
    try:
        first, _ = bf.actions(r)
    except (KeyError, TypeError):
        return set()
    return {f"{a['incident']}:{a['id']}" for a in first}


def _headline(r: dict) -> dict | None:
    try:
        return bf.headline(r) if r.get("results") is not None else None
    except (KeyError, TypeError):  # 예전 형식의 report.json
        return None


def _plain_title(r: dict) -> str:
    """쉽게 보기 목록 제목(plain.list_title). plain이 dashboard를 부르지 않으므로 여기서 늦게 불러온다."""
    if not r:
        return ""
    from . import plain
    return plain.list_title(r)


def list_alerts(root: str | Path, min_severity: str = "low") -> list[dict]:
    """경보 폴더 목록(최근 것 먼저). 목록 줄에 필요한 값만 뽑는다."""
    rootp = Path(root)
    if not rootp.is_dir():
        return []
    out = []
    for p in sorted(rootp.iterdir(), reverse=True):  # 폴더 이름이 수신 시각으로 시작한다
        if not p.is_dir() or not folder(rootp, p.name):
            continue
        d = load(p)
        a, r = d["alert"], d["report"]
        if SEV_ORDER.get(a.get("severity"), 0) < SEV_ORDER.get(min_severity, 0):
            continue
        verdicts = [i.get("verdict") for i in r.get("incident_index", []) if i.get("verdict")]
        hl = _headline(r)
        keys = task_keys(r)
        done = (d["tasks"].get("done") or {}) if isinstance(d["tasks"].get("done"), dict) else {}
        ips = [ip for x in r.get("results", []) for ip in (x.get("incident", {}).get("src_ips") or [])][:6]
        out.append({"id": p.name, "severity": a.get("severity"), "title": a.get("title", ""),
                    "source": a.get("source"), "time": a.get("time"), "received": d["run"].get("received"),
                    "n_events": r.get("n_events"), "n_incidents": r.get("n_incidents"),
                    "n_attack": verdicts.count("attack") if verdicts else None,
                    "ai": _uses_ai(_explain_mode(r)) if r else None,
                    "tone": hl["tone"] if hl else None, "closed": d["triage"].get("verdict"),
                    "plain": _plain_title(r), "account": a.get("account"), "ips": ips, "n_first": len(keys), "n_done": len(keys & set(done))})
    return out


# ------------------------------------------------------------------ 표시 도우미
def _num(v) -> str:
    return f"{v:,}" if isinstance(v, (int, float)) and not isinstance(v, bool) else NONE


def _checks_by_id(r: dict) -> dict:
    out = {}
    for x in r.get("results", []):
        for c in x.get("checks", []):
            out.setdefault(c.get("id"), c)
    return out
