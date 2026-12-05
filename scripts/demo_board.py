"""팀 현황판(사양서 FR-42) 시연 데이터: 한 조직 경보 폴더에 지난 24시간 경보 여러 개를 실제 분석으로 만든다.

    python scripts/demo_board.py --out demo_board/alerts/hanbit-shop
    # scripts/demo_service.py가 한빛쇼핑몰 조직에 이것을 부른다

- 경보는 저장소 샘플 로그(samples/demo·combined·free·web/logs)를 alert.handle로 실제 분석한 것(AI 끔). 숫자를 손으로 넣지 않는다.
- 바꾸는 것은 '받은 시각'뿐이다: 만드는 순간을 기준으로 35분 전 ~ 23시간 전에 받은 것처럼 handle(now=…)에 넘긴다.
  그래서 언제 만들어도 지난 24시간 추세가 채워진다(시연 직전에 다시 만들 것).
- 사람이 누른 것(경보 끝내기·할 일 완료)은 시연 흐름에 맞춰 dashboard.save_triage·save_task로 남긴다.
  열린 경보 3개(공격 사건, 대응 중 1개) · 끝낸 경보 여러 개 · 적용 표시한 방화벽 수정안 1개.
- 상황 요약은 규칙 요약(board_summary.json 없음). 키가 있으면 `python -m logsight board-summary <폴더>`로 AI 요약을 미리 만든다.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from logsight import alert as al  # noqa: E402
from logsight import briefing as bf  # noqa: E402
from logsight import dashboard as db  # noqa: E402
from logsight import normalize  # noqa: E402

GD = json.loads((ROOT / "samples/alerts/guardduty_event.json").read_text(encoding="utf-8"))

# 로그 폴더가 None이면 로그 없이 GuardDuty 결과만 분석(→ 확인 필요·공격 아님).
Q0, Q1 = "2026-06-01T01:00:00Z", "2026-06-01T01:05:00Z"
# (받은 시각: 몇 분 전, 로그 폴더, GuardDuty 유형, 등급, 처음 본 시각, 마지막 시각, 사람이 한 일)
PLAN = [
    (35, "demo", "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS", 8,
     "2026-01-13T04:19:00Z", "2026-01-13T04:41:00Z", {"tasks": 1}),
    (55, None, "Recon:EC2/PortProbeUnprotectedPort", 2, Q0, Q1, {}),
    (130, "free", "Recon:EC2/PortProbeUnprotectedPort", 5,
     "2026-10-20T03:00:00Z", "2026-10-20T03:30:00Z", {"tasks": 0, "fw_applied": 1}),
    (175, None, "UnauthorizedAccess:EC2/SSHBruteForce", 5, Q0, Q1, {"close": "ours"}),
    (240, None, "Recon:EC2/PortProbeUnprotectedPort", 2, Q0, Q1, {"close": "resolved"}),
    (310, "combined", "UnauthorizedAccess:EC2/SSHBruteForce", 5,
     "2026-01-13T04:10:00Z", "2026-10-20T03:30:00Z", {}),
    (330, None, "Discovery:S3/MaliciousIPCaller.Custom", 5, Q0, Q1, {"close": "ours"}),
    (520, "web/logs", "Backdoor:EC2/C&CActivity.B", 8,
     "2026-10-22T03:59:00Z", "2026-10-22T04:00:00Z", {"close": "resolved"}),
    (690, None, "Recon:EC2/PortProbeUnprotectedPort", 2, Q0, Q1, {"close": "resolved"}),
    (840, "free", "Recon:EC2/Portscan", 5, "2026-10-20T03:00:00Z", "2026-10-20T03:30:00Z", {"close": "resolved"}),
    (905, None, "UnauthorizedAccess:EC2/SSHBruteForce", 5, Q0, Q1, {"close": "ours"}),
    (1080, "combined", "UnauthorizedAccess:EC2/SSHBruteForce", 5,
     "2026-01-13T04:10:00Z", "2026-10-20T03:30:00Z", {"close": "resolved"}),
    (1230, None, "Recon:EC2/PortProbeUnprotectedPort", 2, Q0, Q1, {"close": "unsure_closed"}),
    (1370, "demo", "Discovery:S3/MaliciousIPCaller", 5, "2026-01-13T04:19:00Z", "2026-01-13T04:30:00Z",
     {"close": "ours"}),
    # 어제보다 앞: 14일 추세·경보 목록용
    (60 * 30, "free", "Recon:EC2/PortProbeUnprotectedPort", 5, "2026-10-20T03:00:00Z", "2026-10-20T03:30:00Z",
     {"close": "resolved"}),
    (60 * 50, None, "Recon:EC2/PortProbeUnprotectedPort", 2, Q0, Q1, {"close": "resolved"}),
    (60 * 75, "demo", "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS", 8,
     "2026-01-13T04:19:00Z", "2026-01-13T04:41:00Z", {"close": "resolved"}),
    (60 * 150, None, "UnauthorizedAccess:EC2/SSHBruteForce", 5, Q0, Q1, {"close": "ours"}),
]


def _event(i: int, typ: str, sev: float, first: str, last: str, account: str) -> dict:
    d = json.loads(json.dumps(GD))
    d["id"] = f"board-demo-{i:02d}"
    d["account"] = account
    det = d["detail"]
    det.update(id=f"boarddemo{i:02d}", accountId=account, type=typ, severity=sev, createdAt=first, updatedAt=last,
               title=typ.split("/")[-1].split(".")[0])
    det["service"].update(eventFirstSeen=first, eventLastSeen=last)
    return d


def seed(out: str | Path, account: str = "111122223333", now: datetime | None = None, orgs: str | None = None) -> list[Path]:
    """out(조직 경보 폴더, orgs를 주면 경보 루트)에 PLAN대로 경보를 만든다. 만든 경보 폴더 목록."""
    now = now or datetime.now(timezone.utc)
    saved = dict(normalize.SYSLOG)
    normalize.SYSLOG["year"] = 2026
    made = []
    try:
        for i, (mins, logs, typ, sev, first, last, act) in enumerate(PLAN):
            t = (now - timedelta(minutes=mins)).replace(microsecond=0)
            ev = _event(i, typ, sev, first, last, account)
            res = al.handle(al.parse_event(ev), al.Options(logs=[str(ROOT / "samples" / logs)] if logs else [], out=str(out),
                                                           use_ai=False, min_severity="low", orgs=orgs),
                            now=lambda t=t: t)
            p = Path(res["out"])
            made.append(p)
            _act(p, act, t)
    finally:
        normalize.SYSLOG.clear()
        normalize.SYSLOG.update(saved)
    return made


def _act(p: Path, act: dict, t: datetime) -> None:
    d = db.load(p)
    first, _ = bf.actions(d["report"])
    when = t + timedelta(minutes=12)
    done = 0
    if act.get("fw_applied"):  # 방화벽 수정안(보안 그룹·NACL) 하나를 적용했다고 표시
        fw = {c["id"] for x in d["report"].get("results", []) for c in x.get("checks", [])
              if c.get("target") in ("security_group", "nacl", "waf")}
        for a in first:
            if a["id"] in fw and done < act["fw_applied"]:
                db.save_task(p, f"{a['incident']}:{a['id']}", True, now=when, by="censerd001")
                done += 1
    for a in first[done:done + act.get("tasks", 0)]:
        db.save_task(p, f"{a['incident']}:{a['id']}", True, now=when, by="censerd001")
    c = act.get("close")
    if c:
        if c == "unsure_closed":
            db.save_triage(p, "unsure", now=when, by="censerd003")
            db.save_triage(p, "resolved", now=when + timedelta(hours=1), by="censerd001")
        else:
            for a in first:
                db.save_task(p, f"{a['incident']}:{a['id']}", True, now=when, by="censerd001")
            db.save_triage(p, c, now=when + timedelta(minutes=8), by="censerd001")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default="demo_board/alerts")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    out = Path(a.out)
    if out.exists():
        if not a.force:
            print(f"{out}이(가) 이미 있습니다. 다시 만들려면 --force", file=sys.stderr)
            return 1
        shutil.rmtree(out)
    made = seed(out)
    print(f"경보 {len(made)}개를 {out}에 만들었습니다.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
