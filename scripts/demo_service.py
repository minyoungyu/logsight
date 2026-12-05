"""로그인 웹서비스 시연 준비(사양서 FR-37~40): 조직 2개, 경보, 구성원 계정을 한 폴더에 만든다.

    python scripts/demo_service.py --out demo_service
    # 끝에 찍히는 명령으로 서버를 띄운다(아래와 같음)
    LOGSIGHT_DB=demo_service/accounts.db LOGSIGHT_ORGS=demo_service/orgs.json \\
      LOGSIGHT_ALERTS_DIR=demo_service/alerts uvicorn app:app --port 8000

- 조직: 한빛쇼핑몰(hanbit-shop, AWS 111122223333) · 보안동아리 실습팀(security-club, 444455556666). 계정 번호는 문서용 예시 값이다.
- 경보: samples/alerts의 GuardDuty 경보를 샘플 로그로 실제 분석한 것(AI 끔). 한빛쇼핑몰은 팀 현황판 시연용으로 지난 24시간
  경보 18개(scripts/demo_board.py, 받은 시각은 만드는 순간 기준), 동아리는 하나.
- 구성원: censerd001(한빛 관리자·동아리 보기), censerd002(한빛 보기 전용), censerd004(동아리 관리자), censerd003(한빛 처리 가능, 퇴사 시연용).
  비밀번호는 실행할 때마다 무작위로 만들어 화면에만 찍는다(파일·저장소에 남기지 않음). 시연 편의를 위해 첫 로그인 때 바꾸지 않게 만든다.
- 이미 폴더가 있으면 멈춘다(--force로 지우고 다시 만듦).

시연 흐름(5분 발표용): ① censerd001로 로그인 → 경보 확인 ② 구성원 화면에서 censerd003 '계정 끄기'
③ 다른 브라우저(시크릿 창)에 미리 로그인해 둔 censerd003 화면을 새로 고치면 바로 로그인 화면 ④ 감사 기록에 남은 것 보이기.
"""
from __future__ import annotations

import argparse
import json
import secrets
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from logsight import accounts, normalize, tenants  # noqa: E402
from logsight import alert as al  # noqa: E402

sys.path.insert(0, str(ROOT / "scripts"))
import demo_board  # noqa: E402

ORGS = {"orgs": [{"id": "hanbit-shop", "name": "한빛쇼핑몰", "aws_accounts": ["111122223333"]},
                 {"id": "security-club", "name": "보안동아리 실습팀", "aws_accounts": ["444455556666"]}],
        "members": []}
PEOPLE = [("censerd001@hanbit.example", "censerd001", "expert", {"hanbit-shop": "admin", "security-club": "viewer"}),
          ("censerd002@hanbit.example", "censerd002", "simple", {"hanbit-shop": "viewer"}),
          ("censerd004@club.example", "censerd004", "expert", {"security-club": "admin"}),
          ("censerd003@hanbit.example", "censerd003", "simple", {"hanbit-shop": "triage"})]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default="demo_service")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    out = Path(a.out)
    if out.exists():
        if not a.force:
            print(f"{out}이(가) 이미 있습니다. 다시 만들려면 --force", file=sys.stderr)
            return 1
        shutil.rmtree(out)
    out.mkdir(parents=True)
    orgs = out / "orgs.json"
    orgs.write_text(json.dumps(ORGS, ensure_ascii=False, indent=1), encoding="utf-8")
    alerts = out / "alerts"
    ev = json.loads((ROOT / "samples/alerts/guardduty_event.json").read_text(encoding="utf-8"))
    saved = dict(normalize.SYSLOG)
    normalize.SYSLOG["year"] = 2026
    try:
        # 한빛쇼핑몰: 팀 현황판(FR-42) 시연용으로 지난 24시간 경보 여러 개(scripts/demo_board.py)
        demo_board.seed(alerts, account="111122223333", orgs=str(orgs))
        e = {**ev, "account": "444455556666", "detail": {**ev["detail"], "id": "club-1", "accountId": "444455556666"}}
        al.handle(al.parse_event(e), al.Options(logs=[str(ROOT / "samples/demo")], out=str(alerts), use_ai=False,
                                                orgs=str(orgs)))
    finally:
        normalize.SYSLOG.clear()
        normalize.SYSLOG.update(saved)
    acc = accounts.Accounts(out / "accounts.db", tenants.load(orgs).orgs)
    print("시연 계정(이 화면에만 나옵니다):")
    for email, name, view, roles in PEOPLE:
        pw = "demo-" + secrets.token_urlsafe(9)
        u, _ = acc.create(email, name, pw, view=view, must_change=False, actor="demo_service")
        for o, r in roles.items():
            acc.set_role(u.id, o, r)
        print(f"  {name:4} {email:22} {pw}   " + ", ".join(f"{o}:{tenants.ROLES[r]}" for o, r in roles.items()))
    print("\n서버 띄우기:")
    print(f"  LOGSIGHT_DB={out}/accounts.db LOGSIGHT_ORGS={orgs} LOGSIGHT_ALERTS_DIR={alerts} "
          "uvicorn app:app --host 127.0.0.1 --port 8000")
    print("  → http://127.0.0.1:8000/login")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
