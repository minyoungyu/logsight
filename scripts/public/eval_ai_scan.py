#!/usr/bin/env python3
"""S8 AI 측정: 웹서버 데이터에 `scan` 경로(webpipeline.assess, top=10, use_ai=True)의 Haiku 판정을 잰다.

  env -u ANTHROPIC_BASE_URL ANTHROPIC_API_KEY="$LOGSIGHT_ANTHROPIC_KEY" \
    python scripts/public/eval_ai_scan.py --run 1 --units ait1:mail.cup.com ait2:russellmitchell camlds:scenario_5/videoserver \
      --out reports/public/ai_scan_s8/run1 [--budget 3.0] [--per-call 0.01]

계획: reports/public/holdout_plan_2026-11-29.json의 "AI" 칸(출력을 보기 전에 고정).
- 같은 단위를 규칙만(use_ai=False, 비용 없음)으로도 돌려 최종 판정을 나란히 적는다.
- 엔진(logsight/)과 프롬프트는 고치지 않는다. 비용 장부를 위해 _call_claude만 감싸 토큰을 센다.
- 예산: 호출 1회 비용이 --per-call을 넘거나 누적(장부 파일 기준)이 --budget에 닿으면 즉시 멈춘다.
단가: claude-haiku-5-5 입력 $0.10, 출력 $0.50 / 100만 토큰(100K 토큰 이하 프롬프트).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_ait  # noqa: E402
import eval_ait_v1  # noqa: E402
from logsight import aisend  # noqa: E402
from logsight.web import webanalyze  # noqa: E402
from logsight.web.webpipeline import assess  # noqa: E402
from logsight.web.webprofile import SiteProfile  # noqa: E402

PRICE_IN, PRICE_OUT = 0.10e-6, 0.50e-6
BREACH = {"breached", "likely_breached"}


class BudgetStop(BaseException):
    """Exception이 아니므로 analyze_web의 except에 잡히지 않고 끝까지 올라온다."""


def camlds_profile(root: Path, victim: str) -> SiteProfile:
    # eval_camlds.py와 같은 경로·설정
    logs = root / victim / "logs"
    year = 2025
    for line in (root / "attacker/logs/attackmate.log").read_text(errors="replace").splitlines():
        if line[:4].isdigit():
            year = int(line[:4])
            break
    return SiteProfile(name=f"CAM-LDS {root.name}/{victim}",
                       log_paths={"access": [str(logs / "access.log*"), str(logs / "log/apache2/*access.log*")],
                                  "weberror": [str(logs / "error.log*")],
                                  "auth": [str(logs / "log/auth.log*")]},
                       own_hosts=["127.0.0.1", "localhost"], year=year)


def profile_of(unit: str, data: Path) -> SiteProfile:
    kind, name = unit.split(":", 1)
    if kind == "ait1":
        return eval_ait_v1.profile(data / "ait1", name)
    if kind == "ait2":
        return eval_ait.host_profile(data / "ait" / name, "intranet_server")
    if kind == "camlds":
        scen, host = name.split("/")
        return camlds_profile(data / "camlds" / scen, host)
    raise SystemExit(f"모르는 단위: {unit}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", type=int, required=True)
    ap.add_argument("--units", nargs="+", required=True)
    ap.add_argument("--data", default=str(ROOT / "data/public"))
    ap.add_argument("--out", required=True)
    ap.add_argument("--ledger", default=str(ROOT / "reports/public/ai_scan_s8/_spend.json"))
    ap.add_argument("--budget", type=float, default=3.0)
    ap.add_argument("--per-call", type=float, default=0.01)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    ledger_p = Path(a.ledger)
    ledger = json.loads(ledger_p.read_text()) if ledger_p.exists() else {"calls": 0, "input_tokens": 0,
                                                                         "output_tokens": 0, "usd": 0.0}
    aisend.QUIET = True
    real_call = webanalyze._call_claude
    state = {"max_call_usd": 0.0}

    def counted(payload, model):
        if not model.startswith("claude-haiku"):
            raise BudgetStop(f"Haiku가 아닌 모델 호출 시도: {model}")
        if ledger["usd"] >= a.budget:
            raise BudgetStop(f"누적 ${ledger['usd']:.4f} ≥ 예산 ${a.budget}")
        report, usage = real_call(payload, model)
        usd = usage["input_tokens"] * PRICE_IN + usage["output_tokens"] * PRICE_OUT
        usage["usd"] = round(usd, 6)
        ledger["calls"] += 1
        ledger["input_tokens"] += usage["input_tokens"]
        ledger["output_tokens"] += usage["output_tokens"]
        ledger["usd"] = round(ledger["usd"] + usd, 6)
        ledger_p.parent.mkdir(parents=True, exist_ok=True)
        ledger_p.write_text(json.dumps(ledger, indent=1))
        state["max_call_usd"] = max(state["max_call_usd"], usd)
        if usd > a.per_call:
            raise BudgetStop(f"호출 1회 ${usd:.4f} > ${a.per_call}")
        return report, usage

    webanalyze._call_claude = counted
    stopped = None
    for unit in a.units:
        dest = out / (unit.replace(":", "__").replace("/", "__") + ".json")
        if dest.exists():
            print(f"건너뜀(이미 있음): {unit}")
            continue
        prof = profile_of(unit, Path(a.data))
        t0 = time.time()
        rules = assess(prof, top=10, use_ai=False)
        spent0 = ledger["usd"]
        try:
            ai = assess(prof, top=10, use_ai=True)
        except BudgetStop as e:
            stopped = f"{unit}: {e}"
            print("멈춤:", stopped)
            break
        incs = []
        for r_rule, r_ai in zip(rules["results"], ai["results"]):
            m = r_ai["meta"]
            incs.append({"id": r_ai["incident"]["id"],
                         "rule_verdict": r_rule["report"].get("verdict"),
                         "ai_verdict": r_ai["report"].get("verdict"),
                         "contested": r_ai["report"].get("contested"),
                         "guard": m.get("guard"), "mode": m.get("mode"), "model": m.get("model"),
                         "ai_error": m.get("ai_error"), "usage": m.get("usage"),
                         "validation": m.get("validation"), "payload_chars": m.get("payload_chars"),
                         "summary": r_ai["report"].get("summary", "")[:300]})
        rec = {"unit": unit, "run": a.run, "site": prof.name, "n_events": ai["n_events"],
               "n_groups": ai["n_groups"], "overall_rules": rules["overall_verdict"],
               "overall_ai": ai["overall_verdict"], "incidents": incs,
               "usd": round(ledger["usd"] - spent0, 6), "seconds": round(time.time() - t0, 1),
               "engine": "logsight/ 고정(holdout_plan_2026-11-29.json engine_commit)"}
        dest.write_text(json.dumps(rec, ensure_ascii=False, indent=1))
        calls = sum(1 for i in incs if i["mode"] == "claude")
        errs = sum(1 for i in incs if i["ai_error"])
        print(f"{unit}: 사건 {len(incs)}  호출 {calls} 실패 {errs}  규칙 {rec['overall_rules']} → AI {rec['overall_ai']}"
              f"  ${rec['usd']:.4f}  누적 ${ledger['usd']:.4f}")
    print(f"장부: 호출 {ledger['calls']}  입력 {ledger['input_tokens']}  출력 {ledger['output_tokens']}  "
          f"${ledger['usd']:.4f}  최대 1회 ${state['max_call_usd']:.4f}")
    if stopped:
        (out / "_stopped.txt").write_text(stopped + "\n")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
