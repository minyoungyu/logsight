#!/usr/bin/env python3
"""S8 AI 측정 결과(eval_ai_scan.py 출력)를 계획(holdout_plan_2026-11-29.json "AI")의 지표로 묶는다.

  python scripts/public/summarize_ai_scan.py --runs reports/public/ai_scan_s8/run1 [run2 run3] \
      --out reports/public/ai_scan_s8/summary.json

호스트 정답(라벨만 보고 정함, AI 출력을 보기 전에 고정):
- AIT v1 4대, AIT v2 8개: 모두 침해 성공(계획 truth).
- CAM-LDS: eval_camlds.py 결과의 '흔적 있는 단계'(visible) 전술로 정한다.
  흔적 있는 단계 중 정찰(Reconnaissance)·자원 개발·초기 침투(Initial Access)·빈 칸이 아닌 전술이 하나라도 있으면 침해 성공,
  흔적 있는 단계가 그 전술뿐이면 시도만, 흔적 있는 단계가 없으면 흔적 없음.
"""
from __future__ import annotations

import argparse
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PRE = {"reconnaissance", "resource development", "initial access", ""}
BREACH = {"breached", "likely_breached"}
OLD = {("scenario_1_sudo_pam", "videoserver"): "camlds_s1.json",
       ("scenario_3_ssh_apt", "inetfw"): "camlds_s3_inetfw.json",
       ("scenario_3_ssh_apt", "linuxshare"): "camlds_s3_linuxshare.json",
       ("scenario_3_ssh_apt", "reposerver"): "camlds_s3_reposerver.json",
       ("scenario_4", "inetfw"): "camlds_s4_inetfw.json",
       ("scenario_4", "linuxshare"): "camlds_s4_linuxshare.json",
       ("scenario_4", "reposerver"): "camlds_s4_reposerver.json"}


def wilson(k: int, n: int, z: float = 1.96) -> list[float] | None:
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(c - h, 3), round(c + h, 3)]


def camlds_truth(scen: str, host: str, truth_dir: Path) -> str:
    rep = ROOT / "reports/public"
    cands = [rep / "camlds_s8" / f"{scen}__{host}.json", truth_dir / f"{scen}__{host}.json"]
    if (scen, host) in OLD:
        cands.insert(0, rep / OLD[(scen, host)])
    p = next((c for c in cands if c.exists()), None)
    if p is None:
        return "unknown"
    vis = [s for s in json.loads(p.read_text())["steps"] if s.get("visible")]
    if not vis:
        return "none"
    tac = {t.strip().lower() for s in vis for t in (s.get("tactic") or "").split(",")}
    return "breached" if tac - PRE else "attempt"


def truth_of(unit: str, truth_dir: Path) -> str:
    kind, name = unit.split(":", 1)
    if kind in ("ait1", "ait2"):
        return "breached"
    scen, host = name.split("/")
    return camlds_truth(scen, host, truth_dir)


def group_of(unit: str) -> str:
    kind, name = unit.split(":", 1)
    if kind != "camlds":
        return kind
    return "camlds_s" + name.split("_")[1].split("/")[0]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", nargs="+", required=True)
    ap.add_argument("--truth-dir", default=str(ROOT / "reports/public/ai_scan_s8/truth_camlds"))
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    td = Path(a.truth_dir)
    runs = {}
    for r in a.runs:
        recs = [json.loads(p.read_text()) for p in sorted(Path(r).glob("*.json"))]
        runs[Path(r).name] = {x["unit"]: x for x in recs}
    out = {"plan": "reports/public/holdout_plan_2026-11-29.json AI", "runs": {}}
    for name, recs in runs.items():
        hosts = []
        inc_tot = Counter()
        for unit, x in sorted(recs.items()):
            t = truth_of(unit, td)
            hosts.append({"unit": unit, "group": group_of(unit), "truth": t, "rules": x["overall_rules"],
                          "ai": x["overall_ai"], "n_incidents_top": len(x["incidents"])})
            for i in x["incidents"]:
                inc_tot["incidents"] += 1
                if i["mode"] == "claude":
                    inc_tot["ai_calls"] += 1
                    u = i.get("usage") or {}
                    inc_tot["input_tokens"] += u.get("input_tokens", 0)
                    inc_tot["output_tokens"] += u.get("output_tokens", 0)
                    inc_tot["usd_micro"] += round(u.get("usd", 0) * 1e6)
                    inc_tot["same"] += i["ai_verdict"] == i["rule_verdict"]
                    inc_tot["contested_down"] += bool(i.get("contested"))
                    inc_tot["guard_restored"] += i.get("guard") == "restored"
                    inc_tot["validation_passed"] += bool((i.get("validation") or {}).get("passed"))
                    inc_tot["missing_refs"] += (i.get("validation") or {}).get("evidence_invalid", 0)
                if i.get("ai_error"):
                    inc_tot["ai_error"] += 1
        br = [h for h in hosts if h["truth"] == "breached"]
        neg = [h for h in hosts if h["truth"] in ("none", "attempt")]
        kr = sum(h["rules"] in BREACH for h in br)
        ka = sum(h["ai"] in BREACH for h in br)
        by_group = defaultdict(lambda: [0, 0, 0])
        for h in br:
            g = by_group[h["group"]]
            g[0] += 1
            g[1] += h["rules"] in BREACH
            g[2] += h["ai"] in BREACH
        calls = inc_tot["ai_calls"]
        out["runs"][name] = {
            "hosts": len(hosts), "truth_counts": dict(Counter(h["truth"] for h in hosts)),
            "primary": {"breached_hosts": len(br),
                        "rules_only": {"k": kr, "rate": round(kr / len(br), 3) if br else None, "ci95": wilson(kr, len(br))},
                        "rules_plus_ai": {"k": ka, "rate": round(ka / len(br), 3) if br else None, "ci95": wilson(ka, len(br))}},
            "by_group_breached": {g: {"n": v[0], "rules_only": v[1], "rules_plus_ai": v[2]} for g, v in sorted(by_group.items())},
            "over_call": {"negative_hosts": len(neg),
                          "rules_only": sum(h["rules"] in BREACH for h in neg),
                          "rules_plus_ai": sum(h["ai"] in BREACH for h in neg)},
            "incidents": {"top10_incidents": inc_tot["incidents"], "ai_calls": calls,
                          "ai_error": inc_tot["ai_error"],
                          "same_as_rules": inc_tot["same"], "ai_lower_contested": inc_tot["contested_down"],
                          "guard_restored": inc_tot["guard_restored"],
                          "validation_passed": inc_tot["validation_passed"], "missing_refs": inc_tot["missing_refs"]},
            "cost": {"input_tokens": inc_tot["input_tokens"], "output_tokens": inc_tot["output_tokens"],
                     "usd": round(inc_tot["usd_micro"] / 1e6, 4),
                     "per_call_usd": round(inc_tot["usd_micro"] / 1e6 / calls, 5) if calls else None},
            "host_table": hosts,
        }
    if len(runs) > 1:
        names = list(runs)
        flips = total = 0
        for unit in set.intersection(*(set(runs[n]) for n in names)):
            per = [{i["id"]: i["ai_verdict"] for i in runs[n][unit]["incidents"] if i["mode"] == "claude"} for n in names]
            for iid in set.intersection(*(set(p) for p in per)):
                total += 1
                flips += len({p[iid] for p in per}) > 1
        out["repeat"] = {"runs": names, "incidents_in_all": total, "verdict_changed": flips}
    Path(a.out).write_text(json.dumps(out, ensure_ascii=False, indent=1))
    for n, r in out["runs"].items():
        p = r["primary"]
        print(n, r["truth_counts"], "규칙", p["rules_only"], "AI", p["rules_plus_ai"], "과잉", r["over_call"],
              r["incidents"], r["cost"])
    if "repeat" in out:
        print(out["repeat"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
