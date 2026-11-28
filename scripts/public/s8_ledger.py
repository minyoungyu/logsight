#!/usr/bin/env python3
"""S8 장부: 처음 보는 데이터의 첫 측정 결과만 모아 합친다(고친 뒤 숫자는 넣지 않는다).

  python scripts/public/s8_ledger.py > reports/public/s8_ledger.json
"""
import glob, json, re
from math import sqrt
from pathlib import Path

R = Path(__file__).resolve().parents[2] / "reports" / "public"


def wilson(k, n, z=1.96):
    if not n:
        return None
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d
    h = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(c - h, 4), round(c + h, 4)]


def row(name, k, n, kind, note=""):
    return {"name": name, "hit": k, "total": n, "rate": round(k / n, 4) if n else None, "ci95": wilson(k, n),
            "kind": kind, "note": note}


def ait(files):
    s = d = fp = neg = 0
    for f in files:
        for h in json.load(open(R / f))["hosts"].values():
            ll = h["line_level"]; s += len(ll["steps"]); d += sum(v["step_detected"] for v in ll["steps"].values())
            fp += ll["fp"]; neg += ll["fp"] + ll["tn"]
    return d, s, fp, neg


def camlds(files):
    vis = det = pre = 0; fam = {}
    for f in files:
        x = json.load(open(f))
        v = [st for st in x["steps"] if st["visible"]]
        k = sum(1 for st in v if st["rules"])
        vis += len(v); det += k; pre += x["flag_before_attack"]
        m = re.match(r"scenario_(\d)", x["scenario"]); fk = m.group(1) if m else "?"
        a = fam.setdefault(fk, [0, 0]); a[0] += k; a[1] += len(v)
    return det, vis, pre, fam


out = {"rule": "처음 보는 데이터의 첫 측정만. 고친 뒤(after·dev) 숫자는 제외", "steps": [], "aws_rules": [], "fp": []}
v2 = ["ait_russellmitchell.json", "ait_fox_before_fix.json", "ait_wheeler_before_fix.json", "ait_santos_before_fix.json",
      "ait_harrison_before.json", "ait_shaw_before.json", "ait_wardbeck_before.json", "ait_wilson_before.json"]
d, s, fp, neg = ait(v2)
out["steps"].append(row("AIT-LDS v2 테스트베드 8개(첫 측정)", d, s, "공격 단계"))
out["fp"].append(row("AIT-LDS v2 정상 줄 오탐(8개 합)", fp, neg, "정상 줄 중 표시"))
if (R / "ait_v1_s8.json").exists():
    d, s, fp, neg = ait(["ait_v1_s8.json"])
    out["steps"].append(row("AIT-LDS v1.1 웹서버 4대(S8 새로 잼)", d, s, "공격 단계"))
    out["fp"].append(row("AIT-LDS v1.1 정상 줄 오탐(4대 합)", fp, neg, "정상 줄 중 표시"))
old = sorted(glob.glob(str(R / "camlds_s[134]*.json")))
d, s, pre, fam = camlds(old)
out["steps"].append(row("CAM-LDS 기존 3개 시나리오", d, s, "흔적 있는 단계", f"첫 공격 전 표시 {pre}"))
new = sorted(glob.glob(str(R / "camlds_s8" / "*.json")))
if new:
    d, s, pre, fam = camlds(new)
    out["steps"].append(row(f"CAM-LDS S8 새 시나리오({len({Path(f).name.split('__')[0] for f in new})}개, 호스트 {len(new)}개)", d, s,
                            "흔적 있는 단계", f"첫 공격 전 표시 {pre}"))
    out["camlds_s8_by_family"] = {k: row(f"시나리오 {k} 묶음", a, b, "흔적 있는 단계") for k, (a, b) in sorted(fam.items())}
out["aws_rules"] += [row("Splunk attack_data 52개", 16, 52, "탐지 규칙", "docs/처음보는데이터_측정.md"),
                     row("Splunk attack_data 처음 재는 15개", 9, 15, "탐지 규칙", "docs/공개데이터_개발보류_측정.md"),
                     row("Panther A 반", 20, 64, "탐지 규칙", "panther_ct_A.json judged"),
                     row("Panther B 반", 24, 56, "탐지 규칙", "panther_ct_B.json judged")]
out["aws_rules_note"] = "Invictus 31/35는 규칙을 Stratus 목록으로 만든 뒤라 행동을 이미 알아 합계에서 뺌"
out["fp"].append(row("EClog 실제 로그 하루치(라벨 보정)", 1740, 350674, "정상 줄 중 표시", "reallog_eclog_1day.json"))
for key in ("steps", "aws_rules"):
    k = sum(r["hit"] for r in out[key]); n = sum(r["total"] for r in out[key])
    out[key + "_total"] = row("합계", k, n, out[key][0]["kind"])
print(json.dumps(out, ensure_ascii=False, indent=1))
