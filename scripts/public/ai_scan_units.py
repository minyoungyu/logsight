#!/usr/bin/env python3
"""S8 AI 측정 단위 목록을 만든다(비용 없음: 규칙만).

  python scripts/public/ai_scan_units.py --data data/public --out reports/public/ai_scan_s8/units.json

- AIT v1 웹서버 4대, AIT v2 8개 테스트베드 intranet_server는 모두 넣는다.
- CAM-LDS는 attacker를 뺀 모든 호스트 중 규칙이 사건을 1개 이상 만든 호스트만 넣는다(계획 units.CAMLDS).
  사건 0개 호스트는 AI를 부르지 않으므로 규칙 결과와 같아 따로 적기만 한다.
- 기존 eval_camlds 결과가 없는 CAM-LDS 호스트는 정답(흔적 있는 단계)을 위해 eval_camlds.py를 돌려
  reports/public/ai_scan_s8/truth_camlds/에 둔다.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from eval_ai_scan import profile_of  # noqa: E402
from summarize_ai_scan import OLD  # noqa: E402
from logsight.web.webpipeline import assess  # noqa: E402

AIT1 = ["mail.cup.com", "mail.spiral.com", "mail.insect.com", "mail.onion.com"]
AIT2 = ["russellmitchell", "santos", "fox", "harrison", "shaw", "wardbeck", "wheeler", "wilson"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(ROOT / "data/public"))
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    data = Path(a.data)
    td = ROOT / "reports/public/ai_scan_s8/truth_camlds"
    td.mkdir(parents=True, exist_ok=True)
    units = [f"ait1:{h}" for h in AIT1] + [f"ait2:{t}" for t in AIT2]
    zero, nologs = [], []
    for scen in sorted(p.name for p in (data / "camlds").iterdir() if p.is_dir()):
        for host in sorted(p.name for p in (data / "camlds" / scen).iterdir() if p.is_dir() and p.name != "attacker"):
            unit = f"camlds:{scen}/{host}"
            if not (ROOT / "reports/public/camlds_s8" / f"{scen}__{host}.json").exists() and (scen, host) not in OLD \
                    and not (td / f"{scen}__{host}.json").exists():
                subprocess.run([sys.executable, str(ROOT / "scripts/public/eval_camlds.py"), str(data / "camlds" / scen),
                                host, str(td / f"{scen}__{host}.json")], check=False, capture_output=True)
            r = assess(profile_of(unit, data), top=10, use_ai=False)
            if r["n_events"] == 0:
                nologs.append(unit)
            elif r["n_groups"] == 0:
                zero.append(unit)
            else:
                units.append(unit)
            print(unit, r["n_events"], r["n_groups"], flush=True)
    Path(a.out).write_text(json.dumps({"units": units, "camlds_zero_incident": zero, "camlds_no_logs": nologs},
                                      ensure_ascii=False, indent=1))
    print(f"단위 {len(units)}개, 사건 0개 {len(zero)}, 로그 없음 {len(nologs)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
