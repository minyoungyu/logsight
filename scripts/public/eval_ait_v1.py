#!/usr/bin/env python3
"""AIT-LDS v1.1 웹서버 4대를 AIT v2와 같은 방식(eval_ait.line_level)으로 잰다(S8, 엔진 고정).

  python scripts/public/eval_ait_v1.py --data data/public/ait1 --out reports/public/ait_v1_s8.json [--col 2]

라벨: labels/<서버>/... 줄마다 "시간기준,유사도기준". 기본은 첫 번째 열(--col 1).
단계 대응(엔진 출력을 보기 전에 정함, reports/public/holdout_plan_2026-11-29.json AITv1):
nikto=nikto, smtp_user_enum=vrfy, hydra=hydra, webshell_upload=upload·mail-curl, webshell_cmd=webshell-*.
데이터셋: Landauer et al. 2020, doi:10.5281/zenodo.4264796 (CC BY-NC-SA 4.0, 비상업 평가에만).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_ait  # noqa: E402
from logsight.web.webprofile import SiteProfile  # noqa: E402

HOSTS = ["mail.cup.com", "mail.spiral.com", "mail.insect.com", "mail.onion.com"]
STEP_OF = {"nikto": "nikto", "vrfy": "smtp_user_enum", "hydra": "hydra", "upload": "webshell_upload",
           "mail-curl": "webshell_upload"}
eval_ait.STEPS = ["nikto", "smtp_user_enum", "hydra", "webshell_upload", "webshell_cmd"]


def step(label: str) -> str:
    return "webshell_cmd" if label.startswith("webshell-") else STEP_OF.get(label, "other")


def profile(data: Path, host: str) -> SiteProfile:
    d = data / "data" / host
    return SiteProfile(name=f"AIT-LDS v1.1 {host}",
                       log_paths={"access": [str(d / "apache2" / "*access.log")],
                                  "weberror": [str(d / "apache2" / "*error.log")],
                                  "auth": [str(d / "auth.log")]},
                       own_hosts=["127.0.0.1", "localhost", host], year=2020)


def labels(data: Path, host: str, col: int) -> dict[str, list[str]]:
    out = {}
    for lp in (data / "labels" / host).rglob("*"):
        if not lp.is_file():
            continue
        name = lp.name
        for i, line in enumerate(lp.read_text(errors="replace").splitlines(), 1):
            parts = line.strip().split(",")
            lab = parts[col - 1] if len(parts) >= col else "0"
            if lab and lab != "0":
                out[f"{name}:{i}"] = [step(lab), lab]
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--col", type=int, default=1)
    a = ap.parse_args()
    data = Path(a.data)
    res = {"dataset": "AIT-LDS v1.1", "doi": "10.5281/zenodo.4264796", "license": "CC BY-NC-SA 4.0",
           "label_column": a.col, "hosts": {}}
    for h in HOSTS:
        p = profile(data, h)
        lab = labels(data, h, a.col)
        res["hosts"][h] = {"line_level": eval_ait.line_level(p, lab), "ip_level": eval_ait.ip_level(p, lab)}
        ll = res["hosts"][h]["line_level"]
        print(h, "steps", {k: v["step_detected"] for k, v in ll["steps"].items()},
              "fp", ll["fp"], "/", ll["fp"] + ll["tn"], "recall", ll["recall"])
    Path(a.out).write_text(json.dumps(res, ensure_ascii=False, indent=1, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
