#!/usr/bin/env python3
"""B1 예비 실험: 정상 기준선으로 정찰류 웹 경보를 '평소 작업'으로 내리면 오탐이 얼마나 줄고 공격을 얼마나 놓치나.

계획(데이터 받기 전에 고정): reports/public/holdout_plan_2026-11-25.json 의 B1. 제품 코드(logsight/)는 바꾸지 않는다.

  1) PC에서 날짜별로 뽑기(표준 라이브러리만):
       python scripts/public/eclog_extract_days.py eclog.zip 2019-12-01 2019-12-21 days/
  2) 변환(21일 전체에서 IpId→가짜 주소 대응을 같게 유지):
       python scripts/public/eval_baseline_suppress.py convert days/ data/public/eclog_full/
  3) 측정:
       python scripts/public/eval_baseline_suppress.py measure data/public/eclog_full/ \
           --out reports/public/baseline_b1_eclog.json

결과 JSON에는 숫자만 넣는다(원본 줄·IP 없음).
"""
from __future__ import annotations

import argparse
import csv
import gzip
import json
import math
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import unquote_plus

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts" / "public"))

from eclog_to_combined import apache_time, columns, fake_ip, q  # noqa: E402
from logsight.maturity import experimental_rules  # noqa: E402
from logsight.web.webdetect import _seg_shape, run_web_detections  # noqa: E402
from logsight.web.webpipeline import load_events  # noqa: E402
from logsight.web.webprofile import SiteProfile  # noqa: E402

PLAN = ROOT / "reports" / "public" / "holdout_plan_2026-11-25.json"
BASELINE = (date(2019, 12, 1), date(2019, 12, 14))
EVAL = (date(2019, 12, 15), date(2019, 12, 21))
MIN_DAYS = 7  # 기준 14일 중 7일 이상 나타난 IP
SCOPE = {"WEBLOG_SCANNER", "WEBLOG_ENUM_404", "WEBLOG_SENSITIVE_FILE", "WEBLOG_ROBOTS_HIDDEN", "WEBLOG_DIR_LISTING"}

# ---- S7.review_rule A1~A3을 그대로 옮긴 것(계획의 문자열 목록) ----
A1 = re.compile(r"(?i)union(\s|\+|/\*.*?\*/)+(all(\s|\+)+)?select|sleep\s*\(|'\s*or\s*'?1'?\s*=\s*'?1|\.\./|\.\.\\|/etc/passwd"
                r"|\$\(|;\s*wget|\|\s*sh\b|\(\)\s*\{")
RFI = re.compile(r"(?i)=(https?|ftp)://([^/&?#]+)")
A2 = re.compile(r"(?i)sqlmap|nikto|nmap|masscan|zgrab|nuclei|dirbuster|gobuster|wpscan|acunetix")
A3 = re.compile(r"(?i)^/(wp-login\.php|xmlrpc\.php|phpmyadmin|\.env|\.git/|cgi-bin/|hnap1|boaform|actuator)")
LINE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3})')


def days(lo: date, hi: date) -> list[date]:
    return [lo + timedelta(n) for n in range((hi - lo).days + 1)]


def upper95(k: int, n: int) -> float | None:
    if n <= 0:
        return None
    z, p = 1.96, k / n
    d = 1 + z * z / n
    return (p + z * z / (2 * n) + z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / d


# ------------------------------------------------------------------ convert
def convert(src: Path, dst: Path) -> dict:
    dst.mkdir(parents=True, exist_ok=True)
    seen: dict[str, int] = {}
    counts = {}
    for d in days(BASELINE[0], EVAL[1]):
        p = src / f"eclog_{d.isoformat()}.csv.gz"
        if not p.exists():
            raise SystemExit(f"없음: {p}")
        n = 0
        with gzip.open(p, "rt", encoding="utf-8", newline="") as f, open(dst / f"access_{d.isoformat()}.log", "w",
                                                                          encoding="utf-8") as out:
            r = csv.reader(f)
            col = columns(next(r))
            g = lambda row, k, dv="-": (row[col[k]] if k in col and col[k] < len(row) and row[col[k]] != "" else dv)  # noqa: E731
            for row in r:
                if not row:
                    continue
                proto = g(row, "proto", "HTTP/1.1")
                if not proto.upper().startswith("HTTP"):
                    proto = f"HTTP/{proto}"
                out.write(f'{fake_ip(g(row, "ip"), seen)} - - [{apache_time(g(row, "time"))}] '
                          f'"{g(row, "method")} {q(g(row, "uri"))} {proto}" {g(row, "status")} {g(row, "bytes", "0")} '
                          f'"{q(g(row, "referer"))}" "{q(g(row, "ua"))}"\n')
                n += 1
        counts[d.isoformat()] = n
    return counts


# ------------------------------------------------------------------ baseline
def baseline_index(folder: Path) -> tuple[dict[str, set[str]], set[tuple[str, str]]]:
    """기준 기간: IP별 나타난 날, (IP, 경로 모양) 집합. 규칙과 무관하게 모든 요청으로 만든다."""
    ip_days: dict[str, set[str]] = defaultdict(set)
    ip_shape: set[tuple[str, str]] = set()
    for d in days(*BASELINE):
        with open(folder / f"access_{d.isoformat()}.log", encoding="utf-8", errors="replace") as f:
            for line in f:
                m = LINE.match(line)
                if not m:
                    continue
                ip, path = m.group(1), m.group(4).split("?", 1)[0]
                ip_days[ip].add(d.isoformat())
                ip_shape.add((ip, _seg_shape(path)))
    return ip_days, ip_shape


# ------------------------------------------------------------------ label (A1~A3)
def label(e, always_4xx: set[str]) -> str | None:
    path = e.extra.get("path", "")
    target = unquote_plus(unquote_plus(path + "?" + e.extra.get("query", "")))
    ua = e.extra.get("ua", "")
    if A1.search(target):
        return "A1"
    m = RFI.search(target)
    if m:
        return "A1"
    if A2.search(ua):
        return "A2"
    if A3.search(path) and path.lower() in always_4xx:
        return "A3"
    return None


def precheck(events) -> dict:
    c = Counter(e.src_ip for e in events)
    n = sum(c.values())
    top = c.most_common(1)[0][1] / n if n else 1
    return {"distinct_ips": len(c), "top_share": round(top, 4), "pass": len(c) >= 100 and top <= 0.5}


def measure_day(folder: Path, d: date, ip_days, ip_shape, exp: set[str]) -> dict:
    prof = SiteProfile(name=f"EClog {d}", log_paths={"access": [str(folder / f"access_{d.isoformat()}.log")]},
                       year=2019, trusted_ips=[])
    events, _ = load_events(prof)
    access = [e for e in events if e.source == "access"]
    pc = precheck(access)
    if not pc["pass"]:
        return {"day": d.isoformat(), "precheck": pc, "skipped": True}
    # A3의 '늘 404·403': 그날 그 경로의 응답이 모두 404·403
    st_by_path: dict[str, set[str]] = defaultdict(set)
    for e in access:
        st_by_path[e.extra.get("path", "").lower()].add(str(e.extra.get("status", "")))
    always_4xx = {p for p, s in st_by_path.items() if s and s <= {"404", "403"}}

    findings = run_web_detections(events, prof)
    by_ref = {e.raw_ref: e for e in access}
    rules: dict[str, set[str]] = defaultdict(set)
    for f in findings:
        for e in f.events:
            if e.raw_ref in by_ref:
                rules[e.raw_ref].add(f.rule)

    def tally(refs: set[str]) -> dict:
        lab = {r: label(by_ref[r], always_4xx) for r in refs}
        attack = {r for r, v in lab.items() if v}
        fp = refs - attack
        sup = set()
        for r in refs:
            e = by_ref[r]
            if (rules[r] <= SCOPE and len(ip_days.get(e.src_ip, ())) >= MIN_DAYS
                    and (e.src_ip, _seg_shape(e.extra.get("path", ""))) in ip_shape):
                sup.add(r)
        return {
            "flagged_lines": len(refs),
            "attack_lines": len(attack),
            "attack_by_reason": dict(Counter(lab[r] for r in attack)),
            "fp_lines": len(fp),
            "fp_by_rule": dict(Counter(x for r in fp for x in rules[r]).most_common()),
            "suppressed_lines": len(sup),
            "fp_after": len(fp - sup),
            "fp_after_by_rule": dict(Counter(x for r in fp - sup for x in rules[r]).most_common()),
            "attack_suppressed": len(attack & sup),
            "attack_suppressed_by_rule": dict(Counter(x for r in attack & sup for x in rules[r]).most_common()),
            "attack_suppressed_by_reason": dict(Counter(lab[r] for r in attack & sup)),
        }

    all_refs = set(rules)
    stable_refs = {r for r, rs in rules.items() if rs - exp}
    return {"day": d.isoformat(), "precheck": pc, "access_lines": len(access),
            "all_rules": tally(all_refs), "stable_only": tally(stable_refs)}


def summarize(day_rows: list[dict], key: str) -> dict:
    rows = [r for r in day_rows if not r.get("skipped")]
    s = Counter()
    for r in rows:
        t = r[key]
        for k in ("flagged_lines", "attack_lines", "fp_lines", "suppressed_lines", "fp_after", "attack_suppressed"):
            s[k] += t[k]
    n = sum(r["access_lines"] for r in rows)
    normal = n - s["attack_lines"]
    out = dict(s)
    out.update({
        "access_lines": n,
        "fp_rate_before": s["fp_lines"] / normal if normal else None,
        "fp_rate_before_upper95": upper95(s["fp_lines"], normal),
        "fp_rate_after": s["fp_after"] / normal if normal else None,
        "fp_rate_after_upper95": upper95(s["fp_after"], normal),
        "fp_reduction": (1 - s["fp_after"] / s["fp_lines"]) if s["fp_lines"] else None,
        "attack_suppressed_share": (s["attack_suppressed"] / s["attack_lines"]) if s["attack_lines"] else None,
    })
    return out


def judge(sm: dict) -> str:
    red, att = sm["fp_reduction"], sm["attack_suppressed_share"]
    if red is None:
        return "판단 불가: 오탐 줄이 0"
    ok = red >= 0.5 and (att is None or att <= 0.10)
    return "효과 있음" if ok else "효과 없음 또는 위험"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("convert")
    c.add_argument("src")
    c.add_argument("dst")
    m = sub.add_parser("measure")
    m.add_argument("folder")
    m.add_argument("--out", required=True)
    m.add_argument("--meta", help="받은 zip의 md5·날짜별 줄 수 등을 적은 JSON(결과에 그대로 붙임)")
    a = ap.parse_args(argv)
    if a.cmd == "convert":
        print(json.dumps(convert(Path(a.src), Path(a.dst)), indent=1))
        return 0
    folder = Path(a.folder)
    ip_days, ip_shape = baseline_index(folder)
    exp = experimental_rules()
    rows = []
    for d in days(*EVAL):
        r = measure_day(folder, d, ip_days, ip_shape, exp)
        rows.append(r)
        print(d, json.dumps({k: r[k] for k in r if k in ("precheck", "skipped")} |
                            ({"all": r["all_rules"]["fp_lines"], "after": r["all_rules"]["fp_after"],
                              "atk_sup": r["all_rules"]["attack_suppressed"]} if "all_rules" in r else {})))
    res = {
        "plan": "B1",
        "plan_file_commit": subprocess.run(["git", "-C", str(ROOT), "log", "-1", "--format=%h", "--", str(PLAN)],
                                           capture_output=True, text=True).stdout.strip(),
        "engine_commit": subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
                                        capture_output=True, text=True).stdout.strip(),
        "baseline_period": [x.isoformat() for x in BASELINE],
        "eval_days": [x.isoformat() for x in EVAL],
        "baseline_ips": len(ip_days),
        "baseline_ips_7days_or_more": sum(1 for v in ip_days.values() if len(v) >= MIN_DAYS),
        "suppress_scope": sorted(SCOPE),
        "experimental_rules": sorted(exp),
        "days": rows,
        "total_all_rules": summarize(rows, "all_rules"),
        "total_stable_only": summarize(rows, "stable_only"),
    }
    res["judge_all_rules"] = judge(res["total_all_rules"])
    res["judge_stable_only"] = judge(res["total_stable_only"])
    if a.meta:
        res["input"] = json.loads(Path(a.meta).read_text(encoding="utf-8"))
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(res, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({k: res[k] for k in ("total_all_rules", "total_stable_only", "judge_all_rules",
                                          "judge_stable_only")}, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
