"""S9 측정 공용: 접근·auth 로그 파일을 LogFinder 웹 파이프라인에 넣고, 줄(파일:줄번호)마다 붙은 규칙을 돌려준다.
엔진은 고치지 않고 공개 함수만 부른다(load_events, run_web_detections)."""
from __future__ import annotations

import collections
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from logsight.web.webdetect import run_web_detections  # noqa: E402
from logsight.web.webpipeline import load_events  # noqa: E402
from logsight.web.webprofile import SiteProfile  # noqa: E402


def run_web(paths: dict[str, list[str]], year: int | None = None, name: str = "s9", own_hosts=("127.0.0.1", "localhost")):
    """paths = {"access": [...], "auth": [...], "weberror": [...]} → (events, findings, ref_rules, parsed_refs)"""
    p = SiteProfile(name=name, log_paths=paths, own_hosts=list(own_hosts), year=year)
    ev, st = load_events(p)
    fs = run_web_detections(ev, p)
    ref_rules: dict[str, set[str]] = collections.defaultdict(set)
    for f in fs:
        for e in f.events:
            ref_rules[e.raw_ref].add(f.rule)
    return ev, fs, ref_rules, {e.raw_ref for e in ev}, st


def wilson(k: int, n: int, z: float = 1.96) -> list[float]:
    if n == 0:
        return [0.0, 0.0]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0, c - h), 4), round(min(1, c + h), 4)]


def ratio(k: int, n: int) -> dict:
    return {"k": k, "n": n, "rate": round(k / n, 4) if n else None, "ci95": wilson(k, n)}
