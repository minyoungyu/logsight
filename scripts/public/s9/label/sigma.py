"""SigmaHQ 규칙 중 웹서버(category: webserver, service: apache·nginx) 규칙을 읽어 접근 로그 한 줄을 판정한다.
LogFinder 규칙과 무관한 외부 판정기다. 필드는 Sigma 관례대로 cs-uri-query=경로+쿼리 전체, cs-uri-stem=경로,
cs-method, sc-status, cs-user-agent, cs-referer로 맞춘다. 값은 원문과 URL 디코딩한 것 둘 다에 견준다.
지원: contains·startswith·endswith·all·re 수식어, 와일드카드(* ?), 조건식(and·or·not·괄호·1 of·all of).
level이 medium 이상인 규칙만 쓴다. 지원하지 않는 수식어(base64offset 등)가 있는 규칙은 건너뛴다."""
from __future__ import annotations

import fnmatch
import glob
import re
from urllib.parse import unquote_plus

import yaml

LEVELS = {"medium", "high", "critical"}
FIELD = {"cs-uri-query": "uri", "c-uri": "uri", "cs-uri": "uri", "c-uri-query": "uri", "cs-uri-stem": "path",
         "cs-method": "method", "sc-status": "status", "cs-user-agent": "ua", "c-useragent": "ua",
         "cs-referer": "ref"}


def _matcher(val, mods):
    if val is None:
        return lambda s: s == ""
    v = str(val)
    if "re" in mods:
        rx = re.compile(v, re.I)
        return lambda s: bool(rx.search(s))
    lv = v.lower()
    if "contains" in mods:
        return lambda s: lv in s
    if "startswith" in mods:
        return lambda s: s.startswith(lv)
    if "endswith" in mods:
        return lambda s: s.endswith(lv)
    if "*" in lv or "?" in lv:
        rx = re.compile(fnmatch.translate(lv), re.S)
        return lambda s: bool(rx.match(s))
    return lambda s: s == lv


def _item(spec):
    """선택 항목(dict 또는 dict 목록 또는 키워드 목록) → 판정 함수(rec)."""
    if isinstance(spec, list) and spec and all(isinstance(x, dict) for x in spec):
        fs = [_item(x) for x in spec]
        return lambda rec: any(f(rec) for f in fs)
    if isinstance(spec, (list, str)):  # 키워드: 줄 전체에서 찾기
        kws = [str(k).lower() for k in (spec if isinstance(spec, list) else [spec])]
        return lambda rec: any(k.strip("*") in rec["_raw"] for k in kws)
    conds = []
    for key, val in spec.items():
        name, *mods = key.split("|")
        if any(m not in ("contains", "startswith", "endswith", "all", "re") for m in mods):
            raise ValueError("mod")
        if name not in FIELD:
            raise ValueError("field")
        f = FIELD[name]
        vals = val if isinstance(val, list) else [val]
        ms = [_matcher(v, mods) for v in vals]
        if "all" in mods:
            conds.append(lambda rec, f=f, ms=ms: all(any(m(x) for x in rec[f]) for m in ms))
        else:
            conds.append(lambda rec, f=f, ms=ms: any(m(x) for m in ms for x in rec[f]))
    return lambda rec: all(c(rec) for c in conds)


def _cond(expr: str, sel: dict):
    toks = re.findall(r"\(|\)|[\w*]+", expr)
    pos = 0

    def group(pat):
        names = [n for n in sel if fnmatch.fnmatch(n, pat)] if pat != "them" else list(sel)
        return [sel[n] for n in names]

    def atom():
        nonlocal pos
        t = toks[pos]; pos += 1
        if t == "not":
            a = atom(); return lambda r: not a(r)
        if t == "(":
            e = orx(); pos += 1; return e
        if t in ("1", "all") and pos < len(toks) and toks[pos] == "of":
            pos += 1; fs = group(toks[pos]); pos += 1
            return (lambda r: any(f(r) for f in fs)) if t == "1" else (lambda r: all(f(r) for f in fs))
        f = sel[t]
        return f

    def andx():
        nonlocal pos
        a = atom()
        while pos < len(toks) and toks[pos] == "and":
            pos += 1; b = atom(); a = (lambda x, y: lambda r: x(r) and y(r))(a, b)
        return a

    def orx():
        nonlocal pos
        a = andx()
        while pos < len(toks) and toks[pos] == "or":
            pos += 1; b = andx(); a = (lambda x, y: lambda r: x(r) or y(r))(a, b)
        return a
    return orx()


def load(sigma_dir: str):
    rules, skipped = [], 0
    for f in sorted(glob.glob(sigma_dir + "/rules*/**/*.yml", recursive=True)):
        try:
            d = yaml.safe_load(open(f))
        except Exception:  # noqa: BLE001
            continue
        ls = d.get("logsource") or {}
        if not (ls.get("category") == "webserver" or ls.get("service") in ("apache", "nginx")):
            continue
        if d.get("level") not in LEVELS or d.get("status") == "deprecated":
            continue
        det = dict(d["detection"])
        cond = det.pop("condition")
        det.pop("timeframe", None)
        try:
            sel = {k: _item(v) for k, v in det.items()}
            fn = _cond(cond if isinstance(cond, str) else cond[0], sel)
        except (ValueError, KeyError, IndexError, re.error):
            skipped += 1
            continue
        rules.append((d.get("title", f), d.get("level"), fn))
    return rules, skipped


def judge(rules, method: str, path: str, query: str, status: str, ua: str, ref: str, raw: str) -> list[str]:
    uri = path + ("?" + query if query else "")
    two = lambda s: list({(s or "").lower(), unquote_plus(s or "").lower()})
    rec = {"uri": two(uri), "path": two(path), "method": [(method or "").lower()], "status": [str(status)],
           "ua": two(ua), "ref": two(ref), "_raw": raw.lower() + " " + unquote_plus(raw).lower()}
    return [t for t, lv, fn in rules if fn(rec)]
