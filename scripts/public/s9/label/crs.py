"""OWASP CRS(코어 룰 세트) 규칙 파일을 읽어, 접근 로그 한 줄(요청 주소·User-Agent·Referer)을 CRS 방식으로 판정한다.
LogFinder 규칙과 무관한 외부 판정기다. 실제 ModSecurity를 돌리는 것이 아니라 근사이므로 한계를 함께 적는다.
- 쓰는 것: 913(스캐너)·930(LFI)·931(RFI)·932(RCE)·933(PHP)·934(일반)·941(XSS)·942(SQLi)·944(Java)의
  편집증 수준 1(기본값) 규칙 중 @rx·@pm·@pmFromFile 연산자.
- 안 쓰는 것: libinjection(@detectSQLi·@detectXSS, 942100·941100), 연쇄(chain) 규칙, 본문·쿠키 대상(로그에 없음),
  920·921 프로토콜 규칙(로그에 헤더 전체가 없음).
- 판정: 들어오는 요청 이상 점수(CRITICAL 5, ERROR 4, WARNING 3, NOTICE 2)를 더해 기본 문턱 5 이상이면 공격."""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote_plus

FILES = ("913", "930", "931", "932", "933", "934", "941", "942", "944")
SCORE = {"CRITICAL": 5, "ERROR": 4, "WARNING": 3, "NOTICE": 2}


def _rules_text(path: Path) -> list[str]:
    out, cur = [], ""
    for line in path.read_text(errors="ignore").splitlines():
        s = line.rstrip()
        if s.lstrip().startswith("#") and not cur:
            continue
        if s.endswith("\\"):
            cur += s[:-1] + " "
            continue
        cur += s
        if cur.strip():
            out.append(cur.strip())
        cur = ""
    return out


_HEAD = re.compile(r'^SecRule\s+(\S+)\s+"((?:[^"\\]|\\.)*)"\s+"((?:[^"\\]|\\.)*)"', re.S)


class Rule:
    def __init__(self, rid, targets, op, arg, tfns, sev, tag, data_dir):
        self.id, self.targets, self.tfns, self.score, self.tag = rid, targets, tfns, SCORE.get(sev, 0), tag
        if op == "rx":
            self.match = re.compile(arg).search
        else:
            words = arg.split() if op == "pm" else []
            if op == "pmFromFile":
                for fn in arg.split():
                    p = data_dir / fn
                    if p.exists():
                        words += [w.strip() for w in p.read_text(errors="ignore").splitlines()
                                  if w.strip() and not w.startswith("#")]
            lw = [w.lower() for w in words]
            self.match = lambda s, lw=lw: next((w for w in lw if w in s.lower()), None)


def load(crs_dir: str) -> list[Rule]:
    d = Path(crs_dir) / "rules"
    rules = []
    for f in sorted(d.glob("REQUEST-9*.conf")):
        if f.name[8:11] not in FILES:
            continue
        chained_next = False
        for txt in _rules_text(f):
            m = _HEAD.match(txt)
            if not m:
                continue
            var, opstr, acts = m.groups()
            if chained_next:  # 앞 규칙의 chain 조건: 건너뜀
                chained_next = "chain" in acts.split(",")
                continue
            if "chain" in [a.strip() for a in acts.split(",")]:
                chained_next = True
                continue
            if "paranoia-level/1'" not in acts:
                continue
            om = re.match(r"^(!?)@(\w+)\s*(.*)$", opstr.replace('\\"', '"'), re.S)
            if not om or om.group(1) or om.group(2) not in ("rx", "pm", "pmFromFile"):
                continue
            rid = re.search(r"id:(\d+)", acts)
            sev = re.search(r"severity:'(\w+)'", acts)
            tag = re.search(r"tag:'(attack-[\w-]+)'", acts)
            tfns = re.findall(r"t:(\w+)", acts)
            targets = [t for t in var.split("|") if not t.startswith("!")]
            try:
                rules.append(Rule(int(rid.group(1)), targets, om.group(2), om.group(3), tfns,
                                  sev.group(1) if sev else "", tag.group(1) if tag else "", d))
            except re.error:
                continue
    return rules


def _tf(s: str, tfns: list[str]) -> str:
    for t in tfns:
        if t in ("urlDecodeUni", "urlDecode"):
            s = unquote_plus(s)
        elif t == "lowercase":
            s = s.lower()
        elif t == "removeNulls":
            s = s.replace("\x00", "")
        elif t == "compressWhitespace":
            s = re.sub(r"\s+", " ", s)
        elif t == "removeWhitespace":
            s = re.sub(r"\s+", "", s)
        elif t == "htmlEntityDecode":
            s = s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&amp;", "&")
        elif t in ("normalizePath", "normalizePathWin"):
            s = s.replace("\\", "/") if t == "normalizePathWin" else s
            s = re.sub(r"/+", "/", s)
        elif t == "cmdLine":
            s = re.sub(r"[\\\"'^]", "", s.lower())
            s = re.sub(r"\s*([,;])\s*", r"\1", s)
    return s


def _views(path: str, query: str, ua: str, ref: str) -> dict[str, list[str]]:
    args, names = [], []
    for part in query.split("&") if query else []:
        k, _, v = part.partition("=")
        names.append(k)
        args.append(v)
    uri = path + ("?" + query if query else "")
    return {"ARGS": args, "ARGS_GET": args, "ARGS_NAMES": names, "ARGS_GET_NAMES": names,
            "REQUEST_FILENAME": [path], "REQUEST_BASENAME": [path.rsplit("/", 1)[-1]],
            "REQUEST_URI": [uri], "REQUEST_URI_RAW": [uri], "REQUEST_LINE": [uri], "QUERY_STRING": [query],
            "REQUEST_HEADERS:User-Agent": [ua], "REQUEST_HEADERS:Referer": [ref],
            "REQUEST_HEADERS": [ua, ref]}


def judge(rules: list[Rule], path: str, query: str, ua: str = "", ref: str = "") -> tuple[int, list[int], set[str]]:
    v = _views(path, query, ua or "", ref if ref not in (None, "-") else "")
    score, hits, tags = 0, [], set()
    for r in rules:
        vals = []
        for t in r.targets:
            vals += v.get(t, [])
        if not vals:
            continue
        if any(s and r.match(_tf(s, r.tfns)) for s in vals):
            score += r.score
            hits.append(r.id)
            if r.tag:
                tags.add(r.tag)
    return score, hits, tags
