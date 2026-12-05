"""외부 판정기 3개(OWASP CRS·SigmaHQ·CrowdSec)로 S9 웹 데이터에 합의 라벨을 붙이고, 사람이 봐야 할 줄만 뽑는다.
SSH 데이터는 CrowdSec SSH 시나리오와 데이터 자체 라벨(있으면)로 IP 단위 라벨을 붙인다.
LogFinder는 라벨을 만드는 데 쓰지 않는다(비교용 열에만 넣음). 파서(parse_web_line)는 필드를 나누는 데만 쓴다.
  python -I run_labels.py <외부 규칙 폴더(crs·sigma·seclists)> <출력 폴더>"""
from __future__ import annotations

import collections
import csv
import json
import os
import re
import sqlite3
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parents[3])]
import crs, crowdsec, sigma  # noqa: E402
from common import run_web  # noqa: E402
from logsight.normalize import parse_sshauth, parse_web_line  # noqa: E402

EXT, OUT = Path(sys.argv[1]), Path(sys.argv[2])
OUT.mkdir(parents=True, exist_ok=True)
DATA = Path("/mnt/project-files/공개데이터셋_수집")
S9 = Path("/tmp/claude-0/s9")
CAP = 150  # 데이터·이유마다 사람이 볼 대표 줄 수 상한

CR = crs.load(str(EXT / "crs"))
SG, _ = sigma.load(str(EXT / "sigma"))
HB, SB = crowdsec.http_buckets(str(EXT / "seclists")), crowdsec.ssh_buckets()
print("규칙:", len(CR), "CRS,", len(SG), "Sigma,", len(HB), "CrowdSec 웹,", len(SB), "CrowdSec SSH", flush=True)


def secgym_web():
    c = sqlite3.connect(str(S9 / "exp7d.db"))
    labs = [bool(m) for (m,) in c.execute("select is_malicious from events where source='web_access' order by timestamp")]
    return {i + 1: v for i, v in enumerate(labs)}


def kyoushi_labels(rel):
    lab = {}
    for line in open(DATA / "08_kyoushi_lds/scenario1/labels" / rel):
        lab[json.loads(line)["line"]] = True
    return lab


WEB = [  # 이름, 파일, 라벨 함수(줄→True/False, 없으면 None), 보류용 여부
    ("Security-Gym 웹(7일)", S9 / "secgym7d/access.log", secgym_web, False),
    ("Kyoushi 접근 로그(.4)", DATA / "08_kyoushi_lds/scenario1/gather/intranet_server/logs/apache2/intranet.company.cyberrange.at-access.log.4",
     lambda: ("all", kyoushi_labels("intranet_server/logs/apache2/intranet.company.cyberrange.at-access.log.4")), True),
    ("온라인 상점 실제 로그", S9 / "holdout/shop16.log", None, True),
    ("도서관 검색 사이트", S9 / "holdout/robot18.log", None, True),
    ("BOTSv1 IIS", S9 / "holdout/botsv1_iis.log", lambda: ("ip", {"40.80.148.42", "23.22.63.114"}), True),
    ("Tanner 허니팟", S9 / "holdout/tanner.log", None, True),
    ("OpenCitations API", S9 / "extra/oc19.log", None, True),
]

_N = re.compile(r"\d+")


def pattern(w):
    names = ",".join(sorted({p.partition("=")[0] for p in w["query"].split("&") if p})) if w["query"] else ""
    return f'{w["method"]} {_N.sub("N", w["path"])[:120]}?{names[:80]} [{(w["status"] or "-")[:1]}xx]'


def web_dataset(name, path, labf, holdout):
    lines = Path(path).read_text(errors="ignore").splitlines()
    lab, ip_label = None, False
    if labf:
        x = labf()
        if isinstance(x, tuple) and x[0] == "ip":  # BOTSv1: 공개 풀이의 공격 IP에서 온 줄은 공격, 그 밖은 라벨 없음
            lab = {i + 1: True for i, ln in enumerate(lines) if ln.split(" ", 1)[0] in x[1]}
            ip_label = True
        elif isinstance(x, tuple):  # Kyoushi: 라벨 파일에 없는 줄은 정상
            lab = {i + 1: (i + 1) in x[1] for i in range(len(lines))}
        else:
            lab = x
    ev, fs, rr, *_ = run_web({"access": [str(path)]}, year=2020, own_hosts=("203.0.113.254",))
    fname = Path(path).name
    crs_c, sig_c, recs, cs_ev = {}, {}, {}, []
    for i, ln in enumerate(lines, 1):
        w = parse_web_line(ln.strip())
        if not w:
            continue
        recs[i] = w
        k1 = (w["path"], w["query"], w["ua"], w["referer"])
        if k1 not in crs_c:
            crs_c[k1] = crs.judge(CR, *k1)
        k2 = (w["method"], w["path"], w["query"], w["status"], w["ua"], w["referer"])
        if k2 not in sig_c:
            sig_c[k2] = sigma.judge(SG, *k2, raw=ln)
        cs_ev.append((w["ts"], i, crowdsec.http_rec(w["src_ip"], w["method"], w["path"], w["query"], w["status"], w["ua"])))
    cs = crowdsec.judge_http(HB, cs_ev)
    rows, stat = [], collections.Counter()
    for i, w in recs.items():
        c = crs_c[(w["path"], w["query"], w["ua"], w["referer"])]
        s = sig_c[(w["method"], w["path"], w["query"], w["status"], w["ua"], w["referer"])]
        h = cs.get(i, set())
        dl = None if lab is None else lab.get(i)
        # 나쁜 User-Agent 목록(CrowdSec http-bad-user-agent)만 걸린 것은 SEO 크롤러 등 '원치 않는 봇'이라 공격 표로 세지 않는다
        h_att = h - {"http-bad-user-agent"}
        # 표: CRS·Sigma·CrowdSec 셋에, 데이터 저자 라벨이 있으면 그것도 한 표
        votes = (c[0] >= 5) + bool(s) + bool(h_att) + (dl is True)
        cons = "공격" if votes >= 2 else ("정상" if votes == 0 else "애매")
        if cons == "정상" and h and not h_att:
            cons = "봇(공격 아님)"
        if ip_label and dl is True:
            cons = "공격"  # IP 단위 정답(공개 풀이): 그 IP의 줄은 모두 공격으로 본다
        lf = sorted(rr.get(f"{fname}:{i}", ()))
        stat[("합의", cons)] += 1
        reason = None
        if ip_label and dl is True:
            pass
        elif cons == "애매" and not (dl is True and votes == 1):
            reason = "외부 판정기 1개만 공격"
        elif dl is True and votes == 1:
            reason = "데이터 라벨은 공격, 외부 판정기 0개"
        elif dl is False and cons == "공격":
            reason = "데이터 라벨은 정상, 외부 판정기 2개 이상 공격"
        elif cons in ("정상", "봇(공격 아님)") and lf and dl is not True:
            reason = "LogFinder만 표시(외부 판정기 0개)"
        if reason:
            stat[("검토", reason)] += 1
        rows.append({"줄": i, "ip": w["src_ip"], "요청": f'{w["method"]} {w["uri"]}'[:300], "상태": w["status"],
                     "UA": w["ua"][:120], "CRS점수": c[0], "CRS규칙": " ".join(map(str, c[1][:6])),
                     "Sigma": " | ".join(s)[:200], "CrowdSec": " ".join(sorted(h)), "합의": cons,
                     "데이터라벨": "" if dl is None else ("공격" if dl else "정상"), "LogFinder": " ".join(lf),
                     "검토이유": reason or "", "패턴": pattern(w)})
    # 사람이 볼 줄: 이유·패턴마다 대표 1줄(같은 패턴 줄 수와 다른 줄 번호 몇 개를 함께)
    groups = collections.defaultdict(list)
    for r in rows:
        if r["검토이유"]:
            groups[(r["검토이유"], r["패턴"])].append(r)
    review = []
    for reason in sorted({k[0] for k in groups}):
        gs = sorted(((k, v) for k, v in groups.items() if k[0] == reason), key=lambda kv: -len(kv[1]))
        for (_, pat), v in gs[:CAP]:
            r = dict(v[0])
            r.update({"데이터": name, "파일": fname, "같은패턴줄수": len(v),
                      "다른줄번호": " ".join(str(x["줄"]) for x in v[1:6]), "사람판정(공격/정상/모름)": "", "메모": ""})
            review.append(r)
        stat[("검토 대표줄", reason)] = min(len(gs), CAP)
        stat[("검토 패턴 전체", reason)] = len(gs)
    summary = {"데이터": name, "보류용": holdout, "줄": len(lines), "읽은 줄": len(recs),
               **{f"{a}:{b}": n for (a, b), n in sorted(stat.items())}}
    return rows, review, summary


def ssh_dataset(name, files, honeypot=False, line_labels=None, year=2020):
    """IP 단위: CrowdSec SSH 양동이 넘침 여부, 데이터 라벨(줄 라벨이 있으면 그 IP의 공격 줄 유무), LogFinder 표시."""
    fails, samples = [], collections.defaultdict(list)
    for f in files:
        for i, ln in enumerate(Path(f).read_text(errors="ignore").splitlines(), 1):
            x = crowdsec.ssh_fail(ln)
            evs = parse_sshauth(ln, year=year)
            ip = x[0] if x else (evs[0].src_ip if evs and evs[0].src_ip else None)
            if not ip:
                continue
            if len(samples[ip]) < 3:
                samples[ip].append(f"{Path(f).name}:{i} {ln[:160]}")
            if x and evs:
                fails.append((evs[0].ts, f"{f}:{i}", {"ip": x[0], "user": x[1]}))  # 전체 경로: 이름이 같은 auth.log 20개가 섞이지 않게
            elif x:
                fails.append((None, f"{f}:{i}", {"ip": x[0], "user": x[1]}))
    fails = [e for e in fails if e[0] is not None]
    fails.sort(key=lambda e: e[0])
    cs_ip = collections.defaultdict(set)
    for b in SB:
        idx = b.run(fails)
        for ts, ref, rec in fails:
            if ref in idx:
                cs_ip[rec["ip"]].add(b.name)
    ev, fs, *_ = run_web({"auth": [str(f) for f in files]}, year=year)
    ls_ip = collections.defaultdict(set)
    for f_ in fs:
        for e in f_.events:
            if e.src_ip:
                ls_ip[e.src_ip].add(f_.rule)
    lab_ip = {}
    if line_labels is not None:
        for ip in samples:
            lab_ip[ip] = line_labels(ip)
    rows, review = [], []
    stat = collections.Counter()
    for ip in samples:
        cs_ = sorted(cs_ip.get(ip, ()))
        dl = True if honeypot else lab_ip.get(ip)
        votes = bool(cs_) + (dl is True)
        if dl is None:
            cons = "공격" if cs_ else "정상"
        else:
            cons = "공격" if votes == 2 else ("정상" if votes == 0 else "애매")
        lf = sorted(ls_ip.get(ip, ()))
        reason = None
        if honeypot:
            cons = "공격"  # 허니팟에는 정상 사용자가 없다: 들어온 IP는 모두 공격
        if cons == "애매":
            reason = "CrowdSec과 데이터 라벨이 다름"
        elif cons == "정상" and lf:
            reason = "LogFinder만 표시"
        elif cons == "공격" and not lf and not honeypot:
            reason = "외부 기준은 공격, LogFinder 놓침"
        stat[("합의", cons)] += 1
        if reason:
            stat[("검토", reason)] += 1
        r = {"데이터": name, "ip": ip, "CrowdSec": " ".join(cs_), "데이터라벨": "" if dl is None else ("공격" if dl else "정상"),
             "합의": cons, "LogFinder": " ".join(lf), "검토이유": reason or "", "예시줄": " / ".join(samples[ip]),
             "사람판정(공격/정상/모름)": "", "메모": ""}
        rows.append(r)
        if reason:
            review.append(r)
    review = review[:CAP * 2]
    return rows, review, {"데이터": name, "IP": len(samples), **{f"{a}:{b}": n for (a, b), n in sorted(stat.items())}}


def secgym_ssh_label():
    c = sqlite3.connect(str(S9 / "exp7d.db"))
    bad = collections.defaultdict(bool)
    rx = re.compile(r"(?:from|rhost=)\s*([\d.a-fA-F:]+)|user \S* ([\d.]+) port")
    for raw, m in c.execute("select raw_line, is_malicious from events where source='auth_log'"):
        x = rx.search(raw)
        if x:
            ip = x.group(1) or x.group(2)
            bad[ip] = bad[ip] or bool(m)
    return lambda ip: bad.get(ip, False)


summaries, all_review = [], []
ONLY_SSH = os.environ.get("S9_ONLY_SSH") == "1"  # SSH 판정만 다시 돌릴 때(웹 결과는 그대로 둠)
for name, path, labf, hold in ([] if ONLY_SSH else WEB):
    print("웹:", name, flush=True)
    rows, review, summ = web_dataset(name, path, labf, hold)
    summaries.append(summ); all_review += review
    with open(OUT / f"전체라벨_{Path(path).stem}.csv", "w", newline="", encoding="utf-8-sig") as g:
        wr = csv.DictWriter(g, fieldnames=list(rows[0].keys())); wr.writeheader(); wr.writerows(rows)

ssh_sets = [
    ("Loghub SSH(실제 서버)", [S9 / "loghub/SSH.log"], dict(year=2017)),
    ("Cowrie 허니팟", [S9 / "extra/cowrie_auth.log"], dict(honeypot=True, year=2019)),
    ("Security-Gym auth(7일)", [S9 / "secgym7d/auth.log"], dict(line_labels=secgym_ssh_label(), year=2024)),
    ("CasinoLimit auth.log 20개", sorted(DATA.glob("11_casinolimit/sample/syslogs/*/*/auth.log")), dict(year=2024)),
]
ssh_review = []
for name, files, kw in ssh_sets:
    print("SSH:", name, flush=True)
    rows, review, summ = ssh_dataset(name, files, **kw)
    summaries.append(summ); ssh_review += review
    with open(OUT / f"전체라벨_SSH_{name.split()[0]}.csv", "w", newline="", encoding="utf-8-sig") as g:
        wr = csv.DictWriter(g, fieldnames=list(rows[0].keys())); wr.writeheader(); wr.writerows(rows)

json.dump(summaries, open(OUT / ("요약_SSH.json" if ONLY_SSH else "요약.json"), "w"), ensure_ascii=False, indent=1)
cols = ["데이터", "파일", "줄", "검토이유", "같은패턴줄수", "요청", "상태", "UA", "ip", "CRS점수", "CRS규칙", "Sigma", "CrowdSec",
        "데이터라벨", "LogFinder", "다른줄번호", "사람판정(공격/정상/모름)", "메모"]
if not ONLY_SSH:
    with open(OUT / "검토_웹.csv", "w", newline="", encoding="utf-8-sig") as g:
        wr = csv.DictWriter(g, fieldnames=cols, extrasaction="ignore"); wr.writeheader(); wr.writerows(all_review)
scols = ["데이터", "ip", "검토이유", "CrowdSec", "데이터라벨", "LogFinder", "예시줄", "사람판정(공격/정상/모름)", "메모"]
with open(OUT / "검토_SSH.csv", "w", newline="", encoding="utf-8-sig") as g:
    wr = csv.DictWriter(g, fieldnames=scols, extrasaction="ignore"); wr.writeheader(); wr.writerows(ssh_review)
print(json.dumps(summaries, ensure_ascii=False, indent=1))
print("검토 웹", len(all_review), "SSH", len(ssh_review))
