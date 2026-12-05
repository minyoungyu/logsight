"""검수표(검토_웹.csv·검토_SSH.csv)에 판정 기준표(judge.py)로 사람 판정·확신도·근거를 채우고, 점수를 다시 센다.

    python -I fill_review.py <run_labels 출력 폴더> <결과 폴더>

결과 폴더:
  검토_웹.csv, 검토_SSH.csv   사람판정·확신도·메모(근거)를 채운 검수표
  확신낮음.csv               확신도 '낮음'만 모은 것(사람이 먼저 다시 볼 것)
  점수_검수후.json            데이터별 LogFinder 점수(합의 라벨 + 검수 판정)와, 확신 낮음 판정을 뒤집었을 때의 범위
  요약.json                  run_labels 요약(웹 + SSH)

LogFinder 표시는 운영 규칙만 센다(시험 중 규칙은 '시험 중 규칙까지 넣으면'에 따로).
웹 점수는 줄 단위다. 검토 이유가 붙은 줄은 같은 기준표로 판정하고(검수표의 대표 줄과 같은 함수),
나머지 줄은 외부 판정기 합의 라벨을 쓴다. '봇(공격 아님)'은 정상으로 센다. '모름'은 점수에서 뺀다.
SSH 점수는 IP 단위다.
"""
from __future__ import annotations

import collections
import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from judge import judge, judge_ssh, ssh_ip_stats  # noqa: E402

sys.path.insert(0, str(HERE.parents[3]))
from logsight.rulespec import SPEC  # noqa: E402

# 시험 중(experimental) 규칙은 보고서 판정에 쓰지 않으므로 '운영 규칙' 점수에서 뺀다
EXPERIMENTAL = {k for k, v in SPEC.items() if v.get("status") == "experimental"}


def flags(x):
    rules = set(x["LogFinder"].split())
    return bool(rules - EXPERIMENTAL), bool(rules)

SRC, OUT = Path(sys.argv[1]), Path(sys.argv[2])
OUT.mkdir(parents=True, exist_ok=True)
csv.field_size_limit(10**8)
DATA = Path("/mnt/project-files/공개데이터셋_수집")
S9 = Path("/tmp/claude-0/s9")
WEB = {"access": "Security-Gym 웹(7일)", "intranet.company.cyberrange.at-access.log": "Kyoushi 접근 로그(.4)",
       "shop16": "온라인 상점 실제 로그", "robot18": "도서관 검색 사이트", "botsv1_iis": "BOTSv1 IIS",
       "tanner": "Tanner 허니팟", "oc19": "OpenCitations API"}
SSH = {"Loghub SSH(실제 서버)": [S9 / "loghub/SSH.log"], "Cowrie 허니팟": [S9 / "extra/cowrie_auth.log"],
       "Security-Gym auth(7일)": [S9 / "secgym7d/auth.log"],
       "CasinoLimit auth.log 20개": sorted(DATA.glob("11_casinolimit/sample/syslogs/*/*/auth.log"))}
J, C, M = "사람판정(공격/정상/모름)", "확신도", "메모"


def read(p):
    return list(csv.DictReader(open(p, encoding="utf-8-sig")))


def write(p, rows, cols):
    with open(p, "w", newline="", encoding="utf-8-sig") as g:
        w = csv.DictWriter(g, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def with_conf(cols):
    out = []
    for c in cols:
        out.append(c)
        if c == J:
            out.append(C)
    return out


# 1) 웹 검수표
web = read(SRC / "검토_웹.csv")
wcols = with_conf(list(web[0].keys()))
for r in web:
    r[J], r[C], r[M] = judge(r, r["데이터"])
write(OUT / "검토_웹.csv", web, wcols)

# 2) SSH 검수표: IP마다 그 IP의 모든 줄을 다시 센 값으로 판정
ssh = read(SRC / "검토_SSH.csv")
scols = with_conf(list(ssh[0].keys()))
want = collections.defaultdict(set)
for r in ssh:
    want[r["데이터"]].add(r["ip"])
stats = {name: ssh_ip_stats(files, want[name]) for name, files in SSH.items() if want[name]}
for r in ssh:
    s = stats.get(r["데이터"], {}).get(r["ip"])
    r[J], r[C], r[M] = judge_ssh(s, r)
    if s:
        r[M] += f" [실패 {s['fail']}·없는 계정 {s['invalid']}·계정 이름 {len(s['users'])}개·성공 {s['accept']}]"
write(OUT / "검토_SSH.csv", ssh, scols)

low = [dict(r, 구분="웹") for r in web if r[C] == "낮음"] + [dict(r, 구분="SSH") for r in ssh if r[C] == "낮음"]
write(OUT / "확신낮음.csv", low, ["구분", "데이터", "파일", "줄", "ip", "검토이유", "같은패턴줄수", "요청", "상태", "UA", "예시줄",
                                 "LogFinder", J, C, M])


# 3) 점수
def frac(a, b):
    return {"잡음": a, "전체": b, "비율": round(a / b, 6) if b else None}


scores = {}
for stem, name in WEB.items():
    p = SRC / f"전체라벨_{stem}.csv"
    if not p.exists():
        continue
    cnt = collections.Counter()
    for x in read(p):
        if x["검토이유"]:
            lab, conf, _ = judge(x, name)
        else:
            lab, conf = ("정상" if x["합의"].startswith("봇") else x["합의"]), "합의"
        cnt[(lab, conf, *flags(x))] += 1

    def tally(flip_low=False, which=0):
        att = att_hit = nor = nor_hit = unk = 0
        for (lab, conf, *lfs), n in cnt.items():
            lf = lfs[which]
            if flip_low and conf == "낮음" and lab in ("공격", "정상"):
                lab = "정상" if lab == "공격" else "공격"
            if lab == "공격":
                att += n
                att_hit += n * lf
            elif lab == "정상":
                nor += n
                nor_hit += n * lf
            else:
                unk += n
        return {"공격줄 잡음": frac(att_hit, att), "정상줄 표시(오탐)": frac(nor_hit, nor), "모름(점수에서 뺌)": unk}

    by_conf = collections.Counter()
    for (lab, conf, *_), n in cnt.items():
        if conf != "합의":
            by_conf[f"{lab}·{conf}"] += n
    scores[name] = {"단위": "줄", "검수 뒤": tally(), "확신 낮음 판정을 뒤집으면": tally(True),
                    "시험 중 규칙까지 넣으면": tally(False, 1),
                    "검토 줄의 판정 분포": dict(sorted(by_conf.items()))}

ssh_by = collections.defaultdict(dict)
for r in ssh:
    ssh_by[r["데이터"]][r["ip"]] = r
for name in SSH:
    p = SRC / f"전체라벨_SSH_{name.split()[0]}.csv"
    if not p.exists():
        continue
    cnt = collections.Counter()
    for x in read(p):
        rv = ssh_by[name].get(x["ip"])
        lab, conf = (rv[J], rv[C]) if rv else (x["합의"], "합의")
        cnt[(lab, conf, *flags(x))] += 1

    def tally_ip(flip_low=False, which=0):
        att = att_hit = nor = nor_hit = unk = 0
        for (lab, conf, *lfs), n in cnt.items():
            lf = lfs[which]
            if flip_low and conf == "낮음" and lab in ("공격", "정상"):
                lab = "정상" if lab == "공격" else "공격"
            if lab == "공격":
                att += n
                att_hit += n * lf
            elif lab == "정상":
                nor += n
                nor_hit += n * lf
            else:
                unk += n
        return {"공격 IP 잡음": frac(att_hit, att), "정상 IP 표시(오탐)": frac(nor_hit, nor), "모름(점수에서 뺌)": unk}

    by_conf = collections.Counter()
    for (lab, conf, *_), n in cnt.items():
        if conf != "합의":
            by_conf[f"{lab}·{conf}"] += n
    scores[name] = {"단위": "IP", "검수 뒤": tally_ip(), "확신 낮음 판정을 뒤집으면": tally_ip(True),
                    "시험 중 규칙까지 넣으면": tally_ip(False, 1),
                    "검토 IP의 판정 분포": dict(sorted(by_conf.items()))}

json.dump(scores, open(OUT / "점수_검수후.json", "w"), ensure_ascii=False, indent=1)
summ = json.load(open(SRC / "요약.json"))
if (SRC / "요약_SSH.json").exists():  # SSH만 다시 돌린 경우: 웹 요약 + 새 SSH 요약
    summ = [s for s in summ if "IP" not in s] + json.load(open(SRC / "요약_SSH.json"))
json.dump(summ, open(OUT / "요약.json", "w"), ensure_ascii=False, indent=1)
print("웹", collections.Counter((r[J], r[C]) for r in web))
print("SSH", collections.Counter((r[J], r[C]) for r in ssh))
print(json.dumps(scores, ensure_ascii=False, indent=1))
