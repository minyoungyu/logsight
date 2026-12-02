"""Loghub SSH.log(라벨 없음) 측정: 실패 로그인 50회 이상 IP를 '무차별 대입 IP'로 보고 그중 표시된 비율,
그리고 성공 로그인만 있는 IP 중 표시된 비율(오탐 쪽 지표).
  python -I scripts/public/s9/eval_loghub_ssh.py <SSH.log> <out.json>"""
import collections, json, re, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ratio, run_web  # noqa: E402

IP = re.compile(r"(?:from|rhost=)\s*(\d+\.\d+\.\d+\.\d+)")
fail, ok = collections.Counter(), collections.Counter()
for l in open(sys.argv[1], errors="ignore"):
    m = IP.search(l)
    if not m:
        continue
    if "Failed password" in l or "Invalid user" in l or "authentication failure" in l:
        fail[m.group(1)] += 1
    elif "Accepted" in l:
        ok[m.group(1)] += 1
ev, fs, *_ = run_web({"auth": [sys.argv[1]]}, year=2017)
flag_ip = collections.defaultdict(set)
for f in fs:
    for e in f.events:
        if e.src_ip:
            flag_ip[e.src_ip].add(f.rule)
brute = [i for i, c in fail.items() if c >= 50]
okonly = [i for i in ok if fail[i] == 0]
rules = collections.Counter(f.rule for f in fs)
res = {"events": len(ev), "findings": len(fs), "rules": dict(rules),
       "brute_ip_flagged": ratio(sum(1 for i in brute if flag_ip.get(i)), len(brute)),
       "okonly_ip_flagged": ratio(sum(1 for i in okonly if flag_ip.get(i)), len(okonly)),
       "missed_brute_sample": sorted([(fail[i], i) for i in brute if not flag_ip.get(i)], reverse=True)[:10]}
json.dump(res, open(sys.argv[2], "w"), ensure_ascii=False, indent=1)
print(json.dumps({k: v for k, v in res.items()}, ensure_ascii=False)[:1500])
