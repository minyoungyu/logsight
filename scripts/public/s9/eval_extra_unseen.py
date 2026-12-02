"""S9에서 처음에 뺐던 데이터 중 돌릴 수 있는 3종을, 고친 엔진으로 한 번만 잰다(처음 보는 데이터, 이 결과로는 고치지 않음).
03 Cowrie 허니팟(SSH 로그인 시도 → sshd 줄로 바꿈), 11 CasinoLimit auth.log(줄 라벨 없음: 전체 숫자만),
19 OpenCitations API 접속 기록(정상 API 트래픽 위주: 표시 비율).
  python -I scripts/public/s9/eval_extra_unseen.py <데이터 루트> <out.json>"""
import collections, csv, glob, gzip, json, sys
from datetime import datetime, timedelta
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ratio, run_web  # noqa: E402

ROOT, OUT = Path(sys.argv[1]), sys.argv[2]
TMP = Path("/tmp/claude-0/s9/extra"); TMP.mkdir(parents=True, exist_ok=True)
res = {}
q = lambda s: (s or "-").replace('"', "%22")

# --- 03 Cowrie: 가려진 출발지(해시)를 198.18.x.x로 바꾸고 로그인 시도를 sshd 줄로
ipmap, tries = {}, []
for p in sorted(glob.glob(str(ROOT / "03_cyberlab_cowrie/*.json.gz"))):
    with gzip.open(p, "rt") as f:
        for blk in json.load(f):
            for sid, evs in blk.items():
                for e in evs:
                    if e.get("eventid") in ("cowrie.login.failed", "cowrie.login.success"):
                        k = ipmap.setdefault(e.get("src_ip_identifier"), len(ipmap) + 1)
                        ts = datetime.fromisoformat(e["timestamp"][:19])
                        tries.append((ts, f"198.18.{k // 256 % 256}.{k % 256}", e.get("username") or "x",
                                      e["eventid"].endswith("success"), sid))
tries.sort()
out = TMP / "cowrie_auth.log"
with open(out, "w") as g:
    for i, (ts, ip, user, ok, sid) in enumerate(tries):
        user = "".join(c for c in user if c.isalnum() or c in "._-") or "x"
        g.write(f'{ts.strftime("%b %d %H:%M:%S")} honeypot sshd[{10000 + i}]: '
                f'{"Accepted" if ok else "Failed"} password for {user} from {ip} port {40000 + i % 20000} ssh2\n')
ev, fs, rr, *_ = run_web({"auth": [str(out)]}, year=2019)
flag = collections.defaultdict(set)
for f_ in fs:
    for e in f_.events:
        flag[e.src_ip].add(f_.rule)
by_ip = collections.defaultdict(list)
for t in tries:
    by_ip[t[1]].append(t)
burst, saf = [], []
for ip, ts in by_ip.items():
    fails = [t[0] for t in ts if not t[3]]
    if any(len([x for x in fails if 0 <= (x - a).total_seconds() <= 600]) >= 5 for a in fails):
        burst.append(ip)
    for t in ts:
        if t[3] and len([x for x in fails if timedelta(0) <= t[0] - x <= timedelta(minutes=30)]) >= 2:
            saf.append(ip); break
res["03_cowrie"] = {"login_attempts": len(tries), "parsed": len(ev), "src_ips": len(by_ip),
                    "ips_5fail_10min_flagged_brute": ratio(sum("SSH_BRUTE_FORCE" in flag[i] for i in burst), len(burst)),
                    "ips_success_after_2fail_flagged": ratio(sum("SSH_SUCCESS_AFTER_FAIL" in flag[i] for i in saf), len(saf)),
                    "ips_flagged_any": ratio(sum(1 for i in by_ip if flag.get(i)), len(by_ip)),
                    "rules": dict(collections.Counter(f_.rule for f_ in fs))}

# --- 11 CasinoLimit: 참가자 20명(인스턴스)의 auth.log. 호스트 종류별로 표시된 줄·규칙
per = {}
for p in sorted(glob.glob(str(ROOT / "11_casinolimit/sample/syslogs/*/*/auth.log"))):
    host = Path(p).parent.name.split("-")[0].split(".")[0]
    ev, fs, rr, *_ = run_web({"auth": [p]}, year=2024)
    n = sum(1 for _ in open(p, errors="ignore"))
    d = per.setdefault(host, {"files": 0, "lines": 0, "events": 0, "lines_flagged": 0, "files_flagged": 0,
                              "rules": collections.Counter()})
    d["files"] += 1; d["lines"] += n; d["events"] += len(ev); d["lines_flagged"] += len(rr)
    d["files_flagged"] += bool(fs); d["rules"].update(f_.rule for f_ in fs)
res["11_casinolimit"] = {h: {**d, "rules": dict(d["rules"])} for h, d in per.items()}

# --- 19 OpenCitations: 해시 IP를 198.19.x.x로, CSV → Combined
out = TMP / "oc19.log"
ipmap, n = {}, 0
with open(ROOT / "19_opencitations_access_2026/oc-2026-01.sample100k.csv", newline="", errors="ignore") as f, open(out, "w") as g:
    for r in csv.DictReader(f):
        try:
            ts = datetime.fromisoformat(r["date"].replace("Z", ""))
        except (ValueError, KeyError):
            continue
        k = ipmap.setdefault(r.get("hashed_ip"), len(ipmap) + 1)
        ref = r.get("referer") if r.get("referer") not in (None, "", "None") else "-"
        g.write(f'198.19.{k // 256 % 256}.{k % 256} - - [{ts.strftime("%d/%b/%Y:%H:%M:%S")} +0000] '
                f'"{r.get("request_method", "GET")} {q(r.get("request_path")).replace(" ", "%20")} HTTP/1.1" '
                f'{r.get("http_response_code", "-")} 0 "{q(ref)}" "{q(r.get("user_agent"))}"\n')
        n += 1
ev, fs, rr, *_ = run_web({"access": [str(out)]}, year=2026, own_hosts=("opencitations.net", "api.opencitations.net"))
res["19_opencitations"] = {"lines": n, "parsed": len(ev), "lines_flagged": ratio(len(rr), n),
                           "ips_flagged": ratio(len({e.src_ip for e in ev if e.raw_ref in rr}), len({e.src_ip for e in ev})),
                           "rules_on_lines": dict(collections.Counter(x for v in rr.values() for x in v).most_common())}
json.dump(res, open(OUT, "w"), ensure_ascii=False, indent=1)
print(json.dumps(res, ensure_ascii=False, indent=1)[:4000])
