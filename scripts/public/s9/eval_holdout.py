"""S9 보류용(처음 보는) 데이터 측정. 고치기 전·후 한 번씩만 돌리고 전체 숫자만 본다(틀린 줄은 보지 않는다).
  python -I scripts/public/s9/eval_holdout.py <데이터 루트> <out.json>
16 온라인 상점(라벨 없음: 표시된 줄·IP 비율), 08 Kyoushi(줄 라벨), 09 BOTSv1 IIS(알려진 공격 IP 2개),
14 Tanner 허니팟(Tanner 판정 종류별), 18 도서관 검색 사이트(라벨 없음: 표시 비율)."""
import collections, gzip, glob, ipaddress, json, sys
from datetime import datetime
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ratio, run_web  # noqa: E402

ROOT, OUT = Path(sys.argv[1]), sys.argv[2]
TMP = Path("/tmp/claude-0/s9/holdout"); TMP.mkdir(parents=True, exist_ok=True)
res = {}


def clf_time(dt):
    return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")


def q(s):
    return (s or "-").replace('"', "%22")


def flagged_summary(name, ref_rules, nlines, ev):
    lines = [r for r in ref_rules if r.startswith(name + ":")]
    ips = {e.src_ip for e in ev}
    fips = {e.src_ip for e in ev if e.raw_ref in ref_rules}
    rules = collections.Counter(x for r in lines for x in ref_rules[r])
    return {"lines": nlines, "parsed": len(ev), "lines_flagged": ratio(len(lines), nlines),
            "ips_flagged": ratio(len(fips), len(ips)), "rules_on_lines": dict(rules.most_common())}


# --- 16 온라인 상점: IP가 IP_000001 처럼 가려져 있어 198.18.x.x(시험용 대역)로 바꾼다
src = ROOT / "16_online_shop_dec2025/domain.access.log-20251208.anonymized.txt"
out = TMP / "shop16.log"
with open(src, errors="ignore") as f, open(out, "w") as g:
    n = 0
    for l in f:
        if l.startswith("IP_"):
            tok, rest = l.split(" ", 1)
            k = int(tok[3:]) if tok[3:].isdigit() else 0
            l = f"198.18.{k // 256 % 256}.{k % 256} {rest}"
        g.write(l); n += 1
ev, fs, rr, *_ = run_web({"access": [str(out)]}, year=2025, own_hosts=("sklep.domain.pl", "domain.pl"))
res["16_online_shop"] = flagged_summary(out.name, rr, n, ev)

# --- 08 Kyoushi 시나리오1: 라벨이 있는 intranet 접근 로그 .4 와 auth.log
K = ROOT / "08_kyoushi_lds/scenario1"
own = ("intranet.company.cyberrange.at", "127.0.0.1", "localhost")
for rel in ("intranet_server/logs/apache2/intranet.company.cyberrange.at-access.log.4", "intranet_server/logs/auth.log"):
    gpath, lpath = K / "gather" / rel, K / "labels" / rel
    lab = {}
    for l in open(lpath):
        o = json.loads(l); lab[o["line"]] = o["labels"]
    kind = "auth" if rel.endswith("auth.log") else "access"
    ev, fs, rr, parsed, _ = run_web({kind: [str(gpath)]}, year=2021, own_hosts=own)
    n = sum(1 for _ in open(gpath, errors="ignore"))
    nm = gpath.name
    att = [i for i in range(1, n + 1) if i in lab]
    ben = [i for i in range(1, n + 1) if i not in lab]
    by = collections.defaultdict(lambda: [0, 0])
    for i in att:
        t = lab[i][-1]; by[t][1] += 1; by[t][0] += bool(rr.get(f"{nm}:{i}"))
    res[f"08_kyoushi_{kind}"] = {
        "lines": n, "attack_lines_flagged": ratio(sum(1 for i in att if rr.get(f"{nm}:{i}")), len(att)),
        "benign_lines_flagged": ratio(sum(1 for i in ben if rr.get(f"{nm}:{i}")), len(ben)),
        "by_label": {k: ratio(*v) for k, v in by.items()},
        "attacker_ips_flagged": sorted({e.src_ip for e in ev if e.raw_ref in rr and int(e.raw_ref.rsplit(':', 1)[1]) in lab})}
# 같은 시나리오의 라벨 없는 다른 접근 로그(공격 기간 밖): 표시된 줄 비율
others = sorted(str(p) for p in (K / "gather/intranet_server/logs/apache2").glob("intranet*access.log*") if not str(p).endswith(".4"))
ev, fs, rr, *_ = run_web({"access": others}, year=2021, own_hosts=own)
n = sum(sum(1 for _ in open(p, errors="ignore")) for p in others)
res["08_kyoushi_unlabeled_access"] = {"lines": n, "parsed": len(ev), "lines_flagged": ratio(len(rr), n),
                                      "rules": dict(collections.Counter(x for v in rr.values() for x in v).most_common())}

# --- 09 BOTSv1 IIS → Combined. 알려진 공격: 40.80.148.42(Acunetix 스캔), 23.22.63.114(관리자 로그인 무차별 대입)
out = TMP / "botsv1_iis.log"
n = skipped = 0
with gzip.open(ROOT / "09_botsv1_web/botsv1.iis.json.gz", "rt", errors="ignore") as f, open(out, "w") as g:
    for l in f:
        try:
            x = json.loads(l)["result"]["_raw"].split(" ")
        except (ValueError, KeyError):
            continue
        if len(x) != 15:  # W3C 필드: date time s-ip method stem query port user c-ip UA referer status sub win32 taken
            skipped += 1
            continue
        dt = datetime.strptime(f"{x[0]} {x[1]}", "%Y-%m-%d %H:%M:%S")
        uri = x[4] + ("?" + x[5] if x[5] != "-" else "")
        g.write(f'{x[8]} - - [{clf_time(dt)}] "{x[3]} {q(uri)} HTTP/1.1" {x[11]} 0 "{q(x[10])}" "{q(x[9].replace("+", " "))}"\n')
        n += 1
ev, fs, rr, *_ = run_web({"access": [str(out)]}, year=2016, own_hosts=("192.168.250.70", "imreallynotbatman.com"))
fip = collections.defaultdict(set)
for f_ in fs:
    for e in f_.events:
        fip[e.src_ip].add(f_.rule)
known = {"40.80.148.42": "scan", "23.22.63.114": "brute"}
res["09_botsv1_iis"] = {**flagged_summary(out.name, rr, n, ev), "skipped_raw": skipped,
                        "known_attackers": {ip: sorted(fip.get(ip, ())) for ip in known},
                        "other_ips_flagged": sorted((ip, sorted(r)) for ip, r in fip.items() if ip not in known)}

# --- 14 Tanner 허니팟 → Combined. Tanner 판정(index·lfi·sqli·xss·rfi·cmd_exec …)별로 표시 비율
out = TMP / "tanner.log"
types = []
with open(out, "w") as g:
    for p in sorted(glob.glob(str(ROOT / "14_tpot_sweetie_tanner_web_honeypot/tanner/log/*.gz"))):
        with gzip.open(p, "rt", errors="ignore") as f:
            for l in f:
                try:
                    r = json.loads(l)
                    dt = datetime.fromisoformat(r["timestamp"][:19])
                    det = r["response_msg"]["response"]["message"]["detection"]["name"]
                except (ValueError, KeyError, TypeError):
                    continue
                h = r.get("headers") or {}
                g.write(f'{r["peer"]["ip"]} - - [{clf_time(dt)}] "{r.get("method", "GET")} {q(r.get("path", "/")).replace(" ", "%20")} HTTP/1.1" '
                        f'{r.get("status", 200)} 0 "{q(h.get("referer"))}" "{q(h.get("user-agent"))}"\n')
                types.append(det)
ev, fs, rr, *_ = run_web({"access": [str(out)]}, year=2020, own_hosts=("203.0.113.254",))
by = collections.defaultdict(lambda: [0, 0])
for i, t in enumerate(types):
    by[t][1] += 1; by[t][0] += bool(rr.get(f"{out.name}:{i + 1}"))
attack = [k for k in by if k != "index"]
res["14_tanner"] = {"requests": len(types), "parsed": len(ev),
                    "non_index_flagged": ratio(sum(by[k][0] for k in attack), sum(by[k][1] for k in attack)),
                    "index_flagged": ratio(*by.get("index", [0, 0])),
                    "by_type": {k: ratio(*v) for k, v in sorted(by.items(), key=lambda x: -x[1][1])}}

# --- 18 도서관 검색 사이트(웹 로봇 연구용 공개 로그): 가려진 IP를 시험용 대역으로 바꿔 Combined로
out = TMP / "robot18.log"
n, ipmap = 0, {}
with open(ROOT / "18_web_robot_detection_auth_gr/public_v2.head30MB.json", errors="ignore") as f, open(out, "w") as g:
    for l in f:
        l = l.strip().rstrip(",")
        if not l.startswith('"'):
            continue
        try:
            r = json.loads("{" + l + "}")
            r = next(iter(r.values()))
        except ValueError:
            continue
        k = ipmap.setdefault(r.get("ip"), len(ipmap) + 1)
        ip = f"198.19.{k // 256 % 256}.{k % 256}"
        dt = datetime.fromisoformat(r["timestamp"].replace("Z", ""))
        g.write(f'{ip} - - [{clf_time(dt)}] "{r.get("method", "GET")} {q(r.get("resource"))} HTTP/1.1" '
                f'{r.get("response", "-")} {r.get("bytes", "0")} "{q(r.get("referrer"))}" "{q(r.get("useragent"))}"\n')
        n += 1
ev, fs, rr, *_ = run_web({"access": [str(out)]}, year=2018, own_hosts=("search.lib.auth.gr",))
res["18_web_robot_library"] = flagged_summary(out.name, rr, n, ev)

json.dump(res, open(OUT, "w"), ensure_ascii=False, indent=1)
for k, v in res.items():
    print(k, json.dumps({a: b for a, b in v.items() if a not in ("other_ips_flagged",)}, ensure_ascii=False)[:600])
