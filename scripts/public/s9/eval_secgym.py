"""Security-Gym(doi:10.5281/zenodo.21763493, Apache-2.0) 측정.
DB의 auth_log·web_access 줄을 auth.log·access.log로 쓰고(줄 시각은 DB timestamp로 맞춤), 줄 라벨(is_malicious)과 비교한다.
  python scripts/public/s9/eval_secgym.py <db> <작업 폴더> <out.json>"""
import collections, json, re, sqlite3, sys
from datetime import datetime
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ratio, run_web  # noqa: E402

db, work, out = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
work.mkdir(parents=True, exist_ok=True)
c = sqlite3.connect(db)
rows = c.execute("select timestamp, source, raw_line, is_malicious, attack_type, campaign_id from events "
                 "where source in ('auth_log','web_access') order by timestamp").fetchall()
SYS = re.compile(r"^\w{3}\s+\d+\s+\d\d:\d\d:\d\d")
CLF = re.compile(r"\[\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}\]")
files = {"auth_log": [], "web_access": []}
label = {}
years = collections.Counter()
for ts, src, raw, mal, at, camp in rows:
    t = datetime.fromisoformat(ts)
    years[t.year] += 1
    if src == "auth_log":
        raw = SYS.sub(t.strftime("%b %d %H:%M:%S").replace(" 0", "  ", 1) if t.day < 10 else t.strftime("%b %d %H:%M:%S"), raw, 1)
        name = "auth.log"
    else:
        raw = CLF.sub(t.strftime("[%d/%b/%Y:%H:%M:%S %z]") if t.tzinfo else t.strftime("[%d/%b/%Y:%H:%M:%S +0000]"), raw, 1)
        name = "access.log"
    files[src].append(raw)
    label[f"{name}:{len(files[src])}"] = (bool(mal), at or "benign", camp)
(work / "auth.log").write_text("\n".join(files["auth_log"]) + "\n")
(work / "access.log").write_text("\n".join(files["web_access"]) + "\n")
year = years.most_common(1)[0][0]
ev, fs, ref_rules, parsed, st = run_web({"access": [str(work / "access.log")], "auth": [str(work / "auth.log")]}, year=year)
res = {"lines": len(label), "parsed": len(parsed & set(label)), "unparsed_by_type": {}}
unparsed = collections.Counter(label[r][1] + ("/auth" if r.startswith("auth") else "/web") for r in set(label) - parsed)
res["unparsed_by_type"] = dict(unparsed)
mal = [r for r, v in label.items() if v[0]]
ben = [r for r, v in label.items() if not v[0]]
res["line_recall"] = ratio(sum(1 for r in mal if ref_rules.get(r)), len(mal))
res["benign_fp"] = ratio(sum(1 for r in ben if ref_rules.get(r)), len(ben))
by_type = collections.defaultdict(lambda: [0, 0])
camp = collections.defaultdict(lambda: {"type": "", "lines": 0, "flagged": 0, "rules": set()})
for r in mal:
    _, at, cid = label[r]
    by_type[at][1] += 1
    camp[cid]["type"] = at; camp[cid]["lines"] += 1
    if ref_rules.get(r):
        by_type[at][0] += 1; camp[cid]["flagged"] += 1; camp[cid]["rules"] |= ref_rules[r]
res["recall_by_type"] = {k: ratio(*v) for k, v in by_type.items()}
res["campaigns"] = {k: {**v, "rules": sorted(v["rules"])} for k, v in camp.items()}
res["campaign_detected"] = ratio(sum(1 for v in camp.values() if v["flagged"]), len(camp))
fp_rules = collections.Counter(x for r in ben for x in ref_rules.get(r, ()))
res["benign_fp_by_rule"] = dict(fp_rules.most_common())
res["findings"] = len(fs)
json.dump(res, open(out, "w"), ensure_ascii=False, indent=1)
print(json.dumps({k: v for k, v in res.items() if k != "campaigns"}, ensure_ascii=False, indent=1))
