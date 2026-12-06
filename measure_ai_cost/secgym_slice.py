"""Security-Gym DB(doi:10.5281/zenodo.21763493, Apache-2.0)의 auth_log·web_access 줄을 원본 로그 파일로 쓰고
정답(줄 라벨·캠페인별 공격 IP)을 labels.json으로 남긴다. 줄 시각 바꾸기는 scripts/public/s9/eval_secgym.py와 같다.
  python secgym_slice.py <db> <출력 폴더> [시작 ISO] [끝 ISO]"""
import collections, json, re, sqlite3, sys
from datetime import datetime
from pathlib import Path

db, out = sys.argv[1], Path(sys.argv[2])
t0 = sys.argv[3] if len(sys.argv) > 3 else ""
t1 = sys.argv[4] if len(sys.argv) > 4 else "9999"
out.mkdir(parents=True, exist_ok=True)
c = sqlite3.connect(db)
rows = c.execute("select timestamp, source, raw_line, is_malicious, attack_type, campaign_id from events "
                 "where source in ('auth_log','web_access') and timestamp >= ? and timestamp < ? order by timestamp",
                 (t0, t1)).fetchall()
SYS = re.compile(r"^\w{3}\s+\d+\s+\d\d:\d\d:\d\d")
CLF = re.compile(r"\[\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}\]")
IP = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
files = {"auth_log": [], "web_access": []}
camp = collections.defaultdict(lambda: {"type": "", "lines": 0, "ips": collections.Counter(), "first": None, "last": None})
n_ben = 0
for ts, src, raw, mal, at, cid in rows:
    t = datetime.fromisoformat(ts)
    if src == "auth_log":
        raw = SYS.sub(t.strftime("%b %d %H:%M:%S").replace(" 0", "  ", 1) if t.day < 10 else t.strftime("%b %d %H:%M:%S"), raw, 1)
    else:
        raw = CLF.sub(t.strftime("[%d/%b/%Y:%H:%M:%S %z]") if t.tzinfo else t.strftime("[%d/%b/%Y:%H:%M:%S +0000]"), raw, 1)
    files[src].append(raw)
    if mal:
        k = camp[cid]
        k["type"] = at; k["lines"] += 1
        k["ips"].update(IP.findall(raw))
        k["first"] = k["first"] or ts; k["last"] = ts
    else:
        n_ben += 1
(out / "auth.log").write_text("\n".join(files["auth_log"]) + "\n")
(out / "access.log").write_text("\n".join(files["web_access"]) + "\n")
lab = {"source": "Security-Gym " + Path(db).name, "window": [t0, t1], "lines": len(rows), "benign_lines": n_ben,
       "campaigns": {k: {"type": v["type"], "lines": v["lines"], "attacker_ips": [ip for ip, _ in v["ips"].most_common(3)],
                         "first": v["first"], "last": v["last"]} for k, v in camp.items()}}
json.dump(lab, open(out.parent / (out.name + "_labels.json"), "w"), ensure_ascii=False, indent=1)
print(json.dumps(lab, ensure_ascii=False)[:1500])
