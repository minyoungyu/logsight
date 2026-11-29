"""CrowdSec hub 시나리오 시험(.tests, MIT) 측정. LogFinder가 읽는 형식(nginx·apache2·ssh syslog·aws-cloudtrail·aws-alb)만.
시험마다 기대 경보(scenario.assert에 결과가 있음)가 있으면 '공격', 없으면 '정상' 시험으로 보고,
LogFinder가 무언가를 표시했는지 센다. 시험 로그는 127.0.0.1을 쓰므로 own_hosts를 비운다.
  python scripts/public/s9/eval_crowdsec.py <tests 폴더> <out.json>"""
import collections, json, os, sys
from pathlib import Path
import yaml
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from logsight.detect import run_detections  # noqa: E402
from logsight.normalize import parse_alb, parse_cloudtrail  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ratio, run_web  # noqa: E402

root = Path(sys.argv[1])
rows = []
for t in sorted(os.listdir(root)):
    cfg = root / t / "config.yaml"
    if not cfg.exists():
        continue
    y = yaml.safe_load(cfg.read_text()) or {}
    lt, sc = y.get("log_type"), y.get("scenarios") or []
    if not sc:
        continue
    sc_s = " ".join(map(str, sc))
    if lt == "syslog" and "ssh" not in sc_s:
        continue
    if lt not in ("nginx", "apache2", "syslog", "aws-cloudtrail", "aws-alb"):
        continue
    log = root / t / y.get("log_file", "")
    if not log.is_file():
        continue
    sa = root / t / "scenario.assert"
    expected = sa.exists() and "len(results) == 0" not in sa.read_text() and sa.read_text().strip() != ""
    text = log.read_text(errors="ignore")
    if lt in ("nginx", "apache2", "syslog"):
        kind = "auth" if lt == "syslog" else "access"
        ev, fs, rr, parsed, _ = run_web({kind: [str(log)]}, year=2024, own_hosts=("203.0.113.254",))
        rules = sorted({f.rule for f in fs})
        nlines = sum(1 for l in text.splitlines() if l.strip())
    elif lt == "aws-cloudtrail":
        recs = []
        for l in text.splitlines():
            l = l.strip()
            if l.startswith("{"):
                try:
                    o = json.loads(l)
                except ValueError:
                    continue
                recs += o.get("Records", [o]) if isinstance(o, dict) else []
        ev = parse_cloudtrail(json.dumps({"Records": recs}), log.name)
        rules = sorted({f.rule for f in run_detections(ev, {})})
        nlines, parsed = len(recs), ev
    else:
        ev = parse_alb(text, log.name)
        rules = sorted({f.rule for f in run_detections(ev, {})})
        nlines, parsed = sum(1 for l in text.splitlines() if l.strip()), ev
    rows.append({"test": t, "log_type": lt, "scenarios": sc, "expected_alert": expected,
                 "lines": nlines, "events": len(ev), "rules": rules, "flagged": bool(rules)})
pos = [r for r in rows if r["expected_alert"]]
neg = [r for r in rows if not r["expected_alert"]]
by_lt = collections.defaultdict(lambda: [0, 0])
for r in pos:
    by_lt[r["log_type"]][1] += 1
    by_lt[r["log_type"]][0] += r["flagged"]
res = {"tests": len(rows), "attack_tests_flagged": ratio(sum(r["flagged"] for r in pos), len(pos)),
       "benign_tests_flagged": ratio(sum(r["flagged"] for r in neg), len(neg)),
       "by_log_type": {k: ratio(*v) for k, v in by_lt.items()},
       "unread_tests": [r["test"] for r in rows if r["events"] == 0], "rows": rows}
json.dump(res, open(sys.argv[2], "w"), ensure_ascii=False, indent=1)
print(json.dumps({k: v for k, v in res.items() if k != "rows"}, ensure_ascii=False, indent=1))
for r in pos:
    if not r["flagged"]:
        print("MISS", r["log_type"], r["test"], r["lines"], r["events"])
