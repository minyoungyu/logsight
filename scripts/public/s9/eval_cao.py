"""'Measuring Attack Observability in Cloud Telemetry Logs'(doi:10.5281/zenodo.19228517, CC BY 4.0) AWS default-logs 측정.
공격 35종 × 실행 10회, 각 실행은 공격 있음(y)·없음(n) 짝이다. 실행마다 CloudTrail 규칙을 돌려
y에만 나온 규칙 = 탐지, n에 나온 규칙 = 오탐 후보로 센다. 긴 정상 기록(benign-training)도 따로 잰다.
  python scripts/public/s9/eval_cao.py <aws_logs/default-logs> <out.json>"""
import collections, glob, json, re, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from logsight.detect import run_detections  # noqa: E402
from logsight.normalize import parse_cloudtrail  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ratio  # noqa: E402

d = sys.argv[1]


def load_records(path):
    """파일 하나에 JSON 배열, {"Records": [...]}, 또는 JSON 객체가 줄줄이 붙은 형태가 섞여 있다."""
    text = open(path).read()
    dec, i, out = json.JSONDecoder(), 0, []
    while i < len(text):
        while i < len(text) and text[i] in " \r\n\t":
            i += 1
        if i >= len(text):
            break
        o, i = dec.raw_decode(text, i)
        if isinstance(o, list):
            out += o
        elif isinstance(o, dict) and "Records" in o:
            out += o["Records"]
        elif isinstance(o, dict):
            out.append(o)
    return [r for r in out if isinstance(r, dict) and "eventName" in r]


def _name(e):
    return e.action or ""


def rules_of(path, attack_names=None):
    """attack_names가 있으면 그 이름의 이벤트에 붙은 규칙만 따로 센다(공격 호출 표시)."""
    recs = load_records(path)
    recs.sort(key=lambda r: r.get("eventTime", ""))
    evs = parse_cloudtrail(json.dumps({"Records": recs}), Path(path).name)
    fs = run_detections(evs, {})
    c = collections.Counter()
    on_attack = collections.Counter()
    for f in fs:
        c[f.rule] += len(f.events)
        if attack_names:
            on_attack[f.rule] += sum(1 for e in f.events if _name(e) in attack_names)
    return len(recs), len(evs), c, collections.Counter(_name(e) for e in evs), on_attack


runs = collections.defaultdict(dict)
for f in sorted(glob.glob(d + "/aws-*-logs.json")):
    m = re.match(r"aws-(.+)-(\d+|clean)-([yn])-logs\.json$", Path(f).name)
    if not m:
        continue
    runs[m[1]][(m[2], m[3])] = f
res = {"attacks": {}, "benign": {}}
for atk, files in sorted(runs.items()):
    per = []
    for (i, yn), f in files.items():
        if yn != "y" or i == "clean":
            continue
        nf = files.get((i, "n"))
        nn, en, rn, names_n, _ = rules_of(nf) if nf else (0, 0, collections.Counter(), collections.Counter(), None)
        _, _, _, names_y, _ = rules_of(f)
        # 공격 호출 = y에서 n보다 더 많이 나온 API 이름(같은 스크립트를 공격만 빼고 돌렸으므로)
        atk_names = {k for k, v in names_y.items() if v > names_n.get(k, 0)}
        ny, ey, ry, _, on_atk = rules_of(f, atk_names)
        only = sorted(set(ry) - set(rn))
        specific = sorted(r for r, v in on_atk.items() if v and r != "CT_ROOT_USAGE")
        per.append({"run": i, "records_y": ny, "records_n": nn, "attack_api": sorted(atk_names),
                    "rules_y": dict(ry), "rules_n": dict(rn), "y_only": only,
                    "rules_on_attack_api": dict(on_atk), "specific": specific})
    det = sum(1 for p in per if p["specific"])
    fp = sum(1 for p in per if p["rules_n"])
    obs = sum(1 for p in per if p["attack_api"])
    res["attacks"][atk] = {"runs": len(per), "observable_runs": obs, "detected_runs": det, "n_runs_with_flags": fp,
                           "attack_api": sorted({a for p in per for a in p["attack_api"]}),
                           "specific_rules": sorted({r for p in per for r in p["specific"]}),
                           "y_only_rules": sorted({r for p in per for r in p["y_only"]}),
                           "n_rules": sorted({r for p in per for r in p["rules_n"]}), "per_run": per}
for f in sorted(glob.glob(d + "/aws-benign-*-logs.json")):
    n, e, r, _, _ = rules_of(f)
    res["benign"][Path(f).name] = {"records": n, "events": e, "flagged_events": sum(r.values()), "rules": dict(r)}
A = res["attacks"]
res["summary"] = {
    "attack_types_observable": ratio(sum(1 for a in A.values() if a["observable_runs"]), len(A)),
    "attack_types_detected_any_run": ratio(sum(1 for a in A.values() if a["detected_runs"]), len(A)),
    "attack_types_detected_majority": ratio(sum(1 for a in A.values() if a["detected_runs"] * 2 > a["runs"]), len(A)),
    "runs_detected": ratio(sum(a["detected_runs"] for a in A.values()), sum(a["runs"] for a in A.values())),
    "n_runs_with_any_flag": ratio(sum(a["n_runs_with_flags"] for a in A.values()), sum(a["runs"] for a in A.values())),
}
json.dump(res, open(sys.argv[2], "w"), ensure_ascii=False, indent=1)
print(json.dumps(res["summary"], indent=1))
for k, a in A.items():
    print(f"{k:38s} obs {a['observable_runs']:2d} det {a['detected_runs']:2d}/{a['runs']:2d} rules={a['specific_rules']} api={a['attack_api'][:6]}")
for k, b in res["benign"].items():
    print(k, b["records"], b["flagged_events"], b["rules"])
