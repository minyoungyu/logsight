"""참고용(개발 점수): 제품이 못 읽는 nginx key=value·IIS W3C 시험 데이터를 combined로 바꿔 돌린다. 공식 숫자에 넣지 않는다.
사용: python scripts/public/eval_splunk_web_converted.py <작업 폴더> splunk_web_linux.json <캐시 폴더> <결과.json>"""
import json, sys, subprocess, hashlib
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]; sys.path.insert(0, str(ROOT))
from logsight.normalize import load_paths
from logsight.pipeline import run
S = Path(sys.argv[1]); d = json.load(open(sys.argv[2])); cache = Path(sys.argv[3]); outp = Path(sys.argv[4])
rows = []
for r in d["rows"]:
    st = r["sourcetype"]
    if not any(s in ("nginx:plus:kv", "ms:iis:splunk") for s in st): continue
    paths = []
    for u in r["data"]:
        p = cache / hashlib.sha1(u.encode()).hexdigest()[:16] / u.rsplit("/", 1)[1]
        if "error" in p.name: continue
        q = S / "conv" / (hashlib.sha1(u.encode()).hexdigest()[:16] + "_access.log"); q.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([sys.executable, "-I", str(ROOT / "scripts/public/convert_web_reference.py"), str(p), str(q)], capture_output=True)
        paths.append(q)
    evs, stats = load_paths(paths)
    row = {"detection": r["detection"], "file": r["file"], "converted_events": len(evs),
           "unparsed": sum(s.get("unparsed", 0) for s in stats)}
    if evs:
        res = run(evs, {}, use_ai=False, top=20)
        row["rule_counts"] = res.get("rule_counts", {})
        row["incidents"] = [{"rules": i.get("rules", []), "verdict": i.get("verdict"), "severity": i.get("severity")} for i in res.get("incident_index", [])]
    rows.append(row)
    print(f'{len(evs):5d} {row["unparsed"]:4d} {",".join(row.get("rule_counts", {})) or "-":60.60s} {r["detection"]}')
outp.write_text(json.dumps({"note": "참고용(개발 점수). 원본 형식은 제품이 못 읽어 scripts/public/convert_web_reference.py로 combined로 바꿈. 공식 측정 숫자에 넣지 않음", "rows": rows}, ensure_ascii=False, indent=1))
