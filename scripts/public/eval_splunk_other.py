"""사용: python scripts/public/eval_splunk_other.py <security_content> <캐시 폴더> <결과.json>
Splunk security_content 비AWS 시험 데이터(linux_secure, 웹 계열)를 제품 전체로 돌린다."""
import hashlib, json, re, subprocess, sys, urllib.request
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]; sys.path.insert(0, str(ROOT))
from logsight.normalize import load_paths
from logsight.pipeline import run
sc, cache, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
STS = ("linux_secure", "nginx:plus:kv", "nginx:plus:error", "ms:iis:splunk", "stream:http", "suricata")
rows = []
for y in sorted(list((sc / "detections/web").glob("*.yml")) + list((sc / "detections/endpoint").glob("*.yml"))):
    t = y.read_text(encoding="utf-8")
    ds = [(m.group(1), m.group(2)) for m in re.finditer(r"-\s*data:\s*(\S+)\s*\n(?:\s*source:\s*\S+\s*\n)?\s*sourcetype:\s*(\S+)", t)]
    ds = [d for d in ds if d[1] in STS]
    if not ds:
        continue
    name = re.search(r"^name:\s*(.+)$", t, re.M).group(1).strip()
    mitre = sorted(set(re.findall(r"^\s+-\s+(T\d{4}(?:\.\d{3})?)\s*$", t, re.M)))
    row = {"detection": name, "file": f"{y.parent.name}/{y.name}", "mitre": mitre,
           "sourcetype": sorted({d[1] for d in ds}), "data": [d[0] for d in ds]}
    paths = []
    try:
        for url, _ in ds:
            d = cache / hashlib.sha1(url.encode()).hexdigest()[:16]; d.mkdir(parents=True, exist_ok=True)
            p = d / url.rsplit("/", 1)[1]
            if not p.exists():
                with urllib.request.urlopen(url, timeout=90) as r:
                    p.write_bytes(r.read())
            paths.append(p)
    except Exception as e:
        rows.append(row | {"error": str(e)[:200]}); print("ERR", name, e); continue
    head = paths[0].read_bytes()[:200]
    row["lfs_pointer"] = head.startswith(b"version https://git-lfs")
    row["sha256"] = [hashlib.sha256(p.read_bytes()).hexdigest() for p in paths]
    row["lines"] = sum(p.read_text(errors="replace").count("\n") for p in paths)
    evs, stats = load_paths(paths)
    row["parse"] = [{"kind": s.get("kind"), "events": s.get("events"), "unparsed": s.get("unparsed", 0), "unparsed_reasons": s.get("unparsed_reasons"),
                     "error": s.get("error")} for s in stats]
    row["n_events"] = len(evs)
    if evs:
        res = run(evs, {}, use_ai=False, top=20)
        row["rules"] = sorted(res.get("rule_counts", {}))
        row["rule_counts"] = res.get("rule_counts", {})
        row["incidents"] = [{"id": i["id"], "rules": i.get("rules", []), "verdict": i.get("verdict"),
                             "severity": i.get("severity")} for i in res.get("incident_index", [])]
    else:
        row["rules"] = []
    rows.append(row)
    print(f"{row['lines']:6d} {len(evs):6d} {','.join(s['kind'] or '-' for s in row['parse']):12.12s} {','.join(row['rules']) or '-':50.50s} {name}")
commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
out.write_text(json.dumps({"engine_commit": commit, "source": "splunk/security_content b7a859c detections/web+endpoint " + ",".join(STS),
                           "rows": rows}, ensure_ascii=False, indent=1), encoding="utf-8")
