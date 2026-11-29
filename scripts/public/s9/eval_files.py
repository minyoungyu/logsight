"""폴더 안의 로그 파일을 하나씩 LogFinder에 넣고 표시 여부·규칙을 센다(공격만 있는 데이터용).
형식은 첫 줄로 판별: CloudTrail JSON, nginx kv(Splunk), 접근 로그, auth(syslog).
  python scripts/public/s9/eval_files.py <폴더> <out.json> [glob=**/*.log]"""
import collections, glob, json, re, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from logsight.detect import run_detections  # noqa: E402
from logsight.normalize import parse_cloudtrail, parse_web_line  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ratio, run_web  # noqa: E402

KV = re.compile(r'(\w+)="([^"]*)"')


def kv_to_combined(line):
    """Splunk nginx kv 형식(src="" time_local="" request="" status="" …) → Combined Log Format 한 줄."""
    d = dict(KV.findall(line))
    if "request" not in d or "time_local" not in d:
        return None
    ip = d.get("src_ip") or d.get("src") or d.get("remote_addr") or "-"
    return (f'{ip} - - [{d["time_local"]}] "{d["request"]}" {d.get("status", "-")} {d.get("bytes_out", "-")} '
            f'"{d.get("http_referer", "-")}" "{d.get("http_user_agent", "-")}"')


def kind_of(text):
    first = next((l for l in text.splitlines() if l.strip()), "")
    if first.lstrip().startswith(("{", "[")) and "eventName" in text[:5000]:
        return "cloudtrail"
    if 'time_local="' in first and 'request="' in first:
        return "nginxkv"
    if parse_web_line(first.strip()):
        return "access"
    if re.match(r"^\w{3}\s+\d+\s+\d\d:\d\d:\d\d|^\d{4}-\d\d-\d\dT", first):
        return "auth"
    return "unknown"


def run_file(p, tmp):
    text = Path(p).read_text(errors="ignore")
    k = kind_of(text)
    lines = sum(1 for l in text.splitlines() if l.strip())
    if k == "cloudtrail":
        recs = []
        dec, i = json.JSONDecoder(), 0
        while i < len(text):
            while i < len(text) and text[i] in " \r\n\t":
                i += 1
            if i >= len(text):
                break
            try:
                o, i = dec.raw_decode(text, i)
            except ValueError:
                break
            recs += o if isinstance(o, list) else o.get("Records", [o])
        ev = parse_cloudtrail(json.dumps({"Records": recs}), Path(p).name)
        fs = run_detections(ev, {})
        return k, lines, len(ev), sorted({f.rule for f in fs})
    if k == "nginxkv":
        conv = [c for c in (kv_to_combined(l) for l in text.splitlines()) if c]
        Path(tmp).write_text("\n".join(conv) + "\n")
        p, k = tmp, "access(kv)"
    if k.startswith("access"):
        ev, fs, *_ = run_web({"access": [str(p)]}, year=2024, own_hosts=("203.0.113.254",))
    elif k == "auth":
        ev, fs, *_ = run_web({"auth": [str(p)]}, year=2024, own_hosts=("203.0.113.254",))
    else:
        return k, lines, 0, []
    return k, lines, len(ev), sorted({f.rule for f in fs})


rows = []
for p in sorted(glob.glob(sys.argv[1] + "/" + (sys.argv[3] if len(sys.argv) > 3 else "**/*.log"), recursive=True)):
    k, n, e, rules = run_file(p, "/tmp/_s9_kv.log")
    rows.append({"file": str(Path(p).relative_to(sys.argv[1])), "kind": k, "lines": n, "events": e, "rules": rules})
res = {"files": len(rows), "flagged": ratio(sum(1 for r in rows if r["rules"]), len(rows)),
       "read": ratio(sum(1 for r in rows if r["events"]), len(rows)), "rows": rows}
json.dump(res, open(sys.argv[2], "w"), ensure_ascii=False, indent=1)
print(res["files"], res["flagged"], res["read"])
for r in rows:
    print(("OK  " if r["rules"] else "MISS"), r["kind"], r["lines"], r["events"], r["file"][:90], r["rules"][:4])
