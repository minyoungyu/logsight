"""참고용 변환: nginx:plus:kv / IIS W3C → combined. 공식 측정이 아님(계획: 공식 숫자는 변환하지 않음)."""
import re, sys
from datetime import datetime
from pathlib import Path
KV = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')
M = {"GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "PATCH", "PROPFIND", "CONNECT", "TRACE"}
def kv(line):
    d = dict(KV.findall(line))
    if "uri_path" not in d or "time_local" not in d: return None
    q = d.get("uri_query", "-"); url = d["uri_path"] + ("" if q in ("-", "") else "?" + q)
    ua = d.get("http_user_agent", "-")
    if d.get("http_x_header", "-") not in ("-", ""): ua += " " + d["http_x_header"]
    return f'{d.get("src_ip") or d.get("src","-")} - {d.get("user","-")} [{d["time_local"]}] "{d.get("http_method","GET")} {url} {d.get("protocol","HTTP/1.1")}" {d.get("status","-")} {d.get("bytes_out","0")} "{d.get("http_referer","-")}" "{ua}"'
def iis(line):
    t = line.split()
    if len(t) < 10 or line.startswith("#"): return None
    mi = next((i for i, x in enumerate(t) if x in M), None)
    if mi is None: return None
    stem, q, cip = t[mi + 1], t[mi + 2], t[mi + 5]
    rest = t[mi + 6:]
    if rest and rest[0].startswith("HTTP/"): rest = rest[1:]
    ua = rest[0].replace("+", " ") if rest else "-"
    st = next((x for x in rest[1:] if re.fullmatch(r"\d{3}", x)), "-")
    ts = datetime.strptime(t[0] + " " + t[1], "%Y-%m-%d %H:%M:%S").strftime("%d/%b/%Y:%H:%M:%S +0000")
    url = stem + ("" if q == "-" else "?" + q)
    return f'{cip} - - [{ts}] "{t[mi]} {url} HTTP/1.1" {st} 0 "-" "{ua}"'
src, dst = Path(sys.argv[1]), Path(sys.argv[2])
fn = kv if 'uri_path="' in src.read_text(errors="replace")[:5000] else iis
out = [r for r in (fn(l) for l in src.read_text(errors="replace").splitlines()) if r]
dst.write_text("\n".join(out) + "\n"); print(len(out))
