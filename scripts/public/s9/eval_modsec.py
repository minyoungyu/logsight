"""ModSecurity 감사 로그(OWASP CRS 3.2) → Combined 접근 로그로 바꿔 LogFinder에 넣고,
CRS가 붙인 공격 태그(attack-sqli 등)별로 같은 요청을 LogFinder도 표시했는지 센다.
CRS 판정은 정답이 아니라 '비교 기준'이다(CRS 오탐도 섞여 있다).
  python -I scripts/public/s9/eval_modsec.py <modsec_audit.log> <out.json>"""
import collections, json, re, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ratio, run_web  # noqa: E402

SEC = re.compile(r"^--([0-9a-f]+)-([A-Z])--$")
txs, cur, part = [], None, None
for line in open(sys.argv[1], errors="ignore"):
    line = line.rstrip("\n")
    m = SEC.match(line)
    if m:
        if m.group(2) == "A":
            cur = {"A": [], "B": [], "F": [], "H": []}
            txs.append(cur)
        part = m.group(2)
        continue
    if cur is not None and part in cur:
        cur[part].append(line)
out, tags = [], []
for t in txs:
    try:
        a = t["A"][0]
        ts, rest = a[1:a.index("]")], a[a.index("]") + 2:].split()
        ip, req = rest[1], t["B"][0]
    except (IndexError, ValueError):
        continue
    hdr = {h.split(":", 1)[0].lower(): h.split(":", 1)[1].strip() for h in t["B"][1:] if ":" in h}
    st = t["F"][0].split()[1] if t["F"] and len(t["F"][0].split()) > 1 else "-"
    req = req.replace('"', "%22")
    out.append(f'{ip} - - [{ts}] "{req}" {st} 0 "{hdr.get("referer", "-")}" "{hdr.get("user-agent", "-").replace(chr(34), "")}"')
    h = " ".join(t["H"])
    tg = set(re.findall(r'\[tag "(attack-[a-z-]+)"\]', h))
    if re.search(r'\[id "913\d+"\]', h):
        tg.add("scanner")
    tags.append(tg)
tmp = "/tmp/_s9_modsec_access.log"
Path(tmp).write_text("\n".join(out) + "\n")
ev, fs, ref_rules, parsed, _ = run_web({"access": [tmp]}, year=2025, own_hosts=("203.0.113.254",))
name = Path(tmp).name
by_tag, rules = collections.defaultdict(lambda: [0, 0]), collections.Counter()
none_tag = [0, 0]
for i, tg in enumerate(tags):
    r = ref_rules.get(f"{name}:{i + 1}", set())
    rules.update(r)
    for g in tg:
        by_tag[g][1] += 1
        by_tag[g][0] += bool(r)
    if not tg:
        none_tag[1] += 1
        none_tag[0] += bool(r)
res = {"transactions": len(tags), "parsed": len(parsed),
       "any_attack_tag_flagged": ratio(sum(1 for i, tg in enumerate(tags) if tg and ref_rules.get(f"{name}:{i+1}")),
                                       sum(1 for tg in tags if tg)),
       "no_attack_tag_flagged": ratio(*none_tag),
       "by_tag": {g: ratio(*v) for g, v in sorted(by_tag.items(), key=lambda x: -x[1][1])},
       "rules_on_lines": dict(rules.most_common())}
json.dump(res, open(sys.argv[2], "w"), ensure_ascii=False, indent=1)
print(json.dumps(res, ensure_ascii=False)[:2500])
