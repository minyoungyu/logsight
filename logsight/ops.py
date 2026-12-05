"""
관제 화면(사양서 FR-43): 회의실 화면·발표용으로 한 장에 띄우는 어두운 상황판. /o/<조직>/ops

팀 현황판(FR-42)과 같은 값(board.collect)만 쓴다. 이 파일은 그 값을 그림으로 바꿀 뿐 새 숫자를 만들지 않는다.
없는 값은 '기록 없음'·'—'로 보이고, 위치(지도·나라)처럼 로그에 없는 것은 그리지 않는다.

    왼쪽   종합 위험도 · 대응 게이지 3개(먼저 할 일 완료, 방화벽 수정 적용, 24시간 경보 처리) · 14일 달력
    가운데 공격 경로(출발지 → 노린 자원 → 가장 멀리 간 단계) · 24시간 막대 · 남은 방화벽 수정안
    오른쪽 공격 단계 레이더(단계마다 사건 수) · 열린 사건
"""
from __future__ import annotations

import math
from datetime import datetime, timezone
from html import escape

from . import board
from ._icons import MARK
from .analyze import STAGE_KO

HOT = board.HOT


def e(s) -> str:
    return escape(str(s if s is not None else ""))


def _cut(s: str, n: int) -> str:
    s = str(s)
    return s if len(s) <= n else s[: n - 1] + "…"


def _panel(title: str, body: str, cls: str = "", role: str = "", extra: str = "") -> str:
    return (f"<section class='p {cls}'" + (f" data-role={role}" if role else "") + ">"
            f"<h2><span>{e(title)}</span>{extra}</h2>{body}</section>")


# ------------------------------------------------------------------ 왼쪽
def risk(d: dict) -> str:
    rk = d["risk"]
    lv = rk["level"]
    seg = "".join(f"<i class='{k}{' on' if k == lv else ''}'></i>" for k in ("ok", "warn", "danger"))
    why = "".join(f"<li>{e(x)}</li>" for x in rk["reasons"])
    nx = next_action(d)
    todo = (f"<div class=todo data-role=next><b>지금 할 일</b>{e(nx['text'])}"
            + (f"<small class=mono>{e(_cut(nx['target'], 60))}</small>" if nx.get("target") and nx["target"] not in nx["text"] else "")
            + "</div>"
            if nx else "")
    return _panel("지금 우리 회사 보안 상태", f"<div class='lvl {lv}' data-role=level>{e(rk['label'])}</div><div class=meter>{seg}</div>"
                  f"<div class=ml><span>정상</span><span>주의</span><span>위험</span></div><ul class=why>{why}</ul>{todo}",
                  f"risk r-{lv}", "risk")


def next_action(d: dict) -> dict | None:
    """가장 급한 사건(목록 첫 줄부터)의 아직 안 한 '먼저 할 일' 하나. 분석 결과(briefing.actions)의 문장 그대로."""
    for i in d["incidents"]:
        if i.get("next") and i["verdict"] == "attack" and not i["blocked"]:
            return i["next"]
    return None


def ring(label: str, done: int, total: int, tone: str, role: str) -> str:
    """완료/전체 고리. 전체가 0이면 비율을 지어내지 않고 '—'."""
    r, c = 30, 2 * math.pi * 30
    if total:
        pct = done / total
        arc = (f"<circle class='arc {tone}' cx=40 cy=40 r={r} stroke-dasharray='{pct * c:.1f} {c:.1f}' "
               "transform='rotate(-90 40 40)'/>")
        mid = f"{round(pct * 100)}<tspan class=u>%</tspan>"
        sub = f"{done}/{total}"
    else:
        arc, mid, sub = "", "—", "기록 없음"
    return (f"<div class=ring data-role={role} data-done={done} data-total={total}><svg viewBox='0 0 80 80' role=img "
            f"aria-label='{e(label)} {e(sub)}'><circle class=trk cx=40 cy=40 r='{r}'/>{arc}"
            f"<text x=40 y=45 text-anchor=middle class=rv>{mid}</text></svg><b>{e(label)}</b><small class=num>{e(sub)}</small></div>")


def rings(d: dict) -> str:
    """대응 고리 3개: 열린 사건의 먼저 할 일 완료, 방화벽 수정안 적용 표시, 지난 24시간 경보 중 끝낸 것."""
    live = [i for i in d["incidents"] if i["n_first"]]
    nf, nd = sum(i["n_first"] for i in live), sum(i["n_done"] for i in live)
    na, nt = d["n_fix_applied"], d["n_fix_applied"] + d["n_fix_pending"]
    return ("<div class=rings>" + ring("할 일 마침", nd, nf, "ok", "g-tasks") + ring("방화벽 고침", na, nt, "ok", "g-fix")
            + ring("오늘 경보 처리", d["closed24"], d["n24"], "ok", "g-closed") + "</div>")


RINGS_HOW = "초록이 꽉 찰수록 대응을 마친 것(마친 수/전체)."


def gauges(d: dict) -> str:
    return _panel("대응을 얼마나 했나", rings(d) + f"<p class=how>{RINGS_HOW}</p>", "", "gauges")


def calendar(d: dict) -> str:
    n14 = sum(x["n"] for x in d["days"])
    a14 = sum(x["attack"] for x in d["days"])
    return _panel("최근 2주 경보", cal(d), "", "calendar", f"<em class=num>{n14}건 · 공격 {a14}</em>")


def cal(d: dict) -> str:
    """14일 달력 열지도: 칸 진하기 = 그날 받은 경보 수, 빨간 숫자 = 그중 공격 판정."""
    days = d["days"]
    mx = max([x["n"] for x in days] + [1])
    cells = []
    for x in days:
        dd = x["day"]
        tip = f"{dd} · 경보 {x['n']}건" + (f" (공격 판정 {x['attack']}건)" if x["n"] else "")
        cells.append(f"<div class='cd{' z' if not x['n'] else ''}' style='--a:{x['n'] / mx:.2f}' title='{e(tip)}'>"
                     f"<span class=dn>{int(dd[8:])}</span><b class=num>{x['n'] or ''}</b>"
                     + (f"<i class=num>{x['attack']}</i>" if x["attack"] else "") + "</div>")
    n14 = sum(x["n"] for x in days)
    a14 = sum(x["attack"] for x in days)
    return (f"<div class=cal data-role=cal role=img aria-label='지난 14일 경보 {n14}건, 공격 판정 {a14}건'>{''.join(cells)}</div>"
            "<div class=vlg><span><i class=sq></i>진할수록 경보가 많았던 날</span><span><i class=rd></i>그중 공격</span></div>")


# ------------------------------------------------------------------ 가운데
GRAPH_EMPTY = "지난 24시간·열린 경보에 공격으로 판정된 사건이 없어 그릴 경로가 없습니다."
GRAPH_LEGEND = ("<div class=vlg><span><i class=ln></i>선이 굵을수록 여러 번</span>"
                "<span><i class='ln hot'></i>빨간 선 = 계정·키 탈취, 뒷문 설치, 자료 유출처럼 위험한 단계까지 감</span></div>")
GRAPH_HOW = "읽는 법: 왼쪽 IP에서 온 공격이 가운데 자원(서버·계정·웹 주소)을 노려 오른쪽 단계까지 갔습니다."


def path_graph(d: dict) -> str:
    svg = path_svg(d, simple=True)
    if not svg:
        return _panel("공격 경로", f"<p class=empty>{GRAPH_EMPTY}</p>", "graph", "graph")
    return _panel("공격 경로", svg + GRAPH_LEGEND, "graph", "graph", f"<em>{GRAPH_HOW}</em>")


def path_svg(d: dict, w: int = 640, h: int = 300, simple: bool = True) -> str:
    """출발지 → 노린 자원 → 가장 멀리 간 단계. 선 굵기 = 사건 수. 상위 출발지 5개와 그와 이어진 자원 6개까지만. 없으면 빈 문자열."""
    ips = [x["ip"] for x in d["top_ips"]]
    if not ips:
        return ""
    ir = [x for x in d["links_ip_res"] if x["ip"] in ips]
    rsum: dict[str, int] = {}
    for x in ir:
        rsum[x["res"]] = rsum.get(x["res"], 0) + x["n"]
    res: list[str] = []
    for ip in ips:  # 출발지마다 가장 굵은 연결 하나는 남긴다(선 없는 출발지가 생기지 않게)
        best = sorted((x for x in ir if x["ip"] == ip), key=lambda x: (-x["n"], x["res"]))
        if best and best[0]["res"] not in res and len(res) < 6:
            res.append(best[0]["res"])
    for k, _ in sorted(rsum.items(), key=lambda kv: (-kv[1], kv[0])):
        if len(res) >= 6:
            break
        if k not in res:
            res.append(k)
    ir = [x for x in ir if x["res"] in res]
    rs = [x for x in d["links_res_stage"] if x["res"] in res or x["res"] in ips]
    stages = [s for s in board.STAGES if any(x["stage"] == s for x in rs)]
    top, bot = 28, h - 14

    def ys(n):
        return [top + (bot - top) * (k + .5) / n for k in range(n)] if n else []
    yi, yr, yst = dict(zip(ips, ys(len(ips)))), dict(zip(res, ys(len(res)))), dict(zip(stages, ys(len(stages))))
    x0, x1, x2 = 150, w // 2 + 20, w - 150
    mx = max([x["n"] for x in ir + rs] + [1])
    edges = []

    def edge(xa, ya, xb, yb, n, hot, tip):
        sw = 1.5 + 6 * n / mx
        mxp = (xa + xb) / 2
        edges.append(f"<path class='ed{' hot' if hot else ''}' d='M{xa},{ya:.1f} C{mxp},{ya:.1f} {mxp},{yb:.1f} {xb},{yb:.1f}' "
                     f"stroke-width='{sw:.1f}'><title>{e(tip)}</title></path>")
    for x in ir:
        edge(x0 + 6, yi[x["ip"]], x1 - 6, yr[x["res"]], x["n"], False, f"{x['ip']} → {x['res']} · 사건 {x['n']}")
    for x in rs:
        ya = yr.get(x["res"], yi.get(x["res"]))
        xa = x1 + 6 if x["res"] in yr else x0 + 6
        edge(xa, ya, x2 - 6, yst[x["stage"]], x["n"], x["stage"] in HOT,
             f"{x['res']} → {board.stage_name(x['stage'], simple)} · 사건 {x['n']}")
    ipev = {x["ip"]: x["events"] for x in d["top_ips"]}
    nodes = []
    for ip in ips:
        nodes.append(f"<circle class='nd ip' cx={x0} cy={yi[ip]:.1f} r=6><title>{e(ip)} · 탐지 이벤트 {ipev[ip]:,}건</title></circle>"
                     f"<text x={x0 - 12} y={yi[ip] + 4:.1f} text-anchor=end class='nl mono'>{e(ip)}</text>")
    for r_ in res:
        nodes.append(f"<rect class='nd rs' x={x1 - 6} y={yr[r_] - 6:.1f} width=12 height=12 rx=2><title>{e(r_)}</title></rect>"
                     f"<text x={x1} y={yr[r_] - 11:.1f} text-anchor=middle class='nl mono sm'>{e(_cut(r_, 22))}</text>")
    for s in stages:
        nodes.append(f"<path class='nd st{' hot' if s in HOT else ''}' d='M{x2},{yst[s] - 7:.1f} l7,7 l-7,7 l-7,-7z'><title>{e(STAGE_KO.get(s, s))}</title></path>"
                     f"<text x={x2 + 14} y={yst[s] + 4:.1f} class=nl>{e(board.stage_name(s, simple))}</text>")
    hdr = (f"<text x={x0} y=12 text-anchor=middle class=ch>어디서 왔나 (공격 IP)</text>"
           f"<text x={x1} y=12 text-anchor=middle class=ch>무엇을 노렸나</text>"
           f"<text x={x2} y=12 text-anchor=middle class=ch>어디까지 갔나</text>")
    return (f"<svg class=pg viewBox='0 0 {w} {h}' preserveAspectRatio='xMidYMid meet' role=img data-role=pathsvg "
            f"aria-label='공격 경로: 출발지 {len(ips)}개, 자원 {len(res)}개, 단계 {len(stages)}개'>{hdr}{''.join(edges)}{''.join(nodes)}</svg>")


def timeline(d: dict, w: int = 420, h: int = 120) -> str:
    hrs, att = d["hours"], d["hours_attack"]
    labels = board.kst_hour_labels(d["since"])
    top = max(hrs + [1])
    bw = w / 24
    bars = []
    for k in range(24):
        n, a = hrs[k], att[k]
        x = k * bw + 2
        hn, ha = (h - 18) * n / top, (h - 18) * a / top
        tip = f"{labels[k]}~ · 경보 {n}건, 공격 판정 {a}건"
        bars.append(f"<g><title>{e(tip)}</title><rect class=hit x={x - 2:.1f} y=0 width={bw:.1f} height='{h - 16}'/>"
                    + (f"<rect class=o x={x:.1f} y={h - 18 - hn:.1f} width={bw - 4:.1f} height='{hn - ha:.1f}'/>" if n > a else "")
                    + (f"<rect class=a x={x:.1f} y={h - 18 - ha:.1f} width={bw - 4:.1f} height='{ha:.1f}'/>" if a else "") + "</g>")
    ax = "".join(f"<text x={k * bw + 2:.1f} y={h - 3} class=ax>{e(labels[k])}</text>" for k in (0, 6, 12, 18))
    svg = (f"<svg class=tl viewBox='0 0 {w} {h}' preserveAspectRatio='none' role=img aria-label='지난 24시간 경보 {d['n24']}건, 공격 판정 {d['a24']}건'>"
           f"<line x1=0 x2={w} y1={h - 18} y2={h - 18} class='base'/>{''.join(bars)}{ax}"
           f"<text x={w} y={h - 3} text-anchor=end class=ax>지금</text></svg>")
    return _panel("지난 24시간 경보", svg + "<div class=vlg><span><i class=rd></i>공격으로 판정</span><span><i class=gy></i>공격 아님·확인 필요</span>"
                  f"<span class=num style='margin-left:auto'>세로 최대 {top}건</span></div>",
                  "", "timeline", f"<em class=num>{d['n24']}건 · 공격 {d['a24']}</em>")


def fixes(d: dict, base: str) -> str:
    rows = "".join(
        f"<a class=fx href='{e(base)}/alerts/{e(f['alert'])}' data-role=fix><span class=k>{e(f['kind'])}</span>"
        f"<span class='r mono'>{e(_cut(f['resource'], 26))}</span>"
        f"<span class='pr {'now' if f['priority'] == 'now' else ''}'>{'지금' if f['priority'] == 'now' else '곧'}</span></a>"
        for f in [x for x in d["fixes"] if not x["applied"]][:4])
    if not rows:
        rows = "<p class=empty>남은 방화벽 수정안이 없습니다.</p>"
    return _panel("아직 안 고친 방화벽", rows, "", "fixes", f"<em class=num>{d['n_fix_pending']}개</em>")


# ------------------------------------------------------------------ 오른쪽
def radar(d: dict, size: int = 260) -> str:
    """단계마다 '그 단계까지 온 열린 사건 수'. 축 10개, 바깥 고리 = 가장 많은 단계의 값."""
    heat = d["stage_heat"]
    st = board.STAGES
    mx = max(list(heat.values()) + [1])
    cx = cy = size / 2
    R = size / 2 - 34

    def pt(k, v):
        a = -math.pi / 2 + 2 * math.pi * k / len(st)
        return cx + R * v * math.cos(a), cy + R * v * math.sin(a)
    rings = "".join(f"<polygon class=gr points='{' '.join(f'{x:.1f},{y:.1f}' for x, y in (pt(k, f) for k in range(len(st))))}'/>"
                    for f in (1 / 3, 2 / 3, 1))
    spokes = "".join(f"<line class=gr x1={cx} y1={cy} x2={pt(k, 1)[0]:.1f} y2='{pt(k, 1)[1]:.1f}'/>" for k in range(len(st)))
    poly = " ".join(f"{x:.1f},{y:.1f}" for x, y in (pt(k, heat[s] / mx) for k, s in enumerate(st)))
    dots = "".join(f"<circle class='dt{' hot' if s in HOT else ''}' cx={pt(k, heat[s] / mx)[0]:.1f} cy={pt(k, heat[s] / mx)[1]:.1f} r=4>"
                   f"<title>{e(board.stage_name(s))} · 사건 {heat[s]}</title></circle>" for k, s in enumerate(st) if heat[s])
    lab = []
    for k, s in enumerate(st):
        x, y = pt(k, 1.17)
        anc = "middle" if abs(x - cx) < 8 else ("start" if x > cx else "end")
        lab.append(f"<text x={x:.1f} y={y + 4:.1f} text-anchor={anc} class='rl{' on' if heat[s] else ''}'>{e(board.stage_name(s))}"
                   + (f" <tspan class=num>{heat[s]}</tspan>" if heat[s] else "") + "</text>")
    total = sum(1 for v in heat.values() if v)
    svg = (f"<svg class=rdr viewBox='-118 -4 {size + 236} {size + 8}' role=img aria-label='공격 단계 레이더: 사건이 있는 단계 {total}개'>"
           f"{rings}{spokes}" + (f"<polygon class=ar points='{poly}'/>" if total else "") + f"{dots}{''.join(lab)}"
           f"<text x={cx} y={cy + 4} text-anchor=middle class=rc>{'' if total else '사건 없음'}</text></svg>")
    return _panel("공격이 어디까지 왔나", svg + "<p class=how>빨간 면이 넓을수록 공격이 여러 단계에 걸쳐 진행된 것. "
                  f"숫자는 그 단계까지 온 열린 사건 수(바깥 고리 = {mx}건).</p>", "radar", "radar")


def incidents(d: dict, base: str) -> str:
    st = board.STAGES
    rows = []
    for i in d["incidents"][:4]:
        att = i["verdict"] == "attack" and not i["blocked"]
        tone = "danger" if att else "n" if i["blocked"] else "warn"
        dots = "".join(f"<i class='{tone if s in i['stages'] else ''}{' hot' if s in i['stages'] and s in HOT and att else ''}'></i>" for s in st)
        if i["blocked"]:
            stt = "막힘"
        elif i["n_first"] and i["n_done"] >= i["n_first"]:
            stt = "할 일 완료"
        elif i["n_first"]:
            stt = f"할 일 {i['n_done']}/{i['n_first']}"
        else:
            stt = "확인 필요"
        rows.append(f"<a class='inc {tone}' href='{e(base)}/alerts/{e(i['alert'])}' data-role=incident>"
                    f"<b>{e(_cut(i['title'], 34))}</b><span class=tk aria-hidden=true>{dots}</span>"
                    f"<small><span class=mono>{e(', '.join(i['ips'][:2]) or '출발지 기록 없음')}</span><span class=s>{e(stt)}</span></small></a>")
    if not rows:
        rows = ["<p class=empty>끝나지 않은 경보에 사건이 없습니다.</p>"]
    return _panel("처리 중인 사건", "".join(rows) + "<p class=how>막대는 왼쪽(정찰)에서 오른쪽(피해)으로 공격이 간 단계. 빨간 칸이 오른쪽일수록 심각.</p>",
                  "incs", "incidents", f"<em class=num>{len(d['incidents'])}개</em>")


# ------------------------------------------------------------------ 한 장
def page(ctx: dict, d: dict, now: datetime | None = None) -> str:
    base = ctx["base"]
    now = now or datetime.now(timezone.utc)
    lv = d["risk"]["level"]
    last = d["last_received"]
    body = (f"<header class=top><a class=brand href='{e(base)}'>{MARK}<span>LogFinder <em>관제</em></span></a>"
            f"<span class=org>{e(ctx['org'].name)}</span><span class='chip {lv}' data-role=chip>{e(d['risk']['label'])}</span>"
            f"<span class=sp></span><span class=meta>마지막 경보 <b class=num data-ts='{e(last or '')}'>{'기록 없음' if not last else ''}</b></span>"
            f"<span class='clock num' id=clock data-role=clock>{now.astimezone(board.KST).strftime('%Y-%m-%d %H:%M:%S')}</span>"
            f"<a class=back href='{e(base)}'>현황판으로</a></header>"
            f"<div data-fp={e(d.get('fingerprint') or '')} data-poll={board.poll_seconds()} hidden></div><main class=g><div class=c1>{risk(d)}{gauges(d)}{calendar(d)}</div>"
            f"<div class=c2>{path_graph(d)}<div class=c2b>{timeline(d)}{fixes(d, base)}</div></div>"
            f"<div class=c3>{radar(d)}{incidents(d, base)}</div></main>")
    return ("<!doctype html><html lang=ko><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            "<meta name=referrer content=no-referrer><meta name=color-scheme content=dark><link rel=icon type='image/svg+xml' href='/brand/favicon.svg'>"
            f"<title>관제 · {e(ctx['org'].name)} · LogFinder</title><style>{CSS}</style></head><body>{body}{JS}</body></html>")


JS = """<script>(function(){
const c=document.getElementById("clock"),f=new Intl.DateTimeFormat("sv-SE",{timeZone:"Asia/Seoul",year:"numeric",month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit",second:"2-digit",hour12:false});
function tick(){c.textContent=f.format(new Date()).replace(",","")}tick();setInterval(tick,1000);
const l=document.querySelector("[data-ts]");function ago(){const t=l&&l.dataset.ts;if(!t)return;const s=(Date.now()-Date.parse(t))/1000;
 l.textContent=s<90?"방금":s<3600?Math.floor(s/60)+"분 전":s<86400?Math.floor(s/3600)+"시간 전":Math.floor(s/86400)+"일 전"}ago();setInterval(ago,30000);
const fp=document.querySelector("[data-fp]"),ms=Math.max(2000,(+(fp&&fp.dataset.poll)||60)*1000);
if(fp)setInterval(()=>fetch(location.href,{credentials:"same-origin"}).then(r=>r.ok?r.text():"").then(t=>{
 const m=t.match(/data-fp=([0-9a-f]+)/);if(m&&m[1]!==fp.dataset.fp)location.reload()}).catch(()=>{}),ms);
else setTimeout(()=>location.reload(),60000);
})();</script>"""

CSS = """
:root{--bg:#050a12;--pn:#0a1320;--ln:rgba(56,189,248,.18);--ln2:rgba(56,189,248,.42);--cy:#38bdf8;--tx:#e2e8f0;--t2:#94a3b8;--t3:#8494aa;
 --dg:#ff5d57;--wn:#f5a524;--ok:#2fbf71;--gy:#64748b;--font:"Pretendard Variable","Pretendard","Noto Sans KR","Noto Sans CJK KR","Malgun Gothic",system-ui,sans-serif;
 --mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
*{box-sizing:border-box;min-width:0}
html,body{margin:0;background:var(--bg);color:var(--tx);font:400 14px/1.5 var(--font);-webkit-font-smoothing:antialiased}
body{background-image:linear-gradient(rgba(56,189,248,.035) 1px,transparent 1px),linear-gradient(90deg,rgba(56,189,248,.035) 1px,transparent 1px);background-size:32px 32px;min-height:100vh}
a{color:inherit;text-decoration:none}.num{font-variant-numeric:tabular-nums}.mono{font-family:var(--mono)}
.top{display:flex;align-items:center;gap:14px;height:52px;padding:0 18px;border-bottom:1px solid var(--ln);background:rgba(5,10,18,.85)}
.brand{display:flex;align-items:center;gap:8px;font-weight:700}.brand .mark{width:24px;height:24px}.brand svg{width:24px;height:24px;display:block}.brand em{font-style:normal;color:var(--cy);font-weight:600;letter-spacing:.12em;font-size:12px;margin-left:4px}
.org{color:var(--t2)}.sp{flex:1}.meta{color:var(--t3);font-size:12.5px}.meta b{color:var(--t2);font-weight:600}
.chip{padding:2px 10px;border-radius:4px;font-weight:700;font-size:13px;border:1px solid}.chip.danger{color:var(--dg);border-color:var(--dg);background:rgba(255,93,87,.1)}
.chip.warn{color:var(--wn);border-color:var(--wn)}.chip.ok{color:var(--ok);border-color:var(--ok)}
.clock{font-family:var(--mono);color:var(--cy);font-size:14px;letter-spacing:.04em}
.back{font-size:12.5px;color:var(--t2);border:1px solid var(--ln);padding:4px 10px;border-radius:4px}.back:hover{border-color:var(--cy);color:var(--tx)}
.g{display:grid;gap:12px;padding:12px}
@media (min-width:1100px){.g{grid-template-columns:290px minmax(0,1fr) 300px;height:calc(100vh - 52px)}.c1,.c2,.c3{display:flex;flex-direction:column;gap:12px;min-height:0}}
.c1,.c2,.c3{display:grid;gap:12px}
.c2b{display:grid;gap:12px}@media (min-width:1100px){.c2b{grid-template-columns:minmax(0,1.4fr) minmax(0,1fr);flex:none}}
.p{position:relative;background:linear-gradient(180deg,rgba(14,26,44,.92),rgba(9,17,29,.92));border:1px solid var(--ln);border-radius:4px;padding:10px 12px 12px}
.p::before,.p::after{content:"";position:absolute;width:10px;height:10px;border:2px solid var(--cy);opacity:.75}
.p::before{top:-1px;left:-1px;border-right:0;border-bottom:0}.p::after{bottom:-1px;right:-1px;border-left:0;border-top:0}
.p h2{display:flex;align-items:center;gap:8px;margin:0 0 8px;font-size:12px;font-weight:600;letter-spacing:.08em;color:var(--cy)}
.p h2 span::before{content:"";display:inline-block;width:6px;height:6px;margin-right:7px;background:var(--cy);transform:rotate(45deg);vertical-align:1px}
.p h2 em{margin-left:auto;font-style:normal;color:var(--t3);letter-spacing:0;font-weight:500;text-align:right}
.empty{color:var(--t2);font-size:13px;margin:8px 0}
.how{margin:6px 0 0;font-size:11.5px;line-height:1.45;color:var(--t3)}
.todo{margin-top:10px;padding:8px 10px;border:1px solid rgba(255,93,87,.45);background:rgba(255,93,87,.07);font-size:12.5px;line-height:1.45}
.todo b{display:block;color:var(--dg);font-size:11.5px;letter-spacing:.06em;margin-bottom:2px}.todo small{display:block;color:var(--t2);font-size:11.5px;margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.vlg{display:flex;flex-wrap:wrap;gap:12px;font-size:11.5px;color:var(--t3);margin-top:6px}.vlg span{display:flex;align-items:center;gap:5px}
.vlg i{display:inline-block;width:9px;height:9px;border-radius:2px}.vlg .rd{background:var(--dg)}.vlg .gy{background:var(--gy)}.vlg .sq{background:rgba(56,189,248,.55)}
.vlg .ln{width:16px;height:3px;background:var(--gy)}.vlg .ln.hot{background:var(--dg)}
/* 위험도 */
.risk.r-danger{border-color:rgba(255,93,87,.5);box-shadow:inset 0 0 40px rgba(255,93,87,.08)}
.lvl{font-size:42px;font-weight:800;line-height:1;letter-spacing:-.02em}.lvl.danger{color:var(--dg);text-shadow:0 0 18px rgba(255,93,87,.35)}.lvl.warn{color:var(--wn)}.lvl.ok{color:var(--ok)}
.meter{display:grid;grid-template-columns:repeat(3,1fr);gap:3px;margin-top:10px}.meter i{height:6px;background:rgba(148,163,184,.2)}
.meter i.on.ok{background:var(--ok)}.meter i.on.warn{background:var(--wn)}.meter i.on.danger{background:var(--dg)}
.ml{display:grid;grid-template-columns:repeat(3,1fr);font-size:11.5px;color:var(--t3);margin-top:3px}
.why{margin:8px 0 0;padding-left:16px;font-size:12.5px;line-height:1.45;color:var(--tx)}.why li+li{margin-top:3px}
/* 고리 */
.rings{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;text-align:center}
.ring svg{width:66px;height:66px;display:block;margin:0 auto}.ring b{display:block;font-size:11.5px;font-weight:600;color:var(--t2);line-height:1.3}.ring small{color:var(--t3);font-size:11.5px}
.trk{fill:none;stroke:rgba(148,163,184,.16);stroke-width:7}.arc{fill:none;stroke-width:7;stroke-linecap:round}.arc.ok{stroke:var(--ok)}
.rv{fill:var(--tx);font:700 17px var(--font)}.rv .u{font-size:11.5px;fill:var(--t2)}
/* 달력 */
.cal{display:grid;grid-template-columns:repeat(7,1fr);gap:3px}
.cd{position:relative;height:36px;border:1px solid var(--ln);background:rgba(56,189,248,calc(var(--a) * .55 + .03));padding:2px 4px}
.cd.z{background:rgba(148,163,184,.04)}.cd .dn{font-size:11.5px;color:var(--t2)}.cd b{position:absolute;right:4px;bottom:1px;font-size:13px}
.cd i{position:absolute;right:4px;top:3px;font-style:normal;font-size:11.5px;font-weight:700;color:#fff;background:var(--dg);border-radius:3px;padding:0 3px;line-height:14px}
/* 경로 그래프 */
.graph{flex:1;display:flex;flex-direction:column;min-height:0}.pg{width:100%;flex:1;min-height:220px}
.ch{fill:var(--t3);font:600 11.5px var(--font);letter-spacing:.06em}
.ed{fill:none;stroke:rgba(100,116,139,.55)}.ed.hot{stroke:rgba(255,93,87,.65)}.ed:hover{stroke:var(--cy)}
.nd.ip{fill:var(--bg);stroke:var(--cy);stroke-width:2}.nd.rs{fill:var(--bg);stroke:var(--tx);stroke-width:1.5}.nd.st{fill:var(--gy)}.nd.st.hot{fill:var(--dg)}
.nl{fill:var(--tx);font:500 12px var(--font)}.nl.mono{font-family:var(--mono);font-size:11.5px}.nl.sm{font-size:11.5px;fill:var(--t2)}
/* 24시간 */
.tl{width:100%;height:120px;display:block}.tl .a{fill:var(--dg)}.tl .o{fill:var(--gy)}.tl .hit{fill:transparent}.tl g:hover .hit{fill:rgba(56,189,248,.08)}
.tl .base{stroke:var(--ln2)}.tl .ax{fill:var(--t3);font:11.5px var(--font)}
/* 수정안 */
.fx{display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:8px;align-items:center;padding:6px 0;border-top:1px solid var(--ln);font-size:12.5px}.fx:first-of-type{border-top:0}
.fx .k{font-size:11.5px;color:var(--cy);border:1px solid var(--ln2);padding:0 5px;border-radius:3px}.fx .r{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fx .pr{font-size:11.5px;color:var(--wn)}.fx .pr.now{color:var(--dg);font-weight:700}.fx:hover .r{color:var(--cy)}
/* 레이더 */
.rdr{width:100%;max-width:360px;display:block;margin:0 auto}.gr{fill:none;stroke:rgba(56,189,248,.16)}
.ar{fill:rgba(255,93,87,.18);stroke:var(--dg);stroke-width:2;stroke-linejoin:round}.dt{fill:var(--wn);stroke:var(--bg);stroke-width:2}.dt.hot{fill:var(--dg)}
.rl{fill:var(--t3);font:500 14px var(--font)}.rl.on{fill:var(--tx);font-weight:600}.rc{fill:var(--t3);font:12px var(--font)}
/* 열린 사건 */
.incs{flex:1;min-height:0;overflow:auto}
.inc{display:block;padding:8px 0;border-top:1px solid var(--ln)}.inc:first-of-type{border-top:0}.inc b{display:block;font-size:12.5px;font-weight:600;line-height:1.35}
.inc:hover b{color:var(--cy)}
.tk{display:grid;grid-template-columns:repeat(10,1fr);gap:3px;margin:6px 0 4px}.tk i{height:5px;background:rgba(148,163,184,.16)}
.tk i.danger{background:var(--dg)}.tk i.warn{background:var(--wn)}.tk i.n{background:var(--gy)}.tk i.hot{box-shadow:0 0 6px rgba(255,93,87,.8)}
.inc small{display:flex;gap:8px;font-size:11.5px;color:var(--t3)}.inc small .s{margin-left:auto;color:var(--t2)}
@media (max-width:1099px){.top{flex-wrap:wrap;height:auto;padding:8px 12px}.clock{order:9}}
"""
