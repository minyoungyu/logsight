"""
관리자 대시보드 화면(조직별). 서버에서 HTML을 만들고, 자바스크립트는 탭 전환·복사·완료 표시처럼 작은 일만 한다.

화면: 로그인 → 조직 선택 → 개요 → 경보 목록 → 경보 상세(→ 상세 보고서) · 조직 설정.
한 코드가 휴대폰(아래 탭 막대·아래에서 올라오는 시트)과 PC(왼쪽 메뉴)를 모두 그린다. 밝은·어두운 화면은 기기 설정을 따른다.
숫자와 문장은 경보 폴더의 report.json·run.json·triage.json·tasks.json과 조직 설정에서만 읽는다.
없는 값은 지어내지 않고 '기록 없음'으로 보인다.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from html import escape
from pathlib import Path

from . import board
from . import ops
from . import briefing as bf
from . import dashboard as db
from . import plain
from .analyze import STAGE_KO
from . import report as rp
from .report import _explain_mode, _uses_ai
from .tenants import ROLES

CSS = (Path(__file__).with_name("console.css")).read_text(encoding="utf-8")
KST = timezone(timedelta(hours=9))
NONE = "<span class=t3>기록 없음</span>"
TONE = {"attack": ("danger", "공격이 있었습니다", "alert"), "medium": ("warn", "확인이 필요합니다", "help"),
        "low": ("ok", "급하지 않습니다", "shield")}
CLOSE_SUB = {"resolved": "할 일을 마쳤고 더 볼 것이 없음", "ours": "공격이 아니라 정상 작업",
             "unsure": "열린 채로 두고 나중에 다시 확인"}
CLOSE_ICON = {"resolved": ("ok", "check"), "ours": ("n", "users"), "unsure": ("warn", "help")}
SEV_BADGE = {"high": ("danger", "높음"), "medium": ("warn", "중간"), "low": ("n", "낮음")}

# lucide 계열 선 아이콘(24px 격자)
from ._icons import ICONS, MARK  # noqa: E402


def sv(name: str, cls: str = "") -> str:
    return f'<svg class="i {cls}" viewBox="0 0 24 24" aria-hidden=true>{ICONS.get(name, "")}</svg>'


def e(s) -> str:
    return escape(str(s if s is not None else ""))


def kst(iso: str | None, short: bool = False) -> str:
    if not iso:
        return ""
    try:
        d = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return e(iso)
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(KST).strftime("%m-%d %H:%M" if short else "%Y-%m-%d %H:%M")


def took_text(t) -> str:
    """받은 뒤 보고서까지 걸린 시간. 1초 안에 끝나면 '0.0초'처럼 반올림해 보이지 않게 '1초 미만'으로 적는다."""
    if not isinstance(t, (int, float)):
        return "기록 없음"
    if t < 1:
        return "1초 미만" + (f"({t:.2f}초)" if t >= 0.01 else "")
    return f"{t:,.1f}초" if t < 60 else f"{int(t // 60)}분 {int(t % 60)}초"


def ai_stage_text(ai: bool, stage: str | None = None, secs=None) -> str:
    """판정 단계 표시: 1차는 늘 규칙, 2차는 AI(켰을 때만). 비용·속도·키 없이도 동작하려고 나눈 설계를 화면에 그대로 보인다.
    stage는 run.json의 ai_stage(2차 AI 판정을 뒤따라 돌릴 때만 있음): running·done·failed·off."""
    took = f", {secs:,.0f}초" if isinstance(secs, (int, float)) else ""
    if stage == "running":
        return "1차 규칙 판정 완료 · 2차 AI 판정 진행 중(보통 1~2분, 끝나면 이 화면이 바뀝니다)"
    if stage == "failed":
        return "1차 규칙 판정 · 2차 AI 판정 실패(규칙 판정 결과를 그대로 보여 줍니다)"
    if ai:
        return f"1차 규칙 판정 · 2차 AI 판정(Claude) 완료{took}"
    return "1차 규칙 판정 · 2차 AI 판정 꺼짐(API 키 없음 또는 끈 설정)"


def ai_badge(ai: bool, stage: str | None = None) -> str:
    """경보 머리의 판정 단계 배지: 심사·사용자가 AI가 실제로 돌았는지 바로 보게."""
    if stage == "running":
        return "<span class='badge warn' data-role=aibadge>2차 AI 판정 중</span>"
    if ai:
        return "<span class='badge brand' data-role=aibadge>2차 AI 판정 완료</span>"
    return "<span class='badge' data-role=aibadge>1차 규칙 판정</span>"


def ago(iso: str | None, now: datetime | None = None) -> str:
    if not iso:
        return ""
    try:
        d = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return ""
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    s = ((now or datetime.now(timezone.utc)) - d).total_seconds()
    if s < 90:
        return "방금"
    if s < 3600:
        return f"{int(s // 60)}분 전"
    if s < 86400:
        return f"{int(s // 3600)}시간 전"
    return kst(iso)


# ------------------------------------------------------------------ 문서 틀
HEAD = """<!doctype html><html lang=ko><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name=color-scheme content="dark"><meta name=format-detection content="telephone=no">
<meta name=theme-color content="#050608">
<meta name=apple-mobile-web-app-capable content=yes><meta name=mobile-web-app-capable content=yes>
<meta name=apple-mobile-web-app-title content=LogFinder><meta name=apple-mobile-web-app-status-bar-style content=black>
<meta name=referrer content=no-referrer>
<link rel=manifest href="/manifest.webmanifest">
<link rel=icon type="image/svg+xml" href="/brand/favicon.svg"><link rel=icon type="image/png" sizes=32x32 href="/brand/favicon-32.png">
<link rel=apple-touch-icon href="/brand/apple-touch-icon-180.png">
<title>{title} · LogFinder</title><style>{css}</style></head>"""

JS = """<script>(function(){
const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)];
let tt;function toast(m){const t=$("#toast");if(!t)return;$("#toastmsg").textContent=m;t.classList.add("on");clearTimeout(tt);tt=setTimeout(()=>t.classList.remove("on"),1800)}
function tabs(sel,attr,pane){$$(sel).forEach(b=>b.onclick=()=>{$$(sel).forEach(x=>{x.classList.toggle("on",x===b);x.setAttribute("aria-selected",x===b)});$$(pane).forEach(p=>{p.classList.toggle("on",p.id.split("-")[0]===b.dataset[attr]);const f=p.classList.contains("on")&&p.querySelector("details.fullwrap");if(f)f.open=true})})}
tabs(".segtabs button","p",".pane");tabs(".stabs button","s",".spane");
$$("[data-copy]").forEach(b=>b.onclick=async()=>{const t=b.parentElement.querySelector("pre").innerText;
 try{await navigator.clipboard.writeText(t)}catch(_){const a=document.createElement("textarea");a.value=t;document.body.appendChild(a);a.select();document.execCommand("copy");a.remove()}
 toast("명령을 복사했습니다")});
$$("[data-done]").forEach(b=>b.onclick=async()=>{const task=b.closest(".task"),on=!task.classList.contains("done");
 const f=new FormData();f.append("fix",b.dataset.done);f.append("done",on?"1":"0");
 try{const r=await fetch(b.dataset.url,{method:"POST",body:f,credentials:"same-origin"});if(!r.ok)throw 0;
  task.classList.toggle("done",on);b.firstElementChild.innerHTML=on?b.dataset.ck:b.dataset.n;b.setAttribute("aria-pressed",on);toast(on?"완료로 표시했습니다":"완료 표시를 지웠습니다")}
 catch(_){toast("저장하지 못했습니다. 다시 시도하세요")}});
const m=$("#tlmore");if(m)m.onclick=()=>{$("#tl").classList.remove("clip");m.remove()};
const sc=$("#scrim");if(sc){$$("[data-open]").forEach(b=>b.onclick=()=>sc.classList.add("on"));$$("[data-x]").forEach(b=>b.onclick=()=>sc.classList.remove("on"));
 sc.onclick=ev=>{if(ev.target===sc)sc.classList.remove("on")};document.addEventListener("keydown",ev=>{if(ev.key==="Escape")sc.classList.remove("on")})}
$$("[data-print]").forEach(b=>b.onclick=()=>window.print());
$$("[data-share]").forEach(b=>b.onclick=async()=>{const t=b.dataset.share+"\\n\\n열기: "+location.origin+location.pathname;
 if(navigator.share){try{await navigator.share({title:"LogFinder 경보",text:t});return}catch(_){}}
 try{await navigator.clipboard.writeText(t)}catch(_){const a=document.createElement("textarea");a.value=t;document.body.appendChild(a);a.select();document.execCommand("copy");a.remove()}
 toast("할 일과 링크를 복사했습니다. 메신저에 붙여 넣으세요")});
const q=$("#q");if(q){const rows=$$("[data-q]"),em=$("#noresult");q.oninput=()=>{const v=q.value.trim().toLowerCase();let n=0;
 rows.forEach(r=>{const ok=!v||r.dataset.q.includes(v);r.style.display=ok?"":"none";n+=ok});if(em)em.style.display=n?"none":""}}
if(location.hash==="#saved")toast("저장했습니다");
const tip=document.createElement("div");tip.id="termtip";tip.setAttribute("role","tooltip");document.body.appendChild(tip);
function showTip(el){tip.textContent=el.dataset.def;tip.classList.add("on");const r=el.getBoundingClientRect(),w=tip.offsetWidth,h=tip.offsetHeight;
 let x=Math.min(Math.max(12,r.left),innerWidth-w-12),y=r.bottom+8;if(y+h>innerHeight-80)y=r.top-h-8;tip.style.left=x+"px";tip.style.top=y+"px"}
$$(".term").forEach(el=>{el.addEventListener("click",ev=>{ev.stopPropagation();showTip(el)});el.addEventListener("focus",()=>showTip(el));
 el.addEventListener("mouseenter",()=>showTip(el));el.addEventListener("mouseleave",()=>tip.classList.remove("on"));el.addEventListener("blur",()=>tip.classList.remove("on"))});
document.addEventListener("click",()=>tip.classList.remove("on"));addEventListener("scroll",()=>tip.classList.remove("on"),{passive:true});
$$("[data-guide]").forEach(g=>{try{if(!localStorage.getItem("ls.guide."+g.dataset.guide))g.hidden=false}catch(_){}});
$$("[data-guidex]").forEach(b=>b.onclick=()=>{try{localStorage.setItem("ls.guide."+b.dataset.guidex,"1")}catch(_){}
 const g=b.closest("[data-guide]");if(g)g.hidden=true});
})();</script>"""


def data_note() -> str:
    """데이터 출처 한 줄(LOGSIGHT_DATA_NOTE). 시연처럼 재현 데이터를 쓸 때 주소·계정 번호가 왜 예시 대역인지 화면에 밝힌다."""
    t = os.environ.get("LOGSIGHT_DATA_NOTE", "").strip()
    return f"<footer class=srcnote data-role=srcnote><b>데이터 출처</b> · {e(t)}</footer>" if t else ""


def guide_hint(key: str, text: str) -> str:
    """처음 오는 사람을 위한 한 줄 안내. 닫으면 이 브라우저가 기억한다(localStorage).
    서버는 숨긴 채로 그리고, 아직 닫지 않은 브라우저에서만 JS가 펼친다(화면을 어지럽히지 않는다)."""
    return (f"<div class=guide data-guide='{e(key)}' role=note hidden>{sv('help', 's')}"
            f"<span class=gt>{text}</span>"
            f"<button type=button class=gx data-guidex='{e(key)}' aria-label='안내 닫기'>&#10005;</button></div>")


def page(title: str, body: str, banner: str = "", script: bool = True) -> str:
    bn = (f"<div class=demo data-role=demo><b>합성 샘플</b><span>· {e(banner)}</span></div>" if banner else "")
    return (HEAD.replace("{title}", e(title)).replace("{css}", CSS)
            + f"<body class='{'has-bn' if banner else ''}'>{bn}{body}{data_note()}"
            + f"<div class=toast id=toast role=status aria-live=polite>{sv('check')}<span id=toastmsg></span></div>"
            + (JS if script else "") + "</body></html>")


def _brand(color: str = "") -> str:
    return f"<div class=brand style='padding:0;margin-bottom:40px{color}'>{MARK}LogFinder</div>"


def shell(ctx: dict, cur: str, crumb: str, body: str, dock: str = "") -> str:
    """왼쪽 메뉴(PC)·위 막대와 아래 탭(휴대폰)을 두른 앱 틀. ctx: org, base, member, role, n_open, n_orgs."""
    base, org = ctx["base"], ctx["org"]
    items = [("home", "현황판", base, 0, "home"), ("alerts", "경보", f"{base}/alerts", ctx.get("n_open", 0), "bell")]
    if ctx.get("role") == "admin":
        if ctx.get("service"):  # 로그인 웹서비스(LOGSIGHT_DB): 화면에서 구성원을 관리하고 감사 기록을 본다
            items.append(("mem", "구성원", f"{base}/members", 0, "users"))
            items.append(("aud", "감사 기록", f"{base}/audit", 0, "file"))
        items.append(("set", "설정", f"{base}/settings", 0, "gear"))

    def link(k, l, h, b, ic, cls=""):
        on = k == cur
        return (f"<a class='{cls} {'on' if on else ''}' href='{e(h)}'{' aria-current=page' if on else ''}>{sv(ic)}<span>{l}</span>"
                + (f"<span class=cnt>{b}</span>" if b else "") + "</a>")
    nav = "".join(link(*it, cls="anim") for it in items)
    sw = ctx.get("n_orgs", 1) > 1
    org_html = (f"<a class='orgsw anim' href='/app' data-role=org><span class=lg>{e(org.name[:1])}</span><span class=nm>{e(org.name)}</span>"
                + (f"<span class=chev>{sv('chevD', 's')}</span>" if sw else "") + "</a>")
    me = ctx.get("member")
    who = e(me.name if me else "이 컴퓨터")
    role = e(ROLES.get(ctx.get("role") or "", ""))
    csrf = f"<input type=hidden name=csrf value='{e(ctx['csrf'])}'>" if ctx.get("csrf") else ""
    out = (f"<form method=post action=/logout style='margin:0'>{csrf}<button class=iconbtn aria-label='로그아웃' title='로그아웃'>{sv('out', 's')}</button></form>"
           if ctx.get("can_logout") else "")
    bell = f"<a class=iconbtn href='{e(base)}/alerts' aria-label='경보'>{sv('bell')}" + ("<span class=dot></span>" if ctx.get("n_open") else "") + "</a>"
    return (f"<div class='app {'has-dock' if dock else ''}'><aside class=side>"
            f"<div class=brand>{MARK}LogFinder</div>{org_html}"
            f"<div class=navlbl>메뉴</div><nav class=nav data-role=nav>{nav}</nav>"
            f"<div class=me><span class=av>{who[:1]}</span><span class=tx>{who}<span>{role}</span>"
            + ("<a class='t3 xs' style='display:block' href='/account/password' data-role=pw>비밀번호 바꾸기</a>" if ctx.get("service") else "")
            + f"</span>{out}</div></aside>"
            f"<div><header class=mtop>{org_html}<span style='flex:1'></span>{view_switch(ctx, 'mini')}{bell}{out}</header>"
            f"<main class=main><div class=dtop><nav class=crumb aria-label='위치'>{crumb}</nav><span style='flex:1'></span>{view_switch(ctx)}{bell}</div>{body}</main></div>"
            f"{dock}<nav class=tabbar data-role=tabs>{''.join(link(*it) for it in items)}</nav></div>")


VIEWS = {"simple": "쉽게", "expert": "자세히"}


def view_switch(ctx: dict, cls: str = "") -> str:
    """쉬운 보기·자세히 보기 스위치. 누르면 이 브라우저에 기억한다(구성원 기본값은 orgs.json의 view)."""
    cur = ctx.get("view") or "simple"
    nxt = e(ctx.get("path") or ctx["base"])
    return (f"<div class='seg vsw {cls}' role=group aria-label='보기 수준' data-role=view>"
            + "".join(f"<a href='/view/{k}?next={nxt}' class='{'on' if k == cur else ''}' aria-pressed={str(k == cur).lower()}>{v}</a>"
                      for k, v in VIEWS.items()) + "</div>")


def crumb(ctx: dict, *parts: tuple[str, str | None]) -> str:
    out = [f"<a href='{e(ctx['base'])}'>{e(ctx['org'].name)}</a>"]
    for label, href in parts:
        out.append(sv("chevR", "s") + (f"<a href='{e(href)}'>{e(label)}</a>" if href else f"<b>{e(label)}</b>"))
    return "".join(out)


# ------------------------------------------------------------------ 로그인 · 조직 선택
def login(nxt: str, msg: str = "", legacy: bool = False) -> str:
    what = "서버를 띄울 때 정한 LOGSIGHT_TOKEN 값" if legacy else "관리자에게 받은 접속 키"
    err = (f"<div class='callout danger' role=alert style='margin-bottom:14px'>{sv('alert', 's')}<span>{e(msg)}</span></div>"
           if msg else "")
    body = (f"<div class=auth><div class=form>{_brand()}"
            "<h1>로그인</h1><p class=sub style='margin-bottom:28px'>알림 링크로 들어왔다면 로그인 뒤 그 경보로 바로 이동합니다.</p>"
            f"{err}<form method=post action=/login data-role=form><input type=hidden name=next value='{e(nxt)}'>"
            f"<div class=fld><label for=key>접속 키</label><input id=key name=token type=password autocomplete=current-password "
            f"required placeholder='{'LOGSIGHT_TOKEN' if legacy else 'lsk_…'}' autofocus></div>"
            "<button class='btn pri lg w' style='margin-top:4px'>로그인</button></form>"
            f"<p class='t3 sm' style='margin-top:16px' data-role=invite>{what}을 넣으세요. 이 브라우저가 30일 동안 기억합니다.</p></div>"
            f"<div class=art><div class=brand style='padding:0;color:#fff'>{MARK}LogFinder</div>"
            "<div><div class=q>알림을 누르면<br><span>“공격인가, 지금 뭘 하나”</span>부터 보여 줍니다.</div>"
            f"<div class=mini><div class=r>{sv('check', 's')}<span>먼저 할 일 3가지, 복사해 쓰는 명령</span></div>"
            f"<div class=r>{sv('shield', 's')}<span>조직마다 완전히 나뉜 경보와 기록</span></div></div></div>"
            "<div class=foot>AWS 로그 분석 · 소규모 팀을 위한 보안 대시보드</div></div></div>")
    return page("로그인", body)


def orgs(member_name: str, rows: list[dict], can_logout: bool) -> str:
    """rows: id, name, role, n_open, n_accounts"""
    cards = "".join(
        f"<a class='oc anim' href='/o/{e(r['id'])}'><span class='lg{' b' if i % 2 else ''}'>{e(r['name'][:1])}</span>"
        f"<span class=tx><b>{e(r['name'])}</b><small>{e(ROLES.get(r['role'], r['role']))}"
        + (f" · AWS 계정 {r['n_accounts']}개" if r.get("n_accounts") else "") + "</small></span>"
        + (f"<span class=cnt>{r['n_open']}</span>" if r.get("n_open") else "") + f"<span class=chev>{sv('chevR')}</span></a>"
        for i, r in enumerate(rows))
    if not rows:
        cards = "<div class='card pad'>속한 조직이 없습니다. 조직 관리자에게 추가를 부탁하세요.</div>"
    out = (f"<form method=post action=/logout style='margin-top:14px'><button class='btn lg w'>{sv('out')}로그아웃</button></form>"
           if can_logout else "")
    body = (f"<div class=auth style='grid-template-columns:1fr'><div class=form style='max-width:480px'>{_brand()}"
            f"<h1>조직 선택</h1><p class=sub style='margin-bottom:24px'>{e(member_name)} 님이 속한 조직입니다.</p>"
            f"<div data-role=orglist>{cards}</div>"
            f"<div class=secnote data-role=iso>{sv('shield')}<span><b>조직끼리 섞이지 않습니다.</b> 경보와 처리 기록이 조직마다 "
            "따로 저장됩니다. 속하지 않은 조직의 주소를 열면 ‘찾을 수 없음’으로 나옵니다.</span></div>"
            f"<a class='btn lg w' style='margin-top:14px' href='/o/sample'>{sv('eye')}합성 샘플 조직 둘러보기</a>{out}</div></div>")
    return page("조직 선택", body)


def message(title: str, text: str, link: tuple[str, str] = ("/app", "처음으로"), code_icon: str = "help") -> str:
    body = (f"<div class=auth style='grid-template-columns:1fr'><div class=form style='max-width:480px'>{_brand()}"
            f"<span class='ico warn' style='width:44px;height:44px;margin-bottom:16px'>{sv(code_icon)}</span>"
            f"<h1>{e(title)}</h1><p class=sub style='margin-bottom:24px'>{e(text)}</p>"
            f"<a class='btn pri lg w' href='{e(link[0])}'>{e(link[1])}</a></div></div>")
    return page(title, body)


# ------------------------------------------------------------------ 데이터 정리
def tone_of(it: dict) -> tuple[str, str, str]:
    return TONE.get(it.get("tone") or "", ("n", "판정 기록 없음", "file"))


def _status(it: dict) -> tuple[str, str]:
    c = it.get("closed")
    return ("ok", db.CLOSE[c]) if c in db.CLOSE else ("warn", "안 끝남")


def _row(base: str, it: dict, simple: bool = False) -> str:
    if simple:
        return _row_plain(base, it)
    t, word, ic = tone_of(it)
    st, stl = _status(it)
    when = kst(it.get("received") or it.get("time"))
    q = " ".join(str(x) for x in (it.get("title"), it.get("account"), *(it.get("ips") or []), word, stl) if x).lower()
    return (f"<a class='ar anim' href='{e(base)}/alerts/{e(it['id'])}' data-q='{e(q)}'><span class='ico {t}'>{sv(ic)}</span>"
            f"<span class=tx><span class='vd {t}'>{word}</span><div class=tt>{e(it.get('title') or '경보')}</div>"
            f"<div class=mt>{when or '시각 기록 없음'} · {stl}"
            + (f" · {e(db.SOURCE_KO.get(it['source'], it['source']))}" if it.get("source") else "")
            + (f" · 이벤트 {it['n_events']:,} · 사건 {it['n_incidents']:,}" if isinstance(it.get('n_events'), int) and isinstance(it.get('n_incidents'), int) else "")
            + (f" · 공격 의심 {it['n_attack']:,}" if isinstance(it.get('n_attack'), int) else "")
            + (" · " + ("AI 설명" if it.get("ai") else "규칙 설명") if it.get("ai") is not None else "")
            + f"</div></span><span class='c-time num'>{when}</span>"
            f"<span class=c-st><span class='badge {st}'>{stl}</span></span><span class=chev>{sv('chevR')}</span></a>")


def _row_plain(base: str, it: dict) -> str:
    """경보 목록 한 줄(쉽게 보기): 결론 문장이 제목, AWS가 보낸 원래 이름은 작게. 숫자·규칙 표시는 자세히 보기에."""
    t, word, ic = tone_of(it)
    st, stl = _status(it)
    when = kst(it.get("received") or it.get("time"))
    orig = it.get("title") or "경보"
    title = it.get("plain") or orig
    q = " ".join(str(x) for x in (title, orig, it.get("account"), *(it.get("ips") or []), word, stl) if x).lower()
    left = (f"할 일 {it['n_first']}개 중 {it['n_done']}개 함" if it.get("n_first") else "")
    return (f"<a class='ar anim' href='{e(base)}/alerts/{e(it['id'])}' data-q='{e(q)}'><span class='ico {t}'>{sv(ic)}</span>"
            f"<span class=tx><span class='vd {t}'>{word}</span><div class=tt>{plain.terms(e(title))}</div>"
            f"<div class=mt>{when or '시각 기록 없음'}" + (f" · {left}" if left else "")
            + (f" · <span class=orig-t>받은 알림 이름: {e(orig)}</span>" if title != orig else "")
            + f"</div></span><span class='c-time num'>{when}</span>"
            f"<span class=c-st><span class='badge {st}'>{stl}</span></span><span class=chev>{sv('chevR')}</span></a>")


def _lhead(simple: bool = False) -> str:
    if simple:
        return "<div class=lhead><span></span><span>무슨 일인가</span><span>받은 시각</span><span>상태</span><span></span></div>"
    return "<div class=lhead><span></span><span>결론 · 경보</span><span>받은 시각</span><span>상태</span><span></span></div>"


def _day(it: dict) -> str | None:
    iso = it.get("received") or it.get("time")
    try:
        d = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(KST).strftime("%Y-%m-%d")


# ------------------------------------------------------------------ 개요(팀 현황판, FR-42)
RISK_ICON = {"danger": "alert", "warn": "help", "ok": "shield"}
PRI_KO = {"now": "지금", "soon": "곧", "later": "나중"}


def _tip(text: str) -> str:
    return f" data-tip='{e(text)}' tabindex=0"


def _risk(bd: dict, base: str, pick: dict | None, simple: bool, by_ai: bool = False) -> str:
    rk = bd["risk"]
    lv = rk["level"]
    seg = "".join(f"<i class='{k}{' on' if k == lv else ''}'><b>{RISK_LABEL[k]}</b></i>" for k in ("ok", "warn", "danger"))
    why = "".join(f"<li>{e(x)}</li>" for x in (_risk_plain(bd) if simple else rk["reasons"]))
    nx = ops.next_action(bd)
    if nx and simple:
        why += f"<li class=nx data-role=next><b>지금 할 일:</b> {plain.terms(e(plain.action(nx)))}</li>"
    elif nx:
        why += (f"<li class=nx data-role=next><b>지금 할 일:</b> {e(nx['text'])}"
                + (f" <span class='t3 mono xs'>{e(nx['target'][:60])}</span>" if nx.get("target") and nx["target"] not in nx["text"] else "")
                + "</li>")
    go = (f"<a class='btn pri lg' href='{e(base)}/alerts/{e(pick['alert'])}' data-role=go>{'이어서 처리하기' if pick['n_done'] else '가장 급한 경보 처리'} {sv('chevR', 's')}</a>"
          if pick else f"<a class='btn lg' href='{e(base)}/alerts?show=all'>경보 기록 보기 {sv('chevR', 's')}</a>")
    return (f"<section class='risk r-{lv}' data-role=risk aria-label='종합 위험도 {RISK_LABEL[lv]}'>"
            f"<div class=rk-h><span class='ico {lv}'>{sv(RISK_ICON[lv])}</span><span class=t2>{'지금 우리 상태' if simple else '종합 위험도'}</span>"
            f"<span class='t3 xs' style='margin-left:auto'>{'마지막 경보 ' + ago(bd['last_received']) if bd['last_received'] else '받은 경보 없음'}</span></div>"
            f"<div class=rk-lvl data-role=level>{RISK_LABEL[lv]}</div>"
            f"<div class=rk-meter aria-hidden=true>{seg}</div>"
            f"<ul class=rk-why data-role=why>{why}</ul>"
            f"<div class=rk-act>{go}<button class='btn lg' type=button data-ai aria-expanded=false aria-controls=aisum>{sv('zap', 's')}"
            f"{'한눈에 요약 보기' if simple else 'AI 상황 요약' if by_ai else '상황 요약'}</button></div></section>")


RISK_LABEL = {"danger": "위험", "warn": "주의", "ok": "정상"}


def _risk_plain(bd: dict) -> list[str]:
    """종합 위험도 이유(쉽게 보기). board.risk()와 같은 값·같은 규칙이고 말만 쉽다."""
    live = [i for i in bd["incidents"] if i["verdict"] == "attack" and not i["blocked"]]
    lv = bd["risk"]["level"]
    out: list[str] = []
    if lv == "danger":
        far = max((s2 for i in live for s2 in i["stages"] if s2 in board.STAGES), key=board.STAGES.index, default=None)
        out.append(f"지금 진행 중인 공격이 {len(live)}건 있습니다."
                   + (f" 가장 심한 것은 여기까지 왔습니다: {plain.stage_line(far).rstrip('.')}." if far and plain.stage_line(far) else ""))
        n_wait = sum(1 for i in live if i["n_first"] and i["n_done"] == 0)
        if n_wait:
            out.append(f"그중 {n_wait}건은 아직 아무 조치도 하지 않았습니다.")
    elif lv == "warn" and bd["open_alerts"]:
        out.append(f"아직 처리하지 않은 알림이 {bd['open_alerts']}건 있습니다"
                   + (f"(그중 공격 {len(live)}건)." if live else ". 공격으로 확인된 것은 없습니다."))
    elif lv == "ok":
        out.append("처리할 알림이 없습니다. 지금은 안전합니다.")
    if bd["n_fix_pending"]:
        out.append(f"공격자가 들어올 수 있는 구멍이 {bd['n_fix_pending']}곳 남아 있습니다(아래 ‘막아야 할 구멍’).")
    out.append(f"지난 24시간 동안 알림 {bd['n24']}건, 그중 공격 {bd['a24']}건.")
    return out


def _summary_plain(bd: dict) -> str:
    """한눈에 요약(쉽게 보기). board.rule_summary와 같은 값이고 사건·수정안 이름만 쉬운 말 층을 거친다."""
    s = [f"지금 상태는 ‘{bd['risk']['label']}’입니다."]
    live = [i for i in bd["incidents"] if i["verdict"] == "attack" and not i["blocked"]]
    if live:
        what, why = plain.board_title(live[0])
        s.append(f"가장 급한 일: {what.rstrip('.')}." + (f" {why}" if why else ""))
        s.append(board.next_step_sentence(live[0]))
    elif bd["incidents"]:
        s.append(f"확인이 필요한 일이 {len(bd['incidents'])}건 있지만 공격으로 확인된 것은 없습니다.")
    else:
        s.append("살펴봐야 할 일이 없습니다.")
    if bd["n_fix_pending"]:
        prob, do = plain.fix(next(x for x in bd["fixes"] if not x["applied"]))
        s.append(f"막아야 할 구멍이 {bd['n_fix_pending']}곳 남았습니다. 가장 먼저: {prob.rstrip('.')}" + (f"({do})." if do else "."))
    s.append(f"지난 24시간 동안 알림은 {bd['n24']}건이었습니다.")
    return " ".join(s)


def _summary(sm: dict) -> str:
    if sm.get("plain"):
        meta = "화면의 숫자로 자동으로 만든 요약입니다."
    elif sm["by"] == "ai":
        meta = f"AI 요약 · {e(sm.get('model') or '')} · {kst(sm.get('at')) or '시각 기록 없음'} 생성"
    else:
        meta = ("1차 규칙 요약 · 현황판 숫자로 만든 문장입니다. 2차 AI 요약은 API 키가 있을 때 "
                "`logsight board-summary`로 만듭니다(지금은 없음)")
    stale = ("<div class='callout warn'>" + sv('help', 's') + "<span>요약을 만든 뒤 경보나 처리 상태가 바뀌었습니다. "
             "아래 숫자가 최신입니다.</span></div>") if sm.get("stale") else ""
    return (f"<section class='card pad aisum' id=aisum data-role=aisum hidden><div class=rk-h><span class='ico brand'>{sv('zap')}</span>"
            f"<b>상황 요약</b><button class='iconbtn' type=button data-ai aria-label='요약 닫기' style='margin-left:auto'>{sv('chevD', 's')}</button></div>"
            f"<p class=aitext>{e(sm['text'])}</p><div class='t3 xs'>{meta}</div>{stale}</section>")


DEPTH_TONE = {1: "warn", 2: "danger", 3: "danger"}


def _flow_plain(bd: dict, base: str) -> str:
    """쉽게 보기의 공격 목록: 단계 10칸 점 그림 대신 '무슨 일 · 왜 문제 · 얼마나 깊이 · 내가 한 일'만."""
    rows = []
    for i in bd["incidents"][:6]:
        att = i["verdict"] == "attack" and not i["blocked"]
        tone = "danger" if att else "n" if i["blocked"] else "warn"
        what, why = plain.board_title(i)
        dp = 0 if i["blocked"] else plain.depth(i["stages"])
        if i["blocked"]:
            st = ("n", "이미 막힘", "할 일 없음")
        elif i["n_first"] and i["n_done"] >= i["n_first"]:
            st = ("ok", "할 일 다 함", "피해 확인 뒤 끝내기")
        elif i["n_done"]:
            st = ("warn", "처리 중", f"할 일 {i['n_first']}개 중 {i['n_done']}개 함")
        elif i["n_first"]:
            st = ("danger", "아직 손 안 댐", f"할 일 {i['n_first']}개 남음")
        else:
            st = ("n", "확인 필요", "눌러서 내용 확인")
        who = ", ".join(i["ips"]) + (f" 외 {i['n_ips'] - len(i['ips'])}곳" if i["n_ips"] > len(i["ips"]) else "")
        hit = plain.spots(i)
        ptone = "danger" if att else "warn"
        path = (f"<span class='pth{' blk' if i['blocked'] else ''}' aria-hidden=true><span class='pn who'>{sv('user', 's')}<em>공격자</em></span>"
                f"<span class=pa>{sv('shield', 's') if i['blocked'] else sv('chevR', 's')}</span>"
                + "".join(f"<span class='pn{(' on ' + ptone) if nm in hit and not i['blocked'] else ''}'>{sv(ic, 's')}<em>{nm}</em></span>" for nm, ic in plain.SPOTS)
                + "</span>")
        where = "·".join(nm for nm, _ in plain.SPOTS if nm in hit)
        note = ("막혀서 안으로 못 들어옴" if i["blocked"] else
                (f"{where}에 닿음 · " if where else "") + (plain.DEPTH_KO[dp] if att else "공격인지 아직 확실하지 않음"))
        meter = f"{path}<small>{e(note)}</small>"
        rows.append(
            f"<a class='fr sim anim' href='{e(base)}/alerts/{e(i['alert'])}' data-role=incident>"
            f"<span class=fl><span class='ico {tone}'>{sv(plain.board_icon(i))}</span><span><b>{plain.terms(e(what))}</b>"
            + (f"<small class=why>{plain.terms(e(why))}</small>" if why else "")
            + f"<small class=from>{'공격한 곳(인터넷 주소): ' + e(who) if who else '어디서 왔는지 기록 없음'}</small></span></span>"
            f"<span class=dpw role=img aria-label='{e(note)}'>{meter}</span>"
            f"<span class=fs><span class='badge {st[0]}'>{st[1]}</span><span class='t3 xs'>{e(st[2])}</span></span></a>")
    more = len(bd["incidents"]) - 6
    if not rows:
        rows = [f"<div class='fr empty'><span class='ico ok'>{sv('check')}</span><span>지금 진행 중인 공격이 없습니다.</span></div>"]
    return (f"<section class='card flow' data-role=flow><div class=fh><div><b>지금 살펴봐야 할 일</b>"
            f"<span class='t3 xs'> · {len(bd['incidents'])}건, 급한 순서. 눌러 들어가면 할 일이 순서대로 나옵니다</span></div></div>"
            "<div class='fr sim fhd' aria-hidden=true><span class='t3 xs'>무슨 일인가</span><span class='t3 xs'>어디에 닿았나</span><span class='t3 xs'>우리가 한 일</span></div>"
            + "".join(rows)
            + (f"<a class='fmore link' href='{e(base)}/alerts'>{more}건 더 보기{sv('chevR', 's')}</a>" if more > 0 else "")
            + "</section>")


def _flow(bd: dict, base: str, simple: bool) -> str:
    if simple:
        return _flow_plain(bd, base)
    stages = board.STAGES
    def name(s2):
        return board.stage_name(s2, simple)
    heat = bd["stage_heat"]
    mx = max(list(heat.values()) + [1])
    head = "".join(
        f"<span class='hc{' hot' if s2 in HOT else ''}' style='--h:{heat[s2] / mx * 100:.0f}%'{_tip(f'{name(s2)}: 열린 사건 {heat[s2]}개가 이 단계까지 옴')}>"
        f"<em>{e(name(s2))}</em><b class=num>{heat[s2] or ''}</b></span>" for s2 in stages)
    rows = []
    for i in bd["incidents"][:6]:
        idx = [stages.index(s2) for s2 in i["stages"] if s2 in stages]
        att = i["verdict"] == "attack" and not i["blocked"]
        tone = "danger" if att else "n" if i["blocked"] else "warn"
        if i["blocked"]:
            st = ("n", "막힘")
        elif i["n_first"] and i["n_done"] >= i["n_first"]:
            st = ("ok", "할 일 완료")
        elif i["n_done"]:
            st = ("warn", "대응 중")
        elif i["n_first"]:
            st = ("danger", "대응 전")
        else:
            st = ("n", "확인 필요")
        line = (f"<span class=ln style='left:{(min(idx) + .5) * 10:.1f}%;width:{(max(idx) - min(idx)) * 10:.1f}%'></span>" if idx else "")
        nodes = "".join(
            (f"<span class='nd on {tone}{' hot' if s2 in HOT else ''}'{_tip(name(s2))}></span>" if s2 in i["stages"]
             else "<span class=nd></span>") for s2 in stages)
        chain_txt = " → ".join(name(s2) for s2 in stages if s2 in i["stages"]) or "단계 기록 없음"
        prog = (f"<span class=prog aria-hidden=true><u style='width:{i['n_done'] / i['n_first'] * 100:.0f}%'></u></span>"
                f"<span class='t3 xs num'>할 일 {i['n_done']}/{i['n_first']}</span>" if i["n_first"] else "")
        who = ", ".join(i["ips"]) + (f" 외 {i['n_ips'] - len(i['ips'])}" if i["n_ips"] > len(i["ips"]) else "")
        rows.append(
            f"<a class='fr anim' href='{e(base)}/alerts/{e(i['alert'])}' data-role=incident>"
            f"<span class=fl><span class='sd {tone}'></span><span><b>{e(i['title'])}</b>"
            f"<small>{e(who) or '출발지 기록 없음'}" + (f" · 경보 {i['n_alerts']}건에 걸침" if i["n_alerts"] > 1 else "")
            + "</small>"
            + ("" if simple or not (i["rules"] or i["techniques"]) else
               f"<small class=tech data-role=tech>{e(' '.join(i['techniques'][:4]))}"
               + (f" · {e(', '.join(i['rules'][:3]))}" + (f" 외 {len(i['rules']) - 3}" if len(i['rules']) > 3 else "") if i["rules"] else "")
               + (f" · 이벤트 {i['n_events']:,}" if isinstance(i.get("n_events"), int) else "") + "</small>")
            + f"</span></span>"
            f"<span class=tr role=img aria-label='{e(chain_txt)}'>{line}{nodes}</span>"
            f"<span class=fs><span class='badge {st[0]}'>{st[1]}</span>{prog}</span>"
            f"<span class='fc t2 xs'>{e(chain_txt)}</span></a>")
    more = len(bd["incidents"]) - 6
    if not rows:
        rows = [f"<div class='fr empty'><span class='ico ok'>{sv('check')}</span><span>끝나지 않은 경보에 공격·확인 필요 사건이 없습니다.</span></div>"]
    return (f"<section class='card flow' data-role=flow><div class=fh><div><b>공격 흐름</b>"
            f"<span class='t3 xs'> · 처리 중인 사건 {len(bd['incidents'])}개. 점이 오른쪽에 있을수록 공격이 깊이 들어온 것(큰 빨간 점 = 위험 단계)</span></div>"
            f"<div class=legend><span><i class=d></i>공격</span><span><i class=w></i>확인 필요</span><span><i></i>막힘</span></div></div>"
            f"<div class='fr fhd' aria-hidden=true><span></span><span class=tr>{head}</span><span class='t3 xs'>대응 상태</span></div>"
            + "".join(rows)
            + (f"<a class='fmore link' href='{e(base)}/alerts'>사건 {more}개 더 보기{sv('chevR', 's')}</a>" if more > 0 else "")
            + "</section>")


def _trend(bd: dict, simple: bool = False) -> str:
    hrs, att = bd["hours"], bd["hours_attack"]
    labels = board.kst_hour_labels(bd["since"])
    mx = max(hrs + [1])
    top = mx if mx <= 4 else (mx + 1) // 2 * 2
    cols = []
    for k in range(24):
        n, a = hrs[k], att[k]
        o = n - a
        tip = f"{labels[k]}~{labels[(k + 1) % 24]} · 경보 {n}건" + (f" (공격 판정 {a}건)" if n else "")
        seg = ((f"<u class=o style='height:{o / top * 100:.1f}%'></u>" if o else "")
               + (f"<u class=a style='height:{a / top * 100:.1f}%'></u>" if a else ""))
        cols.append(f"<span class=col{_tip(tip)}>{seg}</span>")
    return (f"<section class='card pad tch' data-role=trend24><div class=ch><b>{'지난 24시간 알림' if simple else '지난 24시간 경보'}</b>"
            f"<span class='t3 xs num'>{bd['n24']}건 · {'그중 공격' if simple else '공격 판정'} {bd['a24']}건</span></div>"
            f"<div class=legend style='margin-top:8px'><span><i class=d></i>{'공격' if simple else '공격으로 판정'}</span><span><i></i>{'공격 아님 · 확인 필요' if simple else '공격 아님·확인 필요'}</span></div>"
            f"<div class=hplot role=img aria-label='지난 24시간 경보 {bd['n24']}건, 그중 공격 판정 {bd['a24']}건'>"
            f"<span class='yt num' style='bottom:100%'>{top}</span><span class='yt num' style='bottom:0'>0</span>"
            f"<div class=hcols>{''.join(cols)}</div></div>"
            f"<div class=axis><span>{labels[0]}</span><span>{labels[6]}</span><span>{labels[12]}</span><span>{labels[18]}</span><span>지금</span></div></section>")


def _hbars(title: str, rows: list[tuple[str, str, int, str]], empty: str, role: str, note: str) -> str:
    """rows: (이름, 작은 설명, 값, 값 글자)."""
    if not rows:
        body = f"<p class='t2 sm' style='margin:10px 0 0'>{e(empty)}</p>"
    else:
        mx = max(r[2] for r in rows) or 1
        body = "<div class=hb>" + "".join(
            f"<div class=hr{_tip(f'{n} · {vt}')}><span class=hn><b class=mono>{e(n)}</b><small>{e(sub)}</small></span>"
            f"<span class=hk><u style='width:{max(2, v / mx * 100):.0f}%'></u></span><span class='hv num'>{e(vt)}</span></div>"
            for n, sub, v, vt in rows) + "</div>"
    return (f"<section class='card pad' data-role={role}><div class=ch><b>{e(title)}</b></div>"
            f"<div class='t3 xs'>{e(note)}</div>{body}</section>")


def _fixes_plain(bd: dict, base: str) -> str:
    """쉽게 보기의 방화벽 수정안: 자원 번호 대신 '무엇이 문제 → 무엇을 하면 되나' 한 쌍."""
    fx = bd["fixes"]
    n_p, n_a = bd["n_fix_pending"], bd["n_fix_applied"]
    rows = ""
    for f in fx[:5]:
        prob, do = plain.fix(f)
        badge = (f"<span class='badge ok'>{sv('check', 's')}고침</span>" if f["applied"] else
                 f"<span class='badge {'danger' if f['priority'] == 'now' else 'warn'}'>{'지금 해야 함' if f['priority'] == 'now' else '이번 주 안에'}</span>")
        pic = plain.FIX_PIC.get(f.get("id") or "")
        if pic and not f["applied"]:
            def line(lbl, t, good):
                bad_end = t[2] in ("열림", "들어옴", "통과") and not good
                return (f"<span class='fp {'good' if good else 'bad'}'><i>{lbl}</i><span class=pc>{e(t[0])}</span>"
                        f"{sv('x', 's') if t[2] == '막힘' else sv('chevR', 's')}<span class=pc>{e(t[1])}</span>"
                        f"<u>{e(t[2]) if (bad_end or t[2] == '막힘') else '안전'}</u></span>")
            how = f"<span class=fps role=img aria-label='고치는 법: {e(do)}'>{line('지금', pic[0], False)}{line('고친 뒤', pic[1], True)}</span>"
        else:
            how = f"<small><em>고치는 법</em> {plain.terms(e(do))}</small>" if do else ""
        rows += (f"<a class='fx sim anim' href='{e(base)}/alerts/{e(f['alert'])}' data-role=fix>"
                 f"<span class=tx><b>{plain.terms(e(prob))}</b></span>{badge}<span class=fxhow>{how}</span></a>")
    if not fx:
        rows = "<p class='t2 sm' style='margin:10px 0 0'>막아야 할 구멍이 없습니다.</p>"
    return (f"<section class='card pad' data-role=fixes><div class=ch><b>막아야 할 구멍</b>"
            f"<span class='t3 xs'>남은 것 {n_p}곳 · 고친 것 {n_a}곳</span></div>"
            "<p class='t3 xs' style='margin:6px 0 0'>공격자가 들어왔거나 다시 들어올 수 있는 길입니다. 누르면 고치는 순서가 나옵니다.</p>"
            f"<div class=fxl>{rows}</div>"
            + (f"<a class='link' href='{e(base)}/alerts'>모두 보기 {len(fx)}개{sv('chevR', 's')}</a>" if len(fx) > 5 else "")
            + "</section>")


def _fixes(bd: dict, base: str, simple: bool = False) -> str:
    if simple:
        return _fixes_plain(bd, base)
    fx = bd["fixes"]
    n_p, n_a = bd["n_fix_pending"], bd["n_fix_applied"]
    tot = max(1, n_p + n_a)
    bar = (f"<div class=sbar role=img aria-label='방화벽 수정안 {n_p + n_a}개 중 적용 표시 {n_a}개, 남음 {n_p}개'>"
           + (f"<i class=ok style='width:{n_a / tot * 100:.1f}%'></i>" if n_a else "")
           + (f"<i class=warn style='width:{n_p / tot * 100:.1f}%'></i>" if n_p else "") + "</div>"
           f"<div class=legend style='margin-top:8px'><span><i class=k></i>적용 표시 {n_a}</span><span><i class=w></i>남음 {n_p}</span></div>")
    rows = "".join(
        f"<a class='fx anim' href='{e(base)}/alerts/{e(f['alert'])}' data-role=fix><span class='badge {'ok' if f['applied'] else 'n'}'>{e(f['kind'])}</span>"
        f"<span class=tx><b class=mono>{e(f['resource'])}</b><small>{e(f['change'])}</small></span>"
        + (f"<span class='badge ok'>{sv('check', 's')}적용 표시</span>" if f["applied"] else
           f"<span class='badge {'danger' if f['priority'] == 'now' else 'warn'}'>{PRI_KO.get(f['priority'] or '', '곧')}</span>")
        + "</a>" for f in fx[:5])
    if not fx:
        rows = "<p class='t2 sm' style='margin:10px 0 0'>끝나지 않은 경보에 보안 그룹·NACL·WAF 수정안이 없습니다.</p>"
    return (f"<section class='card pad' data-role=fixes><div class=ch><b>방화벽 수정안</b><span class='t3 xs'>보안 그룹·NACL·WAF</span></div>"
            f"{bar if fx else ''}<div class=fxl>{rows}</div>"
            + (f"<a class='link' href='{e(base)}/alerts'>모두 보기 {len(fx)}개{sv('chevR', 's')}</a>" if len(fx) > 5 else "")
            + "</section>")


def _visuals(bd: dict, simple: bool = True) -> str:
    """그림 칸: 공격 경로(출발지 → 자원 → 단계)와 대응 고리·14일 달력. 관제 화면(ops.py)과 같은 그림을 같은 값으로."""
    svg = ops.path_svg(bd, simple=simple)
    graph = ("<section class='card pad vz' data-role=graph><div class=ch><b>공격 경로</b>"
             "<span class='t3 xs'>지난 24시간·처리 중인 경보의 공격</span></div>"
             f"<p class='t2 xs' style='margin:4px 0 0'>{ops.GRAPH_HOW}</p>"
             + (svg + ops.GRAPH_LEGEND if svg else f"<p class='t2 sm'>{ops.GRAPH_EMPTY}</p>") + "</section>")
    n14 = sum(x["n"] for x in bd["days"])
    side = (f"<div class='grid' style='gap:14px'><section class='card pad vz' data-role=gauges><div class=ch><b>대응을 얼마나 했나</b></div>{ops.rings(bd)}"
            f"<p class='t3 xs' style='margin:8px 0 0'>{ops.RINGS_HOW}</p></section>"
            f"<section class='card pad vz' data-role=calendar><div class=ch><b>최근 2주 경보</b><span class='t3 xs num'>{n14}건</span></div>"
            f"{ops.cal(bd)}</section></div>")
    return f"<div class=b2>{graph}{side}</div>"


BOARD_JS = """<script>(function(){
const $$=s=>[...document.querySelectorAll(s)],p=document.getElementById("aisum"),tip=document.getElementById("termtip");
$$("[data-ai]").forEach(b=>b.addEventListener("click",()=>{const on=p.hidden;p.hidden=!on;$$("[data-ai]").forEach(x=>x.setAttribute("aria-expanded",on));if(on)p.scrollIntoView({behavior:"smooth",block:"nearest"})}));
function show(el){if(!tip)return;tip.textContent=el.dataset.tip;tip.classList.add("on");const r=el.getBoundingClientRect(),w=tip.offsetWidth,h=tip.offsetHeight;
 tip.style.left=Math.min(Math.max(12,r.left+r.width/2-w/2),innerWidth-w-12)+"px";tip.style.top=(r.top-h-8<8?r.bottom+8:r.top-h-8)+"px"}
$$("[data-tip]").forEach(el=>{el.addEventListener("mouseenter",()=>show(el));el.addEventListener("focus",()=>show(el));
 el.addEventListener("mouseleave",()=>tip&&tip.classList.remove("on"));el.addEventListener("blur",()=>tip&&tip.classList.remove("on"))});
const mo=document.getElementById("bmore");if(mo){const k="ls.more."+mo.dataset.view,v=localStorage.getItem(k);if(v!==null)mo.open=v==="1";
 mo.addEventListener("toggle",()=>localStorage.setItem(k,mo.open?"1":"0"))}
const fp=document.querySelector("[data-fp]"),nb=document.getElementById("newbar");let idle=Date.now();
["pointerdown","keydown","scroll"].forEach(t=>addEventListener(t,()=>{idle=Date.now()},{passive:true}));
if(fp&&nb)setInterval(()=>{if(document.visibilityState!=="visible")return;fetch(location.href,{credentials:"same-origin"}).then(r=>r.ok?r.text():"").then(t=>{
 const m=t.match(/data-fp=([0-9a-f]+)/);if(!m||m[1]===fp.dataset.fp)return;
 if(Date.now()-idle>300000&&p.hidden)location.reload();else nb.hidden=false}).catch(()=>{})},Math.max(2000,(+fp.dataset.poll||60)*1000));
})();</script>"""


def home(ctx: dict, items: list[dict], latest: dict | None, now: datetime | None = None,
         bd: dict | None = None, summary: dict | None = None) -> str:
    """팀 현황판(FR-42). items: dashboard.list_alerts 결과(최근 먼저). latest: 가장 최근 경보의 load() 결과(로그 종류 표시용).
    bd: board.collect() 결과(없으면 ctx['root']로 만든다). summary: board.summary_for() 결과."""
    base = ctx["base"]
    now = now or datetime.now(timezone.utc)
    simple = ctx.get("view") == "simple"
    open_ = [it for it in items if it.get("closed") not in db.CLOSE]
    if bd is None:
        bd = board.collect(ctx["root"], now) if ctx.get("root") else board.empty(now, len(open_))
    if summary is None:
        summary = board.summary_for(ctx["root"], bd) if ctx.get("root") else {
            "text": board.rule_summary(bd), "by": "rules", "stale": False}
    live = [i for i in bd["incidents"] if i["verdict"] == "attack" and not i["blocked"]]
    pick = (live or bd["incidents"] or [None])[0]
    name = e(ctx["member"].name if ctx.get("member") else "")
    hi = f"안녕하세요, {name} 님" if name else "팀 현황판"
    kpis = (f"<div class='kpis k4' data-role=kpis>"
            f"<a class='kpi {'danger' if open_ else ''} anim' href='{e(base)}/alerts'><div class=l>{sv('bell', 's')}{'처리 안 한 알림' if simple else '안 끝난 경보'}</div><div class=v>{len(open_)}</div></a>"
            f"<a class='kpi {'danger' if live else ''} anim' href='{e(base)}/alerts'><div class=l>{sv('alert', 's')}{'진행 중인 공격' if simple else '공격 사건'}</div><div class=v>{len(live)}</div></a>"
            f"<a class='kpi anim' href='{e(base)}/alerts?show=all'><div class=l>{sv('clock', 's')}{'지난 24시간 알림' if simple else '24시간 경보'}</div><div class=v>{bd['n24']}</div></a>"
            f"<a class='kpi {'warn' if bd['n_fix_pending'] else ''} anim' href='#fixes'><div class=l>{sv('shield', 's')}{'막아야 할 구멍' if simple else '남은 방화벽 수정'}</div><div class=v>{bd['n_fix_pending']}</div></a></div>")
    ips = [(x["ip"], f"사건 {x['incidents']}개", x["events"], f"{x['events']:,}건") for x in bd["top_ips"]]
    res = [(x["name"], x["kind"], x["incidents"], f"사건 {x['incidents']}") for x in bd["top_resources"]]
    src = ((latest or {}).get("report") or {}).get("events_by_source") or {}
    if src:
        srows = "".join(f"<div class=srow><span class='sd ok'></span>{e(k)}<span class='w num'>{v:,}건</span></div>"
                        for k, v in sorted(src.items(), key=lambda kv: -kv[1] if isinstance(kv[1], int) else 0) if isinstance(v, int))
        health = (f"<details class='card src-h' data-role=health><summary><span class='ico n'>{sv('db')}</span>"
                  f"<span style='flex:1;line-height:1.45'><b>최근 분석에 쓴 로그 {len(src)}종</b><br><span class='t2 sm'>"
                  f"{kst((latest or {}).get('run', {}).get('received')) or '가장 최근 경보'} 분석 기준</span></span><span class=chev>{sv('chevR')}</span></summary>{srows}</details>")
    else:
        health = ("<div class='card pad' data-role=health><b>쓴 로그</b><p class='t2 sm' style='margin:6px 0 0'>"
                  "아직 분석한 경보가 없어 어떤 로그를 읽는지 보여 줄 수 없습니다.</p></div>")
    recent = "".join(_row(base, it, simple) for it in items[:5])
    if simple and summary.get("by") != "ai":
        summary = {**summary, "text": _summary_plain(bd), "plain": True}
    body = (f"<div class=bhead><div><h1>{hi}</h1><p class=sub>{e(ctx['org'].name)} 보안 현황 · {kst(bd['now'])} 기준</p></div>"
            f"<a class='btn deskonly-f' href='{e(base)}/ops' data-role=ops>{sv('eye', 's')}관제 화면</a></div>"
            + guide_hint("home", "이 화면은 지금 보안 상태를 한눈에 보여 줍니다. <b>빨간 카드</b>부터 보고, "
                                 "줄을 누르면 <b>할 일</b>이 순서대로 나옵니다.")
            + f"<div class=btop>{_risk(bd, base, pick, simple, summary.get('by') == 'ai')}{kpis}</div>{_summary(summary)}"
            f"{_flow(bd, base, simple)}"
            f"<div class='grid cols' style='margin-top:14px' id=fixes>{_trend(bd, simple)}{_fixes(bd, base, simple)}</div>"
            # 둘째 층: 매일 볼 필요는 없는 그림·목록. 쉽게 보기에서는 접어 두고, 펼침 여부는 브라우저가 기억한다.
            f"<details class='card more' id=bmore data-role=more data-view={'simple' if simple else 'expert'}{'' if simple else ' open'}>"
            f"<summary><span class='ico n'>{sv('eye')}</span><span style='flex:1;line-height:1.45'><b>{'더 보기 (최근 알림 · 그림)' if simple else '그림으로 더 보기'}</b><br>"
            f"<span class='t2 sm'>{'꼭 보지 않아도 됩니다. 최근 알림 목록과 공격 경로 그림·달력이 있습니다' if simple else '공격 경로 · 대응 고리 · 2주 달력 · 출발지 · 노린 자원 · 쓴 로그 · 최근 경보'}</span></span>"
            f"<span class=chev>{sv('chevR')}</span></summary><div class=more-in>{_visuals(bd, simple)}"
            "<div class=b3>"
            + _hbars("공격 출발지", ips, "지난 24시간·열린 경보에 공격 출발지가 없습니다.", "topips", "탐지 이벤트 수 · 지난 24시간과 열린 경보")
            + _hbars("노린 자원", res, "공격이 닿은 자원 기록이 없습니다.", "targets", "관련 사건 수 · 서버·IAM·웹 경로·계정")
            + f"{health}</div>"
            + (f"<div class=hd><h2>{'최근 알림' if simple else '최근 경보'}</h2><a class='link act' href='{e(base)}/alerts?show=all'>전체 보기{sv('chevR', 's')}</a></div>"
               f"<div class=list data-role=recent>{recent}</div>" if items else "") + "</div></details>")
    body = (f"<div data-fp={e(bd.get('fingerprint') or '')} data-poll={board.poll_seconds()} hidden></div>"
            "<div id=newbar class=newbar role=status hidden>새 경보나 변경이 있습니다."
            "<button type=button class=btn onclick='location.reload()'>새로 고침</button></div>" + body)
    return page("현황판", shell(ctx, "home", "<b>현황판</b>", body) + BOARD_JS)


# ------------------------------------------------------------------ 경보 목록
def alerts(ctx: dict, items: list[dict], show: str = "open", min_sev: str = "low") -> str:
    base = ctx["base"]
    items = [it for it in items if db.SEV_ORDER.get(it.get("severity") or "", 0) >= db.SEV_ORDER.get(min_sev, 0)]
    open_ = [it for it in items if it.get("closed") not in db.CLOSE]
    shown = open_ if show == "open" else items
    simple = ctx.get("view") == "simple"
    rows = "".join(_row(base, it, simple) for it in shown)
    if not shown:
        rows = (f"<div class='card pad' style='display:flex;gap:14px;align-items:center'><span class='ico ok'>{sv('check')}</span>"
                f"<span>{'안 끝난 경보가 없습니다.' if items else '아직 받은 경보가 없습니다.'}"
            + ("" if items or ctx.get("view") == "simple" else
               "<br><span class='t3 sm'>경보를 받으면 여기에 쌓입니다. 시험: <code>python -m logsight on-alert samples/alerts/guardduty_event.json "
               "--logs samples/demo --no-ai</code></span>") + "</span></div>")
    seg = (f"<div class=seg role=tablist><a role=tab class='{'on' if show == 'open' else ''}' href='{e(base)}/alerts' aria-selected={str(show == 'open').lower()}>"
           f"안 끝남 <span class=cnt>{len(open_)}</span></a><a role=tab class='{'on' if show != 'open' else ''}' href='{e(base)}/alerts?show=all' "
           f"aria-selected={str(show != 'open').lower()}>전체 <span class=cnt>{len(items)}</span></a></div>")
    sev = (f"<form method=get action='{e(base)}/alerts' class=sel style='margin:0'>"
           + ("<input type=hidden name=show value=all>" if show != "open" else "")
           + "<select name=min aria-label='등급' onchange='this.form.submit()'>"
           + "".join(f"<option value={k} {'selected' if k == min_sev else ''}>{v}</option>"
                     for k, v in (("low", "모든 등급"), ("medium", "중간 이상"), ("high", "높음만")))
           + "</select></form>")
    mq = f"&min={e(min_sev)}" if min_sev != "low" else ""
    seg = seg.replace(f"href='{e(base)}/alerts?show=all'", f"href='{e(base)}/alerts?show=all{mq}'").replace(
        f"href='{e(base)}/alerts'", f"href='{e(base)}/alerts{'?' + mq[1:] if mq else ''}'")
    body = (f"<h1>경보</h1><p class=sub>{e(ctx['org'].name)}에 들어온 경보만 보입니다.</p>"
            f"<div class=tools data-role=filters>{seg}{sev}<label class=search>{sv('search', 's')}"
            "<input id=q type=search placeholder='IP, 계정, 경보 이름' aria-label='경보 찾기' autocomplete=off></label></div>"
            f"<div class=list data-role=table>{_lhead(simple) if shown else ''}{rows}</div>"
            "<p id=noresult class='t3 sm' style='display:none;margin-top:12px'>찾는 말이 들어간 경보가 없습니다.</p>")
    return page("경보", shell(ctx, "alerts", crumb(ctx, ("경보", None)), body))


# ------------------------------------------------------------------ 경보 상세
def _cmt(lines: list[str]) -> str:
    return "\n".join(f"<span class=c>{e(x)}</span>" if x.lstrip().startswith("#") else e(x) for x in lines)


HOT = {"credential-access", "exfiltration", "impact", "persistence", "privilege-escalation"}


def chain(stages: list[str], simple: bool = False) -> str:
    """공격 흐름 체인: 단계를 순서대로 화살표로 잇는다(예전 요약 화면·상세 보고서와 같은 단계)."""
    if not stages:
        return ""
    name = plain.stage if simple else (lambda s2: STAGE_KO.get(s2, s2))
    return ("<div class=chain data-role=chain role=list aria-label='공격 단계'>"
            + f"<span class=arr aria-hidden=true>{sv('chevR', 's')}</span>".join(
                f"<span class='st{' hot' if s2 in HOT else ''}' role=listitem><i>{n}</i>{e(name(s2))}</span>"
                for n, s2 in enumerate(stages, 1)) + "</div>")


def _scope_css(css: str, scope: str = ".rep") -> str:
    """상세 보고서 CSS를 대시보드 안 한 칸(.rep)에만 먹게 앞에 붙인다. :root·html·body는 그 칸 자신이 된다."""
    out, i, n = [], 0, len(css)
    while i < n:
        j = css.find("{", i)
        if j < 0:
            out.append(css[i:])
            break
        sel = css[i:j].strip()
        if sel.startswith("@media") or sel.startswith("@supports"):
            depth, k = 1, j + 1
            while k < n and depth:
                depth += {"{": 1, "}": -1}.get(css[k], 0)
                k += 1
            out.append(f"{sel}{{{_scope_css(css[j + 1:k - 1], scope)}}}")
            i = k
            continue
        k = css.find("}", j)
        body = css[j + 1:k]
        if sel.startswith("@"):
            out.append(f"{sel}{{{body}}}")
        else:
            parts = []
            for one in sel.split(","):
                one = one.strip()
                if one in (":root", "html", "body"):
                    parts.append(scope)
                elif one == "*":
                    parts.append(f"{scope},{scope} *")
                else:
                    parts.append(f"{scope} {one}")
            out.append(f"{','.join(parts)}{{{body}}}")
        i = k + 1
    return "".join(out)


_REP_CSS: list[str] = []


def rep_css() -> str:
    if not _REP_CSS:
        from .graph import GRAPH_CSS
        _REP_CSS.append(_scope_css(rp.CSS + GRAPH_CSS) +
                        ".rep{border-radius:14px;overflow:hidden;box-shadow:inset 0 0 0 1px var(--line)}"
                        ".rep .shell{display:block;max-width:none;padding:0;margin:0}"
                        ".rep .shell>main{border:0;padding:0 28px 32px}"
                        ".rep nav.toc{display:block!important;position:static;max-height:none;overflow:visible;padding:16px 28px 0;background:var(--soft)}"
                        ".rep nav.toc .sub{max-width:none}"
                        ".rep .brand{flex-wrap:wrap}.rep nav.toc a{min-height:36px;align-items:center}.rep summary{padding:8px 0;cursor:pointer}"
                        "@media (max-width:700px){.rep .shell>main{padding:0 14px 24px}.rep nav.toc{padding:12px 14px 0}}")
    return _REP_CSS[0]


def full_report(d: dict) -> str:
    """상세 보고서(report.html)의 본문 전체를 그대로 넣는다. 저장된 보고서가 있으면 그것을, 없으면 report.json으로 다시 만든다.
    같은 코드가 만든 같은 글이라 빠지거나 바뀌는 항목이 없다."""
    html = d.get("report_html") or ""
    if "<div class=shell>" not in html:
        try:
            html = rp.render(d["report"])
        except (KeyError, TypeError, ValueError):
            return ""
    inner = html.split("<div class=shell>", 1)[1].rsplit("</html>", 1)[0]
    return f"<style>{rep_css()}</style><div class=rep data-role=fullreport><div class=shell>{inner}</div>"


def _plain_list(items: list[str]) -> str:
    return "<ul class=bul>" + "".join(f"<li>{x}</li>" for x in items) + "</ul>"


def plain_extras(r: dict, x: dict) -> tuple[str, str]:
    """쉽게 보기용: 상세 보고서에만 있던 항목 중 비전공자가 확인할 수 있는 것을 일상어로 바꾼다(값은 모두 report.json에서).
    돌려주는 것: (무슨 일 칸 위에 붙일 '이 판정에 대해', 피해 범위 칸 아래 '더 확인할 것')."""
    T = lambda t: plain.terms(e(plain.soften(t)))  # noqa: E731
    results = r.get("results") or []
    main = bf.top_attack(results) or next((y for y in results if bf.verdict_of(y) == "attack"), results[0] if results else None)
    about = []
    if main:
        inc, rep_ = main["incident"], main.get("report") or {}
        conf = {"high": "높음", "medium": "중간", "low": "낮음"}.get(rep_.get("confidence") or "")
        val = (main.get("meta") or {}).get("validation") or {}
        if conf:
            about.append(f"이 판정을 얼마나 믿을 수 있나: <b>{conf}</b>"
                         + (". 설명에 쓴 근거를 실제 기록과 다시 맞춰 봤고 모두 맞았습니다." if val.get("passed") else
                            ". 설명 중 기록과 맞지 않는 부분이 있어 개발자 확인이 필요합니다." if val else "."))
        t0, t1 = inc.get("start"), inc.get("end")
        if t0:
            span = ""
            try:
                mins = round((datetime.fromisoformat(str(t1).replace("Z", "+00:00")) -
                              datetime.fromisoformat(str(t0).replace("Z", "+00:00"))).total_seconds() / 60)
                span = f" (약 {mins:,}분)" if mins >= 1 else ""
            except (TypeError, ValueError):
                pass
            about.append(f"언제: {kst(t0)}부터 {kst(t1) if t1 else '-'}까지{span}, 한국 시각")
        if inc.get("injection"):
            about.append("<b>기록 안에 분석 도구(AI)를 속이려는 글이 들어 있었습니다.</b> 누군가 일부러 분석을 헷갈리게 하려 한 것일 수 있으니 개발자에게 알려 주세요.")
        if inc.get("contested"):
            about.append(f"규칙은 공격으로, AI는 '{rp.VERDICT_KO.get(inc['contested'].get('ai'), inc['contested'].get('ai'))}'로 봐서 판정이 갈렸습니다. 사람이 확인해야 합니다.")
        if inc.get("ai_said"):
            about.append(f"AI는 '{rp.VERDICT_KO.get(inc['ai_said'], inc['ai_said'])}'로 봤지만 근거가 충분하지 않아 따르지 않았습니다.")
    mode = _explain_mode(r) if r else {}
    about.append("이 설명은 1차 규칙 판정 뒤 2차 AI 판정(Claude)을 거쳐 썼습니다." if _uses_ai(mode) else
                 "이 설명은 1차 규칙 판정으로 만들었습니다(2차 AI 판정은 꺼져 있음). 같은 기록을 넣으면 항상 같은 결과가 나옵니다.")

    more = []
    cov = (r.get("rule_triage") or {}).get("coverage") or {}
    miss = [rp.SRC_KO.get(k, k) for k in cov.get("missing_sources") or []]
    cant = list((r.get("rule_triage") or {}).get("cannot_tell") or [])
    if miss or cant:
        more.append("<b>이 분석이 볼 수 없었던 곳</b>"
                    + (f"<br>받지 못한 기록: {T(', '.join(miss))}" if miss else "")
                    + (_plain_list(list(dict.fromkeys(T(c) for c in cant))) if cant else "")
                    + "<span class='t3 sm'>기록이 없다는 것은 일이 없었다는 뜻이 아닙니다.</span>")
    team = (r.get("team") or {}).get("proposed") or []
    if team:
        more.append(f"<b>우리 팀으로 보이는 계정이 있습니다</b><br>{e(', '.join(t['name'] for t in team))}. "
                    "우리 팀이 맞는지 개발자에게 알려 주세요. 모르는 이름은 우리 팀으로 넣지 마세요. 비밀번호를 훔친 사람도 이렇게 보입니다.")
    ex = r.get("excluded_activity") or []
    if ex:
        more.append(f"<b>정상 작업으로 보고 공격 판정에서 뺀 활동 {sum(i['n'] for i in ex):,}건</b>"
                    + _plain_list([f"{e(i['label'])}: {i['n']:,}건" + (f" ({e(', '.join(i['who']))})" if i.get("who") else "") for i in ex])
                    + "<span class='t3 sm'>모르는 이름이 있으면 개발자에게 알려 주세요.</span>")
    qa = r.get("quiet_admin") or []
    if qa:
        more.append(f"<b>회사 안에서 관리자 화면에 들어온 기록 {sum(i['n'] for i in qa):,}건</b><br>"
                    "공격 신호가 없어 경보로 올리지 않았습니다. 우리 관리자가 맞는지 확인하세요. 퇴사자나 도둑맞은 계정도 이렇게 보입니다."
                    + _plain_list([f"{e(i['ip'])}: {i['n']:,}건" + (f", 계정 {e(', '.join(i['users']))}" if i.get("users") else "") for i in qa]))
    xp = r.get("experimental") or []
    if xp:
        more.append(f"<b>아직 시험 중인 규칙이 찾은 것 {len(xp)}건</b><br>잘못 찾은 것일 수도 있습니다. 아는 활동인지 한 번 확인하세요.")
    asm = r.get("assumptions") or []
    if asm:
        more.append(f"<b>분석하며 가정한 것 {len(asm)}가지</b><br>시간대나 빠진 설정 파일처럼 개발자가 확인할 내용입니다. ‘자세히’ 보기의 전체 분석에 있습니다.")
    about_html = (f"<div class='card pad' data-role=about style='margin-bottom:14px'><b>이 판정에 대해</b>{_plain_list([T(a) if '<' not in a else a for a in about])}</div>"
                  if about else "")
    more_html = ("<div class=hd><h2>더 확인할 것</h2></div><div class='card pad' data-role=more>"
                 + "<hr style='border:0;border-top:1px solid var(--line);margin:14px 0'>".join(more) + "</div>") if more else ""
    return about_html, more_html


def detail_data(d: dict) -> dict:
    """경보 폴더 하나에서 상세 화면에 쓸 값만 뽑는다(모두 report.json·run.json 등에 있는 값)."""
    r = d["report"]
    hl = db._headline(r)
    try:
        first, rest = bf.actions(r)
    except (KeyError, TypeError):
        first, rest = [], []
    checks = db._checks_by_id(r)
    acts = []
    for a in first:
        c = checks.get(a["id"]) or {}
        acts.append({**a, "cli": c.get("cli") or [], "rollback": c.get("rollback") or [], "impact": c.get("impact") or [],
                     "caution": c.get("caution"), "key": f"{a['incident']}:{a['id']}"})
    results = r.get("results") or []
    main = bf.top_attack(results) or next((x for x in results if bf.verdict_of(x) == "attack"), results[0] if results else None)  # 요약 문장과 같은 사건
    flow = (main or {}).get("report", {}).get("attack_flow") or []
    stages = (main or {}).get("incident", {}).get("stages") or list(dict.fromkeys(f.get("stage") for f in flow if f.get("stage")))
    done, unknown, more_imp = [], [], 0
    for x in results:
        if bf.verdict_of(x) != "attack" or bf.blocked_single(x["incident"]):
            continue
        try:
            imp = bf.impact(x["incident"])
        except (KeyError, TypeError):
            continue
        done += [{**i, "inc": x["incident"]["id"]} for i in imp["done"]]
        unknown += imp["unknown"]
        more_imp += imp.get("more") or 0
    unknown += [u for x in results for u in (x.get("report", {}).get("unknowns") or [])]
    mode = _explain_mode(r) if r else {"report": "rules", "triage": "rules"}
    return {"hl": hl, "first": acts, "n_rest": len(rest), "rest": rest, "more_imp": more_imp, "flow": flow, "stages": stages, "done": done,
            "unknown": list(dict.fromkeys(unknown)), "pii": (hl or {}).get("pii") or [],
            "by_source": {k: v for k, v in (r.get("events_by_source") or {}).items() if isinstance(v, int)},
            "ai": _uses_ai(mode)}


PLACE_OF_SRC = {"weblog": "웹사이트", "alb": "웹사이트", "waf": "웹사이트", "sshauth": "서버", "hostfw": "서버",
                "cloudtrail": "AWS 계정", "guardduty": "AWS 계정", "vpcflow": "네트워크",
                "k8saudit": "쿠버네티스 클러스터", "falco": "컨테이너"}


def combined_line(a: dict, x: dict, simple: bool) -> str:
    """경보 하나를 계기로 여러 기록을 함께 분석했다는 한 줄(경보 종류만 보고 '웹 로그로 찾았다'고 오해하지 않게).
    값은 모두 report.json의 events_by_source(실제로 읽은 기록 수)."""
    by = {k: v for k, v in (x.get("by_source") or {}).items() if v}
    if not by:
        return ""
    trig = db.SOURCE_KO.get(a.get("source") or "", a.get("source") or "경보")
    total = sum(by.values())
    order = sorted(by, key=lambda k: -by[k])
    if simple:
        places = list(dict.fromkeys(PLACE_OF_SRC.get(k, "기타") for k in order))
        what = f"{'·'.join(places)} 기록 {total:,}건을 함께 살펴봤습니다"
    else:
        what = " · ".join(f"{rp.SRC_KO.get(k, k)} {by[k]:,}" for k in order) + f"건(모두 {total:,}건)을 함께 분석했습니다"
    return (f"<p class='t2 sm' data-role=combined style='margin:10px 2px 0'><b>종합 분석</b> · {e(trig)} 경보를 받고 "
            f"{e(what)}.</p>")


def alert(ctx: dict, d: dict, report_href: str, can_act: bool, now: datetime | None = None) -> str:
    base, aid = ctx["base"], d["id"]
    a, r, run, tri = d["alert"], d["report"], d["run"], d.get("triage") or {}
    tasks = (d.get("tasks") or {}).get("done") or {}
    x = detail_data(d)
    hl = x["hl"]
    t, word, ic = TONE.get((hl or {}).get("tone") or "", ("n", "판정 기록 없음", "file"))
    sentence = (hl or {}).get("sentence") or "분석 결과 형식이 오래돼 결론 문장을 만들 수 없습니다. 상세 보고서를 보세요."
    if sentence.startswith(word + ". "):
        sentence = sentence[len(word) + 2:]
    simple = (ctx.get("view") or "simple") == "simple"
    if simple and hl:
        try:
            sentence = plain.headline(r)
        except (KeyError, TypeError):
            pass
    sb, sl = SEV_BADGE.get(a.get("severity") or "", ("n", "등급 없음"))
    cur = tri.get("verdict")
    st, stl = ("ok", db.CLOSE[cur]) if cur in db.CLOSE else ("warn", "안 끝남")
    task_url = f"{base}/alerts/{aid}/task"

    # 먼저 할 일
    tl = []
    for i, ac in enumerate(x["first"], 1):
        on = ac["key"] in tasks
        btn = (f"<button class=chk data-done='{e(ac['key'])}' data-url='{e(task_url)}' data-n='{i}' data-ck='{e(sv('check', 's'))}' "
               f"aria-pressed={str(on).lower()} aria-label='{i}번 완료 표시'><span>{sv('check', 's') if on else i}</span></button>"
               if can_act else f"<span class=chk aria-hidden=true><span>{sv('check', 's') if on else i}</span></span>")
        who = tasks.get(ac["key"]) or {}
        phase = f"<span class=tag>{e(bf.PHASE_KO.get(ac.get('phase'), ''))}</span>" if bf.PHASE_KO.get(ac.get("phase")) else ""
        tags = phase if simple else (phase + f"<span class=tag>{e(rp.PRI_KO.get(ac.get('priority'), ac.get('priority') or ''))}</span>"
                                     f"<span class=tag>{e(str(ac['target'] or '로그에 이름 없음').split(' · ')[0])}</span>"
                                     f"<span class=tag>{e(ac['incident'])}</span>")
        if on and who.get("by"):
            tags += f"<span class=tag>{e(who['by'])} · {ago(who.get('at'), now)}</span>"
        cmd = ""
        if ac["cli"] and not simple:
            cmd = (f"<details{' open' if i == 1 else ''}><summary>{sv('terminal', 's')}명령과 영향<span class=chev>{sv('chevR', 's')}</span></summary><div class=body>"
                   f"<div class=code><pre>{_cmt(ac['cli'])}</pre><button class=cp data-copy>{sv('copy', 's')}복사</button></div>"
                   + "".join(f"<div class='callout warn'>{sv('alert', 's')}<span>{e(m)}</span></div>" for m in ac["impact"][:2])
                   + (f"<div class='callout warn'>{sv('alert', 's')}<span>주의: {e(ac['caution'])}</span></div>" if ac.get("caution") else "")
                   + (f"<div class=lbl>되돌리기</div><div class=code><pre>{_cmt(ac['rollback'])}</pre>"
                      f"<button class=cp data-copy>{sv('copy', 's')}복사</button></div>" if ac["rollback"] else "")
                   + "</div></details>")
        tl.append(f"<div class='task {'done' if on else ''}'><div class=th>{btn}<div style='flex:1'><div class=tt>{plain.terms(e(plain.action(ac))) if simple else e(ac['text'])}</div>"
                  + (f"<div class=twhy><em>왜 하나</em> {plain.terms(e(plain.action_why(ac)))}</div>" if simple and plain.action_why(ac) else "")
                  + f"<div class=tg>{tags}</div></div></div>{cmd}</div>")
    todo = "".join(tl) or "<div class='card pad'>지금 바로 할 일은 없습니다.</div>"
    rest_items = list({plain.action(a3): a3 for a3 in x["rest"]}.values()) if simple else x["rest"]
    later = ((f"<details class='card pad' data-role=rest style='margin-top:20px'><summary><b>그다음 할 일 {len(rest_items)}개</b>"
              f"<span class='t3 sm'> · 급하지 않은 일, 개발자가 처리</span><span class=chev>{sv('chevR', 's')}</span></summary><ol class=bul style='margin:12px 0 0'>"
              + "".join(f"<li><b>{e(rp.PRI_KO.get(a2.get('priority'), a2.get('priority') or ''))}</b> · {plain.terms(e(plain.action(a2)))}</li>" for a2 in rest_items)
              + "</ol></details>") if x["rest"] and simple else
             (f"<div class=hd><h2>그다음 할 일 {len(rest_items)}개</h2><span class='t3 xs act'>급하지 않은 순서</span></div>"
              "<div class='card pad' data-role=rest><ol class=bul style='margin:0'>"
              + "".join((f"<li><b>{e(rp.PRI_KO.get(a2.get('priority'), a2.get('priority') or ''))}</b> · {plain.terms(e(plain.action(a2)))}</li>" if simple else
                         f"<li><b>{e(rp.PRI_KO.get(a2.get('priority'), a2.get('priority') or ''))}</b> · {e(a2['text'])} "
                         f"<span class='t3 sm'>({e(a2.get('target') or '-')} · {e(a2.get('incident'))})</span></li>") for a2 in rest_items)
              + "</ol></div>") if x["rest"] else "")

    share = (f"[LogFinder] {word}: {a.get('title') or '경보'}\n{sentence}\n\n먼저 할 일\n"
             + "\n".join(f"{i}. {plain.action(ac)} ({ac['text']})" for i, ac in enumerate(x["first"], 1)))
    send = (f"<button class='btn' data-share='{e(share)}' data-role=send>{sv('msg', 's')}개발자에게 보내기</button>" if simple else "")

    # 경보 끝내기(PC는 화면 안, 휴대폰은 아래에서 올라오는 시트)
    form_action = f"{base}/alerts/{aid}/close"
    if can_act:
        choice = "".join(f"<button class='anim{' on' if k == cur else ''}' name=verdict value={k} aria-pressed={str(k == cur).lower()}>"
                         f"{sv(CLOSE_ICON[k][1], 's')}{v}<small>{['할 일 완료', '정상 작업', '열어 둠'][i]}</small></button>"
                         for i, (k, v) in enumerate(db.CLOSE.items()))
        now_txt = (f"지금: <b>{e(db.CLOSE[cur])}</b>" + (f" · {e(tri.get('by'))}" if tri.get("by") else "") + f" · {ago(tri.get('at'), now)}. "
                   "다시 고르면 바뀌고 기록은 남습니다." if cur in db.CLOSE else "고른 내용과 처리한 사람이 이 조직의 기록에 남습니다.")
        closer = (f"<div class='card closer deskonly' style='margin-top:20px' data-role=close><b>처리를 마쳤나요?</b>"
                  f"<div class='t2 sm'>{now_txt}</div><form method=post action='{e(form_action)}' class=choice>{choice}</form></div>")
        sheet = ("<div class=scrim id=scrim><div class=sheet role=dialog aria-modal=true aria-label='경보 끝내기'><div class=grab></div>"
                 "<h3>이 경보를 끝낼까요?</h3><p>고른 내용과 처리한 사람이 이 조직의 기록에 남습니다.</p>"
                 f"<form method=post action='{e(form_action)}'>"
                 + "".join(f"<button class=opt name=verdict value={k}><span class='ico {CLOSE_ICON[k][0]}'>{sv(CLOSE_ICON[k][1])}</span>"
                           f"<span>{['해결했습니다', '우리 팀이 한 일이었습니다', '잘 모르겠습니다'][i]}<small>{CLOSE_SUB[k]}</small></span></button>"
                           for i, k in enumerate(db.CLOSE))
                 + "</form><button class='btn ghost w' style='margin-top:6px' data-x>취소</button></div></div>")
        dock = ((f"<div class=dock data-role=dock><button class=btn data-share='{e(share)}'>{sv('msg', 's')}보내기</button>" if simple else
                 f"<div class=dock data-role=dock><a class=btn href='{e(report_href)}' aria-label='상세 보고서'>{sv('file', 's')}보고서</a>")
                + "<button class='btn pri' data-open>경보 끝내기</button></div>")
        dact = (f"<div class=dact><a class=btn href='{e(report_href)}'>{sv('file', 's')}상세 보고서</a>"
                f"<button class='btn pri' data-open>{sv('check', 's')}경보 끝내기</button></div>")
    else:
        why = "보기 전용 역할이라 경보를 끝낼 수 없습니다." if ctx.get("role") == "viewer" else "샘플 화면이라 누를 수 없습니다."
        closer = f"<div class='card pad deskonly' style='margin-top:20px' data-role=close><b>경보 끝내기</b><div class='t2 sm'>{why}</div></div>"
        sheet = ""
        dock = (f"<div class=dock data-role=dock><a class='btn pri' href='{e(report_href)}' style='flex:1'>{sv('file', 's')}상세 보고서</a></div>")
        dact = f"<div class=dact><a class=btn href='{e(report_href)}'>{sv('file', 's')}상세 보고서</a></div>"

    # 무슨 일이 있었나
    flow = x["flow"]
    if simple:  # 쉽게 보기: 단계마다 한 줄, 문장은 단계 설명(주소·경로는 자세히 보기에)
        merged: list[dict] = []
        for f in flow:
            if any(m.get("stage") == f.get("stage") for m in merged):  # 단계마다 처음 한 번만
                continue
            merged.append({**f, "what": plain.stage_line(f.get("stage", "")) or plain.soften(f.get("what", ""))})
        flow = merged
    ev = "".join(
        f"<div class='ev {'hot' if f.get('stage') == 'credential-access' else ''}'><span class=nd>{sv('key' if f.get('stage') == 'credential-access' else 'zap')}</span>"
        f"<div><div class=eh><b>{e(plain.stage(f.get('stage', '')) if simple else STAGE_KO.get(f.get('stage', ''), f.get('stage', '')))}</b><span class=num>{kst(f.get('time'), True)}</span></div>"
        f"<div class=ew>{plain.terms(e(f.get('what', ''))) if simple else e(f.get('what', ''))}</div></div></div>" for f in flow)
    flow_html = (f"<div class='card pad' data-role=flow>{chain(x['stages'], simple)}<div class='tl {'clip' if len(flow) > 3 and not simple else ''}' id=tl>{ev}</div>"
                 + (f"<button class='btn w' style='margin-top:16px' id=tlmore>나머지 {len(flow) - 3}단계 보기</button>" if len(flow) > 3 and not simple else "")
                 + "</div>") if flow else "<div class='card pad' data-role=flow>이 경보에서 묶인 공격 흐름이 없습니다.</div>"

    # 피해 범위
    if simple:  # 종류별로 묶어 횟수만(경로·계정 이름은 자세히 보기에)
        kinds: dict[str, int] = {}
        for i in x["done"]:
            kinds[plain.done_kind(i)] = kinds.get(plain.done_kind(i), 0) + i["n"]
        kv = "".join(f"<div><span>{plain.terms(e(k))}</span><b class=num>{n}번</b></div>" for k, n in list(kinds.items())[:6])
    else:
        kv = "".join(f"<div><span>{e(i['what'])} → {e(i['target'])}</span><b class=num>{i['n']}건</b></div>" for i in x["done"][:8])
    if x["more_imp"] and not simple:
        kv += f"<div><span>그 밖에</span><b class=num>{x['more_imp']}가지</b></div>"
    impact = ((f"<div class=kv>{kv}</div>" if kv else "<p style='margin:0'>로그에서 성공한 공격 행동은 보이지 않았습니다.</p>")
              + ((f"<div class='callout warn' style='margin-top:14px'>{sv('users', 's')}<span>고객 정보가 담긴 응답이 밖으로 나갔을 수 있습니다. "
                  "개발자가 사실인지 확인하고, 사실이면 개인정보 담당자에게 알려 주세요(신고 대상인지는 담당자가 판단합니다).</span></div>") if x["pii"] and simple else
                 f"<div class='callout danger' style='margin-top:14px'>{sv('users', 's')}<span>개인정보 유출 의심: {e(', '.join(x['pii']))}. {e(bf.PII_NOTE)}</span></div>"
                 if x["pii"] else f"<div class='callout info' style='margin-top:14px'>{sv('users', 's')}<span>개인정보가 새어 나간 근거는 찾지 못했습니다.</span></div>"))
    unknown = (("<p style='margin:0'>무엇을 가져갔는지는 기록에 이름이 남지 않았습니다. 확인 방법은 개발자에게 맡기세요"
                "(자세히 보기에 방법이 있습니다).</p>" if x["unknown"] else
                "<p style='margin:0'>따로 확인할 빈칸은 없습니다.</p>") if simple else
               ("<ul class=bul style='margin-top:-9px;margin-bottom:-9px'>" + "".join(f"<li>{e(u)}</li>" for u in x["unknown"][:8]) + "</ul>"
                if x["unknown"] else "<p style='margin:0'>이 분석에서 따로 적어 둔 빈칸은 없습니다.</p>"))

    # 근거와 활동
    mx = max(list(x["by_source"].values()) + [1])
    bars = "".join(f"<div class=bar><span>{e(k)}</span><div class=tr><b style='width:{v / mx * 100:.1f}%'></b></div><span class=num>{v:,}</span></div>"
                   for k, v in sorted(x["by_source"].items(), key=lambda kv: -kv[1])) or "<p style='margin:0'>로그 종류 기록이 없습니다.</p>"
    feed = []
    if run.get("received"):
        took = run.get("received_to_report_s")
        feed.append((run["received"], "zap", "경보를 받아 보고서를 만들었습니다"
                     + (f" ({took_text(took)})" if isinstance(took, (int, float)) else "") + " · " + ai_stage_text(x["ai"], run.get("ai_stage"), run.get("ai_s"))))
    chans = run.get("notify_channels") or []
    ok = [str(c.get("channel")) for c in chans if c.get("ok")]
    bad = [str(c.get("channel")) for c in chans if not c.get("ok") and not c.get("skipped")]
    if ok or bad:
        feed.append((run.get("report_at") or run.get("received"), "msg",
                     (f"{', '.join(ok)}에 알렸습니다" if ok else "") + (" · " if ok and bad else "") + (f"{', '.join(bad)} 알림 실패" if bad else "")))
    for k, v in tasks.items():
        n = next((i for i, ac in enumerate(x["first"], 1) if ac["key"] == k), None)
        if n:
            feed.append((v.get("at"), "check", f"{v.get('by') or '누군가'} 님이 {n}번 할 일을 완료로 표시했습니다"))
    for h in tri.get("history") or []:
        if h.get("verdict") in db.CLOSE:
            feed.append((h.get("at"), CLOSE_ICON[h["verdict"]][1], f"{h.get('by') or '누군가'} 님이 경보를 끝냈습니다: {db.CLOSE[h['verdict']]}"))
    feed.sort(key=lambda f: f[0] or "", reverse=True)
    feed_html = "".join(f"<li><span class='ico n' style='width:28px;height:28px;border-radius:50%'>{sv(ic2, 's')}</span>"
                        f"<span>{e(txt)}<div class=when>{kst(at) or '시각 기록 없음'}</div></span></li>" for at, ic2, txt in feed[:12])

    about_html, more_html = plain_extras(r, x) if simple else ("", "")
    full = "" if simple else full_report(d)
    acct = " · ".join(e(v) for v in (a.get("account"), a.get("region")) if v)
    sum_cls = " open" if simple else ""
    note = ctx.get("note")
    n_att = sum(1 for i in r.get("incident_index") or [] if bf.index_verdict(i) == "attack")
    n_done_t = sum(1 for ac in x["first"] if ac["key"] in tasks)
    todo_ans = (("ok", "끝냈습니다", f"{db.CLOSE[cur]}로 끝낸 경보입니다.") if cur in db.CLOSE else
                ("warn", f"할 일 {len(x['first'])}개", f"{n_done_t}개 완료. 명령은 개발자에게 보내 맡기세요.") if x["first"] else
                ("warn", "확인 필요", "이 경보에 맞춘 자동 조치는 없습니다. 아래 '피해 범위'를 확인한 뒤 경보를 끝내세요.")
                if (hl or {}).get("tone") == "attack" else
                ("ok", "급한 일 없음", "내용을 확인하고 경보를 끝내면 됩니다."))
    src0 = ", ".join(((r.get("incident_index") or [{}])[0].get("src_ips") or [])[:2])
    att_ans = ((t, word, (f"공격한 곳의 인터넷 주소(IP): {src0}" if n_att and src0 else "로그에서 공격 흔적이 확인됐습니다." if n_att else
                          "공격으로 보이는 흔적은 없습니다."))
               if hl else ("n", "알 수 없음", "분석 결과 형식이 오래됐습니다."))
    idx_all = r.get("incident_index") or []
    top_id = ((bf.top_attack(r.get("results") or []) or {}).get("incident") or {}).get("id")
    places, probs = plain.where(idx_all, top_id), plain.problems(idx_all, top_id=top_id)
    n_src = len({ip for i in plain.live(idx_all) for ip in i.get("src_ips") or []})
    where_ans = (t, " · ".join(places) if places else ("문제 없음" if t == "ok" else "확인 필요"),
                 (f"회사 밖 인터넷 주소 {n_src}곳에서 온 활동입니다." if n_src else "어디서 왔는지는 기록에 없습니다.") if places else
                 "공격으로 보이는 곳이 없습니다." if t == "ok" else "자세히 보기의 사건 목록을 확인하세요.")
    prob_ans = ("danger" if x["pii"] else t, word,
                (probs[0] + "." + (f" 그 밖에 {len(probs) - 1}가지." if len(probs) > 1 else "") if probs else att_ans[2] if n_att else "공격으로 보이는 흔적은 없습니다.")
                + (" 고객 정보가 나갔을 수 있어 확인이 필요합니다." if x["pii"] else ""))
    qa = ("<div class=qa data-role=qa>" + "".join(
        f"<div class='q {c}'><div class=ql>{qq}</div><div class=qv>{e(v)}</div><div class=qs>{e(sub)}</div></div>"
        for qq, (c, v, sub) in (("어디에서 생겼나요?", where_ans), ("어떤 문제인가요?", prob_ans), ("어떻게 하나요?", todo_ans)))
        + "</div>") if simple else ""
    if simple and probs:
        sentence = " ".join(p.rstrip(".") + "." for p in probs)

    expert = ""
    if not simple:
        idx = r.get("incident_index") or []
        inc_rows = "".join(
            f"<tr><td class=mono>{e(i.get('id'))}</td><td><span class='badge {SEV_BADGE.get(i.get('severity') or '', ('n', ''))[0]}'>{e(SEV_BADGE.get(i.get('severity') or '', ('n', i.get('severity')))[1])}</span></td>"
            f"<td class=num>{e(i.get('score'))}</td><td>{e({'attack': '공격', 'benign': '정상', 'suspicious': '의심'}.get(i.get('verdict'), i.get('verdict') or '-'))}</td>"
            f"<td>{e(' → '.join(STAGE_KO.get(s2, s2) for s2 in i.get('stages') or []))}</td><td class='mono nowrap'>{e(', '.join(i.get('src_ips') or []))}</td>"
            f"<td class=num>{e(i.get('n_events'))}</td></tr>" for i in idx[:20])
        main = bf.top_attack(r.get("results") or []) or next((y for y in r.get("results") or [] if bf.verdict_of(y) == "attack"), (r.get("results") or [None])[0]) or {}
        inc = main.get("incident") or {}
        fnd = "".join(f"<tr><td class=mono>{e(f2.get('rule'))}</td><td>{e(f2.get('title'))}</td><td class=mono>{e(f2.get('technique'))}</td>"
                      f"<td class=num>{e(f2.get('n_events'))}</td></tr>" for f2 in inc.get("findings") or [])
        ev_rows = [f"<tr><td class='num nowrap'>{kst(v.get('ts'), True)}</td><td class=nowrap>{e(v.get('source'))}</td><td class=mono>{e(v.get('action'))}</td>"
                   f"<td class='mono nowrap'>{e(v.get('src_ip') or '')}</td><td class=mono>{e(', '.join(v.get('rules') or []))}</td><td class='mono t3 nowrap'>{e(v.get('ref'))}</td></tr>"
                   for v in (inc.get("events") or [])[:60]]
        ev_head = "<thead><tr><th>시각</th><th>로그</th><th>동작</th><th>출발지</th><th>규칙</th><th>위치</th></tr></thead>"
        evs = "".join(ev_rows[:12])
        ev_more = (f"<details class=evmore><summary class='btn w' style='margin-top:10px'>원본 이벤트 {len(ev_rows) - 12}건 더 보기</summary>"
                   f"<div class='card rawwrap' style='margin-top:10px'><table class=raw>{ev_head}<tbody>{''.join(ev_rows[12:])}</tbody></table></div></details>"
                   if len(ev_rows) > 12 else "")
        more = (inc.get("omitted_events") or 0)
        who = ", ".join((inc.get("actors") or [])[:4])
        sc = r.get("severity_counts") or {}
        took = run.get("received_to_report_s")
        win = run.get("window") or []

        def utc(iso):
            return f"{kst(iso)} 한국 · {str(iso)[11:16]} UTC" if iso else "기록 없음"
        chan_rows = "".join(
            f"<div><span>알림 · {e(c.get('channel'))}</span><b>{'보냄' if c.get('ok') else ('건너뜀: ' + e(c.get('skipped'))) if c.get('skipped') else ('실패: ' + e(c.get('error') or c.get('status') or ''))}</b></div>"
            for c in run.get("notify_channels") or [])
        info = ("<div class=kv>"
                f"<div><span>경보 시각</span><b>{e(utc(a.get('time')))}</b></div>"
                f"<div><span>활동이 처음 보인 시각</span><b>{e(utc(a.get('first_seen')))}</b></div>"
                f"<div><span>받은 시각</span><b>{e(utc(run.get('received')))}</b></div>"
                f"<div><span>받은 뒤 보고서까지</span><b>{took_text(took)}</b></div>"
                f"<div><span>분석한 로그 기간</span><b>{e(kst(win[0]) + ' ~ ' + kst(win[1])) if len(win) == 2 else '기록 없음'}</b></div>"
                f"<div><span>읽은 이벤트 · 규칙에 걸린 이벤트</span><b>{db._num(r.get('n_events'))} · {db._num(r.get('n_flagged'))}</b></div>"
                f"<div><span>사건(높음 · 중간 · 낮음)</span><b>{db._num(r.get('n_incidents'))} ({' · '.join(str(sc.get(k, 0)) for k in ('high', 'medium', 'low'))})</b></div>"
                f"<div><span>공격 의심 사건</span><b>{sum(1 for i in idx if bf.index_verdict(i) == 'attack')}</b></div>"
                f"<div><span>판정 단계</span><b>{ai_stage_text(x['ai'], run.get('ai_stage'), run.get('ai_s'))}</b></div>"
                f"<div><span>계정 · 리전</span><b class=mono>{acct or '기록 없음'}</b></div>"
                f"{chan_rows}</div>")
        by_ko = {"rules": "규칙 판정", "claude": "Claude 판정"}
        per_inc = "".join(
            f"<details class='card incd'><summary><b class=mono>{e(y['incident'].get('id'))}</b>"
            f"<span class='badge {SEV_BADGE.get(y['incident'].get('severity') or '', ('n', ''))[0]}'>{e(SEV_BADGE.get(y['incident'].get('severity') or '', ('n', '-'))[1])}</span>"
            f"<span class='t2 sm'>{e(by_ko.get(y['incident'].get('verdict_by') or '', ''))}</span><span class=chev>{sv('chevR', 's')}</span></summary><div class=body>"
            + chain(y["incident"].get("stages") or [])
            + (f"<p style='margin:0 0 10px'>{e(y.get('report', {}).get('summary'))}</p>" if y.get("report", {}).get("summary") else "")
            + "<ol class=bul>" + "".join(
                f"<li><span class='t3 num'>{kst(f3.get('time'), True)}</span> <b>{e(STAGE_KO.get(f3.get('stage', ''), f3.get('stage', '')))}"
                f"{' · ' + e(f3['technique']) if f3.get('technique') else ''}</b><br>{e(f3.get('what', ''))}</li>"
                for f3 in (y.get("report", {}).get("attack_flow") or [])[:8]) + "</ol>"
            + (f"<p class='t3 sm'>공격 흐름 {len(y['report']['attack_flow']) - 8}단계 더: 상세 보고서</p>" if len(y.get("report", {}).get("attack_flow") or []) > 8 else "")
            + "</div></details>" for y in (r.get("results") or []))
        hidden = (r.get("n_incidents") or 0) - len(r.get("results") or [])
        expert = (f"<div class=hd><h2>분석 정보</h2></div><div class='card pad' data-role=runinfo>{info}</div>"
                  f"<div class=hd><h2>사건 {len(idx)}개</h2><a class='link act' href='{e(base)}/alerts/{e(aid)}/report.json'>{sv('dl', 's')}report.json</a></div>"
                  f"<div class='card rawwrap' data-role=incidents><table class=raw><thead><tr><th>사건</th><th>등급</th><th>점수</th><th>판정</th><th>단계</th><th>출발지</th><th>이벤트</th></tr></thead><tbody>{inc_rows}</tbody></table></div>"
                  + (f"<div class=hd><h2>사건별 요약과 공격 흐름</h2></div><div data-role=perinc>{per_inc}</div>" if per_inc else "")
                  + (f"<p class='t3 sm' style='margin-top:8px'>설명을 쓴 상위 {len(r.get('results') or [])}개만 보입니다. 나머지 {hidden}개는 상세 보고서의 사건 목록에 있습니다.</p>" if hidden > 0 else "")
                  + (f"<div class=hd><h2>{e(inc.get('id'))}에 걸린 규칙</h2></div><div class='card rawwrap' data-role=rules><table class=raw><thead><tr><th>규칙</th><th>내용</th><th>ATT&amp;CK</th><th>건수</th></tr></thead><tbody>{fnd}</tbody></table></div>" if fnd else "")
                  + (f"<div class=hd><h2>원본 이벤트</h2><span class='t3 xs act'>{e(inc.get('id'))} · 파일:줄</span></div>"
                     + (f"<p class='t2 sm' style='margin:-4px 2px 10px'>관련 계정: <span class=mono>{e(who)}</span></p>" if who else "")
                     + f"<div class='card rawwrap' data-role=raw><table class=raw>{ev_head}<tbody>{evs}</tbody></table></div>{ev_more}"
                     + (f"<p class='t3 sm' style='margin-top:8px'>나머지 {more}건은 report.json에 있습니다.</p>" if more else "") if evs else ""))
    body = (f"<a class=back href='{e(base)}/alerts'>{sv('chevL', 's')}경보</a>"
            + guide_hint("alert", "이 경보가 <b>무슨 일인지</b>와 <b>먼저 할 일</b>을 순서대로 보여 줍니다. "
                                  "용어에 <b>점선 밑줄</b>이 있으면 눌러서 뜻을 볼 수 있어요.")
            + (f"<div class=vtop><div class=vhead data-role=verdict><h1 class='big {t}'>{sv(ic)}{word}</h1>"
               f"<details class=orig><summary>받은 경보 원문 보기</summary>{e(a.get('title') or '경보')}</details></div>{dact}</div>" if simple else
               f"<div class=vtop><div class=vhead data-role=verdict><div class=eyebrow style='color:var(--{ {'n': 'text2'}.get(t, t)})'>{sv(ic, 's')}{word}</div>"
               f"<h1>{e(a.get('title') or '경보')}</h1></div>{dact}</div>")
            + f"<div data-role=meta><div class=vmeta><span class='badge {sb}'>{sl}</span><span class='badge {st}'>{stl}</span>"
            + ai_badge(x["ai"], run.get("ai_stage")) +
            f"<span class=it>{sv('cloud', 's')}{e(db.SOURCE_KO.get(a.get('source') or '', a.get('source') or '-'))}</span>"
            f"<span class='it num'>{sv('clock', 's')}{kst(run.get('received')) or '받은 시각 기록 없음'}</span>"
            + (f"<span class='it mono xs'>{acct}</span>" if acct and not simple else "") + "</div>"
            f"<div class='summary{sum_cls}' title='눌러서 전체 보기' onclick=\"this.classList.toggle('open')\"><span class=cl>{plain.terms(e(sentence)) if simple else e(sentence)}</span></div></div>"
            + combined_line(a, x, simple)
            + respond_banner(base, aid, d.get("response") or {}, can_act, simple)
            + ("<meta http-equiv=refresh content=15>"
               f"<div class='callout info' data-role=aiwait style='margin-top:12px'>{sv('clock', 's')}<span>지금 보이는 것은 1차 규칙 판정입니다. "
               "2차 AI 판정을 돌리는 중이며(보통 1~2분), 끝나면 이 화면이 AI 판정과 설명으로 바뀝니다.</span></div>"
               if run.get("ai_stage") == "running" else "")
            + (f"<div class='callout info' style='margin-top:12px'>{sv('help', 's')}<span>{e(note)}</span></div>" if note else "")
            + qa
            + "<nav class=segtabs data-role=atabs role=tablist>"
            f"<button class=on data-p=p1 role=tab aria-selected=true>할 일<span class=n>{len(x['first'])}</span></button>"
            "<button data-p=p2 role=tab>무슨 일</button><button data-p=p3 role=tab>피해 범위</button>"
            f"<button data-p=p4 role=tab>{'기록' if simple else '근거'}</button>"
            + ("" if simple or not full else "<button data-p=p5 role=tab>전체 분석</button>") + "</nav>"
            "<div class='grid cols' style='margin-top:22px'><div>"
            "<section class='pane on' id=p1><div class=hd style='margin-top:0'><h2>먼저 할 일</h2>"
            + (f"<span class='act deskonly'>{send}</span>" if simple else "<span class='t3 xs act'>자동으로 실행하지 않습니다</span>") + "</div>"
            + ("<p class='t2 sm' style='margin:-4px 2px 12px'>명령은 숨겼습니다. ‘개발자에게 보내기’로 넘기거나 위에서 ‘자세히’로 바꾸면 보입니다.</p>" if simple and x["first"] else "")
            + 
            f"<div data-role=todo>{todo}</div>{later}{closer}</section></div><div>"
            f"<section class=pane id=p2><div class=hd style='margin-top:0'><h2>무슨 일이 있었나</h2><span class='t3 xs act'>{len(flow)}단계</span></div>{about_html}{flow_html}</section>"
            f"<section class=pane id=p3><div class=hd><h2>피해 범위</h2><button class='btn ghost act' style='height:36px;font-size:13.5px' data-print>{sv('dl', 's')}PDF</button></div>"
            f"<div class='card pad' data-role=impact>{impact}</div>"
            + (f"<details class='card pad' data-role=unknown style='margin-top:20px'><summary><b>개발자가 더 확인할 것</b><span class=chev>{sv('chevR', 's')}</span></summary>"
               f"<div style='margin-top:12px'>{unknown}</div>{more_html}</details></section>" if simple else
               f"<div class=hd><h2>이 분석이 보지 못한 것</h2></div><div class='card pad' data-role=unknown>{unknown}</div>{more_html}</section>")
            + "<section class=pane id=p4>"
            + ("" if simple else
               f"<div class=hd><h2>근거 로그</h2><span class='t3 xs act num'>이벤트 {db._num(r.get('n_events'))} · "
               f"걸린 것 {db._num(r.get('n_flagged'))} · 사건 {db._num(r.get('n_incidents'))}</span></div>"
               f"<div class='card pad' data-role=evidence>{bars}</div>")
            + 
            f"<div class=hd{' style=margin-top:0' if simple else ''}><h2>활동</h2></div><div class='card pad' data-role=activity><ul class=feed>{feed_html or '<li>기록이 없습니다.</li>'}</ul></div></section>"
            "</div></div>"
            + (f"<section class='pane wide' id=p4-raw>{expert}</section>" if expert else "")
            + (f"<section class='pane wide' id=p5-full><details class=fullwrap><summary class=hd style='cursor:pointer'><h2>전체 분석</h2><span class='t3 xs act'>상세 보고서와 같은 내용 · 눌러서 펼치기</span></summary>{full}</details></section>"
               if full else ""))
    return page(a.get("title") or "경보", shell(ctx, "alerts", crumb(ctx, ("경보", f"{base}/alerts"), ("상세", None)), body, dock) + sheet)


# ------------------------------------------------------------------ 설정
SEV_PICK = (("low", "모든 경보"), ("medium", "중간 이상"), ("high", "높음만"))


def _sev_select(name: str, cur: str) -> str:
    return (f"<span class=sel><select name={name} id={name}>" + "".join(
        f"<option value={k}{' selected' if k == cur else ''}>{n}</option>" for k, n in SEV_PICK) + "</select></span>")


def _ai_form(ctx: dict, info: dict) -> str:
    """설정 > AI 연결: 회사의 Claude API 키를 넣고 켜면 이 조직 경보에 2차 AI 판정이 붙는다. 조직 관리자만 바꾼다."""
    a = info.get("ai_ui") or {}
    on, saved = bool(a.get("enabled")), bool(a.get("saved"))
    how = ("<div class='card pad' style='padding:18px;margin-bottom:12px' data-role=aihow><b>AI 연결을 켜면 이렇게 됩니다</b>"
           "<ol style='margin:10px 0 0;padding-left:20px;line-height:1.75'>"
           "<li>경보가 오면 먼저 규칙으로 판정해 보고서와 알림을 바로 냅니다(1차).</li>"
           "<li>사건 묶음과 근거가 된 로그 줄을 Claude에 보냅니다. 비밀번호·키 같은 값은 가리고 보냅니다.</li>"
           "<li>Claude가 공격이 맞는지 다시 판정하고 이유를 씁니다. 1~3분 뒤 같은 경보에 ‘2차 AI 판정’으로 남습니다.</li></ol>"
           "<p class='t3 sm' style='margin:10px 0 0'>보내는 곳은 Anthropic API 하나뿐이고, 요금은 넣은 키의 계정에 청구됩니다.</p></div>")
    if not info.get("can_edit"):
        return (how + "<div class='card divide' data-role=aiui><div class=srow2><span class=tx><b>화면 AI 연결</b>"
                f"<small>{'켜짐' if on else '꺼짐'} · 화면에서 바꾸려면 로그인 웹서비스(LOGSIGHT_DB)의 조직 관리자여야 합니다</small></span></div></div>")
    base, hid = e(ctx["base"]), f"<input type=hidden name=csrf value='{e(info.get('csrf') or '')}'>"
    ph = f"저장된 키 {e(a.get('hint', ''))} · 바꿀 때만 새로 넣으세요" if saved else "sk-ant-…"
    who = (f"<p class='t3 sm' style='margin:8px 0 0'>마지막 변경 {e(a.get('updated_at', '')[:16].replace('T', ' '))} UTC · {e(a.get('updated_by', ''))}</p>"
           if a.get("updated_at") else "")
    env = ("<p class='t3 sm' style='margin:8px 0 0'>서버에도 공용 키가 있습니다. 여기서 켜면 이 조직은 아래 키를 먼저 씁니다.</p>" if info.get("ai_key") else "")
    form = (f"<form method=post action='{base}/settings/ai' data-role=aiform>{hid}"
            "<div class='card pad' style='padding:18px' data-role=aicard>"
            "<div style='display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap'>"
            "<label class=swl style='display:flex;align-items:center;gap:10px;font-weight:700;cursor:pointer'>"
            f"<input type=checkbox name=ai_on id=ai_on value=1{' checked' if on else ''} style='width:22px;height:22px;accent-color:var(--brand,#2dd4bf)'>"
            f"Claude로 2차 판정 하기</label><span class='badge {'ok' if on else 'n'}'>{'켜짐' if on else '꺼짐'}</span></div>"
            "<div class=fld style='margin:12px 0 0'><label for=ai_key>Claude API 키</label>"
            f"<input id=ai_key name=ai_key type=password autocomplete=off placeholder='{ph}' maxlength=320></div>"
            "<p class='t3 sm' style='margin:8px 0 0'>Anthropic 콘솔(console.anthropic.com) → API Keys에서 만든 키. 저장한 뒤에는 끝 4자리만 보입니다.</p>"
            + (("<label class='t3 sm' style='display:flex;align-items:center;gap:8px;margin-top:10px;cursor:pointer'>"
                "<input type=checkbox name=ai_forget value=1> 저장된 키 지우기</label>") if saved else "")
            + f"{env}{who}<div style='margin-top:14px'><button class='btn pri' style='height:40px'>저장</button></div></div></form>")
    test = (f"<form method=post action='{base}/settings/ai/test' style='margin:12px 0 0'>{hid}"
            "<button class=btn style='height:40px'>연결 시험</button> <span class='t3 sm'>저장된 키로 아주 짧은 요청을 한 번 보내 봅니다</span></form>" if saved else "")
    return how + form + test


def _respond_form(ctx: dict, info: dict) -> str:
    """설정 > 자동 격리: 아무도 확인하지 않은 높음 경보에서 '새로 만들어진 것'만 격리하는 기능을 끄거나 시험 모드로 켠다.
    실제 차단(enforce)은 서버 설정 파일에서만 켜고, 화면은 그것을 따르거나 더 안전한 쪽으로 낮출 수만 있다."""
    from . import respond_ui as ru
    r = info.get("respond") or {}
    cur, eff, mins = r.get("mode") or "off", r.get("effective") or "off", r.get("deadline_min") or 10
    mins = int(mins) if float(mins) == int(mins) else mins
    eff_ko = {"off": "꺼짐", "dry-run": "시험 모드(실제로 막지 않고 기록만)", "enforce": "실제 차단"}.get(eff, eff)
    how = ("<div class='card pad' style='padding:18px;margin-bottom:12px' data-role=rshow><b>자동 격리를 켜면 이렇게 됩니다</b>"
           "<ol style='margin:10px 0 0;padding-left:20px;line-height:1.75'>"
           "<li>등급이 높은 경보가 오면, 그 공격 중에 <b>새로 만들어진 것</b>(접속 키·사용자·역할·새로 열린 방화벽 규칙)만 골라 격리 후보로 적습니다. "
           "전부터 쓰던 자원은 건드리지 않습니다.</li>"
           f"<li>알림과 경보 화면에 ‘{mins}분 안에 확인하지 않으면 격리합니다’가 뜹니다.</li>"
           "<li>그 안에 경보 화면에서 <b>확인했습니다</b>를 누르거나 경보를 끝내면 격리하지 않습니다.</li>"
           "<li>아무도 확인하지 않으면: 시험 모드는 ‘했을 일’만 기록하고, 실제 차단은 격리한 뒤 되돌리기 명령을 남깁니다.</li></ol>"
           "<p class='t3 sm' style='margin:10px 0 0'>실제 차단은 서버 관리자가 서버 설정 파일(respond.json)에서 켰을 때만 됩니다. "
           "이 화면에서는 끄거나 시험 모드로만 바꿀 수 있습니다.</p></div>")
    rows = ("<div class='card divide' data-role=rsinfo style='margin-top:12px'>"
            f"<div class=srow2><span class=tx><b>지금 적용</b><small>다음 경보부터</small></span><span class='badge {'n' if eff == 'off' else 'warn' if eff == 'enforce' else 'brand'}'>{e(eff_ko)}</span></div>"
            f"<div class=srow2><span class=tx><b>확인 기다리는 시간</b><small>이 시간이 지나도록 아무도 확인하지 않으면 처리</small></span><b class=num>{e(mins)}분</b></div>"
            f"<div class=srow2><span class=tx><b>대상 경보</b><small>이 등급부터</small></span><b>{e(SEV_BADGE.get(r.get('min_severity') or '', ('n', r.get('min_severity') or '-'))[1])}</b></div>"
            "<div class=srow2><span class=tx><b>격리 대상</b><small>공격 중 새로 만들어진 것만</small></span><span class='t2 sm'>접속 키 끄기 · 사용자·역할 차단 · 새로 열린 방화벽 규칙 닫기</span></div>"
            f"<div class=srow2><span class=tx><b>서버 설정 파일</b><small>실제 차단은 여기서만 켭니다</small></span><span class='t2 sm'>"
            f"{('있음 · ' + ('실제 차단' if r.get('server_mode') == 'enforce' else '시험 모드')) if r.get('server') else '없음'}</span></div></div>")
    rec = r.get("recent") or []
    hist = ("<div class=hd><h2>최근 기록</h2></div><div class='card divide' data-role=rsrecent>" + ("".join(
        f"<a class=srow2 href='{e(ctx['base'])}/alerts/{e(x['folder'])}#respond' style='text-decoration:none;color:inherit'><span class=tx><b>{e(ru.STATUS_KO.get(x['status'], x['status']))}</b>"
        f"<small>{kst(x.get('created')) or ''} · 대상 {x['n']}개"
        + (f" · {e((x.get('ack') or {}).get('by') or '')} 확인" if x.get('ack') else "") + "</small></span>"
        "<span class='t3 sm'>경보 보기</span></a>" for x in rec)
        or "<div class=srow2><span class=tx><b>아직 기록이 없습니다</b><small>자동 격리를 켠 뒤 높음 경보가 오면 여기에 남습니다</small></span></div>") + "</div>")
    if not info.get("can_edit"):
        return (how + "<div class='card divide' data-role=rsui><div class=srow2><span class=tx><b>자동 격리</b>"
                f"<small>{e(eff_ko)} · 화면에서 바꾸려면 로그인 웹서비스(LOGSIGHT_DB)의 조직 관리자여야 합니다</small></span></div></div>" + rows + hist)
    opts = [("off", "끔", "자동으로 아무것도 하지 않습니다. 경보와 보고서만 옵니다."),
            ("dry-run", "시험 모드", "실제로 막지 않고 ‘했을 일’만 기록합니다. 먼저 이걸로 지켜보세요.")]
    if r.get("server"):
        opts.append(("server", "서버 설정 따름", "서버 관리자가 정한 대로 합니다(지금: " + ("실제 차단" if r.get("server_mode") == "enforce" else "시험 모드") + ")."))
    radios = "".join(
        f"<label style='display:flex;gap:12px;align-items:flex-start;padding:12px 0;cursor:pointer;border-top:1px solid var(--line,#263041)'>"
        f"<input type=radio name=respond_mode value='{k}'{' checked' if cur == k else ''} style='width:20px;height:20px;margin-top:2px;accent-color:var(--brand,#2dd4bf)'>"
        f"<span><b>{n}</b><div class='t2 sm'>{e(d2)}</div></span></label>" for k, n, d2 in opts)
    who = (f"<p class='t3 sm' style='margin:8px 0 0'>마지막 변경 {e(str(r.get('updated_at', ''))[:16].replace('T', ' '))} UTC · {e(r.get('updated_by', ''))}</p>"
           if r.get("updated_at") else "")
    form = (f"<form method=post action='{e(ctx['base'])}/settings/respond' data-role=rsform>"
            f"<input type=hidden name=csrf value='{e(info.get('csrf') or '')}'>"
            "<div class='card pad' style='padding:18px'><div style='display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:10px'>"
            f"<b>확인하지 않은 경보 자동 격리</b><span class='badge {'n' if cur == 'off' else 'brand'}'>{e(ru.MODE_KO.get(cur, cur))}</span></div>"
            f"{radios}{who}<div style='margin-top:14px'><button class='btn pri' style='height:40px'>저장</button></div></div></form>")
    return how + form + rows + hist


def respond_banner(base: str, aid: str, resp: dict, can_act: bool, simple: bool) -> str:
    """경보 화면의 자동 격리 띠: 몇 시까지 확인하지 않으면 무엇을 격리하는지, 그리고 '확인했습니다' 버튼."""
    from . import respond_ui as ru
    st = (resp or {}).get("status")
    acts = (resp or {}).get("actions") or []
    if not st or (st == "nothing" and not resp.get("human_only")):
        return ""
    dry = resp.get("mode") == "dry-run"

    def items(done: bool = False) -> str:
        li = []
        for a in acts:
            out = a.get("outcome") or {}
            tail = "" if simple else f" <span class='mono t3'>{e(a.get('id'))}</span>"
            if done and out.get("result"):
                tail += f" <span class='t3 sm'>· {e({'done': '격리함', 'would-do': '했을 일(기록만)', 'error': '실패', 'gone': '이미 없음', 'reverted': '되돌림', 'skipped': '건너뜀'}.get(out['result'], out['result']))}</span>"
            if done and not simple and out.get("result") == "done" and a.get("undo_cli"):
                tail += f"<div class=code style='margin-top:6px'><pre>{e(a['undo_cli'])}</pre><button class=cp data-copy>{sv('copy', 's')}복사</button></div>"
            li.append(f"<li>{e(ru.OP_KO.get(a.get('op'), a.get('op') or ''))}{tail}</li>")
        return f"<ul class=bul style='margin:8px 0 0'>{''.join(li)}</ul>" if li else ""
    human = (f"<div class='t3 sm' style='margin-top:8px'>전부터 있던 자원이 바뀐 {len(resp['human_only'])}건은 자동으로 막지 않습니다. 사람이 판단하세요.</div>"
             if resp.get("human_only") else "")
    if st == "pending":
        test = " <b>시험 모드</b>라 실제로 막지 않고 기록만 합니다." if dry else ""
        btn = (f"<form method=post action='{e(base)}/alerts/{e(aid)}/ack' style='margin-top:12px'>"
               f"<button class='btn pri' data-role=rsack>{sv('check', 's')}확인했습니다 · 자동 격리 멈춤</button></form>" if can_act else
               "<div class='t3 sm' style='margin-top:8px'>처리 가능 역할부터 멈출 수 있습니다.</div>")
        return (f"<div class='callout warn' id=respond data-role=respond data-st=pending style='margin-top:12px;display:block'>"
                f"<b>{sv('clock', 's')} 자동 격리 대기 · {kst(resp.get('deadline'))}까지</b>"
                f"<div style='margin-top:6px'>그때까지 아무도 확인하지 않으면 이 공격 중 새로 만들어진 {len(acts)}개를 격리합니다.{test}</div>"
                f"{items()}{human}{btn}</div>")
    if st == "acknowledged":
        ack = resp.get("ack") or {}
        return (f"<div class='callout info' id=respond data-role=respond data-st=acknowledged style='margin-top:12px;display:block'>"
                f"<b>{sv('check', 's')} 사람이 확인해 자동 격리를 하지 않았습니다</b>"
                f"<div class='t2 sm' style='margin-top:6px'>{e(ack.get('by') or '누군가')} · {kst(ack.get('at'))} · 격리 후보 {len(acts)}개는 그대로 두었습니다.</div>{items()}{human}</div>")
    if st in ("dry-run", "executed"):
        head = "시험 모드: 실제로 막지 않고 ‘했을 일’만 기록했습니다" if st == "dry-run" else f"확인이 없어 {len(acts)}개를 자동 격리했습니다"
        tip = "" if st == "dry-run" or not simple else "<div class='t2 sm' style='margin-top:6px'>되돌리기 명령은 자세히 보기에 있습니다.</div>"
        return (f"<div class='callout {'info' if st == 'dry-run' else 'danger'}' id=respond data-role=respond data-st={st} style='margin-top:12px;display:block'>"
                f"<b>{sv('shield', 's')} {head}</b>{tip}{items(True)}{human}</div>")
    if st == "stopped":
        return (f"<div class='callout info' id=respond data-role=respond data-st=stopped style='margin-top:12px;display:block'>"
                f"<b>{sv('lock', 's')} 끄는 스위치가 켜져 있어 자동 격리를 하지 않았습니다</b>{items()}{human}</div>")
    return (f"<div class='callout info' id=respond data-role=respond data-st=nothing style='margin-top:12px;display:block'>"
            f"<b>자동으로 격리할 것은 없습니다</b>{human}</div>")


def _notify_form(ctx: dict, info: dict) -> str:
    """설정 > 알림: 디스코드·Gmail 켜기/끄기와 값 넣기, 시험 보내기. 로그인 웹서비스의 관리자만 바꿀 수 있다."""
    ui = info.get("ui") or {}
    d, m = ui.get("discord") or {}, ui.get("email") or {}
    if not info.get("can_edit"):
        on = [n for n, c in (("디스코드", d), ("Gmail", m)) if c.get("enabled")]
        return ("<div class='card divide' data-role=notifyui><div class=srow2><span class=tx><b>화면 알림 설정</b>"
                f"<small>{'켜짐: ' + ', '.join(on) if on else '꺼짐'} · 화면에서 바꾸려면 로그인 웹서비스(LOGSIGHT_DB)로 켜야 합니다</small></span></div></div>")
    base, hid = e(ctx["base"]), f"<input type=hidden name=csrf value='{e(info.get('csrf') or '')}'>"

    def sw(name: str, on: bool, label: str) -> str:
        return (f"<label class=swl style='display:flex;align-items:center;gap:10px;font-weight:700;cursor:pointer'>"
                f"<input type=checkbox name={name} id={name} value=1{' checked' if on else ''} style='width:22px;height:22px;accent-color:var(--brand,#2dd4bf)'>"
                f"{label}</label>")

    def badge(on: bool) -> str:
        return f"<span class='badge {'ok' if on else 'n'}'>{'켜짐' if on else '꺼짐'}</span>"

    def test(kind: str, ready: bool, label: str) -> str:
        if not ready:
            return ""
        return (f"<form method=post action='{base}/settings/notify/test' style='margin:0'>{hid}<input type=hidden name=channel value={kind}>"
                f"<button class=btn style='height:40px'>{label}</button></form>")

    dsaved = (f"저장된 주소 {e(d.get('hint', ''))} · 바꿀 때만 새로 넣으세요" if d.get("saved") else "https://discord.com/api/webhooks/…")
    pwsaved = "저장됨 · 바꿀 때만 새로 넣으세요" if m.get("pw_saved") else "영문 16자"
    who = (f"<p class='t3 sm' style='margin:8px 0 0'>마지막 변경 {e(ui.get('updated_at', '')[:16].replace('T', ' '))} UTC · {e(ui.get('updated_by', ''))}</p>"
           if ui.get("updated_at") else "")
    form = (
        f"<form method=post action='{base}/settings/notify' data-role=notifyform>{hid}"
        "<div class='card pad' style='padding:18px;margin-bottom:12px' data-role=discordcard>"
        f"<div style='display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap'>{sw('discord_on', bool(d.get('enabled')), '디스코드로 알림 보내기')}{badge(bool(d.get('enabled')))}</div>"
        "<div class=fld style='margin:12px 0 0'><label for=discord_url>웹훅 주소</label>"
        f"<input id=discord_url name=discord_url type=password autocomplete=off placeholder='{dsaved}' maxlength=200></div>"
        f"<div class=fld style='margin:10px 0 0'><label for=discord_min>보낼 경보</label>{_sev_select('discord_min', d.get('min_severity', 'low'))}</div>"
        "<p class='t3 sm' style='margin:8px 0 0'>디스코드 채널 설정 → 연동 → 웹후크 → 새 웹후크 → URL 복사. 카드와 보고서 파일이 함께 갑니다.</p></div>"
        "<div class='card pad' style='padding:18px' data-role=gmailcard>"
        f"<div style='display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap'>{sw('email_on', bool(m.get('enabled')), 'Gmail로 알림 보내기')}{badge(bool(m.get('enabled')))}</div>"
        "<div class=grid2 style='display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin-top:12px'>"
        f"<div class=fld style='margin:0'><label for=email_user>보내는 Gmail 주소</label><input id=email_user name=email_user type=email autocomplete=off value='{e(m.get('user', ''))}' maxlength=254></div>"
        f"<div class=fld style='margin:0'><label for=email_password>Gmail 앱 비밀번호</label><input id=email_password name=email_password type=password autocomplete=new-password placeholder='{pwsaved}' maxlength=40></div></div>"
        f"<div class=fld style='margin:10px 0 0'><label for=email_to>받는 사람(쉼표로 구분, 10명까지)</label><input id=email_to name=email_to autocomplete=off value='{e(', '.join(m.get('to') or []))}' maxlength=600></div>"
        f"<div class=fld style='margin:10px 0 0'><label for=email_min>보낼 경보</label>{_sev_select('email_min', m.get('min_severity', 'low'))}</div>"
        "<p class='t3 sm' style='margin:8px 0 0'>앱 비밀번호는 2단계 인증을 켠 구글 계정의 ‘앱 비밀번호’ 화면(myaccount.google.com/apppasswords)에서 만든 16자입니다. "
        "평소 로그인 비밀번호는 쓰지 않습니다. smtp.gmail.com(587, TLS)으로 보냅니다.</p></div>"
        f"<button class='btn pri' style='margin-top:12px'>{sv('check', 's')}알림 설정 저장</button>{who}</form>"
    )
    tests = (test("discord", bool(d.get("saved")), "디스코드 시험 보내기")
             + test("email", bool(m.get("user") and m.get("pw_saved") and m.get("to")), "Gmail 시험 보내기"))
    if tests:
        tests = ("<div class=hd><h2>연결 시험</h2></div><div style='display:flex;gap:8px;flex-wrap:wrap' data-role=notifytest>" + tests
                 + "</div><p class='t3 sm' style='margin:8px 0 0'>저장된 값으로 ‘실제 경보 아님’ 시험 메시지를 하나 보냅니다. 꺼 둔 채널도 시험할 수 있습니다.</p>")
    note = (f"<div class=secnote>{sv('lock')}<span>웹훅 주소와 앱 비밀번호는 이 조직의 경보 폴더 안 설정 파일에만 저장되고(이 컴퓨터 사용자만 읽기), "
            "화면에는 끝 4자리만 보입니다. 바꾸거나 시험한 기록은 감사 기록에 남습니다. 알림을 꺼도 경보와 보고서는 대시보드에 그대로 쌓입니다.</span></div>")
    return form + tests + note


def settings(ctx: dict, info: dict) -> str:
    """info: members[(name,email,role)], channels[dict], accounts[str], folder(str), n_alerts(int), notify_path(str|None), legacy(bool)"""
    mem = info["members"]
    members = "".join(
        f"<div class=srow2><span class=av style='width:40px;height:40px'>{e(n[:1])}</span><span class=tx><b>{e(n)}</b>"
        + (f"<small>{e(em)}</small>" if em else "") + f"<small>처음 보기: {VIEWS.get(vw, vw)}</small></span>"
        f"<span class='badge {'brand' if r == 'admin' else 'n'}'>{e(ROLES.get(r, r))}</span></div>"
        for n, em, r, vw in mem) or "<div class=srow2><span class=tx>구성원이 없습니다.</span></div>"
    CH = {"email": ("mail", "이메일"), "slack": ("msg", "슬랙"), "discord": ("msg", "디스코드"), "webhook": ("plug", "웹훅"),
          "kakao_alimtalk": ("msg", "카카오 알림톡")}
    SEVK = {"low": "모든 경보", "medium": "중간 이상", "high": "높음만"}
    chans = "".join(
        f"<div class=srow2><span class='ico {'brand' if c.get('enabled', True) else 'n'}'>{sv(CH.get(c.get('type'), ('msg', ''))[0])}</span>"
        f"<span class=tx><b>{e(CH.get(c.get('type'), ('', c.get('type')))[1])}"
        + (f" {len(c.get('to') or [])}명" if c.get("type") == "email" else "") + "</b>"
        f"<small>{SEVK.get(c.get('min_severity', 'low'), '모든 경보')}</small></span>"
        f"<span class='badge {'ok' if c.get('enabled', True) else 'n'}'>{'켜짐' if c.get('enabled', True) else '꺼짐'}</span></div>"
        for c in info["channels"]) or "<div class=srow2><span class=tx><b>알림 설정이 없습니다</b><small>경보가 와도 대시보드에만 쌓입니다</small></span></div>"
    accts = "".join(f"<div class=srow2><span class='ico ok'>{sv('cloud')}</span><span class=tx><b class=mono>{e(a)}</b>"
                    "<small>이 계정의 경보는 이 조직에만 들어옵니다</small></span><span class='badge ok'>연결됨</span></div>"
                    for a in info["accounts"])
    if not accts:
        accts = ("<div class=srow2><span class=tx><b>연결된 AWS 계정이 없습니다</b><small>"
                 + ("조직이 하나뿐이라 받은 경보를 모두 이 조직에 넣습니다" if info.get("legacy") else
                    "계정 번호를 넣기 전에는 이 조직에 경보가 들어오지 않습니다") + "</small></span></div>")
    how = ("서버 설정 파일(orgs.json)" if not info.get("legacy") else "서버 환경변수와 알림 설정 파일")
    keynote = (f"<div class=secnote>{sv('key')}<span>구성원마다 접속 키가 다릅니다. 새 키는 <code>python -m logsight member-key</code>로 만들고, "
               "서버에는 키의 해시만 저장합니다.</span></div>")
    if info.get("service"):
        how = "알림·AWS 연결은 서버 설정 파일"
        keynote = (f"<div class=secnote>{sv('users')}<span>구성원 추가·역할 변경·퇴사 처리(계정 끄기)는 "
                   f"<a href='{e(ctx['base'])}/members'><b>구성원</b></a> 화면에서 합니다. 비밀번호는 해시로만 저장합니다.</span></div>")
    tab = info.get("tab") or "s1"
    flash = (f"<div class='callout danger' role=alert data-role=err style='margin-bottom:14px'>{sv('alert', 's')}<span>{e(info['err'])}</span></div>" if info.get("err") else
             f"<div class='callout info' role=status data-role=msg style='margin-bottom:14px'>{sv('check', 's')}<span>{e(info['msg'])}</span></div>" if info.get("msg") else "")
    sub = ("AWS 연결과 그 밖의 알림(슬랙·웹훅)은 서버 설정 파일에서 바꾸고 여기서는 확인합니다. 디스코드·Gmail 알림은 ‘알림’ 탭에서, 회사의 Claude 키는 ‘AI 연결’ 탭에서, 확인하지 않은 경보의 자동 격리는 ‘자동 격리’ 탭에서 켜고 끕니다." if info.get("can_edit")
           else f"지금은 {how}에서 바꾸고, 여기서는 확인만 합니다.")
    body = (f"<h1>조직 설정</h1><p class=sub>{sub}</p>{flash}"
            "<nav class=stabs data-role=stabs role=tablist>"
            + "".join(f"<button{' class=on' if tab == k else ''} data-s={k} role=tab>{n}</button>" for k, n in (("s1", "구성원"), ("s2", "알림"), ("s5", "AI 연결"), ("s6", "자동 격리")))
            + "<button data-s=s3 role=tab>AWS 연결</button><button data-s=s4 role=tab>데이터</button></nav>"
            f"<section class='spane{' on' if tab == 's1' else ''}' id=s1><div class=hd style='margin-top:0'><h2>구성원 {len(mem)}명</h2></div>"
            f"<div class='card divide' data-role=members>{members}</div>"
            "<p class='t3 sm' style='margin-top:12px'>관리자: 설정 보기 · 처리 가능: 경보 끝내기와 완료 표시 · 보기 전용: 읽기만. "
            "‘처음 보기’는 쉽게(결론과 할 일만) 또는 자세히(명령·원본 로그까지)이며, 각자 화면 위 스위치로 바꿀 수 있습니다.</p>"
            f"{keynote}</section>"
            f"<section class='spane{' on' if tab == 's2' else ''}' id=s2>{_notify_form(ctx, info)}<div class=hd><h2>서버 설정 파일의 알림</h2></div>"
            f"<div class='card divide' data-role=notify>{chans}</div>"
            f"<div class=secnote>{sv('lock')}<span>서버 설정 파일(notify.json)의 웹훅 주소와 비밀번호는 환경변수 이름으로만 적고, 화면에는 보이지 않습니다. "
            "위에서 켠 디스코드·Gmail은 이것과 별개로 함께 보냅니다.</span></div></section>"
            f"<section class='spane{' on' if tab == 's5' else ''}' id=s5>{_ai_form(ctx, info)}</section>"
            f"<section class='spane{' on' if tab == 's6' else ''}' id=s6>{_respond_form(ctx, info)}</section>"
            f"<section class=spane id=s3><div class='card divide' data-role=aws>{accts}</div>"
            f"<div class=secnote>{sv('shield')}<span><b>AWS 계정 하나는 조직 하나에만 연결됩니다.</b> 경보에 적힌 계정 번호로 조직을 찾아 "
            "그 조직에만 넣습니다. 어느 조직에도 없는 계정의 경보는 따로 모아 두고 아무 조직에도 보이지 않습니다.</span></div></section>"
            f"<section class=spane id=s4><div class='card divide' data-role=data>"
            f"<div class=srow2><span class=tx><b>저장된 경보</b><small>보고서와 처리 기록 포함</small></span><b class=num>{info['n_alerts']}건</b></div>"
            f"<div class=srow2><span class=tx><b>AI 판정·설명</b><small>‘AI 연결’ 탭에서 이 조직의 Claude 키를 켰거나, 서버에 공용 키가 있을 때 씁니다</small></span>"
            f"<span class='badge {'brand' if info.get('ai_key') or (info.get('ai_ui') or {}).get('enabled') else 'n'}'>"
            f"{'켜짐(이 조직 키)' if (info.get('ai_ui') or {}).get('enabled') else '쓸 수 있음' if info.get('ai_key') else '꺼짐'}</span></div></div>"
            f"<div class=secnote data-role=iso>{sv('db')}<span><b>이 조직의 데이터 위치</b><br>경보·보고서·처리 기록 <code>{e(info['folder'])}</code>"
            " · 다른 조직의 폴더와 섞이지 않습니다</span></div></section>")
    return page("조직 설정", shell(ctx, "set", crumb(ctx, ("설정", None)), body))
