"""본선 시연 전용 실행판: 노트북 한 대로 '정상 → 공격 → 위험'을 몇 초 안에 보여 준다.

    python scripts/stage_demo.py                       # 인터넷·AWS 없이(가짜 AWS), 디스코드는 이 PC가 받음
    DEMO_DISCORD_WEBHOOK=https://discord.com/api/webhooks/... python scripts/stage_demo.py   # 휴대폰 디스코드로 실제 알림

하는 일
1. 새 폴더(stage_demo/)에 조직 '바이트마트' 하나, 계정 3개(censerd001 관리자·censerd002 보기 전용·censerd003 처리 가능, 비밀번호는 실행 때
   무작위로 화면에만), 어제 끝낸 경보 2개를 만든다. 그래서 현황판은 '정상'에서 시작한다.
2. 웹서비스를 띄운다(LOGSIGHT_BOARD_POLL_S=3: 현황판·관제 화면이 3초마다 새 경보를 확인).
3. 가짜 AWS(moto) 안에 대기열과 로그 보관 버킷을 만들고, 공격 앞 단계(정찰·키 만들기) CloudTrail 로그를 12분 전 것으로 미리 넣는다.
   실제 AWS에서는 이 앞 단계를 발표 10~15분 전에 해 두면 S3 전달 지연(약 5분)이 문제 되지 않는다.
4. 경보 받기(watch)를 묶음 없이(--group-seconds 0), AI 끔으로 돌린다(AI는 2분 가까이 걸려 무대에서는 미리 돌린 결과를 쓴다).
5. 엔터를 누를 때마다 다음 장면:
   ① 공격 마지막 단계: 탈취한 키로 보안그룹 22번을 전 세계에 연다(EventBridge가 대기열로 보내는 모양 그대로)
   ② GuardDuty: 서버 역할 키가 AWS 밖에서 쓰임(높음)
   ③ 쇼핑몰 공격: GuardDuty 경보를 받아 웹서버·SSH·CloudTrail 로그를 함께(종합) 분석
   마지막: 서버를 끈다
   장면마다 '공격 → 보고서 → 알림'에 걸린 시간을 찍는다.

실제 AWS·디스코드에는 DEMO_DISCORD_WEBHOOK을 줄 때만 디스코드로 보낸다. AWS에는 아무것도 보내지 않는다.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

ACCT, REGION = "111122223333", "ap-northeast-2"
ATTACKER = "203.0.113.66"
# 화면 아래 '데이터 출처' 한 줄(합성 데이터로 오해받지 않게, 무엇이 실제고 무엇이 예시인지 그대로 밝힌다)
DATA_NOTE = ("시연용 재현 데이터입니다. 웹 로그는 실습 쇼핑몰(nginx·PHP)에 실제 요청을 보내 남은 접속 로그를 지금 시각으로 옮긴 것입니다. "
             "공격 주소는 실제 남의 주소를 쓰지 않도록 문서용 예약 대역(RFC 5737: 192.0.2.0/24·198.51.100.0/24·203.0.113.0/24)을, "
             "AWS 계정 번호는 AWS 문서 예시 번호(111122223333)를 썼고, AWS 쪽 경보·대기열·로그 보관은 가짜 AWS(moto)입니다. "
             "탐지·판정 코드는 실제 운영과 같습니다.")
PEOPLE = [("censerd001@hanbit.example", "censerd001", "simple", "admin"), ("censerd002@hanbit.example", "censerd002", "simple", "viewer"),
          ("censerd003@hanbit.example", "censerd003", "simple", "triage")]


def iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def ct(name: str, t: datetime, req: dict, resp: dict | None = None) -> dict:
    src = "ec2.amazonaws.com" if name in ("AuthorizeSecurityGroupIngress", "DescribeInstances", "DescribeSecurityGroups") \
        else "sts.amazonaws.com" if name == "GetCallerIdentity" else "iam.amazonaws.com"
    return {"eventVersion": "1.08", "eventTime": iso(t), "eventSource": src, "eventName": name, "awsRegion": REGION,
            "sourceIPAddress": ATTACKER, "userAgent": "aws-cli/2.15",
            "userIdentity": {"type": "IAMUser", "arn": f"arn:aws:iam::{ACCT}:user/app", "accountId": ACCT, "userName": "app",
                             "accessKeyId": "AKIABASEKEY", "sessionContext": {"attributes": {"mfaAuthenticated": "false"}}},
            "requestParameters": req, "responseElements": resp, "eventID": f"stage-{name}-{t:%H%M%S}", "recipientAccountId": ACCT}


_MON = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
_AP = re.compile(r"\[(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\]")
_SL = re.compile(r"^(\w{3})\s+(\d+)\s+(\d{2}):(\d{2}):(\d{2})")


def _write_web_logs(weblogs: Path, now: datetime | None = None) -> None:
    """실제 쇼핑몰 공격 로그(samples/web)를 '지금'(또는 now) 시각으로 당겨 weblogs 폴더에 넣는다."""
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    src = ROOT / "samples/web/logs"
    acc = (src / "shopmall_access.log").read_text(encoding="utf-8").splitlines()

    def ap_dt(line: str):
        m = _AP.search(line)
        if not m:
            return None
        d, mon, y, H, M, S, _tz = m.groups()
        return datetime(int(y), _MON[mon], int(d), int(H), int(M), int(S), tzinfo=timezone.utc)

    maxt = max(t for t in (ap_dt(x) for x in acc) if t)
    delta = (now - timedelta(seconds=60)) - maxt
    weblogs.mkdir(parents=True, exist_ok=True)
    (weblogs / "shopmall_access.log").write_text(
        "\n".join(_AP.sub("[" + (ap_dt(x) + delta).strftime("%d/%b/%Y:%H:%M:%S") + " +0000]", x) if ap_dt(x) else x
                  for x in acc) + "\n", encoding="utf-8")
    auth = (src / "shopmall_auth.log").read_text(encoding="utf-8").splitlines()

    def shift_syslog(line: str) -> str:
        m = _SL.match(line)
        if not m:
            return line
        mon, d, H, M, S = m.groups()
        dt = datetime(now.year, _MON[mon], int(d), int(H), int(M), int(S), tzinfo=timezone.utc) + delta
        return dt.strftime("%b %d %H:%M:%S") + line[m.end():]

    (weblogs / "shopmall_auth.log").write_text(
        "\n".join(shift_syslog(x) for x in auth) + "\n", encoding="utf-8")


def prepare(out: Path, port: int, webhook: str | None, hook_port: int, empty: bool = False) -> dict[str, str]:
    """조직·계정·지난 경보. 반환: 이메일 → 비밀번호."""
    from logsight import accounts, tenants
    from logsight import alert as al
    from logsight import dashboard as db
    orgs = out / "orgs.json"
    notify = out / "notify.json"
    os.environ["STAGE_DISCORD"] = webhook or f"http://127.0.0.1:{hook_port}/discord"
    notify.write_text(json.dumps({"dashboard_url": f"http://127.0.0.1:{port}",
                                  "channels": [{"type": "discord", "url_env": "STAGE_DISCORD"}]}), encoding="utf-8")
    orgs.write_text(json.dumps({"orgs": [{"id": "hanbit-shop", "name": "바이트마트", "aws_accounts": [ACCT],
                                          "notify": str(notify)}], "members": []}, ensure_ascii=False), encoding="utf-8")
    # 어제 받아 끝낸 경보 2개(현황판 달력·추세가 비어 보이지 않게, 위험도는 '정상')
    gd = json.loads((ROOT / "samples/alerts/guardduty_event.json").read_text(encoding="utf-8"))
    now = datetime.now(timezone.utc).replace(microsecond=0)
    for i, (hours, verdict) in enumerate(() if empty else ((20, "resolved"), (27, "ours"))):  # --empty: 경보 0개에서 시작
        t = now - timedelta(hours=hours)
        e = json.loads(json.dumps(gd))
        e["detail"].update(id=f"stage-old-{i}", type="Recon:EC2/PortProbeUnprotectedPort", severity=5,
                           title="보호되지 않은 포트를 누가 두드림", createdAt=iso(t), updatedAt=iso(t))
        e["detail"].setdefault("service", {}).update(eventFirstSeen=iso(t), eventLastSeen=iso(t))
        r = al.handle(al.parse_event(e), al.Options(out=str(out / "alerts"), use_ai=False, orgs=str(orgs)), now=lambda t=t: t)
        db.save_triage(Path(r["out"]), verdict, now=t + timedelta(minutes=20), by="censerd001")
    acc = accounts.Accounts(out / "accounts.db", tenants.load(orgs).orgs)
    pws = {}
    for email, name, view, role in PEOPLE:
        pw = "stage-" + secrets.token_urlsafe(9)
        u, _ = acc.create(email, name, pw, view=view, must_change=False, actor="stage_demo")
        acc.set_role(u.id, "hanbit-shop", role)
        pws[email] = pw
    acc.close()
    return pws


CONTROL_HTML = """<!doctype html><html lang=ko><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>LogFinder 시연 조종판</title>
<style>
:root{--bg:#0A1320;--pn:#15202F;--ln:#263750;--cy:#38BDF8;--red:#FF5A4E;--green:#34D399;--amber:#FBBF24;--tx:#E7ECF2;--t2:#9FB0C3}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--tx);font-family:'Malgun Gothic','Apple SD Gothic Neo',sans-serif;padding:32px;max-width:720px;margin:0 auto}
h1{font-size:26px;margin-bottom:4px}.sub{color:var(--t2);font-size:15px;margin-bottom:22px}
.step{font-size:13px;color:var(--cy);letter-spacing:.06em;margin:18px 0 8px}
button{width:100%;border:0;border-radius:14px;padding:22px;font-size:21px;font-weight:700;color:#06121f;cursor:pointer;margin-bottom:12px;font-family:inherit}
button:active{transform:translateY(1px)}button:disabled{opacity:.5;cursor:wait}
.b1{background:var(--red);color:#fff}.b2{background:var(--amber)}.reset{background:var(--pn);color:var(--tx);border:1px solid var(--ln);font-size:17px;padding:16px}
.dash{display:block;background:var(--cy);color:#06121f;text-align:center;text-decoration:none;border-radius:14px;padding:16px;font-weight:700;margin-bottom:20px}
.log{background:var(--pn);border:1px solid var(--ln);border-radius:12px;padding:16px;margin-top:18px;font-size:15px;line-height:1.7;min-height:90px;white-space:pre-wrap}
.ok{color:var(--green)}.warn{color:var(--amber)}.hint{color:var(--t2);font-size:13px;margin-top:4px}
</style></head><body>
<h1>LogFinder 시연 조종판</h1>
<div class=sub>버튼을 누르면 가짜 AWS에 공격이 들어가고, 옆 화면 대시보드가 바뀝니다.</div>
<a class=dash href="__DASH__/login?next=/o/hanbit-shop" target=_blank>대시보드 열기 (censerd001 / __PW__)</a>
<a class=dash href="/shop" target=_blank style="background:#EA580C;color:#fff">시연용 쇼핑몰 열기 (검색창에 공격 문자열을 넣으면 ③과 같은 공격)</a>
__DISCORD__<div class=step>① 공격 — 무대에서 누르세요</div>
<button class=b1 onclick="go('sg',this)">① 탈취한 키로 보안그룹 22번 전 세계 개방</button>
<button class=b2 onclick="go('gd',this)">② GuardDuty 경보 — 탈취 키가 AWS 밖에서 사용</button>
<button class=b1 onclick="go('web',this)">③ 쇼핑몰 공격 — GuardDuty 경보를 받아 웹·서버·AWS 로그 종합 분석</button>
<div class=step>초기화 — 리허설·다음 시연 전</div>
<button class=reset onclick="go('reset',this)">현황판을 ‘정상’으로 되돌리기</button>
<div class=hint>대시보드는 __POLL__초마다 새 경보를 확인합니다. 공격 뒤 ‘새 소식’ 띠가 뜨면 새로 고침하세요.</div>
<div class=log id=log>준비됐습니다. ① 버튼을 누르면 시작합니다.</div>
<div class=hint id=ai></div>
<script>
const log=document.getElementById('log'),aiEl=document.getElementById('ai');
async function ai(){try{const j=(await (await fetch('/status')).json()).ai;
 aiEl.textContent=j.state==='off'?'2차 AI 판정: 꺼짐(API 키 없음) — 1차 규칙 판정만 보입니다':
 j.state==='warming'?'AI 준비 중 '+j.done+'/'+j.total+' — 끝나면 2차 AI 판정이 버튼 뒤 바로 뜹니다':
 j.state==='ready'?'AI 준비 끝 — ③·①·② 모두 2차 AI 판정이 바로 뜹니다':'AI 준비 일부 실패('+j.error+') — 실패한 공격은 2~3분 걸립니다';
 if(j.state==='warming')setTimeout(ai,5000);}catch(e){}}
ai();
async function go(a,btn){
 const all=[...document.querySelectorAll('button')];all.forEach(b=>b.disabled=true);
 const t0=performance.now();
 log.innerHTML=(a==='reset'?'초기화 중…':'공격 전송 중…');
 try{
  const r=await fetch('/'+a,{method:'POST'});const j=await r.json();
  if(a==='reset'){log.innerHTML='<span class=ok>✔ 초기화 완료</span> — 공격 경보 '+j.removed+'개 삭제. 대시보드를 새로 고치면 ‘정상’입니다.';}
  else if(j.ok){log.innerHTML='<span class=ok>✔ '+j.title+'</span>\\n보고서 생성 '+j.report_s+'초'+(j.discord_s?' · 디스코드 '+j.discord_s+'초':'')+'\\n→ '+j.poll_s+'초 안에 대시보드가 ‘위험’으로 바뀝니다. 새 소식 띠가 뜨면 새로 고침하세요.';}
  else{log.innerHTML='<span class=warn>⚠ 실패</span> '+(j.error||'');}
 }catch(e){log.innerHTML='<span class=warn>⚠ 통신 오류</span> '+e;}
 all.forEach(b=>b.disabled=false);
}
</script></body></html>"""


SHOP_ITEMS = [("무선 키보드", "49,000원", "#DBEAFE"), ("27인치 모니터", "289,000원", "#FCE7F3"), ("노트북 거치대", "32,000원", "#DCFCE7"),
              ("USB-C 허브", "45,000원", "#FEF3C7"), ("게이밍 마우스", "59,000원", "#EDE9FE"), ("웹캠 FHD", "68,000원", "#FFE4E6")]
_ATTACK = re.compile(r"""['"<>]|--|\.\./|\bunion\b|\bselect\b|\bor\s+1\s*=\s*1""", re.I)
SHOP_CSS = """*{box-sizing:border-box;margin:0;padding:0}body{background:#F8FAFC;color:#0F172A;font-family:'Malgun Gothic','Apple SD Gothic Neo','Noto Sans KR',sans-serif}
header{background:#fff;border-bottom:1px solid #E2E8F0;padding:16px 32px;display:flex;gap:24px;align-items:center}
.logo{font-size:22px;font-weight:800;color:#EA580C;text-decoration:none}form.s{flex:1;display:flex;gap:8px}
input{flex:1;font:inherit;font-size:17px;padding:12px 14px;border:2px solid #CBD5E1;border-radius:10px}input:focus{outline:0;border-color:#EA580C}
button{font:inherit;font-size:16px;font-weight:700;background:#EA580C;color:#fff;border:0;border-radius:10px;padding:12px 22px;cursor:pointer}
main{max-width:1080px;margin:0 auto;padding:28px 32px}h2{font-size:19px;margin-bottom:16px}
.g{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}.c{background:#fff;border:1px solid #E2E8F0;border-radius:12px;overflow:hidden}
.c i{display:block;height:110px}.c b{display:block;padding:12px 14px 2px}.c span{display:block;padding:0 14px 14px;color:#475569}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #FCA5A5}th,td{padding:10px 14px;text-align:left;border-bottom:1px solid #FEE2E2;font-size:15px}
th{background:#FEF2F2;color:#B91C1C}td{font-family:Consolas,monospace}.leak{color:#B91C1C;font-weight:700;margin-bottom:10px}
footer{max-width:1080px;margin:0 auto;padding:8px 32px 32px;color:#64748B;font-size:13px;line-height:1.6}"""


_SHOP_REAL_CSS = ROOT / "lab/ctf/site/static/style.css"  # 공방전 실제 쇼핑몰(바이트마트)과 같은 모양
_LOGO = ("<svg viewBox='0 0 34 34' width='34' height='34'><rect width='34' height='34' rx='8' fill='#4338CA'/>"
         "<text x='17' y='25' text-anchor='middle' font-size='22' font-weight='800' fill='#fff' font-family='Arial'>B</text></svg>")
_CATS = ["노트북", "모니터", "키보드", "마우스", "헤드셋", "웹캠", "저장장치", "케이블·허브"]
_EXTRA_CSS = """.res{margin:26px 0 40px}.res h2{font-size:20px;margin-bottom:14px}.pgrid{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}
.pc{background:#fff;border:1px solid #E5E7EB;border-radius:12px;overflow:hidden}.pc i{display:block;height:120px}.pc b{display:block;padding:12px 14px 2px}
.pc span{display:block;padding:0 14px 14px;color:#4338CA;font-weight:700}
.leak{color:#B91C1C;font-weight:700;margin-bottom:10px}table.lk{width:100%;border-collapse:collapse;background:#fff;border:1px solid #FCA5A5}
table.lk th,table.lk td{padding:10px 14px;text-align:left;border-bottom:1px solid #FEE2E2;font-size:15px}table.lk th{background:#FEF2F2;color:#B91C1C}
table.lk td{font-family:Consolas,monospace}"""


def shop_page(q: str, attacked: bool) -> str:
    """시연용 쇼핑몰 한 장(바이트마트 모양). 검색어가 공격 문자열이면 '고객 정보가 새어 나온' 결과를 그린다(무대 소품, 실제 DB 없음)."""
    import html as _h
    css = _SHOP_REAL_CSS.read_text(encoding="utf-8") if _SHOP_REAL_CSS.exists() else SHOP_CSS
    if attacked:
        rows = "".join(f"<tr><td>{u}</td><td>{e}</td><td>{h}</td></tr>" for u, e, h in (
            ("admin", "admin@bytemart.example", "5f4dcc3b5aa765d61d8327deb882cf99"), ("kim.minji", "minji@bytemart.example", "e10adc3949ba59abbe56e057f20f883e"),
            ("lee.junho", "junho@bytemart.example", "25d55ad283aa400af464c76d713c07ad"), ("park.sora", "sora@bytemart.example", "d8578edf8458ce06fbc5bb76a58c5ca4")))
        body = ("<section class=res><h2>검색 결과</h2><div class=leak>상품이 아니라 고객 계정 표가 그대로 나왔습니다(SQL 인젝션 성공).</div>"
                f"<table class=lk><tr><th>아이디</th><th>이메일</th><th>비밀번호 해시</th></tr>{rows}</table></section>")
    elif q:
        items = [x for x in SHOP_ITEMS if q in x[0]]
        body = "<section class=res><h2>검색 결과</h2><div class=pgrid>" + "".join(
            f"<div class=pc><i style='background:{c}'></i><b>{n}</b><span>{pr}</span></div>" for n, pr, c in items) + "</div>" + (
            "" if items else "<p>찾는 상품이 없습니다.</p>") + "</section>"
    else:
        body = ("<section class=hero><div class=slides><div class='slide s1 on'><div><span class=eyebrow>BLACK WEEK · ~11.30</span>"
                "<h1>연말 최대 할인<br><b>노트북 최대 32%</b></h1><p>카드사 즉시할인 + 무이자 할부 최대 12개월</p>"
                "<a class='btn white' href=/shop>기획전 보러가기</a></div></div><div class=dots><i class=on></i><i></i><i></i></div></div>"
                "<div class=side-banners><a href=/shop class='sb sb1'><b>첫 구매 3,000원</b><span>신규 회원 전용 쿠폰</span></a>"
                "<a href=/shop class='sb sb2'><b>오늘출발</b><span>오후 2시 전 주문 시 당일 발송</span></a></div></section>"
                "<section class=benefits><div><b>무료배송</b><span>3만원 이상 구매 시</span></div><div><b>오늘출발</b><span>평일 오후 2시 마감</span></div>"
                "<div><b>정품 보증</b><span>공식 수입·제조사 A/S</span></div><div><b>안심 반품</b><span>수령 후 7일 이내</span></div></section>"
                "<section class=res><h2>오늘의 특가</h2><div class=pgrid>" + "".join(
                    f"<div class=pc><i style='background:{c}'></i><b>{n}</b><span>{pr}</span></div>" for n, pr, c in SHOP_ITEMS) + "</div></section>")
    return ("<!doctype html><html lang=ko><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>바이트마트</title><style>{css}{_EXTRA_CSS}</style></head><body>"
            "<div class=ctfbar>LogSight 보안 교육용 CTF 대회 환경입니다 · 실제 쇼핑몰이 아니며 판매·결제·배송이 이루어지지 않습니다</div>"
            "<div class=topbar><div class=wrap><span>CTF 실습용 가상 쇼핑몰</span><span class=tlinks><a href=/shop>로그인</a> · <a href=/shop>회원가입</a> · <a href=/shop>고객센터</a></span></div></div>"
            f"<header class=site><div class='wrap hrow'><a class=logo href=/shop>{_LOGO}<span>바이트마트</span><small class=ctftag>CTF</small></a>"
            f"<form class=search action=/shop method=get role=search><input name=q value=\"{_h.escape(q, quote=True)}\" placeholder='찾으시는 상품을 검색해 보세요' autocomplete=off autofocus>"
            "<button aria-label=검색><svg viewBox='0 0 24 24' width=20 height=20><circle cx=11 cy=11 r=7 fill=none stroke=currentColor stroke-width=2.4 /><path d='M20 20l-4-4' stroke=currentColor stroke-width=2.4 stroke-linecap=round /></svg></button></form></div>"
            "<nav class=gnb><div class=wrap><a href=/shop>☰ 전체 카테고리</a>" + "".join(f"<a href=/shop>{c}</a>" for c in _CATS)
            + "<a href=/shop class=hot>특가</a></div></nav></header>"
            f"<main class=wrap>{body}</main>"
            "<footer class=site><div class=wrap><p class=biz>시연용 화면입니다(실제 고객 정보 없음). 검색창에 공격 문자열을 넣으면, 공방전 실습 쇼핑몰 바이트마트에 "
            "실제로 같은 공격을 해서 남은 접속 로그가 LogFinder 분석에 들어갑니다.</p></div></footer></body></html>")


def discord_page(msgs: list) -> str:
    """디스코드로 가는 본문을 이 PC가 대신 받아 그대로 그린다(DEMO_DISCORD_WEBHOOK이 없을 때, 인터넷 없이 리허설용)."""
    import html as _h
    cards = ""
    for p, att in msgs[-3:][::-1]:
        for e in p.get("embeds", []):
            url = e.get("url") or ""
            cards += (f"<div class=msg><div class=av>LF</div><div><div class=nm>{_h.escape(p.get('username') or 'LogFinder')} <span class=bot>앱</span></div>"
                      f"<div class=emb style='border-left-color:#{int(e.get('color') or 0):06x}'><div class=et>{_h.escape(e.get('title') or '')}</div>"
                      f"<div class=ed>{_h.escape(e.get('description') or '').replace(chr(10), '<br>')}</div>"
                      + (f"<a class=lk href=\"{_h.escape(url, quote=True)}\">대시보드에서 열기</a>" if url.startswith("http://127.0.0.1") else "") + "</div>"
                      + (f"<div class=att>첨부: {_h.escape(att)} (상세 보고서)</div>" if att else "") + "</div></div>")
    return ("<!doctype html><html lang=ko><head><meta charset=utf-8><title>디스코드 알림(이 PC가 받음)</title><style>"
            "body{background:#313338;color:#dbdee1;font-family:'Malgun Gothic','Noto Sans KR',sans-serif;margin:0}"
            ".top{background:#2b2d31;padding:14px 24px;font-weight:700;border-bottom:1px solid #1f2023}.top small{color:#949ba4;font-weight:400;margin-left:12px}"
            ".wrap{padding:24px 32px;max-width:1000px}.msg{display:flex;gap:16px;margin-bottom:22px}"
            ".av{width:44px;height:44px;border-radius:50%;background:#5865f2;display:flex;align-items:center;justify-content:center;font-weight:700;color:#fff;flex:none}"
            ".nm{font-weight:700;color:#fff;margin-bottom:6px}.bot{background:#5865f2;color:#fff;font-size:11px;padding:1px 5px;border-radius:3px}"
            ".emb{background:#2b2d31;border-left:4px solid;border-radius:4px;padding:12px 16px}.et{font-weight:700;color:#fff;margin-bottom:8px}"
            ".ed{font-size:14px;line-height:1.6}.lk{display:inline-block;color:#00a8fc;margin-top:10px;font-size:15px}"
            ".att{margin-top:8px;background:#2b2d31;border:1px solid #1f2023;padding:10px 14px;border-radius:6px;display:inline-block}</style></head><body>"
            f"<div class=top># 보안-알림 <small>디스코드로 가는 알림을 이 PC가 대신 받아 그대로 보여 줍니다 · 받은 알림 <span id=n>{len(msgs)}</span>개</small></div>"
            f"<div class=wrap>{cards or '아직 받은 알림이 없습니다.'}</div>"
            f"<script>setInterval(async()=>{{try{{const n=await (await fetch('/discord/n')).text();if(n!=='{len(msgs)}')location.reload()}}catch(e){{}}}},1000)</script></body></html>")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default="stage_demo", help="시연 폴더(실행할 때마다 지우고 새로 만듦)")
    ap.add_argument("--port", type=int, default=8000, help="대시보드(웹서비스) 포트")
    ap.add_argument("--control-port", type=int, default=8010, help="시연 조종판 포트")
    ap.add_argument("--poll", type=int, default=3, help="현황판이 새 경보를 확인하는 간격(초)")
    ap.add_argument("--no-browser", action="store_true", help="브라우저를 자동으로 열지 않음(시험용)")
    ap.add_argument("--cli", action="store_true", help="조종판 대신 터미널 엔터로 진행")
    ap.add_argument("--empty", action="store_true", help="어제 끝낸 경보 없이, 경보 0개인 빈 현황판에서 시작")
    ap.add_argument("--no-ai-ready", action="store_true", help="키가 있어도 시작할 때 AI를 미리 돌려 두지 않음")
    a = ap.parse_args(argv)
    for k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        os.environ.pop(k, None)
    os.environ.update(AWS_ACCESS_KEY_ID="stage", AWS_SECRET_ACCESS_KEY="stage", AWS_DEFAULT_REGION=REGION,
                      NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")
    out = Path(a.out).resolve()
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    t_start = time.time()

    got: list[float] = []
    msgs: list = []  # 이 PC가 대신 받은 디스코드 알림 본문(조종판 /discord 가 그린다)

    class Hook(BaseHTTPRequestHandler):  # 디스코드 대신 이 PC가 받는다(DEMO_DISCORD_WEBHOOK이 없을 때)
        def do_POST(self):
            b = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                if "multipart" in (self.headers.get("Content-Type") or ""):
                    m = re.search(rb'name="payload_json"[^\r]*(?:\r\n[^\r]+)*\r\n\r\n(.*?)\r\n--', b, re.S)
                    f = re.search(rb'filename="([^"]+)"', b)
                    msgs.append((json.loads(m.group(1)), f.group(1).decode("utf-8", "replace") if f else None))
                else:
                    msgs.append((json.loads(b), None))
            except Exception:  # noqa: BLE001 — 본문을 못 읽어도 시간 측정은 그대로
                pass
            got.append(time.time())
            self.send_response(204)
            self.end_headers()

        def log_message(self, *x):
            pass

    hook = HTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=hook.serve_forever, daemon=True).start()
    webhook = os.environ.get("DEMO_DISCORD_WEBHOOK")
    pws = prepare(out, a.port, webhook, hook.server_port, a.empty)

    env = {**os.environ, "LOGSIGHT_DATA_NOTE": DATA_NOTE, "LOGSIGHT_DEMO": "0", "LOGSIGHT_DB": str(out / "accounts.db"), "LOGSIGHT_ORGS": str(out / "orgs.json"),
           "LOGSIGHT_ALERTS_DIR": str(out / "alerts"), "LOGSIGHT_BOARD_POLL_S": str(a.poll)}
    env.pop("LOGSIGHT_TOKEN", None)
    srv = subprocess.Popen([sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", str(a.port)],
                           cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=open(out / "server.log", "w"))
    import urllib.request
    for _ in range(150):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{a.port}/healthz", timeout=1)
            break
        except OSError:
            time.sleep(0.1)
    print(f"[준비 끝 {time.time() - t_start:.1f}초] 브라우저: http://127.0.0.1:{a.port}/login")
    for email, name, _view, role in PEOPLE:
        print(f"  {name} ({role}) {email}  {pws[email]}")
    print("  디스코드: " + ("실제 웹훅으로 보냄" if webhook else "이 PC가 받음(DEMO_DISCORD_WEBHOOK을 주면 휴대폰으로)"))
    print("  2차 AI 판정: " + ("켬(ANTHROPIC_API_KEY 있음, 1차 규칙 보고서 뒤 1~2분에 갱신)" if os.environ.get("ANTHROPIC_API_KEY") else "꺼짐(ANTHROPIC_API_KEY 없음, 1차 규칙 판정만)"))

    import boto3
    from moto import mock_aws

    from logsight import alert as al
    with mock_aws():
        sqs, s3 = boto3.client("sqs", region_name=REGION), boto3.client("s3", region_name=REGION)
        q = sqs.create_queue(QueueName="logsight-alerts", Attributes={"VisibilityTimeout": "900"})["QueueUrl"]
        s3.create_bucket(Bucket="stage-log-archive", CreateBucketConfiguration={"LocationConstraint": REGION})
        now = datetime.now(timezone.utc).replace(microsecond=0)
        pre = [ct("GetCallerIdentity", now - timedelta(minutes=14), {}),
               ct("DescribeInstances", now - timedelta(minutes=13), {}),
               ct("DescribeSecurityGroups", now - timedelta(minutes=13), {}),
               ct("CreateAccessKey", now - timedelta(minutes=12), {"userName": "backup-svc"},
                  {"accessKey": {"accessKeyId": "AKIANEWATTACKER1", "userName": "backup-svc", "status": "Active"}})]
        s3.put_object(Bucket="stage-log-archive", Key=f"AWSLogs/{ACCT}/CloudTrail/{REGION}/{now:%Y/%m/%d}/{ACCT}_pre.json",
                      Body=json.dumps({"Records": pre}).encode())
        weblogs = out / "weblogs"  # ③ 쇼핑몰 웹 공격 때 실제 공격 로그가 들어가는 곳(그 전엔 비어 있음)
        weblogs.mkdir(exist_ok=True)
        opt = al.Options(logs=[str(weblogs)],
                         s3=[f"s3://stage-log-archive/AWSLogs/{{account}}/CloudTrail/{REGION}/{{date}}/"],
                         env=str(ROOT / "samples/demo/environment.json"), out=str(out / "alerts"), use_ai=False,
                         orgs=str(out / "orgs.json"), min_severity="medium")
        if os.environ.get("ANTHROPIC_API_KEY") and not a.no_ai_ready:
            os.environ["LOGSIGHT_AI_CACHE"] = str(out / "ai_cache")  # 같은 입력이면 미리 받은 AI 답을 다시 씀(logsight/aicache.py)
        if hasattr(opt, "ai_followup"):  # 키가 있으면 1차 규칙 보고서를 바로 보이고 2차 AI 판정이 1~2분 뒤 같은 화면을 갱신
            opt.ai_followup = bool(os.environ.get("ANTHROPIC_API_KEY"))
        if hasattr(opt, "group_s"):
            opt.group_s = 0  # 시연은 묶지 않는다(묶음 기본 120초면 그만큼 늦게 뜬다)
        stop = threading.Event()
        done_at: list[float] = []

        def log(s: str) -> None:
            if s.startswith("[분석]"):
                done_at.append(time.time())
            elif s.startswith("[실패]"):
                print("   " + s)

        th = threading.Thread(target=lambda: al.watch(q, opt, sqs=sqs, s3=s3, wait_s=1, log=log, stop=stop.is_set), daemon=True)
        th.start()

        baseline = {p.name for p in (out / "alerts" / "hanbit-shop").glob("*") if p.is_dir()}

        def scene(title: str, body: dict) -> dict:
            """공격 하나를 큐에 넣고 보고서·디스코드가 날 때까지 기다린다. 걸린 시간을 돌려준다."""
            n0, g0 = len(done_at), len(got)
            t0 = time.time()
            sqs.send_message(QueueUrl=q, MessageBody=json.dumps(body))
            while len(done_at) == n0 and time.time() - t0 < 60:
                time.sleep(0.05)
            if not webhook:
                while len(got) == g0 and time.time() - t0 < 60:
                    time.sleep(0.05)
            ok = len(done_at) > n0
            r = {"ok": ok, "title": title, "report_s": round(done_at[-1] - t0, 2) if ok else None,
                 "discord_s": round(got[-1] - t0, 2) if (not webhook and len(got) > g0) else None,
                 "discord": "webhook" if webhook else ("received" if len(got) > g0 else "none"), "poll_s": a.poll}
            print(f"  → {title}: 보고서 {r['report_s']}초" + (f", 디스코드 {r['discord_s']}초" if r["discord_s"] else "")
                  + f". 현황판은 {a.poll}초 안에 '위험'으로 바뀝니다")
            return r

        sg = {"groupId": "sg-0shop0000000001", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
              "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}
        gd_tmpl = json.loads((ROOT / "samples/alerts/guardduty_event.json").read_text(encoding="utf-8"))

        # 공격 시각을 시연 시작 시각(now)에 고정한다. 같은 입력이면 시작할 때 미리 돌려 둔 AI 답을 그대로 다시 쓸 수 있다(AI 준비).
        def sg_body() -> dict:
            t = now
            d = ct("AuthorizeSecurityGroupIngress", t, sg)
            return {"version": "0", "id": f"stage-sg-{t:%H%M%S}", "detail-type": "AWS API Call via CloudTrail",
                    "source": "aws.ec2", "account": ACCT, "time": iso(t), "region": REGION, "detail": d}

        def gd_body() -> dict:
            t = now
            g = json.loads(json.dumps(gd_tmpl))
            g["time"] = g["detail"]["createdAt"] = g["detail"]["updatedAt"] = iso(t)
            g["account"] = g["detail"]["accountId"] = ACCT
            g["detail"]["id"] = f"stage-gd-{t:%H%M%S}"
            return g

        def web_body() -> dict:
            t = now
            g = json.loads(json.dumps(gd_tmpl))
            g["time"] = g["detail"]["createdAt"] = g["detail"]["updatedAt"] = iso(t)
            g["account"] = g["detail"]["accountId"] = ACCT
            g["detail"]["id"] = f"stage-web-{t:%H%M%S}"
            g["detail"]["type"] = "UnauthorizedAccess:EC2/MaliciousIPCaller.Custom"
            g["detail"]["severity"] = 8
            g["detail"]["title"] = "쇼핑몰 웹서버에 악성 IP 다수 접근"
            g["detail"]["service"] = {"eventFirstSeen": iso(t - timedelta(minutes=10)), "eventLastSeen": iso(t)}
            return g

        def attack_sg() -> dict:
            return scene("보안그룹 22번 전 세계 개방", sg_body())

        def attack_gd() -> dict:
            return scene("GuardDuty 높음: 탈취 키가 AWS 밖에서 사용", gd_body())

        def attack_web() -> dict:
            """실제 쇼핑몰(바이트마트) 공격: GuardDuty 경보를 계기로 웹서버·SSH·CloudTrail 로그를 함께 분석해 침해 사건으로."""
            _write_web_logs(weblogs, now)
            return scene("쇼핑몰 공격: GuardDuty 경보 → 웹·서버·AWS 로그 종합 분석으로 침해 확인", web_body())

        ai_state = {"state": "off", "done": 0, "total": 0, "error": ""}

        def warm_ai() -> None:
            """AI 준비: 무대에서 누를 공격과 글자 하나까지 같은 입력으로 AI를 미리 한 번 돌려 답을 저장해 둔다.
            ③을 먼저(가장 중요), 그다음 ①·②. ③ 웹 로그는 따로 둔 폴더에 같은 이름으로 쓴다(무대 쪽 폴더를 건드리지 않게)."""
            from dataclasses import replace
            warm_web = out / "warm_web"
            _write_web_logs(warm_web, now)
            plan = [(web_body(), [str(warm_web)]), (sg_body(), [str(weblogs)]), (gd_body(), [str(weblogs)])]
            ai_state.update(state="warming", total=len(plan))
            for body, logs in plan:
                try:
                    wopt = replace(opt, out=str(out / "warm"), orgs=None, use_ai=True, logs=logs,
                                   **({"ai_followup": False} if hasattr(opt, "ai_followup") else {}))
                    al.handle(al.parse_event(body), wopt, s3=s3)
                except Exception as exc:  # noqa: BLE001 — 준비가 실패해도 시연은 1차 규칙 판정으로 그대로
                    ai_state["error"] = f"{type(exc).__name__}"
                ai_state["done"] += 1
            ai_state["state"] = "ready" if not ai_state["error"] else "partial"
            print(f"  AI 준비 {'끝' if not ai_state['error'] else '일부 실패(' + ai_state['error'] + ')'}: "
                  "이제 ①②③을 누르면 2차 AI 판정이 바로 뜹니다(③ 다음 ①을 누르면 ①은 다시 AI를 부릅니다)")

        if os.environ.get("ANTHROPIC_API_KEY") and not a.no_ai_ready:
            threading.Thread(target=warm_ai, daemon=True, name="ai-warm").start()
            print("  AI 준비 시작: 같은 공격으로 AI를 미리 돌려 둡니다(몇 분). 끝나기 전에 누르면 평소처럼 2~3분 걸립니다")

        def reset() -> dict:
            """공격 경보를 지워 현황판을 '정상'으로 되돌린다(어제 끝낸 경보는 남긴다)."""
            root = out / "alerts" / "hanbit-shop"
            removed = 0
            for p in list(root.glob("*")):
                if p.is_dir() and p.name not in baseline:
                    shutil.rmtree(p, ignore_errors=True)
                    removed += 1
            seen = root / ".seen.json"
            if seen.exists():
                seen.unlink()  # 같은 공격을 다시 쏠 수 있게(60분 중복 방지 해제)
            for f in weblogs.glob("*.log"):
                f.unlink()  # 웹 공격 로그도 비워 다음 시연이 깨끗하게
            shop_fired.clear()
            msgs.clear()
            print(f"  → 초기화: 공격 경보 {removed}개 삭제, 현황판 정상으로")
            return {"ok": True, "removed": removed}

        shop_fired = threading.Event()  # 쇼핑몰 공격은 초기화 전까지 한 번만 경보로 이어진다

        def shop_attack() -> None:
            if not shop_fired.is_set():
                shop_fired.set()
                threading.Thread(target=attack_web, daemon=True).start()

        actions = {"sg": attack_sg, "gd": attack_gd, "web": attack_web, "reset": reset}
        dash = f"http://127.0.0.1:{a.port}"
        kim = next(e for e, n, v, r in PEOPLE if r == "admin")

        if a.cli:  # 터미널 엔터로(조종판 없이)
            try:
                input("\n엔터 ① 보안그룹 22번 개방 ")
                attack_sg()
                input("엔터 ② GuardDuty 높음 ")
                attack_gd()
                input("엔터 ③ 쇼핑몰 공격(종합 분석) ")
                attack_web()
                input("엔터 ④ 끝 ")
            except (EOFError, KeyboardInterrupt):
                pass
            finally:
                stop.set(); th.join(5); srv.terminate(); srv.wait(10); hook.shutdown()
            return 0

        # ---- 시연 조종판(브라우저 버튼으로 공격 실행) ----
        shutdown = threading.Event()
        panel = CONTROL_HTML.replace("__DASH__", dash).replace("__POLL__", str(a.poll)).replace("__PW__", pws[kim]).replace("__KIM__", kim).replace(
            "__DISCORD__", "" if webhook else '<a class=dash href="/discord" target=_blank style="background:#5865f2;color:#fff">디스코드 알림 보기 (이 PC가 대신 받음)</a>\n')

        class Control(BaseHTTPRequestHandler):
            def _send(self, code, body, ctype="application/json"):
                b = body.encode() if isinstance(body, str) else body
                self.send_response(code)
                self.send_header("Content-Type", ctype + "; charset=utf-8")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                if self.path in ("/", "/index.html"):
                    self._send(200, panel, "text/html")
                elif self.path.split("?")[0] == "/shop":
                    from urllib.parse import parse_qs, urlsplit
                    q = (parse_qs(urlsplit(self.path).query).get("q") or [""])[0].strip()
                    hit = bool(_ATTACK.search(q))
                    if hit:
                        shop_attack()
                    self._send(200, shop_page(q, hit), "text/html")
                elif self.path == "/discord":
                    self._send(200, discord_page(msgs), "text/html")
                elif self.path == "/discord/n":
                    self._send(200, str(len(msgs)), "text/plain")
                elif self.path == "/status":
                    self._send(200, json.dumps({"ai": ai_state}, ensure_ascii=False))
                else:
                    self._send(404, "{}")

            def do_POST(self):
                name = self.path.strip("/").split("/")[-1]
                if name in actions:
                    try:
                        self._send(200, json.dumps(actions[name](), ensure_ascii=False))
                    except Exception as exc:  # noqa: BLE001
                        self._send(500, json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False))
                elif name == "shutdown":
                    self._send(200, json.dumps({"ok": True}))
                    shutdown.set()
                else:
                    self._send(404, "{}")

            def log_message(self, *x):
                pass

        control = ThreadingHTTPServer(("127.0.0.1", a.control_port), Control)
        threading.Thread(target=control.serve_forever, daemon=True).start()
        panel_url = f"http://127.0.0.1:{a.control_port}"
        print("\n" + "=" * 60)
        print(f"  대시보드 : {dash}/login  (censerd001 / {pws[kim]})")
        print(f"  시연 조종판: {panel_url}   ← 여기서 버튼을 누르세요")
        print(f"  시연용 쇼핑몰: {panel_url}/shop   ← 검색창에 공격 문자열을 넣으면 ③과 같은 공격")
        if not webhook:
            print(f"  디스코드 알림(이 PC가 받음): {panel_url}/discord")
        print("=" * 60)
        if not a.no_browser:
            import webbrowser
            webbrowser.open(f"{dash}/login?next=/o/hanbit-shop")
            time.sleep(1)
            webbrowser.open(panel_url)
        try:
            while not shutdown.wait(0.5):
                pass
        except KeyboardInterrupt:
            pass
        finally:
            stop.set(); th.join(5); srv.terminate(); srv.wait(10)
            hook.shutdown(); control.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
