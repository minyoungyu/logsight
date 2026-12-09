"""
LogFinder 데모 웹앱 (FastAPI).
로그 파일을 올리면 형식 자동 판별 → 정규화 → 마스킹 → 탐지 → 사건 묶기 → 설정 점검 → 분석 → 보고서.
실행: uvicorn app:app --reload  →  http://127.0.0.1:8000
"""
from __future__ import annotations

import hmac
import json
import os
from html import escape
from pathlib import Path
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, File, Form, Request
from fastapi import UploadFile as FUploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile

from logsight import accounts, ai_ui, board, console, console_auth, dashboard, normalize, notify_ui, ops, respond, respond_ui, tenants, trial
from logsight.normalize import PARSERS, load_uploads, parse_tz, parse_when
from logsight.pipeline import run, run_paths
from logsight.report import render
from logsight.web.webprofile import SiteProfile
from logsight.web.webpipeline import assess
from logsight.web.webreport import render as render_web

# 안전한 데모 모드: LOGSIGHT_DEMO=1 이면 로그 업로드를 받지 않고 샘플 보고서만 보여 준다.
# 공개 배포본은 이 모드로만 띄운다(외부 사용자가 올린 로그를 서버에 받지 않기 위함).
# 데모에서는 API 문서(/docs, /openapi.json)도 끈다(내부 경로·매개변수 구조를 주지 않기 위함).
DEMO = os.environ.get("LOGSIGHT_DEMO") == "1"
# 공개 체험 서버(LOGSIGHT_TRIAL=1, logsight/trial.py): 누구나 체험 계정을 만들어 로그인부터 눌러 본다.
# AI 키를 지우고(비용 0), 외부 알림 발송을 막고, 계정 DB·경보는 임시 폴더에 둔다. 데모 모드가 켜져 있으면 데모가 이긴다.
TRIAL = trial.enabled() and not DEMO
if TRIAL:
    os.environ.pop("ANTHROPIC_API_KEY", None)
DEMO_MSG = "데모 모드에서는 파일 업로드를 받지 않습니다. 샘플 보고서를 확인하세요."
app = FastAPI(title="LogFinder",
              docs_url=None if DEMO or TRIAL else "/docs",
              redoc_url=None if DEMO or TRIAL else "/redoc",
              openapi_url=None if DEMO or TRIAL else "/openapi.json")
ROOT = Path(__file__).parent / "samples"
WEB_SAMPLE = ROOT / "web" / "profile.json"
SAMPLES = {
    "demo": ("AWS 로그 4종(CloudTrail, VPC Flow, ALB, SSH)", ROOT / "demo"),
    "free": ("무료 대안 로그만(서버 방화벽, nginx)", ROOT / "free"),
    "combined": ("8종을 한곳에(GuardDuty, WAF 포함)", ROOT / "combined"),
}
MAX_UPLOAD_MB = int(os.environ.get("LOGSIGHT_MAX_UPLOAD_MB", "200"))
if TRIAL:
    MAX_UPLOAD_MB = min(MAX_UPLOAD_MB, 20)

# 업로드 보호(사양서 NFR-19). 로그에는 내부 IP·계정 이름·요청 경로가 들어 있고, 분석은 AI 비용을 쓴다.
# - LOGSIGHT_TOKEN이 없으면: 이 컴퓨터(127.0.0.1·::1)에서 온 업로드만 받는다.
# - LOGSIGHT_TOKEN이 있으면: 그 값을 아는 사람만 올린다(주소 뒤 ?token=값 으로 한 번 열면 쿠키로 기억).
#   역방향 프록시 뒤에서는 모든 요청이 127.0.0.1로 보이므로 반드시 토큰을 쓴다.
# - 다른 사이트의 페이지가 몰래 업로드를 보내는 요청(Origin·Sec-Fetch-Site가 다른 곳)은 거부한다.
# - 올린 파일은 메모리와 요청이 끝나면 지워지는 임시 폴더에서만 다루고 디스크에 남기지 않는다.
TOKEN = os.environ.get("LOGSIGHT_TOKEN") or None
LOCAL_HOSTS = {"127.0.0.1", "::1", "localhost", "testclient"}  # testclient: FastAPI 시험 도구가 쓰는 이름
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    # 보고서는 한 파일로 열리고 외부 리소스를 부르지 않는다(FR-12). 그 약속을 브라우저가 강제하게 한다
    "Content-Security-Policy": ("default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; "
                                "script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; manifest-src 'self'; "
                                "frame-ancestors 'none'; base-uri 'none'"),
}
KINDS_KO = "CloudTrail, VPC Flow Logs, AWS WAF, ALB, GuardDuty, SSH auth.log, 서버 방화벽(kern.log), nginx/apache"

CONSOLE_CSS = """:root{--bg:#0e1013;--p1:#15181c;--p2:#1b1f24;--ln:#2a2f36;--fg:#d7dbe0;--sub:#8b939d;--dim:#79818c;
--red:#ff5a4e;--amb:#e6a23c;--grn:#3fb97a;--cy:#5fb3d9;
--sans:"IBM Plex Sans KR","Pretendard","Apple SD Gothic Neo","Malgun Gothic","Noto Sans KR",sans-serif;
--mono:"IBM Plex Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:13.5px/1.6 var(--sans)}
a{color:var(--cy)}.m{font-family:var(--mono)}.sub{color:var(--sub)}.dim{color:var(--dim)}
.bar{display:flex;align-items:center;gap:22px;min-height:40px;padding:0 16px;border-bottom:1px solid var(--ln);
background:var(--p1);font-size:12px;color:var(--sub);flex-wrap:wrap}
.bar .logo{color:var(--fg);font-weight:700;letter-spacing:.04em;text-decoration:none}
.bar .logo i{display:inline-block;width:8px;height:8px;background:var(--red);margin-right:8px}
.bar b{color:var(--fg);font-weight:500}.bar .sp{flex:1}.bar a{color:var(--sub);text-decoration:none}.bar a:hover{color:var(--fg)}
.grid{display:grid;grid-template-columns:minmax(0,1fr) 380px;min-height:calc(100vh - 40px)}
@media (max-width:900px){.grid{grid-template-columns:1fr}}
.pane{border-right:1px solid var(--ln)}.pane:last-child{border-right:0}
.sh{display:flex;justify-content:space-between;padding:8px 16px;font-size:11px;color:var(--dim);letter-spacing:.06em;
background:var(--p1);border-bottom:1px solid var(--ln)}
.hero{padding:22px 16px 18px;border-bottom:1px solid var(--ln)}
.hero h1{font-size:20px;font-weight:600;margin:0 0 6px;letter-spacing:-.01em}.hero p{margin:0;color:var(--sub);max-width:640px}
.pipe{display:grid;grid-template-columns:repeat(4,1fr);border-bottom:1px solid var(--ln)}
.pipe div{padding:10px 16px;border-left:1px solid var(--ln);font-size:12.5px;color:var(--sub)}.pipe div:first-child{border-left:0}
.pipe b{display:block;font-family:var(--mono);font-size:11px;color:var(--fg);font-weight:500}
form{padding:16px}
.drop{display:block;border:1px dashed var(--dim);padding:18px;background:var(--p1);cursor:pointer}
.drop:hover{border-color:var(--cy)}.drop b{font-weight:600}.drop input{display:block;margin-top:10px;color:var(--sub);max-width:100%}
label{display:block;margin:10px 0;font-size:13px}
input,select{font:inherit;font-size:13px;padding:4px 8px;border:1px solid var(--ln);background:var(--bg);color:var(--fg);max-width:100%}
input[type=checkbox]{padding:0;accent-color:var(--red)}
details{margin-top:12px;border-top:1px solid var(--ln);padding-top:8px}summary{cursor:pointer;color:var(--sub);font-size:12.5px}
.row{display:flex;gap:14px;flex-wrap:wrap}
button{margin-top:14px;padding:9px 20px;font:600 13px var(--mono);letter-spacing:.04em;border:1px solid var(--red);
background:var(--red);color:#111;cursor:pointer}button:hover{background:transparent;color:var(--red)}
.list a{display:grid;grid-template-columns:4px 1fr;border-bottom:1px solid var(--ln);text-decoration:none;color:var(--fg)}
.list a:hover{background:var(--p2)}.list a>i{background:var(--dim)}.list a:hover>i{background:var(--red)}
.list a>div{padding:10px 14px}.list .k{font-family:var(--mono);font-size:12px;display:flex;justify-content:space-between}
.list .k span{color:var(--dim)}.list small{display:block;color:var(--sub);font-size:12px}
.note{padding:10px 16px;font-size:12px;color:var(--dim);border-bottom:1px solid var(--ln)}
.demo{padding:12px 16px;color:var(--amb);border-bottom:1px solid var(--ln);font-size:13px}
"""
CONSOLE_BAR = ("<div class=bar><a class=logo href='/'><i></i>LOGFINDER</a><span>AWS 침해사고 초동 분석</span>"
               "<span class=sp></span><a href='/'>로그 분석</a><a href='/web'>웹서버 점검</a><a href='/compare'>규칙 vs Claude</a>"
               "<a href='/alerts'>받은 경보</a>{docs}</div>")

PAGE = """<!doctype html><html lang=ko><meta charset=utf-8>
<meta name=viewport content='width=device-width,initial-scale=1'><title>LogFinder</title>
<style>{css}</style>{bar}
<div class=grid><div class=pane>
<div class=hero><h1>로그를 올리면, 무슨 일이 있었고 무엇을 고칠지 알려 드립니다</h1>
<p>AWS·서버 로그를 하나의 공격 흐름으로 엮어 한국어로 설명하고, 원인이 된 방화벽·권한 설정과 고치는 명령을 제안합니다.
수정안은 자동으로 적용되지 않습니다.</p></div>
<div class=pipe><div><b>01 올리기</b>로그 파일을 폴더째 고르기</div><div><b>02 엮기</b>8종 로그를 사건 단위로 묶기</div>
<div><b>03 설명</b>판정·공격 흐름·알 수 없는 것</div><div><b>04 고치기</b>수정·되돌리기 명령(사람이 적용)</div></div>
<div class=sh><span>새 분석</span><span>올린 파일은 저장하지 않음</span></div>
<form action=/analyze method=post enctype=multipart/form-data>
<label class=drop><b>로그 파일 고르기</b><div class='sub' style='font-size:12.5px'>여러 개를 한꺼번에 고르면 종류를 자동으로 알아봅니다: {kinds}. .gz도 됩니다.<br>
environment.json(설정 스냅샷)을 같이 올리면 원인 설정과 수정 명령, 정상 작업 목록까지 씁니다.</div>
<input type=file name=logs multiple required></label>
<details><summary>옵션: 시간대·기간·AI <span class=dim>(모르면 그대로 두세요)</span></summary>
<label>auth.log·kern.log의 시간대 <select name=syslog_tz>
<option value="UTC">UTC(AWS 서버 기본)</option><option value="+09:00">한국 시간(+09:00)</option></select></label>
<label>연도가 없는 줄의 연도 <input name=year type=number min=2000 max=2100 placeholder="비우면 올해" style="width:9em"></label>
<div class=row><label>시작일 <input name=since type=date></label><label>종료일 <input name=until type=date></label></div>
<label><input type=checkbox name=no_ai value=1 {noai}> AI 없이 규칙 기반으로만(로그가 밖으로 나가지 않음)</label>
<div class='sub' style='font-size:12px'>{aikey}</div></details>
<button>분석 실행</button></form>
</div><div class=pane>
<div class=sh><span>샘플 보고서</span><span>AI 끔</span></div>
<div class=list>{samples}</div>
<div class=note>합성 데이터입니다. IP는 문서용 예약 대역만 씁니다.</div>
<div class=sh><span>설명 방식 비교</span><span>공방전 로그</span></div>
<div class=list><a href=/compare><i></i><div><div class=k>규칙 vs Claude<span>→</span></div><small>실제 클라우드 공방전 로그에서 같은 사건을 AI 없이, 정상 작업 목록을 넣고,
Claude로 판정한 결과를 나란히 봅니다(블루팀 보고서가 정답).</small></div></a></div>
</div></div></html>"""


def _page() -> str:
    has_key = bool(os.environ.get("ANTHROPIC_API_KEY"))
    return (PAGE.replace("{css}", CONSOLE_CSS).replace("{bar}", _bar()).replace("{kinds}", escape(KINDS_KO))
            .replace("{noai}", "" if has_key else "checked")
            .replace("{aikey}", "Claude API 키가 설정되어 있습니다. AI를 켜면 공격으로 보이는 사건 상위 30개와 사건당 이벤트 "
                     "최대 60건(비밀번호·토큰·키는 가림)을 Anthropic API로 보냅니다. 보내지 않으려면 아래를 체크하세요."
                     if has_key else
                     "Claude API 키가 없어 규칙 기반 보고서를 만듭니다(서버에 ANTHROPIC_API_KEY 설정 시 AI 설명).")
            .replace("{samples}", "".join(f"<a href='/demo?sample={k}'><i></i><div><div class=k>{escape(k)}<span>→</span></div>"
                                          f"<small>{escape(v[0])}</small></div></a>" for k, v in SAMPLES.items())))


def _bar() -> str:
    return CONSOLE_BAR.replace("{docs}", "" if DEMO or TRIAL else "<a href='/docs'>API 문서</a>")


def _page_with_back(html: str, back: tuple[str, str] = ("/", "← 다른 로그 분석하기")) -> str:
    """보고서·비교 화면 위에 콘솔과 같은 상단 막대를 붙여 앱 안에서 연 것임을 보여 준다."""
    bar = (f"<style>.lsbar{{{BAR_CSS}}}.lsbar a{{color:#8b939d;text-decoration:none}}.lsbar a:hover{{color:#d7dbe0}}"
           ".lsbar b{color:#d7dbe0;letter-spacing:.04em}.lsbar i{display:inline-block;width:8px;height:8px;background:#ff5a4e;"
           "margin-right:8px}</style><div class=lsbar><a href='/'><b><i></i>LOGFINDER</b></a>"
           f"<a href='{escape(back[0])}'>{escape(back[1])}</a></div>")
    i = html.find("</style>")
    return html[:i + 8] + bar + html[i + 8:] if i >= 0 else bar + html


BAR_CSS = ("display:flex;gap:22px;align-items:center;height:40px;padding:0 16px;background:#15181c;"
           "border-bottom:1px solid #2a2f36;font:12px/1 'IBM Plex Sans KR','Malgun Gothic',sans-serif")
COMPARE = ROOT.parent / "reports" / "ctf" / "compare_gongbang.html"


def _error(msg: str, code: int = 400) -> HTMLResponse:
    return HTMLResponse(f"<!doctype html><meta charset=utf-8><p>{escape(msg)}</p><p><a href=/>돌아가기</a></p>",
                        status_code=code)


class _Syslog:
    """요청마다 syslog 해석 설정(연도·시간대)을 바꾸고 끝나면 되돌린다(다른 요청에 새지 않게)."""
    def __init__(self, year=None, tz=None):
        self.new = {k: v for k, v in (("year", year), ("tz", tz)) if v is not None}

    def __enter__(self):
        self.saved = dict(normalize.SYSLOG)
        normalize.SYSLOG.update(self.new)

    def __exit__(self, *a):
        normalize.SYSLOG.clear()
        normalize.SYSLOG.update(self.saved)


def _same_origin(request: Request) -> bool:
    fetch_site = request.headers.get("sec-fetch-site")
    if (fetch_site or "same-origin") not in ("same-origin", "none"):
        return False
    origin = request.headers.get("origin")
    if origin == "null":
        # 크롬은 Referrer-Policy: no-referrer인 화면에서 보낸 폼에도 Origin을 null로 붙인다.
        # 이때는 브라우저가 직접 채우는(페이지가 바꿀 수 없는) Sec-Fetch-Site가 same-origin일 때만 받는다.
        # 샌드박스 iframe·다른 사이트발 null은 Sec-Fetch-Site가 cross-site라 위에서 걸린다.
        return fetch_site == "same-origin"
    if not origin:
        return True
    return urlsplit(origin).netloc == request.headers.get("host", "")


def _upload_refusal(request: Request) -> tuple[int, str] | None:
    """업로드(POST)를 받지 않을 이유. 받아도 되면 None."""
    if not _same_origin(request):
        return 403, "다른 사이트에서 보낸 업로드는 받지 않습니다."
    if request.url.path in ("/login", "/logout", "/trial/start") or request.url.path.startswith(("/o/", "/account/")):
        if TRIAL and request.url.path.endswith("/settings/notify/test"):
            return 403, "체험 서버에서는 실제 알림을 보내지 않습니다. 저장·켜고 끄기는 해 볼 수 있습니다."
        # 로그인은 키를 처음 넣는 곳, 조직 화면의 처리 버튼은 경로 함수가 구성원·역할을 직접 확인한다(같은 사이트에서 온 것만)
        return None
    if TRIAL:
        return 403, trial.NO_UPLOAD
    if TOKEN:
        given = request.headers.get("x-logsight-token") or request.cookies.get("logsight_token") or ""
        if not hmac.compare_digest(given.encode(), TOKEN.encode()):
            return 401, "토큰이 필요합니다. 주소 뒤에 ?token=값 을 붙여 한 번 여세요."
    elif (request.client.host if request.client else "") not in LOCAL_HOSTS:
        return 403, ("이 컴퓨터에서만 올릴 수 있습니다. 다른 컴퓨터에서 쓰려면 서버를 LOGSIGHT_TOKEN과 함께 "
                     "띄우세요.")
    size = request.headers.get("content-length")
    if size and size.isdigit() and int(size) > MAX_UPLOAD_MB * 1024 * 1024:
        return 413, f"올린 파일이 {MAX_UPLOAD_MB}MB를 넘습니다. 기간을 나눠 올리거나 명령줄 도구를 쓰세요."
    return None


@app.middleware("http")
async def _guard(request: Request, call_next):
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        why = _upload_refusal(request)
        if why:
            code, msg = why
            if request.url.path.startswith("/api/"):
                resp = JSONResponse({"error": msg}, status_code=code)
            else:
                resp = _error(msg, code)
            for k, v in SECURITY_HEADERS.items():
                resp.headers[k] = v
            return resp
    token_q = request.query_params.get("token")
    resp = await call_next(request)
    if not request.url.path.startswith(("/docs", "/redoc")):  # API 문서 화면은 외부 스크립트를 쓴다
        for k, v in SECURITY_HEADERS.items():
            resp.headers.setdefault(k, v)
    if request.method == "POST":
        resp.headers["Cache-Control"] = "no-store"  # 분석 결과를 브라우저·프록시 캐시에 남기지 않는다
    if request.url.scheme == "https":
        # HTTPS로 받았으면 1년 동안 HTTPS로만 오게 한다(OWASP ASVS 3.4.1). 프록시(ALB) 뒤에서는 uvicorn을
        # --proxy-headers와 FORWARDED_ALLOW_IPS=<프록시 주소>로 띄워야 https로 보이고, 감사 기록·잠금에 실제 사용자 IP가 쓰인다.
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    if TOKEN and token_q and hmac.compare_digest(token_q.encode(), TOKEN.encode()):
        resp.set_cookie("logsight_token", TOKEN, httponly=True, samesite="strict")
    return resp


@app.get("/healthz")
def healthz():
    """배포 플랫폼(Lightsail·App Runner 등)의 상태 확인용. 외부 의존성 없이 200만 돌려준다."""
    return {"status": "ok", "demo": DEMO, "trial": TRIAL}


@app.get("/", response_class=HTMLResponse)
def home():
    if DEMO:  # 업로드 칸을 숨기고 샘플만
        p = _page()
        return p[:p.index("<form")] + f"<div class=demo>{DEMO_MSG}</div>" + p[p.index("</form>") + 7:]
    if TRIAL:  # 체험 서버: 업로드 화면 없이 바로 로그인(로그인돼 있으면 현황판)으로
        return RedirectResponse("/app", status_code=303)
    return _page()


@app.get("/compare", response_class=HTMLResponse)
def compare():
    """규칙만 / 규칙+정상 작업 목록 / Claude 판정을 나란히 보는 발표용 화면(미리 만든 파일)."""
    if not COMPARE.is_file():
        return _error("비교 화면 파일이 없습니다. scripts/compare_modes.py로 만드세요.", 404)
    return _page_with_back(COMPARE.read_text(encoding="utf-8"))


@app.get("/demo", response_class=HTMLResponse)
def demo(sample: str = "demo"):
    if sample not in SAMPLES:
        return _error("없는 샘플입니다.", 404)
    label, path = SAMPLES[sample]
    with _Syslog(year=2026):  # 샘플은 2026년 기준 합성 데이터. 보는 사람이 돈을 쓰지 않게 AI는 끈다
        res = run_paths([str(path)], use_ai=False)
    return _page_with_back(render(res, f"LogFinder 샘플 분석: {label}"))


@app.post("/analyze", response_class=HTMLResponse)
async def do_analyze(request: Request):
    if DEMO:
        return HTMLResponse(DEMO_MSG, status_code=403)
    form = await request.form()
    try:
        return await _analyze(form)
    finally:
        await form.close()  # 업로드 임시 파일 정리


async def _analyze(form) -> HTMLResponse:
    try:
        tz = parse_tz(str(form.get("syslog_tz") or "UTC"))
        year = int(form["year"]) if form.get("year") else None
        since = parse_when(str(form.get("since") or "") or None)
        until = parse_when(str(form.get("until") or "") or None, end=True)
    except ValueError:
        return _error("옵션 형식이 올바르지 않습니다(시간대 +09:00, 날짜 2026-10-01).")

    files: list[tuple[str, str, bytes]] = []  # (종류 또는 auto, 파일명, 내용)
    env: dict = {}
    total = 0
    # 'logs' 한 칸에 여러 파일을 받는다. 예전 방식(cloudtrail, vpcflow 등 종류별 칸)도 받는다
    for field, up in form.multi_items():
        if not isinstance(up, UploadFile):
            continue
        data = await up.read()
        if not data:
            continue
        total += len(data)
        if total > MAX_UPLOAD_MB * 1024 * 1024:
            return _error(f"올린 파일이 {MAX_UPLOAD_MB}MB를 넘습니다. 기간을 나눠 올리거나 명령줄 도구를 쓰세요.", 413)
        name = up.filename or field
        if field == "environment" or Path(name).name.lower() == "environment.json":
            try:
                env = json.loads(data.decode("utf-8-sig"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                return _error("environment.json 형식이 올바르지 않습니다.")
            continue
        files.append((field if field in PARSERS else "auto", name, data))
    if not files:
        return _error("로그 파일을 하나 이상 올려 주세요.")

    with _Syslog(year=year, tz=tz):
        events, stats = [], []
        for kind, name, data in files:
            evs, st = load_uploads({kind: (name, data)})
            events += evs
            stats += st
        if since or until:
            events = [e for e in events if (not since or e.ts >= since) and (not until or e.ts <= until)]
        if not events:
            bad = [s["file"] for s in stats if not s.get("kind")]
            return _error("읽을 수 있는 로그가 없습니다."
                          + (f" 형식을 알 수 없는 파일: {', '.join(bad)}" if bad else " 기간을 확인하세요."))
        res = run(events, env, file_stats=stats, use_ai=not form.get("no_ai"))
    return _page_with_back(render(res))


@app.get("/api/demo")
def api_demo(sample: str = "demo"):
    if sample not in SAMPLES:
        return JSONResponse({"error": "unknown sample"}, status_code=404)
    with _Syslog(year=2026):
        return JSONResponse(run_paths([str(SAMPLES[sample][1])], use_ai=False))


# --------------------------------------------------------------- 웹서버 침해 점검
# 미래의 일반 사용자용 UI가 그대로 붙을 수 있게, 백엔드는 assess() 하나만 부른다.
WEB_PAGE = """<!doctype html><html lang=ko><meta charset=utf-8>
<meta name=viewport content='width=device-width,initial-scale=1'><title>LogFinder 웹서버 점검</title>
<style>{css}</style>{bar}
<div class=grid><div class=pane>
<div class=hero><h1>웹서버, 이미 뚫렸나요?</h1>
<p>서버에 쌓인 로그를 올리면 공격 흔적과 침입 흐름을 분석해 판정합니다.
비워 둔 칸은 건너뜁니다. .gz 파일도 됩니다. 로그는 분석에만 쓰고 저장하지 않습니다.</p></div>
<div class=sh><span>새 점검</span><span>올린 파일은 저장하지 않음</span></div>
<form action=/web/scan method=post enctype=multipart/form-data>
<label>접속 로그 (nginx/Apache access.log) <input type=file name=access multiple></label>
<label>오류 로그 (error.log) <input type=file name=weberror multiple></label>
<label>인증 로그 (auth.log / secure) <input type=file name=auth multiple></label>
<button>점검</button></form>
</div><div class=pane>
<div class=sh><span>샘플</span><span>AI 끔</span></div>
<div class=list><a href=/web/demo><i></i><div><div class=k>web demo<span>→</span></div><small>샘플 웹서버 로그로 바로 보기</small></div></a></div>
</div></div></html>"""


def _web_page() -> str:
    return WEB_PAGE.replace("{css}", CONSOLE_CSS).replace("{bar}", _bar())


@app.get("/web", response_class=HTMLResponse)
def web_home():
    if DEMO:
        return _web_page().replace("<form action=/web/scan", "<form action=/web/scan hidden").replace(
            "<button>점검</button>", "<p>" + DEMO_MSG + "</p>").replace(
            "<div class=sh><span>새 점검</span>", f"<div class=demo>{DEMO_MSG}</div><div class=sh hidden><span>새 점검</span>")
    return _web_page()


@app.get("/web/demo", response_class=HTMLResponse)
def web_demo():
    return _page_with_back(render_web(assess(SiteProfile.load(WEB_SAMPLE), use_ai=False)))


def _profile_from_uploads(tmp: Path, files: dict[str, list]) -> SiteProfile:
    log_paths: dict[str, list[str]] = {}
    for kind, ups in files.items():
        paths = []
        for i, (fname, data) in enumerate(ups):
            p = tmp / f"{kind}_{i}_{fname or kind}"
            p.write_bytes(data)
            paths.append(str(p))
        if paths:
            log_paths[kind] = paths
    return SiteProfile(name="업로드한 서버", log_paths=log_paths, login_paths=["/login.php"])


class _TooBig(Exception):
    pass


async def _collect(ups, budget: list[int]):
    """budget: [남은 바이트]. 여러 칸을 합쳐 MAX_UPLOAD_MB를 넘으면 멈춘다(Content-Length가 없을 때 대비)."""
    out = []
    for up in ups or []:
        data = await up.read()
        budget[0] -= len(data)
        if budget[0] < 0:
            raise _TooBig
        if data:
            out.append((up.filename, data))
    return out


async def _collect_all(access, weberror, auth) -> dict:
    budget = [MAX_UPLOAD_MB * 1024 * 1024]
    return {"access": await _collect(access, budget), "weberror": await _collect(weberror, budget),
            "auth": await _collect(auth, budget)}


TOO_BIG = f"올린 파일이 {MAX_UPLOAD_MB}MB를 넘습니다. 기간을 나눠 올리거나 명령줄 도구를 쓰세요."


@app.post("/web/scan", response_class=HTMLResponse)
async def web_scan(
    access: list[FUploadFile] | None = File(None),
    weberror: list[FUploadFile] | None = File(None),
    auth: list[FUploadFile] | None = File(None),
    no_ai: str | None = Form(None),
):
    if DEMO:
        return HTMLResponse(DEMO_MSG, status_code=403)
    import tempfile
    try:
        files = await _collect_all(access, weberror, auth)
    except _TooBig:
        return _error(TOO_BIG, 413)
    if not any(files.values()):
        return HTMLResponse("로그 파일을 하나 이상 올려 주세요.", status_code=400)
    with tempfile.TemporaryDirectory() as d:
        profile = _profile_from_uploads(Path(d), files)
        return _page_with_back(render_web(assess(profile, use_ai=not no_ai)))


@app.post("/api/web/scan")
async def api_web_scan(
    access: list[FUploadFile] | None = File(None),
    weberror: list[FUploadFile] | None = File(None),
    auth: list[FUploadFile] | None = File(None),
    no_ai: str | None = Form(None),
):
    """UI가 아니라 기계가 쓰는 JSON API. 결과 dict를 그대로 돌려준다."""
    if DEMO:
        return JSONResponse({"error": DEMO_MSG}, status_code=403)
    import tempfile
    try:
        files = await _collect_all(access, weberror, auth)
    except _TooBig:
        return JSONResponse({"error": TOO_BIG}, status_code=413)
    if not any(files.values()):
        return JSONResponse({"error": "로그 파일이 필요합니다."}, status_code=400)
    with tempfile.TemporaryDirectory() as d:
        profile = _profile_from_uploads(Path(d), files)
        return JSONResponse(assess(profile, use_ai=not no_ai))


# --------------------------------------------------------------- 관리자 대시보드(조직별)
# 경보 폴더(logsight watch·on-alert의 --out)를 조직별로 읽어 보여 준다. 화면의 숫자는 모두 그 폴더의 report.json·run.json 값이다.
# - LOGSIGHT_ORGS(조직 설정 파일)가 있으면: 구성원마다 접속 키로 로그인하고, 속한 조직의 경보만 본다(logsight/tenants.py).
# - 없으면: 조직 하나(default). 토큰이 있으면 그 토큰으로 로그인, 없으면 이 컴퓨터에서 연 사람만 본다.
# - 속하지 않은 조직·없는 경보는 모두 같은 404로 답한다(다른 조직이 있는지조차 알려 주지 않음).
# - 공개 데모(LOGSIGHT_DEMO=1)에서는 디스크의 경보를 보여 주지 않고 합성 샘플 조직만 보여 준다.
ALERTS_DIR = Path(os.environ.get("LOGSIGHT_ALERTS_DIR") or Path(__file__).parent / "reports" / "alerts")
ORGS_FILE = os.environ.get("LOGSIGHT_ORGS") or None
TENANTS = tenants.load(ORGS_FILE) if ORGS_FILE else tenants.legacy(TOKEN, os.environ.get("LOGSIGHT_ORG_NAME") or "내 조직")
if TRIAL:  # 조직은 체험자가 만들 때마다 실행 중에 더한다. 경보·계정은 임시 폴더(서버가 다시 뜨면 사라짐)
    import tempfile as _tf
    _TRIAL_DIR = Path(_tf.mkdtemp(prefix="logsight_trial_"))
    TENANTS = tenants.Tenants({}, [], legacy=False)
    ALERTS_DIR = _TRIAL_DIR / "alerts"
NOTIFY_FILE = os.environ.get("LOGSIGHT_NOTIFY") or None
RESPOND_FILE = os.environ.get("LOGSIGHT_RESPOND") or None  # 자동 격리 서버 설정(respond.json). 경보 감시의 --respond와 같은 파일
# 로그인 웹서비스(사양서 FR-37~40): LOGSIGHT_DB(SQLite 파일)를 주면 구성원은 이메일·비밀번호로 로그인하고,
# 조직 관리자가 화면에서 구성원·역할을 관리하고 퇴사자의 계정을 끈다(logsight/accounts.py). 조직 목록과 AWS 계정 연결은
# 지금처럼 orgs.json(없으면 조직 하나)이 정하고, orgs.json의 members(접속 키)는 이 모드에서 쓰지 않는다.
# 주지 않으면 예전 방식(접속 키·토큰) 그대로다.
DB_FILE = os.environ.get("LOGSIGHT_DB") or (str(_TRIAL_DIR / "accounts.sqlite") if TRIAL else None)
ACCOUNTS = accounts.Accounts(DB_FILE, TENANTS.orgs) if DB_FILE and not DEMO else None
SESSION_COOKIE = "logsight_session"
SAMPLE_ALERT = ROOT / "alerts" / "guardduty_event.json"
SAMPLE_ORG = tenants.Org(tenants.SAMPLE_ID, "샘플 조직")
SAMPLE_NOTE = ("samples/alerts의 GuardDuty 경보를 samples/demo 로그로 지금 실제로 분석한 결과(AI 끔). "
               "IP·계정은 문서용 예약 값이고, 처리 버튼은 누를 수 없습니다.")
BRAND = Path(__file__).parent / "logsight" / "static" / "brand"
COOKIE = "logsight_token"
VIEW_COOKIE = "logsight_view"
_sample_dir: list[Path] = []


def _sample_root() -> Path:
    """합성 샘플 경보(samples/alerts)를 샘플 로그(samples/demo)로 실제 분석해 임시 폴더에 한 번 만든다(AI 끔)."""
    if not _sample_dir:
        import tempfile

        root = Path(tempfile.mkdtemp(prefix="logsight_sample_"))
        _analyze_sample(root)
        _sample_dir.append(root)
    return _sample_dir[0]


def _analyze_sample(root: Path) -> None:
    """합성 GuardDuty 경보를 샘플 로그로 지금 실제로 분석해 root 아래 경보 폴더 하나를 만든다(AI 끔)."""
    from logsight import alert as al
    ev = al.parse_event(json.loads(SAMPLE_ALERT.read_text(encoding="utf-8")))
    with _Syslog(year=2026):
        al.handle(ev, al.Options(logs=[str(ROOT / "demo")], out=str(root), use_ai=False))


def _trial_alert(root: Path, key: str) -> None:
    """체험 '테스트 실행': 공격 종류마다 저장소에 든 로그로 실제 분석(logsight/trial_scenarios.py)."""
    from logsight import trial_scenarios
    trial_scenarios.RUN[key](root)


TRIALS = trial.Trials(TENANTS, ACCOUNTS, ALERTS_DIR, _trial_alert) if TRIAL and ACCOUNTS else None


def _is_private_dashboard(path: str) -> bool:
    return path in ("/app", "/alerts") or path.startswith(("/o/", "/alerts/"))


def _member(request: Request) -> tenants.Member | None:
    """이 요청을 보낸 구성원. 예전 방식에서 토큰 없이 띄웠으면 이 컴퓨터에서 연 사람이 관리자다."""
    if DEMO:
        return None
    if ACCOUNTS:
        u = ACCOUNTS.session_user(request.cookies.get(SESSION_COOKIE))
        return u.member() if u else None
    if TENANTS.legacy and not TOKEN:
        return TENANTS.members[0] if (request.client.host if request.client else "") in LOCAL_HOSTS else None
    return TENANTS.find_member(request.cookies.get(COOKIE) or "")


def _can_login() -> bool:
    return not DEMO and (bool(ACCOUNTS) or not TENANTS.legacy or bool(TOKEN))


def _need_login(request: Request):
    if _can_login():
        return RedirectResponse(f"/login?next={quote(request.url.path)}", status_code=303)
    if DEMO:
        return HTMLResponse(console.message("공개 데모입니다", "이 서버는 공개 데모라 합성 샘플 조직만 볼 수 있습니다.",
                                            ("/o/sample", "샘플 조직 보기")), status_code=404)
    return HTMLResponse(console.message("이 컴퓨터에서만 열 수 있습니다",
                                        "다른 컴퓨터나 휴대폰에서 보려면 서버를 LOGSIGHT_TOKEN 또는 LOGSIGHT_ORGS와 함께 띄우세요.",
                                        ("/", "처음으로"), "lock"), status_code=403)


def _not_found(msg: str = "없는 주소이거나 볼 수 있는 권한이 없습니다.") -> HTMLResponse:
    return HTMLResponse(console.message("찾을 수 없습니다", msg), status_code=404)


def _view(request: Request, m: tenants.Member | None) -> str:
    v = request.cookies.get(VIEW_COOKIE)
    return v if v in tenants.VIEWS else (m.view if m else "simple")


def _ctx(request: Request, org_id: str):
    """조직 화면의 공통 값. 볼 수 없으면 응답(로그인으로 보내기·404)을 돌려준다."""
    ctx = _ctx0(request, org_id)
    if isinstance(ctx, dict):
        m = ctx.get("member")
        if ACCOUNTS and m is not None and getattr(m, "must_change", False):
            return RedirectResponse("/account/password", status_code=303)
        ctx["service"] = bool(ACCOUNTS) and not ctx.get("sample")
        ctx["csrf"] = _csrf(request) if ACCOUNTS and m is not None else ""
        ctx["view"] = _view(request, m if m is not None else _member(request))
        ctx["path"] = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    return ctx


def _ctx0(request: Request, org_id: str):
    if org_id == tenants.SAMPLE_ID:
        m = _member(request)
        return {"org": SAMPLE_ORG, "base": "/o/sample", "member": m, "role": "viewer", "root": _sample_root(),
                "n_orgs": len(TENANTS.orgs_of(m)) + 1 if m else 1, "can_logout": bool(m) and _can_login(),
                "note": SAMPLE_NOTE, "sample": True}
    m = _member(request)
    if DEMO:
        return _not_found()
    if not m:
        return _need_login(request)
    org = TENANTS.org(org_id)
    role = m.role(org_id) if org else None
    if not role:
        return _not_found()
    return {"org": org, "base": f"/o/{org_id}", "member": m if (ACCOUNTS or not (TENANTS.legacy and not TOKEN)) else None,
            "role": role,
            "root": TENANTS.alerts_dir(ALERTS_DIR, org_id), "n_orgs": len(TENANTS.orgs_of(m)) + 1,
            "can_logout": _can_login(), "note": "", "sample": False}


def _items(ctx: dict) -> list[dict]:
    return dashboard.list_alerts(ctx["root"])


def sv_zap() -> str:
    from logsight.console import sv
    return sv("zap", "s")


def _dpage(ctx: dict, html: str) -> HTMLResponse:
    if TRIAL and not ctx.get("sample"):
        nxt = TRIALS.next_scenario(ctx["org"].id) if TRIALS and ctx.get("org") else None
        if ctx.get("base") and ctx.get("csrf") and tenants.can(ctx.get("role"), "triage"):
            # 현황판의 위험도 카드 안에만 테스트 버튼 하나(새 화면 없음). 누르면 내장 로그를 분석해 같은 현황판에 결과가 나온다
            btn = (f"<form method=post action='{escape(ctx['base'])}/trial/attack' style='display:contents'>"
                   f"<input type=hidden name=csrf value='{escape(ctx['csrf'])}'>"
                   f"<button class='btn {'' if 'data-role=go' in html else 'pri '}lg' data-role=trial-attack title='{escape(trial.BUTTON_NOTE)}'>{sv_zap()} 테스트 실행</button></form>")
            tag = (f"다음 테스트({nxt[2]}/{len(trial.ORDER)}): <b>{escape(nxt[1])}</b> · " if nxt
                   else f"테스트를 {trial.MAX_PRESSES}번 모두 했습니다. 새 체험 계정을 만들어 주세요 · ")
            if not nxt:
                btn = ""
            html = html.replace("<div class=rk-act>", f"<p class='t3 xs' data-role=trial-only style='margin:10px 0 0'>"
                                f"{tag}{escape(trial.BUTTON_TAG)}</p><div class=rk-act>{btn}", 1)
        html = html.replace("<body class=''>", "<body class='has-bn'><div class=demo data-role=trial><b>체험</b>"
                            "<span>· AI 꺼짐 · 데이터는 서버가 쉬면 지워짐</span></div>", 1)
    if ctx.get("sample"):
        html = html.replace("<body class=''>", "<body class='has-bn'><div class=demo data-role=demo><b>합성 샘플</b>"
                            "<span>· 공개 예시 조직, 경보 내용은 실제 분석 결과</span></div>", 1)
    resp = HTMLResponse(html)
    resp.headers["Cache-Control"] = "no-store"  # 경보 내용을 공용 캐시·뒤로 가기 캐시에 남기지 않는다
    return resp


@app.get("/manifest.webmanifest")
def manifest():
    """휴대폰·PC에서 '홈 화면에 추가'·'앱 설치'를 하면 주소창 없는 앱처럼 열린다."""
    icons = [{"src": "/brand/icon-192.png", "sizes": "192x192", "type": "image/png"},
             {"src": "/brand/icon-512.png", "sizes": "512x512", "type": "image/png"},
             {"src": "/brand/icon-maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
             {"src": "/brand/favicon.svg", "sizes": "any", "type": "image/svg+xml"}]
    return JSONResponse({"name": "LogFinder 보안 대시보드", "short_name": "LogFinder", "id": "/app", "start_url": "/app",
                         "scope": "/", "display": "standalone", "lang": "ko", "background_color": "#0b0d12",
                         "theme_color": "#0f766e", "description": "AWS 경보를 받아 공격인지, 지금 무엇을 할지 보여 줍니다.",
                         "icons": icons}, media_type="application/manifest+json")


@app.get("/brand/{name}")
def brand(name: str):
    from fastapi.responses import FileResponse
    p = BRAND / name
    if "/" in name or "\\" in name or not p.is_file() or p.parent != BRAND:
        return _not_found()
    return FileResponse(p, headers={"Cache-Control": "public, max-age=86400"})


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request, next: str | None = None):  # noqa: A002 - 주소의 매개변수 이름
    if not _can_login():
        return RedirectResponse(_safe_next(next), status_code=303)
    if _member(request):
        return RedirectResponse(_safe_next(next), status_code=303)
    if ACCOUNTS:
        return HTMLResponse(console_auth.login(_safe_next(next), trial=bool(TRIALS)))
    return HTMLResponse(console.login(_safe_next(next), legacy=TENANTS.legacy))


def _safe_next(n: str | None) -> str:
    return n if n and _is_private_dashboard(n) and "//" not in n and "\\" not in n and n != "/alerts" else "/app"


@app.post("/login", response_class=HTMLResponse)
async def login(request: Request):
    form = await request.form()
    nxt = _safe_next(str(form.get("next") or ""))
    if not _can_login():
        return RedirectResponse(nxt, status_code=303)
    if ACCOUNTS:
        email = str(form.get("email") or "")[:254]
        u, sid, why = ACCOUNTS.login(email, str(form.get("password") or "")[:256], _ip(request))
        if not u:
            return HTMLResponse(console_auth.login(nxt, why, email, trial=bool(TRIALS)), status_code=429 if "잠겼" in why else 401)
        resp = RedirectResponse("/account/password" if u.must_change else nxt, status_code=303)
        _set_session(resp, request, sid)
        return resp
    key = str(form.get("token") or "").strip()
    if not TENANTS.find_member(key):
        return HTMLResponse(console.login(nxt, "접속 키가 맞지 않습니다.", TENANTS.legacy), status_code=401)
    resp = RedirectResponse(nxt, status_code=303)
    resp.set_cookie(COOKIE, key, httponly=True, samesite="lax", max_age=30 * 24 * 3600,
                    secure=request.url.scheme == "https")
    return resp


@app.post("/trial/start", response_class=HTMLResponse)
def trial_start(request: Request):
    """체험 조직과 관리자 계정을 만들고 바로 로그인해 원래 현황판으로 보낸다(새 화면 없음)."""
    if not TRIALS:
        return _not_found()
    try:
        email, pw, _ = TRIALS.start(_ip(request))
    except trial.TrialError as ex:
        return HTMLResponse(console_auth.login("/app", str(ex), trial=True), status_code=429)
    u, sid, why = ACCOUNTS.login(email, pw, _ip(request))
    if not u:
        return HTMLResponse(console_auth.login("/app", why, trial=True), status_code=500)
    resp = RedirectResponse("/app", status_code=303)
    _set_session(resp, request, sid)
    return resp


@app.post("/o/{org_id}/trial/attack")
async def trial_attack(request: Request, org_id: str):
    """체험 서버 전용: 합성 공격 경보 하나를 지금 실제로 분석해 내 체험 조직에 넣는다(실제 서비스에는 이 주소가 없다)."""
    if not TRIALS:
        return _not_found()
    ctx = _ctx(request, org_id)
    if not isinstance(ctx, dict):
        return ctx
    form = await request.form()
    if ctx.get("sample") or not tenants.can(ctx["role"], "triage") or not _csrf_ok(request, form):
        return _not_found()
    try:
        await run_in_threadpool(TRIALS.attack, org_id)
    except trial.TrialError as ex:
        return HTMLResponse(console.message("더 만들 수 없습니다", str(ex), (ctx["base"], "현황판으로")), status_code=429)
    return RedirectResponse(ctx["base"], status_code=303)


@app.post("/logout")
def logout(request: Request):
    resp = RedirectResponse("/login" if _can_login() else "/", status_code=303)
    resp.delete_cookie(COOKIE)
    if ACCOUNTS:
        ACCOUNTS.logout(request.cookies.get(SESSION_COOKIE), _ip(request))  # 서버에서도 지운다(쿠키를 훔쳐도 못 씀)
        resp.delete_cookie(SESSION_COOKIE)
    return resp


@app.get("/app", response_class=HTMLResponse)
def app_home(request: Request):
    """조직 선택. 한 조직에만 속하면 바로 그 조직으로."""
    if DEMO:
        return RedirectResponse("/o/sample", status_code=303)
    m = _member(request)
    if not m:
        return _need_login(request)
    if getattr(m, "must_change", False):
        return RedirectResponse("/account/password", status_code=303)
    mine = TENANTS.orgs_of(m)
    if len(mine) == 1:
        return RedirectResponse(f"/o/{mine[0][0].id}", status_code=303)
    rows = []
    for org, role in mine:
        items = dashboard.list_alerts(TENANTS.alerts_dir(ALERTS_DIR, org.id))
        rows.append({"id": org.id, "name": org.name, "role": role, "n_accounts": len(org.aws_accounts),
                     "n_open": sum(1 for it in items if it.get("closed") not in dashboard.CLOSE)})
    return _dpage({}, console.orgs(m.name, rows, _can_login()))


@app.get("/alerts")
def alerts_legacy():
    return RedirectResponse("/app", status_code=303)


@app.get("/alerts/sample")
def alert_sample_legacy():
    name = next(p.name for p in _sample_root().iterdir() if dashboard.folder(_sample_root(), p.name))
    return RedirectResponse(f"/o/sample/alerts/{name}", status_code=303)


@app.get("/alerts/{name}")
def alert_link(name: str, request: Request):
    """알림에 넣는 짧은 주소(/alerts/<경보 폴더>). 이 사람이 속한 조직에서 그 경보를 찾아 조직 주소로 보낸다.
    알림 문구에 조직 이름을 넣지 않아도 되고, 속하지 않은 조직의 경보는 찾지 않는다."""
    m = _member(request)
    if DEMO:
        return _not_found()
    if not m:
        return _need_login(request)
    for org, _role in TENANTS.orgs_of(m):
        if dashboard.folder(TENANTS.alerts_dir(ALERTS_DIR, org.id), name):
            return RedirectResponse(f"/o/{org.id}/alerts/{name}", status_code=303)
    return _not_found("없는 경보이거나, 내가 속한 조직의 경보가 아닙니다.")


@app.get("/view/{mode}")
def set_view(mode: str, next: str | None = None):  # noqa: A002
    """쉬운 보기·자세히 보기 스위치. 이 브라우저에만 기억한다(권한은 바뀌지 않음)."""
    nxt = next if next and next.startswith("/o/") and "//" not in next and "\\" not in next else "/app"
    resp = RedirectResponse(nxt, status_code=303)
    if mode in tenants.VIEWS:
        resp.set_cookie(VIEW_COOKIE, mode, samesite="lax", max_age=365 * 24 * 3600)
    return resp


@app.get("/o/{org_id}", response_class=HTMLResponse)
def org_home(org_id: str, request: Request):
    ctx = _ctx(request, org_id)
    if not isinstance(ctx, dict):
        return ctx
    items = _items(ctx)
    ctx["n_open"] = sum(1 for it in items if it.get("closed") not in dashboard.CLOSE)
    latest = dashboard.load(ctx["root"] / items[0]["id"]) if items else None
    return _dpage(ctx, console.home(ctx, items, latest))


@app.get("/o/{org_id}/ops", response_class=HTMLResponse)
def org_ops(org_id: str, request: Request):
    """관제 화면(FR-43): 회의실·발표용 한 장. 현황판과 같은 값(board.collect)."""
    ctx = _ctx(request, org_id)
    if not isinstance(ctx, dict):
        return ctx
    return _dpage(ctx, ops.page(ctx, board.collect(ctx["root"])))


@app.get("/o/{org_id}/alerts", response_class=HTMLResponse)
def org_alerts(org_id: str, request: Request, show: str = "open", min: str = "low"):  # noqa: A002
    ctx = _ctx(request, org_id)
    if not isinstance(ctx, dict):
        return ctx
    items = _items(ctx)
    ctx["n_open"] = sum(1 for it in items if it.get("closed") not in dashboard.CLOSE)
    return _dpage(ctx, console.alerts(ctx, items, "all" if show == "all" else "open",
                                         min if min in dashboard.SEV_ORDER else "low"))


def _alert_folder(request: Request, org_id: str, name: str):
    ctx = _ctx(request, org_id)
    if not isinstance(ctx, dict):
        return ctx, None
    p = dashboard.folder(ctx["root"], name)
    return ctx, p


@app.get("/o/{org_id}/alerts/{name}", response_class=HTMLResponse)
def org_alert(org_id: str, name: str, request: Request):
    ctx, p = _alert_folder(request, org_id, name)
    if not isinstance(ctx, dict):
        return ctx
    if not p:
        return _not_found()
    ctx["n_open"] = sum(1 for it in _items(ctx) if it.get("closed") not in dashboard.CLOSE)
    can_act = not ctx["sample"] and tenants.can(ctx["role"], "triage")
    return _dpage(ctx, console.alert(ctx, dashboard.load(p), f"{ctx['base']}/alerts/{name}/report", can_act))


@app.get("/o/{org_id}/alerts/{name}/report", response_class=HTMLResponse)
def org_alert_report(org_id: str, name: str, request: Request):
    ctx, p = _alert_folder(request, org_id, name)
    if not isinstance(ctx, dict):
        return ctx
    if not p or not (p / "report.html").is_file():
        return _not_found()
    resp = HTMLResponse(_page_with_back((p / "report.html").read_text(encoding="utf-8"),
                                        (f"{ctx['base']}/alerts/{name}", "← 경보 화면")))
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/o/{org_id}/alerts/{name}/report.json")
def org_alert_json(org_id: str, name: str, request: Request):
    """분석 결과 원본(자세히 보기의 'report.json'). 같은 조직 구성원만."""
    ctx, p = _alert_folder(request, org_id, name)
    if not isinstance(ctx, dict):
        return ctx
    if not p:
        return _not_found()
    return JSONResponse(json.loads((p / "report.json").read_text(encoding="utf-8")), headers={"Cache-Control": "no-store"})


def _actor(ctx: dict) -> str | None:
    m = ctx.get("member")
    return m.name if m else None


@app.post("/o/{org_id}/alerts/{name}/close")
async def org_alert_close(org_id: str, name: str, request: Request):
    """사람이 고른 '경보 끝내기'(해결함·우리 팀이 한 일·잘 모르겠음)를 그 경보 폴더의 triage.json에 남긴다."""
    ctx, p = _alert_folder(request, org_id, name)
    if not isinstance(ctx, dict):
        return ctx
    if not p:
        return _not_found()
    if ctx["sample"] or not tenants.can(ctx["role"], "triage"):
        return HTMLResponse(console.message("처리 권한이 없습니다", "보기 전용 역할은 경보를 끝낼 수 없습니다.",
                                            (f"{ctx['base']}/alerts/{name}", "경보로 돌아가기"), "lock"), status_code=403)
    form = await request.form()
    verdict = str(form.get("verdict") or "")
    if verdict not in dashboard.CLOSE:
        return _error("고를 수 있는 값이 아닙니다.", 400)
    dashboard.save_triage(p, verdict, by=_actor(ctx))
    if (respond_ui.read(p) or {}).get("status") == "pending":  # 사람이 경보를 끝냈으면 확인한 것: 자동 격리를 멈춘다
        respond.ack(p, _actor(ctx) or "")
    return RedirectResponse(f"{ctx['base']}/alerts/{name}#saved", status_code=303)


@app.post("/o/{org_id}/alerts/{name}/ack")
async def org_alert_ack(org_id: str, name: str, request: Request):
    """'확인했습니다': 마감 전에 사람이 확인했다고 남겨 이 경보의 자동 격리를 멈춘다(response.json). 처리 가능 역할부터."""
    ctx, p = _alert_folder(request, org_id, name)
    if not isinstance(ctx, dict):
        return ctx
    if not p:
        return _not_found()
    if ctx["sample"] or not tenants.can(ctx["role"], "triage"):
        return HTMLResponse(console.message("처리 권한이 없습니다", "보기 전용 역할은 자동 격리를 멈출 수 없습니다.",
                                            (f"{ctx['base']}/alerts/{name}", "경보로 돌아가기"), "lock"), status_code=403)
    if (respond_ui.read(p) or {}).get("status") == "pending":
        respond.ack(p, _actor(ctx) or "")
        if ACCOUNTS:
            ACCOUNTS.audit("respond_ack", getattr(ctx.get("member"), "email", "") or "", None, org_id, name, _ip(request))
    return RedirectResponse(f"{ctx['base']}/alerts/{name}#respond", status_code=303)


@app.post("/o/{org_id}/alerts/{name}/task")
async def org_alert_task(org_id: str, name: str, request: Request):
    """'먼저 할 일' 하나의 완료 표시(화면의 동그라미 버튼). 명령을 실행하지는 않는다."""
    ctx, p = _alert_folder(request, org_id, name)
    if not isinstance(ctx, dict):
        return JSONResponse({"error": "로그인이 필요합니다."}, status_code=401)
    if not p:
        return JSONResponse({"error": "없는 경보입니다."}, status_code=404)
    if ctx["sample"] or not tenants.can(ctx["role"], "triage"):
        return JSONResponse({"error": "처리 권한이 없습니다."}, status_code=403)
    form = await request.form()
    key = str(form.get("fix") or "")
    if key not in dashboard.task_keys(dashboard.load(p)["report"]):
        return JSONResponse({"error": "이 경보의 할 일이 아닙니다."}, status_code=400)
    t = dashboard.save_task(p, key, str(form.get("done")) == "1", by=_actor(ctx))
    return JSONResponse({"ok": True, "done": sorted(t["done"])})


@app.get("/o/{org_id}/settings", response_class=HTMLResponse)
def org_settings(org_id: str, request: Request):
    ctx = _ctx(request, org_id)
    if not isinstance(ctx, dict):
        return ctx
    if ctx["role"] != "admin":
        return _not_found("설정은 조직 관리자만 볼 수 있습니다.")
    return _settings_page(request, ctx)


def _settings_page(request: Request, ctx: dict, msg: str = "", err: str = "", tab: str = "s1", code: int = 200) -> HTMLResponse:
    org = ctx["org"]
    org = ctx["org"]
    members = [(m.name, m.email, m.role(org.id), m.view) for m in TENANTS.members if m.role(org.id)]
    if ACCOUNTS:
        members = [(u.name, u.email, u.roles[org.id], u.view) for u in ACCOUNTS.members_of(org.id) if u.status == "active"]
    elif TENANTS.legacy:
        members = [("관리자", "", "admin", "expert")]
    npath = org.notify or NOTIFY_FILE
    try:
        channels = json.loads(Path(npath).read_text(encoding="utf-8-sig")).get("channels") or [] if npath else []
    except (OSError, ValueError, AttributeError):
        channels = []
    items = _items(ctx)
    ctx["n_open"] = sum(1 for it in items if it.get("closed") not in dashboard.CLOSE)
    folder = ("<경보 루트>/" if TENANTS.legacy else f"<경보 루트>/{org.id}/")
    info = {"members": members, "channels": [c for c in channels if isinstance(c, dict)], "accounts": org.aws_accounts,
            "folder": folder, "n_alerts": len(items), "legacy": TENANTS.legacy, "service": bool(ACCOUNTS),
            "ai_key": bool(os.environ.get("ANTHROPIC_API_KEY")),
            "ai_ui": ai_ui.public(ai_ui.load(ctx["root"])),
            "respond": respond_ui.public(ctx["root"], RESPOND_FILE),
            "ui": notify_ui.public(notify_ui.load(ctx["root"])), "can_edit": bool(ACCOUNTS) and not ctx.get("sample"),
            "csrf": _csrf(request), "msg": msg, "err": err, "tab": tab}
    resp = _dpage(ctx, console.settings(ctx, info))
    resp.status_code = code
    return resp


@app.post("/o/{org_id}/settings/notify", response_class=HTMLResponse)
async def org_notify_save(org_id: str, request: Request):
    ctx, me = _admin_ctx(request, org_id)  # 로그인 웹서비스의 조직 관리자만(비밀값, CSRF 필수)
    if me is None:
        return ctx
    form = await request.form()
    if not _csrf_ok(request, form):
        return _error("요청을 확인하지 못했습니다. 화면을 새로 열고 다시 하세요.", 403)
    try:
        _, note = notify_ui.update(ctx["root"], {k: str(v)[:600] for k, v in form.items()}, by=me.email)
    except notify_ui.SettingsError as ex:
        return _settings_page(request, ctx, err=str(ex), tab="s2", code=400)
    ACCOUNTS.audit("notify_change", me.email, None, org_id, note, _ip(request))
    return _settings_page(request, ctx, msg=f"알림 설정을 저장했습니다. 다음 경보부터 적용됩니다. ({note})", tab="s2")


@app.post("/o/{org_id}/settings/notify/test", response_class=HTMLResponse)
async def org_notify_test(org_id: str, request: Request):
    ctx, me = _admin_ctx(request, org_id)  # 로그인 웹서비스의 조직 관리자만(비밀값, CSRF 필수)
    if me is None:
        return ctx
    form = await request.form()
    if not _csrf_ok(request, form):
        return _error("요청을 확인하지 못했습니다. 화면을 새로 열고 다시 하세요.", 403)
    kind = str(form.get("channel") or "")
    ch = notify_ui.channel(notify_ui.load(ctx["root"]), kind) if kind in notify_ui.CHANNEL_KO else None
    if not ch:
        return _settings_page(request, ctx, err="먼저 이 채널의 값을 저장하세요.", tab="s2", code=400)
    from logsight import notify as nt
    ch = {**ch, "min_severity": "low", "attach_report": False}
    r = (await run_in_threadpool(nt.send_all, [ch], nt.test_message()))[0]
    name = notify_ui.CHANNEL_KO[kind]
    ACCOUNTS.audit("notify_test", me.email, None, org_id, f"{name} {'성공' if r.get('ok') else '실패'}", _ip(request))
    if r.get("ok"):
        return _settings_page(request, ctx, msg=f"{name}로 시험 메시지를 보냈습니다. 도착했는지 확인하세요.", tab="s2")
    why = r.get("error") or (f"HTTP {r['status']}" if r.get("status") else "알 수 없음")
    hint = {"SMTPAuthenticationError": " Gmail 주소와 앱 비밀번호를 확인하세요(2단계 인증을 켠 계정에서 만든 앱 비밀번호여야 합니다)."}.get(str(why), "")
    return _settings_page(request, ctx, err=f"{name} 시험 보내기에 실패했습니다: {why}.{hint}", tab="s2", code=200)


@app.post("/o/{org_id}/settings/ai", response_class=HTMLResponse)
async def org_ai_save(org_id: str, request: Request):
    ctx, me = _admin_ctx(request, org_id)  # 조직 관리자만(API 키, CSRF 필수)
    if me is None:
        return ctx
    form = await request.form()
    if not _csrf_ok(request, form):
        return _error("요청을 확인하지 못했습니다. 화면을 새로 열고 다시 하세요.", 403)
    try:
        _, note = ai_ui.update(ctx["root"], {k: str(v)[:400] for k, v in form.items()}, by=me.email)
    except ai_ui.SettingsError as ex:
        return _settings_page(request, ctx, err=str(ex), tab="s5", code=400)
    ACCOUNTS.audit("ai_change", me.email, None, org_id, note, _ip(request))
    return _settings_page(request, ctx, msg=f"AI 연결을 저장했습니다. 다음 경보부터 적용됩니다. ({note})", tab="s5")


@app.post("/o/{org_id}/settings/respond", response_class=HTMLResponse)
async def org_respond_save(org_id: str, request: Request):
    ctx, me = _admin_ctx(request, org_id)  # 조직 관리자만. 화면에서는 끔·시험 모드·서버 설정 따름만 고른다(실제 차단은 서버 설정)
    if me is None:
        return ctx
    form = await request.form()
    if not _csrf_ok(request, form):
        return _error("요청을 확인하지 못했습니다. 화면을 새로 열고 다시 하세요.", 403)
    try:
        _, note = respond_ui.update(ctx["root"], {"respond_mode": str(form.get("respond_mode") or "")[:20]}, RESPOND_FILE, by=me.email)
    except respond_ui.SettingsError as ex:
        return _settings_page(request, ctx, err=str(ex), tab="s6", code=400)
    ACCOUNTS.audit("respond_change", me.email, None, org_id, note, _ip(request))
    return _settings_page(request, ctx, msg=f"자동 격리 설정을 저장했습니다. 다음 경보부터 적용됩니다. ({note})", tab="s6")


@app.post("/o/{org_id}/settings/ai/test", response_class=HTMLResponse)
async def org_ai_test(org_id: str, request: Request):
    ctx, me = _admin_ctx(request, org_id)
    if me is None:
        return ctx
    form = await request.form()
    if not _csrf_ok(request, form):
        return _error("요청을 확인하지 못했습니다. 화면을 새로 열고 다시 하세요.", 403)
    key = ai_ui.load(ctx["root"])["key"]
    if not key:
        return _settings_page(request, ctx, err="먼저 Claude API 키를 저장하세요.", tab="s5", code=400)
    ok, why = await run_in_threadpool(ai_ui.test, key)
    ACCOUNTS.audit("ai_test", me.email, None, org_id, "성공" if ok else "실패", _ip(request))
    if ok:
        return _settings_page(request, ctx, msg="Claude에 연결됐습니다. 이 키로 2차 AI 판정을 할 수 있습니다.", tab="s5")
    return _settings_page(request, ctx, err=f"연결 시험에 실패했습니다: {why}.", tab="s5", code=200)


# --------------------------------------------------------------- 로그인 웹서비스: 계정·구성원·감사 기록 (FR-37~40)
def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _set_session(resp, request: Request, sid: str) -> None:
    resp.set_cookie(SESSION_COOKIE, sid, httponly=True, samesite="lax", max_age=accounts.MAX_SECONDS,
                    secure=request.url.scheme == "https")


def _csrf(request: Request) -> str:
    sid = request.cookies.get(SESSION_COOKIE)
    return ACCOUNTS.csrf(sid) if ACCOUNTS and sid else ""


def _csrf_ok(request: Request, form) -> bool:
    want = _csrf(request)
    return bool(want) and hmac.compare_digest(str(form.get("csrf") or "").encode(), want.encode())


def _session_user(request: Request) -> accounts.User | None:
    return ACCOUNTS.session_user(request.cookies.get(SESSION_COOKIE)) if ACCOUNTS else None


@app.get("/account/password", response_class=HTMLResponse)
def password_form(request: Request):
    u = _session_user(request)
    if not u:
        return _not_found() if not ACCOUNTS else _need_login(request)
    resp = HTMLResponse(console_auth.password(_csrf(request), u.must_change, name=u.name))
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.post("/account/password", response_class=HTMLResponse)
async def password_change(request: Request):
    u = _session_user(request)
    if not u:
        return _not_found() if not ACCOUNTS else _need_login(request)
    form = await request.form()
    if not _csrf_ok(request, form):
        return _error("요청을 확인하지 못했습니다. 화면을 새로 열고 다시 하세요.", 403)
    new, new2 = str(form.get("new") or "")[:300], str(form.get("new2") or "")[:300]
    if new != new2:
        return HTMLResponse(console_auth.password(_csrf(request), u.must_change, "새 비밀번호 두 칸이 다릅니다.", u.name),
                            status_code=400)
    try:
        sid = ACCOUNTS.change_password(u, str(form.get("old") or "")[:300], new, _ip(request))
    except accounts.AccountError as ex:
        return HTMLResponse(console_auth.password(_csrf(request), u.must_change, str(ex), u.name), status_code=400)
    resp = RedirectResponse("/app", status_code=303)
    _set_session(resp, request, sid)
    return resp


def _admin_ctx(request: Request, org_id: str):
    """구성원 관리는 로그인 웹서비스 모드의 조직 관리자만. 아니면 다른 조직 주소와 똑같이 404."""
    if not ACCOUNTS or org_id == tenants.SAMPLE_ID:
        return _not_found(), None
    ctx = _ctx(request, org_id)
    if not isinstance(ctx, dict):
        return ctx, None
    if ctx["role"] != "admin":
        return _not_found("구성원 관리는 조직 관리자만 할 수 있습니다."), None
    me = _session_user(request)
    if not me:
        return _need_login(request), None
    return ctx, me


def _members_page(request: Request, ctx: dict, me: accounts.User, msg: str = "", err: str = "",
                  temp: tuple[str, str] | None = None, code: int = 200) -> HTMLResponse:
    org_id = ctx["org"].id
    users = ACCOUNTS.members_of(org_id)
    me = ACCOUNTS.get(me.id) or me
    ctx["n_open"] = sum(1 for it in _items(ctx) if it.get("closed") not in dashboard.CLOSE)
    html = console_auth.members(ctx, users, me, {u.id: ACCOUNTS.can_disable(me, u) for u in users},
                                {u.id: ACCOUNTS.n_sessions(u.id) for u in users}, msg, err, temp)
    resp = _dpage(ctx, html)
    resp.status_code = code
    return resp


@app.get("/o/{org_id}/members", response_class=HTMLResponse)
def org_members(org_id: str, request: Request):
    ctx, me = _admin_ctx(request, org_id)
    if me is None:
        return ctx
    return _members_page(request, ctx, me)


MEMBER_DONE = {"role": "역할을 바꿨습니다.", "remove": "조직에서 뺐습니다.", "enable": "계정을 다시 켰습니다."}


@app.post("/o/{org_id}/members/add", response_class=HTMLResponse)
async def org_member_add(org_id: str, request: Request):
    ctx, me = _admin_ctx(request, org_id)
    if me is None:
        return ctx
    form = await request.form()
    if not _csrf_ok(request, form):
        return _error("요청을 확인하지 못했습니다. 화면을 새로 열고 다시 하세요.", 403)
    try:
        u, temp = ACCOUNTS.admin_add(me, org_id, str(form.get("email") or "")[:254], str(form.get("name") or "")[:60],
                                     str(form.get("role") or ""), str(form.get("view") or "simple"), _ip(request))
    except accounts.AccountError as ex:
        return _members_page(request, ctx, me, err=str(ex), code=400)
    return _members_page(request, ctx, me, msg=f"{u.name} 님을 추가했습니다.", temp=(u.email, temp) if temp else None)


@app.post("/o/{org_id}/members/{uid}/{action}", response_class=HTMLResponse)
async def org_member_action(org_id: str, uid: int, action: str, request: Request):
    ctx, me = _admin_ctx(request, org_id)
    if me is None:
        return ctx
    form = await request.form()
    if not _csrf_ok(request, form):
        return _error("요청을 확인하지 못했습니다. 화면을 새로 열고 다시 하세요.", 403)
    ip = _ip(request)
    try:
        if action == "role":
            ACCOUNTS.admin_role(me, org_id, uid, str(form.get("role") or ""), ip)
        elif action == "remove":
            ACCOUNTS.admin_remove(me, org_id, uid, ip)
        elif action == "disable":
            n = ACCOUNTS.admin_disable(me, org_id, uid, ip)
            return _members_page(request, ctx, me, msg=f"계정을 껐습니다. 열려 있던 세션 {n}개를 끊었습니다.")
        elif action == "enable":
            ACCOUNTS.admin_enable(me, org_id, uid, ip)
        elif action == "reset":
            temp = ACCOUNTS.admin_reset(me, org_id, uid, ip)
            t = ACCOUNTS.get(uid)
            return _members_page(request, ctx, me, msg="임시 비밀번호를 다시 발급하고 세션을 모두 끊었습니다.",
                                 temp=(t.email if t else "", temp))
        else:
            return _not_found()
    except accounts.AccountError as ex:
        return _members_page(request, ctx, me, err=str(ex), code=400)
    return _members_page(request, ctx, me, msg=MEMBER_DONE[action])


@app.get("/o/{org_id}/audit", response_class=HTMLResponse)
def org_audit(org_id: str, request: Request):
    ctx, me = _admin_ctx(request, org_id)
    if me is None:
        return ctx
    ctx["n_open"] = sum(1 for it in _items(ctx) if it.get("closed") not in dashboard.CLOSE)
    return _dpage(ctx, console_auth.audit(ctx, ACCOUNTS.audit_for_org(org_id)))
