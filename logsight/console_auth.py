"""로그인 웹서비스 화면(사양서 FR-37~40): 이메일 로그인, 비밀번호 바꾸기, 구성원 관리, 감사 기록.
모양은 console.py의 틀(page·shell·auth 화면)을 그대로 쓴다."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .accounts import ACTIONS, MIN_PASSWORD, User
from .console import MARK, ROLES, VIEWS, _brand, crumb, e, page, shell, sv

KST = timezone(timedelta(hours=9))


def _when(ts: float | None) -> str:
    if not ts:
        return "기록 없음"
    return datetime.fromtimestamp(ts, KST).strftime("%m/%d %H:%M KST")


def _err(msg: str) -> str:
    return (f"<div class='callout danger' role=alert style='margin-bottom:14px'>{sv('alert', 's')}<span>{e(msg)}</span></div>"
            if msg else "")


def _ok(msg: str) -> str:
    return (f"<div class='callout info' role=status style='margin-bottom:14px'>{sv('check', 's')}<span>{msg}</span></div>"
            if msg else "")


def signup(nxt: str, msg: str = "", name: str = "", email: str = "") -> str:
    """회원가입 화면(LOGSIGHT_SIGNUP=1). 이메일·비밀번호를 직접 정하고, 가입하면 내 회사 하나가 만들어진다."""
    body = (f"<div class=auth style='grid-template-columns:1fr'><div class=form style='max-width:480px'>{_brand()}"
            "<h1>회원가입</h1><p class=sub style='margin-bottom:24px'>이메일과 비밀번호로 계정을 만듭니다. "
            "가입하면 나만의 회사(조직)가 하나 생기고 내가 그 회사의 관리자가 됩니다. "
            "계정은 서버에 저장되어 다음에도 같은 이메일·비밀번호로 로그인됩니다.</p>"
            f"{_err(msg)}<form method=post action=/signup data-role=form><input type=hidden name=next value='{e(nxt)}'>"
            f"<div class=fld><label for=name>이름</label><input id=name name=name required maxlength=60 "
            f"value='{e(name)}' {'' if name else 'autofocus'}></div>"
            f"<div class=fld><label for=email>이메일</label><input id=email name=email type=email autocomplete=username "
            f"required value='{e(email)}'></div>"
            f"<div class=fld><label for=pw>비밀번호 ({MIN_PASSWORD}자 이상)</label><input id=pw name=password type=password "
            f"autocomplete=new-password minlength={MIN_PASSWORD} required></div>"
            "<button class='btn pri lg w' style='margin-top:4px'>가입하고 시작하기</button></form>"
            "<p class='t3 sm' style='margin-top:16px'>이미 계정이 있으면 <a href='/login'>로그인</a>하세요.</p>"
            "</div></div>")
    return page("회원가입", body)


def webhook_box(base: str, csrf: str, ui: dict) -> str:
    """현황판 맨 위의 디스코드 웹훅 칸(관리자만). 여기 주소를 넣고 켜면 그 뒤 경보·보고서 요약이 그 디스코드로 간다.
    비밀값은 화면에 그대로 두지 않고(끝 4자리만), 새 주소를 넣을 때만 바뀐다. Gmail 설정은 그대로 둔다(숨은 값으로 보존)."""
    d, m = ui["discord"], ui["email"]
    on = d["enabled"]
    state = (f"<span class='t2 sm'>지금: <b>{'켜짐' if on else '꺼짐'}</b>"
             + (f" · 저장된 주소 …{e(d['hint'])}" if d["saved"] else " · 저장된 주소 없음") + "</span>")
    place = "새 웹훅 주소를 넣으면 바뀝니다(비우면 그대로)" if d["saved"] else "https://discord.com/api/webhooks/…"
    return (f"<form method=post action='{e(base)}/settings/notify' data-role=webhook-top "
            "class='card pad' style='margin:12px 0;display:flex;flex-wrap:wrap;gap:10px;align-items:center'>"
            f"<input type=hidden name=csrf value='{e(csrf)}'>"
            # Gmail 설정 보존: 이 칸은 디스코드만 바꾸므로, 메일의 켜짐·등급을 지금 값 그대로 다시 보낸다(안 보내면 꺼짐으로 덮임).
            f"<input type=hidden name=email_on value='{'on' if m['enabled'] else ''}'>"
            f"<input type=hidden name=email_min value='{e(m['min_severity'])}'>"
            f"<input type=hidden name=discord_min value='{e(d['min_severity'])}'>"
            f"<span style='font-weight:650;white-space:nowrap'>{sv('bell', 's')} 디스코드 알림</span>"
            f"<input name=discord_url type=url placeholder='{e(place)}' autocomplete=off "
            "style='flex:1;min-width:260px' pattern='https://.*discord.*/api/webhooks/.*'>"
            "<label style='display:flex;align-items:center;gap:6px;white-space:nowrap'>"
            f"<input type=checkbox name=discord_on value=on {'checked' if on else ''}>켜기</label>"
            "<button class='btn pri'>저장</button>"
            f"<span style='flex-basis:100%;margin:0'>{state} · 받는 사람·Gmail·시험 보내기는 "
            f"<a href='{e(base)}/settings'>설정 &gt; 알림</a>에서</span></form>")


def _signup_box() -> str:
    return ("<div style='margin-top:24px;padding:16px;border:1px solid var(--line,#2a2f3a);border-radius:12px;display:block' data-role=signup-box>"
            "<div><b>처음 오셨나요?</b></div>"
            "<p class='t3 sm' style='margin:6px 0 12px'>회원가입을 하면 나만의 회사가 만들어지고, 계정이 서버에 저장되어 "
            "다음에도 같은 이메일·비밀번호로 로그인됩니다.</p>"
            "<a class='btn lg w' href='/signup'>회원가입</a></div>")


def login(nxt: str, msg: str = "", email: str = "", trial: bool = False, signup: bool = False) -> str:
    body = (f"<div class=auth><div class=form>{_brand()}"
            "<h1>로그인</h1><p class=sub style='margin-bottom:28px'>회사·팀 계정으로 로그인합니다. 알림 링크로 들어왔다면 로그인 뒤 그 경보로 바로 이동합니다.</p>"
            f"{_err(msg)}<form method=post action=/login data-role=form><input type=hidden name=next value='{e(nxt)}'>"
            f"<div class=fld><label for=email>이메일</label><input id=email name=email type=email autocomplete=username "
            f"required value='{e(email)}' {'' if email else 'autofocus'}></div>"
            f"<div class=fld><label for=pw>비밀번호</label><input id=pw name=password type=password autocomplete=current-password "
            f"required {'autofocus' if email else ''}></div>"
            "<button class='btn pri lg w' style='margin-top:4px'>로그인</button></form>"
            "<p class='t3 sm' style='margin-top:16px' data-role=invite>계정은 조직 관리자가 만듭니다. 처음 받은 임시 비밀번호로 "
            "로그인하면 새 비밀번호를 정합니다. 퇴사·이동으로 계정이 꺼지면 바로 로그인할 수 없습니다.</p>"
            + (_trial_box() if trial else _signup_box() if signup else "") + "</div>"
            f"<div class=art><div class=brand style='padding:0;color:#fff'>{MARK}LogFinder</div>"
            "<div><div class=q>알림을 누르면<br><span>“공격인가, 지금 뭘 하나”</span>부터 보여 줍니다.</div>"
            f"<div class=mini><div class=r>{sv('users', 's')}<span>회사·팀마다 구성원과 권한을 화면에서 관리</span></div>"
            f"<div class=r>{sv('shield', 's')}<span>조직마다 완전히 나뉜 경보와 기록</span></div></div></div>"
            "<div class=foot>AWS 로그 분석 · 소규모 팀을 위한 보안 웹서비스</div></div></div>")
    return page("로그인", body)


def _trial_box() -> str:
    return ("<div style='margin-top:24px;padding:16px;border:1px solid var(--line,#2a2f3a);border-radius:12px;display:block' data-role=trial-box><div><b>처음 써 보시나요?</b></div>"
            "<p class='t3 sm' style='margin:6px 0 12px'>버튼을 누르면 나만 보는 체험 조직과 관리자 계정이 만들어지고 바로 로그인됩니다. "
            "처음엔 경보가 없는 '정상'이고, 현황판의 '테스트 실행' 버튼(체험 서버 전용, 실제 서비스에는 없음)을 누르면 서버에 들어 있는 로그를 실제로 분석해 결과가 나옵니다. 그 뒤 경보 처리·구성원 관리·알림 설정까지 해 볼 수 있습니다. "
            "AI는 꺼져 있고(규칙 분석만), 서버가 쉬면 데이터가 지워집니다.</p>"
            "<form method=post action=/trial/start><button class='btn lg w'>체험 계정 만들기</button></form></div>")


def password(csrf: str, forced: bool, msg: str = "", name: str = "") -> str:
    lead = ("임시 비밀번호로 로그인했습니다. 계속하려면 새 비밀번호를 정하세요." if forced
            else "비밀번호를 바꾸면 다른 기기에서 로그인한 세션은 모두 끊깁니다.")
    body = (f"<div class=auth style='grid-template-columns:1fr'><div class=form style='max-width:480px'>{_brand()}"
            f"<h1>비밀번호 {'정하기' if forced else '바꾸기'}</h1><p class=sub style='margin-bottom:24px'>{e(name)} 님. {lead}</p>"
            f"{_err(msg)}<form method=post action=/account/password data-role=pwform><input type=hidden name=csrf value='{e(csrf)}'>"
            "<div class=fld><label for=old>지금 비밀번호</label><input id=old name=old type=password autocomplete=current-password required autofocus></div>"
            f"<div class=fld><label for=new>새 비밀번호 ({MIN_PASSWORD}자 이상)</label><input id=new name=new type=password "
            f"autocomplete=new-password minlength={MIN_PASSWORD} required></div>"
            "<div class=fld><label for=new2>새 비밀번호 한 번 더</label><input id=new2 name=new2 type=password autocomplete=new-password required></div>"
            "<button class='btn pri lg w'>저장</button></form>"
            + ("" if forced else "<a class='btn ghost lg w' style='margin-top:10px' href='/app'>취소</a>")
            + "</div></div>")
    return page("비밀번호", body)


def _role_select(name: str, cur: str = "viewer", label: str = "역할") -> str:
    return (f"<span class=sel><select name={name} aria-label='{label}'>"
            + "".join(f"<option value={k}{' selected' if k == cur else ''}>{v}</option>" for k, v in ROLES.items())
            + "</select></span>")


def members(ctx: dict, users: list[User], me: User, can_disable: dict[int, bool], n_sessions: dict[int, int],
            msg: str = "", err: str = "", temp: tuple[str, str] | None = None) -> str:
    """조직 관리자용 구성원 관리: 추가 · 역할 바꾸기 · 조직에서 빼기 · 계정 끄기(퇴사) · 임시 비밀번호 다시 발급."""
    org, base, csrf = ctx["org"], ctx["base"], ctx["csrf"]
    hid = f"<input type=hidden name=csrf value='{e(csrf)}'>"

    def act(uid: int, what: str, label: str, cls: str = "", confirm: str = "") -> str:
        oc = f" onclick=\"return confirm('{e(confirm)}')\"" if confirm else ""
        return (f"<form method=post action='{e(base)}/members/{uid}/{what}' style='margin:0'>{hid}"
                f"<button class='btn {cls}' style='height:36px;font-size:13px'{oc}>{label}</button></form>")

    rows = []
    for u in users:
        role = u.roles.get(org.id, "viewer")
        off = u.status != "active"
        st = ("<span class='badge danger'>꺼짐</span>" if off else
              ("<span class='badge warn'>첫 로그인 전</span>" if u.must_change else "<span class='badge ok'>사용 중</span>"))
        tools = ""
        if u.id != me.id:
            tools = (f"<form method=post action='{e(base)}/members/{u.id}/role' style='margin:0;display:flex;gap:6px'>{hid}"
                     f"{_role_select('role', role)}<button class=btn style='height:36px;font-size:13px'>바꾸기</button></form>")
            tools += act(u.id, "remove", "조직에서 빼기", "ghost", f"{u.name} 님을 {org.name}에서 뺍니까?")
            if can_disable.get(u.id):
                tools += (act(u.id, "enable", "다시 켜기") if off else
                          act(u.id, "disable", "계정 끄기(퇴사)", "dng",
                              f"{u.name} 님의 계정을 끄고 모든 세션을 바로 끊습니다. 계속합니까?"))
                if not off:
                    tools += act(u.id, "reset", "임시 비밀번호", "ghost")
        else:
            tools = "<span class='t3 sm'>나</span>"
        rows.append(
            f"<div class=srow2 data-role=member data-email='{e(u.email)}' style='flex-wrap:wrap'>"
            f"<span class=av style='width:40px;height:40px'>{e(u.name[:1])}</span>"
            f"<span class=tx><b>{e(u.name)}</b> <span class='badge {'brand' if role == 'admin' else 'n'}'>{e(ROLES.get(role, role))}</span> {st}"
            f"<small>{e(u.email)} · 마지막 로그인 {_when(u.last_login)} · 열린 세션 {n_sessions.get(u.id, 0)}개</small></span>"
            f"<span style='display:flex;gap:6px;flex-wrap:wrap;align-items:center'>{tools}</span></div>")
    temp_html = ""
    if temp:
        temp_html = (f"<div class='callout warn' role=status data-role=temp style='margin-bottom:14px'>{sv('key', 's')}<span>"
                     f"<b>{e(temp[0])}</b>의 임시 비밀번호: <code class=mono data-role=temppw>{e(temp[1])}</code><br>"
                     "이 화면을 떠나면 다시 볼 수 없습니다. 메신저로 본인에게만 전하세요. 첫 로그인 때 새 비밀번호를 정합니다.</span></div>")
    add = (f"<form method=post action='{e(base)}/members/add' class='card pad' data-role=addform style='padding:18px'>{hid}"
           "<div style='display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(180px,1fr))'>"
           "<div class=fld style='margin:0'><label for=em>이메일</label><input id=em name=email type=email required></div>"
           "<div class=fld style='margin:0'><label for=nm>이름</label><input id=nm name=name required maxlength=60></div>"
           f"<div class=fld style='margin:0'><label>역할</label>{_role_select('role')}</div>"
           "<div class=fld style='margin:0'><label>처음 보기</label><span class=sel><select name=view>"
           + "".join(f"<option value={k}>{v}</option>" for k, v in VIEWS.items())
           + f"</select></span></div></div><button class='btn pri' style='margin-top:12px'>{sv('plus')}구성원 추가</button>"
           "<p class='t3 sm' style='margin:10px 0 0'>이미 계정이 있는 이메일(다른 조직 구성원)이면 이 조직에 역할만 더합니다.</p></form>")
    body = (f"<h1>구성원</h1><p class=sub>{e(org.name)}의 구성원과 권한을 관리합니다. 바꾼 권한은 그 사람의 다음 요청부터 바로 적용됩니다.</p>"
            f"{_ok(e(msg))}{_err(err)}{temp_html}"
            f"<div class=hd><h2>구성원 {len(users)}명</h2></div><div class='card divide' data-role=members>{''.join(rows)}</div>"
            f"<div class=hd><h2>구성원 추가</h2></div>{add}"
            f"<div class=secnote>{sv('shield')}<span><b>퇴사·이동한 사람은 ‘계정 끄기’</b>를 누르세요. 그 사람의 모든 로그인이 즉시 끊기고 "
            "다시 로그인할 수 없습니다. 다른 조직에도 속한 사람은 그 조직들의 관리자만 끌 수 있고, 여기서는 이 조직에서 빼기만 됩니다. "
            "조직의 마지막 관리자는 빼거나 끌 수 없습니다. 모든 변경은 감사 기록에 남습니다.</span></div>"
            f"<div class=secnote>{sv('lock')}<span>관리자: 구성원·설정 관리 · 처리 가능: 경보 끝내기와 완료 표시 · 보기 전용: 읽기만. "
            "비밀번호는 해시로만 저장하고, 로그인을 5번 틀리면 15분 동안 잠깁니다.</span></div>")
    return page("구성원", shell(ctx, "mem", crumb(ctx, ("구성원", None)), body))


def audit(ctx: dict, rows: list[dict]) -> str:
    items = "".join(
        f"<div class=srow2 data-role=audit data-action='{e(r['action'])}'><span class='ico {'danger' if r['action'] in ('login_fail', 'login_locked', 'account_disable') else 'n'}'>"
        f"{sv('lock' if r['action'].startswith('login') or r['action'] == 'logout' else 'users')}</span>"
        f"<span class=tx><b>{e(ACTIONS.get(r['action'], r['action']))}</b>"
        + (f" · {e(r['target'])}" if r.get("target") else "")
        + f"<small>{_when(r['ts'])}"
        + (f" · 처리한 사람 {e(r['actor'])}" if r.get("actor") and r.get("actor") != r.get("target") else "")
        + (f" · {e(r['detail'])}" if r.get("detail") else "")
        + (f" · <span class=mono>{e(r['ip'])}</span>" if r.get("ip") else "") + "</small></span></div>"
        for r in rows) or "<div class=srow2><span class=tx>기록이 없습니다.</span></div>"
    body = ("<h1>감사 기록</h1><p class=sub>이 조직 구성원의 로그인과, 이 조직에서 바뀐 구성원·권한입니다(최근 200건, 한국 시간). "
            "비밀번호·세션 값은 기록하지 않습니다.</p>"
            f"<div class='card divide' style='margin-top:16px' data-role=auditlist>{items}</div>")
    return page("감사 기록", shell(ctx, "aud", crumb(ctx, ("감사 기록", None)), body))
