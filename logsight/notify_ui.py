"""
대시보드 '설정 > 알림'에서 관리자가 켜고 끄는 알림 채널(디스코드·Gmail).

조직 경보 폴더에 `.notify_ui.json` 하나로 저장한다. 대시보드(app.py)가 쓰고, 경보 감시(alert.py watch)가
보고서를 만든 뒤 이 파일을 다시 읽어 켜진 채널로 보낸다. 그래서 화면에서 바꾸면 다음 경보부터 바로 적용된다.
서버 설정 파일(notify.json)의 채널은 그대로 두고, 여기서 켠 채널을 더해서 보낸다.

비밀값(디스코드 웹훅 주소, Gmail 앱 비밀번호)은 이 파일에만 두고(이 컴퓨터 사용자만 읽기·쓰기),
화면에는 끝 4자리만 보인다. 빈칸으로 저장하면 예전 값을 그대로 둔다.
보내는 곳은 디스코드 웹훅 주소와 smtp.gmail.com으로만 고정한다(화면 입력으로 아무 주소에나 요청을 보내지 못하게).
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

FILE = ".notify_ui.json"
GMAIL_HOST, GMAIL_PORT = "smtp.gmail.com", 587
SEVS = ("low", "medium", "high")
MAX_TO = 10
DISCORD_RE = re.compile(r"^https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/webhooks/\d{5,25}/[A-Za-z0-9_\-]{20,100}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}$")
CHANNEL_KO = {"discord": "디스코드", "email": "Gmail"}


class SettingsError(ValueError):
    """사람에게 그대로 보여 줄 수 있는 이유."""


def _empty() -> dict:
    return {"discord": {"enabled": False, "url": "", "min_severity": "low"},
            "email": {"enabled": False, "user": "", "password": "", "to": [], "min_severity": "low"}}


def load(root: str | Path) -> dict:
    """저장된 설정. 파일이 없거나 깨졌으면 둘 다 꺼진 기본값."""
    d = _empty()
    try:
        raw = json.loads((Path(root) / FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return d
    if not isinstance(raw, dict):
        return d
    for k in ("discord", "email"):
        if isinstance(raw.get(k), dict):
            d[k].update({x: raw[k][x] for x in d[k] if x in raw[k]})
    for k in ("updated_at", "updated_by"):
        if raw.get(k):
            d[k] = str(raw[k])
    return d


def save(root: str | Path, data: dict) -> None:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    tmp = root / (FILE + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.replace(tmp, root / FILE)


def _sev(v: str) -> str:
    return v if v in SEVS else "low"


def _on(v) -> bool:
    return str(v or "") in ("1", "on", "true")


def update(root: str | Path, form: dict, by: str | None = None) -> tuple[dict, str]:
    """화면 입력(form)을 검사해 저장한다. 돌려주는 것: (새 설정, 감사 기록용 한 줄). 틀리면 SettingsError."""
    cur = load(root)
    dc, em = dict(cur["discord"]), dict(cur["email"])

    url = str(form.get("discord_url") or "").strip()
    if url:
        if not DISCORD_RE.match(url):
            raise SettingsError("디스코드 웹훅 주소 형식이 아닙니다. 채널 설정 → 연동 → 웹후크에서 복사한 https://discord.com/api/webhooks/… 주소를 넣으세요.")
        dc["url"] = url
    dc["enabled"] = _on(form.get("discord_on"))
    dc["min_severity"] = _sev(str(form.get("discord_min") or ""))
    if dc["enabled"] and not dc["url"]:
        raise SettingsError("디스코드를 켜려면 웹훅 주소가 필요합니다.")

    user = str(form.get("email_user") or "").strip()
    if user:
        if not EMAIL_RE.match(user):
            raise SettingsError("보내는 Gmail 주소 형식이 아닙니다.")
        em["user"] = user
    pw = re.sub(r"\s+", "", str(form.get("email_password") or ""))
    if pw:
        if not re.fullmatch(r"[A-Za-z]{16}", pw):
            raise SettingsError("Gmail 앱 비밀번호는 영문 16자입니다(구글 계정 → 보안 → 앱 비밀번호에서 만든 값, 띄어쓰기는 빼도 됩니다). 평소 로그인 비밀번호는 쓸 수 없습니다.")
        em["password"] = pw
    to_raw = form.get("email_to")
    if to_raw is not None and str(to_raw).strip():
        to = [t.strip() for t in re.split(r"[,\s;]+", str(to_raw)) if t.strip()]
        bad = [t for t in to if not EMAIL_RE.match(t)]
        if bad:
            raise SettingsError(f"받는 사람 주소 형식이 아닙니다: {bad[0][:60]}")
        if len(to) > MAX_TO:
            raise SettingsError(f"받는 사람은 {MAX_TO}명까지입니다.")
        em["to"] = list(dict.fromkeys(to))
    em["enabled"] = _on(form.get("email_on"))
    em["min_severity"] = _sev(str(form.get("email_min") or ""))
    if em["enabled"] and not (em["user"] and em["password"] and em["to"]):
        raise SettingsError("Gmail을 켜려면 보내는 Gmail 주소, 앱 비밀번호, 받는 사람이 모두 필요합니다.")

    new = {"discord": dc, "email": em, "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "updated_by": by or ""}
    save(root, new)
    note = (f"디스코드 {'켬' if dc['enabled'] else '끔'}" + (" (주소 바꿈)" if url and url != cur['discord']['url'] else "")
            + f" · Gmail {'켬' if em['enabled'] else '끔'}" + (f" (받는 사람 {len(em['to'])}명)" if em["enabled"] else ""))
    return new, note


def channel(data: dict, kind: str) -> dict | None:
    """notify.send_all이 받는 채널 한 개. 값이 모자라면 None."""
    if kind == "discord":
        d = data["discord"]
        return {"type": "discord", "name": "디스코드(화면 설정)", "url": d["url"], "min_severity": d["min_severity"]} if d["url"] else None
    if kind == "email":
        m = data["email"]
        if not (m["user"] and m["password"] and m["to"]):
            return None
        return {"type": "email", "name": "Gmail(화면 설정)", "smtp_host": GMAIL_HOST, "smtp_port": GMAIL_PORT, "starttls": True,
                "user": m["user"], "password": m["password"], "from": m["user"], "to": list(m["to"]),
                "min_severity": m["min_severity"]}
    return None


def channels(root: str | Path) -> list[dict]:
    """켜진 채널만. 경보 감시가 보고서를 만든 뒤 부른다.
    공개 체험 서버(LOGSIGHT_TRIAL=1)에서는 아무 채널도 돌려주지 않는다: 누구나 만든 체험 조직이 '테스트 실행'으로
    남의 디스코드·메일에 실제 메시지를 보내지 못하게(저장·켜고 끄기 화면은 그대로 해 볼 수 있다)."""
    from . import trial
    if trial.enabled():
        return []
    data = load(root)
    return [c for k in ("discord", "email") if data[k]["enabled"] for c in [channel(data, k)] if c]


def tail(s: str, n: int = 4) -> str:
    return ("…" + s[-n:]) if s else ""


def public(data: dict) -> dict:
    """화면에 보여도 되는 값(비밀값은 끝 4자리만)."""
    d, m = data["discord"], data["email"]
    return {"discord": {"enabled": d["enabled"], "saved": bool(d["url"]), "hint": tail(d["url"]), "min_severity": d["min_severity"]},
            "email": {"enabled": m["enabled"], "user": m["user"], "pw_saved": bool(m["password"]), "to": m["to"],
                      "min_severity": m["min_severity"]},
            "updated_at": data.get("updated_at", ""), "updated_by": data.get("updated_by", "")}
