"""
대시보드 '설정 > AI 연결'에서 관리자가 넣는 조직별 Claude API 키(2차 AI 판정용).

조직 경보 폴더에 `.ai_ui.json` 하나로 저장한다(이 컴퓨터 사용자만 읽기·쓰기). 대시보드(app.py)가 쓰고,
경보 감시(alert.py)가 경보마다 다시 읽는다. 그래서 화면에서 바꾸면 다음 경보부터 바로 적용된다.
켜 두면 그 조직의 경보는 1차 규칙 보고서를 낸 뒤 이 키로 2차 AI 판정을 돌린다. 꺼 두거나 키가 없으면
전과 같이 서버 환경변수(ANTHROPIC_API_KEY)만 본다.

키는 화면에 끝 4자리만 보인다. 빈칸으로 저장하면 예전 키를 그대로 둔다. 보내는 곳은 Anthropic API 하나뿐이다.
AI 호출 코드(analyze·triage)는 환경변수에서 키를 읽으므로, `use_key`가 잠금을 잡고 그동안만 환경변수를 바꿔 준다
(조직이 여럿이어도 다른 조직의 키로 호출되지 않게 AI 호출을 한 번에 하나씩만 돌린다).
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from contextlib import contextmanager
from pathlib import Path

FILE = ".ai_ui.json"
ENV = "ANTHROPIC_API_KEY"
KEY_RE = re.compile(r"^sk-ant-[A-Za-z0-9_\-]{20,300}$")
_LOCK = threading.RLock()


class SettingsError(ValueError):
    """사람에게 그대로 보여 줄 수 있는 이유."""


def load(root: str | Path) -> dict:
    d = {"enabled": False, "key": ""}
    try:
        raw = json.loads((Path(root) / FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return d
    if isinstance(raw, dict):
        d["enabled"] = bool(raw.get("enabled"))
        d["key"] = str(raw.get("key") or "")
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


def update(root: str | Path, form: dict, by: str | None = None) -> tuple[dict, str]:
    """화면 입력을 검사해 저장한다. 돌려주는 것: (새 설정, 감사 기록용 한 줄 — 키 값은 넣지 않는다)."""
    from . import trial
    if trial.enabled():
        raise SettingsError("공개 체험 서버에는 API 키를 저장하지 않습니다. 직접 설치한 서버에서 넣어 주세요.")
    cur = load(root)
    key = re.sub(r"\s+", "", str(form.get("ai_key") or ""))
    changed = False
    if str(form.get("ai_forget") or "") in ("1", "on", "true"):
        cur["key"], changed = "", bool(cur["key"])
    elif key:
        if not KEY_RE.match(key):
            raise SettingsError("Claude API 키 형식이 아닙니다. Anthropic 콘솔(console.anthropic.com) → API Keys에서 만든 sk-ant-… 로 시작하는 키를 넣으세요.")
        changed = key != cur["key"]
        cur["key"] = key
    on = str(form.get("ai_on") or "") in ("1", "on", "true")
    if on and not cur["key"]:
        raise SettingsError("AI 연결을 켜려면 Claude API 키가 필요합니다.")
    new = {"enabled": on, "key": cur["key"], "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "updated_by": by or ""}
    save(root, new)
    return new, f"AI 연결 {'켬' if on else '끔'}" + (" (키 바꿈)" if changed and new["key"] else " (키 지움)" if changed else "")


def key_for(root: str | Path) -> str | None:
    """이 조직이 켜 둔 키. 없거나 꺼졌거나 공개 체험 서버면 None."""
    from . import trial
    if trial.enabled():
        return None
    d = load(root)
    return d["key"] if d["enabled"] and d["key"] else None


def public(data: dict) -> dict:
    """화면에 보여도 되는 값(키는 끝 4자리만)."""
    k = data.get("key") or ""
    return {"enabled": bool(data.get("enabled")), "saved": bool(k), "hint": ("…" + k[-4:]) if k else "",
            "updated_at": data.get("updated_at", ""), "updated_by": data.get("updated_by", "")}


@contextmanager
def use_key(root: str | Path | None):
    """AI 호출 구간을 감싼다. 조직 키가 있으면 그동안만 환경변수에 넣고, 끝나면 원래 값으로 되돌린다.
    조직 키가 없어도 잠금은 잡는다(다른 조직의 키가 들어가 있는 사이에 호출되지 않게)."""
    with _LOCK:
        key = key_for(root) if root is not None else None
        if not key:
            yield False
            return
        old = os.environ.get(ENV)
        os.environ[ENV] = key
        try:
            yield True
        finally:
            if old is None:
                os.environ.pop(ENV, None)
            else:
                os.environ[ENV] = old


def test(key: str, model: str | None = None) -> tuple[bool, str]:
    """키로 아주 짧은 요청을 한 번 보내 본다. 돌려주는 것: (성공 여부, 사람에게 보일 이유)."""
    try:
        import anthropic
    except ImportError:
        return False, "서버에 anthropic 패키지가 없습니다"
    from .analyze import DEFAULT_MODEL
    try:
        anthropic.Anthropic(api_key=key, max_retries=0, timeout=20).messages.create(
            model=model or DEFAULT_MODEL, max_tokens=1, messages=[{"role": "user", "content": "ok"}])
        return True, ""
    except anthropic.AuthenticationError:
        return False, "키가 맞지 않거나 꺼진 키입니다"
    except anthropic.PermissionDeniedError:
        return False, "이 키로는 쓸 수 없습니다(권한 없음)"
    except anthropic.RateLimitError:
        return False, "키는 맞지만 지금 사용 한도에 걸렸습니다. 결제·한도를 확인하세요"
    except anthropic.APIConnectionError:
        return False, "Anthropic에 연결하지 못했습니다(서버의 인터넷 연결 확인)"
    except Exception as exc:  # noqa: BLE001 — 이유를 이름으로만 보여 준다(키·본문은 넣지 않는다)
        return False, type(exc).__name__
