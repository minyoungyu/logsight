"""
AI 답 기록·재생(시연 준비용). 환경변수 LOGSIGHT_AI_CACHE에 폴더를 주면, AI에 보내는 내용(종류·모델·보낼 값)이
글자 하나까지 같을 때 그 폴더에 저장한 예전 AI 답을 다시 쓴다. 처음 보는 내용이면 실제로 AI를 부르고 답을 저장한다.

쓰는 곳: 무대 시연(scripts/stage_demo.py)이 시작할 때 같은 공격 입력으로 AI를 미리 한 번 돌려 두면,
무대에서 버튼을 누른 뒤 2차 AI 판정이 몇 분이 아니라 바로 뜬다. 답은 실제 AI 답이고 입력이 같을 때만 쓰므로
다른 입력에 엉뚱한 답이 붙지 않는다. 다시 쓴 답에는 usage.cache = "hit"를 남긴다.
환경변수가 없으면(기본) 아무 일도 하지 않는다.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Callable

ENV = "LOGSIGHT_AI_CACHE"


def key(kind: str, model: str | None, payload: Any) -> str:
    raw = json.dumps([kind, model, payload], ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def cached(kind: str, model: str | None, payload: Any, call: Callable[[], Any]) -> Any:
    folder = os.environ.get(ENV)
    if not folder:
        return call()
    d = Path(folder)
    p = d / f"{kind}_{key(kind, model, payload)[:32]}.json"
    try:
        v = json.loads(p.read_text(encoding="utf-8"))["value"]
        if isinstance(v, list) and len(v) == 2 and isinstance(v[1], dict):  # (결과, 사용량) 꼴
            return v[0], {**v[1], "cache": "hit"}
        return v
    except (OSError, ValueError, KeyError):
        pass
    v = call()
    try:
        d.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".ai_", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"kind": kind, "model": model, "value": v}, f, ensure_ascii=False)
        os.replace(tmp, p)
    except OSError:
        pass  # 저장 실패는 답을 쓰는 데 지장 없음
    return v


def hits(folder: str | Path | None = None) -> int:
    """저장된 답 수(시연 준비가 끝났는지 보는 데 쓴다)."""
    d = Path(folder or os.environ.get(ENV) or "")
    return len(list(d.glob("*.json"))) if str(d) and d.is_dir() else 0
