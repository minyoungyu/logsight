"""
대시보드 '설정 > 자동 격리'에서 조직 관리자가 고르는 자동 격리 상태(끔 · 시험 모드 · 서버 설정 따름).

조직 경보 폴더에 `.respond_ui.json` 하나로 저장한다. 경보 감시(alert.py)가 경보마다, 그리고 마감 처리 때마다 다시 읽는다.
화면에서는 **끔**과 **시험 모드(실제로 막지 않고 기록만)**만 고를 수 있다. 실제 차단(enforce)은 서버 관리자가
서버 설정 파일(respond.json, `--respond`)에서 켰을 때만 되고, 화면은 그것을 '서버 설정 따름'으로 고르거나 더 안전한 쪽
(시험 모드·끔)으로 낮출 수만 있다. 격리 대상을 고르는 규칙과 조치(respond.py)는 그대로다.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

FILE = ".respond_ui.json"
MODES = ("off", "dry-run", "server")
MODE_KO = {"off": "끔", "dry-run": "시험 모드", "server": "서버 설정 따름"}
STATUS_KO = {"pending": "확인 기다리는 중", "acknowledged": "사람이 확인함(격리 안 함)", "dry-run": "시험 모드 기록(실제로 막지 않음)",
             "executed": "격리함", "stopped": "끄는 스위치로 멈춤", "nothing": "격리할 것 없음"}
OP_KO = {"deactivate_key": "새로 만들어진 접속 키 끄기", "deny_user": "새로 만들어진 사용자 차단",
         "deny_role": "새로 만들어진 역할 차단", "revoke_ingress": "새로 열린 방화벽 규칙 닫기"}


class SettingsError(ValueError):
    """사람에게 그대로 보여 줄 수 있는 이유."""


def load(root: str | Path) -> dict:
    try:
        raw = json.loads((Path(root) / FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return raw if isinstance(raw, dict) and raw.get("mode") in MODES else {}


def mode(root: str | Path, server: str | None) -> str:
    """지금 이 조직에 적용되는 선택. 화면에서 고른 적이 없으면: 서버 설정이 있으면 그것을 따르고, 없으면 끔(전과 같다)."""
    m = load(root).get("mode")
    if m == "server" and not server:
        return "off"
    return m or ("server" if server else "off")


def update(root: str | Path, form: dict, server: str | None, by: str | None = None) -> tuple[dict, str]:
    m = str(form.get("respond_mode") or "")
    if m not in MODES:
        raise SettingsError("고를 수 있는 값이 아닙니다.")
    if m == "server" and not server:
        raise SettingsError("서버에 자동 격리 설정 파일이 없습니다. 실제 차단은 서버 관리자가 서버 설정에서 켜야 합니다.")
    new = {"mode": m, "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "updated_by": by or ""}
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    tmp = root / (FILE + ".tmp")
    tmp.write_text(json.dumps(new, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, root / FILE)
    return new, f"자동 격리 {MODE_KO[m]}"


def effective(root: str | Path, server: str | None):
    """이 조직 경보에 쓸 respond.Config. 끔이면 None.
    시험 모드: 서버 설정이 있으면 그 설정(기준선·허용 목록)을 쓰되 mode만 dry-run으로 낮춘다. 없으면 조직 폴더 안의
    기준선·허용 목록(없으면 빈 것)으로 dry-run. 화면 선택으로 enforce가 되는 길은 없다."""
    from . import respond as rs
    m = mode(root, server)
    if m == "off":
        return None
    if server:
        cfg = rs.Config.load(server)
    else:
        d = Path(root) / ".respond"
        cfg = rs.Config(baseline=str(d / "baseline.json"), allowlist=str(d / "allowlist.json"), stop_file=str(d / "STOP"))
    if m == "dry-run":
        cfg.mode = "dry-run"
    return cfg


def read(folder: str | Path) -> dict | None:
    """경보 폴더의 자동 격리 기록(response.json). 없으면 None."""
    try:
        d = json.loads((Path(folder) / "response.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return d if isinstance(d, dict) and d.get("status") else None


def recent(root: str | Path, n: int = 5) -> list[dict]:
    """최근 경보의 자동 격리 기록 n개(새것부터). 화면 표시용 요약."""
    out = []
    for p in sorted(Path(root).glob("*/response.json"), reverse=True):
        d = read(p.parent)
        if not d or d["status"] == "nothing":
            continue
        out.append({"folder": p.parent.name, "status": d["status"], "mode": d.get("mode"), "n": len(d.get("actions") or []),
                    "deadline": d.get("deadline"), "created": d.get("created"), "ack": d.get("ack")})
        if len(out) >= n:
            break
    return out


def public(root: str | Path, server: str | None) -> dict:
    from . import respond as rs
    st = load(root)
    server_mode = None
    if server:
        try:
            server_mode = rs.Config.load(server).mode
        except (OSError, ValueError):
            server_mode = None
    cfg = effective(root, server if server_mode else None)
    return {"mode": mode(root, server if server_mode else None), "server": bool(server_mode), "server_mode": server_mode,
            "effective": cfg.mode if cfg else "off", "deadline_min": cfg.deadline_min if cfg else rs.Config().deadline_min,
            "min_severity": cfg.min_severity if cfg else rs.Config().min_severity,
            "updated_at": st.get("updated_at", ""), "updated_by": st.get("updated_by", ""), "recent": recent(root)}
