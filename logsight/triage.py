"""
사건 전체를 한 번에 Claude에 보여 주고 두 가지를 받는다.

1. 오탐 재검토: 사건마다 공격인지, 정상 활동인지, 공격은 아니지만 위험한 설정인지 판정
2. 공격 연결: 규칙이 따로 나눈 사건 중 같은 공격으로 보이는 것을 묶고 순서를 설명

규칙이 만든 사건만 보낸다(원본 로그 전체는 보내지 않는다). 돌아온 근거 ref와 사건 ID가
실제 입력에 있는지 코드로 다시 검사하고, 없는 것은 버린다. 판정은 순서만 바꾼다.
사건을 지우지 않으므로 AI가 틀려도 사람이 아래쪽에서 다시 볼 수 있다.
"""
from __future__ import annotations

import json
import os
import time
from collections import Counter, defaultdict

from .checks import validate_checks
from .guard import RANK, SYSTEM_RULE, fence, find_injection

TRIAGE_MODEL = os.environ.get("LOGSIGHT_TRIAGE_MODEL", "claude-opus-5-5")
FALLBACK_MODELS = {"claude-opus-5-5", "claude-opus-5", "claude-fable-5-1", "claude-sonnet-5-5"}
VERDICTS = ["attack", "risky_not_attack", "unclear", "benign_activity"]
VERDICT_KO = {"attack": "공격", "risky_not_attack": "공격 아님·위험 설정",
              "unclear": "판단 불가", "benign_activity": "정상 활동"}

_STR = {"type": "string"}
_STRS = {"type": "array", "items": _STR}
_LEVEL = {"type": "string", "enum": ["low", "medium", "high"]}

TRIAGE_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "incidents": {
            "type": "array",
            "items": {
                "type": "object", "additionalProperties": False,
                "properties": {
                    "id": _STR,
                    "verdict": {"type": "string", "enum": VERDICTS},
                    "confidence": _LEVEL,
                    "reason": _STR,
                    "evidence": _STRS,
                },
                "required": ["id", "verdict", "confidence", "reason", "evidence"],
            },
        },
        "campaigns": {
            "type": "array",
            "items": {
                "type": "object", "additionalProperties": False,
                "properties": {
                    "incident_ids": _STRS,
                    "summary": _STR,
                    "link_reason": _STR,
                    "steps": {
                        "type": "array",
                        "items": {
                            "type": "object", "additionalProperties": False,
                            "properties": {"incident_id": _STR, "time": _STR, "what": _STR,
                                           "evidence": _STRS},
                            "required": ["incident_id", "time", "what", "evidence"],
                        },
                    },
                },
                "required": ["incident_ids", "summary", "link_reason", "steps"],
            },
        },
        "cannot_tell": _STRS,
        "next_checks": {
            "type": "array",
            "items": {
                "type": "object", "additionalProperties": False,
                "properties": {"about": _STR, "command": _STR, "purpose": _STR},
                "required": ["about", "command", "purpose"],
            },
        },
    },
    "required": ["incidents", "campaigns", "cannot_tell", "next_checks"],
}

SYSTEM = (
    "너는 AWS 로그를 보는 보안 분석가다. 입력은 규칙 기반 탐지가 만든 사건 목록이다. "
    "규칙은 행동만 보고 표시하므로, 운영자·대응팀의 정상 작업과 실제 공격이 섞여 있다.\n"
    "할 일:\n"
    "1. 사건마다 verdict를 정한다. attack: 외부 공격자의 행위. benign_activity: 계정 주인이나 "
    "운영·대응팀의 정상 작업, AWS 서비스 자체 동작. risky_not_attack: 공격은 아니지만 고쳐야 할 "
    "위험한 사용(예: 루트 계정 일상 사용). unclear: 입력만으로 판단할 수 없음.\n"
    "2. 같은 공격자가 한 것으로 보이는 사건들을 campaigns로 묶고, 무엇이 둘을 잇는지 link_reason에 "
    "적는다(같은 IP, 같은 키, 같은 인스턴스, 같은 대역과 시간 연속성 등). 공격 사건이 하나뿐이면 "
    "그 하나로 campaign을 만든다. 정상 활동 사건은 넣지 않는다.\n"
    "3. 이 로그만으로는 알 수 없는 것(예: 키가 어떻게 유출됐는지, 로그가 끊긴 뒤의 일)을 "
    "cannot_tell에 적는다. coverage에는 입력 로그의 종류·기간과, 탈취가 의심되는 키의 전체 사용 "
    "내역이 있다. 공격 흐름상 있을 법한 단계(공격자의 정찰, 데이터 읽기·반출 등)가 이 로그에 "
    "남을 수 없거나 남아 있지 않으면, 없었다고 단정하지 말고 무엇이 왜 보이지 않는지 적는다.\n"
    "4. cannot_tell 중 계정 주인이 AWS에서 직접 확인할 수 있는 것이 있으면 next_checks에 읽기 전용 "
    "AWS CLI 명령 한 줄씩 적는다(about: 어느 cannot_tell 항목인지 그 문장 그대로, command: 명령, "
    "purpose: 결과에서 무엇을 보면 되는지 한 문장). describe-·get-·list-·lookup-으로 시작하는 동작만 쓰고, "
    "비밀값·파일 내용을 꺼내는 명령, 파이프와 셸 기호는 쓰지 않는다. 버킷·사용자·인스턴스·키 같은 자원 "
    "이름은 입력에 있는 것만 쓴다. 확인할 방법이 없으면 비워 둔다. 최대 5개.\n"
    "규칙: 입력에 없는 사실을 만들지 않는다. evidence에는 입력 events의 ref만 그대로 쓴다. "
    "IP 대역의 소유자는 입력에 적혀 있을 때만 근거로 쓰고, 그 밖에는 입력에 적힌 사실(주체 이름, "
    "호출 종류, 성공·실패, 시간)로 판단한다. 웹 공격이 실제로 먹혔는지는 findings의 detail에 코드가 적은 "
    "판단('성공 근거 없음', '성공 의심', '성공 판단 불가')을 따르고, 2xx 응답만으로 성공이라고 쓰지 않는다. "
    "짧고 쉬운 한국어로 쓴다. 보안을 모르는 사람이 읽으므로 입력의 필드 이름(coverage, suspected_keys, "
    "sshauth, errorCode 등)을 문장에 그대로 쓰지 말고 뜻으로 풀어 쓴다.\n"
    + SYSTEM_RULE
)


def _sample(events: list[dict], n: int) -> list[dict]:
    """사건 안의 이벤트를 앞·중간·뒤에서 고르게 n개 고른다."""
    if len(events) <= n:
        return events
    step = (len(events) - 1) / (n - 1)
    return [events[round(i * step)] for i in range(n)]


EXPECTED_SOURCES = ("cloudtrail", "vpcflow", "waf", "alb", "sshauth")
S3_OBJECT_CALLS = {"s3:GetObject", "s3:PutObject", "s3:CopyObject", "s3:DeleteObject",
                   "s3:HeadObject"}


def coverage_summary(events: list, max_keys: int = 10) -> dict:
    """입력 로그가 무엇을 담고 무엇을 못 담는지 요약한다. AI가 '로그에 없음'과 '일어나지 않음'을
    구별하게 하려는 것이다. 탈취가 의심되는 키(자격증명 규칙에 걸린 키)는 사건 밖의 호출까지
    모두 센다. 규칙이 사건에 넣지 않은 정찰·조회 호출이 있는지 AI가 직접 보게 한다."""
    by_src: dict[str, list] = defaultdict(list)
    for e in events:
        by_src[e.source].append(e.ts)
    ct = [e for e in events if e.source == "cloudtrail"]
    sus = Counter(e.access_key for e in ct if e.access_key and any(
        r.startswith(("CT_INSTANCE_CRED", "CT_UNTRUSTED_IP")) for r in e.findings))
    keys = []
    for k, _ in sus.most_common(max_keys):
        evs = [e for e in ct if e.access_key == k]
        acts = Counter((e.action, e.outcome) for e in evs)
        keys.append({
            "access_key": k, "n_calls": len(evs),
            "first": min(e.ts for e in evs).isoformat(), "last": max(e.ts for e in evs).isoformat(),
            "src_ips": sorted({e.src_ip or "?" for e in evs})[:10],
            "calls": [{"action": a, "outcome": o, "n": n} for (a, o), n in acts.most_common(20)],
        })
    return {
        "sources": {s: {"n_events": len(ts), "first": min(ts).isoformat(), "last": max(ts).isoformat()}
                    for s, ts in sorted(by_src.items())},
        "missing_sources": [s for s in EXPECTED_SOURCES if s not in by_src],
        "cloudtrail_s3_object_calls": sum(1 for e in ct if e.action in S3_OBJECT_CALLS),
        "suspected_keys": keys,
    }


def build_triage_payload(incidents: list[dict], max_incidents: int = 30,
                         events_per_incident: int = 12, coverage: dict | None = None) -> dict:
    out = []
    for inc in incidents[:max_incidents]:
        out.append({
            "id": inc["id"], "start": inc["start"], "end": inc["end"],
            "rule_severity": inc["severity"], "stages": inc["stages"],
            "src_ips": inc["src_ips"][:10], "instances": inc["instances"][:10],
            "actors": inc["actors"][:10], "sources": inc["sources"], "n_events": inc["n_events"],
            "findings": [{k: f[k] for k in ("rule", "title", "detail", "key", "n_events")}
                         for f in inc["findings"]],
            "top_actions_nearby": inc.get("context", {}).get("top_actions", []),
            "events": fence(_sample(inc["events"], events_per_incident)),
        })
    payload = {"incidents": out, "n_incidents_total": len(incidents)}
    if coverage:
        payload["coverage"] = coverage
    return payload


# AI에 보내지 않고 규칙 판정을 그대로 두는 사건: VPC Flow 연결 기록만 근거인 '열린 관리 포트 접촉'.
# BOTSv3(2026-11-24)에서 AI는 21개 중 20개를 "로그인 성공 여부가 안 보인다"며 '판단 불가'로 미뤘고,
# 한 회차는 10개를 '공격'으로 냈다. 규칙의 방침(포트를 닫으면 된다, '위험 설정')이 비전문가에게 낫다.
RULE_ONLY_RULES = {"VPC_REMOTE_ADMIN_EXPOSED"}
RULE_ONLY_SOURCES = {"vpcflow"}


def keep_rule_verdict(inc: dict) -> bool:
    rules = {f["rule"] for f in inc.get("findings", [])}
    return bool(rules) and rules <= RULE_ONLY_RULES and set(inc.get("sources") or []) <= RULE_ONLY_SOURCES


def triage(incidents: list[dict], model: str | None = None, use_ai: bool = True,
           events: list | None = None) -> dict | None:
    """키가 없거나 AI를 끄면 None(규칙 순서 그대로). 실패해도 None과 오류를 돌려준다.
    events를 주면 로그 범위 요약(coverage)을 함께 보낸다.
    keep_rule_verdict에 맞는 사건은 보내지 않는다(규칙 판정을 그대로 쓴다. reorder의 fallback)."""
    if not incidents or not use_ai or not os.environ.get("ANTHROPIC_API_KEY"):
        return None
    kept = [i["id"] for i in incidents if keep_rule_verdict(i)]
    incidents = [i for i in incidents if not keep_rule_verdict(i)]
    if not incidents:
        return None
    coverage = coverage_summary(events) if events else None
    model = model or TRIAGE_MODEL
    t = time.time()
    sent = incidents[:MAX_INCIDENTS]
    if len(sent) <= SINGLE_CALL_MAX:
        # 사건이 적으면 예전과 똑같이 한 번에 보낸다(측정한 숫자·시연 기록과 같은 입력).
        payload = build_triage_payload(incidents, max_incidents=MAX_INCIDENTS, coverage=coverage)
        try:
            result, usage = _call_claude(payload, model)
        except Exception as exc:  # noqa: BLE001 — AI가 실패해도 규칙 결과는 그대로 쓴다
            return {"error": f"{type(exc).__name__}: {exc}"[:300], "model": model}
        result["validation"] = validate_triage(result, payload)
        result["meta"] = {"model": model, "usage": usage, "seconds": round(time.time() - t, 1),
                          "payload_chars": len(json.dumps(payload, ensure_ascii=False)),
                          "kept_rule_verdict": kept}
        return result
    return _triage_batched(incidents, sent, model, coverage, kept, t)


# 사건이 많으면 한 번에 보낸 답이 출력 한도(max_tokens)에 걸려 통째로 버려졌다(사건 20개 넘는 로그).
# 그래서 SINGLE_CALL_MAX개를 넘으면 BATCH_SIZE개씩 나눠 보내고 답을 합친다.
# 한 묶음이 실패해도 나머지 묶음의 판정은 쓰고, 실패한 묶음의 사건은 규칙 판정으로 남긴다(reorder의 fallback).
# 대가: 다른 묶음에 들어간 사건끼리는 AI가 '같은 공격'으로 잇지 못한다(campaigns는 묶음 안에서만).
MAX_INCIDENTS = 30
SINGLE_CALL_MAX = int(os.environ.get("LOGSIGHT_TRIAGE_SINGLE_MAX", "20"))
BATCH_SIZE = int(os.environ.get("LOGSIGHT_TRIAGE_BATCH", "15"))


def _triage_batched(incidents: list[dict], sent: list[dict], model: str, coverage: dict | None,
                    kept: list[str], t: float) -> dict | None:
    merged: dict = {"incidents": [], "campaigns": [], "next_checks": []}
    vals, usages, errors, chars = [], [], [], 0
    for k in range(0, len(sent), BATCH_SIZE):
        chunk = sent[k:k + BATCH_SIZE]
        payload = build_triage_payload(chunk, max_incidents=len(chunk), coverage=coverage)
        payload["n_incidents_total"] = len(incidents)
        payload["batch"] = {"index": k // BATCH_SIZE + 1,
                            "of": (len(sent) + BATCH_SIZE - 1) // BATCH_SIZE}
        chars += len(json.dumps(payload, ensure_ascii=False))
        try:
            res, usage = _call_claude(payload, model)
        except Exception as exc:  # noqa: BLE001 — 이 묶음만 규칙 판정으로 남긴다
            errors.append({"batch": payload["batch"]["index"], "ids": [i["id"] for i in chunk],
                           "error": f"{type(exc).__name__}: {exc}"[:300]})
            continue
        vals.append(validate_triage(res, payload))
        usages.append(usage)
        for key_ in ("incidents", "campaigns", "next_checks"):
            merged[key_] += res.get(key_) or []
    if not vals:
        return {"error": "; ".join(e["error"] for e in errors)[:300], "model": model,
                "batch_errors": errors}
    merged["validation"] = _merge_validation(vals, errors)
    merged["meta"] = {"model": model, "usage": _sum_usage(usages), "seconds": round(time.time() - t, 1),
                      "payload_chars": chars, "kept_rule_verdict": kept,
                      "batches": len(vals) + len(errors), "batch_errors": errors}
    return merged


def _sum_usage(usages: list[dict]) -> dict:
    out: dict = {}
    for u in usages:
        for k, v in (u or {}).items():
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                out[k] = out.get(k, 0) + v
            else:
                out.setdefault(k, v)
    return out


def _merge_validation(vals: list[dict], errors: list[dict]) -> dict:
    out = {"unknown_ids": [], "evidence_total": 0, "evidence_invalid": 0, "evidence_invalid_detail": [],
           "evidence_invalid_not_in_input": 0, "evidence_invalid_other_incident": 0,
           "incidents_without_verdict": [], "next_checks": None}
    checks = []
    for v in vals:
        for k in ("unknown_ids", "evidence_invalid_detail", "incidents_without_verdict"):
            out[k] += v.get(k) or []
        for k in ("evidence_total", "evidence_invalid", "evidence_invalid_not_in_input",
                  "evidence_invalid_other_incident"):
            out[k] += v.get(k) or 0
        if v.get("next_checks") is not None:
            checks.append(v["next_checks"])
    for e in errors:
        out["incidents_without_verdict"] += e["ids"]
    agg = {"total": 0, "kept": 0, "dropped": [], "over_limit": 0}
    for c in checks:
        for k in ("total", "kept", "over_limit"):
            agg[k] += c.get(k, 0)
        agg["dropped"] += c.get("dropped") or []
    out["next_checks"] = agg
    out["passed"] = all(v.get("passed") for v in vals) and not errors
    return out


def _call_claude(payload: dict, model: str) -> tuple[dict, dict]:
    from .aicache import cached
    return cached("triage", model, payload, lambda: _call_claude_live(payload, model))  # 시연 준비용 기록·재생(기본 꺼짐)


def _call_claude_live(payload: dict, model: str) -> tuple[dict, dict]:
    import anthropic
    from .aisend import announce

    announce("재검토", payload, model)  # 사양서 NFR-25: 보내기 전에 무엇을 얼마나 어디로

    client = anthropic.Anthropic()
    extra = {}
    if model in FALLBACK_MODELS:
        # 안전 분류기가 거절하면 서버가 다른 모델로 다시 돌린다(공격 로그는 오인되기 쉽다)
        extra = {"betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}
    resp = client.beta.messages.create(
        model=model,
        max_tokens=16000,
        system=SYSTEM,
        messages=[{"role": "user", "content":
                   "다음 사건들을 재검토하라.\n\n" + json.dumps(payload, ensure_ascii=False)}],
        output_config={"effort": "high",
                       "format": {"type": "json_schema", "schema": TRIAGE_SCHEMA}},
        **extra,
    )
    if resp.stop_reason == "refusal":
        cat = getattr(resp.stop_details, "category", None) if resp.stop_details else None
        raise RuntimeError(f"모델이 응답을 거절함(category={cat})")
    if resp.stop_reason == "max_tokens":
        raise RuntimeError("출력이 max_tokens에서 잘림")
    text = next(b.text for b in resp.content if b.type == "text")
    usage = {"input_tokens": resp.usage.input_tokens, "output_tokens": resp.usage.output_tokens,
             "served_by": resp.model}
    return json.loads(text), usage


def validate_triage(result: dict, payload: dict) -> dict:
    """없는 사건 ID와 입력에 없는 근거 ref를 걸러 낸다(결과를 고쳐 쓴다)."""
    ids = {i["id"] for i in payload["incidents"]}
    refs_of = {i["id"]: {e["ref"] for e in i["events"]} for i in payload["incidents"]}
    all_refs = set().union(*refs_of.values()) if refs_of else set()
    bad_ids, bad_refs, total_refs = [], 0, 0
    seen, verdicts = set(), []
    # 걸러 낸 근거를 남긴다. 입력의 다른 사건에 있는 줄(엉뚱한 사건에 붙임)인지,
    # 입력 어디에도 없는 줄(지어냄)인지 나눠야 측정 숫자를 바르게 쓸 수 있다.
    dropped: list[dict] = []

    def _drop(ref, where: str, owner: str | None) -> None:
        dropped.append({"where": where, "ref": ref, "owner_incident": owner,
                        "in_input": ref in all_refs,
                        "found_in": sorted(i for i, rs in refs_of.items() if ref in rs)})
    for v in result.get("incidents", []):
        if v.get("id") not in ids or v["id"] in seen:
            bad_ids.append(v.get("id"))
            continue
        seen.add(v["id"])
        ok = [r for r in v.get("evidence", []) if r in refs_of[v["id"]]]
        for r in v.get("evidence", []):
            if r not in refs_of[v["id"]]:
                _drop(r, "incident", v["id"])
        total_refs += len(v.get("evidence", []))
        bad_refs += len(v.get("evidence", [])) - len(ok)
        v["evidence"] = ok
        verdicts.append(v)
    result["incidents"] = verdicts
    camps = []
    for c in result.get("campaigns", []):
        members = [i for i in c.get("incident_ids", []) if i in ids]
        bad_ids += [i for i in c.get("incident_ids", []) if i not in ids]
        if not members:
            continue
        c["incident_ids"] = members
        for s in c.get("steps", []):
            ok = [r for r in s.get("evidence", []) if r in all_refs]
            for r in s.get("evidence", []):
                if r not in all_refs:
                    _drop(r, "campaign_step", None)
            total_refs += len(s.get("evidence", []))
            bad_refs += len(s.get("evidence", [])) - len(ok)
            s["evidence"] = ok
        camps.append(c)
    result["campaigns"] = camps
    missing = sorted(ids - seen)
    # 확인 명령 제안: 읽기 전용·셸 기호 없음·입력에 있는 자원만. 어긴 것은 버린다(checks.py).
    # 버린 제안은 근거 검증 통과 여부(passed)와 따로 센다. 제안은 판정이 아니기 때문이다.
    result["next_checks"], checks = validate_checks(result.get("next_checks") or [], payload)
    return {"unknown_ids": bad_ids, "evidence_total": total_refs, "evidence_invalid": bad_refs,
            "evidence_invalid_detail": dropped,
            "evidence_invalid_not_in_input": sum(1 for d in dropped if not d["in_input"]),
            "evidence_invalid_other_incident": sum(1 for d in dropped if d["in_input"]),
            "incidents_without_verdict": missing, "next_checks": checks,
            "passed": not bad_ids and not bad_refs and not missing}


def reorder(incidents: list[dict], result: dict | None, fallback: dict | None = None) -> list[dict]:
    """공격 → 위험 설정 → 판단 불가 → 정상 활동 순으로 정렬. 같은 판정 안에서는 규칙 순서를
    지킨다. 판정이 없는 사건은 '판단 불가'로 둔다. 사건 자체는 지우지 않는다.
    판정은 inc["verdict"]와 inc["verdict_by"]("claude" 또는 "rules")에 적는다.
    Claude 판정이면 inc["ai_verdict"]에도 같은 값을 적는다(이전 형식 호환).
    규칙이 공격으로 본 것을 AI가 낮춘 사건(guard.hold의 contested)은 '판단 불가'보다 아래로 가지 않는다.
    로그에 AI를 속이려는 문장이 있으면 inc["injection"]에 적는다(규칙 판정일 때도).
    fallback(규칙 판정)을 주면, AI에 보내지 않은 사건(점수순 상위 30개 밖)은 '판단 불가'가 아니라
    규칙 판정을 그대로 쓰고 verdict_by를 "rules"로 둔다."""
    if not result or "incidents" not in result:
        return incidents
    by = "rules" if result.get("mode") == "rules" else "claude"
    rows = {x["id"]: x for x in result["incidents"]}
    fb = {x["id"]: x for x in (fallback or {}).get("incidents", [])} if by == "claude" else {}
    for inc in incidents:
        row = rows.get(inc["id"])
        row_by = by
        if row is None and inc["id"] in fb:
            row, row_by = fb[inc["id"]], "rules"
        row = row or {}
        inc["verdict"] = row.get("verdict", "unclear")
        inc["verdict_by"] = row_by
        if row_by == "claude":
            inc["ai_verdict"] = inc["verdict"]
        else:
            inc.pop("ai_verdict", None)
        for k in ("contested", "ai_said"):
            if row.get(k):
                inc[k] = row[k]
            else:
                inc.pop(k, None)
        hits = row.get("injection") or find_injection(inc["events"])
        if hits:
            inc["injection"] = hits
        else:
            inc.pop("injection", None)

    def key(i):
        r = RANK[i["verdict"]]
        return min(r, RANK["unclear"]) if i.get("contested") else r
    return sorted(incidents, key=key)  # 안정 정렬
