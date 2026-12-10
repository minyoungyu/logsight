"""큰 로그: 사건이 많으면 나눠 보내고 답을 합친다(출력 한도에 걸려 AI 판정이 통째로 버려지던 문제)."""
from unittest import mock

from logsight import triage


def _inc(n):
    ev = [{"ref": f"f.log:{n}", "ts": "2026-12-01T00:00:00Z", "src": "web", "msg": "x"}]
    return {"id": f"INC-{n:03d}", "start": "s", "end": "e", "severity": "high", "stages": ["initial-access"],
            "src_ips": ["198.51.100.1"], "instances": [], "actors": [], "sources": ["web"], "n_events": 1,
            "findings": [{"rule": "WEB_X", "title": "t", "detail": "d", "key": "k", "n_events": 1}],
            "events": ev}


def _fake(calls, fail_batch=None):
    def call(payload, model):
        calls.append(payload)
        if fail_batch and payload.get("batch", {}).get("index") == fail_batch:
            raise RuntimeError("출력이 max_tokens에서 잘림")
        rows = [{"id": i["id"], "verdict": "attack", "confidence": "high", "reason": "r",
                 "evidence": [i["events"][0]["ref"]]} for i in payload["incidents"]]
        return {"incidents": rows, "campaigns": [], "next_checks": []}, {"input_tokens": 10, "output_tokens": 5}
    return call


def test_small_log_single_call_same_as_before(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    calls = []
    with mock.patch.object(triage, "_call_claude", side_effect=_fake(calls)):
        r = triage.triage([_inc(i) for i in range(1, 19)])
    assert len(calls) == 1 and "batch" not in calls[0]
    assert len(r["incidents"]) == 18 and r["validation"]["passed"]


def test_big_log_split_and_merged(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    calls = []
    with mock.patch.object(triage, "_call_claude", side_effect=_fake(calls)):
        r = triage.triage([_inc(i) for i in range(1, 26)])
    assert [c["batch"]["index"] for c in calls] == [1, 2]
    assert [len(c["incidents"]) for c in calls] == [15, 10]
    assert len(r["incidents"]) == 25 and r["validation"]["passed"]
    assert r["meta"]["batches"] == 2 and r["meta"]["usage"]["input_tokens"] == 20
    assert r["validation"]["evidence_total"] == 25


def test_one_batch_fails_others_kept(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    calls = []
    incs = [_inc(i) for i in range(1, 26)]
    with mock.patch.object(triage, "_call_claude", side_effect=_fake(calls, fail_batch=2)):
        r = triage.triage(incs)
    assert len(r["incidents"]) == 15
    assert not r["validation"]["passed"]
    assert len(r["validation"]["incidents_without_verdict"]) == 10
    # 실패한 묶음 사건은 규칙 판정(fallback)으로 남는다
    fb = {"incidents": [{"id": i["id"], "verdict": "risky_not_attack"} for i in incs]}
    out = triage.reorder([dict(i) for i in incs], r, fallback=fb)
    by = {i["id"]: i["verdict_by"] for i in out}
    assert by["INC-001"] == "claude" and by["INC-020"] == "rules"


def test_all_batches_fail_returns_error(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    with mock.patch.object(triage, "_call_claude", side_effect=RuntimeError("down")):
        r = triage.triage([_inc(i) for i in range(1, 26)])
    assert "error" in r and len(r["batch_errors"]) == 2
