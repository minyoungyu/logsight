"""
Claude와 GPT 교차 판정 측정(제품 엔진은 바꾸지 않는 실험).

같은 공방전 로그로 규칙이 만든 사건을, 제품이 Claude에 보내는 것과 글자 하나까지 같은 입력·지시문·JSON 형식으로
GPT에도 보낸다. 두 답에 같은 근거 대조(validate_triage)를 걸고 같은 정답으로 채점한 뒤,
'두 모델이 같으면 그 판정, 엇갈리면 사람에게(확인 필요)' 규칙을 썼을 때를 계산한다.

  set ANTHROPIC_API_KEY=... & set OPENAI_API_KEY=...
  pip install openai
  python scripts/cross_check_gpt.py --runs 3 --gpt-model gpt-6.2-sol --out reports/cross_check_2026-12-10

결과: <out>/run{n}.json(두 모델 답·채점), <out>/summary.json, 화면에 요약 표.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts" / "ctf"))

from logsight import triage as tr  # noqa: E402
import eval_gongbang as ev  # noqa: E402

# 사람이 읽는 가격표(100만 토큰당 달러, 2026-12-10 가격 비교 사이트 기준). 실제 청구는 각 회사 콘솔이 기준이다.
PRICE = {"gpt-6.2-sol": (2.0, 10.0), "gpt-6.2-astra": (8.0, 40.0), "gpt-6-luna": (0.10, 0.50)}


def call_gpt(payload: dict, model: str) -> tuple[dict, dict]:
    from openai import OpenAI
    client = OpenAI()
    user = "다음 사건들을 재검토하라.\n\n" + json.dumps(payload, ensure_ascii=False)
    resp = client.chat.completions.create(
        model=model,
        messages=[{"role": "system", "content": tr.SYSTEM}, {"role": "user", "content": user}],
        response_format={"type": "json_schema",
                         "json_schema": {"name": "triage", "schema": tr.TRIAGE_SCHEMA, "strict": True}},
    )
    ch = resp.choices[0]
    if ch.finish_reason == "length":
        raise RuntimeError("출력이 길이 한도에서 잘림")
    if getattr(ch.message, "refusal", None):
        raise RuntimeError(f"모델이 응답을 거절함: {ch.message.refusal}")
    u = resp.usage
    return json.loads(ch.message.content), {"input_tokens": u.prompt_tokens, "output_tokens": u.completion_tokens,
                                            "served_by": resp.model}


def one_run(data: Path, gt: dict, env: dict | None, gpt_model: str, claude_model: str | None) -> dict:
    t = time.time()
    claude = ev.evaluate(data, gt, use_ai=True, model=claude_model, env=env)["ai_triage"]
    t_claude = round(time.time() - t, 1)
    t = time.time()
    with mock.patch.object(tr, "_call_claude", side_effect=call_gpt):
        gpt = ev.evaluate(data, gt, use_ai=True, model=gpt_model, env=env)["ai_triage"]
    t_gpt = round(time.time() - t, 1)
    return {"claude": claude, "gpt": gpt, "seconds": {"claude": t_claude, "gpt": t_gpt},
            "cross": cross(claude, gpt)}


def cross(c: dict, g: dict) -> dict:
    """두 모델이 같은 판정이면 그대로, 다르면 사람에게. 정답과 비교해 막은 오판·늘어난 확인을 센다."""
    if not (c.get("ran") and g.get("ran")):
        return {"ran": False}
    gv = {r["id"]: r for r in g["verdicts"]}
    rows, auto_ok, auto_wrong, to_human, prevented, extra = [], 0, 0, 0, 0, 0
    for r in c["verdicts"]:
        o = gv.get(r["id"], {"verdict": "unclear", "correct": False})
        same = r["verdict"] == o["verdict"]
        if same:
            auto_ok += r["correct"]
            auto_wrong += not r["correct"]
        else:
            to_human += 1
            prevented += not r["correct"]   # Claude 혼자였으면 틀렸을 판정
            extra += r["correct"]           # Claude가 맞았는데 사람이 한 번 더 보게 된 것
        rows.append({"id": r["id"], "is_attack": r["is_attack"], "claude": r["verdict"], "gpt": o["verdict"],
                     "agree": same})
    n = len(c["verdicts"])
    return {"ran": True, "n": n, "agree": n - to_human, "to_human": to_human,
            "auto_correct": auto_ok, "auto_wrong": auto_wrong,
            "claude_errors_caught": prevented, "extra_human_checks": extra, "rows": rows}


def cost(usage: dict, model: str) -> float | None:
    p = PRICE.get(model)
    if not p or not usage:
        return None
    return round(usage.get("input_tokens", 0) / 1e6 * p[0] + usage.get("output_tokens", 0) / 1e6 * p[1], 4)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/gongbang")
    ap.add_argument("--gt", default="reports/ctf/gongbang_ground_truth.json")
    ap.add_argument("--env", help="정상 작업 목록(known_activity)이 든 설정 파일")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--gpt-model", default=os.environ.get("CROSS_GPT_MODEL", "gpt-6.2-sol"))
    ap.add_argument("--claude-model", default=None)
    ap.add_argument("--out", default="reports/cross_check_2026-12-10")
    a = ap.parse_args()
    for k in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
        if not os.environ.get(k):
            sys.exit(f"{k} 환경변수가 없습니다.")
    gt = json.loads(Path(a.gt).read_text(encoding="utf-8"))
    env = json.loads(Path(a.env).read_text(encoding="utf-8")) if a.env else None
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    runs = []
    for n in range(1, a.runs + 1):
        r = one_run(Path(a.data), gt, env, a.gpt_model, a.claude_model)
        (out / f"run{n}.json").write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
        runs.append(r)
        c, g, x = r["claude"], r["gpt"], r["cross"]
        print(f"[{n}회] Claude {c.get('verdict_accuracy')}  GPT {g.get('verdict_accuracy') or g.get('error')}  "
              f"일치 {x.get('agree')}/{x.get('n')}  사람에게 {x.get('to_human')}  막은 오판 {x.get('claude_errors_caught')}  "
              f"GPT 근거 걸러냄 {g.get('validation', {}).get('evidence_invalid')}/{g.get('validation', {}).get('evidence_total')}")
    summary = {
        "data": a.data, "gpt_model": a.gpt_model, "runs": len(runs),
        "claude_accuracy": [r["claude"].get("verdict_accuracy") for r in runs],
        "gpt_accuracy": [r["gpt"].get("verdict_accuracy") or r["gpt"].get("error") for r in runs],
        "agree": [r["cross"].get("agree") for r in runs],
        "to_human": [r["cross"].get("to_human") for r in runs],
        "auto_wrong": [r["cross"].get("auto_wrong") for r in runs],
        "claude_errors_caught": [r["cross"].get("claude_errors_caught") for r in runs],
        "extra_human_checks": [r["cross"].get("extra_human_checks") for r in runs],
        "gpt_evidence_invalid": [r["gpt"].get("validation", {}).get("evidence_invalid") for r in runs],
        "gpt_evidence_total": [r["gpt"].get("validation", {}).get("evidence_total") for r in runs],
        "claude_evidence_invalid": [r["claude"].get("validation", {}).get("evidence_invalid") for r in runs],
        "gpt_usage": [r["gpt"].get("usage") for r in runs],
        "gpt_cost_usd_est": [cost(r["gpt"].get("usage"), a.gpt_model) for r in runs],
        "claude_usage": [r["claude"].get("usage") for r in runs],
        "seconds": [r["seconds"] for r in runs],
    }
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
