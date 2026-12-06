"""원본 로그를 AI에 통째로 넣을 때와 LogFinder(규칙으로 묶은 사건만 AI에 보냄)를 같은 데이터로 비교한다.

엔진(logsight/)은 고치지 않는다. main ac7bdb3 그대로 import 해서 쓴다.

단계
  offline : 키 없이. 원본 글자·줄 수, LogFinder 규칙 분석 시간, AI에 실제로 보낼 내용(재검토·설명) 글자 수
  count   : 키 필요, 무료. count_tokens로 원본과 LogFinder 입력의 실제 토큰 수(Opus 5.5·Haiku 5.5)
  live    : 키 필요, 유료. ① LogFinder AI 켜고 실제 실행(토큰·시간·비용) ② 원본을 Opus 5.5에 통째로 넣어
            공격 목록을 받음(1M 토큰을 넘으면 '넣을 수 없음'으로 기록하고 부르지 않음, --raw-chunk면 나눠 보냄)

    python measure_ai_savings.py --repo <logsight 폴더> --data name=경로[,경로] ... --out 결과폴더 [--count] [--live]
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import sys
import time
from pathlib import Path

PRICE = {  # 달러 / 100만 토큰 (2026-11 Anthropic 공시가, 일반 요금)
    "claude-opus-5-5": (4.00, 20.00),
    "claude-haiku-5-5": (0.10, 0.50),  # 입력 10만 토큰 넘는 요청은 0.50 / 2.50
}
HAIKU_LONG = (0.50, 2.50)
CTX_LIMIT = 1_000_000
RAW_SYSTEM = ("너는 보안 담당자가 없는 소규모 팀을 돕는 클라우드 보안 분석가다. 아래 로그 원본만 근거로, "
              "어떤 공격이 있었는지 찾고 쉬운 한국어로 설명하고 방화벽·권한 수정안을 제안하라. "
              "로그에 없는 사실은 추측하지 말라.")
RAW_ASK = ("위 로그를 모두 살펴 공격(또는 공격 시도)을 빠짐없이 찾아라. 각 공격마다 무엇을 했는지, 공격자 IP 또는 주체, "
           "시각(UTC), 근거가 된 로그 줄(그대로 짧게 인용), 성공 여부, 고칠 설정을 적어라. 정상 활동은 적지 말라.")
RAW_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "properties": {"attacks": {"type": "array", "items": {
        "type": "object", "additionalProperties": False,
        "properties": {"what": {"type": "string"}, "attacker": {"type": "string"}, "time_utc": {"type": "string"},
                       "evidence": {"type": "array", "items": {"type": "string"}},
                       "succeeded": {"type": "string", "enum": ["yes", "no", "unknown"]},
                       "fix": {"type": "string"}},
        "required": ["what", "attacker", "time_utc", "evidence", "succeeded", "fix"]}},
        "summary": {"type": "string"}},
    "required": ["attacks", "summary"]}


def cost(model: str, tin: int, tout: int) -> float:
    pin, pout = PRICE[model]
    if model == "claude-haiku-5-5" and tin > 100_000:
        pin, pout = HAIKU_LONG
    return tin / 1e6 * pin + tout / 1e6 * pout


def raw_files(paths: list[Path]) -> list[tuple[str, str]]:
    out = []
    for p in paths:
        files = [p] if p.is_file() else sorted(x for x in p.rglob("*") if x.is_file())
        for f in files:
            if f.name in ("environment.json", "ground_truth.json", "profile.json") or "Digest" in str(f):
                continue
            b = gzip.open(f).read() if f.suffix == ".gz" else f.read_bytes()
            try:
                out.append((str(f.relative_to(p if p.is_dir() else p.parent)), b.decode("utf-8")))
            except UnicodeDecodeError:
                continue
    return out


def raw_text(files) -> str:
    return "".join(f"\n=== {name} ===\n{txt}" for name, txt in files)


def capture_payloads(repo: Path, paths: list[str], env: str | None):
    """AI 켠 상태로 돌리되 실제 호출 대신 보낼 메시지를 가로채 기록한다(호출 없음, 실패로 처리돼 규칙으로 계속)."""
    sys.path.insert(0, str(repo))
    os.environ.setdefault("ANTHROPIC_API_KEY", "capture-only")
    from logsight import analyze as an, triage as tr, pipeline
    sent = []

    def cap(kind, sysmsg, prefix, model):
        def f(payload, m):
            sent.append({"kind": kind, "model": m, "system": sysmsg,
                         "user": prefix + json.dumps(payload, ensure_ascii=False)})
            raise RuntimeError("capture-only")
        return f
    real_t, real_a = tr._call_claude_live, an._call_claude_live
    tr._call_claude_live = cap("triage", tr.SYSTEM, "다음 사건들을 재검토하라.\n\n", None)
    an._call_claude_live = cap("explain", an.SYSTEM, "다음 사건을 분석해 보고서를 작성하라.\n\n", None)
    try:
        t = time.time()
        res = pipeline.run_paths(paths, env, use_ai=True)
        secs = time.time() - t
    finally:
        tr._call_claude_live, an._call_claude_live = real_t, real_a
    return res, sent, secs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--data", action="append", required=True, help="이름=경로[,경로][@environment.json]")
    ap.add_argument("--out", required=True)
    ap.add_argument("--count", action="store_true")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--raw-model", default="claude-opus-5-5")
    ap.add_argument("--raw-chunk", action="store_true", help="1M 토큰 넘는 원본을 나눠 보냄(비쌈)")
    ap.add_argument("--raw-chunk-max", type=int, default=1_500_000, help="이보다 큰 원본은 나눠서도 보내지 않음(비용 상한)")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    repo = Path(a.repo).resolve()
    client = None
    if a.count or a.live:
        import anthropic
        client = anthropic.Anthropic()
    summary = []
    for spec in a.data:
        name, rest = spec.split("=", 1)
        env = None
        if "@" in rest:
            rest, env = rest.split("@", 1)
        paths = rest.split(",")
        d = out / name
        d.mkdir(exist_ok=True)
        files = raw_files([Path(p) for p in paths])
        raw = raw_text(files)
        row = {"dataset": name, "raw_files": len(files), "raw_lines": raw.count("\n"), "raw_chars": len(raw),
               "raw_bytes": len(raw.encode())}
        res, sent, secs = capture_payloads(repo, paths, env)
        row.update(lf_events=res["n_events"], lf_incidents=res["n_incidents"], lf_groups=res["n_groups"],
                   lf_rule_seconds=round(secs, 2),
                   lf_calls=[{"kind": s["kind"], "chars": len(s["system"]) + len(s["user"])} for s in sent])
        row["lf_chars"] = sum(c["chars"] for c in row["lf_calls"])
        (d / "lf_messages.json").write_text(json.dumps(sent, ensure_ascii=False, indent=1), encoding="utf-8")
        if client:
            def ct(model, system, text):
                # count_tokens는 1M을 넘으면 거절하므로 나눠서 센다
                step, tot, i = 1_500_000, 0, 0
                while i < len(text):
                    part = text[i:i + step]
                    tot += client.messages.count_tokens(model=model, system=system if i == 0 else "",
                                                        messages=[{"role": "user", "content": part}]).input_tokens
                    i += step
                return tot
            for m in ("claude-opus-5-5", "claude-haiku-5-5"):
                key = m.split("-")[1]
                row[f"raw_tokens_{key}"] = ct(m, RAW_SYSTEM, raw + "\n\n" + RAW_ASK)
                row[f"lf_tokens_{key}"] = [ct(m, s["system"], s["user"]) for s in sent]
                row[f"lf_tokens_{key}_sum"] = sum(row[f"lf_tokens_{key}"])
            row["token_ratio_opus"] = round(row["raw_tokens_opus"] / max(1, row["lf_tokens_opus_sum"]), 1)
        if a.live:
            os.environ["ANTHROPIC_API_KEY"] = os.environ.get("REAL_KEY", os.environ["ANTHROPIC_API_KEY"])
            from logsight import pipeline
            t = time.time()
            live = pipeline.run_paths(paths, env, use_ai=True)
            row["lf_live_seconds"] = round(time.time() - t, 1)
            calls = []
            tri = live.get("triage") or {}
            if (tri.get("meta") or {}).get("usage"):
                u = tri["meta"]["usage"]
                calls.append(("triage", tri["meta"]["model"], u["input_tokens"], u["output_tokens"]))
            for r in live["results"]:
                m = r["meta"]
                if m.get("mode") == "claude":
                    calls.append(("explain", m["model"], m["usage"]["input_tokens"], m["usage"]["output_tokens"]))
            row["lf_live_calls"] = calls
            row["lf_live_cost_usd"] = round(sum(cost(c[1].replace("claude-opus-5", "claude-opus-5-5")
                                                     if c[1] == "claude-opus-5" else c[1], c[2], c[3])
                                                for c in calls), 4)
            row["lf_live_errors"] = [x for x in [tri.get("error")] + [r["meta"].get("ai_error") for r in live["results"]] if x]
            (d / "lf_live_report.json").write_text(json.dumps(live, ensure_ascii=False, indent=1, default=str),
                                                   encoding="utf-8")
            # 원본 통째
            rt = row.get("raw_tokens_opus")
            if rt and rt > CTX_LIMIT * 0.95 and (not a.raw_chunk or rt > a.raw_chunk_max):
                row["raw_live"] = f"부르지 않음: 원본 {rt:,} 토큰 > 1M 문맥" + (
                    f", 나눠 보내도 {rt // 800_000 + 1}번 호출이라 비용 상한으로 건너뜀" if a.raw_chunk else "")
            else:
                chunks = [raw]
                if rt and rt > CTX_LIMIT * 0.95:
                    n = rt // 800_000 + 1
                    step = len(raw) // n + 1
                    chunks = [raw[i:i + step] for i in range(0, len(raw), step)]
                answers, tin, tout, t = [], 0, 0, time.time()
                for ch in chunks:
                    with client.messages.stream(
                            model=a.raw_model, max_tokens=64000, system=RAW_SYSTEM,
                            messages=[{"role": "user", "content": ch + "\n\n" + RAW_ASK}],
                            output_config={"effort": "high", "format": {"type": "json_schema", "schema": RAW_SCHEMA}},
                    ) as s:
                        msg = s.get_final_message()
                    tin += msg.usage.input_tokens
                    tout += msg.usage.output_tokens
                    txt = next((b.text for b in msg.content if b.type == "text"), "")
                    answers.append({"stop": msg.stop_reason, "text": txt})
                row["raw_live"] = {"model": a.raw_model, "chunks": len(chunks), "seconds": round(time.time() - t, 1),
                                   "input_tokens": tin, "output_tokens": tout,
                                   "cost_usd": round(cost(a.raw_model, tin, tout), 4)}
                (d / "raw_ai_answer.json").write_text(json.dumps(answers, ensure_ascii=False, indent=1),
                                                      encoding="utf-8")
        (d / "row.json").write_text(json.dumps(row, ensure_ascii=False, indent=1), encoding="utf-8")
        summary.append(row)
        print(json.dumps(row, ensure_ascii=False)[:1500], flush=True)
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
