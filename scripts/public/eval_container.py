#!/usr/bin/env python3
"""컨테이너·쿠버네티스 영역을 남이 만든 공개 데이터로 잰다(S10).

  python scripts/public/eval_container.py --pa <panther-analysis> --falco <falco 0.32.2> \\
      --splunk <받아 둔 attack_data 파일 폴더> --elastic <elastic/integrations> --out reports/public/s10/<이름>.json

데이터(원문은 저장소에 넣지 않는다. 결과에는 시험 이름·기대값·걸린 규칙만 적는다):
- panther: panther-analysis(Apache-2.0)의 rules/kubernetes_rules, rules/aws_eks_rules 시험 이벤트.
  규칙 파일 이름 sha256 첫 바이트가 짝수면 A(개발용), 홀수면 B(처음 보는 데이터). eval_panther.py와 같은 나눔.
  EKS 형식과 AKS로 감싼 형식만 넣는다(GKE 형식은 AWS가 아니고 구조가 달라 뺀다).
- falco: falcosecurity/falco 0.32.2(Apache-2.0)의 test/trace_files/k8s_audit 감사 기록.
  기대값은 falco_k8s_audit_tests.yaml에서 기본 규칙 파일로 돌린 시험의 detect 값.
- splunk: splunk/attack_data(Apache-2.0)의 쿠버네티스·ECR·Lambda 표본(모두 공격 재현).
- elastic: elastic/integrations(Elastic License 2.0, 저장소에 복사하지 않음)의 Falco 경보·쿠버네티스 감사·GuardDuty 시험 로그.

시험 하나(이벤트 한 건 또는 파일 하나)만 LogFinder에 넣는다. 여러 건이 모여야 걸리는 규칙(비밀값 연속 조회,
거부 연속)은 한 건짜리 시험에서 불리하다(한계로 적는다).
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from logsight.detect import run_detections  # noqa: E402
from logsight.maturity import experimental_rules  # noqa: E402
from logsight.normalize import PARSERS, detect_kind  # noqa: E402

EXP = experimental_rules()
MEDIUM_UP = {"Medium", "High", "Critical"}


def half_of(stem: str) -> str:
    return "A" if hashlib.sha256(stem.encode()).digest()[0] % 2 == 0 else "B"


def wilson(k: int, n: int) -> list[float] | None:
    if not n:
        return None
    z, p = 1.96, k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round((c - h) / d, 4), round((c + h) / d, 4)]


def flag_text(text: str, name: str, kind: str | None = None) -> tuple[list[str], int, str | None]:
    kind = kind or detect_kind(name, text)
    if not kind:
        return [], 0, None
    evs = PARSERS[kind](text, name=name)
    rules = sorted({f.rule for f in run_detections(evs, {})} - EXP) if evs else []
    return rules, len(evs), kind


def _git(repo: Path) -> str:
    try:
        return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    except Exception:
        return ""


def panther(pa: Path, half: str | None) -> list[dict]:
    items = []
    for d in ("aws_eks_rules", "kubernetes_rules"):
        for f in sorted((pa / "rules" / d).glob("*.yml")):
            if half and half_of(f.stem) != half:
                continue
            y = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
            if y.get("AnalysisType") != "rule" or y.get("Enabled") is False:
                continue
            for t in y.get("Tests") or []:
                log = t.get("Log")
                if not isinstance(log, dict):
                    continue
                if "protoPayload" in log:
                    fmt = "gke"
                elif isinstance((log.get("properties") or {}).get("log"), str):
                    fmt = "aks"
                else:
                    fmt = "eks"
                if fmt == "gke":
                    continue
                rec = copy.deepcopy(log)
                if fmt == "eks":
                    rec.setdefault("requestReceivedTimestamp", "2026-01-01T00:00:00Z")
                else:
                    inner = json.loads(rec["properties"]["log"])
                    inner.setdefault("requestReceivedTimestamp", "2026-01-01T00:00:00Z")
                    rec["properties"]["log"] = json.dumps(inner)
                rules, n, _ = flag_text(json.dumps(rec, default=str), "panther.json", "k8saudit")
                items.append({"set": f"panther_{half_of(f.stem)}", "group": f.stem, "severity": y.get("Severity"),
                              "threshold": y.get("Threshold") or 1, "format": fmt, "name": t.get("Name"),
                              "expected": bool(t.get("ExpectedResult")), "events": n, "rules": rules})
    return items


def falco_traces(repo: Path) -> list[dict]:
    """기본 규칙 파일(k8s_audit_rules.yaml)만 쓴 시험에서 파일마다 기대값을 모은다. 시험마다 답이 다르면
    (허용 목록을 바꿔 가며 같은 파일을 쓰는 시험) 기본 규칙만 쓴 시험의 값을 따른다."""
    spec = yaml.load((repo / "test" / "falco_k8s_audit_tests.yaml").read_text(encoding="utf-8"),
                     Loader=yaml.BaseLoader)["trace_files"]
    want: dict[str, dict] = {}
    for name, t in spec.items():
        if not isinstance(t, dict):
            continue
        m = re.search(r"trace_files/k8s_audit/([\w.\-]+\.json)", str(t.get("addl_cmdline_opts") or t.get("trace_file") or ""))
        if not m:
            continue
        last = str((t.get("rules_file") or [""])[-1]).rsplit("/", 1)[-1]
        if last not in ("k8s_audit_rules.yaml", "disallow_kactivity.yaml"):
            continue  # 허용 목록을 바꿔 끼운 시험은 뺀다
        level = str(t.get("detect_level") or "").upper()
        # INFO 등급 규칙(자원 생성·삭제를 그대로 적는 활동 기록)은 경보가 아니다
        det = str(t.get("detect")).lower() == "true" and level != "INFO"
        names = [k for c in t.get("detect_counts") or [] if isinstance(c, dict) for k in c]
        cur = want.setdefault(m.group(1), {"expected": False, "falco_rules": [], "level": None})
        if det:
            cur["expected"] = True
            cur["falco_rules"] = sorted(set(cur["falco_rules"]) | set(names))
            cur["level"] = level
        elif not cur["expected"] and level == "INFO":
            cur["falco_rules"] = sorted(set(cur["falco_rules"]) | {f"(활동 기록) {n}" for n in names})
    items = []
    for fn, w in sorted(want.items()):
        p = repo / "test" / "trace_files" / "k8s_audit" / fn
        if not p.exists():
            continue
        rules, n, _ = flag_text(p.read_text(encoding="utf-8", errors="replace"), fn, "k8saudit")
        items.append({"set": "falco_trace", "group": ",".join(w["falco_rules"]) or "(탐지 없음)",
                      "severity": {"WARNING": "Medium", "ERROR": "High", "CRITICAL": "High", "NOTICE": "Low",
                                   "INFO": "Info"}.get(str(w["level"] or "").upper(), "Info"),
                      "threshold": 1, "format": "k8s", "name": fn, "expected": w["expected"], "events": n,
                      "rules": rules})
    return items


def splunk(folder: Path) -> list[dict]:
    items = []
    for p in sorted(folder.iterdir()):
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        kind = "cloudtrail" if "cloudtrail" in p.name or "ecr" in p.name else None
        if "falco" in p.name:
            kind = "falco"
        elif kind is None and "audit.k8s.io" in text[:400]:
            kind = "k8saudit"
        rules, n, kind = flag_text(text, p.name, kind)
        items.append({"set": "splunk", "group": p.name.split("_", 1)[0], "severity": "Medium", "threshold": 1,
                      "format": kind or "판별 실패", "name": p.name, "expected": True, "events": n, "rules": rules})
    return items


def elastic(repo: Path) -> list[dict]:
    items = []
    base = repo / "packages"
    for rel, kind in (("falco/data_stream/alerts/_dev/test/pipeline/test-falco.log", "falco"),
                      ("falco/data_stream/alerts/_dev/test/pipeline/test-nopreserve.log", "falco"),
                      ("kubernetes/data_stream/audit_logs/_dev/test/pipeline/test-audit.log", "k8saudit"),
                      ("kubernetes/data_stream/audit_logs/_dev/test/pipeline/test-kube-audit.log", "k8saudit"),
                      ("aws/data_stream/guardduty/_dev/test/pipeline/test-guardduty.log", "guardduty")):
        p = base / rel
        if not p.exists():
            continue
        for i, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if not line.strip():
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                d = {}
            if kind == "guardduty":
                typ = str(d.get("type") or "")
                if not re.search(r"Kubernetes|Runtime|ECS|Lambda|Container", typ):
                    continue  # 컨테이너·서버리스 결과만
                label, exp = typ, True
            elif kind == "falco":
                label = str(d.get("rule") or "")
                # Falco가 참고(Informational) 등급으로 낸 것은 경보로 치지 않는다
                exp = str(d.get("priority", "")).lower() not in ("informational", "info", "debug")
            else:
                label = f"{d.get('verb')} {((d.get('objectRef') or {}).get('resource'))}"
                exp = False  # 통합 시험용 평소 기록(조회·갱신)
            rules, n, _ = flag_text(line, p.name, kind)
            items.append({"set": "elastic", "group": label, "severity": "Medium", "threshold": 1, "format": kind,
                          "name": f"{p.name}:{i}", "expected": exp, "events": n, "rules": rules})
    return items


# 사람이 본 판정: 기대값이 '정상'인데 LogFinder가 건 시험. 공개 규칙의 기대값은 '그 규칙 하나'에 대한 것이라,
# 같은 묶음의 다른 규칙이 잡는 행동이 음성으로 들어 있다. 원문을 열어 보고 적었다(2026-12-25).
SAME = "같은 공개 규칙 묶음의 다른 규칙이 양성으로 보는 행동"
DIFF = "판단 차이: 공개 규칙은 범위 밖으로 뺐지만 LogFinder는 같은 위험으로 봄"
JUDGEMENT = {
    ("k8s_kubectl_cp_operation", "EKS regular exec without tar"): f"{SAME}(파드 안 명령 실행, k8s_exec_into_pod)",
    ("k8s_steal_serviceaccount_token", "Regular exec without token access"): f"{SAME}(파드 안 명령 실행, k8s_exec_into_pod)",
    ("k8s_system_principal_public_ip", "system:anonymous from Public IP (Excluded - Not a Real Principal)"):
        f"{SAME}(인증 없는 접근, k8s_anonymous_api_access)",
    ("k8s_system_principal_public_ip", "system:unauthenticated from Public IP (Excluded - Not a Real Principal)"):
        f"{SAME}(인증 없는 접근, k8s_anonymous_api_access)",
    ("k8s_clusterrolebinding_privileged", "RoleBinding (not ClusterRoleBinding)"):
        f"{DIFF}(네임스페이스 안에서 cluster-admin을 묶음. 심각도 중간으로 냄)",
    ("k8s_role_node_proxy_permissions", "Updating existing role (not creating)"): f"{DIFF}(이미 있는 역할의 권한을 넓힘)",
    ("k8s_role_pod_exec", "Updating existing role (not creating)"): f"{DIFF}(이미 있는 역할의 권한을 넓힘)",
    ("k8s_role_wildcard", "Updating existing role (not creating)"): f"{DIFF}(이미 있는 역할의 권한을 넓힘)",
    ("k8s_pod_created_in_system_namespace", "Deployment creating pod (not direct pod creation)"):
        f"{DIFF}(사람이 kube-system에 배포를 만듦)",
}


def summarize(items: list[dict]) -> dict:
    out = {}
    for s in sorted({i["set"] for i in items}):
        it = [i for i in items if i["set"] == s]
        pos = [i for i in it if i["expected"]]
        neg = [i for i in it if not i["expected"]]
        single = [i for i in pos if i["threshold"] == 1]
        hit = sum(1 for i in pos if i["rules"])
        hit1 = sum(1 for i in single if i["rules"])
        fp = sum(1 for i in neg if i["rules"])
        out[s] = {"tests": len(it), "positive": len(pos), "caught": hit,
                  "recall": round(hit / len(pos), 4) if pos else None, "recall_ci95": wilson(hit, len(pos)),
                  "positive_single_event": len(single), "caught_single_event": hit1,
                  "negative": len(neg), "flagged_negative": fp,
                  "fp_rate": round(fp / len(neg), 4) if neg else None, "fp_ci95": wilson(fp, len(neg)),
                  "flagged_negative_same_behavior": sum(1 for i in neg if i["rules"] and SAME in i.get("judgement", "")),
                  "flagged_negative_policy_difference": sum(1 for i in neg if i["rules"] and DIFF in i.get("judgement", "")),
                  "flagged_negative_unexplained": sum(1 for i in neg if i["rules"] and not i.get("judgement")),
                  "unparsed": sum(1 for i in it if not i["events"]),
                  "rules_hit": dict(Counter(r for i in it for r in i["rules"]).most_common())}
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pa", type=Path)
    ap.add_argument("--half", choices=["A", "B"])
    ap.add_argument("--falco", type=Path)
    ap.add_argument("--splunk", type=Path)
    ap.add_argument("--elastic", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--note", default="")
    a = ap.parse_args()
    items, src = [], {}
    if a.pa:
        items += panther(a.pa, a.half)
        src["panther-analysis"] = _git(a.pa)
    if a.falco:
        items += falco_traces(a.falco)
        src["falco"] = _git(a.falco) or "0.32.2"
    if a.splunk:
        items += splunk(a.splunk)
        src["splunk attack_data"] = "master"
    if a.elastic:
        items += elastic(a.elastic)
        src["elastic integrations"] = _git(a.elastic)
    for i in items:
        j = JUDGEMENT.get((i["group"], i["name"]))
        if j and i["rules"] and not i["expected"]:
            i["judgement"] = j
    res = {"note": a.note, "logsight_commit": _git(ROOT), "sources": src, "summary": summarize(items), "items": items}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(res, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    for s, v in res["summary"].items():
        print(f"{s}: 시험 {v['tests']} · 공격 {v['caught']}/{v['positive']} · 정상에서 걸림 {v['flagged_negative']}/{v['negative']} · 못 읽음 {v['unparsed']}")


if __name__ == "__main__":
    main()
