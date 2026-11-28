#!/usr/bin/env python3
"""공개 공격 로그 통합 평가(2026-11-29) 결과를 한데 모아 summary.json을 만든다. 규칙만, AI 호출 없음.

  python scripts/public/eval_integrated.py reports/public/eval_2026-11-29

입력(같은 폴더): splunk_aws.json, splunk_web_linux.json, splunk_web_converted_reference.json, panther_A.json,
panther_B.json, invictus.json, ait_<testbed>.json, camlds_<시나리오>_<서버>.json
계획: reports/public/eval_plan_2026-11-29.json. 엔진은 계획에 적은 커밋의 logsight/ 그대로다.

판정 두 가지를 함께 적는다.
  - 기계 기준: 대상 행동(이벤트·줄·단계)에 아무 규칙이나 걸렸는가
  - 같은 뜻 기준: 걸린 규칙이 그 행동 자체를 설명하는가. Splunk AWS는 행마다 사람이 이유를 적었고(SPLUNK_AWS),
    AIT는 단계마다 같은 뜻으로 볼 규칙 묶음(AIT_SAME)을 정해 기계로 셌다. 판정은 결과를 본 뒤 했으므로 개발 판정이다.
시험 중(experimental) 규칙을 뺀 값(stable)도 따로 센다.
"""
from __future__ import annotations

import json
import math
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from logsight.rulespec import SPEC  # noqa: E402

EXP = {r for r, s in SPEC.items() if s.get("status") == "experimental"}
OK, SIDE, MISS = "맞게 탐지", "다른 이유로만 걸림", "놓침"

# Splunk AWS 규칙별 판정(이번 엔진 결과를 보고 적음). 이유에 걸린 규칙을 적는다
SPLUNK_AWS = {
    "AWS AMI Attribute Modification for Exfiltration": (OK, "AMI를 다른 계정에 공유 → CT_SNAPSHOT_SHARE"),
    "AWS Anomalous Secrets Manager Batch Retrieval": (OK, "비밀 여러 개 한 번에 읽기 → CT_SECRET_ACCESS"),
    "AWS Bedrock Delete GuardRails": (OK, "Bedrock 보호 설정 삭제 → CT_DEFENSE_IMPAIR(시험 중)"),
    "AWS Bedrock Delete Knowledge Base": (MISS, "Bedrock 지식 기반 삭제 규칙 없음"),
    "AWS Bedrock Delete Model Invocation Logging Configuration": (OK, "Bedrock 호출 기록 끄기 → CT_LOGGING_TAMPER"),
    "AWS Bedrock High Number List Foundation Model Failures": (OK, "권한 거부 폭주 → CT_ACCESS_DENIED_BURST"),
    "AWS Bedrock Invoke Model Access Denied": (MISS, "거부 1건. 폭주 기준 미달(의도한 기준)"),
    "AWS Concurrent Sessions From Different Ips": (SIDE, "루트 사용으로만 걸림. 같은 세션을 여러 IP에서 쓰는 규칙 없음"),
    "AWS Console Login Failed During MFA Challenge": (OK, "콘솔 로그인 연속 실패 → CT_CONSOLE_BRUTE. MFA 단계 실패인지는 구분하지 않음"),
    "AWS Create Policy Version to allow all resources": (OK, "권한 정책 변경 → CT_IAM_PERSISTENCE"),
    "AWS CreateAccessKey": (OK, "키 생성 → CT_IAM_PERSISTENCE"),
    "AWS CreateLoginProfile": (OK, "콘솔 비밀번호 생성 → CT_IAM_PERSISTENCE"),
    "AWS Credential Access Failed Login": (MISS, "로그인 실패 1건. 연속 실패 기준 미달(의도한 기준)"),
    "AWS Credential Access GetPasswordData": (OK, "Windows 관리자 비밀번호 읽기 → CT_SECRET_ACCESS"),
    "AWS Credential Access RDS Password reset": (OK, "DB 마스터 비밀번호 바꾸기 → CT_IAM_PERSISTENCE"),
    "AWS Defense Evasion Delete Cloudtrail": (OK, "CT_LOGGING_TAMPER"),
    "AWS Defense Evasion Delete CloudWatch Log Group": (OK, "CT_LOGGING_TAMPER"),
    "AWS Defense Evasion Impair Security Services": (OK, "GuardDuty·WAF 설정 삭제 → CT_DEFENSE_IMPAIR, CT_LOGGING_TAMPER"),
    "AWS Defense Evasion PutBucketLifecycle": (OK, "로그 버킷 수명 주기로 지우기 → CT_LOGGING_TAMPER"),
    "AWS Defense Evasion Stop Logging Cloudtrail": (OK, "CT_LOGGING_TAMPER"),
    "AWS Defense Evasion Update Cloudtrail": (OK, "CT_LOGGING_TAMPER"),
    "AWS Detect Users creating keys with encrypt policy without MFA": (OK, "누구나 쓸 수 있는 KMS 키 정책 → CT_RESOURCE_PUBLIC(시험 중)"),
    "AWS Detect Users with KMS keys performing encryption S3": (MISS, "KMS로 S3 객체 다시 암호화(랜섬웨어) 규칙 없음"),
    "AWS Disable Bucket Versioning": (OK, "버킷 버전 관리 끄기 → CT_DATA_DESTRUCTION"),
    "AWS EC2 Multiple SSH Public Keys Uploaded by a Single Identity": (OK, "EC2 Instance Connect 키 보내기 → CT_INSTANCE_EXEC"),
    "AWS EC2 Snapshot Shared Externally": (OK, "CT_SNAPSHOT_SHARE"),
    "AWS EC2 Startup Script Modified on Stopped Instance": (OK, "userData 바꾸기 → CT_INSTANCE_EXEC"),
    "AWS ECR Container Scanning Findings High": (MISS, "ECR 이미지 취약점 결과는 공격 기록이 아님(범위 밖)"),
    "AWS ECR Container Scanning Findings Low Informational Unknown": (MISS, "ECR 이미지 취약점 결과는 공격 기록이 아님(범위 밖)"),
    "AWS ECR Container Scanning Findings Medium": (MISS, "ECR 이미지 취약점 결과는 공격 기록이 아님(범위 밖)"),
    "AWS ECR Container Upload Outside Business Hours": (MISS, "ECR 이미지 올리기 규칙 없음(업무 시간 기준 필요)"),
    "AWS ECR Container Upload Unknown User": (MISS, "ECR 이미지 올리기 규칙 없음(허용 사용자 목록 필요)"),
    "AWS Excessive Security Scanning": (OK, "목록 조회 폭주 → CT_DISCOVERY_BURST"),
    "AWS Exfiltration via Anomalous GetObject API Activity": (OK, "CT_S3_BULK_READ"),
    "AWS Exfiltration via Batch Service": (MISS, "Batch로 데이터 옮기기 규칙 없음"),
    "AWS Exfiltration via Bucket Replication": (MISS, "버킷 복제 설정 규칙 없음"),
    "AWS Exfiltration via DataSync Task": (MISS, "DataSync 작업 규칙 없음"),
    "AWS Exfiltration via EC2 Snapshot": (OK, "CT_SNAPSHOT_SHARE"),
    "AWS High Number Of Failed Authentications For User": (OK, "CT_CONSOLE_BRUTE"),
    "AWS High Number Of Failed Authentications From Ip": (OK, "CT_CONSOLE_BRUTE"),
    "AWS IAM AccessDenied Discovery Events": (OK, "CT_ACCESS_DENIED_BURST"),
    "AWS IAM Assume Role Policy Brute Force": (MISS, "역할 이름 대입(AssumeRole 실패 연속) 규칙 없음"),
    "AWS IAM Delete Policy": (MISS, "정책 삭제 규칙 없음(정리 작업과 구분 어려움)"),
    "AWS IAM Failure Group Deletion": (MISS, "그룹 삭제 규칙 없음"),
    "AWS IAM Role Created with External Trust": (OK, "역할 생성 → CT_IAM_PERSISTENCE"),
    "AWS IAM Successful Group Deletion": (MISS, "그룹 삭제 규칙 없음"),
    "AWS Lambda UpdateFunctionCode": (OK, "CT_SERVERLESS_CHANGE"),
    "AWS Multiple Users Failing To Authenticate From Ip": (OK, "한 IP가 여러 사용자로 실패 → CT_CONSOLE_BRUTE"),
    "AWS Unusual Number of Failed Authentications From Ip": (OK, "CT_CONSOLE_BRUTE"),
    "AWS Multi-Factor Authentication Disabled": (OK, "MFA 끄기 → CT_ACCOUNT_SECURITY"),
    "AWS Multiple Failed MFA Requests For User": (OK, "콘솔 로그인 연속 실패 → CT_CONSOLE_BRUTE"),
    "AWS Network Access Control List Created with All Open Ports": (OK, "NACL 전체 개방 → CT_SG_OPENED"),
    "AWS Network Access Control List Deleted": (MISS, "NACL 항목 삭제 규칙 없음(다른 표시만 걸림)"),
    "AWS New MFA Method Registered For User": (SIDE, "루트 사용으로만 걸림. MFA 장치 추가 규칙 없음"),
    "AWS Password Policy Changes": (OK, "비밀번호 정책 삭제·변경 → CT_ACCOUNT_SECURITY"),
    "AWS Repeated CloudWatch Logs Read Operations": (MISS, "CloudWatch 로그 대량 읽기 규칙 없음"),
    "AWS SAML Update identity provider": (OK, "CT_IAM_PERSISTENCE"),
    "AWS SetDefaultPolicyVersion": (OK, "CT_IAM_PERSISTENCE"),
    "AWS Successful Console Authentication From Multiple IPs": (SIDE, "MFA 없는 로그인·루트 사용으로만 걸림. 콘솔 여러 IP 규칙 없음"),
    "AWS Successful Single-Factor Authentication": (OK, "CT_CONSOLE_NO_MFA"),
    "AWS UpdateLoginProfile": (OK, "콘솔 비밀번호 변경 → CT_IAM_PERSISTENCE"),
    "Detect AWS Console Login by New User": (MISS, "처음 보는 사용자 판단은 과거 기록(기준선)이 필요. 다른 표시만 걸림"),
    "Detect AWS Console Login by User from New City": (MISS, "과거 기록과 위치 정보가 필요"),
    "Detect AWS Console Login by User from New Country": (MISS, "과거 기록과 위치 정보가 필요"),
    "Detect AWS Console Login by User from New Region": (MISS, "과거 기록과 위치 정보가 필요"),
    "Detect New Open S3 buckets": (OK, "CT_S3_PUBLIC"),
    "Detect New Open S3 Buckets over AWS CLI": (OK, "CT_S3_PUBLIC"),
}
# AIT 단계마다 같은 뜻으로 보는 규칙
_SCAN = {"WEBLOG_SCANNER", "WEBLOG_ENUM_404", "WEBLOG_FLOOD", "WEBLOG_SENSITIVE_FILE", "WEBLOG_EXPLOIT_PROBE",
         "WEBLOG_TRAVERSAL", "WEBLOG_ADMIN_ACCESS"}
AIT_SAME = {"service_scan": _SCAN, "dirb": _SCAN, "wpscan": _SCAN,
            "webshell_upload": {"WEBLOG_UPLOAD_EXEC", "WEBLOG_WEBSHELL_ACCESS"},
            "webshell_cmd": {"WEBLOG_CMD_INJECTION", "WEBLOG_WEBSHELL_ACCESS", "WEBLOG_UPLOAD_EXEC"},
            "attacker_change_user": "HOST_", "escalated_command": "HOST_"}


def wilson(k: int, n: int):
    if not n:
        return None
    z, p = 1.96, k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [max(0.0, round((c - h) / d, 4)), min(1.0, round((c + h) / d, 4))]


def frac(k: int, n: int) -> dict:
    return {"k": k, "n": n, "rate": round(k / n, 4) if n else None, "wilson95": wilson(k, n)}


def stable(rules) -> set:
    return set(rules) - EXP


def splunk_aws(d: dict) -> dict:
    rows = [r for r in d["rows"] if "error" not in r]
    c, cs, missing = Counter(), Counter(), []
    for r in rows:
        j = SPLUNK_AWS.get(r["detection"])
        if not j:
            missing.append(r["detection"])
            continue
        r["judgement"], r["judgement_reason"] = j
        c[j[0]] += 1
        # stable만: 같은 뜻 규칙이 모두 시험 중이면 놓침으로 바꿔 센다
        ok_stable = j[0] == OK and (stable(r["target_rules"]) or not r["target_rules"])
        cs[OK if ok_stable else (MISS if j[0] == OK else j[0])] += 1
    n = len(rows)
    return {"unit": "Splunk 탐지 규칙(시험 데이터 하나)", "n": n, "errors": len(d["rows"]) - n,
            "machine_any_rule": frac(sum(bool(r["rules"]) for r in rows), n),
            "machine_target_event_flagged": frac(sum(bool(r["target_rules"]) for r in rows), n),
            "same_meaning": frac(c[OK], n), "same_meaning_stable": frac(cs[OK], n),
            "by_judgement": dict(c), "unjudged": missing,
            "seen": "67개 모두 이미 잰 개발 데이터(splunk_attack_data*.json의 rows[].file과 겹침)"}


def splunk_web_linux(d: dict, conv: dict | None) -> dict:
    rows = d["rows"]
    parsed = [r for r in rows if r.get("n_events")]
    unsupported = Counter(tuple(r["sourcetype"]) for r in rows if not r.get("n_events"))
    silent = [r["detection"] for r in rows for p in r["parse"]
              if p.get("kind") and not p.get("events") and not p.get("unparsed")]
    out = {"unit": "Splunk 탐지 규칙", "n": len(rows), "parsed_any": len(parsed),
           "detected_any_rule": frac(sum(bool(r["rules"]) for r in rows), len(rows)),
           "unsupported_by_sourcetype": {"+".join(k): v for k, v in unsupported.items()},
           "silent_zero_event_files": silent,
           "note": "Suricata·Splunk Stream·nginx key=value·IIS W3C는 제품이 읽는 형식이 아니다. 공식 숫자는 변환 없이 잰 값"}
    if conv:
        cr = conv["rows"]
        out["converted_reference"] = {"n": len(cr), "detected_any_rule": frac(sum(bool(r.get("rule_counts")) for r in cr), len(cr)),
                                      "note": conv["note"]}
    return out


def panther(d: dict) -> dict:
    pos = [i for i in d["items"] if i["expected"]]
    neg = [i for i in d["items"] if not i["expected"]]
    return {"unit": "시험 이벤트 한 건", "attack_tests": frac(sum(bool(i["logfinder_rules"]) for i in pos), len(pos)),
            "attack_tests_stable": frac(sum(bool(stable(i["logfinder_rules"])) for i in pos), len(pos)),
            "normal_tests_flagged": frac(sum(bool(i["logfinder_rules"]) for i in neg), len(neg)),
            "normal_tests_flagged_stable": frac(sum(bool(stable(i["logfinder_rules"])) for i in neg), len(neg)),
            "normal_flag_by_rule": dict(Counter(r for i in neg for r in i["logfinder_rules"]).most_common()),
            "seen": "이미 잰 개발 데이터"}


def invictus(d: dict) -> dict:
    runs = d["runs"]
    cleanup = {"cloudtrail:StartLogging", "ec2:RevokeSecurityGroupIngress", "lambda:RemovePermission",
               "s3:DeleteBucketLifecycle", "s3:DeleteBucketPolicy", "ec2:DescribeAccountAttributes"}
    # 호출 이름만으로는 안 갈리지만 파라미터를 보면 되돌리기인 실행(결과를 본 뒤 원본 기록을 열어 판단)
    revert_runs = {"c00af10e": "PutEventSelectors가 관리 이벤트 포함·읽기쓰기 전체(All)로 되돌리는 호출",
                   "22fd7cec": "Roles Anywhere 프로필·신뢰 앵커 삭제와 목록 조회뿐(만든 것을 지우는 정리)"}
    real = [r for r in runs if not {a for a, _ in r["attack_calls"]} <= cleanup and r["run"] not in revert_runs]
    return {"unit": "Stratus 실행 id", "runs": frac(sum(bool(r["rules"]) for r in runs), len(runs)),
            "runs_stable": frac(sum(bool(stable(r["rules"])) for r in runs), len(runs)),
            "runs_excluding_cleanup_only": frac(sum(bool(r["rules"]) for r in real), len(real)),
            "cleanup_only_note": "공격 호출이 되돌리기(StartLogging·RevokeSecurityGroupIngress·DeleteBucketPolicy 등)나 "
                                 "DescribeAccountAttributes 하나뿐인 실행은 공격 행동이 아니라서 따로 뺀 값도 적는다",
            "revert_runs_judged": revert_runs,
            "unlabeled_events_flagged": frac(d["unlabeled_flagged"], d["unlabeled"]),
            "unlabeled_flag_by_rule": d["unlabeled_rules"], "seen": "개발 데이터"}


def ait(d: dict) -> dict:
    out = {}
    for host, h in d["hosts"].items():
        ll = h["line_level"]
        steps = {}
        for s, v in ll["steps"].items():
            same = AIT_SAME.get(s, set())
            hit = [r for r in v["rules"] if (r.startswith(same) if isinstance(same, str) else r in same)]
            steps[s] = {"lines": v["lines"], "flagged": v["flagged"], "any_rule": v["step_detected"],
                        "same_meaning": bool(hit), "same_meaning_stable": bool(stable(hit)), "rules": v["rules"]}
        normal = ll["fp"] + ll["tn"]
        out[host] = {"lines": ll["lines"], "parsed_lines": ll["parsed_lines"], "attack_lines": ll["attack_lines"],
                     "line_recall": frac(ll["tp"], ll["attack_lines"]), "fp_lines": frac(ll["fp"], normal),
                     "fp_by_rule": ll["fp_by_rule"], "steps": steps}
    return out


def camlds(d: dict) -> dict:
    s = d["summary"]
    return {"steps": s["steps"], "visible": s["visible"], "visible_detected": frac(s["visible_detected"], s["visible"]),
            "steps_any": frac(s["detected"], s["steps"]), "flag_before_attack": d["flag_before_attack"],
            "flag_before_attack_rules": d["flag_before_attack_rules"],
            "visible_steps": [{"tactic": x["tactic"], "tech": x["tech"], "rules": x["rules"]} for x in d["steps"] if x["visible"]]}


def main(argv=None) -> int:
    base = Path((argv or sys.argv[1:])[0])
    j = lambda n: json.loads((base / n).read_text(encoding="utf-8")) if (base / n).exists() else None  # noqa: E731
    out = {"plan": "reports/public/eval_plan_2026-11-29.json", "experimental_rules": sorted(EXP)}
    if (d := j("splunk_aws.json")):
        out["splunk_aws"] = splunk_aws(d)
        (base / "splunk_aws.json").write_text(json.dumps(d, ensure_ascii=False, indent=1), encoding="utf-8")
    if (d := j("splunk_web_linux.json")):
        out["splunk_web_linux"] = splunk_web_linux(d, j("splunk_web_converted_reference.json"))
    for h in "AB":
        if (d := j(f"panther_{h}.json")):
            out[f"panther_{h}"] = panther(d)
    if (d := j("invictus.json")):
        out["invictus"] = invictus(d)
    out["ait"] = {p.stem[4:]: ait(json.loads(p.read_text(encoding="utf-8"))) for p in sorted(base.glob("ait_*.json"))}
    out["camlds"] = {p.stem[7:]: camlds(json.loads(p.read_text(encoding="utf-8"))) for p in sorted(base.glob("camlds_*.json"))}
    # AIT 합계(단계 단위)
    st = [v for tb in out["ait"].values() for h in tb.values() for v in h["steps"].values()]
    fp = sum(h["fp_lines"]["k"] for tb in out["ait"].values() for h in tb.values())
    nn = sum(h["fp_lines"]["n"] for tb in out["ait"].values() for h in tb.values())
    out["ait_total"] = {"steps_any_rule": frac(sum(s["any_rule"] for s in st), len(st)),
                        "steps_same_meaning": frac(sum(s["same_meaning"] for s in st), len(st)),
                        "steps_same_meaning_stable": frac(sum(s["same_meaning_stable"] for s in st), len(st)),
                        "fp_lines": frac(fp, nn)}
    cv = out["camlds"].values()
    out["camlds_total"] = {"visible_detected": frac(sum(c["visible_detected"]["k"] for c in cv), sum(c["visible"] for c in cv)),
                           "flag_before_attack": sum(c["flag_before_attack"] for c in cv)}
    (base / "summary.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k not in ("ait", "camlds")}, ensure_ascii=False, indent=1)[:6000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
