"""체험 서버 '테스트 실행' 버튼이 돌리는 공격 묶음(체험 서버 전용, 실제 서비스에는 쓰지 않는다).

버튼 한 번에 서로 다른 공격 경보 여러 개를 '지금' 받은 것처럼 만들어, 실제 분석 코드(alert.handle)로 돌린다.
입력은 모두 저장소에 들어 있는 데이터다(사용자가 올리는 것 없음, AI 끔).

- 쇼핑몰 웹 공격: 실습 쇼핑몰(nginx·PHP)에 실제 요청을 보내 남은 접속·SSH 로그(samples/web/logs)를 지금 시각으로 옮기고,
  GuardDuty '악성 IP 접근' 경보를 계기로 분석 → SQL 삽입·웹셸 등 침해 사건
- 탈취 키로 방화벽 열기: 탈취한 키로 정찰(GetCallerIdentity·Describe*)·새 키 발급 뒤 보안그룹 22번을 전 세계에 연
  CloudTrail 기록과 그 API 호출 경보
- 역할 키 외부 사용: GuardDuty '인스턴스 역할 키가 AWS 밖에서 쓰임' 경보 + samples/demo 로그(앱 서버 키 탈취)
  (이 장면은 app.py의 _analyze_sample이 만든다)

IP는 문서용 예약 대역(RFC 5737), 계정 번호는 AWS 문서 예시 번호다.
"""
from __future__ import annotations

import json
import re
import secrets
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"
ACCT, REGION = "111122223333", "ap-northeast-2"
ATTACKER = "203.0.113.66"

_MON = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
_AP = re.compile(r"\[(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\]")
_SL = re.compile(r"^(\w{3})\s+(\d+)\s+(\d{2}):(\d{2}):(\d{2})")


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _gd(now: datetime, **detail) -> dict:
    g = json.loads((SAMPLES / "alerts" / "guardduty_event.json").read_text(encoding="utf-8"))
    g["time"] = g["detail"]["createdAt"] = g["detail"]["updatedAt"] = _iso(now)
    g["account"] = g["detail"]["accountId"] = ACCT
    g["detail"]["id"] = f"trial-{secrets.token_hex(6)}"
    g["detail"].update(detail)
    return g


def _shift_web_logs(dst: Path, now: datetime) -> None:
    """실습 쇼핑몰의 실제 접속·SSH 로그를 '1분 전에 끝난' 것으로 시각만 옮긴다."""
    src = SAMPLES / "web" / "logs"
    acc = (src / "shopmall_access.log").read_text(encoding="utf-8").splitlines()

    def ap_dt(line: str):
        m = _AP.search(line)
        if not m:
            return None
        d, mon, y, H, M, S, _tz = m.groups()
        return datetime(int(y), _MON[mon], int(d), int(H), int(M), int(S), tzinfo=timezone.utc)

    delta = (now - timedelta(seconds=60)) - max(t for t in (ap_dt(x) for x in acc) if t)
    dst.mkdir(parents=True, exist_ok=True)
    (dst / "shopmall_access.log").write_text(
        "\n".join(_AP.sub("[" + (ap_dt(x) + delta).strftime("%d/%b/%Y:%H:%M:%S") + " +0000]", x) if ap_dt(x) else x
                  for x in acc) + "\n", encoding="utf-8")

    def sl(line: str) -> str:
        m = _SL.match(line)
        if not m:
            return line
        mon, d, H, M, S = m.groups()
        dt = datetime(now.year, _MON[mon], int(d), int(H), int(M), int(S), tzinfo=timezone.utc) + delta
        return dt.strftime("%b %d %H:%M:%S") + line[m.end():]

    auth = (src / "shopmall_auth.log").read_text(encoding="utf-8").splitlines()
    (dst / "shopmall_auth.log").write_text("\n".join(sl(x) for x in auth) + "\n", encoding="utf-8")


def _ct(name: str, t: datetime, req: dict, resp: dict | None = None) -> dict:
    src = ("ec2.amazonaws.com" if name in ("AuthorizeSecurityGroupIngress", "DescribeInstances", "DescribeSecurityGroups")
           else "sts.amazonaws.com" if name == "GetCallerIdentity" else "iam.amazonaws.com")
    return {"eventVersion": "1.08", "eventTime": _iso(t), "eventSource": src, "eventName": name, "awsRegion": REGION,
            "sourceIPAddress": ATTACKER, "userAgent": "aws-cli/2.15",
            "userIdentity": {"type": "IAMUser", "arn": f"arn:aws:iam::{ACCT}:user/app", "accountId": ACCT, "userName": "app",
                             "accessKeyId": "AKIAEXAMPLEBASEKEY", "sessionContext": {"attributes": {"mfaAuthenticated": "false"}}},
            "requestParameters": req, "responseElements": resp, "eventID": f"trial-{name}-{secrets.token_hex(4)}",
            "recipientAccountId": ACCT}


def web_attack(dest: Path) -> None:
    from . import alert as al
    now = _now()
    with tempfile.TemporaryDirectory(prefix="logsight_trial_web_") as d:
        _shift_web_logs(Path(d), now)
        g = _gd(now, type="UnauthorizedAccess:EC2/MaliciousIPCaller.Custom", severity=8,
                title="쇼핑몰 웹서버에 악성 IP 다수 접근",
                service={"eventFirstSeen": _iso(now - timedelta(minutes=10)), "eventLastSeen": _iso(now)})
        al.handle(al.parse_event(g), al.Options(logs=[d], env=str(SAMPLES / "demo" / "environment.json"), out=str(dest),
                                                use_ai=False, min_severity="low"))


def sg_open(dest: Path) -> None:
    from . import alert as al
    now = _now()
    sg = {"groupId": "sg-0shop0000000001", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
          "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}
    pre = [_ct("GetCallerIdentity", now - timedelta(minutes=14), {}),
           _ct("DescribeInstances", now - timedelta(minutes=13), {}),
           _ct("DescribeSecurityGroups", now - timedelta(minutes=13), {}),
           _ct("CreateAccessKey", now - timedelta(minutes=12), {"userName": "backup-svc"},
               {"accessKey": {"accessKeyId": "AKIAEXAMPLENEWKEY1", "userName": "backup-svc", "status": "Active"}})]
    hit = _ct("AuthorizeSecurityGroupIngress", now, sg)
    with tempfile.TemporaryDirectory(prefix="logsight_trial_sg_") as d:
        (Path(d) / "cloudtrail.json").write_text(json.dumps({"Records": pre + [hit]}), encoding="utf-8")
        ev = {"version": "0", "id": f"trial-sg-{secrets.token_hex(4)}", "detail-type": "AWS API Call via CloudTrail",
              "source": "aws.ec2", "account": ACCT, "time": _iso(now), "region": REGION, "detail": hit}
        al.handle(al.parse_event(ev), al.Options(logs=[d], env=str(SAMPLES / "demo" / "environment.json"), out=str(dest),
                                                 use_ai=False, min_severity="low"))


def _sample_folder(dest: Path, folder: str, when: str, first: str, **detail) -> None:
    """저장소의 로그 묶음(samples/<folder>)을 그대로 분석한다. 경보 시각은 그 로그가 남은 시각에 맞춘다."""
    from . import alert as al
    from . import normalize
    g = _gd(_now(), **detail)
    g["time"] = g["detail"]["createdAt"] = g["detail"]["updatedAt"] = when
    g["detail"]["service"] = {"eventFirstSeen": first, "eventLastSeen": when}
    saved = dict(normalize.SYSLOG)
    normalize.SYSLOG.update(year=2026)  # 연도 없는 syslog 줄(auth.log·kern.log)은 2026년 기록
    try:
        al.handle(al.parse_event(g), al.Options(logs=[str(SAMPLES / folder)], env=str(SAMPLES / folder / "environment.json"),
                                                out=str(dest), use_ai=False, min_severity="low"))
    finally:
        normalize.SYSLOG.clear()
        normalize.SYSLOG.update(saved)


def ssh_bruteforce(dest: Path) -> None:
    _sample_folder(dest, "combined", "2026-01-13T04:20:00Z", "2026-01-13T04:00:00Z",
                   type="UnauthorizedAccess:EC2/SSHBruteForce", severity=5,
                   title="서버에 SSH 비밀번호 무차별 대입")


def scan_free(dest: Path) -> None:
    _sample_folder(dest, "free", "2026-10-20T03:29:00Z", "2026-10-20T03:00:00Z",
                   type="Recon:EC2/PortProbeUnprotectedPort", severity=5,
                   title="포트 스캔 뒤 웹 취약점 탐색(서버 방화벽·nginx 로그만으로 분석)")


# 버튼을 누를 때마다 차례로 하나씩(같은 조직에서는 겹치지 않게 돈다). 이름은 화면 알림에 쓴다.
# 'key'는 app.py의 _analyze_sample(역할 키 외부 사용, samples/demo)이 맡는다.
ORDER = [("key", "역할 키 탈취·외부 사용"), ("web", "쇼핑몰 웹 공격(SQL 삽입·웹셸)"), ("sg", "탈취 키로 방화벽 22번 개방"),
         ("ssh", "SSH 무차별 대입"), ("scan", "포트 스캔·웹 취약점 탐색")]
RUN = {"web": web_attack, "sg": sg_open, "ssh": ssh_bruteforce, "scan": scan_free}
