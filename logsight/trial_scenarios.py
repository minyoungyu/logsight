"""체험 서버 '테스트 실행' 버튼이 돌리는 공격 묶음(체험 서버 전용, 실제 서비스에는 쓰지 않는다).

버튼 한 번에 서로 다른 공격 경보 여러 개를 '지금' 받은 것처럼 만들어, 실제 분석 코드(alert.handle)로 돌린다.
입력은 모두 저장소에 들어 있는 데이터다(사용자가 올리는 것 없음, AI 끔).

- 쇼핑몰 웹 공격: 실습 쇼핑몰(nginx·PHP)에 실제 요청을 보내 남은 접속·SSH 로그(samples/web/logs)를 지금 시각으로 옮기고,
  GuardDuty '악성 IP 접근' 경보를 계기로 분석 → SQL 삽입·웹셸 등 침해 사건
- 탈취 키로 방화벽 열기: 탈취한 키로 정찰(GetCallerIdentity·Describe*)·새 키 발급 뒤 보안그룹 22번을 전 세계에 연
  CloudTrail 기록과 그 API 호출 경보
- 역할 키 외부 사용: GuardDuty '인스턴스 역할 키가 AWS 밖에서 쓰임' 경보 + samples/demo 로그(앱 서버 키 탈취)

누를 때마다 분석 화면의 '공격 경로'(출발지 → 노린 자원 → 어디까지 갔나)가 달라 보이게, 같은 장면도
공격자 IP·노린 서버·IAM 역할·웹 경로·탈취된 사용자 이름을 바꾸고(_variant), 일부 단계(계정 생성·SSH 로그인 성공·
웹셸·연 뒤의 채굴·버킷 공개 등)를 넣거나 빼서 '어디까지 갔나'도 바꾼다. 위험도(위험·주의)는 장면마다 그대로다.

IP는 문서용 예약 대역(RFC 5737), 계정 번호는 AWS 문서 예시 번호다.
"""
from __future__ import annotations

import json
import random
import re
import secrets
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"
ACCT, REGION = "111122223333", "ap-northeast-2"
ATTACKER = "203.0.113.66"
PORTS = [(22, "SSH"), (3389, "원격 데스크톱(RDP)"), (3306, "MySQL DB")]


def rand_ip() -> str:
    """공격 출발지를 매번 다르게(문서용 예약 대역 RFC 5737만, 사무실 192.0.2.10은 피함)."""
    return f"{random.choice(['203.0.113', '198.51.100'])}.{random.randint(11, 250)}"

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


def _shift_web_logs(dst: Path, now: datetime, drop: tuple[str, ...] = ()) -> None:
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
    # 공격자 IP(문서용 예약 대역)를 매번 새 주소로 바꾼다(같은 사람은 같은 새 주소로)
    ipmap: dict[str, str] = {}
    ip_re = re.compile(r"\b(?:203\.0\.113|198\.51\.100)\.\d{1,3}\b")

    shell = random.choice(["shell.phtml", f"img_{secrets.token_hex(2)}.phtml", "thumb.phtml", f"cache{random.randint(1, 9)}.php5"])

    def remap(line: str) -> str:  # 웹셸 파일 이름도 매번 다르게
        return ip_re.sub(lambda m: ipmap.setdefault(m.group(0), rand_ip()), line).replace("shell.phtml", shell)
    acc = [remap(x) for x in acc if not any(re.search(r, x) for r in drop)]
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

    auth = [remap(x) for x in (src / "shopmall_auth.log").read_text(encoding="utf-8").splitlines()
            if not any(re.search(r, x) for r in drop)]
    (dst / "shopmall_auth.log").write_text("\n".join(sl(x) for x in auth) + "\n", encoding="utf-8")


def _ct(name: str, t: datetime, req: dict, resp: dict | None = None, ip: str = ATTACKER, user: str = "app") -> dict:
    src = ("ec2.amazonaws.com" if name in ("AuthorizeSecurityGroupIngress", "DescribeInstances", "DescribeSecurityGroups",
                                            "RunInstances", "ModifySnapshotAttribute")
           else "sts.amazonaws.com" if name == "GetCallerIdentity"
           else "s3.amazonaws.com" if name == "PutBucketPolicy" else "iam.amazonaws.com")
    return {"eventVersion": "1.08", "eventTime": _iso(t), "eventSource": src, "eventName": name, "awsRegion": REGION,
            "sourceIPAddress": ip, "userAgent": "aws-cli/2.15",
            "userIdentity": {"type": "IAMUser", "arn": f"arn:aws:iam::{ACCT}:user/{user}", "accountId": ACCT, "userName": user,
                             "accessKeyId": "AKIAEXAMPLEBASEKEY", "sessionContext": {"attributes": {"mfaAuthenticated": "false"}}},
            "requestParameters": req, "responseElements": resp, "eventID": f"trial-{name}-{secrets.token_hex(4)}",
            "recipientAccountId": ACCT}


def web_attack(dest: Path) -> None:
    from . import alert as al
    now = _now()
    with tempfile.TemporaryDirectory(prefix="logsight_trial_web_") as d:
        _shift_web_logs(Path(d), now, random.choice(WEB_PATHS_CUT))
        g = _gd(now, type="UnauthorizedAccess:EC2/MaliciousIPCaller.Custom", severity=8,
                title="쇼핑몰 웹서버에 악성 IP 다수 접근",
                service={"eventFirstSeen": _iso(now - timedelta(minutes=10)), "eventLastSeen": _iso(now)})
        al.handle(al.parse_event(g), al.Options(logs=[d], env=str(SAMPLES / "demo" / "environment.json"), out=str(dest),
                                                use_ai=False, min_severity="low"))


def sg_open(dest: Path) -> None:
    from . import alert as al
    now, ip = _now(), rand_ip()
    port, _ = random.choice(PORTS)
    sg = {"groupId": f"sg-0shop{secrets.token_hex(6)}", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": port,
          "toPort": port, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}
    victim = random.choice(["backup-svc", "ci-runner", "report-bot"])
    user = random.choice(["app", "shop-api", "batch-runner", "legacy-admin", "s3-uploader"])  # 탈취된 키의 주인
    recon = [_ct("GetCallerIdentity", now - timedelta(minutes=random.randint(14, 30)), {}, ip=ip, user=user),
             _ct("DescribeInstances", now - timedelta(minutes=13), {}, ip=ip, user=user),
             _ct("DescribeSecurityGroups", now - timedelta(minutes=13), {}, ip=ip, user=user)]
    newkey = [_ct("CreateAccessKey", now - timedelta(minutes=12), {"userName": victim},
                  {"accessKey": {"accessKeyId": "AKIAEXAMPLE" + secrets.token_hex(4).upper(), "userName": victim,
                                 "status": "Active"}}, ip=ip, user=user)]
    # 공격 경로도 회차마다: 정찰 뒤 바로 열기 / 새 키부터 만들고 열기 / 정찰·새 키 모두
    pre = random.choice([recon, newkey, recon + newkey])
    hit = _ct("AuthorizeSecurityGroupIngress", now, sg, ip=ip, user=user)
    # 연 뒤에 한 일(어디까지 갔나): 없음 / 서버 대량 생성(채굴) / 버킷을 외부에 공개 / 디스크 스냅샷을 다른 계정에 공유
    after = random.choice(["none", "mine", "bucket", "snap"])
    post: list[dict] = []
    if after == "mine":
        post = [_ct("RunInstances", now + timedelta(minutes=1, seconds=10 * k),
                    {"instanceType": random.choice(["p3.8xlarge", "g5.12xlarge", "c5.24xlarge"]), "minCount": 1},
                    {"instancesSet": {"items": [{"instanceId": "i-0" + secrets.token_hex(8)}]}}, ip=ip, user=user)
                for k in range(random.randint(5, 8))]
    elif after == "bucket":
        b = random.choice(["shop-orders-backup", "customer-export", "app-assets-bucket", "billing-reports"])
        pol = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{b}/*"}]}
        post = [_ct("PutBucketPolicy", now + timedelta(minutes=2), {"bucketName": b, "bucketPolicy": pol}, ip=ip, user=user)]
    elif after == "snap":
        post = [_ct("ModifySnapshotAttribute", now + timedelta(minutes=2),
                    {"snapshotId": "snap-0" + secrets.token_hex(8), "attributeType": "CREATE_VOLUME_PERMISSION",
                     "createVolumePermission": {"add": {"items": [{"userId": "444455556666"}]}}}, ip=ip, user=user)]
    with tempfile.TemporaryDirectory(prefix="logsight_trial_sg_") as d:
        (Path(d) / "cloudtrail.json").write_text(json.dumps({"Records": pre + [hit] + post}), encoding="utf-8")
        ev = {"version": "0", "id": f"trial-sg-{secrets.token_hex(4)}", "detail-type": "AWS API Call via CloudTrail",
              "source": "aws.ec2", "account": ACCT, "time": _iso(now), "region": REGION, "detail": hit}
        al.handle(al.parse_event(ev), al.Options(logs=[d], env=str(SAMPLES / "demo" / "environment.json"), out=str(dest),
                                                 use_ai=False, min_severity="low"))


SERVER_PUBLIC = "198.51.100.25"  # 샘플 환경의 우리 서버 공인 IP(공격자로 바꾸지 않음)
ROLES = ["ec2-app-role", "shop-api-role", "order-worker-role", "batch-job-role", "admin-web-role"]
SSH_USERS = ["ubuntu", "ec2-user", "admin", "webmaster", "centos"]
WEB_PATHS = {"/item": ["/item", "/product", "/goods", "/detail", "/view"],
             "/search": ["/search", "/find", "/query", "/board/list", "/api/search"]}


def _variant(folder: str, dst: Path, extra: list[Path] = (), drop: tuple[str, ...] = ()):
    """저장소 로그 묶음(samples/<folder>)을 그대로 쓰되, 누를 때마다 '어디서·어디를'이 달라 보이게 이름만 바꿔 dst에 복사.

    공격자 IP·노린 서버(인스턴스 id·사설 IP)·IAM 역할·SSH 계정·노린 웹 경로를 한 묶음 안에서 일관되게 바꾼다
    (같은 공격자는 모든 로그에서 같은 새 주소). 로그의 순서·내용(무슨 일이 있었나)은 그대로다.
    같은 표로 경보 본문도 바꾸도록 바꾸기 함수를 돌려준다."""
    src = SAMPLES / folder
    files = [f for f in sorted(src.iterdir()) if f.is_file()] + list(extra)
    text = {f: f.read_text(encoding="utf-8") for f in files}
    blob = "\n".join(text.values())
    sub: dict[str, str] = {}
    used = {SERVER_PUBLIC, OFFICE}
    for ip in sorted(set(re.findall(r"\b(?:203\.0\.113|198\.51\.100)\.\d{1,3}\b", blob)) - used):
        new = rand_ip()
        while new in used:
            new = rand_ip()
        used.add(new)
        sub[ip] = new
    for iid in sorted(set(re.findall(r"\bi-0[0-9a-z]{8,17}\b", blob))):
        sub[iid] = "i-0" + secrets.token_hex(8)
    for role in sorted(set(re.findall(r"\b[a-z0-9]+(?:-[a-z0-9]+)*-role\b", blob)) - {"deploy-role"}):
        sub[role] = random.choice(ROLES)
    priv = f"10.0.{random.randint(1, 30)}.{random.randint(10, 200)}"
    sub["10.0.1.10"] = priv
    sub["ip-10-0-1-10"] = "ip-" + priv.replace(".", "-")
    sub["for ubuntu from"] = f"for {random.choice(SSH_USERS)} from"
    for path, choices in WEB_PATHS.items():
        sub[path] = random.choice(choices)

    def rx(k: str) -> str:
        if k in WEB_PATHS:  # '/item?id=', '"uri": "/item"' 같은 자리만(다른 경로의 일부는 건드리지 않음)
            return re.escape(k) + r"(?=[?\"\s/])"
        if k.startswith("for "):
            return re.escape(k)
        return r"(?<![\w.-])" + re.escape(k) + r"(?![\w-]|\.\d)"
    pat = re.compile("|".join(rx(k) for k in sorted(sub, key=len, reverse=True)))

    def one(m: re.Match) -> str:
        return sub[m.group(0)]
    dst.mkdir(parents=True, exist_ok=True)
    for f, t in text.items():
        if drop and f.suffix != ".json":  # 이번 회차에 없던 일로 칠 줄(로그 줄 단위)
            t = "".join(x for x in t.splitlines(True) if not any(re.search(r, x) for r in drop))
        elif drop and f.name == "cloudtrail.json":
            j = json.loads(t)
            j["Records"] = [r for r in j["Records"] if not any(re.search(d, json.dumps(r)) for d in drop)]
            t = json.dumps(j)
        (dst / f.name).write_text(pat.sub(one, t), encoding="utf-8")
    return lambda t: pat.sub(one, t)


# 공격 경로(어디까지 갔나)도 회차마다 다르게: 어떤 로그 줄을 '이번엔 없던 일'로 칠지 고른다. 모두 '위험'은 그대로다.
# SSH 로그인 성공 줄이 없으면 키만 빼 간 경로, 계정 생성(CreateUser) 줄이 없으면 '뒷문 설치'까지 가지 않은 경로.
KEY_PATHS = [(), ("CreateUser",), ("Accepted password",), ("CreateUser", "Accepted password")]
SCAN_PATHS = [(), (r"id=\d+ HTTP",), ("UNION", "SLEEP", "OR%20")]
WEB_PATHS_CUT = [(), ("shell",), ("lang\\.php",), ("UNION",)]


def _sample_folder(dest: Path, folder: str, when: str, first: str, drop: tuple[str, ...] = (), **detail) -> None:
    """저장소의 로그 묶음(samples/<folder>)을 이름만 바꿔(_variant) 분석한다. 경보 시각은 그 로그가 남은 시각에 맞춘다."""
    from . import alert as al
    from . import normalize
    g = _gd(_now(), **detail)
    g["time"] = g["detail"]["createdAt"] = g["detail"]["updatedAt"] = when
    g["detail"]["service"] = {"eventFirstSeen": first, "eventLastSeen": when}
    saved = dict(normalize.SYSLOG)
    normalize.SYSLOG.update(year=2026)  # 연도 없는 syslog 줄(auth.log·kern.log)은 2026년 기록
    try:
        with tempfile.TemporaryDirectory(prefix="logsight_trial_s_") as d:
            swap = _variant(folder, Path(d), [SAMPLES / "alerts" / "guardduty_event.json"], drop)
            (Path(d) / "guardduty_event.json").unlink()
            env = json.loads((SAMPLES / folder / "environment.json").read_text(encoding="utf-8"))
            mine = (env.get("instances") or [{}])[0].get("instance_id", "i-0abc123def456")  # 경보가 가리키는 서버 = 이 묶음의 서버
            g = json.loads(swap(json.dumps(g, ensure_ascii=False).replace("i-0abc123def456", mine)))
            al.handle(al.parse_event(g), al.Options(logs=[d], env=str(Path(d) / "environment.json"),
                                                    out=str(dest), use_ai=False, min_severity="low"))
    finally:
        normalize.SYSLOG.clear()
        normalize.SYSLOG.update(saved)


def role_key_theft(dest: Path) -> None:
    """GuardDuty '인스턴스 역할 키가 AWS 밖에서 쓰임' + samples/demo 로그(앱 서버 키 탈취). 서버·역할·공격자는 매번 다르게."""
    from . import alert as al
    from . import normalize
    saved = dict(normalize.SYSLOG)
    normalize.SYSLOG.update(year=2026)
    try:
        with tempfile.TemporaryDirectory(prefix="logsight_trial_k_") as d:
            _variant("demo", Path(d), [SAMPLES / "alerts" / "guardduty_event.json"], random.choice(KEY_PATHS))
            g = json.loads((Path(d) / "guardduty_event.json").read_text(encoding="utf-8"))
            (Path(d) / "guardduty_event.json").unlink()
            g["detail"]["id"] = f"trial-{secrets.token_hex(6)}"
            al.handle(al.parse_event(g), al.Options(logs=[d], env=str(Path(d) / "environment.json"), out=str(dest),
                                                    use_ai=False, min_severity="low"))
    finally:
        normalize.SYSLOG.clear()
        normalize.SYSLOG.update(saved)


def ssh_bruteforce(dest: Path) -> None:
    _sample_folder(dest, "combined", "2026-01-13T04:20:00Z", "2026-01-13T04:00:00Z", random.choice(KEY_PATHS),
                   type="UnauthorizedAccess:EC2/SSHBruteForce", severity=5,
                   title="서버에 SSH 비밀번호 무차별 대입")


def scan_free(dest: Path) -> None:
    _sample_folder(dest, "free", "2026-10-20T03:29:00Z", "2026-10-20T03:00:00Z", random.choice(SCAN_PATHS),
                   type="Recon:EC2/PortProbeUnprotectedPort", severity=5,
                   title="포트 스캔 뒤 웹 취약점 탐색(서버 방화벽·nginx 로그만으로 분석)")


# 버튼을 누를 때마다 하나씩(체험 조직마다 순서를 무작위로 섞고, 같은 조직에서는 겹치지 않음). (키, 화면 이름, 예상 위험도)
# 공격자 IP·포트·보안그룹·새 키 이름·스캐너 경로 같은 세부도 매번 무작위라 같은 장면도 매번 조금씩 다르다.
ORDER = [("scanner", "인터넷 스캐너가 웹서버를 훑음(모두 막힘)", "주의"),
         ("key", "역할 키 탈취·외부 사용", "위험"),
         ("team_sg", "관리자가 사무실에서 포트를 전 세계에 엶(우리 팀 작업)", "주의"),
         ("web", "쇼핑몰 웹 공격(SQL 삽입·웹셸)", "위험"),
         ("root", "루트 계정 MFA 없이 로그인(사무실 IP)", "주의"),
         ("sg", "탈취 키로 방화벽 포트 개방", "위험"),
         ("ssh", "SSH 무차별 대입", "위험"),
         ("scan", "포트 스캔 뒤 웹 취약점 탐색", "위험")]


# ---- '주의' 장면: 공격으로 판정되지 않지만 확인·수정이 필요한 경보(현황판이 '위험'이 아니라 '주의') ----
OFFICE = "192.0.2.10"  # samples/demo/environment.json의 '관리자 사무실'


def _ct_as(name: str, t: datetime, ip: str, ident: dict, req: dict, src: str = "ec2.amazonaws.com", **kw) -> dict:
    r = {"eventVersion": "1.08", "eventTime": _iso(t), "eventSource": src, "eventName": name, "awsRegion": REGION,
         "sourceIPAddress": ip, "userAgent": "console.amazonaws.com", "userIdentity": ident, "requestParameters": req,
         "responseElements": None, "eventID": f"trial-{name}-{secrets.token_hex(4)}", "recipientAccountId": ACCT}
    r.update(kw)
    return r


def _run_ct(dest: Path, records: list[dict], hit: dict, src: str) -> None:
    from . import alert as al
    with tempfile.TemporaryDirectory(prefix="logsight_trial_ct_") as d:
        (Path(d) / "cloudtrail.json").write_text(json.dumps({"Records": records}), encoding="utf-8")
        ev = {"version": "0", "id": f"trial-{secrets.token_hex(4)}", "detail-type": "AWS API Call via CloudTrail",
              "source": src, "account": ACCT, "time": hit["eventTime"], "region": REGION, "detail": hit}
        al.handle(al.parse_event(ev), al.Options(logs=[d], env=str(SAMPLES / "demo" / "environment.json"), out=str(dest),
                                                 use_ai=False, min_severity="low"))


def team_sg_change(dest: Path) -> None:
    """관리자가 사무실에서(MFA) 보안그룹 22번을 전 세계에 엶: 우리 팀 작업이지만 위험한 설정 → 수정안."""
    now = _now()
    admin = {"type": "IAMUser", "arn": f"arn:aws:iam::{ACCT}:user/admin-kim", "accountId": ACCT, "userName": "admin-kim",
             "accessKeyId": "ASIAEXAMPLECONSOLE", "sessionContext": {"attributes": {"mfaAuthenticated": "true"}}}
    port, _ = random.choice(PORTS)
    sg = {"groupId": f"sg-0shop{secrets.token_hex(6)}", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": port,
          "toPort": port, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0", "description": "temp debug"}]}}]}}
    hit = _ct_as("AuthorizeSecurityGroupIngress", now, OFFICE, admin, sg)
    _run_ct(dest, [_ct_as("DescribeSecurityGroups", now - timedelta(minutes=2), OFFICE, admin, {}), hit], hit, "aws.ec2")


def scanner_blocked(dest: Path) -> None:
    """인터넷 스캐너가 웹 경로를 두드렸지만 모두 404·403(뚫린 흔적 없음)."""
    from . import alert as al
    now, ip = _now(), rand_ip()
    paths = ["/.env", "/wp-login.php", "/phpmyadmin/", "/.git/config", "/admin/config.php", "/server-status",
             "/cgi-bin/luci", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/actuator/env", "/backup.zip"]
    lines = []
    ua = random.choice(["Mozilla/5.0 zgrab/0.x", "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
                        "Mozilla/5.0 (compatible; CensysInspect/1.1)", "python-requests/2.31"])
    picked = random.sample(paths, random.randint(5, len(paths))) * random.randint(2, 4)
    for i, p in enumerate(picked):
        t = now - timedelta(minutes=6) + timedelta(seconds=i * 7)
        lines.append(f'{ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET {p} HTTP/1.1" '
                     f'{403 if i % 4 == 0 else 404} 153 "-" "{ua}"')
    with tempfile.TemporaryDirectory(prefix="logsight_trial_scan_") as d:
        (Path(d) / "nginx_access.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
        g = _gd(now, type="Recon:EC2/PortProbeUnprotectedPort", severity=2,
                title="인터넷 스캐너가 웹서버를 훑음",
                service={"eventFirstSeen": _iso(now - timedelta(minutes=6)), "eventLastSeen": _iso(now)})
        al.handle(al.parse_event(g), al.Options(logs=[d], env=str(SAMPLES / "demo" / "environment.json"), out=str(dest),
                                                use_ai=False, min_severity="low"))


def root_login(dest: Path) -> None:
    """루트 계정이 사무실 IP에서 MFA 없이 콘솔 로그인: 공격 흔적은 없지만 확인이 필요."""
    now = _now()
    root = {"type": "Root", "arn": f"arn:aws:iam::{ACCT}:root", "accountId": ACCT, "principalId": ACCT}
    hit = _ct_as("ConsoleLogin", now, OFFICE, root, None, src="signin.amazonaws.com",
                 eventType="AwsConsoleSignIn", responseElements={"ConsoleLogin": "Success"},
                 additionalEventData={"MFAUsed": "No", "LoginTo": "https://console.aws.amazon.com/"})
    _run_ct(dest, [hit], hit, "aws.signin")


RUN = {"key": role_key_theft, "web": web_attack, "sg": sg_open, "ssh": ssh_bruteforce, "scan": scan_free,
       "team_sg": team_sg_change, "scanner": scanner_blocked, "root": root_login}
