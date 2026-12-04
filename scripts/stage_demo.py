"""본선 시연 전용 실행판: 노트북 한 대로 '정상 → 공격 → 위험'을 몇 초 안에 보여 준다.

    python scripts/stage_demo.py                       # 인터넷·AWS 없이(가짜 AWS), 디스코드는 이 PC가 받음
    DEMO_DISCORD_WEBHOOK=https://discord.com/api/webhooks/... python scripts/stage_demo.py   # 휴대폰 디스코드로 실제 알림

하는 일
1. 새 폴더(stage_demo/)에 조직 '한빛쇼핑몰' 하나, 계정 3개(김개발 관리자·이대표 보기 전용·최퇴사 처리 가능, 비밀번호는 실행 때
   무작위로 화면에만), 어제 끝낸 경보 2개를 만든다. 그래서 현황판은 '정상'에서 시작한다.
2. 웹서비스를 띄운다(LOGSIGHT_BOARD_POLL_S=3: 현황판·관제 화면이 3초마다 새 경보를 확인).
3. 가짜 AWS(moto) 안에 대기열과 로그 보관 버킷을 만들고, 공격 앞 단계(정찰·키 만들기) CloudTrail 로그를 12분 전 것으로 미리 넣는다.
   실제 AWS에서는 이 앞 단계를 발표 10~15분 전에 해 두면 S3 전달 지연(약 5분)이 문제 되지 않는다.
4. 경보 받기(watch)를 묶음 없이(--group-seconds 0), AI 끔으로 돌린다(AI는 2분 가까이 걸려 무대에서는 미리 돌린 결과를 쓴다).
5. 엔터를 누를 때마다 다음 장면:
   ① 공격 마지막 단계: 탈취한 키로 보안그룹 22번을 전 세계에 연다(EventBridge가 대기열로 보내는 모양 그대로)
   ② GuardDuty: 서버 역할 키가 AWS 밖에서 쓰임(높음)
   ③ 끝(서버를 끈다)
   장면마다 '공격 → 보고서 → 알림'에 걸린 시간을 찍는다.

실제 AWS·디스코드에는 DEMO_DISCORD_WEBHOOK을 줄 때만 디스코드로 보낸다. AWS에는 아무것도 보내지 않는다.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

ACCT, REGION = "111122223333", "ap-northeast-2"
ATTACKER = "203.0.113.66"
PEOPLE = [("kim@hanbit.example", "김개발", "expert", "admin"), ("ceo@hanbit.example", "이대표", "simple", "viewer"),
          ("choi@hanbit.example", "최퇴사", "simple", "triage")]


def iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def ct(name: str, t: datetime, req: dict, resp: dict | None = None) -> dict:
    src = "ec2.amazonaws.com" if name in ("AuthorizeSecurityGroupIngress", "DescribeInstances", "DescribeSecurityGroups") \
        else "sts.amazonaws.com" if name == "GetCallerIdentity" else "iam.amazonaws.com"
    return {"eventVersion": "1.08", "eventTime": iso(t), "eventSource": src, "eventName": name, "awsRegion": REGION,
            "sourceIPAddress": ATTACKER, "userAgent": "aws-cli/2.15",
            "userIdentity": {"type": "IAMUser", "arn": f"arn:aws:iam::{ACCT}:user/app", "accountId": ACCT, "userName": "app",
                             "accessKeyId": "AKIABASEKEY", "sessionContext": {"attributes": {"mfaAuthenticated": "false"}}},
            "requestParameters": req, "responseElements": resp, "eventID": f"stage-{name}-{t:%H%M%S}", "recipientAccountId": ACCT}


def prepare(out: Path, port: int, webhook: str | None, hook_port: int) -> dict[str, str]:
    """조직·계정·지난 경보. 반환: 이메일 → 비밀번호."""
    from logsight import accounts, tenants
    from logsight import alert as al
    from logsight import dashboard as db
    orgs = out / "orgs.json"
    notify = out / "notify.json"
    os.environ["STAGE_DISCORD"] = webhook or f"http://127.0.0.1:{hook_port}/discord"
    notify.write_text(json.dumps({"dashboard_url": f"http://127.0.0.1:{port}",
                                  "channels": [{"type": "discord", "url_env": "STAGE_DISCORD"}]}), encoding="utf-8")
    orgs.write_text(json.dumps({"orgs": [{"id": "hanbit-shop", "name": "한빛쇼핑몰", "aws_accounts": [ACCT],
                                          "notify": str(notify)}], "members": []}, ensure_ascii=False), encoding="utf-8")
    # 어제 받아 끝낸 경보 2개(현황판 달력·추세가 비어 보이지 않게, 위험도는 '정상')
    gd = json.loads((ROOT / "samples/alerts/guardduty_event.json").read_text(encoding="utf-8"))
    now = datetime.now(timezone.utc).replace(microsecond=0)
    for i, (hours, verdict) in enumerate(((20, "resolved"), (27, "ours"))):
        t = now - timedelta(hours=hours)
        e = json.loads(json.dumps(gd))
        e["detail"].update(id=f"stage-old-{i}", type="Recon:EC2/PortProbeUnprotectedPort", severity=5,
                           title="보호되지 않은 포트를 누가 두드림", createdAt=iso(t), updatedAt=iso(t))
        e["detail"].setdefault("service", {}).update(eventFirstSeen=iso(t), eventLastSeen=iso(t))
        r = al.handle(al.parse_event(e), al.Options(out=str(out / "alerts"), use_ai=False, orgs=str(orgs)), now=lambda t=t: t)
        db.save_triage(Path(r["out"]), verdict, now=t + timedelta(minutes=20), by="김개발")
    acc = accounts.Accounts(out / "accounts.db", tenants.load(orgs).orgs)
    pws = {}
    for email, name, view, role in PEOPLE:
        pw = "stage-" + secrets.token_urlsafe(9)
        u, _ = acc.create(email, name, pw, view=view, must_change=False, actor="stage_demo")
        acc.set_role(u.id, "hanbit-shop", role)
        pws[email] = pw
    acc.close()
    return pws


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default="stage_demo", help="시연 폴더(실행할 때마다 지우고 새로 만듦)")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--poll", type=int, default=3, help="현황판이 새 경보를 확인하는 간격(초)")
    a = ap.parse_args(argv)
    for k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        os.environ.pop(k, None)
    os.environ.update(AWS_ACCESS_KEY_ID="stage", AWS_SECRET_ACCESS_KEY="stage", AWS_DEFAULT_REGION=REGION,
                      NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")
    out = Path(a.out).resolve()
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    t_start = time.time()

    got: list[float] = []

    class Hook(BaseHTTPRequestHandler):  # 디스코드 대신 이 PC가 받는다(DEMO_DISCORD_WEBHOOK이 없을 때)
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            got.append(time.time())
            self.send_response(204)
            self.end_headers()

        def log_message(self, *x):
            pass

    hook = HTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=hook.serve_forever, daemon=True).start()
    webhook = os.environ.get("DEMO_DISCORD_WEBHOOK")
    pws = prepare(out, a.port, webhook, hook.server_port)

    env = {**os.environ, "LOGSIGHT_DEMO": "0", "LOGSIGHT_DB": str(out / "accounts.db"), "LOGSIGHT_ORGS": str(out / "orgs.json"),
           "LOGSIGHT_ALERTS_DIR": str(out / "alerts"), "LOGSIGHT_BOARD_POLL_S": str(a.poll)}
    env.pop("LOGSIGHT_TOKEN", None)
    srv = subprocess.Popen([sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", str(a.port)],
                           cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=open(out / "server.log", "w"))
    import urllib.request
    for _ in range(150):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{a.port}/healthz", timeout=1)
            break
        except OSError:
            time.sleep(0.1)
    print(f"[준비 끝 {time.time() - t_start:.1f}초] 브라우저: http://127.0.0.1:{a.port}/login")
    for email, name, _view, role in PEOPLE:
        print(f"  {name} ({role}) {email}  {pws[email]}")
    print("  디스코드: " + ("실제 웹훅으로 보냄" if webhook else "이 PC가 받음(DEMO_DISCORD_WEBHOOK을 주면 휴대폰으로)"))

    import boto3
    from moto import mock_aws

    from logsight import alert as al
    with mock_aws():
        sqs, s3 = boto3.client("sqs", region_name=REGION), boto3.client("s3", region_name=REGION)
        q = sqs.create_queue(QueueName="logsight-alerts", Attributes={"VisibilityTimeout": "900"})["QueueUrl"]
        s3.create_bucket(Bucket="stage-log-archive", CreateBucketConfiguration={"LocationConstraint": REGION})
        now = datetime.now(timezone.utc).replace(microsecond=0)
        pre = [ct("GetCallerIdentity", now - timedelta(minutes=14), {}),
               ct("DescribeInstances", now - timedelta(minutes=13), {}),
               ct("DescribeSecurityGroups", now - timedelta(minutes=13), {}),
               ct("CreateAccessKey", now - timedelta(minutes=12), {"userName": "backup-svc"},
                  {"accessKey": {"accessKeyId": "AKIANEWATTACKER1", "userName": "backup-svc", "status": "Active"}})]
        s3.put_object(Bucket="stage-log-archive", Key=f"AWSLogs/{ACCT}/CloudTrail/{REGION}/{now:%Y/%m/%d}/{ACCT}_pre.json",
                      Body=json.dumps({"Records": pre}).encode())
        opt = al.Options(logs=[],
                         s3=[f"s3://stage-log-archive/AWSLogs/{{account}}/CloudTrail/{REGION}/{{date}}/"],
                         env=str(ROOT / "samples/demo/environment.json"), out=str(out / "alerts"), use_ai=False,
                         orgs=str(out / "orgs.json"), min_severity="medium")
        if hasattr(opt, "group_s"):
            opt.group_s = 0  # 시연은 묶지 않는다(묶음 기본 120초면 그만큼 늦게 뜬다)
        stop = threading.Event()
        done_at: list[float] = []

        def log(s: str) -> None:
            if s.startswith("[분석]"):
                done_at.append(time.time())
            elif s.startswith("[실패]"):
                print("   " + s)

        th = threading.Thread(target=lambda: al.watch(q, opt, sqs=sqs, s3=s3, wait_s=1, log=log, stop=stop.is_set), daemon=True)
        th.start()

        def scene(title: str, body: dict) -> None:
            n0, g0 = len(done_at), len(got)
            t0 = time.time()
            sqs.send_message(QueueUrl=q, MessageBody=json.dumps(body))
            while len(done_at) == n0 and time.time() - t0 < 60:
                time.sleep(0.05)
            if not webhook:
                while len(got) == g0 and time.time() - t0 < 60:
                    time.sleep(0.05)
            rep = f"{done_at[-1] - t0:.2f}초" if len(done_at) > n0 else "실패(60초 안에 보고서 없음)"
            dc = (f", 디스코드 {got[-1] - t0:.2f}초" if len(got) > g0 else "") if not webhook else ", 디스코드로 보냄"
            print(f"  → {title}: 보고서 {rep}{dc}. 현황판은 {a.poll}초 안에 '새 소식' 띠")

        sg = {"groupId": "sg-0shop0000000001", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
              "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}
        gd = json.loads((ROOT / "samples/alerts/guardduty_event.json").read_text(encoding="utf-8"))
        try:
            input("\n엔터 ① 공격 마지막 단계: 탈취한 키로 보안그룹 22번을 전 세계에 열기 ")
            t = datetime.now(timezone.utc).replace(microsecond=0)
            d = ct("AuthorizeSecurityGroupIngress", t, sg)
            scene("보안그룹 22번 개방", {"version": "0", "id": "stage-sg", "detail-type": "AWS API Call via CloudTrail",
                                    "source": "aws.ec2", "account": ACCT, "time": iso(t), "region": REGION, "detail": d})
            input("엔터 ② GuardDuty: 서버 역할 키가 AWS 밖에서 쓰임 ")
            t = datetime.now(timezone.utc).replace(microsecond=0)
            gd["time"] = gd["detail"]["createdAt"] = gd["detail"]["updatedAt"] = iso(t)
            gd["account"] = gd["detail"]["accountId"] = ACCT
            gd["detail"]["id"] = "stage-gd"
            scene("GuardDuty 높음", gd)
            input("엔터 ③ 끝(서버 끄기) ")
        except (EOFError, KeyboardInterrupt):
            pass
        finally:
            stop.set()
            th.join(5)
            srv.terminate()
            srv.wait(10)
            hook.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
