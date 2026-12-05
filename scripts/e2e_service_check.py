"""고객 AWS → 대기열 → LogFinder 분석 → 보고서 → 알림 → 로그인 웹서비스 대시보드까지 끝에서 끝까지 한 번에 확인한다.

실제 AWS·디스코드에는 아무것도 보내지 않는다. 가짜 AWS(moto)에 SQS 대기열과 CloudTrail 로그 버킷을 만들고,
디스코드는 이 PC 안의 임시 HTTP 서버가 받는다. 웹서비스는 실제 uvicorn 서버를 따로 띄워 HTTP로 확인한다.

    pip install -e ".[dev,web]"
    python scripts/e2e_service_check.py            # 결과: reports/e2e_service/점검결과.json · 점검결과.md

확인하는 연결 지점(번호는 docs/종단_연결_점검.md 표와 같다)
  C1 수집: EventBridge 모양 이벤트가 SQS에 들어감(위험 API 3번·GuardDuty·다른 조직·모르는 계정·낮은 등급·경보 아님)
  C2 큐: watch가 받아 처리한 메시지는 지우고, 실패는 남김
  C3 묶음: 같은 API·같은 IP 3번 → 보고서 1개(FR-41)
  C4 분석: S3 CloudTrail 로그를 경보 시각 기준으로 읽어 사건을 만듦
  C5 조직 나눔: 계정 번호로 조직 폴더, 모르는 계정은 _unassigned
  C6 알림: 디스코드 카드에 대시보드 짧은 주소(/alerts/<폴더>)가 들어감, 조직별 notify 설정
  C7 대시보드: 로그인 → 현황판·경보 목록에 방금 경보가 보임, 알림 주소가 조직 주소로 이어짐, 보고서 열림
  C8 권한: 보기 전용은 끝내기 403, 처리 가능은 성공, 다른 조직 사람은 404, 모르는 계정 경보는 아무도 못 봄
  C9 퇴사: 관리자가 계정을 끄면 그 사람의 열린 세션이 바로 막힘
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
OUT = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "reports" / "e2e_service").resolve()
shutil.rmtree(OUT, ignore_errors=True)
OUT.mkdir(parents=True)
os.environ.update(AWS_ACCESS_KEY_ID="testing", AWS_SECRET_ACCESS_KEY="testing", AWS_DEFAULT_REGION="ap-northeast-2",
                  NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")
for k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
    os.environ.pop(k, None)
import boto3  # noqa: E402
import httpx  # noqa: E402
from moto import mock_aws  # noqa: E402

from logsight import alert as al  # noqa: E402
from logsight import tenants  # noqa: E402

try:  # 로그인 웹서비스(PR #77)와 끊김 경보 조직 연결이 들어간 코드에서 돈다. 경보 묶음(PR #78)은 있으면 함께 본다
    from logsight import accounts as acc  # noqa: E402
except ImportError:
    acc = None
if acc is None or not hasattr(al.Options, "heartbeat_account"):
    sys.exit("이 점검은 로그인 웹서비스(#77)·끊김 경보 조직 연결이 들어간 코드에서 돌립니다.")
HAS_GROUP = hasattr(al.Options, "group_s")  # 경보 묶음(#78, FR-41). 없으면 경보마다 보고서 하나

REGION = "ap-northeast-2"
SHOP, CLUB, STRANGER = "111122223333", "444455556666", "999988887777"
checks: list[dict] = []


def check(cid: str, what: str, ok: bool, detail: str = "") -> None:
    checks.append({"id": cid, "what": what, "ok": bool(ok), "detail": detail})
    print(f"[{'통과' if ok else '실패'}] {cid} {what}" + (f" — {detail}" if detail else ""))


# ------------------------------------------------------------------ 가짜 디스코드(조직별 주소 둘)
got: dict[str, list] = {"shop": [], "club": []}


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        ctype = self.headers.get("Content-Type", "")
        if ctype.startswith("multipart/"):
            from email.parser import BytesParser
            from email.policy import HTTP
            msg = BytesParser(policy=HTTP).parsebytes(f"Content-Type: {ctype}\r\n\r\n".encode() + body)
            card = {}
            for part in msg.iter_parts():
                if part.get_param("name", header="content-disposition") == "payload_json":
                    card = json.loads(part.get_content())
            card["_attached"] = True
        else:
            card = json.loads(body)
        got["club" if "club" in self.path else "shop"].append(card)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


hook = HTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=hook.serve_forever, daemon=True).start()


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


WEB_PORT = free_port()
DASH = f"http://127.0.0.1:{WEB_PORT}"
cfg = OUT / "config"
cfg.mkdir()
for org, path in (("shop", "/hook/shop"), ("club", "/hook/club")):
    os.environ[f"E2E_DISCORD_{org.upper()}"] = f"http://127.0.0.1:{hook.server_port}{path}"
    (cfg / f"notify.{org}.json").write_text(json.dumps({"dashboard_url": DASH, "channels": [
        {"type": "discord", "url_env": f"E2E_DISCORD_{org.upper()}"}]}), encoding="utf-8")
(cfg / "orgs.json").write_text(json.dumps({"orgs": [
    {"id": "hanbit-shop", "name": "한빛쇼핑몰", "aws_accounts": [SHOP], "notify": str(cfg / "notify.shop.json")},
    {"id": "security-club", "name": "보안동아리", "aws_accounts": [CLUB], "notify": str(cfg / "notify.club.json")}],
    "members": []}, ensure_ascii=False), encoding="utf-8")
ALERTS = OUT / "alerts"
DB = cfg / "accounts.db"

# ------------------------------------------------------------------ 계정(관리자·처리·보기·다른 조직)
PW = "correct-horse-battery-e2e-2026"
people = {"admin": ("boss@shop.test", "hanbit-shop", "admin"), "triage": ("ops@shop.test", "hanbit-shop", "triage"),
          "viewer": ("intern@shop.test", "hanbit-shop", "viewer"), "club": ("lead@club.test", "security-club", "admin")}
A = acc.Accounts(DB, tenants.load(cfg / "orgs.json").orgs)
for who, (email, org, role) in people.items():
    u, _ = A.create(email, who, PW, must_change=False)
    A.set_role(u.id, org, role)
A.close()

# ------------------------------------------------------------------ 가짜 AWS 이벤트
now = datetime.now(timezone.utc).replace(microsecond=0)
iso = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731


def ct(acct, name, t, req, n, ip="203.0.113.66"):
    return {"eventVersion": "1.08", "eventTime": iso(t), "eventSource": "ec2.amazonaws.com", "eventName": name,
            "awsRegion": REGION, "sourceIPAddress": ip, "userAgent": "aws-cli/2.15",
            "userIdentity": {"type": "IAMUser", "arn": f"arn:aws:iam::{acct}:user/app", "accountId": acct, "userName": "app",
                             "accessKeyId": "AKIABASEKEY"},
            "requestParameters": req, "responseElements": None, "eventID": f"ev-{acct}-{name}-{n}", "recipientAccountId": acct}


def eb(acct, detail, n):
    return {"version": "0", "id": f"eb-{acct}-{n}", "detail-type": "AWS API Call via CloudTrail", "source": "aws.ec2",
            "account": acct, "time": detail["eventTime"], "region": REGION, "detail": detail}


sg = {"groupId": "sg-0e2e000000000001", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
      "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}
shop_ct = [ct(SHOP, "AuthorizeSecurityGroupIngress", now - timedelta(seconds=90 - 20 * i), sg, i) for i in range(3)]
gd = json.loads((ROOT / "samples/alerts/guardduty_event.json").read_text(encoding="utf-8"))
gd["time"] = gd["detail"]["createdAt"] = gd["detail"]["updatedAt"] = iso(now - timedelta(minutes=1))


def gd_for(acct, sev, n, typ=None):
    g = json.loads(json.dumps(gd))
    if typ:
        g["detail"]["type"] = typ
    g["account"] = g["detail"]["accountId"] = acct
    g["id"] = g["detail"]["id"] = f"gd-{acct}-{n}"
    g["detail"]["severity"] = sev
    return g


with mock_aws():
    sqs, s3 = boto3.client("sqs", region_name=REGION), boto3.client("s3", region_name=REGION)
    q = sqs.create_queue(QueueName="logsight-alerts", Attributes={"VisibilityTimeout": "900"})["QueueUrl"]
    s3.create_bucket(Bucket="e2e-log-archive", CreateBucketConfiguration={"LocationConstraint": REGION})
    key = f"AWSLogs/{SHOP}/CloudTrail/{REGION}/{now:%Y/%m/%d}/{SHOP}_CloudTrail_{REGION}_e2e.json"
    s3.put_object(Bucket="e2e-log-archive", Key=key, Body=json.dumps({"Records": shop_ct}).encode())
    # 서버 로그: deploy/host/fluent-bit.conf의 s3_key_format 그대로(hosts/<서버>/YYYY/MM/DD/HHMMSS-<태그>-<UUID>.log.gz)
    import gzip
    kst = now  # 서버 시계는 UTC로 둔다(AWS 기본)
    auth = "".join(f"{(kst - timedelta(seconds=60 - i)).strftime('%b %e %H:%M:%S')} web01 sshd[4{i:03d}]: "
                   f"Failed password for root from 198.51.100.7 port {40000 + i} ssh2\n" for i in range(30))
    auth += f"{kst.strftime('%b %e %H:%M:%S')} web01 sshd[4999]: Accepted password for root from 198.51.100.7 port 41000 ssh2\n"
    s3.put_object(Bucket="e2e-log-archive", Key=f"hosts/web01/{now:%Y/%m/%d/%H%M%S}-host.auth-0e2e.log.gz",
                  Body=gzip.compress(auth.encode()))
    # 생존 신호: web01은 방금, web02는 오래전 날짜 폴더에만 있음 → 끊김
    s3.put_object(Bucket="e2e-log-archive", Key=f"heartbeat/web01/{now:%Y/%m/%d/%H%M%S}-a.txt", Body=b"ok")
    s3.put_object(Bucket="e2e-log-archive", Key="heartbeat/web02/2026/11/01/000000-b.txt", Body=b"ok")
    bodies = [json.dumps(eb(SHOP, d, i)) for i, d in enumerate(shop_ct)]           # 같은 경보 3번 → 묶음 1
    bodies += [json.dumps(gd_for(SHOP, 8, 1)),                                     # 한빛 GuardDuty 높음
               json.dumps(gd_for(CLUB, 5, 1)),                                     # 보안동아리 GuardDuty 중간
               json.dumps(gd_for(STRANGER, 8, 1)),                                 # 등록 안 된 계정
               json.dumps(gd_for(SHOP, 2, 2, "Recon:EC2/PortProbeUnprotectedPort")),  # 낮음 → 건너뜀
               json.dumps({"hello": "not an alert"})]                             # 경보 아님
    for b in bodies:
        sqs.send_message(QueueUrl=q, MessageBody=b)
    n_in = int(sqs.get_queue_attributes(QueueUrl=q, AttributeNames=["ApproximateNumberOfMessages"])
               ["Attributes"]["ApproximateNumberOfMessages"])
    check("C1", "고객 계정 이벤트가 대기열에 들어감", n_in == len(bodies), f"{n_in}/{len(bodies)}개")

    opt = al.Options(logs=[], s3=[f"s3://e2e-log-archive/AWSLogs/{{account}}/CloudTrail/{REGION}/{{date}}/",
                                  "s3://e2e-log-archive/hosts/"],
                     out=str(ALERTS), use_ai=False, min_severity="medium", orgs=str(cfg / "orgs.json"),
                     heartbeat="s3://e2e-log-archive/heartbeat/", **({"group_s": 120} if HAS_GROUP else {}))
    opt.heartbeat_account = SHOP  # 서버 로그 끊김 경보를 한빛 경보로(서버가 한빛 것)
    t0 = time.time()
    done = al.watch(q, opt, sqs=sqs, s3=s3, once=True, wait_s=0, log=lambda s: print("   ", s))
    took = time.time() - t0
    left = int(sqs.get_queue_attributes(QueueUrl=q, AttributeNames=["ApproximateNumberOfMessages",
                                                                    "ApproximateNumberOfMessagesNotVisible"])
               ["Attributes"]["ApproximateNumberOfMessages"])
    inflight = int(sqs.get_queue_attributes(QueueUrl=q, AttributeNames=["ApproximateNumberOfMessagesNotVisible"])
                   ["Attributes"]["ApproximateNumberOfMessagesNotVisible"])
    st = [d["status"] for d in done]
    check("C2", "처리·건너뜀 메시지는 모두 지워짐", left == 0 and inflight == 0, f"남음 {left}, 처리 중 {inflight}, 결과 {st}")
    # 분석이 실패하면(로그 버킷을 못 읽음) 메시지를 지우지 않아 가시성 시간 뒤 다시 온다(여러 번 실패하면 DLQ)
    from dataclasses import replace
    sqs.send_message(QueueUrl=q, MessageBody=json.dumps(gd_for(CLUB, 8, 9, "Backdoor:EC2/C&CActivity.B")))
    bad = replace(opt, s3=["s3://no-such-bucket-e2e/x/"], heartbeat=None, out=str(OUT / "fail_alerts"))
    r_fail = al.watch(q, bad, sqs=sqs, s3=s3, once=True, wait_s=0, log=lambda s: print("   ", s))
    held = int(sqs.get_queue_attributes(QueueUrl=q, AttributeNames=["ApproximateNumberOfMessagesNotVisible"])
               ["Attributes"]["ApproximateNumberOfMessagesNotVisible"])
    check("C2b", "분석이 실패한 메시지는 지우지 않고 대기열에 남김(재시도·DLQ)", not r_fail and held == 1,
          f"처리 결과 {len(r_fail)}개, 대기열에 숨겨진 채 남은 메시지 {held}개")

reports = {p.parent.parent.name + "/" + p.parent.name: p.parent for p in ALERTS.glob("*/*/report.json")}
shop_dirs = sorted(p for k, p in reports.items() if k.startswith("hanbit-shop/"))
club_dirs = sorted(p for k, p in reports.items() if k.startswith("security-club/"))
un_dirs = sorted(p for k, p in reports.items() if k.startswith("_unassigned/"))
ct_dirs = [p for p in shop_dirs if "_cloudtrail_" in p.name]
grp = json.loads((ct_dirs[0] / "alert.json").read_text(encoding="utf-8")) if ct_dirs else {}
if HAS_GROUP:
    check("C3", "같은 위험 API 3번 → 보고서 1개로 묶임(FR-41)", len(ct_dirs) == 1 and grp.get("group_count") == 3,
          f"CloudTrail 보고서 {len(ct_dirs)}개, 묶인 수 {grp.get('group_count')}")
else:
    check("C3", "같은 위험 API 3번 → 경보마다 보고서(묶음 #78 없음)", len(ct_dirs) == 3,
          f"CloudTrail 보고서 {len(ct_dirs)}개")
run = json.loads((ct_dirs[0] / "run.json").read_text(encoding="utf-8")) if ct_dirs else {}
rep = json.loads((ct_dirs[0] / "report.json").read_text(encoding="utf-8")) if ct_dirs else {}
s3_n = sum(x.get("objects", 0) for x in run.get("s3", []))
check("C4", "경보 시각 기준으로 S3 CloudTrail 로그를 읽고 사건을 만듦",
      bool(run) and s3_n >= 1 and run.get("n_events", 0) >= 3 and run.get("n_incidents", 0) >= 1,
      f"S3 파일 {s3_n}개, 이벤트 {run.get('n_events')}건, 사건 {run.get('n_incidents')}건, 수신→보고서 {run.get('received_to_report_s')}초")
hb_dirs = [p for p in ALERTS.glob("*/*_heartbeat_*")]
host_hit = "198.51.100.7" in (ct_dirs[0] / "report.json").read_text(encoding="utf-8") if ct_dirs else False
check("C4b", "서버 로그(Fluent Bit가 S3 hosts/에 올린 auth.log)도 분석에 들어감", host_hit,
      "보고서에 SSH 공격 IP 198.51.100.7 " + ("있음" if host_hit else "없음"))
check("C10", "서버 로그 전송이 끊기면(web02) 경보·보고서가 생기고 조직 화면에 보일 자리에 들어감",
      any(p.parent.name == "hanbit-shop" for p in hb_dirs),
      "끊김 경보 폴더: " + (", ".join(f"{p.parent.name}/{p.name}" for p in hb_dirs) or "없음"))
check("C5", "계정 번호로 조직 폴더가 나뉨(모르는 계정은 _unassigned)",
      len([p for p in shop_dirs if "_heartbeat_" not in p.name]) == (2 if HAS_GROUP else 4) and len(club_dirs) == 1
      and len([p for p in un_dirs if "_heartbeat_" not in p.name]) == 1,
      f"한빛 {len(shop_dirs)} · 동아리 {len(club_dirs)} · 미지정 {len(un_dirs)}")
low_skipped = any(d.get("status") == "skipped" and "등급" in d.get("reason", "") for d in done)
check("C5b", "낮은 등급·경보 아닌 메시지는 보고서 없이 건너뜀",
      low_skipped and any(d.get("reason") == "경보 아님" for d in done), "")

links = []
for c in got["shop"]:
    links += re.findall(rf"{re.escape(DASH)}/alerts/[\w.-]+", json.dumps(c, ensure_ascii=False))
unassigned_cards = [c for c in got["shop"] + got["club"] if any(p.name in json.dumps(c) for p in un_dirs)]
n_shop = len([p for p in shop_dirs])
check("C6", "조직별 디스코드로 경보마다 알림 1개, 대시보드 짧은 주소 포함",
      len(got["shop"]) == n_shop and len(got["club"]) == 1 and len(set(links)) == n_shop and not unassigned_cards,
      f"한빛 카드 {len(got['shop'])} · 동아리 카드 {len(got['club'])} · 주소 {len(set(links))}개 · 미지정 경보 알림 {len(unassigned_cards)}")

# ------------------------------------------------------------------ 웹서비스 띄우기(실제 서버)
env = {**os.environ, "LOGSIGHT_DEMO": "0", "LOGSIGHT_DB": str(DB), "LOGSIGHT_ORGS": str(cfg / "orgs.json"),
       "LOGSIGHT_ALERTS_DIR": str(ALERTS)}
env.pop("LOGSIGHT_TOKEN", None)
srv = subprocess.Popen([sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", str(WEB_PORT)],
                       cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=open(OUT / "uvicorn.log", "w"))
try:
    for _ in range(100):
        try:
            if httpx.get(f"{DASH}/healthz", timeout=1).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.2)

    def login(who: str) -> httpx.Client:
        c = httpx.Client(base_url=DASH, follow_redirects=False, timeout=30)
        r = c.post("/login", data={"email": people[who][0], "password": PW, "next": "/app"})
        assert r.status_code == 303, (who, r.status_code, r.text[:200])
        return c

    adm, tri, vie, club = (login(w) for w in ("admin", "triage", "viewer", "club"))
    home = adm.get("/o/hanbit-shop")
    names = [p.name for p in shop_dirs if "_heartbeat_" not in p.name]
    lst = adm.get("/o/hanbit-shop/alerts")
    check("C7", "로그인 뒤 현황판·경보 목록에 방금 경보가 보임",
          home.status_code == 200 and lst.status_code == 200 and all(n in lst.text for n in names),
          f"현황판 {home.status_code}, 목록 {lst.status_code}, 보인 경보 {sum(n in lst.text for n in names)}/{len(names)}")
    hops = []
    for link in sorted(set(links)):
        r = tri.get(link.replace(DASH, ""))
        hops.append((r.status_code, r.headers.get("location", "")))
    ok_hops = all(code == 303 and loc.startswith("/o/hanbit-shop/alerts/") for code, loc in hops)
    rep_ok = all(tri.get(loc + "/report").status_code == 200 for _, loc in hops) if ok_hops else False
    check("C7b", "알림의 짧은 주소 → 조직 경보 화면 → 보고서가 열림", ok_hops and rep_ok, f"{hops}")
    nologin = httpx.get(f"{DASH}/o/hanbit-shop/alerts/{names[0]}", follow_redirects=False)
    check("C7c", "로그인 없이 경보 주소를 열면 로그인으로 보냄", nologin.status_code in (303, 307, 401),
          f"{nologin.status_code} {nologin.headers.get('location', '')}")

    target = names[0]
    from logsight import dashboard as dsh
    verdict = next(iter(dsh.CLOSE))
    r_v = vie.post(f"/o/hanbit-shop/alerts/{target}/close", data={"verdict": verdict})
    r_t = tri.post(f"/o/hanbit-shop/alerts/{target}/close", data={"verdict": verdict})
    # 끝낸 경보(target) 폴더에서 확인한다. shop_dirs[0]은 이름순이라 초가 바뀌면 끊김 경보 폴더가 될 수 있다
    tri_saved = (next(p for p in shop_dirs if p.name == target) / "triage.json").is_file()
    check("C8", "보기 전용은 경보 끝내기 403, 처리 가능은 저장됨",
          r_v.status_code == 403 and r_t.status_code == 303 and tri_saved, f"viewer {r_v.status_code}, triage {r_t.status_code}")
    r_c = club.get(f"/o/hanbit-shop/alerts/{target}")
    r_c2 = club.get(f"/alerts/{target}")
    r_c3 = club.get("/o/security-club/alerts")
    check("C8b", "다른 조직 사람은 한빛 경보를 못 봄(404), 자기 조직 경보는 보임",
          r_c.status_code == 404 and r_c2.status_code == 404 and club_dirs[0].name in r_c3.text,
          f"조직 주소 {r_c.status_code}, 짧은 주소 {r_c2.status_code}, 자기 조직 {r_c3.status_code}")
    un = un_dirs[0].name if un_dirs else "none"
    seen_un = [c.get(f"/alerts/{un}").status_code for c in (adm, club)] + [adm.get("/o/_unassigned/alerts").status_code]
    check("C8c", "등록 안 된 계정 경보는 아무 조직 화면에도 안 보임", all(s == 404 for s in seen_un), f"{seen_un}")

    page = adm.get("/o/hanbit-shop/members").text
    csrf = re.search(r"name=csrf value='([^']+)'", page)
    A = acc.Accounts(DB)
    vid = A.by_email(people["viewer"][0]).id
    A.close()
    before = vie.get("/o/hanbit-shop").status_code
    r_d = adm.post(f"/o/hanbit-shop/members/{vid}/disable", data={"csrf": csrf.group(1) if csrf else ""})
    after = vie.get("/o/hanbit-shop")
    relog = httpx.post(f"{DASH}/login", data={"email": people["viewer"][0], "password": PW, "next": "/app"})
    check("C9", "관리자가 계정을 끄면 열린 세션이 바로 막히고 다시 로그인도 안 됨",
          before == 200 and r_d.status_code == 200 and after.status_code in (303, 401, 404) and relog.status_code == 401,
          f"끄기 전 {before}, 끄기 {r_d.status_code}, 끈 뒤 {after.status_code}, 다시 로그인 {relog.status_code}")
    hb_names = [p.name for p in hb_dirs if p.parent.name == "hanbit-shop"]
    check("C10b", "서버 로그 끊김 경보가 한빛 경보 목록에 보이고 알림도 감",
          bool(hb_names) and all(n in lst.text for n in hb_names)
          and any(n in json.dumps(c, ensure_ascii=False) for c in got["shop"] for n in hb_names),
          f"목록에 {sum(n in lst.text for n in hb_names)}/{len(hb_names)}")
    ops = adm.get("/o/hanbit-shop/ops")
    check("C7d", "관제 화면도 같은 경보로 열림", ops.status_code == 200, f"{ops.status_code}")
finally:
    srv.terminate()
    srv.wait(10)
    hook.shutdown()

n_ok = sum(c["ok"] for c in checks)
summary = {"at": iso(now), "ok": n_ok, "total": len(checks), "watch_s": round(took, 2), "checks": checks}
(OUT / "점검결과.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
md = [f"# 종단 연결 점검 결과 ({iso(now)})", "", f"통과 {n_ok}/{len(checks)} · watch 1회 {took:.1f}초", "",
      "| 지점 | 확인 | 결과 | 근거 |", "| --- | --- | --- | --- |"]
md += [f"| {c['id']} | {c['what']} | {'통과' if c['ok'] else '실패'} | {c['detail'].replace('|', '/')} |" for c in checks]
(OUT / "점검결과.md").write_text("\n".join(md) + "\n", encoding="utf-8")
print(f"\n통과 {n_ok}/{len(checks)} → {OUT / '점검결과.md'}")
sys.exit(0 if n_ok == len(checks) else 1)
