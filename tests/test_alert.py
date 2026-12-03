"""경보 연동(logsight/alert.py) 테스트. AWS는 moto로 흉내 내므로 실제 계정·키가 필요 없다."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from logsight import alert as al  # noqa: E402

try:
    import boto3
    from moto import mock_aws
except ImportError:
    boto3 = None

GD_EVENT = json.loads((ROOT / "samples/alerts/guardduty_event.json").read_text(encoding="utf-8"))
REGION = "ap-northeast-2"


def cw_event(state="ALARM", name="web-5xx-rate"):
    return {"source": "aws.cloudwatch", "detail-type": "CloudWatch Alarm State Change", "id": "e1",
            "time": "2026-11-04T01:00:00Z", "account": "111122223333", "region": REGION,
            "detail": {"alarmName": name, "state": {"value": state, "timestamp": "2026-11-04T01:00:00Z"},
                       "previousState": {"value": "OK", "timestamp": "2026-11-04T00:40:00Z"}}}


def ct_event(name="StopLogging"):
    return {"source": "aws.cloudtrail", "detail-type": "AWS API Call via CloudTrail", "id": "e2",
            "time": "2026-11-04T02:00:00Z", "account": "111122223333", "region": REGION,
            "detail": {"eventVersion": "1.08", "eventTime": "2026-11-04T02:00:00Z",
                       "eventSource": "cloudtrail.amazonaws.com", "eventName": name, "eventID": "abc",
                       "sourceIPAddress": "198.51.100.7", "awsRegion": REGION,
                       "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/dev",
                                        "accessKeyId": "AKIAEXAMPLE"}}}


class Parse(unittest.TestCase):
    def test_guardduty(self):
        a = al.parse_event(GD_EVENT)
        self.assertEqual((a.source, a.severity), ("guardduty", "high"))
        self.assertEqual(a.first_seen, datetime(2026, 1, 13, 4, 30, tzinfo=timezone.utc))
        self.assertTrue(a.id.startswith("gd-a1b2"))

    def test_guardduty_severity_bands(self):
        self.assertEqual([al.gd_severity(x) for x in (2, 4, 6.9, 7, 9.5)], ["low", "medium", "medium", "high", "high"])

    def test_cloudwatch_only_alarm_state(self):
        self.assertEqual(al.parse_event(cw_event()).severity, "medium")
        self.assertEqual(al.parse_event(cw_event(name="db-critical")).severity, "high")
        self.assertIsNone(al.parse_event(cw_event(state="OK")))

    def test_cloudtrail_api(self):
        self.assertEqual(al.parse_event(ct_event()).severity, "high")
        self.assertEqual(al.parse_event(ct_event("CreateAccessKey")).severity, "medium")
        self.assertEqual(al.parse_event(ct_event("DescribeInstances")).severity, "low")

    def test_sns_wrapped(self):
        body = json.dumps({"Type": "Notification", "Message": json.dumps(GD_EVENT)})
        self.assertEqual(al.parse_event(al.unwrap(body)).source, "guardduty")

    def test_not_json(self):
        self.assertIsNone(al.unwrap("hello"))


class Handle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name) / "alerts"

    def tearDown(self):
        self.tmp.cleanup()

    def opt(self, **kw):
        return al.Options(logs=[str(ROOT / "samples/demo")], out=str(self.out), use_ai=False, **kw)

    def test_report_from_guardduty_alert(self):
        r = al.handle(al.parse_event(GD_EVENT), self.opt())
        self.assertEqual(r["status"], "done")
        d = Path(r["out"])
        for f in ("report.html", "report.json", "summary.txt", "run.json", "alert.json"):
            self.assertTrue((d / f).is_file(), f)
        rep = json.loads((d / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(rep["events_by_source"].get("guardduty"), 1)  # 경보 자체도 분석 입력
        self.assertGreaterEqual(rep["n_incidents"], 1)
        self.assertIn("[LogFinder] 높음 경보", (d / "summary.txt").read_text(encoding="utf-8"))

    def test_low_severity_skipped(self):
        r = al.handle(al.parse_event(ct_event("DescribeInstances")), self.opt())
        self.assertEqual(r["status"], "skipped")
        self.assertFalse(self.out.exists() and any(self.out.glob("*_cloudtrail_*")))

    def test_cooldown_dedupe(self):
        a = al.parse_event(GD_EVENT)
        self.assertEqual(al.handle(a, self.opt())["status"], "done")
        self.assertEqual(al.handle(a, self.opt())["status"], "skipped")
        later = lambda: datetime.now(timezone.utc) + timedelta(minutes=61)  # noqa: E731
        self.assertEqual(al.handle(a, self.opt(), now=later)["status"], "done")

    def test_window_excludes_old_logs(self):
        # 경보가 2026-11 이고 24시간 앞부터 보므로, 2026-01 의 샘플 로그는 들어가지 않는다
        r = al.handle(al.parse_event(ct_event()), self.opt())
        rep = json.loads((Path(r["out"]) / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(rep["events_by_source"], {"cloudtrail": 1})

    def test_notify_cmd_gets_summary(self):
        marker = Path(self.tmp.name) / "notified.txt"
        script = Path(self.tmp.name) / "n.py"
        script.write_text("import os,shutil;shutil.copy(os.environ['LOGSIGHT_SUMMARY'], r'%s')" % marker)
        r = al.handle(al.parse_event(GD_EVENT), self.opt(notify_cmd=f'"{sys.executable}" "{script}"'))
        self.assertEqual(r["notify"]["returncode"], 0, r["notify"])
        self.assertIn("보고서:", marker.read_text(encoding="utf-8"))

    def test_failure_keeps_message(self):
        with mock.patch.object(al, "handle", side_effect=RuntimeError("boom")):
            self.assertIsNone(al.process_message(json.dumps(GD_EVENT), self.opt(), log=lambda s: None))


def ct_burst(n, name="AuthorizeSecurityGroupIngress", ip="198.51.100.7", start=0):
    """같은 주체가 같은 API를 1분 안에 n번 부른 CloudTrail 경보(eventID는 모두 다름)."""
    out = []
    for i in range(start, start + n):
        ev = ct_event(name)
        ev["detail"] = {**ev["detail"], "eventID": f"burst-{name}-{i}", "sourceIPAddress": ip,
                        "eventTime": f"2026-11-04T02:00:{i % 60:02d}Z"}
        out.append(ev)
    return out


class Grouping(unittest.TestCase):
    """사양서 FR-41(TC-ALERT-GRP-01~05): 같은 경보를 모아 보고서·알림 한 번으로."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name) / "alerts"

    def tearDown(self):
        self.tmp.cleanup()

    def opt(self, **kw):
        return al.Options(logs=[str(ROOT / "samples/demo")], out=str(self.out), use_ai=False, **kw)

    def test_same_key_merges_into_one(self):
        alerts = [al.parse_event(e) for e in ct_burst(30)]
        merged = al.group_alerts(alerts)
        self.assertEqual(len(merged), 1)
        m = merged[0]
        self.assertEqual((m.group_count, len(m.members), len(m.member_details)), (30, 30, 30))
        self.assertIn("같은 경보 30건 묶음", m.title)
        self.assertEqual(m.group_from, min(a.time for a in alerts))
        self.assertEqual(m.time, max(a.time for a in alerts))

    def test_different_api_or_ip_or_source_not_merged(self):
        evs = ct_burst(3) + ct_burst(2, name="CreateAccessKey") + ct_burst(2, ip="203.0.113.9", start=10)
        merged = al.group_alerts([al.parse_event(e) for e in evs + [GD_EVENT, cw_event()]])
        self.assertEqual(sorted(m.group_count for m in merged), [0, 0, 2, 2, 3])

    def test_highest_severity_and_repeated_guardduty_once(self):
        a = al.parse_event(GD_EVENT)
        b = al.parse_event(GD_EVENT)  # 같은 결과가 갱신돼 다시 옴
        m = al.merge_alerts([a, b])
        self.assertEqual((m.group_count, m.members, m.id), (2, [a.id], a.id))
        self.assertEqual(len(m.member_details), 1)
        lo = al.parse_event(ct_event("StopLogging"))
        hi_name = ct_event("StopLogging")
        hi_name["detail"] = {**hi_name["detail"], "eventID": "x2"}
        self.assertEqual(al.merge_alerts([lo, al.parse_event(hi_name)]).severity, "high")

    def test_batch_one_report_with_all_events_and_marks_seen(self):
        bodies = [json.dumps(e) for e in ct_burst(20)]
        rs = al.process_batch(bodies, self.opt(group_s=120), log=lambda s: None)
        self.assertEqual([r["status"] for r in rs], ["done"])
        d = Path(rs[0]["out"])
        self.assertEqual(len(list(self.out.glob("*_cloudtrail_*"))), 1)
        rec = json.loads((d / "inputs" / "alert_cloudtrail.json").read_text(encoding="utf-8"))["Records"]
        self.assertEqual(len(rec), 20)  # 묶인 경보 이벤트가 모두 분석 입력에 들어감
        txt = (d / "summary.txt").read_text(encoding="utf-8")
        self.assertIn("묶음: 같은 경보 20건", txt)
        self.assertEqual(json.loads((d / "alert.json").read_text(encoding="utf-8"))["group_count"], 20)
        # 묶인 경보 하나가 늦게 다시 와도 cooldown 안이면 다시 분석하지 않는다
        again = al.process_batch([bodies[5]], self.opt(group_s=120), log=lambda s: None)
        self.assertEqual(again[0]["status"], "skipped")

    def test_off_means_one_by_one(self):
        rs = al.process_batch([json.dumps(e) for e in ct_burst(3)], self.opt(), log=lambda s: None)
        self.assertEqual([r["status"] for r in rs], ["done"] * 3)

    def test_flush_waits_for_window(self):
        pending = {("k",): {"t0": 100.0, "alerts": [], "receipts": []}}
        self.assertEqual(al.flush_due(pending, 120, 219.0), [])
        self.assertEqual(len(al.flush_due(pending, 120, 220.0)), 1)
        self.assertEqual(pending, {})


@unittest.skipIf(boto3 is None, "moto 없음")
class WithAws(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name) / "alerts"
        self.env = mock.patch.dict(os.environ, {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                                                "AWS_DEFAULT_REGION": REGION})
        self.env.start()
        self.mock = mock_aws()
        self.mock.start()

    def tearDown(self):
        self.mock.stop()
        self.env.stop()
        self.tmp.cleanup()

    def test_fetch_s3_by_date_prefix(self):
        s3 = boto3.client("s3", region_name=REGION)
        s3.create_bucket(Bucket="logsight-test-logs", CreateBucketConfiguration={"LocationConstraint": REGION})
        today = datetime.now(timezone.utc)
        key = f"AWSLogs/111122223333/CloudTrail/{REGION}/{today:%Y/%m/%d}/x.json"
        s3.put_object(Bucket="logsight-test-logs", Key=key, Body=b'{"Records":[]}')
        s3.put_object(Bucket="logsight-test-logs", Key=f"AWSLogs/111122223333/CloudTrail/{REGION}/2020/01/01/old.json", Body=b"{}")
        r = al.fetch_s3(f"s3://logsight-test-logs/AWSLogs/111122223333/CloudTrail/{REGION}/{{date}}/",
                        today - timedelta(hours=2), today, Path(self.tmp.name) / "dl", s3=s3)
        self.assertEqual(r["objects"], 1)
        self.assertTrue((Path(self.tmp.name) / "dl" / "logsight-test-logs" / key).is_file())

    def test_watch_sqs_end_to_end(self):
        sqs = boto3.client("sqs", region_name=REGION)
        q = sqs.create_queue(QueueName="logsight-alerts")["QueueUrl"]
        sqs.send_message(QueueUrl=q, MessageBody=json.dumps(GD_EVENT))
        sqs.send_message(QueueUrl=q, MessageBody=json.dumps(cw_event(state="OK")))  # 경보 아님 → 지움
        opt = al.Options(logs=[str(ROOT / "samples/demo")], out=str(self.out), use_ai=False)
        done = al.watch(q, opt, sqs=sqs, once=True, wait_s=0, log=lambda s: None)
        self.assertEqual(sorted(d["status"] for d in done), ["done", "skipped"])
        left = sqs.get_queue_attributes(QueueUrl=q, AttributeNames=["ApproximateNumberOfMessages",
                                                                    "ApproximateNumberOfMessagesNotVisible"])
        self.assertEqual(sum(int(v) for v in left["Attributes"].values()), 0)
        self.assertEqual(len(list(self.out.glob("*_guardduty_*/report.html"))), 1)

    def test_watch_groups_burst_and_deletes_all(self):
        """FR-41: 1분 안에 같은 경보 25개 → 보고서 1개, 다른 경보는 따로, 메시지는 모두 지움."""
        sqs = boto3.client("sqs", region_name=REGION)
        q = sqs.create_queue(QueueName="logsight-alerts")["QueueUrl"]
        for e in ct_burst(25) + ct_burst(1, name="CreateAccessKey"):
            sqs.send_message(QueueUrl=q, MessageBody=json.dumps(e))
        opt = al.Options(logs=[str(ROOT / "samples/demo")], out=str(self.out), use_ai=False, group_s=120)
        t = [1000.0]

        def clock():
            return t[0]

        loops = [0]

        def stop():  # 한 바퀴에 40초가 지난다고 본다: 10·10·5+1개를 받는 동안(80초) 묶음은 아직 안 나감
            loops[0] += 1
            t[0] += 40
            return loops[0] > 6

        logs: list[str] = []
        done = al.watch(q, opt, sqs=sqs, wait_s=0, log=logs.append, stop=stop, clock=clock)
        self.assertEqual(sorted(d["status"] for d in done), ["done", "done"])
        burst = [d for d in done if d["alert"].get("group_count") == 25]
        self.assertEqual(len(burst), 1)
        self.assertEqual(len(list(self.out.glob("*_cloudtrail_*/report.html"))), 2)
        left = sqs.get_queue_attributes(QueueUrl=q, AttributeNames=["ApproximateNumberOfMessages",
                                                                    "ApproximateNumberOfMessagesNotVisible"])
        self.assertEqual(sum(int(v) for v in left["Attributes"].values()), 0)

    def test_heartbeat_stale_host_raises_alert(self):
        from logsight.heartbeat import check
        s3 = boto3.client("s3", region_name=REGION)
        s3.create_bucket(Bucket="logsight-test-archive", CreateBucketConfiguration={"LocationConstraint": REGION})
        now = datetime.now(timezone.utc)
        s3.put_object(Bucket="logsight-test-archive", Key=f"heartbeat/web1/{now:%Y/%m/%d}/a.txt", Body=b"hb")
        s3.put_object(Bucket="logsight-test-archive", Key="heartbeat/web2/2020/01/01/a.txt", Body=b"hb")
        uri = "s3://logsight-test-archive/heartbeat/"
        rows = {r["host"]: r for r in check(uri, s3=s3)}
        self.assertTrue(rows["web1"]["ok"])
        self.assertFalse(rows["web2"]["ok"])
        self.assertIsNone(rows["web2"]["last"])
        self.assertFalse(check(uri, s3=s3, now=now + timedelta(minutes=10))[0]["ok"])  # 10분 신호 없음 → 끊김

        sqs = boto3.client("sqs", region_name=REGION)
        q = sqs.create_queue(QueueName="logsight-alerts")["QueueUrl"]
        opt = al.Options(logs=[str(ROOT / "samples/demo")], out=str(self.out), use_ai=False, heartbeat=uri)
        done = al.watch(q, opt, sqs=sqs, s3=s3, once=True, wait_s=0, log=lambda s: None)
        self.assertEqual([(d["status"], d["alert"]["source"]) for d in done], [("done", "heartbeat")])
        self.assertIn("web2", (Path(done[0]["out"]) / "summary.txt").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
