"""S9(새 공개 데이터 20종 측정)에서 드러난 빈 곳을 메운 것의 회귀 테스트.
줄은 모두 직접 만든 합성 줄이다(공개 데이터의 줄은 라이선스 때문에 넣지 않는다)."""
from __future__ import annotations

import json
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from logsight.detect import run_detections  # noqa: E402
from logsight.normalize import detect_kind, parse_cloudtrail, parse_sshauth, parse_web_line  # noqa: E402
from logsight.web import webdetect, weblog  # noqa: E402
from logsight.web.webdetect import is_sqli  # noqa: E402
from logsight.web.webprofile import SiteProfile  # noqa: E402

CLF = '203.0.113.5 - - [01/Mar/2026:10:00:00 +0000] "GET /a?b=1 HTTP/1.1" 200 5 "-" "curl/8.0"'


def rules_web(lines: list[str]) -> set[str]:
    ev = weblog.parse_access("\n".join(lines))
    return {f.rule for f in webdetect.run_web_detections(ev, SiteProfile(own_hosts=["example.com"]))}


def rules_auth(lines: list[str]) -> set[str]:
    ev = weblog.parse_auth("\n".join(lines), year=2026)
    return {f.rule for f in webdetect.run_web_detections(ev, SiteProfile())}


class AccessFormatTests(unittest.TestCase):
    def test_vhost_first_without_port(self):
        w = parse_web_line('shop.example.com 203.0.113.5 - - [01/Mar/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x"')
        self.assertEqual((w["src_ip"], w["vhost"]), ("203.0.113.5", "shop.example.com"))

    def test_vhost_then_forwarded_list(self):
        w = parse_web_line('example.com 10.0.0.2, 198.51.100.9 - - [01/Mar/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x"')
        self.assertEqual(w["src_ip"], "198.51.100.9")

    def test_forwarded_list_first_is_not_vhost(self):
        w = parse_web_line('203.0.113.5, 10.0.0.1 - - [01/Mar/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x"')
        self.assertIsNone(w["vhost"])

    def test_milliseconds_in_time(self):
        w = parse_web_line('203.0.113.5 - - [27/Apr/2026:16:07:22.896 +0000] "GET / HTTP/1.1" 200 5 "-" "x"')
        self.assertEqual(w["ts"], datetime(2026, 4, 27, 16, 7, 22, tzinfo=timezone.utc))

    def test_syslog_wrapped(self):
        w = parse_web_line("Mar  1 10:00:01 web1 nginx[2869]: " + CLF)
        self.assertEqual((w["src_ip"], w["path"]), ("203.0.113.5", "/a"))

    def test_key_value_format(self):
        line = ('site="example.com" src_ip="198.51.100.7" user="-" time_local="02/Jul/2026:15:07:55 +0000" '
                'protocol="HTTP/1.1" status="403" bytes_out="163" http_referer="-" http_user_agent="curl/7.81.0" '
                'uri_query="a=1" uri_path="/x.do" http_method="HEAD"')
        w = parse_web_line(line)
        self.assertEqual((w["src_ip"], w["method"], w["uri"], w["status"]), ("198.51.100.7", "HEAD", "/x.do?a=1", "403"))
        self.assertEqual(detect_kind("upload.log", line), "weblog")

    def test_cloudfront_tab_format(self):
        line = "\t".join(["2026-03-01", "10:00:00", "ICN54", "392", "203.0.113.8", "GET", "d1.cloudfront.net",
                          "/index.html", "200", "-", "Mozilla/5.0%20(X11)", "q=1"])
        w = parse_web_line(line)
        self.assertEqual((w["src_ip"], w["uri"], w["ua"]), ("203.0.113.8", "/index.html?q=1", "Mozilla/5.0 (X11)"))
        self.assertEqual(detect_kind("dist.log", "#Version: 1.0\n#Fields: date time\n" + line), "weblog")
        self.assertEqual(len(weblog.parse_access("#Version: 1.0\n" + line)), 1)


class SshFormatTests(unittest.TestCase):
    def test_preauth_disconnect_counts_as_failure(self):
        ev = parse_sshauth("Mar 19 16:47:50 srv sshd[5672]: Disconnected from authenticating user admin "
                           "198.51.100.6 port 33553 [preauth]", year=2026)
        self.assertEqual([(e.src_ip, e.actor, e.outcome) for e in ev], [("198.51.100.6", "admin", "failure")])

    def test_preauth_not_double_counted(self):
        text = ("Mar 19 16:47:49 srv sshd[5]: Invalid user bob from 198.51.100.6 port 3\n"
                "Mar 19 16:47:50 srv sshd[5]: Connection closed by invalid user bob 198.51.100.6 port 3 [preauth]")
        self.assertEqual(len(parse_sshauth(text, year=2026)), 1)

    def test_rfc5424_header(self):
        ev = parse_sshauth("<38>1 2026-01-15T08:22:41.123456+00:00 app-01 sshd 20451 - - Accepted publickey "
                           "for deploy from 192.0.2.5 port 51022 ssh2: RSA SHA256:abcd", year=2026)
        self.assertEqual([(e.actor, e.outcome) for e in ev], [("deploy", "success")])

    def test_iso_with_space_and_solaris_id(self):
        ev = parse_sshauth("2026-03-24 08:38:42.344447-0700  host sshd[2519]: Failed password for root "
                           "from 198.51.100.1 port 43042 ssh2\n"
                           "Aug 18 07:30:25 host sshd[20247]: [ID 800047 auth.notice] Failed password for root "
                           "from 198.51.100.2 port 36942 ssh2", year=2026)
        self.assertEqual([e.src_ip for e in ev], ["198.51.100.1", "198.51.100.2"])

    def test_slow_brute_force(self):
        t0 = datetime(2026, 3, 1, tzinfo=timezone.utc)
        lines = [(t0 + timedelta(minutes=40 * i)).strftime("%b %d %H:%M:%S") +
                 f" srv sshd[{100 + i}]: Failed password for root from 198.51.100.77 port {4000 + i} ssh2"
                 for i in range(24)]  # 16시간 동안 40분마다 1번: 10분 규칙에는 안 걸림
        self.assertIn("SSH_BRUTE_FORCE", rules_auth(lines))
        self.assertNotIn("SSH_BRUTE_FORCE", rules_auth(lines[:10]))


class ExploitAndSqliTests(unittest.TestCase):
    def line(self, uri, method="GET", st=404):
        return f'198.51.100.3 - - [01/Mar/2026:10:00:00 +0000] "{method} {uri} HTTP/1.1" {st} 5 "-" "Go-http-client/1.1"'

    def test_cve_paths(self):
        for uri in ("/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
                    "/index.php?s=/Index/\\think\\app/invokefunction&function=call_user_func_array",
                    "/?class.module.classLoader.resources.context.parent.pipeline.first.pattern=x",
                    "/%24%7B%28%23a%3D%40org.apache.commons.io.IOUtils%40toString%28%40java.lang.Runtime%40getRuntime%28%29%29%29%7D/",
                    "/cgi-bin/.%2e/.%2e/.%2e/bin/sh",
                    "/_ignition/execute-solution",
                    "/php/ztp_gate.php/.js.map"):
            with self.subTest(uri=uri):
                self.assertIn("WEBLOG_EXPLOIT_PROBE", rules_web([self.line(uri)]))
        self.assertIn("WEBLOG_EXPLOIT_PROBE", rules_web([self.line("/api/v2/cmdb/system/admin/admin", "PUT")]))
        self.assertNotIn("WEBLOG_EXPLOIT_PROBE", rules_web([self.line("/api/v2/cmdb/system/admin/admin", "GET")]))
        self.assertNotIn("WEBLOG_EXPLOIT_PROBE", rules_web([self.line("/search?q=${name}", st=200)]))

    def test_quoted_search_is_not_sqli(self):
        self.assertFalse(is_sqli("/search?q='guangzhou'"))
        self.assertFalse(is_sqli("/search?q=it's"))
        self.assertTrue(is_sqli("/item?id=1'"))
        self.assertTrue(is_sqli("/item?id=1'&x=2"))
        self.assertTrue(is_sqli("/s?artist=mountain'''"))


def ct(name, src, ip, ua, key=None, arn=None, params=None, resp=None, t="2026-03-01T10:00:00Z"):
    r = {"eventTime": t, "eventSource": f"{src}.amazonaws.com", "eventName": name, "sourceIPAddress": ip,
         "userAgent": ua, "awsRegion": "us-east-1", "recipientAccountId": "111122223333",
         "userIdentity": {"type": "AssumedRole", "arn": arn or "arn:aws:sts::111122223333:assumed-role/fn-role/fn",
                          "accessKeyId": key or "ASIAEXAMPLEKEY000001", "accountId": "111122223333"}}
    if params:
        r["requestParameters"] = params
    if resp:
        r["responseElements"] = resp
    return r


class CloudTrailTests(unittest.TestCase):
    def run_ct(self, recs):
        return run_detections(parse_cloudtrail(json.dumps({"Records": recs})), {})

    def test_lambda_key_used_from_laptop(self):
        recs = [ct("AssumeRole", "sts", "lambda.amazonaws.com", "lambda.amazonaws.com",
                   resp={"credentials": {"accessKeyId": "ASIAEXAMPLEKEY000001"}}),
                ct("CreateLogStream", "logs", "34.200.0.10", "awslambda-worker/1.0"),
                ct("ListBuckets", "s3", "198.51.100.40", "aws-cli/1.16.19 Python/2.7.10 Darwin/17.7.0",
                   t="2026-03-01T10:05:00Z")]
        fs = [f for f in self.run_ct(recs) if f.rule == "CT_INSTANCE_CRED_MULTI_IP"]
        self.assertEqual(len(fs), 1)
        self.assertEqual({e.src_ip for e in fs[0].events}, {"198.51.100.40"})

    def test_lambda_own_sdk_calls_are_normal(self):
        recs = [ct("AssumeRole", "sts", "lambda.amazonaws.com", "lambda.amazonaws.com",
                   resp={"credentials": {"accessKeyId": "ASIAEXAMPLEKEY000001"}}),
                ct("GetObject", "s3", "34.200.0.11", "Boto3/1.34 md/Botocore#1.34 exec-env/AWS_Lambda_python3.12"),
                ct("PutItem", "dynamodb", "34.200.0.12", "Boto3/1.34 exec-env/AWS_Lambda_python3.12")]
        self.assertNotIn("CT_INSTANCE_CRED_MULTI_IP", {f.rule for f in self.run_ct(recs)})

    def test_eventbridge_schedule(self):
        recs = [ct("PutRule", "events", "198.51.100.40", "aws-cli/2",
                   params={"name": "every5", "scheduleExpression": "rate(5 minutes)"}),
                ct("PutTargets", "events", "198.51.100.40", "aws-cli/2",
                   params={"rule": "every5", "targets": [{"id": "1", "arn": "arn:aws:lambda:us-east-1:111122223333:function:x"}]})]
        fs = [f for f in self.run_ct(recs) if f.rule == "CT_SERVERLESS_CHANGE"]
        self.assertEqual(sum(len(f.events) for f in fs), 2)
        pattern_rule = [ct("PutRule", "events", "198.51.100.40", "aws-cli/2",
                           params={"name": "on-change", "eventPattern": "{\"source\":[\"aws.ec2\"]}"})]
        self.assertNotIn("CT_SERVERLESS_CHANGE", {f.rule for f in self.run_ct(pattern_rule)})


if __name__ == "__main__":
    unittest.main()
