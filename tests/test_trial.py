"""공개 체험 서버(LOGSIGHT_TRIAL=1) 테스트: 체험 계정 만들기 → 실제 로그인 → 내 조직만 보임, AI·외부 발송·남용 막기.
TC-TRIAL-01~06 (docs/테스트_체크리스트.md)
"""
from __future__ import annotations

import os
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_app import _load_app  # noqa: E402

ORIGIN = {"origin": "http://testserver"}


def _start(c):
    """체험 계정 만들기: 바로 로그인돼 현황판으로 간다. (응답, 조직 id 또는 None)."""
    r = c.post("/trial/start", headers=ORIGIN, follow_redirects=False)
    if r.status_code != 303:
        return r, None
    page = c.get("/app")
    m = re.search(r"/o/(t-[0-9a-f]{8})", str(page.url))
    return r, (m.group(1) if m else None)


class TrialTests(unittest.TestCase):
    def setUp(self):
        self.key = os.environ.get("ANTHROPIC_API_KEY")
        os.environ["ANTHROPIC_API_KEY"] = "sk-test-not-real"
        self.c = _load_app(False, {"LOGSIGHT_TRIAL": "1"})

    def tearDown(self):
        if self.key is None:
            os.environ.pop("ANTHROPIC_API_KEY", None)
        else:
            os.environ["ANTHROPIC_API_KEY"] = self.key

    def test_01_start_login_and_own_org(self):
        """TC-TRIAL-01: 로그인 화면에 체험 버튼 → 계정 생성 → 그 값으로 로그인 → 내 체험 조직에 합성 경보가 있음."""
        self.assertEqual(self.c.get("/healthz").json()["trial"], True)
        self.assertEqual(self.c.get("/docs").status_code, 404)
        self.assertIn("체험 계정 만들기", self.c.get("/login").text)
        r, org = _start(self.c)
        self.assertEqual(r.status_code, 303)  # 새 화면 없이 바로 로그인돼 현황판으로
        self.assertTrue(org)
        r = self.c.get("/app")
        self.assertEqual(r.status_code, 200)
        self.assertIn("data-role=trial", r.text)
        self.assertEqual(self.c.get(f"/o/{org}/alerts").status_code, 200)
        self.assertEqual(self.c.get(f"/o/{org}/members").status_code, 200)

    def test_02_orgs_are_separate(self):
        """TC-TRIAL-02: 다른 체험자의 조직은 404."""
        _, org1 = _start(self.c)
        self.c.post("/logout", headers=ORIGIN)
        _, org2 = _start(self.c)
        self.assertNotEqual(org1, org2)
        self.assertEqual(self.c.get(f"/o/{org1}").status_code, 404)

    def test_03_ai_key_removed(self):
        """TC-TRIAL-03: 체험 서버는 시작 때 AI 키를 지운다(비용 0)."""
        self.assertIsNone(os.environ.get("ANTHROPIC_API_KEY"))

    def test_04_upload_needs_login_and_notify_test_blocked(self):
        """TC-TRIAL-04: 로그 업로드는 로그인해도 거부(내장 로그만 분석), 첫 화면에 업로드 칸 없음, 알림 시험 보내기 거부."""
        r = self.c.get("/", follow_redirects=False)  # 첫 화면 없이 로그인으로
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/app"))
        self.assertIn("체험 계정 만들기", self.c.get("/").text)
        r = self.c.post("/analyze", headers=ORIGIN, files={"logs": ("a.log", b"x")})
        self.assertEqual(r.status_code, 403)
        _, org = _start(self.c)
        for path in ("/analyze", "/web/scan", "/api/web/scan"):
            self.assertEqual(self.c.post(path, headers=ORIGIN, files={"logs": ("a.log", b"x")}).status_code, 403, path)
        r = self.c.post(f"/o/{org}/settings/notify/test", headers=ORIGIN, data={"kind": "discord"})
        self.assertEqual(r.status_code, 403)

    def test_05_rate_limit_per_ip(self):
        """TC-TRIAL-05: 같은 IP에서 1시간 10개를 넘으면 거부."""
        for _ in range(10):
            self.assertEqual(_start(self.c)[0].status_code, 303)
        self.assertEqual(_start(self.c)[0].status_code, 429)


class AttackButtonTests(unittest.TestCase):
    def test_06_starts_normal_then_button_makes_alert(self):
        """TC-TRIAL-06: 체험 조직은 경보 없이 시작, 체험용 버튼으로 실제 분석한 경보가 생겨 위험으로 바뀜, 5개 상한.
        버튼과 주소는 체험 서버에만 있다(일반 서버는 버튼 없음·주소 404)."""
        c = _load_app(False, {"LOGSIGHT_TRIAL": "1"})
        _, org = _start(c)
        r = c.get("/app")
        self.assertIn("data-role=trial-attack", r.text)
        self.assertIn("정상", r.text)
        self.assertEqual(c.get(f"/o/{org}/alerts").text.count("data-role=trial-attack"), 0)  # 버튼은 현황판에만
        self.assertIn("체험 서버 전용, 실제 서비스에는 없음", r.text)
        self.assertIn("체험 서버 전용 버튼입니다. 실제 서비스에는 없습니다", r.text)
        self.assertIn("테스트 실행", r.text)
        self.assertEqual(c.get(f"/o/{org}/alerts").text.count(f"/o/{org}/alerts/2"), 0)
        csrf = re.search(r"name=csrf value='([^']+)'", r.text).group(1)
        self.assertEqual(c.post(f"/o/{org}/trial/attack", data={"csrf": "x"}, headers=ORIGIN).status_code, 404)
        from logsight import trial
        lvl = re.compile(r"data-role=level>([^<]+)<")
        levels = []
        want_of = {name: want for _, name, want in trial.ORDER}
        nxt = re.compile(r"다음 테스트\(\d+/\d+\): <b>([^<]+)</b>")
        seen = []
        worst = "주의"
        for _ in trial.ORDER:  # 누를 때마다 다른 상황(순서는 조직마다 무작위). 앞 경보는 안 끝냈으니 남아서 위험도는 내려가지 않는다
            name = nxt.search(c.get(f"/o/{org}").text).group(1)
            r = c.post(f"/o/{org}/trial/attack", data={"csrf": csrf}, headers=ORIGIN, follow_redirects=False)
            self.assertEqual(r.status_code, 303, name)
            got = lvl.search(c.get(f"/o/{org}").text).group(1)
            worst = "위험" if "위험" in (worst, want_of[name]) else "주의"
            self.assertEqual(got, worst, name)
            levels.append(got)
            seen.append(name)
        self.assertEqual(sorted(seen), sorted(want_of))  # 8가지가 겹치지 않고 모두
        self.assertEqual(levels[-1], "위험")
        self.assertEqual(levels, sorted(levels, key=["주의", "위험"].index))  # 해결하지 않았는데 위험 → 주의로 내려가지 않음
        page = c.get(f"/o/{org}/alerts?show=all").text
        for t in ("InstanceCredentialExfiltration", "쇼핑몰", "AuthorizeSecurityGroupIngress", "SSHBruteForce", "포트 스캔",
                  "스캐너", "ConsoleLogin"):
            self.assertTrue(t in page, t)
        self.assertTrue(re.search(r"다음 테스트\(1/8\)", c.get(f"/o/{org}").text))  # 다 돌면 새로 섞어 다시
        normal = _load_app(False, {"LOGSIGHT_TRIAL": "0"})
        self.assertEqual(normal.post("/o/default/trial/attack", headers=ORIGIN).status_code, 404)
        self.assertNotIn("trial-attack", normal.get("/o/default").text)


class WholePictureTests(unittest.TestCase):
    def test_board_judges_all_open_alerts_not_only_latest(self):
        """TC-TRIAL-08: 위험 경보를 안 끝낸 채 주의 경보가 더 들어와도 현황판(위험도·이유·요약·살펴볼 일·구멍)은
        끝나지 않은 경보 전체로 평가한다. 위험 경보를 끝내야 주의로, 모두 끝내야 정상으로 내려간다."""
        import tempfile

        from logsight import board, dashboard, trial_scenarios as ts
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            ts.RUN["key"](root)
            first = board.collect(root)
            danger_alert = first["incidents"][0]["alert"]
            self.assertEqual(first["risk"]["label"], "위험")
            for k in ("scanner", "root", "team_sg"):  # 뒤에 들어온 것은 모두 '주의' 상황
                ts.RUN[k](root)
            d = board.collect(root)
            self.assertEqual((d["risk"]["label"], d["open_alerts"]), ("위험", 4))
            self.assertEqual(d["incidents"][0]["alert"], danger_alert)       # 가장 급한 사건은 여전히 앞의 위험 경보
            self.assertIn(first["incidents"][0]["title"], board.rule_summary(d))
            self.assertGreater(len({i["alert"] for i in d["incidents"]}), 1)  # 살펴볼 일은 여러 경보에서 모음
            self.assertGreaterEqual(d["n_fix_pending"], first["n_fix_pending"])
            self.assertTrue({x["ip"] for x in first["top_ips"]} <= {x["ip"] for x in d["top_ips"]})
            dashboard.save_triage(root / danger_alert, "resolved")
            d2 = board.collect(root)
            self.assertEqual((d2["risk"]["label"], d2["open_alerts"]), ("주의", 3))
            for p in root.iterdir():
                if p.is_dir() and dashboard.folder(root, p.name):
                    dashboard.save_triage(p, "resolved")
            self.assertEqual(board.collect(root)["risk"]["label"], "정상")


class RandomTests(unittest.TestCase):
    def test_order_and_details_vary(self):
        """TC-TRIAL-06: 체험 조직마다 테스트 순서가 다르고, 같은 장면도 공격자 IP가 매번 바뀐다."""
        import tempfile

        from logsight import accounts, tenants, trial, trial_scenarios
        ten = tenants.Tenants({}, [], legacy=False)
        t = trial.Trials(ten, accounts.Accounts(":memory:"), Path(tempfile.mkdtemp()), lambda r, k: None, per_ip_hour=99)
        orders = set()
        for _ in range(6):
            org = t.start("1.2.3.4")[2]
            t.next_scenario(org)
            orders.add(tuple(t._order[org]))
        self.assertGreater(len(orders), 1)  # 조직마다 순서가 다름(6개가 모두 같을 확률 (1/8!)^5)
        for n in range(3 * len(trial.ORDER)):  # 한 바퀴 안에서는 겹치지 않고, 바퀴가 바뀌어도 바로 같은 게 오지 않음
            (t.root / org / f"a{n}").mkdir(parents=True)
            t.next_scenario(org)
        o = t._order[org]
        for b in range(3):
            self.assertEqual(sorted(o[b * 8:(b + 1) * 8]), list(range(8)))
        self.assertTrue(all(o[i] != o[i + 1] for i in range(len(o) - 1)))
        ips = {trial_scenarios.rand_ip() for _ in range(20)}
        self.assertGreater(len(ips), 5)
        self.assertTrue(all(ip.startswith(("203.0.113.", "198.51.100.")) for ip in ips))


class PathVaryTests(unittest.TestCase):
    def test_graph_differs_each_press(self):
        """TC-TRIAL-07: 같은 장면을 다시 눌러도 공격 경로(출발지·노린 자원·어디까지 갔나)가 달라지고, 위험도는 그대로다."""
        import random
        import tempfile

        from logsight import board, trial_scenarios as ts
        random.seed(7)

        def graph(key):
            with tempfile.TemporaryDirectory() as d:
                ts.RUN[key](Path(d))
                b = board.collect(d)
                return (board.risk(b)["label"], frozenset(x["ip"] for x in b["links_ip_res"]),
                        frozenset(x["res"] for x in b["links_ip_res"]), frozenset(x["stage"] for x in b["links_res_stage"]))
        for key in ("key", "ssh", "scan", "sg"):
            runs = [graph(key) for _ in range(4)]
            self.assertEqual({r[0] for r in runs}, {"위험"}, key)
            self.assertEqual(len({r[1] for r in runs}), 4, key)   # 출발지가 매번 다름
            self.assertGreaterEqual(len({r[2] for r in runs}), 3, key)  # 노린 자원(서버·역할·경로·사용자)도 거의 매번 다름
        stages = {graph(k)[3] for k in ("key", "sg") for _ in range(6)}
        self.assertGreater(len(stages), 2)  # '어디까지 갔나'도 회차마다 다름(계정·키 탈취 / 뒷문 / 유출 / 피해 …)
        self.assertNotIn("i-0abc123def456", str(graph("key")))  # 샘플 서버 id가 그대로 보이지 않음


class NotifyOffTests(unittest.TestCase):
    def test_saved_channels_never_send_on_trial(self):
        """TC-TRIAL-04 보강: 체험 서버에서는 설정에서 켜 둔 디스코드·Gmail도 경보 때 보내지 않는다."""
        import os
        import tempfile
        from unittest import mock

        from logsight import notify_ui
        d = tempfile.mkdtemp()
        notify_ui.update(d, {"discord_on": "on", "discord_url": "https://discord.com/api/webhooks/123456/" + "a" * 30,
                             "discord_min": "low"}, by="t")
        with mock.patch.dict(os.environ, {"LOGSIGHT_TRIAL": "0"}):
            self.assertEqual(len(notify_ui.channels(d)), 1)
        with mock.patch.dict(os.environ, {"LOGSIGHT_TRIAL": "1"}):
            self.assertEqual(notify_ui.channels(d), [])


class EvictTests(unittest.TestCase):
    def test_oldest_org_removed_at_cap(self):
        """TC-TRIAL-05: 체험 조직 수 상한에 닿으면 가장 오래된 조직과 그 경보 폴더를 지운다."""
        import shutil
        import tempfile

        from logsight import accounts, tenants, trial
        d = Path(tempfile.mkdtemp())
        sample = d / "sample"
        (sample / "a1").mkdir(parents=True)
        (sample / "a1" / "report.json").write_text("{}")
        ten = tenants.Tenants({}, [], legacy=False)
        acc = accounts.Accounts(":memory:")
        def make(root, key):
            shutil.copytree(sample / "a1", root / f"a{len(list(root.iterdir()))}")
        t = trial.Trials(ten, acc, d / "alerts", make, max_orgs=2, per_ip_hour=99)
        ids = [t.start("1.2.3.4")[2] for _ in range(3)]
        self.assertNotIn(ids[0], ten.orgs)
        self.assertFalse((d / "alerts" / ids[0]).exists())
        t.attack(ids[2])
        self.assertTrue((d / "alerts" / ids[2] / "a0" / "report.json").exists())
        with self.assertRaises(trial.TrialError):
            t.attack(ids[0])  # 지워진 조직


if __name__ == "__main__":
    unittest.main()
