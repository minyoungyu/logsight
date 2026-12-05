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
        for key, name, want in trial.ORDER:  # 누를 때마다 다른 상황, 현황판은 이번 상황의 위험도(위험·주의 둘 다 나옴)
            r = c.post(f"/o/{org}/trial/attack", data={"csrf": csrf}, headers=ORIGIN, follow_redirects=False)
            self.assertEqual(r.status_code, 303, key)
            got = lvl.search(c.get(f"/o/{org}").text).group(1)
            self.assertEqual(got, want, key)
            levels.append(got)
        self.assertEqual(set(levels), {"위험", "주의"})
        page = c.get(f"/o/{org}/alerts?show=all").text
        for t in ("InstanceCredentialExfiltration", "쇼핑몰", "AuthorizeSecurityGroupIngress", "SSHBruteForce", "포트 스캔",
                  "스캐너", "ConsoleLogin"):
            self.assertTrue(t in page, t)
        self.assertTrue("모두 받았습니다" in c.get(f"/o/{org}").text)
        self.assertEqual(c.post(f"/o/{org}/trial/attack", data={"csrf": csrf}, headers=ORIGIN).status_code, 429)
        normal = _load_app(False, {"LOGSIGHT_TRIAL": "0"})
        self.assertEqual(normal.post("/o/default/trial/attack", headers=ORIGIN).status_code, 404)
        self.assertNotIn("trial-attack", normal.get("/o/default").text)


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
