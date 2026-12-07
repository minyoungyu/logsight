"""화면 회원가입(LOGSIGHT_SIGNUP=1) 테스트: 가입 → 바로 로그인 → 내 회사만 보임, 재시작 뒤 같은 계정으로 재로그인,
가입마다 다른 회사(조직 분리), 약한 비밀번호·중복 이메일 거부. TC-SIGNUP-01~06.
"""
from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from logsight import accounts as ac  # noqa: E402
from test_app import _load_app  # noqa: E402
from test_auth import PROD_N, _close_app_db, _csrf  # noqa: E402

ORIGIN = {"origin": "http://testserver"}
PW = "gureum-badasomsom-17"  # 15자 이상, 유출 목록·제품 이름 없음
HOOK = "https://discord.com/api/webhooks/123456789012345678/" + "A" * 40 + "wxyz"


def setUpModule():
    ac._SCRYPT["n"] = 2 ** 12  # 시험은 빠르게(실서버는 2^17). 윈도우 CI 메모리·시간도 줄인다.


def tearDownModule():
    ac._SCRYPT["n"] = PROD_N


def _org_of(c):
    page = c.get("/app")
    m = re.search(r"/o/(s-[0-9a-f]{8})", str(page.url))
    return m.group(1) if m else None


class SignupTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db = str(Path(self.dir.name) / "accounts.sqlite")
        self.alerts = str(Path(self.dir.name) / "alerts")
        self._clients: list = []
        self.c = self._client(self.db, self.alerts)

    def _client(self, db: str, alerts: str | None = None, signup: bool = True, client=None):
        env = {"LOGSIGHT_DB": db}
        if signup:
            env["LOGSIGHT_SIGNUP"] = "1"
        if alerts:
            env["LOGSIGHT_ALERTS_DIR"] = alerts
        c = _load_app(False, env, client=client)
        self._clients.append(c)
        return c

    def tearDown(self):
        for c in self._clients:  # 윈도우는 SQLite 연결이 열려 있으면 임시 폴더를 못 지운다
            _close_app_db(c)
        self.dir.cleanup()

    def _register(self, c, name, email, pw=PW):
        return c.post("/signup", headers=ORIGIN, follow_redirects=False,
                      data={"name": name, "email": email, "password": pw})

    def test_01_box_and_register_own_org(self):
        """TC-SIGNUP-01: 로그인 화면에 회원가입 안내 → 가입 → 바로 로그인 → 내 회사에 들어가 있음."""
        self.assertIn("회원가입", self.c.get("/login").text)
        self.assertIn("회원가입", self.c.get("/signup").text)
        r = self._register(self.c, "김보안", "boan@example.com")
        self.assertEqual(r.status_code, 303)
        org = _org_of(self.c)
        self.assertTrue(org and org.startswith("s-"))
        self.assertEqual(self.c.get(f"/o/{org}").status_code, 200)
        self.assertEqual(self.c.get(f"/o/{org}/members").status_code, 200)

    def test_02_orgs_are_separate(self):
        """TC-SIGNUP-02: 가입할 때마다 다른 회사가 만들어지고 다른 가입자의 회사는 404."""
        self._register(self.c, "갑", "gap@example.com")
        org1 = _org_of(self.c)
        self.c.post("/logout", headers=ORIGIN)
        self._register(self.c, "을", "eul@example.com")
        org2 = _org_of(self.c)
        self.assertNotEqual(org1, org2)
        self.assertEqual(self.c.get(f"/o/{org1}").status_code, 404)

    def test_03_relogin_after_restart(self):
        """TC-SIGNUP-03: 서버를 다시 띄워도(같은 DB) 같은 이메일·비밀번호로 로그인되고 내 회사가 그대로 있다."""
        self._register(self.c, "다시", "again@example.com")
        org = _org_of(self.c)
        c2 = self._client(self.db)  # 재시작처럼 같은 DB로 앱을 새로 읽는다
        self.assertEqual(c2.get(f"/o/{org}", follow_redirects=False).status_code, 303)  # 로그인 전에는 로그인으로 보냄
        r = c2.post("/login", headers=ORIGIN, follow_redirects=False,
                    data={"email": "again@example.com", "password": PW, "next": "/app"})
        self.assertEqual(r.status_code, 303)
        self.assertEqual(c2.get(f"/o/{org}").status_code, 200)

    def test_04_weak_password_and_duplicate_email(self):
        """TC-SIGNUP-04: 짧은 비밀번호 거부, 같은 이메일 재가입 거부."""
        self.assertEqual(self._register(self.c, "짧음", "short@example.com", "short").status_code, 400)
        self.assertEqual(self._register(self.c, "처음", "dup@example.com").status_code, 303)
        self.c.post("/logout", headers=ORIGIN)
        self.assertEqual(self._register(self.c, "또", "dup@example.com").status_code, 400)

    def test_05_rate_limit_per_ip(self):
        """TC-SIGNUP-05: 한 IP에서 너무 많이 가입하면 막힌다(429)."""
        c = self._client(self.db, client=("198.51.100.7", 40000))
        for i in range(5):
            self.assertEqual(self._register(c, f"n{i}", f"u{i}@example.com").status_code, 303)
            c.post("/logout", headers=ORIGIN)
        self.assertEqual(self._register(c, "넘침", "over@example.com").status_code, 429)

    def test_07_top_webhook_box_saves_and_sends(self):
        """TC-SIGNUP-07: 로그인하면 현황판 맨 위에 웹훅 칸이 보이고, 주소를 넣고 켜면 그 조직 채널로 저장된다."""
        from logsight import notify_ui
        self._register(self.c, "웹훅", "hook@example.com")
        org = _org_of(self.c)
        page = self.c.get(f"/o/{org}").text
        self.assertIn("data-role=webhook-top", page)
        self.assertIn("디스코드 알림", page)
        r = self.c.post(f"/o/{org}/settings/notify", headers=ORIGIN,
                        data={"csrf": _csrf(page), "discord_on": "on", "discord_url": HOOK, "discord_min": "low"})
        self.assertEqual(r.status_code, 200)
        chans = notify_ui.channels(Path(self.alerts) / org)
        self.assertTrue(any(c["type"] == "discord" and c["url"] == HOOK for c in chans))

    def test_08_top_box_keeps_gmail(self):
        """TC-SIGNUP-08: 맨 위 웹훅 칸으로 디스코드만 바꿔도 이미 켜 둔 Gmail 설정은 꺼지지 않는다."""
        from logsight import notify_ui
        self._register(self.c, "메일", "mail@example.com")
        org = _org_of(self.c)
        root = Path(self.alerts) / org
        notify_ui.save(root, {"discord": {"enabled": False, "url": "", "min_severity": "low"},
                              "email": {"enabled": True, "user": "ops@example.com", "password": "abcdefghijklmnop",
                                        "to": ["a@example.com"], "min_severity": "medium"}})
        page = self.c.get(f"/o/{org}").text
        r = self.c.post(f"/o/{org}/settings/notify", headers=ORIGIN,
                        data={"csrf": _csrf(page), "discord_on": "on", "discord_url": HOOK,
                              "discord_min": "low", "email_on": "on", "email_min": "medium"})
        self.assertEqual(r.status_code, 200)
        data = notify_ui.load(root)
        self.assertTrue(data["email"]["enabled"])  # Gmail 그대로 켜짐
        self.assertEqual(data["email"]["to"], ["a@example.com"])
        self.assertTrue(data["discord"]["enabled"])

    def test_06_disabled_without_flag(self):
        """TC-SIGNUP-06: LOGSIGHT_SIGNUP가 없으면 /signup은 404, 로그인 화면에도 회원가입 안내가 없다."""
        db = str(Path(self.dir.name) / "plain.sqlite")
        c = self._client(db, signup=False)
        self.assertEqual(c.get("/signup").status_code, 404)
        self.assertEqual(c.post("/signup", headers=ORIGIN,
                                data={"name": "x", "email": "x@example.com", "password": PW}).status_code, 404)


if __name__ == "__main__":
    unittest.main()
