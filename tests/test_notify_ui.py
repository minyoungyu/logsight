"""대시보드 '설정 > 알림'에서 디스코드·Gmail 켜고 끄기(사양서 FR-44, TC-NOTI-UI-01~06).
저장(logsight/notify_ui.py), 경보 처리에서 실제로 그 채널로 보내는지(alert.py), 화면·권한·CSRF·감사 기록(app.py)을 본다.
실행: python -m pytest tests/test_notify_ui.py -q
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from logsight import accounts as ac  # noqa: E402
from logsight import notify as nt  # noqa: E402
from logsight import notify_ui as nu  # noqa: E402
from logsight import tenants as tn  # noqa: E402
from tests.test_app import _load_app  # noqa: E402
from tests.test_auth import PROD_N, PW, _close_app_db, _csrf  # noqa: E402
from tests.test_dashboard import GD_EVENT, _make_alert, _orgs_file  # noqa: E402

HOOK = "https://discord.com/api/webhooks/123456789012345678/" + "A" * 40 + "wxyz"
APPPW = "abcd efgh ijkl mnop"


def setUpModule():
    ac._SCRYPT["n"] = 2 ** 12


def tearDownModule():
    ac._SCRYPT["n"] = PROD_N


class Store(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_default_off_and_no_channels(self):
        """TC-NOTI-UI-01: 파일이 없으면 둘 다 꺼짐, 보낼 채널 0개."""
        d = nu.load(self.root)
        self.assertFalse(d["discord"]["enabled"] or d["email"]["enabled"])
        self.assertEqual(nu.channels(self.root), [])

    def test_save_validate_keep_secret_and_toggle(self):
        """TC-NOTI-UI-02: 형식 검사, 빈칸이면 예전 비밀값 유지, 끄면 채널에서 빠짐."""
        with self.assertRaises(nu.SettingsError):
            nu.update(self.root, {"discord_on": "1", "discord_url": "https://evil.example/api/webhooks/1/x"})
        with self.assertRaises(nu.SettingsError):
            nu.update(self.root, {"discord_on": "1"})  # 주소 없이 켜기
        with self.assertRaises(nu.SettingsError):
            nu.update(self.root, {"email_on": "1", "email_user": "me@gmail.com", "email_password": "my-login-pw", "email_to": "a@b.co"})
        _, note = nu.update(self.root, {"discord_on": "1", "discord_url": HOOK, "discord_min": "high",
                                        "email_on": "1", "email_user": "me@gmail.com", "email_password": APPPW,
                                        "email_to": "a@example.com, b@example.com"}, by="kim@hanbit.example")
        self.assertIn("디스코드 켬", note)
        ch = {c["type"]: c for c in nu.channels(self.root)}
        self.assertEqual(ch["discord"]["url"], HOOK)
        self.assertEqual(ch["discord"]["min_severity"], "high")
        self.assertEqual((ch["email"]["smtp_host"], ch["email"]["smtp_port"]), ("smtp.gmail.com", 587))
        self.assertEqual(ch["email"]["password"], APPPW.replace(" ", ""))
        self.assertEqual(ch["email"]["to"], ["a@example.com", "b@example.com"])
        # 비밀값 칸을 비워 저장(디스코드만 끔): 주소·비밀번호는 그대로 남는다
        nu.update(self.root, {"email_on": "1", "email_to": "a@example.com, b@example.com"})
        d = nu.load(self.root)
        self.assertEqual((d["discord"]["url"], d["email"]["password"]), (HOOK, APPPW.replace(" ", "")))
        self.assertEqual([c["type"] for c in nu.channels(self.root)], ["email"])
        pub = json.dumps(nu.public(d), ensure_ascii=False)
        self.assertNotIn(HOOK, pub)
        self.assertNotIn(APPPW.replace(" ", ""), pub)
        self.assertIn("wxyz", pub)  # 끝 4자리만
        if os.name != "nt":
            self.assertEqual((self.root / nu.FILE).stat().st_mode & 0o077, 0)

    def test_watch_sends_to_ui_channels(self):
        """TC-NOTI-UI-03: 경보 처리 때 화면에서 켠 채널로 보낸다(notify.json이 없어도). 끄면 안 보낸다."""
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            orgs, _ = _orgs_file(d)
            root = Path(d) / "alerts"
            nu.update(root / "hanbit", {"discord_on": "1", "discord_url": HOOK})
            got = []
            with mock.patch.object(nt, "send_all", side_effect=lambda ch, msg: got.append((ch, msg)) or
                                   [{"channel": c["name"], "ok": True} for c in ch]):
                out = _make_alert(str(root), orgs=orgs)
            self.assertEqual(len(got), 1)
            self.assertEqual([c["url"] for c in got[0][0]], [HOOK])
            run = json.loads((out / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(run["notify_channels"], [{"channel": "디스코드(화면 설정)", "ok": True}])
            nu.update(root / "hanbit", {})  # 모두 끔
            got.clear()
            with mock.patch.object(nt, "send_all", side_effect=lambda ch, msg: got.append(ch) or []):
                _make_alert(str(root), {**GD_EVENT, "detail": {**GD_EVENT["detail"], "id": "other-1"}}, orgs=orgs)
            self.assertEqual(got, [])


class Web(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.orgs, _ = _orgs_file(cls.tmp.name)
        cls.root = Path(cls.tmp.name) / "alerts"
        _make_alert(str(cls.root), orgs=cls.orgs)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        (self.root / "hanbit" / nu.FILE).unlink(missing_ok=True)
        self.db = str(Path(self.tmp.name) / f"acc-{self._testMethodName}.db")
        acc = ac.Accounts(self.db, tn.load(self.orgs).orgs)
        for email, name, roles in (("kim@hanbit.example", "김개발", {"hanbit": "admin"}),
                                   ("lee@hanbit.example", "이대표", {"hanbit": "triage"})):
            u, _ = acc.create(email, name, PW, must_change=False)
            for o, r in roles.items():
                acc.set_role(u.id, o, r)
        acc.close()
        self.env = {"LOGSIGHT_ALERTS_DIR": str(self.root), "LOGSIGHT_ORGS": self.orgs, "LOGSIGHT_DB": self.db}
        self.clients = []

    def tearDown(self):
        for c in self.clients:
            _close_app_db(c)

    def _client(self, email: str):
        c = _load_app(False, self.env, client=("203.0.113.5", 5000))
        self.clients.append(c)
        r = c.post("/login", data={"email": email, "password": PW, "next": "/app"}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        return c

    def test_admin_saves_toggles_and_audit(self):
        """TC-NOTI-UI-04: 관리자가 화면에서 켜고 끄고, 비밀값은 화면에 다시 나오지 않고, 감사 기록에 남는다."""
        kim = self._client("kim@hanbit.example")
        page = kim.get("/o/hanbit/settings").text
        self.assertIn("data-role=notifyform", page)
        tok = _csrf(page)
        r = kim.post("/o/hanbit/settings/notify", data={"csrf": tok, "discord_on": "1", "discord_url": HOOK, "discord_min": "medium"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("알림 설정을 저장했습니다", r.text)
        self.assertNotIn(HOOK, r.text)
        self.assertIn("…wxyz", r.text)
        self.assertEqual([c["type"] for c in nu.channels(self.root / "hanbit")], ["discord"])
        r = kim.post("/o/hanbit/settings/notify", data={"csrf": tok, "discord_min": "medium"})  # 체크 해제 = 끄기
        self.assertEqual(nu.channels(self.root / "hanbit"), [])
        self.assertEqual(nu.load(self.root / "hanbit")["discord"]["url"], HOOK)
        audit = kim.get("/o/hanbit/audit").text
        self.assertIn("알림 설정 바꿈", audit)
        bad = kim.post("/o/hanbit/settings/notify", data={"csrf": tok, "discord_on": "1", "discord_url": "http://127.0.0.1:9/x"})
        self.assertEqual(bad.status_code, 400)
        self.assertIn("디스코드 웹훅 주소 형식이 아닙니다", bad.text)

    def test_csrf_and_role_required(self):
        """TC-NOTI-UI-05: CSRF 없으면 거절, 관리자가 아니면 404(설정 화면과 같은 규칙)."""
        kim = self._client("kim@hanbit.example")
        self.assertEqual(kim.post("/o/hanbit/settings/notify", data={"discord_on": "1", "discord_url": HOOK}).status_code, 403)
        lee = self._client("lee@hanbit.example")
        self.assertEqual(lee.post("/o/hanbit/settings/notify", data={"csrf": "x", "discord_on": "1", "discord_url": HOOK}).status_code, 404)
        self.assertEqual(kim.post("/o/club/settings/notify", data={"csrf": "x"}).status_code, 404)
        self.assertFalse((self.root / "hanbit" / nu.FILE).exists())

    def test_test_send_uses_saved_channel(self):
        """TC-NOTI-UI-06: '시험 보내기'는 저장된 값으로 시험 메시지 1개를 보내고 결과를 보여 준다."""
        kim = self._client("kim@hanbit.example")
        tok = _csrf(kim.get("/o/hanbit/settings").text)
        self.assertIn("먼저 이 채널의 값을 저장하세요", kim.post("/o/hanbit/settings/notify/test", data={"csrf": tok, "channel": "discord"}).text)
        kim.post("/o/hanbit/settings/notify", data={"csrf": tok, "discord_url": HOOK})  # 저장만, 꺼 둠
        sent = []
        with mock.patch.object(nt, "_post", side_effect=lambda url, body, h: sent.append(url) or {"ok": True, "status": 204}):
            r = kim.post("/o/hanbit/settings/notify/test", data={"csrf": tok, "channel": "discord"})
        self.assertIn("시험 메시지를 보냈습니다", r.text)
        self.assertEqual(sent, [HOOK])
        with mock.patch.object(nt, "_post", return_value={"ok": False, "status": 404}):
            r = kim.post("/o/hanbit/settings/notify/test", data={"csrf": tok, "channel": "discord"})
        self.assertIn("실패했습니다: HTTP 404", r.text)
        self.assertIn("알림 시험 보냄", kim.get("/o/hanbit/audit").text)


if __name__ == "__main__":
    unittest.main()
