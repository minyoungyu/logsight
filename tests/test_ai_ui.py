"""대시보드 '설정 > AI 연결'에서 조직별 Claude 키로 2차 AI 판정 켜기(TC-AI-UI-01~06).
저장(logsight/ai_ui.py), 경보 처리에서 그 키로 2차 판정을 돌리는지(alert.py), 화면·권한·CSRF·감사 기록(app.py)을 본다.
실제 Anthropic API는 부르지 않는다. 실행: python -m pytest tests/test_ai_ui.py -q
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from logsight import accounts as ac  # noqa: E402
from logsight import ai_ui as au  # noqa: E402
from logsight import pipeline  # noqa: E402
from logsight import tenants as tn  # noqa: E402
from tests.test_app import _load_app  # noqa: E402
from tests.test_auth import PROD_N, PW, _close_app_db, _csrf  # noqa: E402
from tests.test_dashboard import GD_EVENT, _make_alert, _orgs_file  # noqa: E402

KEY = "sk-ant-api03-" + "A" * 40 + "wxyz"
KEY2 = "sk-ant-api03-" + "B" * 40 + "9876"
REAL_RUN = pipeline.run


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

    def test_default_off_validate_keep_and_forget(self):
        """TC-AI-UI-01: 기본 꺼짐, 형식 검사, 빈칸이면 예전 키 유지, 끄면 안 쓰고, 지우면 사라진다. 화면 값에는 끝 4자리만."""
        self.assertIsNone(au.key_for(self.root))
        with self.assertRaises(au.SettingsError):
            au.update(self.root, {"ai_on": "1"})  # 키 없이 켜기
        with self.assertRaises(au.SettingsError):
            au.update(self.root, {"ai_on": "1", "ai_key": "sk-proj-openai-style-key-000000000000"})
        _, note = au.update(self.root, {"ai_on": "1", "ai_key": f" {KEY} "}, by="kim")
        self.assertNotIn(KEY, note)
        self.assertEqual(au.key_for(self.root), KEY)
        pub = au.public(au.load(self.root))
        self.assertEqual((pub["enabled"], pub["saved"], pub["hint"]), (True, True, "…wxyz"))
        self.assertNotIn(KEY, json.dumps(pub))
        if os.name != "nt":
            self.assertEqual((self.root / au.FILE).stat().st_mode & 0o777, 0o600)
        au.update(self.root, {"ai_on": "1"})  # 빈칸 저장 = 예전 키 유지
        self.assertEqual(au.key_for(self.root), KEY)
        au.update(self.root, {})  # 끔
        self.assertIsNone(au.key_for(self.root))
        self.assertEqual(au.load(self.root)["key"], KEY)
        au.update(self.root, {"ai_forget": "1"})
        self.assertEqual(au.load(self.root)["key"], "")

    def test_use_key_sets_and_restores_env(self):
        """TC-AI-UI-02: 조직 키는 AI 호출 구간에만 환경변수에 들어가고 끝나면 원래 값으로. 키가 없으면 건드리지 않는다."""
        au.update(self.root, {"ai_on": "1", "ai_key": KEY})
        with mock.patch.dict(os.environ, {au.ENV: "server-key"}):
            with au.use_key(self.root) as used:
                self.assertTrue(used)
                self.assertEqual(os.environ[au.ENV], KEY)
            self.assertEqual(os.environ[au.ENV], "server-key")
            with au.use_key(self.root / "other") as used:
                self.assertFalse(used)
                self.assertEqual(os.environ[au.ENV], "server-key")
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(au.ENV, None)
            with au.use_key(self.root):
                self.assertEqual(os.environ[au.ENV], KEY)
            self.assertNotIn(au.ENV, os.environ)

    def test_trial_server_never_stores_or_uses(self):
        """TC-AI-UI-03: 공개 체험 서버에서는 키를 저장하지도 쓰지도 않는다."""
        au.update(self.root, {"ai_on": "1", "ai_key": KEY})
        with mock.patch.dict(os.environ, {"LOGSIGHT_TRIAL": "1"}):
            self.assertIsNone(au.key_for(self.root))
            with self.assertRaises(au.SettingsError):
                au.update(self.root, {"ai_on": "1", "ai_key": KEY2})
        self.assertEqual(au.load(self.root)["key"], KEY)

    def test_alert_uses_org_key_for_second_stage(self):
        """TC-AI-UI-04: 조직이 켜 두면 --ai-followup·서버 키 없이도 2차 AI 판정이 그 조직 키로 돈다. 다른 조직은 그대로 꺼짐."""
        seen = []

        def spy(*a, use_ai=True, **kw):
            if use_ai:
                seen.append(os.environ.get(au.ENV))
            r = REAL_RUN(*a, use_ai=False, **kw)
            if use_ai:
                r["ai_marker"] = True
            return r

        orgs, _ = _orgs_file(self.tmp.name)
        root = self.root / "alerts"
        au.update(root / "hanbit", {"ai_on": "1", "ai_key": KEY})
        with mock.patch.dict(os.environ, {}, clear=False), mock.patch.object(pipeline, "run", spy):
            os.environ.pop(au.ENV, None)
            out = _make_alert(str(root), orgs=orgs)
            for t in threading.enumerate():
                if t.name.startswith("ai-"):
                    t.join(timeout=60)
            self.assertNotIn(au.ENV, os.environ)
        self.assertEqual(seen, [KEY])
        run = json.loads((out / "run.json").read_text(encoding="utf-8"))
        self.assertEqual((run["ai_stage"], run["ai_key"]), ("done", "org"))
        self.assertTrue(json.loads((out / "report.json").read_text(encoding="utf-8")).get("ai_marker"))
        self.assertNotIn(KEY, (out / "run.json").read_text(encoding="utf-8"))
        au.update(root / "hanbit", {})  # 끔
        seen.clear()
        with mock.patch.dict(os.environ, {}, clear=False), mock.patch.object(pipeline, "run", spy):
            os.environ.pop(au.ENV, None)
            out2 = _make_alert(str(root), {**GD_EVENT, "detail": {**GD_EVENT["detail"], "id": "other-ai-1"}}, orgs=orgs)
        self.assertEqual(seen, [])
        self.assertNotIn("ai_key", json.loads((out2 / "run.json").read_text(encoding="utf-8")))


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
        (self.root / "hanbit" / au.FILE).unlink(missing_ok=True)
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

    def test_admin_saves_key_hidden_audit_and_test(self):
        """TC-AI-UI-05: 관리자가 화면에서 키를 넣고 켠다. 키는 화면에 다시 나오지 않고, 감사 기록에 남고, 연결 시험 결과를 보여 준다."""
        kim = self._client("kim@hanbit.example")
        page = kim.get("/o/hanbit/settings").text
        self.assertIn("data-role=aiform", page)
        self.assertIn("AI 연결", page)
        tok = _csrf(page)
        self.assertIn("먼저 Claude API 키를 저장하세요", kim.post("/o/hanbit/settings/ai/test", data={"csrf": tok}).text)
        r = kim.post("/o/hanbit/settings/ai", data={"csrf": tok, "ai_on": "1", "ai_key": KEY})
        self.assertEqual(r.status_code, 200)
        self.assertIn("AI 연결을 저장했습니다", r.text)
        self.assertNotIn(KEY, r.text)
        self.assertIn("…wxyz", r.text)
        self.assertEqual(au.key_for(self.root / "hanbit"), KEY)
        bad = kim.post("/o/hanbit/settings/ai", data={"csrf": tok, "ai_on": "1", "ai_key": "hello"})
        self.assertEqual(bad.status_code, 400)
        self.assertIn("Claude API 키 형식이 아닙니다", bad.text)
        with mock.patch.object(au, "test", return_value=(True, "")) as t:
            ok = kim.post("/o/hanbit/settings/ai/test", data={"csrf": tok})
        self.assertEqual(t.call_args[0][0], KEY)
        self.assertIn("Claude에 연결됐습니다", ok.text)
        with mock.patch.object(au, "test", return_value=(False, "키가 맞지 않거나 꺼진 키입니다")):
            no = kim.post("/o/hanbit/settings/ai/test", data={"csrf": tok})
        self.assertIn("연결 시험에 실패했습니다", no.text)
        audit = kim.get("/o/hanbit/audit").text
        self.assertIn("AI 연결 바꿈", audit)
        self.assertIn("AI 연결 시험", audit)
        self.assertNotIn(KEY, audit)

    def test_csrf_and_role_required(self):
        """TC-AI-UI-06: CSRF 없으면 거절, 관리자가 아니거나 다른 조직이면 404. 아무것도 저장되지 않는다."""
        kim = self._client("kim@hanbit.example")
        self.assertEqual(kim.post("/o/hanbit/settings/ai", data={"ai_on": "1", "ai_key": KEY}).status_code, 403)
        lee = self._client("lee@hanbit.example")
        self.assertEqual(lee.post("/o/hanbit/settings/ai", data={"csrf": "x", "ai_on": "1", "ai_key": KEY}).status_code, 404)
        self.assertEqual(lee.post("/o/hanbit/settings/ai/test", data={"csrf": "x"}).status_code, 404)
        self.assertEqual(kim.post("/o/club/settings/ai", data={"csrf": "x"}).status_code, 404)
        self.assertFalse((self.root / "hanbit" / au.FILE).exists())


if __name__ == "__main__":
    unittest.main()
