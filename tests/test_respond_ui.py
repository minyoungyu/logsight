"""대시보드 '설정 > 자동 격리'와 경보 화면의 '확인했습니다'(TC-RESP-UI-01~05).
저장(logsight/respond_ui.py), 경보 처리·마감 처리에 화면 선택이 반영되는지(alert.py), 화면·권한·CSRF·감사 기록(app.py)을 본다.
AWS는 부르지 않는다(시험 모드와 기록만). 실행: python -m pytest tests/test_respond_ui.py -q
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from logsight import accounts as ac  # noqa: E402
from logsight import alert as al  # noqa: E402
from logsight import respond as rs  # noqa: E402
from logsight import respond_ui as ru  # noqa: E402
from logsight import tenants as tn  # noqa: E402
from tests.test_app import _load_app  # noqa: E402
from tests.test_auth import PROD_N, PW, _close_app_db, _csrf  # noqa: E402
from tests.test_dashboard import _make_alert, _orgs_file  # noqa: E402
from tests.test_respond import ACCT, REGION, rec  # noqa: E402

T0 = datetime(2026, 11, 4, 2, 0, tzinfo=timezone.utc)
RECS = [rec("CreateUser", req={"userName": "evil"})]


def setUpModule():
    ac._SCRYPT["n"] = 2 ** 12


def tearDownModule():
    ac._SCRYPT["n"] = PROD_N


def _key_event(eid: str) -> dict:
    return {"source": "aws.cloudtrail", "detail-type": "AWS API Call via CloudTrail", "id": eid,
            "time": "2026-11-04T02:00:00Z", "account": ACCT, "region": REGION,
            "detail": {**rec("CreateAccessKey", req={"userName": "evil"},
                             resp={"accessKey": {"accessKeyId": "AKIAEVIL", "userName": "evil"}}), "eventID": eid}}


class Store(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.d = Path(self.tmp.name)
        self.root = self.d / "alerts"

    def tearDown(self):
        self.tmp.cleanup()

    def _server(self, mode: str = "enforce") -> str:
        rs._save(self.d / "baseline.json", {"users": [], "roles": [], "access_keys": [], "sg_rules": []})
        rs._save(self.d / "respond.json", {"mode": mode})
        return str(self.d / "respond.json")

    def test_default_and_no_way_to_enforce_from_screen(self):
        """TC-RESP-UI-01: 기본은 끔(서버 설정이 있으면 그대로 따름). 화면 값은 끔·시험 모드·서버 설정 따름뿐이고,
        화면 선택으로 실제 차단이 켜지는 길은 없다. 시험 모드는 서버가 실제 차단이어도 시험 모드로 낮춘다."""
        self.assertEqual(ru.mode(self.root, None), "off")
        self.assertIsNone(ru.effective(self.root, None))
        for bad in ("enforce", "", "on"):
            with self.assertRaises(ru.SettingsError):
                ru.update(self.root, {"respond_mode": bad}, None)
        with self.assertRaises(ru.SettingsError):
            ru.update(self.root, {"respond_mode": "server"}, None)  # 서버 설정 파일이 없으면 고를 수 없다
        _, note = ru.update(self.root, {"respond_mode": "dry-run"}, None, by="kim")
        self.assertIn("시험 모드", note)
        self.assertEqual(ru.effective(self.root, None).mode, "dry-run")
        srv = self._server("enforce")
        self.assertEqual(ru.effective(self.root, srv).mode, "dry-run")  # 화면이 더 안전한 쪽으로 낮춘다
        other = self.d / "alerts2"
        self.assertEqual((ru.mode(other, srv), ru.effective(other, srv).mode), ("server", "enforce"))  # 고른 적 없으면 전과 같다
        ru.update(other, {"respond_mode": "off"}, srv)
        self.assertIsNone(ru.effective(other, srv))
        pub = ru.public(self.root, srv)
        self.assertEqual((pub["mode"], pub["effective"], pub["server_mode"], pub["deadline_min"]), ("dry-run", "dry-run", "enforce", 10.0))
        (self.root / ru.FILE).write_text('{"mode": "enforce"}', encoding="utf-8")  # 파일을 손으로 고쳐도 모르는 값은 무시
        self.assertEqual(ru.mode(self.root, None), "off")

    def test_alert_follows_screen_choice(self):
        """TC-RESP-UI-02: 화면에서 시험 모드를 켜면 서버 설정 없이도 높음 경보에 격리 계획이 대기로 남고, 끄면 서버 설정이 있어도 남지 않는다."""
        a = al.parse_event(_key_event("s1"))
        a.severity = "high"
        opt = al.Options(out=str(self.root), use_ai=False)
        self.assertIsNone(al.handle(a, opt)["response"])  # 기본 끔
        ru.update(self.root, {"respond_mode": "dry-run"}, None)
        b = al.parse_event(_key_event("s2"))
        b.severity = "high"
        r = al.handle(b, opt)
        self.assertEqual((r["response"]["status"], r["response"]["mode"]), ("pending", "dry-run"))
        self.assertEqual(ru.recent(self.root)[0]["status"], "pending")
        srv = self._server("enforce")
        ru.update(self.root, {"respond_mode": "off"}, srv)
        c = al.parse_event(_key_event("s3"))
        c.severity = "high"
        self.assertIsNone(al.handle(c, al.Options(out=str(self.root), use_ai=False, respond=srv))["response"])

    def test_tick_walks_org_folders_with_each_choice(self):
        """TC-RESP-UI-03: 마감 처리는 조직 폴더마다 그 조직의 선택으로 돈다. 시험 모드 조직은 '했을 일'만 기록, 끈 조직은 그대로 둔다."""
        orgs, _ = _orgs_file(self.tmp.name)
        for org in ("hanbit", "club"):
            ru.update(self.root / org, {"respond_mode": "dry-run"}, None)
            rs.prepare(rs.Responder(ru.effective(self.root / org, None)), {"id": org}, RECS, self.root / org / "a1", now=T0)
        ru.update(self.root / "club", {"respond_mode": "off"}, None)
        opt = al.Options(out=str(self.root), use_ai=False, orgs=orgs)
        self.assertEqual(al.respond_tick(opt, now=T0 + timedelta(minutes=9)), [])
        done = al.respond_tick(opt, now=T0 + timedelta(minutes=11))
        self.assertEqual([(d["alert"]["id"], d["status"]) for d in done], [("hanbit", "dry-run")])
        self.assertEqual(done[0]["actions"][0]["outcome"]["result"], "would-do")
        self.assertEqual(ru.read(self.root / "club" / "a1")["status"], "pending")


class Web(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.orgs, _ = _orgs_file(cls.tmp.name)
        cls.root = Path(cls.tmp.name) / "alerts"
        cls.alert = _make_alert(str(cls.root), orgs=cls.orgs)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        org = self.root / "hanbit"
        (org / ru.FILE).unlink(missing_ok=True)
        (self.alert / "triage.json").unlink(missing_ok=True)
        ru.update(org, {"respond_mode": "dry-run"}, None)
        rs.prepare(rs.Responder(ru.effective(org, None)), {"id": "w"}, RECS, self.alert)
        (org / ru.FILE).unlink()
        self.db = str(Path(self.tmp.name) / f"acc-{self._testMethodName}.db")
        acc = ac.Accounts(self.db, tn.load(self.orgs).orgs)
        for email, name, role in (("kim@hanbit.example", "김개발", "admin"), ("lee@hanbit.example", "이대표", "triage"),
                                  ("choi@hanbit.example", "최보기", "viewer")):
            u, _ = acc.create(email, name, PW, must_change=False)
            acc.set_role(u.id, "hanbit", role)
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

    def test_admin_changes_mode_with_audit_others_cannot(self):
        """TC-RESP-UI-04: 관리자가 설정 > 자동 격리에서 시험 모드를 켜고 끈다. 감사 기록에 남는다.
        실제 차단 값·CSRF 없는 요청·관리자가 아닌 사람은 거절되고 아무것도 바뀌지 않는다."""
        kim = self._client("kim@hanbit.example")
        page = kim.get("/o/hanbit/settings").text
        self.assertIn("data-role=rsform", page)
        self.assertIn("자동 격리를 켜면 이렇게 됩니다", page)
        self.assertNotIn("value='enforce'", page)
        self.assertNotIn("value='server'", page)  # 서버 설정 파일이 없으면 고를 수 없다
        tok = _csrf(page)
        self.assertEqual(kim.post("/o/hanbit/settings/respond", data={"respond_mode": "dry-run"}).status_code, 403)
        self.assertEqual(kim.post("/o/hanbit/settings/respond", data={"csrf": tok, "respond_mode": "enforce"}).status_code, 400)
        self.assertEqual(kim.post("/o/hanbit/settings/respond", data={"csrf": tok, "respond_mode": "server"}).status_code, 400)
        lee = self._client("lee@hanbit.example")
        self.assertEqual(lee.post("/o/hanbit/settings/respond", data={"csrf": "x", "respond_mode": "dry-run"}).status_code, 404)
        self.assertEqual(kim.post("/o/club/settings/respond", data={"csrf": "x", "respond_mode": "dry-run"}).status_code, 404)
        self.assertFalse((self.root / "hanbit" / ru.FILE).exists())
        r = kim.post("/o/hanbit/settings/respond", data={"csrf": tok, "respond_mode": "dry-run"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("자동 격리 설정을 저장했습니다", r.text)
        self.assertIn("확인 기다리는 중", r.text)  # 최근 기록
        self.assertEqual(ru.mode(self.root / "hanbit", None), "dry-run")
        kim.post("/o/hanbit/settings/respond", data={"csrf": tok, "respond_mode": "off"})
        self.assertEqual(ru.mode(self.root / "hanbit", None), "off")
        self.assertIn("자동 격리 설정 바꿈", kim.get("/o/hanbit/audit").text)

    def test_alert_page_shows_deadline_and_confirm_stops_it(self):
        """TC-RESP-UI-05: 경보 화면에 '언제까지 확인하지 않으면 무엇을 격리'가 보이고, 처리 가능 역할이 '확인했습니다'를 누르면 멈춘다.
        보기 전용은 못 누른다. 경보를 끝내도 확인한 것으로 남는다."""
        url = f"/o/hanbit/alerts/{self.alert.name}"
        choi = self._client("choi@hanbit.example")
        page = choi.get(url).text
        self.assertIn("data-st=pending", page)
        self.assertIn("자동 격리 대기", page)
        self.assertIn("새로 만들어진 사용자 차단", page)
        self.assertIn("시험 모드", page)
        self.assertNotIn("data-role=rsack", page)
        self.assertEqual(choi.post(url + "/ack", follow_redirects=False).status_code, 403)
        self.assertEqual(ru.read(self.alert)["status"], "pending")
        lee = self._client("lee@hanbit.example")
        self.assertIn("data-role=rsack", lee.get(url).text)
        self.assertEqual(lee.post(url + "/ack", follow_redirects=False).status_code, 303)
        resp = ru.read(self.alert)
        self.assertEqual((resp["status"], resp["ack"]["by"]), ("acknowledged", "이대표"))
        after = lee.get(url).text
        self.assertIn("사람이 확인해 자동 격리를 하지 않았습니다", after)
        self.assertNotIn("data-role=rsack", after)
        self.assertEqual(rs.tick(ru.effective(self.root / "hanbit", None) or rs.Config(), self.root / "hanbit",
                                 now=datetime.now(timezone.utc) + timedelta(minutes=30)), [])
        self.assertIn("자동 격리 멈춤(확인함)", self._client("kim@hanbit.example").get("/o/hanbit/audit").text)
        rs.prepare(rs.Responder(rs.Config(baseline=str(self.root / "b.json"), allowlist=str(self.root / "al.json"))), {"id": "w2"}, RECS, self.alert)
        self.assertEqual(lee.post(url + "/close", data={"verdict": "resolved"}, follow_redirects=False).status_code, 303)
        self.assertEqual(json.loads((self.alert / "response.json").read_text(encoding="utf-8"))["status"], "acknowledged")


if __name__ == "__main__":
    unittest.main()
