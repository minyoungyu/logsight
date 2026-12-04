"""로그인 웹서비스(사양서 FR-37~40, NFR-26·27) 테스트.
계정·세션 저장소(logsight/accounts.py)와 웹 흐름(app.py: /login, /account/password, /o/<조직>/members, /o/<조직>/audit)을 본다.
조직은 tests/test_dashboard.py와 같은 두 조직(한빛 hanbit, 동아리 club)이고, 경보 폴더는 실제 on-alert 처리로 만든다.
실행: python -m pytest tests/test_auth.py -q
"""
from __future__ import annotations

import re
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from logsight import accounts as ac  # noqa: E402
from logsight import tenants as tn  # noqa: E402
from tests.test_app import _load_app  # noqa: E402
from tests.test_dashboard import ACCT_B, GD_EVENT, _make_alert, _orgs_file  # noqa: E402

PW = "correct-horse-42"
PROD_N = ac._SCRYPT["n"]  # 제품 설정(N=2^17, 해시 하나에 약 128MB·0.3초)


def setUpModule():
    # 시험 속도: 이 파일에서만 N을 낮춘다. 제품 값은 test_production_scrypt_cost가 따로 확인한다.
    ac._SCRYPT["n"] = 2 ** 12


def tearDownModule():
    ac._SCRYPT["n"] = PROD_N


class Clock:
    def __init__(self, t: float = 1_800_000_000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t


def _orgs():
    return {"hanbit": tn.Org("hanbit", "한빛"), "club": tn.Org("club", "동아리")}


class Store(unittest.TestCase):
    """저장소 단위: 해시만 저장, 세션 만료, 잠금, 관리자 규칙."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.clock = Clock()
        self.db = str(Path(self.tmp.name) / "acc.db")
        self.a = ac.Accounts(self.db, _orgs(), now=self.clock)

    def tearDown(self):
        self.a.close()
        self.tmp.cleanup()

    def _user(self, email="kim@hanbit.example", roles=None, pw=PW):
        u, _ = self.a.create(email, email.split("@")[0], pw, must_change=False)
        for o, r in (roles or {"hanbit": "admin"}).items():
            self.a.set_role(u.id, o, r)
        return self.a.get(u.id)

    def test_db_has_no_plain_password_or_session(self):
        self._user()
        u, sid, _ = self.a.login("KIM@hanbit.example ", PW, "203.0.113.5")  # 대소문자·공백은 같은 이메일
        self.assertIsNotNone(u)
        raw = Path(self.db).read_bytes() + b"".join(p.read_bytes() for p in Path(self.tmp.name).glob("acc.db-*"))
        self.assertNotIn(PW.encode(), raw)
        self.assertNotIn(sid.encode(), raw)
        con = sqlite3.connect(self.db)
        row = con.execute("SELECT pw_hash FROM users").fetchone()[0]
        con.close()
        self.assertTrue(row.startswith("scrypt$"))
        self.assertTrue(ac.check_password(PW, row))
        self.assertFalse(ac.check_password(PW + "x", row))

    def test_weak_passwords_rejected(self):
        for bad in ("short", "fourteen-chars", "aaaaaaaaaaaaaaaaaa", "kim@hanbit.example"):
            with self.assertRaises(ac.AccountError):
                self.a.create("kim@hanbit.example", "김", bad)
        with self.assertRaises(ac.AccountError):
            self.a.create("not-an-email", "김", PW)

    def test_session_idle_and_absolute_expiry(self):
        self._user()
        _, sid, _ = self.a.login("kim@hanbit.example", PW)
        self.clock.t += ac.IDLE_SECONDS - 10
        self.assertIsNotNone(self.a.session_user(sid))          # 사용하면 유휴 시간이 다시 센다
        self.clock.t += ac.IDLE_SECONDS - 10
        self.assertIsNotNone(self.a.session_user(sid))
        self.clock.t += ac.IDLE_SECONDS + 1
        self.assertIsNone(self.a.session_user(sid))              # 유휴 만료
        _, sid2, _ = self.a.login("kim@hanbit.example", PW)
        for _ in range(ac.MAX_SECONDS // (ac.IDLE_SECONDS - 60) + 1):
            self.clock.t += ac.IDLE_SECONDS - 60
            self.a.session_user(sid2)
        self.assertIsNone(self.a.session_user(sid2))             # 계속 써도 최대 기간이 지나면 끝
        self.assertIsNone(self.a.session_user("forged"))

    def test_lockout_after_five_failures_even_with_right_password(self):
        self._user()
        for _ in range(ac.FAIL_LIMIT):
            self.assertIsNone(self.a.login("kim@hanbit.example", "wrong-password!")[0])
        u, _, why = self.a.login("kim@hanbit.example", PW)
        self.assertIsNone(u)
        self.assertIn("잠겼", why)
        self.clock.t += ac.LOCK_SECONDS + 1
        self.assertIsNotNone(self.a.login("kim@hanbit.example", PW)[0])

    def test_unknown_email_and_wrong_password_same_message(self):
        self._user()
        self.assertEqual(self.a.login("nobody@x.example", PW)[2], self.a.login("kim@hanbit.example", "nope-nope-nope")[2])

    def test_disable_ends_all_sessions(self):
        admin = self._user()
        lee = self._user("lee@hanbit.example", {"hanbit": "viewer"})
        sids = [self.a.login("lee@hanbit.example", PW)[1] for _ in range(3)]  # PC·휴대폰·노트북
        self.assertEqual(self.a.admin_disable(admin, "hanbit", lee.id), 3)
        self.assertTrue(all(self.a.session_user(s) is None for s in sids))
        self.assertIn("중지", self.a.login("lee@hanbit.example", PW)[2])

    def test_admin_rules(self):
        kim = self._user(roles={"hanbit": "admin"})
        park = self._user("park@club.example", {"club": "admin"})
        both = self._user("both@x.example", {"hanbit": "viewer", "club": "viewer"})
        # 다른 조직에도 속한 사람은 끌 수 없고, 이 조직에서 빼기만
        with self.assertRaises(ac.AccountError):
            self.a.admin_disable(kim, "hanbit", both.id)
        self.a.admin_remove(kim, "hanbit", both.id)
        self.assertEqual(self.a.get(both.id).roles, {"club": "viewer"})
        # 내 조직이 아닌 사람은 손댈 수 없음
        with self.assertRaises(ac.AccountError):
            self.a.admin_role(kim, "hanbit", park.id, "viewer")
        # 나 자신, 마지막 관리자
        with self.assertRaises(ac.AccountError):
            self.a.admin_role(kim, "hanbit", kim.id, "viewer")
        lee = self._user("lee@hanbit.example", {"hanbit": "admin"})
        self.a.admin_role(lee, "hanbit", kim.id, "viewer")  # 관리자가 둘이면 한 명은 내릴 수 있음
        with self.assertRaises(ac.AccountError):
            self.a.admin_remove(self.a.get(kim.id), "hanbit", lee.id)  # 보기 전용은 못 하지만, 저장소는 마지막 관리자도 막는다
        self.assertEqual([u.id for u in self.a.admins("hanbit")], [lee.id])

    def test_password_change_rotates_sessions(self):
        u = self._user()
        _, old_sid, _ = self.a.login("kim@hanbit.example", PW)
        with self.assertRaises(ac.AccountError):
            self.a.change_password(u, "wrong-password", "new-password-123")
        new_sid = self.a.change_password(u, PW, "new-password-123")
        self.assertIsNone(self.a.session_user(old_sid))
        self.assertIsNotNone(self.a.session_user(new_sid))
        self.assertIsNotNone(self.a.login("kim@hanbit.example", "new-password-123")[0])


    def test_common_and_context_passwords_rejected(self):
        """NIST SP 800-63B·ASVS 6.2.4: 유출 목록에 자주 나오는 것·이메일 아이디·제품 이름이 든 것 거절(TC-AUTH-16)."""
        for bad in ("1q2w3e4r5t6y7u8i", "123456789987654321", "PasswordPassword", "logsight" + "1234567", "MyLogFinder-pass", "kimdevel-2026-ok!"):
            with self.assertRaises(ac.AccountError, msg=bad):
                self.a.create("kimdevel@hanbit.example", "김", bad)
        self.assertIsNone(ac.password_problem("violet-anchor-train-7", "kim@hanbit.example"))
        self.assertGreater(len(ac.common_passwords()), 5000)
        self.assertTrue(all(len(w) >= ac.MIN_PASSWORD for w in ac.common_passwords()))

    def test_production_scrypt_cost(self):
        """제품 설정은 OWASP 최소값 이상이고 그 값으로 실제 해시·확인이 된다(메모리 상한 포함, TC-AUTH-19)."""
        self.assertGreaterEqual(PROD_N, 2 ** 17)
        self.assertEqual((ac._SCRYPT["r"], ac._SCRYPT["p"]), (8, 1))
        old = ac._SCRYPT["n"]
        ac._SCRYPT["n"] = PROD_N
        try:
            h = ac.hash_password(PW)
        finally:
            ac._SCRYPT["n"] = old
        self.assertTrue(h.startswith(f"scrypt${PROD_N}$8$1$"))
        self.assertTrue(ac.check_password(PW, h))

    def test_weak_hash_upgraded_on_login(self):
        """예전 설정(N=2^14)으로 만든 해시는 다음 로그인 때 지금 설정으로 다시 만든다(TC-AUTH-19)."""
        u = self._user()
        old = dict(ac._SCRYPT)
        ac._SCRYPT["n"] = 2 ** 10
        try:
            weak = ac.hash_password(PW)
        finally:
            ac._SCRYPT.update(old)
        self.a._x("UPDATE users SET pw_hash=? WHERE id=?", (weak, u.id))
        self.assertTrue(ac.needs_rehash(weak))
        self.assertIsNotNone(self.a.login("kim@hanbit.example", PW)[0])
        now = self.a._q("SELECT pw_hash FROM users WHERE id=?", (u.id,))[0]["pw_hash"]
        self.assertEqual(now.split("$")[1], str(ac._SCRYPT["n"]))
        self.assertFalse(ac.needs_rehash(now))
        self.assertIsNotNone(self.a.login("kim@hanbit.example", PW)[0])

    def test_temp_password_expires_after_72h(self):
        """관리자가 준 임시 비밀번호는 72시간 안에만(ASVS 6.4.1, TC-AUTH-20). 다시 발급하면 새로 72시간."""
        kim = self._user()
        u, temp = self.a.admin_add(kim, "hanbit", "new@hanbit.example", "신입", "viewer")
        self.clock.t += ac.TEMP_SECONDS + 1
        user, _, why = self.a.login("new@hanbit.example", temp)
        self.assertIsNone(user)
        self.assertIn("만료", why)
        temp2 = self.a.admin_reset(kim, "hanbit", u.id)
        self.clock.t += ac.TEMP_SECONDS - 60
        self.assertIsNotNone(self.a.login("new@hanbit.example", temp2)[0])

    def test_admin_can_unlock_deliberately_locked_account(self):
        """이메일만 아는 사람이 일부러 잠근 계정을 관리자가 임시 비밀번호 재발급으로 바로 풂(ASVS 6.1.1, TC-AUTH-18)."""
        kim = self._user()
        lee = self._user("lee@hanbit.example", {"hanbit": "admin"})
        for _ in range(ac.FAIL_LIMIT):
            self.a.login("lee@hanbit.example", "attacker-guess")
        self.assertTrue(self.a.locked("lee@hanbit.example"))
        temp = self.a.admin_reset(kim, "hanbit", lee.id)
        self.assertFalse(self.a.locked("lee@hanbit.example"))
        self.assertIsNotNone(self.a.login("lee@hanbit.example", temp)[0])

    def test_audit_is_never_deleted(self):
        """감사 기록을 지우는 코드가 없고, 계정을 꺼도 기록이 남는다(TC-AUTH-21)."""
        src = (ROOT / "logsight" / "accounts.py").read_text(encoding="utf-8") + (ROOT / "app.py").read_text(encoding="utf-8")
        self.assertNotRegex(src, r"(?i)(DELETE\s+FROM|DROP\s+TABLE|UPDATE)\s+audit")
        kim = self._user()
        lee = self._user("lee@hanbit.example", {"hanbit": "viewer"})
        self.a.login("lee@hanbit.example", PW)
        self.a.admin_disable(kim, "hanbit", lee.id)
        acts = [r["action"] for r in self.a.audit_for_org("hanbit")]
        self.assertIn("login", acts)
        self.assertIn("account_disable", acts)

def _close_app_db(client) -> None:
    """시험용으로 따로 읽은 app.py의 계정 DB 연결을 닫는다."""
    for r in client.app.routes:
        acc = getattr(getattr(r, "endpoint", None), "__globals__", {}).get("ACCOUNTS")
        if acc is not None:
            acc.close()
            return


def _csrf(html: str) -> str:
    m = re.search(r"name=csrf value='([0-9a-f]+)'", html)
    assert m, "csrf 칸이 없음"
    return m.group(1)


class Web(unittest.TestCase):
    """웹 흐름: 한빛 관리자 김, 한빛 보기 전용 이, 동아리 관리자 박."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.orgs, _ = _orgs_file(cls.tmp.name)
        cls.root = Path(cls.tmp.name) / "alerts"
        cls.a = _make_alert(str(cls.root), orgs=cls.orgs)
        cls.b = _make_alert(str(cls.root), {**GD_EVENT, "account": ACCT_B, "detail": {**GD_EVENT["detail"], "id": "club-1"}},
                            orgs=cls.orgs)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.db = str(Path(self.tmp.name) / f"acc-{self._testMethodName}.db")
        acc = ac.Accounts(self.db, tn.load(self.orgs).orgs)
        for email, name, roles in (("kim@hanbit.example", "김개발", {"hanbit": "admin"}),
                                   ("lee@hanbit.example", "이대표", {"hanbit": "viewer"}),
                                   ("park@club.example", "박동아리", {"club": "admin"})):
            u, _ = acc.create(email, name, PW, must_change=False)
            for o, r in roles.items():
                acc.set_role(u.id, o, r)
        acc.close()
        self.env = {"LOGSIGHT_ALERTS_DIR": str(self.root), "LOGSIGHT_ORGS": self.orgs, "LOGSIGHT_DB": self.db}

    def tearDown(self):
        for c in getattr(self, "_clients", []):  # 윈도우: 열린 DB 파일은 지울 수 없다
            _close_app_db(c)

    def _client(self, email: str | None = None, pw: str = PW):
        c = _load_app(False, self.env, client=("203.0.113.5", 5000))
        self.__dict__.setdefault("_clients", []).append(c)
        if email:
            r = c.post("/login", data={"email": email, "password": pw, "next": "/app"}, follow_redirects=False)
            self.assertEqual(r.status_code, 303, r.text[:300])
        return c

    def _same_app_client(self, c, email: str):
        """같은 서버(같은 DB 연결)에 다른 사람이 로그인한 브라우저."""
        from fastapi.testclient import TestClient
        c2 = TestClient(c.app, client=("198.51.100.7", 5000))
        self.assertEqual(c2.post("/login", data={"email": email, "password": PW, "next": "/app"},
                                 follow_redirects=False).status_code, 303)
        return c2

    def test_login_page_and_cookie_flags(self):
        c = self._client()
        r = c.get(f"/o/hanbit/alerts/{self.a.name}", follow_redirects=False)
        self.assertEqual((r.status_code, r.headers["location"]), (303, f"/login?next=/o/hanbit/alerts/{self.a.name}"))
        page = c.get("/login").text
        self.assertIn("name=email", page)
        self.assertIn("name=password", page)
        self.assertEqual(c.post("/login", data={"email": "kim@hanbit.example", "password": "wrong-password"}).status_code, 401)
        r = c.post("/login", data={"email": "kim@hanbit.example", "password": PW, "next": f"/o/hanbit/alerts/{self.a.name}"},
                   follow_redirects=False)
        self.assertEqual(r.headers["location"], f"/o/hanbit/alerts/{self.a.name}")
        sc = r.headers["set-cookie"].lower()
        self.assertIn("logsight_session=", sc)
        self.assertIn("httponly", sc)
        self.assertIn("samesite=lax", sc)
        self.assertEqual(c.get(f"/o/hanbit/alerts/{self.a.name}").status_code, 200)
        # 예전 접속 키 방식의 쿠키는 이 모드에서 통하지 않는다
        c2 = self._client()
        c2.cookies.set("logsight_token", "lsk_anything")
        self.assertEqual(c2.get("/o/hanbit", follow_redirects=False).status_code, 303)

    def test_org_isolation_and_member_pages_admin_only(self):
        lee = self._client("lee@hanbit.example")
        self.assertEqual(lee.get("/o/hanbit").status_code, 200)
        self.assertEqual(lee.get("/o/club").status_code, 404)
        self.assertEqual(lee.get(f"/o/club/alerts/{self.b.name}").status_code, 404)
        self.assertEqual(lee.get("/o/hanbit/members").status_code, 404)  # 보기 전용
        self.assertEqual(lee.get("/o/hanbit/audit").status_code, 404)
        kim = self._client("kim@hanbit.example")
        self.assertEqual(kim.get("/o/club/members").status_code, 404)  # 다른 조직
        page = kim.get("/o/hanbit/members").text
        self.assertIn("lee@hanbit.example", page)
        self.assertNotIn("park@club.example", page)
        self.assertIn("/o/hanbit/members", kim.get("/o/hanbit").text)  # 메뉴에 구성원
        self.assertNotIn("/o/hanbit/members", lee.get("/o/hanbit").text)

    def test_offboarding_blocks_next_request(self):
        kim = self._client("kim@hanbit.example")
        lee = self._same_app_client(kim, "lee@hanbit.example")
        self.assertEqual(lee.get("/o/hanbit").status_code, 200)
        lee_id = re.search(r"/o/hanbit/members/(\d+)/disable", kim.get("/o/hanbit/members").text).group(1)
        tok = _csrf(kim.get("/o/hanbit/members").text)
        r = kim.post(f"/o/hanbit/members/{lee_id}/disable", data={"csrf": tok})
        self.assertEqual(r.status_code, 200)
        self.assertIn("세션 1개를 끊었습니다", r.text)
        # 이미 열려 있던 세션도 바로 막힘, 다시 로그인도 안 됨
        self.assertEqual(lee.get("/o/hanbit", follow_redirects=False).status_code, 303)
        self.assertEqual(lee.get(f"/o/hanbit/alerts/{self.a.name}/report.json", follow_redirects=False).status_code, 303)
        self.assertEqual(lee.post("/login", data={"email": "lee@hanbit.example", "password": PW}).status_code, 401)
        audit = kim.get("/o/hanbit/audit").text
        self.assertIn("계정 끔(퇴사 처리)", audit)
        self.assertNotIn(PW, audit)

    def test_role_change_applies_immediately(self):
        kim = self._client("kim@hanbit.example")
        lee = self._same_app_client(kim, "lee@hanbit.example")
        close = f"/o/hanbit/alerts/{self.a.name}/close"
        self.assertEqual(lee.post(close, data={"verdict": "resolved"}).status_code, 403)
        page = kim.get("/o/hanbit/members").text
        lee_id = re.search(r"/o/hanbit/members/(\d+)/role", page).group(1)
        self.assertEqual(kim.post(f"/o/hanbit/members/{lee_id}/role", data={"csrf": _csrf(page), "role": "triage"}).status_code, 200)
        self.assertEqual(lee.post(close, data={"verdict": "resolved"}, follow_redirects=False).status_code, 303)
        # 조직에서 빼면 다음 요청부터 없는 조직처럼 404
        kim.post(f"/o/hanbit/members/{lee_id}/remove", data={"csrf": _csrf(page)})
        self.assertEqual(lee.get("/o/hanbit").status_code, 404)

    def test_add_member_forces_password_change(self):
        kim = self._client("kim@hanbit.example")
        page = kim.get("/o/hanbit/members").text
        r = kim.post("/o/hanbit/members/add", data={"csrf": _csrf(page), "email": "new@hanbit.example", "name": "신입",
                                                     "role": "viewer", "view": "simple"})
        self.assertEqual(r.status_code, 200)
        temp = re.search(r"data-role=temppw>([^<]+)<", r.text).group(1)
        new = self._client()
        r = new.post("/login", data={"email": "new@hanbit.example", "password": temp, "next": "/o/hanbit"}, follow_redirects=False)
        self.assertEqual(r.headers["location"], "/account/password")
        self.assertEqual(new.get("/o/hanbit", follow_redirects=False).headers["location"], "/account/password")
        form = new.get("/account/password").text
        bad = new.post("/account/password", data={"csrf": _csrf(form), "old": temp, "new": "brand-new-pass-1", "new2": "x"})
        self.assertEqual(bad.status_code, 400)
        r = new.post("/account/password", data={"csrf": _csrf(form), "old": temp, "new": "brand-new-pass-1",
                                                "new2": "brand-new-pass-1"}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertEqual(new.get("/o/hanbit").status_code, 200)
        # 임시 비밀번호는 더 이상 안 됨
        self.assertEqual(self._client().post("/login", data={"email": "new@hanbit.example", "password": temp}).status_code, 401)

    def test_csrf_and_cross_site_refused(self):
        kim = self._client("kim@hanbit.example")
        page = kim.get("/o/hanbit/members").text
        lee_id = re.search(r"/o/hanbit/members/(\d+)/disable", page).group(1)
        self.assertEqual(kim.post(f"/o/hanbit/members/{lee_id}/disable", data={}).status_code, 403)
        self.assertEqual(kim.post(f"/o/hanbit/members/{lee_id}/disable", data={"csrf": "0" * 32}).status_code, 403)
        r = kim.post(f"/o/hanbit/members/{lee_id}/disable", data={"csrf": _csrf(page)},
                     headers={"origin": "https://evil.example", "sec-fetch-site": "cross-site"})
        self.assertEqual(r.status_code, 403)
        self.assertIn("사용 중", kim.get("/o/hanbit/members").text)

    def test_logout_kills_server_session(self):
        kim = self._client("kim@hanbit.example")
        sid = kim.cookies.get("logsight_session")
        kim.post("/logout", data={"csrf": _csrf(kim.get("/o/hanbit").text)})
        thief = self._client()
        thief.cookies.set("logsight_session", sid)
        self.assertEqual(thief.get("/o/hanbit", follow_redirects=False).status_code, 303)

    def test_https_adds_hsts_and_secure_cookie(self):
        """HTTPS로 받으면 HSTS 1년과 Secure 세션 쿠키(ASVS 3.4.1·3.3.1, TC-AUTH-17)."""
        from fastapi.testclient import TestClient
        c = self._client()
        hs = TestClient(c.app, base_url="https://testserver", client=("203.0.113.5", 5000))
        r = hs.post("/login", data={"email": "kim@hanbit.example", "password": PW, "next": "/app"}, follow_redirects=False)
        self.assertIn("secure", r.headers["set-cookie"].lower())
        self.assertEqual(r.headers.get("strict-transport-security"), "max-age=31536000")
        self.assertNotIn("strict-transport-security", c.get("/login").headers)  # http에는 붙이지 않음

    def test_lockout_over_http(self):
        c = self._client()
        for _ in range(ac.FAIL_LIMIT):
            c.post("/login", data={"email": "kim@hanbit.example", "password": "wrong-password"})
        r = c.post("/login", data={"email": "kim@hanbit.example", "password": PW})
        self.assertEqual(r.status_code, 429)
        self.assertIn("잠겼", r.text)


class Compatibility(unittest.TestCase):
    """LOGSIGHT_DB가 없으면 예전 방식 그대로(NFR-27), 공개 데모에서는 계정 기능이 꺼짐."""

    def test_no_db_keeps_key_login_and_hides_member_pages(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            orgs, keys = _orgs_file(d)
            c = _load_app(False, {"LOGSIGHT_ORGS": orgs, "LOGSIGHT_ALERTS_DIR": str(Path(d) / "alerts")},
                          client=("203.0.113.5", 5000))
            self.assertIn("name=token", c.get("/login").text)
            self.assertEqual(c.post("/login", data={"token": keys["kim"], "next": "/app"}, follow_redirects=False).status_code, 303)
            self.assertEqual(c.get("/o/hanbit/members").status_code, 404)
            self.assertEqual(c.get("/account/password").status_code, 404)

    def test_demo_ignores_db(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            c = _load_app(True, {"LOGSIGHT_DB": str(Path(d) / "x.db")})
            self.assertEqual(c.get("/o/sample").status_code, 200)
            self.assertEqual(c.get("/account/password").status_code, 404)
            self.assertFalse((Path(d) / "x.db").exists())


class Cli(unittest.TestCase):
    def test_account_cli_add_disable(self):
        from logsight.__main__ import main
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            db = str(Path(d) / "acc.db")
            self.assertEqual(main(["account", "add", "--db", db, "--email", "boss@x.example", "--name", "대표"]), 0)
            acc = ac.Accounts(db)
            u = acc.by_email("boss@x.example")
            self.assertEqual((u.roles, u.must_change), ({"default": "admin"}, True))
            self.assertEqual(main(["account", "disable", "--db", db, "--email", "boss@x.example"]), 0)
            self.assertEqual(acc.by_email("boss@x.example").status, "disabled")
            self.assertEqual(main(["account", "add", "--db", db, "--email", "x@x.example", "--org", "default:owner"]), 1)
            acc.close()


if __name__ == "__main__":
    unittest.main()
