"""관리자 대시보드(조직별: 로그인 → 조직 → 개요 · 경보 · 상세 · 설정) 테스트.
경보 폴더는 실제 on-alert 처리(alert.handle, AI 끔)로 만들고, 화면 숫자가 report.json 값과 같은지,
조직끼리 경보가 섞이지 않는지 본다.
실행: python -m unittest tests.test_dashboard -v
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from logsight import alert as al  # noqa: E402
from logsight import console as cs  # noqa: E402
from logsight import dashboard as db  # noqa: E402
from logsight import notify as nt  # noqa: E402
from logsight import tenants as tn  # noqa: E402
from tests.test_app import _load_app  # noqa: E402

GD_EVENT = json.loads((ROOT / "samples/alerts/guardduty_event.json").read_text(encoding="utf-8"))
ACCT_A = GD_EVENT["account"]  # 111122223333
ACCT_B = "444455556666"


def _make_alert(out: str, event: dict | None = None, orgs: str | None = None) -> Path:
    from logsight import normalize
    saved = dict(normalize.SYSLOG)
    normalize.SYSLOG["year"] = 2026
    try:
        res = al.handle(al.parse_event(event or GD_EVENT),
                        al.Options(logs=[str(ROOT / "samples/demo")], out=out, use_ai=False, orgs=orgs))
    finally:
        normalize.SYSLOG.clear()
        normalize.SYSLOG.update(saved)
    return Path(res["out"])


def _orgs_file(d: str) -> tuple[str, dict]:
    keys = {n: tn.new_key() for n in ("kim", "lee", "park")}
    cfg = {"orgs": [{"id": "hanbit", "name": "한빛쇼핑몰", "aws_accounts": [ACCT_A]},
                    {"id": "club", "name": "보안동아리", "aws_accounts": [ACCT_B]}],
           "members": [{"id": "kim", "name": "김개발", "key_sha256": keys["kim"][1], "roles": {"hanbit": "admin", "club": "viewer"}, "view": "expert"},
                       {"id": "lee", "name": "이대표", "key_sha256": keys["lee"][1], "roles": {"hanbit": "viewer"}},
                       {"id": "park", "name": "박동아리", "key_sha256": keys["park"][1], "roles": {"club": "triage"}}]}
    p = Path(d) / "orgs.json"
    p.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
    return str(p), {k: v[0] for k, v in keys.items()}


def _tiles(html: str) -> dict:
    return dict(re.findall(r"<div class=l>.*?</svg>(.*?)</div><div class=v>(\d+)", html))


class TenantConfig(unittest.TestCase):
    def test_rejects_shared_account_and_bad_roles(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "o.json"
            k = tn.new_key()[1]
            bad = [
                {"orgs": [{"id": "a1", "aws_accounts": [ACCT_A]}, {"id": "b1", "aws_accounts": [ACCT_A]}], "members": []},
                {"orgs": [{"id": "a1"}], "members": [{"id": "m", "key_sha256": k, "roles": {"a1": "owner"}}]},
                {"orgs": [{"id": "a1"}], "members": [{"id": "m", "key_sha256": "plain-text-key", "roles": {}}]},
                {"orgs": [{"id": "../x"}], "members": []},
                {"orgs": [{"id": "sample"}], "members": []},
                {"orgs": [{"id": "a1"}], "members": [{"id": "m", "key_sha256": k, "roles": {"zz": "admin"}}]},
            ]
            for cfg in bad:
                p.write_text(json.dumps(cfg), encoding="utf-8")
                with self.assertRaises(tn.ConfigError, msg=cfg):
                    tn.load(p)

    def test_key_lookup_uses_hash_only(self):
        with tempfile.TemporaryDirectory() as d:
            path, keys = _orgs_file(d)
            t = tn.load(path)
            self.assertNotIn(keys["kim"], Path(path).read_text(encoding="utf-8"))
            self.assertEqual(t.find_member(keys["kim"]).id, "kim")
            self.assertIsNone(t.find_member("lsk_wrong"))
            self.assertIsNone(t.find_member(""))
            self.assertEqual(t.org_for_account(ACCT_B), "club")
            self.assertIsNone(t.org_for_account("999999999999"))


class AlertRouting(unittest.TestCase):
    def test_alert_goes_to_owner_org_only(self):
        with tempfile.TemporaryDirectory() as d:
            path, _ = _orgs_file(d)
            out = Path(d) / "alerts"
            a = _make_alert(str(out), orgs=path)
            self.assertEqual(a.parent, out / "hanbit")
            b = _make_alert(str(out), {**GD_EVENT, "account": ACCT_B, "detail": {**GD_EVENT["detail"], "id": "other-1"}}, orgs=path)
            self.assertEqual(b.parent, out / "club")
            u = _make_alert(str(out), {**GD_EVENT, "account": "999999999999", "detail": {**GD_EVENT["detail"], "id": "other-2"}}, orgs=path)
            self.assertEqual(u.parent, out / tn.UNASSIGNED)


class DashboardData(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = _make_alert(cls.tmp.name)
        cls.report = json.loads((cls.dir / "report.json").read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_folder_rejects_bad_names(self):
        self.assertEqual(db.folder(self.tmp.name, self.dir.name), self.dir)
        for bad in ("..", "../etc", "x", self.dir.name + "/..", "20261126_000000_x_deadbeef"):
            self.assertIsNone(db.folder(self.tmp.name, bad), bad)

    def test_list_uses_report_values(self):
        items = db.list_alerts(self.tmp.name)
        self.assertEqual(len(items), 1)
        it = items[0]
        self.assertEqual(it["n_events"], self.report["n_events"])
        self.assertEqual(it["n_incidents"], self.report["n_incidents"])
        self.assertEqual(it["severity"], "high")
        self.assertEqual(it["n_first"], len(db.task_keys(self.report)))
        self.assertEqual(db.list_alerts(Path(self.tmp.name) / "없음"), [])

    def test_detail_page_numbers_match_report(self):
        ctx = {"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin", "view": "expert"}
        html = cs.alert(ctx, db.load(self.dir), "/r", True)
        self.assertIn(f"이벤트 {self.report['n_events']:,} · 걸린 것 {self.report['n_flagged']:,} · 사건 {self.report['n_incidents']:,}", html)
        for f in self.report["results"][0]["report"]["attack_flow"][:5]:
            self.assertIn(f["what"][:30].replace("&", "&amp;"), html)
        for src, n in self.report["events_by_source"].items():
            self.assertIn(f"<span>{src}</span>", html)
            self.assertIn(f"{n:,}</span>", html)
        self.assertIn("공격이 있었습니다", html)

    def test_simple_and_expert_views(self):
        """쉽게: 결론·세 질문·할 일만(명령·원본 로그 없음). 자세히: 명령·사건 목록·원본 이벤트(파일:줄)."""
        d = db.load(self.dir)
        base = {"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin"}
        simple = cs.alert({**base, "view": "simple"}, d, "/r", True)
        expert = cs.alert({**base, "view": "expert"}, d, "/r", True)
        inc = self.report["results"][0]["incident"]
        first_cmd = next(c["cli"][0] for x in self.report["results"] for c in x.get("checks", []) if c.get("cli"))
        self.assertIn("data-role=qa", simple)
        for q in ("어디에서 생겼나요?", "어떤 문제인가요?", "어떻게 하나요?"):
            self.assertIn(q, simple)
        qa = simple.split("data-role=qa", 1)[1].split("</div></div></div>", 1)[0]
        self.assertNotIn("INC-", qa)  # 쉽게 보기 세 질문에는 사건 번호를 쓰지 않는다
        for ip in inc.get("src_ips") or []:
            self.assertNotIn(ip, qa)
        self.assertIn("개발자에게 보내기", simple)
        self.assertNotIn("<div class=code>", simple)
        self.assertNotIn("data-role=raw", simple)
        self.assertNotIn(inc["events"][0]["ref"], simple)
        self.assertIn("<div class=code>", expert)
        self.assertIn(first_cmd.split()[0], expert)
        self.assertIn("data-role=raw", expert)
        self.assertIn(inc["events"][0]["ref"], expert)
        for f in inc["findings"]:
            self.assertIn(f["rule"], expert)
        self.assertNotIn("data-role=qa", expert)

    def test_expert_keeps_everything_old_summary_had(self):
        """예전 요약 화면(PR 초안)에 있던 항목이 자세히 보기에 모두 있다: 숫자 6칸, 경보 시각, 계정, 사건별 요약·흐름, 알림 결과."""
        d = db.load(self.dir)
        html = cs.alert({"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin", "view": "expert"}, d, "/r", True)
        r = self.report
        for label in ("경보 시각", "활동이 처음 보인 시각", "받은 뒤 보고서까지", "분석한 로그 기간", "사건(높음 · 중간 · 낮음)",
                      "공격 의심 사건", "설명 방식", "계정 · 리전"):
            self.assertIn(label, html)
        self.assertIn(f"{r['n_events']:,} · {r['n_flagged']:,}", html)
        self.assertIn(d["alert"]["account"], html)
        for x in r["results"]:
            self.assertIn(cs.e(x["report"]["summary"])[:40], html)
            self.assertIn(x["incident"]["id"], html)
        for c in d["run"].get("notify_channels") or []:
            self.assertIn(f"알림 · {c['channel']}", html)

    def test_attack_chain_in_both_views(self):
        """공격 흐름 체인(단계 → 단계)은 쉽게·자세히 보기 모두 '무슨 일' 맨 위에 있다."""
        d = db.load(self.dir)
        stages = self.report["results"][0]["incident"]["stages"]
        base = {"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin"}
        for view in ("simple", "expert"):
            html = cs.alert({**base, "view": view}, d, "/r", True)
            self.assertIn("data-role=chain", html, view)
            self.assertEqual(html.count("role=listitem><i>"), len(stages) * (1 if view == "simple" else 1 + len(self.report["results"])), view)

    def test_expert_has_every_line_of_report(self):
        """상세 보고서의 글자 조각이 자세히 보기(전체 분석 탭)에 하나도 빠짐없이 있다: 경보 폴더 + 사건 많은 샘플 3개."""
        from logsight import pipeline, report as rp
        base = {"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin", "view": "expert"}

        def segs(h):
            h = re.sub(r"(?is)<(style|script)[^>]*>.*?</\1>", " ", h)
            return {re.sub(r"\s+", " ", t).strip() for t in re.findall(r">([^<]+)<", h)} - {""}

        def flat(h):
            return re.sub(r"\s+", " ", re.sub(r"(?is)<(style|script)[^>]*>.*?</\1>", " ", h))
        d = db.load(self.dir)
        cases = [(d, (self.dir / "report.html").read_text(encoding="utf-8"))]
        for s in ("combined", "injection", "web"):
            r = pipeline.run_paths([str(ROOT / "samples" / s)], use_ai=False)
            cases.append(({"id": "x", "report": r, "run": {}, "alert": {}, "triage": {}, "tasks": {}}, rp.render(r)))
        for dd, rep_html in cases:
            html = flat(cs.alert(base, dd, "/r", True))
            self.assertIn("data-role=fullreport", html)
            miss = [t for t in segs(rep_html) if t not in html]
            self.assertEqual(miss, [], dd["id"])

    def test_simple_explains_report_only_items(self):
        """쉽게 보기: 상세 보고서에만 있던 것 중 비전공자가 확인할 것을 일상어로(AI 속임 경고·못 본 곳·그다음 할 일·믿을 수 있나)."""
        from logsight import pipeline
        r = pipeline.run_paths([str(ROOT / "samples/injection")], use_ai=False)
        dd = {"id": "x", "report": r, "run": {}, "alert": {}, "triage": {}, "tasks": {}}
        base = {"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin"}
        simple = cs.alert({**base, "view": "simple"}, dd, "/r", True)
        self.assertIn("분석 도구(AI)를 속이려는 글", simple)
        self.assertIn("이 분석이 볼 수 없었던 곳", simple)
        self.assertIn("data-role=rest", simple)
        self.assertIn("얼마나 믿을 수 있나", simple)
        self.assertNotIn("data-role=fullreport", simple)
        self.assertNotIn("INC-0", re.sub(r"(?is)<(style|script)[^>]*>.*?</\1>", "", simple.split("data-role=about", 1)[1].split("</section>", 1)[0]))

    def test_list_filter_by_severity(self):
        ctx = {"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin"}
        items = db.list_alerts(self.tmp.name)
        self.assertIn(self.dir.name, cs.alerts(ctx, items, "all", "high"))
        low = [{**it, "severity": "low"} for it in items]
        self.assertNotIn(self.dir.name, cs.alerts(ctx, low, "all", "medium"))

    def test_simple_view_has_no_jargon(self):
        """쉽게 보기의 본문 글자에는 사건 번호·API 이름·규칙 이름·서버 번호가 없고, 낯선 말에는 풀이가 붙는다."""
        d = db.load(self.dir)
        html = cs.alert({"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin", "view": "simple"}, d, "/r", True)
        body = re.sub(r"<(script|style|title)>.*?</\1>|<details class=orig>.*?</details>|data-(share|def)='[^']*'", "", html, flags=re.S)
        text = re.sub(r"<[^>]+>", " ", body)
        for pat in (r"INC-\d+", r"\b[a-z0-9]+:[A-Z][A-Za-z]+", r"\b[A-Z][A-Z0-9]*_[A-Z0-9_]+\b", r"\bi-[0-9a-f]{8,}"):
            self.assertEqual(re.findall(pat, text), [], pat)
        self.assertIn("class=term", html)
        self.assertIn("서버가 쓰는 AWS 열쇠가 회사 밖 컴퓨터", html)

    def test_tasks_and_triage_record_who(self):
        with tempfile.TemporaryDirectory() as d:
            a = _make_alert(d)
            key = sorted(db.task_keys(json.loads((a / "report.json").read_text(encoding="utf-8"))))[0]
            db.save_task(a, key, True, by="김개발")
            db.save_triage(a, "resolved", by="김개발")
            it = db.list_alerts(d)[0]
            self.assertEqual((it["n_done"], it["closed"]), (1, "resolved"))
            html = cs.alert({"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin"}, db.load(a), "/r", True)
            self.assertIn("김개발 님이 경보를 끝냈습니다: 해결함", html)
            self.assertIn("번 할 일을 완료로 표시했습니다", html)
            db.save_task(a, key, False)
            self.assertEqual(db.list_alerts(d)[0]["n_done"], 0)

    def test_home_counts_from_folders(self):
        items = db.list_alerts(self.tmp.name)
        ctx = {"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin"}
        html = cs.home(ctx, items, db.load(self.dir))
        self.assertEqual(_tiles(html)["안 끝난 경보"], "1")
        self.assertIn(f"최근 분석에 쓴 로그 {len(self.report['events_by_source'])}종", html)

    def test_first_visit_guide_present_but_hidden_by_default(self):
        """처음 안내는 서버가 숨긴 채로 그린다(JS가 처음 방문에서만 펼친다). 현황판·경보 상세 둘 다."""
        ctx = {"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin"}
        home_html = cs.home(ctx, db.list_alerts(self.tmp.name), db.load(self.dir))
        self.assertIn("data-guide='home'", home_html)
        self.assertRegex(home_html, r"class=guide[^>]*hidden")  # 기본은 숨김
        alert_html = cs.alert(ctx, db.load(self.dir), "/r", True)
        self.assertIn("data-guide='alert'", alert_html)

    def test_simple_board_uses_plain_words(self):
        """쉽게 보기 현황판: 사건 제목·방화벽 수정안이 쉬운 말 층을 거친다(자원 번호·역할 이름·NACL 같은 말 없음)."""
        from logsight import plain
        ctx = {"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin", "view": "simple"}
        html = cs.home(ctx, db.list_alerts(self.tmp.name), db.load(self.dir))
        self.assertIn("지금 살펴봐야 할 일", html)
        self.assertIn("막아야 할 구멍", html)
        flow = html.split("data-role=flow", 1)[1].split("</section>", 1)[0]
        for bad in ("ec2-app-role", "역할 키", "NACL", "sg-0", "acl-0"):
            self.assertNotIn(bad, flow, bad)
        self.assertEqual(plain.board_title({"rules": ["CT_INSTANCE_CRED_OUTSIDE"], "title": "x"})[0], plain.CALM["CT_INSTANCE_CRED_OUTSIDE"])
        prob, do = plain.fix({"id": "NACL_BLOCK_ATTACKER", "change": "서브넷 NACL에 공격 IP 203.0.113.9 차단 규칙 추가"})
        self.assertIn("203.0.113.9", prob)
        self.assertTrue(do)
        self.assertEqual(plain.fix({"id": "모름", "change": "원문"}), ("원문", ""))
        self.assertIn("class='pth", flow)                      # 공격이 닿은 곳 그림
        self.assertEqual(plain.spots({"rules": ["WEBLOG_SQLI", "CT_IAM_PERSISTENCE", "X_Y"]}), {"웹사이트", "AWS 계정"})
        self.assertEqual(plain.board_icon({"blocked": True}), "shield")
        from logsight._icons import ICONS
        for ic in list(plain.ICON.values()) + [x[1] for x in plain.SPOTS]:
            self.assertIn(ic, ICONS, ic)
        self.assertEqual(set(plain.FIX_PIC), set(plain.FIX))  # 쉬운 문장이 있는 수정안마다 지금/고친 뒤 그림

    def test_simple_list_detail_and_summary_use_plain_words(self):
        """쉽게 보기: 경보 목록 제목은 결론 문장, 할 일에는 '왜 하나', 한눈에 요약은 쉬운 제목(자세히 보기는 그대로)."""
        from logsight import plain
        items = db.list_alerts(self.tmp.name)
        self.assertEqual(items[0]["plain"], plain.list_title(self.report))
        ctx = {"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin"}
        simple = cs.alerts({**ctx, "view": "simple"}, items)
        expert = cs.alerts({**ctx, "view": "expert"}, items)
        self.assertIn("무슨 일인가", simple)
        if items[0]["plain"] and items[0]["plain"] != items[0]["title"]:
            self.assertIn("받은 알림 이름:", simple)
        self.assertNotIn("받은 알림 이름:", expert)
        self.assertNotIn("이벤트 ", simple.split("data-role=table", 1)[1])
        for k, v in plain.DO_WHY.items():
            self.assertIn(k, plain.DO, k)      # '왜 하나'는 쉬운 할 일 문장이 있는 것에만
            self.assertTrue(v.endswith("."), k)
        home = cs.home({**ctx, "view": "simple"}, items, db.load(self.dir))
        self.assertIn("화면의 숫자로 자동으로 만든 요약입니다.", home)
        self.assertNotIn("logsight board-summary", home)

    def test_legacy_default_view_is_simple(self):
        """접속 키 방식(LOGSIGHT_DB 없음)에서도 기본은 '쉽게' 보기다(비전공자가 쉬운 화면에서 시작)."""
        self.assertEqual(tn.legacy("tok").members[0].view, "simple")


class DashboardRoutes(unittest.TestCase):
    """여러 조직: 김개발(한빛 관리자·동아리 보기 전용), 이대표(한빛 보기 전용), 박동아리(동아리 처리 가능)."""
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.orgs, cls.keys = _orgs_file(cls.tmp.name)
        cls.root = Path(cls.tmp.name) / "alerts"
        cls.a = _make_alert(str(cls.root), orgs=cls.orgs)                                                   # 한빛
        cls.b = _make_alert(str(cls.root), {**GD_EVENT, "account": ACCT_B, "detail": {**GD_EVENT["detail"], "id": "club-1"}}, orgs=cls.orgs)  # 동아리
        cls.env = {"LOGSIGHT_ALERTS_DIR": str(cls.root), "LOGSIGHT_ORGS": cls.orgs}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _client(self, who: str | None = None):
        c = _load_app(False, self.env, client=("203.0.113.5", 5000))
        if who:
            r = c.post("/login", data={"token": self.keys[who], "next": "/app"}, follow_redirects=False)
            self.assertEqual(r.status_code, 303)
        return c

    def test_login_required_and_wrong_key(self):
        c = self._client()
        r = c.get(f"/o/hanbit/alerts/{self.a.name}", follow_redirects=False)
        self.assertEqual((r.status_code, r.headers["location"]), (303, f"/login?next=/o/hanbit/alerts/{self.a.name}"))
        self.assertEqual(c.post("/login", data={"token": "lsk_wrong", "next": "/app"}).status_code, 401)

    def test_orgs_are_isolated(self):
        lee = self._client("lee")
        self.assertEqual(lee.get(f"/o/hanbit/alerts/{self.a.name}").status_code, 200)
        # 속하지 않은 조직: 있는 조직이어도 없는 조직과 똑같이 404
        self.assertEqual(lee.get("/o/club").status_code, 404)
        self.assertEqual(lee.get("/o/nope").status_code, 404)
        self.assertEqual(lee.get(f"/o/club/alerts/{self.b.name}").status_code, 404)
        # 다른 조직의 경보 이름을 내 조직 주소에 넣어도 안 보인다
        self.assertEqual(lee.get(f"/o/hanbit/alerts/{self.b.name}").status_code, 404)
        self.assertEqual(lee.get(f"/o/hanbit/alerts/{self.b.name}/report").status_code, 404)
        lst = lee.get("/o/hanbit/alerts?show=all").text
        self.assertIn(self.a.name, lst)
        self.assertNotIn(self.b.name, lst)
        # 알림의 짧은 링크도 내 조직에서만 찾는다
        self.assertEqual(lee.get(f"/alerts/{self.a.name}", follow_redirects=False).headers["location"],
                         f"/o/hanbit/alerts/{self.a.name}")
        self.assertEqual(lee.get(f"/alerts/{self.b.name}").status_code, 404)

    def test_roles(self):
        lee = self._client("lee")  # 한빛 보기 전용
        self.assertEqual(lee.post(f"/o/hanbit/alerts/{self.a.name}/close", data={"verdict": "resolved"}).status_code, 403)
        self.assertEqual(lee.get("/o/hanbit/settings").status_code, 404)
        self.assertNotIn("data-done='", lee.get(f"/o/hanbit/alerts/{self.a.name}").text)
        kim = self._client("kim")  # 동아리는 보기 전용
        self.assertEqual(kim.post(f"/o/club/alerts/{self.b.name}/close", data={"verdict": "resolved"}).status_code, 403)
        park = self._client("park")  # 동아리 처리 가능
        key = sorted(db.task_keys(db.load(self.b)["report"]))[0]
        r = park.post(f"/o/club/alerts/{self.b.name}/task", data={"fix": key, "done": "1"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(park.post(f"/o/club/alerts/{self.b.name}/task", data={"fix": "../x", "done": "1"}).status_code, 400)
        r = park.post(f"/o/club/alerts/{self.b.name}/close", data={"verdict": "ours"}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        t = json.loads((self.b / "triage.json").read_text(encoding="utf-8"))
        self.assertEqual((t["verdict"], t["by"]), ("ours", "박동아리"))
        self.assertFalse((self.a / "triage.json").exists())  # 다른 조직 경보는 그대로
        # 박동아리는 한빛 경보를 끝낼 수 없다
        self.assertEqual(park.post(f"/o/hanbit/alerts/{self.a.name}/close", data={"verdict": "resolved"}).status_code, 404)

    def test_org_picker_and_screens(self):
        kim = self._client("kim")
        page = kim.get("/app").text
        self.assertIn("한빛쇼핑몰", page)
        self.assertIn("보안동아리", page)
        for path in ("/o/hanbit", "/o/hanbit/alerts", f"/o/hanbit/alerts/{self.a.name}", "/o/hanbit/settings",
                     f"/o/hanbit/alerts/{self.a.name}/report"):
            r = kim.get(path)
            self.assertEqual(r.status_code, 200, path)
            self.assertEqual(r.headers["cache-control"], "no-store", path)
        s = kim.get("/o/hanbit/settings").text
        self.assertIn("김개발", s)
        self.assertIn("이대표", s)
        self.assertNotIn("박동아리", s)  # 다른 조직 구성원은 안 보인다
        self.assertIn(ACCT_A, s)
        self.assertNotIn(ACCT_B, s)
        park = self._client("park")  # 한 조직만: 바로 그 조직으로
        self.assertEqual(park.get("/app", follow_redirects=False).headers["location"], "/o/club")

    def test_cross_site_post_refused(self):
        park = self._client("park")
        r = park.post(f"/o/club/alerts/{self.b.name}/close", data={"verdict": "resolved"},
                      headers={"origin": "https://evil.example", "sec-fetch-site": "cross-site"})
        self.assertEqual(r.status_code, 403)

    def test_view_switch_and_json(self):
        lee = self._client("lee")
        page = lee.get(f"/o/hanbit/alerts/{self.a.name}").text
        self.assertIn("data-role=qa", page)  # 기본은 쉽게
        r = lee.get(f"/view/expert?next=/o/hanbit/alerts/{self.a.name}", follow_redirects=False)
        self.assertEqual(r.headers["location"], f"/o/hanbit/alerts/{self.a.name}")
        self.assertIn("data-role=raw", lee.get(f"/o/hanbit/alerts/{self.a.name}").text)
        self.assertEqual(lee.get("/view/expert?next=https://evil.example", follow_redirects=False).headers["location"], "/app")
        j = lee.get(f"/o/hanbit/alerts/{self.a.name}/report.json")
        self.assertEqual(j.json()["n_events"], db.load(self.a)["report"]["n_events"])
        self.assertEqual(lee.get(f"/o/club/alerts/{self.b.name}/report.json").status_code, 404)

    def test_logout(self):
        kim = self._client("kim")
        kim.post("/logout")
        self.assertEqual(kim.get("/o/hanbit", follow_redirects=False).status_code, 303)


class LegacyAndDemo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = _make_alert(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_local_without_token(self):
        c = _load_app(False, {"LOGSIGHT_ALERTS_DIR": self.tmp.name, "LOGSIGHT_ORGS": ""})
        self.assertEqual(c.get("/app", follow_redirects=False).headers["location"], "/o/default")
        self.assertIn(self.dir.name, c.get("/o/default/alerts").text)
        r = c.get(f"/o/default/alerts/{self.dir.name}")
        self.assertEqual(r.status_code, 200)
        self.assertIn(f"/o/default/alerts/{self.dir.name}/report", r.text)
        self.assertEqual(c.get(f"/alerts/{self.dir.name}", follow_redirects=False).headers["location"],
                         f"/o/default/alerts/{self.dir.name}")
        self.assertEqual(c.get("/o/default/alerts/nope").status_code, 404)

    def test_remote_without_token_refused(self):
        c = _load_app(False, {"LOGSIGHT_ALERTS_DIR": self.tmp.name, "LOGSIGHT_ORGS": ""}, client=("203.0.113.5", 5000))
        self.assertEqual(c.get("/app").status_code, 403)
        self.assertEqual(c.get(f"/o/default/alerts/{self.dir.name}").status_code, 403)
        self.assertEqual(c.get("/o/sample").status_code, 200)  # 합성 샘플은 공개

    def test_token_login_flow(self):
        c = _load_app(False, {"LOGSIGHT_ALERTS_DIR": self.tmp.name, "LOGSIGHT_TOKEN": "s3cret", "LOGSIGHT_ORGS": ""},
                      client=("203.0.113.5", 5000))
        path = f"/o/default/alerts/{self.dir.name}"
        r = c.get(path, follow_redirects=False)
        self.assertEqual((r.status_code, r.headers["location"]), (303, f"/login?next={path}"))
        self.assertEqual(c.post("/login", data={"token": "wrong", "next": path}).status_code, 401)
        r = c.post("/login", data={"token": "s3cret", "next": path}, follow_redirects=False)
        self.assertEqual((r.status_code, r.headers["location"]), (303, path))
        self.assertEqual(c.get(path).status_code, 200)
        r = c.post(f"{path}/close", data={"verdict": "unsure"}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)

    def test_login_next_cannot_leave_dashboard(self):
        c = _load_app(False, {"LOGSIGHT_TOKEN": "s3cret", "LOGSIGHT_ORGS": ""})
        for bad in ("https://evil.example", "//evil.example", "/analyze", "/o//evil.example"):
            r = c.post("/login", data={"token": "s3cret", "next": bad}, follow_redirects=False)
            self.assertEqual(r.headers["location"], "/app", bad)

    def test_demo_hides_disk_alerts(self):
        c = _load_app(True, {"LOGSIGHT_ALERTS_DIR": self.tmp.name, "LOGSIGHT_ORGS": ""})
        self.assertEqual(c.get("/app", follow_redirects=False).headers["location"], "/o/sample")
        self.assertEqual(c.get(f"/o/default/alerts/{self.dir.name}").status_code, 404)
        r = c.get("/o/sample")
        self.assertEqual(r.status_code, 200)
        self.assertIn("합성 샘플", r.text)
        name = c.get("/alerts/sample", follow_redirects=False).headers["location"].rsplit("/", 1)[1]
        self.assertEqual(c.get(f"/o/sample/alerts/{name}").status_code, 200)
        self.assertEqual(c.get(f"/o/sample/alerts/{name}/report").status_code, 200)
        self.assertEqual(c.post(f"/o/sample/alerts/{name}/close", data={"verdict": "resolved"}).status_code, 403)

    def test_installable(self):
        c = _load_app(True)
        m = c.get("/manifest.webmanifest")
        self.assertEqual(m.status_code, 200)
        j = m.json()
        self.assertEqual((j["display"], j["start_url"]), ("standalone", "/app"))
        for ic in j["icons"]:
            self.assertEqual(c.get(ic["src"]).status_code, 200, ic["src"])
        self.assertEqual(c.get("/brand/../app.py").status_code, 404)
        self.assertIn("manifest-src 'self'", c.get("/o/sample").headers["content-security-policy"])
        html = c.get("/o/sample").text
        self.assertIn("rel=manifest", html)
        self.assertIn("apple-touch-icon", html)


class NotifyLink(unittest.TestCase):
    def test_dashboard_base_from_config_and_env(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "notify.json"
            p.write_text(json.dumps({"dashboard_url": "https://logs.example.com/", "channels": []}), encoding="utf-8")
            self.assertEqual(nt.dashboard_base(p), "https://logs.example.com")
            p.write_text(json.dumps({"dashboard_url": "javascript:alert(1)", "channels": []}), encoding="utf-8")
            self.assertIsNone(nt.dashboard_base(p))
        os.environ["LOGSIGHT_DASHBOARD_URL"] = "https://env.example.com"
        try:
            self.assertEqual(nt.dashboard_base(None), "https://env.example.com")
        finally:
            del os.environ["LOGSIGHT_DASHBOARD_URL"]

    def test_message_carries_link(self):
        with tempfile.TemporaryDirectory() as d:
            out = _make_alert(d)
            result = json.loads((out / "report.json").read_text(encoding="utf-8"))
            link = nt.dashboard_link("https://logs.example.com", out)
            self.assertEqual(link, f"https://logs.example.com/alerts/{out.name}")
            msg = nt.build(result["alert"], result, out, link=link)
            self.assertIn(f"대시보드: {link}", nt.text(msg))
            self.assertNotIn("보고서: ", nt.text(msg))
            no_link = nt.text(nt.build(result["alert"], result, out))
            self.assertIn("보고서: ", no_link)


if __name__ == "__main__":
    unittest.main()
