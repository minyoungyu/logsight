"""팀 현황판(사양서 FR-42, NFR-28) 테스트.
경보 폴더는 scripts/demo_board.py가 저장소 샘플 로그를 실제로 분석해 만든다(AI 끔). 화면 숫자가 경보 폴더 값에서 오는지,
위험도 규칙, 같은 공격 묶기, 방화벽 수정안 적용 표시, 조직 분리, AI 요약 저장·표시를 본다.
실행: python -m unittest tests.test_board -v
"""
from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import demo_board  # noqa: E402

from logsight import board as bd  # noqa: E402
from logsight import console as cs  # noqa: E402
from logsight import dashboard as db  # noqa: E402
from logsight import tenants as tn  # noqa: E402
from tests.test_app import _load_app  # noqa: E402
from tests.test_dashboard import ACCT_A, ACCT_B, GD_EVENT, _make_alert, _orgs_file  # noqa: E402

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)


def _strip(html: str) -> str:
    return re.sub(r"(?is)<(style|script)[^>]*>.*?</\1>", "", html)


class BoardData(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name) / "org"
        cls.made = demo_board.seed(cls.root, now=NOW)
        cls.d = bd.collect(cls.root, NOW)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_counts_come_from_folders(self):
        items = db.list_alerts(self.root)
        self.assertEqual(len(items), len(demo_board.PLAN))
        self.assertEqual(self.d["open_alerts"], sum(1 for it in items if it["closed"] not in db.CLOSE))
        # 지난 24시간: 받은 시각(run.json)이 24시간 안인 경보 수와 같고, 1시간 칸의 합과 같다
        recent = [it for it in items if NOW - timedelta(hours=24) <= datetime.fromisoformat(it["received"].replace("Z", "+00:00")) <= NOW]
        self.assertEqual(self.d["n24"], len(recent))
        self.assertEqual(sum(self.d["hours"]), self.d["n24"])
        self.assertEqual(sum(self.d["hours_attack"]), self.d["a24"])
        self.assertEqual(self.d["a24"], sum(1 for it in recent if it["tone"] == "attack"))
        self.assertTrue(all(a <= h for a, h in zip(self.d["hours_attack"], self.d["hours"])))

    def test_risk_danger_with_reasons(self):
        rk = self.d["risk"]
        self.assertEqual((rk["level"], rk["label"]), ("danger", "위험"))
        self.assertIn("뒷문 설치", rk["reasons"][0])
        self.assertTrue(any("방화벽 수정안이 5개" in r for r in rk["reasons"]))
        self.assertIn(f"지난 24시간 경보 {self.d['n24']}건", rk["reasons"][-1])

    def test_same_attack_over_alerts_is_one_row(self):
        titles = [(i["title"], tuple(i["ips"])) for i in self.d["incidents"]]
        self.assertEqual(len(titles), len(set(titles)))
        top = self.d["incidents"][0]
        self.assertEqual(top["verdict"], "attack")
        self.assertEqual(top["n_alerts"], 2)  # samples/demo와 samples/combined 두 경보에 같은 키 탈취가 잡힘
        self.assertEqual(top["stages"], ["discovery", "initial-access", "credential-access", "persistence"])
        self.assertEqual(self.d["stage_heat"]["credential-access"], 1)
        # 단계는 공격이 진행되는 순서
        for i in self.d["incidents"]:
            idx = [bd.STAGES.index(s) for s in i["stages"]]
            self.assertEqual(idx, sorted(idx))

    def test_firewall_fixes_and_applied_mark(self):
        fx = self.d["fixes"]
        self.assertEqual({f["kind"] for f in fx}, {"보안 그룹", "NACL", "WAF"})
        applied = [f for f in fx if f["applied"]]
        self.assertEqual(len(applied), 1)
        self.assertEqual((self.d["n_fix_applied"], self.d["n_fix_pending"]), (1, len(fx) - 1))
        # 적용 표시는 사람이 누른 tasks.json에서만 온다
        t = json.loads((self.root / applied[0]["alert"] / "tasks.json").read_text(encoding="utf-8"))
        self.assertIn(f"{applied[0]['incident']}:{applied[0]['id']}", t["done"])
        self.assertFalse(fx[0]["applied"])  # 남은 것이 먼저

    def test_top_ips_and_resources_sorted(self):
        ev = [x["events"] for x in self.d["top_ips"]]
        self.assertEqual(ev, sorted(ev, reverse=True))
        self.assertEqual(self.d["top_ips"][0]["ip"], "203.0.113.50")
        names = [x["name"] for x in self.d["top_resources"]]
        self.assertIn("i-0abc123def456", names)
        self.assertIn("ec2-app-role", names)
        self.assertEqual(len(names), len(set(names)))  # 역할 ARN과 짧은 이름이 두 줄로 갈라지지 않음

    def test_rule_summary_uses_same_numbers(self):
        s = bd.rule_summary(self.d)
        self.assertIn("'위험'", s)
        self.assertIn(self.d["incidents"][0]["title"], s)
        self.assertIn(f"{self.d['n24']}건", s)

    def test_risk_levels(self):
        base = {"incidents": [], "open_alerts": 0, "n_fix_pending": 0, "n24": 0, "a24": 0}
        self.assertEqual(bd.risk(base)["level"], "ok")
        self.assertEqual(bd.risk({**base, "open_alerts": 1})["level"], "warn")
        self.assertEqual(bd.risk({**base, "n_fix_pending": 2})["level"], "warn")
        inc = {"verdict": "attack", "blocked": False, "severity": "medium", "stages": ["initial-access"], "n_first": 1, "n_done": 0}
        self.assertEqual(bd.risk({**base, "open_alerts": 1, "incidents": [inc]})["level"], "warn")
        self.assertEqual(bd.risk({**base, "open_alerts": 1, "incidents": [{**inc, "stages": ["initial-access", "persistence"]}]})["level"], "danger")
        self.assertEqual(bd.risk({**base, "open_alerts": 1, "incidents": [{**inc, "severity": "high"}]})["level"], "danger")
        self.assertEqual(bd.risk({**base, "open_alerts": 1, "incidents": [{**inc, "severity": "high", "blocked": True}]})["level"], "warn")

    def test_progress_on_older_alert_is_kept(self):
        """같은 공격이 두 경보에 잡혔을 때, 앞 경보에서 마친 할 일이 최근 경보 때문에 0으로 돌아가지 않는다."""
        import shutil
        with tempfile.TemporaryDirectory() as t:
            root = Path(t) / "org"
            shutil.copytree(self.root, root)
            title = self.d["incidents"][0]["title"]
            hits = []  # (경보 폴더, 할 일 키): 같은 사건이 든 경보들
            for p in sorted(x for x in root.iterdir() if x.is_dir()):
                ld = db.load(p)
                if ld["triage"].get("verdict") in db.CLOSE:
                    continue
                r = ld["report"]
                first, rest = bd.bf.actions(r)
                for x in r.get("results") or []:
                    inc = x["incident"]
                    if (bd.ARN.sub(lambda m: m.group(1), bd.bf.title(inc) or "") == title
                            and sorted(inc.get("src_ips") or []) == sorted(self.d["incidents"][0]["ips"])):
                        act = next(a for a in first + rest if a.get("incident") == inc["id"])
                        hits.append((p.name, f"{inc['id']}:{act['id']}"))
                        (p / "tasks.json").unlink(missing_ok=True)
            self.assertEqual(len(hits), 2)
            top = bd.collect(root, NOW)["incidents"][0]
            self.assertEqual((top["title"], top["alert"], top["n_done"]), (title, hits[1][0], 0))  # 처음엔 가장 최근 경보가 대표
            (root / hits[0][0] / "tasks.json").write_text(
                json.dumps({"done": {hits[0][1]: {"by": "t", "at": "2026-12-03T11:00:00Z"}}}), encoding="utf-8")
            top2 = bd.collect(root, NOW)["incidents"][0]
            self.assertEqual((top2["title"], top2["alert"], top2["n_done"], top2["n_alerts"]), (title, hits[0][0], 1, 2))

    def test_closing_everything_makes_normal(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            p = _make_alert(str(root))
            self.assertEqual(bd.collect(root)["risk"]["level"], "danger")
            db.save_triage(p, "resolved")
            d = bd.collect(root)
            self.assertEqual((d["risk"]["level"], d["incidents"], d["fixes"]), ("ok", [], []))

    def test_page_sections(self):
        ctx = {"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin", "root": self.root, "view": "expert"}
        html = cs.home(ctx, db.list_alerts(self.root), None, now=NOW)
        for role in ("risk", "level", "why", "go", "kpis", "aisum", "flow", "incident", "trend24", "topips", "targets", "fixes", "recent"):
            self.assertIn(f"data-role={role}", html, role)
        text = _strip(html)
        self.assertIn(">위험<", text)
        self.assertIn("203.0.113.50", text)
        self.assertIn("sg-0web000000000001", text)
        self.assertIn("규칙 요약", text)  # AI 요약을 만들지 않았으면 그렇다고 적는다
        self.assertEqual(text.count("data-role=incident"), min(6, len(self.d["incidents"])))
        simple = cs.home({**ctx, "view": "simple"}, db.list_alerts(self.root), None, now=NOW)
        self.assertIn("계정·키 탈취", simple)  # 단계 이름은 쉽게·자세히 보기 모두 같다

    def test_empty_org(self):
        ctx = {"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin", "root": Path(self.tmp.name) / "none"}
        html = _strip(cs.home(ctx, [], None))
        self.assertIn(">정상<", html)
        self.assertIn("공격·확인 필요 사건이 없습니다", html)


class AiSummary(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.p = _make_alert(str(self.root))

    def tearDown(self):
        self.tmp.cleanup()

    def test_saved_and_shown_then_stale(self):
        sent = {}

        def fake(payload, model):
            sent["payload"], sent["model"] = payload, model
            return "지금은 위험 단계입니다. ec2-app-role 키를 먼저 막으세요."
        rec = bd.make_ai_summary(self.root, model="test-model", call=fake)
        self.assertEqual((rec["by"], rec["model"]), ("ai", "test-model"))
        raw = json.dumps(sent["payload"], ensure_ascii=False)
        self.assertNotIn(".log:", raw)          # 원본 로그 줄·근거 위치는 보내지 않는다
        self.assertNotIn("evidence", raw)
        d = bd.collect(self.root)
        s = bd.summary_for(self.root, d)
        self.assertEqual((s["by"], s["stale"]), ("ai", False))
        self.assertEqual(db.list_alerts(self.root)[0]["id"], self.p.name)  # 요약 파일은 경보 목록에 섞이지 않음
        db.save_triage(self.p, "resolved")
        self.assertTrue(bd.summary_for(self.root, bd.collect(self.root))["stale"])

    def test_no_key_or_failure_falls_back_to_rules(self):
        def boom(payload, model):
            raise RuntimeError("network")
        rec = bd.make_ai_summary(self.root, call=boom)
        self.assertEqual(rec["by"], "rules")
        self.assertIn("network", rec["ai_error"])
        self.assertIn("종합 위험도", rec["text"])


class BoardRoutes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.orgs, cls.keys = _orgs_file(cls.tmp.name)
        cls.root = Path(cls.tmp.name) / "alerts"
        demo_board.seed(cls.root, account=ACCT_A, orgs=cls.orgs)
        _make_alert(str(cls.root), {**GD_EVENT, "account": ACCT_B, "detail": {**GD_EVENT["detail"], "id": "club-1"}}, orgs=cls.orgs)
        cls.env = {"LOGSIGHT_ALERTS_DIR": str(cls.root), "LOGSIGHT_ORGS": cls.orgs}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _client(self, who: str):
        c = _load_app(False, self.env, client=("203.0.113.5", 5000))
        c.post("/login", data={"token": self.keys[who], "next": "/app"})
        return c

    def test_board_is_first_screen_and_isolated(self):
        lee = self._client("lee")  # 한빛 보기 전용
        r = lee.get("/o/hanbit")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["cache-control"], "no-store")
        self.assertIn("data-role=risk", r.text)
        self.assertIn("203.0.113.50", r.text)
        park = self._client("park")  # 동아리만
        club = park.get("/o/club").text
        self.assertIn("data-role=risk", club)
        self.assertNotIn("203.0.113.50", club)    # 한빛의 공격 출발지가 동아리 현황판에 안 보인다
        self.assertNotIn("sg-0free0000000001", club)
        self.assertEqual(park.get("/o/hanbit").status_code, 404)

    def test_board_summary_cli(self):
        from logsight.__main__ import main
        import io
        from contextlib import redirect_stdout
        import os
        old = os.environ.pop("ANTHROPIC_API_KEY", None)
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(main(["board-summary", str(self.root / "club")]), 0)
        finally:
            if old is not None:
                os.environ["ANTHROPIC_API_KEY"] = old
        self.assertIn("규칙 요약", buf.getvalue())
        self.assertTrue((self.root / "club" / bd.SUMMARY_FILE).is_file())


if __name__ == "__main__":
    unittest.main()


class OpsScreen(unittest.TestCase):
    """관제 화면(FR-43)과 현황판 그림 칸: 그림의 숫자가 board.collect 값과 같고, 없는 값은 만들지 않는다."""
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name) / "org"
        demo_board.seed(cls.root, now=NOW)
        cls.d = bd.collect(cls.root, NOW)
        cls.ctx = {"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin", "root": cls.root, "view": "expert"}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_rings_match_data(self):
        from logsight import ops
        html = ops.rings(self.d)
        got = dict((m[0], (int(m[1]), int(m[2]))) for m in re.findall(r"data-role=(g-\w+) data-done=(\d+) data-total=(\d+)", html))
        live = [i for i in self.d["incidents"] if i["n_first"]]
        self.assertEqual(got["g-tasks"], (sum(i["n_done"] for i in live), sum(i["n_first"] for i in live)))
        self.assertEqual(got["g-fix"], (self.d["n_fix_applied"], self.d["n_fix_applied"] + self.d["n_fix_pending"]))
        self.assertEqual(got["g-closed"], (self.d["closed24"], self.d["n24"]))
        n24 = sum(1 for it in db.list_alerts(self.root)
                  if NOW - timedelta(hours=24) <= datetime.fromisoformat(it["received"].replace("Z", "+00:00")) <= NOW
                  and it["closed"] in db.CLOSE)
        self.assertEqual(self.d["closed24"], n24)

    def test_zero_total_is_dash_not_percent(self):
        from logsight import ops
        html = ops.ring("먼저 할 일", 0, 0, "ok", "g-tasks")
        self.assertIn("—", html)
        self.assertIn("기록 없음", html)
        self.assertNotIn("%", html)

    def test_calendar_and_graph_from_data(self):
        from logsight import ops
        cal = ops.cal(self.d)
        self.assertEqual(len(re.findall(r"class='cd", cal)), 14)
        self.assertEqual(sum(x["n"] for x in self.d["days"]), len(db.list_alerts(self.root)) - sum(
            1 for it in db.list_alerts(self.root)
            if datetime.fromisoformat(it["received"].replace("Z", "+00:00")).astimezone(bd.KST).date().isoformat() < self.d["days"][0]["day"]))
        svg = ops.path_svg(self.d)
        # 그린 출발지는 공격 출발지 상위 5개 그대로, 모든 출발지에 선이 하나 이상
        drawn = re.findall(r"class='nd ip'.*?<title>([^ <]+) · 탐지 이벤트 ([\d,]+)건", svg)
        self.assertEqual([ip for ip, _ in drawn], [x["ip"] for x in self.d["top_ips"]])
        self.assertEqual([int(n.replace(",", "")) for _, n in drawn], [x["events"] for x in self.d["top_ips"]])
        for ip, _ in drawn:
            self.assertRegex(svg, rf"<title>{re.escape(ip)} → ")
        # 선의 사건 수는 board 연결 값에 있는 것만
        allowed = {(x["ip"], x["res"], x["n"]) for x in self.d["links_ip_res"]}
        allowed |= {(x["res"], bd.stage_name(x["stage"]), x["n"]) for x in self.d["links_res_stage"]}
        edges = re.findall(r"<title>([^<]+?) → ([^<]+?) · 사건 (\d+)</title>", svg)
        self.assertTrue(edges)
        for a, b, n in edges:
            self.assertIn((a, b, int(n)), allowed)

    def test_ops_page_and_no_invented_places(self):
        from logsight import ops
        html = ops.page(self.ctx, self.d, NOW)
        for role in ("risk", "level", "gauges", "calendar", "graph", "timeline", "fixes", "radar", "incidents", "clock"):
            self.assertIn(f"data-role={role}", html, role)
        for word in ("국가", "나라", "country", "지도", "위도"):  # 로그에 없는 위치 정보는 그리지 않는다
            self.assertNotIn(word, _strip(html))
        empty = ops.page(self.ctx, bd.collect(Path(self.tmp.name) / "none", NOW), NOW)
        self.assertIn(ops.GRAPH_EMPTY, empty)
        self.assertIn("사건 없음", empty)
        self.assertNotIn("%", _strip(empty).split("data-role=gauges", 1)[1].split("</section>", 1)[0])

    def test_board_has_visuals(self):
        html = cs.home(self.ctx, db.list_alerts(self.root), None, now=NOW)
        for role in ("graph", "pathsvg", "gauges", "calendar", "ops"):
            self.assertIn(f"data-role={role}", html, role)


class ExpertView(unittest.TestCase):
    def test_expert_shows_rules_and_techniques_only_in_expert(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            p = _make_alert(str(root))
            d = bd.collect(root)
            inc = d["incidents"][0]
            r = json.loads(p.joinpath("report.json").read_text(encoding="utf-8"))
            fs = [f for x in r["results"] if x["incident"]["id"] == inc["id"] for f in x["incident"]["findings"]]
            self.assertEqual(inc["rules"], sorted({f["rule"] for f in fs}))
            self.assertEqual(inc["techniques"], sorted({f["technique"] for f in fs if f.get("technique")}))
            ctx = {"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin", "root": root}
            expert = cs.home({**ctx, "view": "expert"}, db.list_alerts(root), None)
            simple = cs.home({**ctx, "view": "simple"}, db.list_alerts(root), None)
            self.assertIn("data-role=tech", expert)
            self.assertIn(inc["techniques"][0], expert)
            self.assertNotIn("data-role=tech", simple)
            self.assertIn("계정·키 탈취", expert)       # 단계 이름은 하나(analyze.STAGE_KO)
            self.assertIn("계정·키 탈취", simple)


class CalmBoard(unittest.TestCase):
    """TC-BOARD-13: 첫 층은 판단·행동에 필요한 칸만, 나머지는 접힘(쉽게)·펼침(자세히). 화면은 저절로 바뀌지 않는다."""

    def test_layers_and_change_notice(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            p = _make_alert(str(root))
            d = bd.collect(root)
            ctx = {"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin", "root": root}
            simple = cs.home({**ctx, "view": "simple"}, db.list_alerts(root), None)
            expert = cs.home({**ctx, "view": "expert"}, db.list_alerts(root), None)
            for html in (simple, expert):
                more = html.index("data-role=more")
                for role in ("risk", "kpis", "flow", "trend24", "fixes"):   # 첫 층
                    self.assertLess(html.index(f"data-role={role}"), more, role)
                for role in ("graph", "gauges", "calendar", "topips", "targets", "health", "recent"):  # 둘째 층
                    self.assertGreater(html.index(f"data-role={role}"), more, role)
                self.assertIn(f"data-fp={d['fingerprint']}", html)
                self.assertNotIn("location.reload()},60000", html)   # 60초마다 강제로 새로 고치지 않음
            self.assertRegex(simple, r"<details class='card more' id=bmore data-role=more data-view=simple>")
            self.assertRegex(expert, r"<details class='card more' id=bmore data-role=more data-view=expert open>")
            db.save_triage(p, "resolved")
            self.assertNotEqual(bd.collect(root)["fingerprint"], d["fingerprint"])  # 바뀌면 새 소식 띠가 뜰 값이 달라짐


class BlackTheme(unittest.TestCase):
    """TC-BOARD-14: 대시보드는 기기 설정과 상관없이 검은 화면 하나."""

    def test_no_light_branch(self):
        css = (ROOT / "logsight/console.css").read_text(encoding="utf-8")
        self.assertNotIn("prefers-color-scheme", css)
        self.assertIn("color-scheme:dark", css)
        ctx = {"org": tn.Org("t1", "시험"), "base": "/o/t1", "member": None, "role": "admin", "root": Path(tempfile.gettempdir()) / "none-board"}
        html = cs.home(ctx, [], None)
        self.assertIn('<meta name=color-scheme content="dark">', html)
        self.assertNotIn("prefers-color-scheme", html)


def test_board_poll_interval_setting(monkeypatch):
    """현황판·관제 화면이 새 경보를 확인하는 간격(시연은 LOGSIGHT_BOARD_POLL_S=3). 2~600초로 묶는다."""
    from logsight import board
    monkeypatch.delenv("LOGSIGHT_BOARD_POLL_S", raising=False)
    assert board.poll_seconds() == 60
    for v, want in (("3", 3), ("0", 2), ("99999", 600), ("x", 60)):
        monkeypatch.setenv("LOGSIGHT_BOARD_POLL_S", v)
        assert board.poll_seconds() == want
