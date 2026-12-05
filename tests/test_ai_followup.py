"""2차 AI 판정 뒤따라 돌리기(12/5): 1차 규칙 보고서를 바로 내고, AI 판정이 끝나면 같은 경보 폴더를 갱신한다."""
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

from logsight import alert as al  # noqa: E402
from logsight import console as cs  # noqa: E402
from logsight import pipeline  # noqa: E402

GD_EVENT = json.loads((ROOT / "samples/alerts/guardduty_event.json").read_text(encoding="utf-8"))
REAL_RUN = pipeline.run


def fake_run(*a, use_ai=True, **kw):
    """네트워크 없이: 규칙 결과에 'AI가 돌았다'는 표시만 더한다."""
    r = REAL_RUN(*a, use_ai=False, **kw)
    if use_ai:
        r["ai_marker"] = True
    return r


def boom(*a, use_ai=True, **kw):
    if use_ai:
        raise RuntimeError("api down")
    return REAL_RUN(*a, use_ai=False, **kw)


class AiFollowup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name) / "alerts"

    def tearDown(self):
        self.tmp.cleanup()

    def _handle(self, run_fn, key="sk-test"):
        opt = al.Options(logs=[str(ROOT / "samples/demo")], out=str(self.out), use_ai=False, ai_followup=True)
        env = {"ANTHROPIC_API_KEY": key} if key else {}
        with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(pipeline, "run", run_fn):
            if not key:
                os.environ.pop("ANTHROPIC_API_KEY", None)
            r = al.handle(al.parse_event(GD_EVENT), opt)
            for t in threading.enumerate():
                if t.name.startswith("ai-"):
                    t.join(timeout=60)
        return Path(r["out"])

    def test_rule_report_first_then_ai_updates_same_folder(self):
        out = self._handle(fake_run)
        run = json.loads((out / "run.json").read_text(encoding="utf-8"))
        self.assertEqual(run["ai_stage"], "done")
        self.assertIn("ai_s", run)
        self.assertIn("received_to_report_s", run)  # 1차 규칙 보고서 시간 기록은 그대로
        self.assertTrue(json.loads((out / "report.json").read_text(encoding="utf-8")).get("ai_marker"))
        self.assertFalse(list(out.glob("*.tmp")))

    def test_ai_failure_keeps_rule_report(self):
        out = self._handle(boom)
        run = json.loads((out / "run.json").read_text(encoding="utf-8"))
        self.assertEqual(run["ai_stage"], "failed")
        self.assertEqual(run["ai_error"], "RuntimeError")
        rep = json.loads((out / "report.json").read_text(encoding="utf-8"))
        self.assertGreater(rep["n_events"], 0)
        self.assertNotIn("ai_marker", rep)

    def test_no_key_marks_off_and_runs_nothing(self):
        out = self._handle(fake_run, key=None)
        run = json.loads((out / "run.json").read_text(encoding="utf-8"))
        self.assertEqual(run["ai_stage"], "off")

    def test_screen_text(self):
        self.assertIn("진행 중", cs.ai_stage_text(False, "running"))
        self.assertIn("실패", cs.ai_stage_text(False, "failed"))
        self.assertIn("완료, 95초", cs.ai_stage_text(True, "done", 95.2))
        self.assertIn("꺼짐", cs.ai_stage_text(False, None))


class DataNote(unittest.TestCase):
    def test_note_only_when_set(self):
        with mock.patch.dict(os.environ, {"LOGSIGHT_DATA_NOTE": "문서용 예약 대역 <b>"}):
            html = cs.page("t", "<main></main>")
        self.assertIn("data-role=srcnote", html)
        self.assertIn("&lt;b&gt;", html)  # 글자는 이스케이프
        with mock.patch.dict(os.environ, {"LOGSIGHT_DATA_NOTE": ""}):
            self.assertNotIn("data-role=srcnote", cs.page("t", "<main></main>"))


if __name__ == "__main__":
    unittest.main()
