"""AI 답 기록·재생(logsight/aicache.py, 시연 'AI 준비'). TC-AI-REPLAY-01~02.
실행: python -m pytest tests/test_aicache.py -q
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from logsight import aicache  # noqa: E402
from logsight import analyze, board, triage  # noqa: E402


class Cache(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)

    def tearDown(self):
        self.tmp.cleanup()

    def test_off_by_default_and_exact_match_only(self):
        """TC-AI-REPLAY-01: 환경변수가 없으면 매번 부른다. 켜면 같은 입력만 다시 쓰고, 한 글자라도 다르면 새로 부른다."""
        calls = []

        def call():
            calls.append(1)
            return {"x": len(calls)}, {"input_tokens": 3}

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(aicache.ENV, None)
            aicache.cached("triage", "m", {"a": 1}, call)
            aicache.cached("triage", "m", {"a": 1}, call)
            self.assertEqual(len(calls), 2)
        with mock.patch.dict(os.environ, {aicache.ENV: self.tmp.name}):
            r1 = aicache.cached("triage", "m", {"a": 1}, call)
            r2 = aicache.cached("triage", "m", {"a": 1}, call)
            self.assertEqual(len(calls), 3)  # 두 번째는 저장한 답
            self.assertEqual(r1[0], r2[0])
            self.assertNotIn("cache", r1[1])
            self.assertEqual(r2[1]["cache"], "hit")
            aicache.cached("triage", "m", {"a": 2}, call)  # 입력이 다름
            aicache.cached("triage", "other-model", {"a": 1}, call)  # 모델이 다름
            aicache.cached("explain", "m", {"a": 1}, call)  # 종류가 다름
            self.assertEqual(len(calls), 6)
            self.assertEqual(aicache.hits(self.tmp.name), 4)

    def test_ai_callers_go_through_cache(self):
        """TC-AI-REPLAY-02: 재검토·설명·현황 요약 세 곳이 모두 기록·재생을 거친다(두 번째는 AI를 부르지 않음)."""
        live = []
        with mock.patch.dict(os.environ, {aicache.ENV: self.tmp.name}), \
                mock.patch.object(triage, "_call_claude_live", side_effect=lambda p, m: live.append("t") or ({"incidents": []}, {})), \
                mock.patch.object(analyze, "_call_claude_live", side_effect=lambda p, m: live.append("a") or ({"summary": "s"}, {})), \
                mock.patch.object(board, "_call_claude_live", side_effect=lambda p, m: live.append("b") or "요약"):
            for _ in range(2):
                triage._call_claude({"incidents": [{"id": "INC-001"}]}, "m")
                analyze._call_claude({"incident": "INC-001"}, "m")
                self.assertEqual(board._call_claude({"open": 1}, "m"), "요약")
        self.assertEqual(live, ["t", "a", "b"])


if __name__ == "__main__":
    unittest.main()
