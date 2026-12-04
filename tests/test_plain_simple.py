"""쉽게 보기 단순화와 화면 숫자 통일(12/5): 어디에서·어떤 문제·가장 심각한 사건 기준."""
import unittest

from logsight import board, plain
from logsight import briefing as bf

IDX = [
    {"id": "INC-001", "severity": "medium", "score": 500, "stages": ["initial-access"], "src_ips": ["198.51.100.27"],
     "rules": ["WEBLOG_SQLI"], "verdict": "attack"},
    {"id": "INC-002", "severity": "high", "score": 100, "stages": ["initial-access", "persistence"], "src_ips": ["198.51.100.27"],
     "rules": ["WEBLOG_WEBSHELL_ACCESS", "SSH_SUCCESS_AFTER_FAIL"], "verdict": "attack"},
    {"id": "INC-003", "severity": "high", "score": 900, "stages": ["discovery"], "src_ips": ["203.0.113.9"],
     "rules": ["CT_IAM_PERSISTENCE"], "verdict": "benign"},
]


class RankKey(unittest.TestCase):
    def test_severity_then_score_then_stage(self):
        """심각도가 먼저, 같으면 점수(사건 목록 순서), 같으면 더 깊이 간 단계."""
        self.assertEqual(max(IDX[:2], key=bf.rank_key)["id"], "INC-002")  # high > medium
        a = {"severity": "high", "score": 434, "stages": ["persistence"]}
        b = {"severity": "high", "score": 384, "stages": ["exfiltration"]}
        self.assertIs(max([b, a], key=bf.rank_key), a)
        c = {**a, "score": 384}
        self.assertIs(max([c, b], key=bf.rank_key), b)

    def test_index_verdict_fallbacks(self):
        self.assertEqual(bf.index_verdict({"attack_verdict": "attack"}), "attack")
        self.assertEqual(bf.index_verdict({}), "unclear")


class SimpleView(unittest.TestCase):
    def test_where_uses_only_live_attacks(self):
        """정상 판정(INC-003, AWS 규칙)은 '어디에서'에 넣지 않는다."""
        self.assertEqual(plain.where(IDX), ["웹사이트", "서버"])

    def test_problems_ordered_by_rank_and_short(self):
        ps = plain.problems(IDX)
        self.assertEqual(ps[0], plain.CALM["WEBLOG_WEBSHELL_ACCESS"])
        self.assertLessEqual(len(ps), 3)
        for p in ps:
            self.assertNotIn("INC-", p)
            self.assertNotRegex(p, r"\d+\.\d+\.\d+\.\d+")

    def test_no_attack_falls_back_to_unclear(self):
        idx = [{**IDX[2], "verdict": "unclear"}]
        self.assertEqual(plain.where(idx), ["AWS 계정"])

    def test_done_kind_hides_target(self):
        self.assertEqual(plain.done_kind({"what": "웹셸로 명령 실행", "target": "/uploads/shell.phtml"}), "웹서버에서 명령이 실행됐습니다")
        self.assertNotIn("/", plain.done_kind({"what": "서버 로그인", "target": "root"}))

    def test_stage_names_single_source(self):
        """단계 이름은 analyze.STAGE_KO 하나: 쉽게 보기·현황판이 같은 이름을 쓴다."""
        for s in ("persistence", "initial-access", "credential-access"):
            self.assertEqual(plain.stage(s), board.stage_name(s))



class BoardNextStep(unittest.TestCase):
    def test_hot_incident_never_says_just_close(self):
        """요약과 판정이 어긋나지 않게: 뒷문 설치까지 간 사건에 '경보를 끝내면 됩니다'라고 하지 않는다."""
        s = board.next_step_sentence({"n_first": 0, "n_done": 0, "stages": ["initial-access", "persistence"], "severity": "high"})
        self.assertNotIn("끝내면 됩니다", s)
        self.assertIn("피해 범위", s)

    def test_pending_tasks_counted(self):
        s = board.next_step_sentence({"n_first": 3, "n_done": 1, "stages": [], "severity": "low"})
        self.assertIn("3개 중 1개", s)


if __name__ == "__main__":
    unittest.main()
