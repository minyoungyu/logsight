"""형식 범위(파서가 읽는 줄 비율)만 재는 측정. 05 Elastic 시험 로그·10 fail2ban 시험 로그·15 Wazuh 규칙 시험의
웹 접근 로그와 sshd 인증 줄을 한 줄씩 파서에 넣어 본다. 이 데이터들은 라이선스(GPL·Elastic) 때문에
저장소에 복사하지 않고 숫자만 남긴다.
  python -I scripts/public/s9/eval_parse_cov.py <데이터 루트> <out.json>"""
import collections, glob, json, re, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from logsight.normalize import parse_sshauth, parse_web_line, parse_alb  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ratio  # noqa: E402

R = Path(sys.argv[1])
# 인증 시도 줄(성공·실패·없는 사용자·인증 중 끊김). 키 교환·배너·시간 초과 줄은 공격 판단에 안 써서 뺀다
SSH_ATTEMPT = re.compile(r"Failed (?:password|publickey|none)|Accepted |Invalid user|"
                         r"(?:authenticating|invalid) user .* port \d+ \[preauth\]")


def lines_of(paths, ini=False):
    for p in paths:
        for l in open(p, errors="ignore"):
            l = l.rstrip("\n")
            if ini:
                m = re.match(r"^log \d+ \w+ = (.*)$", l)
                if not m:
                    continue
                l = m.group(1)
            if l.strip() and not l.startswith("#"):
                yield Path(p).name, l


def web_cov(paths, ini=False):
    per = collections.defaultdict(lambda: [0, 0])
    for name, l in lines_of(paths, ini):
        per[name][1] += 1
        per[name][0] += bool(parse_web_line(l.strip()))
    tot = [sum(v[0] for v in per.values()), sum(v[1] for v in per.values())]
    return {"lines_parsed": ratio(*tot), "by_file": {k: ratio(*v) for k, v in sorted(per.items())}}


def ssh_cov(paths, ini=False):
    per = collections.defaultdict(lambda: [0, 0])
    for name, l in lines_of(paths, ini):
        if "sshd" not in l or not SSH_ATTEMPT.search(l):
            continue
        per[name][1] += 1
        per[name][0] += bool(parse_sshauth(l, year=2024))
    tot = [sum(v[0] for v in per.values()), sum(v[1] for v in per.values())]
    return {"attempt_lines_parsed": ratio(*tot), "by_file": {k: ratio(*v) for k, v in sorted(per.items())}}


E, F, W = R / "05_elastic_integrations_fixtures", R / "10_fail2ban_test_logs/logs", R / "15_wazuh_ruleset_tests/tests"
g = lambda pat: sorted(p for p in glob.glob(str(pat)) if not p.endswith((".json", "-expected.json")))
res = {
    "05_elastic_web": web_cov(g(E / "apache/access/*.log") + g(E / "nginx/access/*.log")),
    "05_elastic_cloudfront": web_cov(g(E / "aws/cloudfront_logs/*.log")),
    "05_elastic_ssh": ssh_cov(g(E / "system/auth/*.log")),
    "10_fail2ban_web": web_cov([p for p in g(F / "*") if re.search(r"/(apache|nginx|lighttpd|php-url)", p)]),
    "10_fail2ban_ssh": ssh_cov(g(F / "sshd") + g(F / "zzz-sshd-obsolete-multiline")),
    "15_wazuh_web": web_cov([W / "apache.ini", W / "nginx.ini", W / "web_rules.ini", W / "web_appsec.ini"], ini=True),
    "15_wazuh_ssh": ssh_cov([W / "sshd.ini"], ini=True),
}
json.dump(res, open(sys.argv[2], "w"), ensure_ascii=False, indent=1)
for k, v in res.items():
    print(k, json.dumps({a: b for a, b in v.items() if a != "by_file"}))
