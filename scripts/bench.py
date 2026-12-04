"""
대용량 처리 성능 측정용: 정상(일상) CloudTrail 레코드를 N건 만들어 gzip 파일로 쓰고
파이프라인 처리 시간과 메모리를 잰다. 공격 데이터가 아니라 처리량 측정용 부하 데이터다.
  python scripts/bench.py 200000
  python scripts/bench.py 200000 --json 결과.json   # 결과를 파일로도 남김(문서 숫자의 근거 파일)
"""
from __future__ import annotations

import gzip
import json
import random
import sys
import tempfile
import time
import tracemalloc
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from logsight.pipeline import run_paths  # noqa: E402

NAMES = [("s3", "GetObject"), ("s3", "PutObject"), ("ec2", "DescribeInstances"),
         ("logs", "PutLogEvents"), ("sts", "AssumeRole"), ("kms", "Decrypt")]


def make(n: int, d: Path, per_file: int = 50000, dense: bool = False) -> None:
    """dense=True면 절반을 한 IP가 몇 시간 동안 쏟아내는 권한 거부 호출로 채운다
    (flaws.cloud처럼 같은 출발지에서 대량 호출이 몰리는 경우의 처리 시간 측정용)."""
    rnd = random.Random(1)
    t = datetime(2026, 10, 1, tzinfo=timezone.utc)
    for f in range(0, n, per_file):
        recs = []
        for i in range(f, min(n, f + per_file)):
            src, name = rnd.choice(NAMES)
            u = rnd.randint(1, 20)
            if dense and i % 2:
                recs.append({"eventTime": (t + timedelta(seconds=i * 0.05)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                             "eventSource": f"{src}.amazonaws.com", "eventName": name,
                             "errorCode": "AccessDenied", "sourceIPAddress": "203.0.113.200",
                             "userIdentity": {"type": "IAMUser",
                                              "arn": "arn:aws:iam::111122223333:user/ci"}})
                continue
            recs.append({"eventTime": (t + timedelta(seconds=i * 3)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "eventSource": f"{src}.amazonaws.com", "eventName": name,
                         "sourceIPAddress": f"198.51.100.{u}", "awsRegion": "ap-northeast-2",
                         "userIdentity": {"type": "IAMUser",
                                          "arn": f"arn:aws:iam::111122223333:user/app{u}"}})
        (d / f"bench_cloudtrail{f // per_file:02d}.json.gz").write_bytes(
            gzip.compress(json.dumps({"Records": recs}).encode()))


if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 100000
    dense = "--dense" in sys.argv
    with tempfile.TemporaryDirectory() as d:
        make(n, Path(d), dense=dense)
        tracemalloc.start()
        t = time.time()
        res = run_paths([d], use_ai=False)
        peak = tracemalloc.get_traced_memory()[1] / 1e6
        elapsed = time.time() - t
        print(f"{n:,}건: {elapsed:.1f}초, 최대 메모리 {peak:.0f}MB, 사건 {res['n_incidents']}건")
        if "--json" in sys.argv:
            import os
            import platform
            import resource  # 리눅스: ru_maxrss는 KB
            rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
            Path(sys.argv[sys.argv.index("--json") + 1]).write_text(json.dumps({
                "n_events": n, "dense": dense, "elapsed_s": round(elapsed, 1), "peak_mb": round(peak),
                "rss_peak_mb": round(rss),
                "n_incidents": res["n_incidents"], "cpus": os.cpu_count(), "python": platform.python_version(),
                "memory_note": "peak_mb는 tracemalloc 최대값(파이썬이 잡은 메모리). rss_peak_mb는 프로세스 전체 최대 RSS로, 부하 데이터 생성과 tracemalloc 자체 사용분까지 들어가 실제보다 크게 나올 수 있다"},
                ensure_ascii=False, indent=1), encoding="utf-8")
