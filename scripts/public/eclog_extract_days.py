#!/usr/bin/env python3
"""EClog 전체(eclog.zip, doi:10.7910/DVN/Z834IK)에서 정한 날짜의 줄만 날짜별 .csv.gz로 뽑는다(표준 라이브러리만).

  python eclog_extract_days.py eclog.zip 2019-12-01 2019-12-21 out_dir/

- zip 안의 csv를 풀지 않고 스트림으로 읽는다(전체 약 3,500만 줄).
- 하루 = 폴란드 현지 날짜: TimeStamp(.NET ticks)를 UTC로 보고 +1시간(12월은 UTC+1).
  1일치 표본(12/11)이 UTC 12-10 23:00 ~ 12-11 22:59였던 것과 같은 경계다.
- 줄 내용은 보지 않고 TimeStamp 칸만 본다. 날짜별 줄 수만 출력한다.
- 마지막 날 뒤의 줄이 100만 줄 연속으로 나오면 그 뒤는 읽지 않는다(파일이 시간순이면 앞쪽 3주만 읽어 끝난다).
  멈춘 경우 결과에 그렇게 적는다. 시간순이 아니면 끝까지 읽는다.
- 계획: reports/public/holdout_plan_2026-11-25.json 의 B1
"""
from __future__ import annotations

import csv
import gzip
import io
import sys
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

DOTNET_EPOCH = datetime(1, 1, 1, tzinfo=timezone.utc)
LOCAL = timedelta(hours=1)


def local_day(ticks: str) -> date:
    return (DOTNET_EPOCH + timedelta(microseconds=int(ticks) // 10) + LOCAL).date()


def main(zpath: str, first: str, last: str, out: str) -> int:
    lo, hi = date.fromisoformat(first), date.fromisoformat(last)
    outdir = Path(out)
    outdir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zpath) as z:
        names = [n for n in z.namelist() if n.lower().endswith(".csv")]
        print("zip 안 csv:", names)
        if len(names) != 1:
            raise SystemExit("csv가 하나가 아님. 멈춤")
        with z.open(names[0]) as raw:
            f = io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline="")
            r = csv.reader(f)
            header = next(r)
            norm = ["".join(c for c in h.lower() if c.isalnum()) for h in header]
            ti = norm.index("timestamp")
            writers, files, counts = {}, {}, {}
            total = 0
            after = 0
            stopped = False
            for row in r:
                total += 1
                if not row or ti >= len(row) or not row[ti].isdigit():
                    continue
                d = local_day(row[ti])
                if d > hi:
                    after += 1
                    if after >= 1_000_000:
                        stopped = True
                        break
                    continue
                after = 0
                if d < lo:
                    continue
                if d not in writers:
                    fh = gzip.open(outdir / f"eclog_{d.isoformat()}.csv.gz", "wt", encoding="utf-8", newline="")
                    w = csv.writer(fh)
                    w.writerow(header)
                    writers[d], files[d], counts[d] = w, fh, 0
                writers[d].writerow(row)
                counts[d] += 1
            for fh in files.values():
                fh.close()
    print(f"읽은 줄 {total:,}" + (" (마지막 날 뒤 100만 줄 연속이라 멈춤)" if stopped else " (끝까지)"))
    for d in sorted(counts):
        print(d.isoformat(), f"{counts[d]:,}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    raise SystemExit(main(*sys.argv[1:]))
