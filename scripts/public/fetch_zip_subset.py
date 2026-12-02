#!/usr/bin/env python3
"""원격 zip에서 정규식에 맞는 항목만 HTTP Range로 꺼낸다(zip 전체를 받지 않음).

  python scripts/public/fetch_zip_subset.py URL --out DIR --re 'REGEX' [--list]

S8 AI 측정용: AIT-LDS v1.1(doi:10.5281/zenodo.4264796) 웹서버 4대, CAM-LDS(doi:10.5281/zenodo.18861762)
시나리오의 attacker 시각표와 피해 호스트 웹·auth 로그.
"""
from __future__ import annotations

import argparse
import io
import re
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fetch_ait import RangeFile  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--out")
    ap.add_argument("--re", default=".*")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    z = zipfile.ZipFile(io.BufferedReader(RangeFile(a.url), 1 << 20))
    pat = re.compile(a.re)
    members = [i for i in z.infolist() if not i.is_dir() and pat.search(i.filename)]
    if a.list:
        for i in members:
            print(i.file_size, i.filename)
        return 0
    out = Path(a.out)
    total = 0
    for info in members:
        dest = (out / info.filename).resolve()
        if out.resolve() not in dest.parents:
            print(f"건너뜀(경로 이상): {info.filename}", file=sys.stderr)
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        with z.open(info) as src, open(dest, "wb") as f:
            while chunk := src.read(1 << 20):
                f.write(chunk)
        total += info.file_size
    print(f"{len(members)}개 파일, {total / 1e6:.1f}MB → {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
