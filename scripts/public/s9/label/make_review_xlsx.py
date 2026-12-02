"""run_labels.py 결과(검토_웹.csv·검토_SSH.csv·요약.json)를 사람이 판정하기 쉬운 엑셀 한 파일로 묶는다.
  python -I make_review_xlsx.py <run_labels 또는 fill_review 출력 폴더> <out.xlsx>
fill_review.py 결과 폴더를 주면 판정·확신도·근거가 채워진 검수표, '확신 낮음' 시트, '점수(검수 뒤)' 시트가 함께 들어간다."""
import csv
import json
import sys
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.worksheet.datavalidation import DataValidation

src, out = Path(sys.argv[1]), sys.argv[2]
csv.field_size_limit(10**8)
wb = Workbook()
ws = wb.active
ws.title = "읽는 법"
guide = [
    "S9 라벨 검수표: 외부 판정기끼리, 또는 외부 판정기와 데이터 라벨이 갈린 줄만 모았습니다.",
    "",
    "판정기(LogFinder와 무관):",
    "  CRS = OWASP 코어 룰 세트 4.x, 편집증 수준 1, 이상 점수 5 이상이면 공격(libinjection·연쇄 규칙은 빠짐)",
    "  Sigma = SigmaHQ 웹서버 규칙(level medium 이상) 84개",
    "  CrowdSec = hub 웹 시나리오 9개의 양동이 판정(나쁜 User-Agent 목록만 걸린 것은 '봇(공격 아님)'으로 따로 뺌)",
    "  데이터 라벨 = 데이터 저자가 붙인 라벨(Security-Gym·Kyoushi), BOTSv1은 공개 풀이의 공격 IP 2개",
    "",
    "합의 규칙: 위 표 가운데 2개 이상이 공격이면 '공격', 0개면 '정상', 1개면 '애매'.",
    "허니팟(Cowrie)은 정상 사용자가 없으므로 들어온 IP를 모두 공격으로 봅니다(검수 대상 아님).",
    "",
    "검토 이유:",
    "  외부 판정기 1개만 공격 → 공격인지 정상인지 사람이 정함",
    "  데이터 라벨은 공격, 외부 판정기 0개 → 저자 라벨이 맞는지(공격 흐름 속 평범한 요청인지) 확인",
    "  데이터 라벨은 정상, 외부 판정기 2개 이상 공격 → 저자 라벨이 틀렸을 가능성",
    "  LogFinder만 표시(외부 판정기 0개) → LogFinder 오탐인지, 외부 판정기가 못 보는 공격(열거·관리자 접근 등)인지",
    "  (SSH) 외부 기준은 공격, LogFinder 놓침 / LogFinder만 표시 / CrowdSec과 데이터 라벨이 다름",
    "",
    "같은 모양의 줄(숫자를 N으로 바꾼 경로·인자 이름·상태 앞자리)은 대표 1줄만 넣고 '같은패턴줄수'에 몇 줄인지 적었습니다.",
    "판정은 '사람판정' 칸에 공격/정상/모름 중 하나를 고르면 그 패턴 전체에 적용합니다.",
    "판정 기준: 요청 하나만 보고 공격 의도(취약점 탐색·주입·무차별 대입·스캐너)가 보이면 공격.",
    "  검색엔진·SEO 봇의 평범한 수집은 정상, 의도를 알 수 없으면 모름.",
    "",
    "주의: 보류용(처음 보는) 데이터의 줄도 들어 있습니다. 이 판정은 채점용 정답으로만 쓰고, 엔진을 고칠 때는 보지 않습니다.",
]
if (src / "점수_검수후.json").exists():
    guide += [
        "",
        "채운 판정(2026-12-02): scripts/public/s9/label/judge.py의 판정 기준표로 줄마다 정하고 '메모'에 근거를 적었습니다.",
        "  확신도 높음 = 공격 표지(명령 실행·주입·민감 파일·웹셸 이름·스캐너 UA)나 서비스의 정상 흐름이 요청에 그대로 보임",
        "  확신도 중간 = 데이터 맥락(허니팟, 내부 Nessus, 워드프레스 없는 사이트의 워드프레스 경로)에 기대어 정함",
        "  확신도 낮음 = 스팸 봇처럼 침입이 아닌 악용, 한두 번뿐이라 의도를 알 수 없는 것. '확신 낮음' 시트에 따로 모음",
        "LogFinder가 표시했는지는 판정에 쓰지 않았습니다(채점 대상이라서).",
        "점수는 '점수(검수 뒤)' 시트: 검토 줄은 이 판정, 나머지 줄은 외부 판정기 합의. 운영 규칙만 셈(시험 중 규칙은 따로).",
    ]
for i, t in enumerate(guide, 1):
    ws.cell(i, 1, t)
ws.column_dimensions["A"].width = 130


def sheet(title, path, widths):
    rows = list(csv.DictReader(open(path, encoding="utf-8-sig")))
    if not rows:
        return 0
    sh = wb.create_sheet(title)
    cols = list(rows[0].keys()) if rows else []
    sh.append(cols)
    for c in sh[1]:
        c.font = Font(bold=True)
        c.fill = PatternFill("solid", fgColor="DDEBF7")
    for r in rows:
        sh.append([r[c] for c in cols])
    jc = cols.index("사람판정(공격/정상/모름)") + 1
    dv = DataValidation(type="list", formula1='"공격,정상,모름"', allow_blank=True)
    sh.add_data_validation(dv)
    col = sh.cell(1, jc).column_letter
    dv.add(f"{col}2:{col}{len(rows) + 1}")
    for c in range(1, len(cols) + 1):
        sh.cell(1, c).alignment = Alignment(wrap_text=True)
        sh.column_dimensions[sh.cell(1, c).column_letter].width = widths.get(cols[c - 1], 14)
        if cols[c - 1] == "사람판정(공격/정상/모름)":
            for rr in range(2, len(rows) + 2):
                sh.cell(rr, c).fill = PatternFill("solid", fgColor="FFF2CC")
        if cols[c - 1] == "확신도":
            for rr in range(2, len(rows) + 2):
                if sh.cell(rr, c).value == "낮음":
                    sh.cell(rr, c).fill = PatternFill("solid", fgColor="F8CBAD")
    sh.freeze_panes = "A2"
    sh.auto_filter.ref = sh.dimensions
    return len(rows)


n1 = sheet("웹 검토", src / "검토_웹.csv", {"데이터": 20, "검토이유": 34, "요청": 70, "UA": 40, "Sigma": 30, "CrowdSec": 28,
                                          "LogFinder": 30, "사람판정(공격/정상/모름)": 14, "메모": 30})
n2 = sheet("SSH 검토", src / "검토_SSH.csv", {"데이터": 22, "검토이유": 30, "예시줄": 120, "LogFinder": 30, "CrowdSec": 30,
                                             "사람판정(공격/정상/모름)": 14, "메모": 60})
if (src / "확신낮음.csv").exists():
    sheet("확신 낮음", src / "확신낮음.csv", {"데이터": 22, "요청": 60, "예시줄": 60, "메모": 80, "사람판정(공격/정상/모름)": 14})
if (src / "점수_검수후.json").exists():
    sc = json.load(open(src / "점수_검수후.json"))
    sh = wb.create_sheet("점수(검수 뒤)")
    sh.append(["데이터", "단위", "공격 잡음", "공격 전체", "재현율", "정상 표시", "정상 전체", "오탐률", "모름(뺌)",
               "확신 낮음 뒤집으면 재현율", "확신 낮음 뒤집으면 오탐률", "시험 중 규칙까지 재현율", "시험 중 규칙까지 오탐률"])
    for name, v in sc.items():
        a, b, t = (list(v[k].values()) for k in ("검수 뒤", "확신 낮음 판정을 뒤집으면", "시험 중 규칙까지 넣으면"))
        sh.append([name, v["단위"], a[0]["잡음"], a[0]["전체"], a[0]["비율"], a[1]["잡음"], a[1]["전체"], a[1]["비율"], a[2],
                   b[0]["비율"], b[1]["비율"], t[0]["비율"], t[1]["비율"]])
    for c in sh[1]:
        c.font = Font(bold=True)
        c.alignment = Alignment(wrap_text=True)
    for row in sh.iter_rows(min_row=2):
        for c in row[4:]:
            if isinstance(c.value, float):
                c.number_format = "0.000%"
    sh.column_dimensions["A"].width = 26
sh = wb.create_sheet("데이터별 요약")
summ = json.load(open(src / "요약.json"))
keys = []
for s in summ:
    keys += [k for k in s if k not in keys]
sh.append(keys)
for s in summ:
    sh.append([s.get(k, "") for k in keys])
for c in sh[1]:
    c.font = Font(bold=True)
    c.alignment = Alignment(wrap_text=True)
wb.save(out)
print(out, "웹", n1, "SSH", n2)
