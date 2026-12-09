"""쉽게·자세히 화면 구성도(피그마식 캔버스) 만들기.

    python scripts/demo_service.py --out <폴더>  # 시연 서버 데이터, 찍힌 censerd001 비밀번호
    LOGSIGHT_DB=… LOGSIGHT_ORGS=… LOGSIGHT_ALERTS_DIR=… uvicorn app:app --port 8000
    ADIR=<폴더>/alerts/hanbit-shop node scripts/screen_map/capture.js http://127.0.0.1:8000 censerd001@hanbit.example '<비밀번호>' <작업>/raw
    python scripts/screen_map/build.py <작업>      # → <작업>/site/index.html + img/

화면 캡처와 화면마다 누를 수 있는 링크 위치(capture.js가 frames.json에 남김)만 쓴다. 선은 실제 링크(href)를 찾아
그 자리에서 시작하고, 링크를 못 찾으면 멈춘다(없는 연결을 그리지 않음).
"""
import json
import sys
from pathlib import Path

from PIL import Image

W = Path(sys.argv[1]); HERE = Path(__file__).resolve().parent
(W / "site/img").mkdir(parents=True, exist_ok=True)
d = json.load(open(W / "raw/frames.json", encoding="utf-8"))
CROP = {"report_s": 1400, "audit_s": 1400}
NEED = ["login", "orgs", "password", "board_s", "board_s_open", "board_e", "board_e_open", "detail_s", "detail_e",
        "ops_s", "alerts_s", "report_s", "members_s", "audit_s", "settings_s"]
sz = {}
for f in d["frames"]:
    if f["id"] not in NEED:
        continue
    im = Image.open(W / f"raw/{f['id']}.png").convert("RGB")
    ch = min(im.height, CROP.get(f["id"], 2200))
    im.crop((0, 0, 1366, ch)).resize((720, round(ch * 720 / 1366)), Image.LANCZOS).save(W / f"site/img/{f['id']}_t.jpg", quality=80, optimize=True)
    im.save(W / f"site/img/{f['id']}.jpg", quality=74, optimize=True)
    sz[f["id"]] = {"H": f["H"], "crop": ch}
F = {f['id']: f for f in d['frames']}
ALERT = d['alert']; ORG = '/o/hanbit-shop'
FW = 360; S = FW / 1366
COL = lambda c: c * 520
# 화면(프레임): id, 원본 캡처, 이름, 주소, 칸, 줄 y, 설명
ROW_S, ROW_C, ROW_E = 0, 780, 1330
FR = [
 ('login', 'login', '로그인', '/login', 0, 190, 'I', '회사 이메일·비밀번호로 들어옴. 처음 받은 임시 비밀번호는 로그인 뒤 바꿈.'),
 ('orgs', 'orgs', '조직 고르기', '/app', 0, ROW_C, 'C', '내가 속한 조직과 내 역할(관리자·처리 가능·보기 전용). 조직을 누르면 그 조직 현황판으로.'),
 ('board_s', 'board_s', '현황판 · 쉽게', ORG, 1, ROW_S, 'S', '지금 우리 상태(위험·주의·정상)와 이유, 살펴봐야 할 일(무슨 일·왜 문제·어디에 닿았나 그림·우리가 한 일), 24시간 알림, 막아야 할 구멍(지금/고친 뒤 그림). 원문 이름·자원 번호는 자세히 보기에.'),
 ('board_s_open', 'board_s_open', '현황판 · 쉽게 · 요약·그림 펼침', ORG, 2, ROW_S, 'S', '"한눈에 요약 보기"와 "더 보기"를 연 모습: 쉬운 말 요약, 최근 알림, 공격 경로·대응 고리·2주 달력·출발지·노린 자원·쓴 로그.'),
 ('detail_s', 'detail_s', '경보 상세 · 쉽게', ORG + '/alerts/<경보>', 3, ROW_S, 'S', '"공격이 있었습니다" 한 줄 결론, 세 칸 답(어디에서·어떤 문제·어떻게), 먼저 할 일마다 "왜 하나" 한 줄, 처리 마침 버튼. 명령은 숨김.'),
 ('board_e', 'board_e', '현황판 · 자세히', ORG, 1, ROW_E, 'E', '원래 단계 이름(초기 침투·자격증명 탈취…)과 사건마다 공격 기법 번호·탐지 규칙·이벤트 수. 그림 칸은 펼친 채로 열림.'),
 ('board_e_open', 'board_e_open', '현황판 · 자세히 · 요약 펼침', ORG, 2, ROW_E, 'E', '상황 요약을 연 모습. 그림 칸 내용은 쉽게 보기와 같은 값, 단계 이름만 원래 이름.'),
 ('detail_e', 'detail_e', '경보 상세 · 자세히', ORG + '/alerts/<경보>', 3, ROW_E, 'E', 'GuardDuty 원래 이름·계정·리전, 할 일마다 실행 명령과 영향·되돌리기 명령, 피해 범위, 분석이 못 본 것.'),
 ('ops', 'ops_s', '관제 화면', ORG + '/ops', 1, ROW_C, 'C', '회의실·벽에 거는 어두운 한 장. 같은 값으로 그린 공격 경로·레이더·대응 고리·달력. 1분마다 새로 읽음.'),
 ('alerts', 'alerts_s', '경보 목록', ORG + '/alerts', 2, ROW_C, 'C', '안 끝남·전체, 등급 거르기, IP·계정·이름 찾기. 쉽게 보기에서는 제목이 결론 문장(AWS 원문 이름은 자세히 보기에).'),
 ('report', 'report_s', '상세 보고서', ORG + '/alerts/<경보>/report', 3, ROW_C, 'C', '인쇄·PDF로 내보내는 종이 문서라 밝은 색을 유지. 두 보기에서 같음.'),
 ('members', 'members_s', '구성원', ORG + '/members', 4, ROW_C, 'C', '구성원 추가, 역할 바꾸기, 조직에서 빼기, 계정 끄기(퇴사), 임시 비밀번호. 관리자만 바꿀 수 있음.'),
 ('settings', 'settings_s', '설정', ORG + '/settings', 5, ROW_C, 'C', '구성원·알림·AWS 연결·데이터 탭. 지금은 확인용이고 바꾸는 것은 서버 설정 파일에서.'),
 ('audit', 'audit_s', '감사 기록', ORG + '/audit', 6, ROW_C, 'C', '누가 언제 무엇을 했는지(로그인, 경보 처리, 구성원 변경) 남는 기록.'),
 ('password', 'password', '비밀번호 바꾸기', '/account/password', 7, ROW_C, 'C', '지금 비밀번호와 새 비밀번호(15자 이상). 모든 화면 왼쪽 아래에서 들어옴.'),
]
frames = []
for fid, src, name, url, col, y, lane, desc in FR:
    s = sz[src]
    frames.append(dict(id=fid, src=src, name=name, url=url, x=COL(col), y=y, w=FW, h=round(s['crop'] * S), full=s['H'], lane=lane, desc=desc))
FI = {f['id']: f for f in frames}

def hot(fid, pred):
    f = FI[fid]; src = F[f['src']]
    for l in src['links']:
        if pred(l):
            y = min(l['y'], sz[f['src']]['crop'] - l['h'] - 4)
            return dict(x=l['x'] * S, y=y * S, w=l['w'] * S, h=l['h'] * S, text=l['text'])
    raise SystemExit(f'링크 없음: {fid}')

H = lambda h, nav=None, text=None: (lambda l: l['href'] == h and (nav is None or l['nav'] == nav) and (text is None or text in l['text']))
DET = f'{ORG}/alerts/{ALERT}'
E = []
def edge(a, pred, b, label, kind='flow'):
    E.append(dict(a=a, b=b, label=label, kind=kind, hot=hot(a, pred)))
edge('login', H('FORM /login'), 'orgs', '로그인')
edge('orgs', H(ORG), 'board_s', '조직 누름 · 내 보기 쉽게')
edge('orgs', H(ORG), 'board_e', '조직 누름 · 내 보기 자세히')
for v in 'se':
    b = f'board_{v}'
    edge(b, H('AI'), f'{b}_open', '요약 듣기 · 더 보기')
    edge(b, H(DET, text='이어서'), f'detail_{v}', '이어서 처리하기')
    edge(b, H(f'{ORG}/ops'), 'ops', '관제 화면')
    edge(b, H(f'{ORG}/alerts', nav=False, text='처리 안 한 알림' if v == 's' else '안 끝난 경보'), 'alerts', '처리 안 한 알림 숫자' if v == 's' else '안 끝난 경보 숫자')
    edge(b, H(f'{ORG}/members', nav=True), 'members', '메뉴 · 구성원', 'nav')
    edge(b, H(f'{ORG}/settings', nav=True), 'settings', '메뉴 · 설정', 'nav')
    edge(b, H(f'{ORG}/audit', nav=True), 'audit', '메뉴 · 감사 기록', 'nav')
    edge(b, H('/account/password', nav=True), 'password', '비밀번호 바꾸기', 'nav')
    edge(b, H('/app', nav=True), 'orgs', '조직 바꾸기', 'back')
    edge(f'detail_{v}', H(DET + '/report'), 'report', '상세 보고서')
    edge('alerts', H(DET), f'detail_{v}', '경보 누름')
    edge('report', H(DET), f'detail_{v}', '← 경보 화면', 'back')
    edge('ops', lambda l: l['href'].startswith(f'{ORG}/alerts/'), f'detail_{v}', '사건·수정안 누름')
edge('board_s', H(f'/view/expert?next={ORG}'), 'board_e', '자세히 버튼', 'toggle')
edge('board_e', H(f'/view/simple?next={ORG}'), 'board_s', '쉽게 버튼', 'toggle')
edge('settings', H(f'{ORG}/members', nav=False), 'members', '구성원 화면으로')
edge('password', H('/app'), 'orgs', '취소', 'back')
# ops → 현황판: 위쪽 왼쪽 로고
edge('ops', H(ORG), 'board_s', '로고 · 현황판으로', 'back')
data = dict(frames=frames, edges=E, alert=ALERT)
tpl = open(HERE / 'page.html', encoding='utf-8').read()
open(W / 'site/index.html', 'w', encoding='utf-8').write(tpl.replace('/*DATA*/null', json.dumps(data, ensure_ascii=False)))
print(len(frames), 'frames', len(E), 'edges')
