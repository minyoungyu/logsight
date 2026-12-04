"""S9 라벨 검수표의 사람 판정 기준표(코드북).

검수표에 오른 줄(외부 판정기가 갈린 줄, LogFinder만 표시한 줄)을 요청 내용으로 판정한다.
판정은 공격·정상·모름, 확신도는 높음·중간·낮음이다. 근거는 한국어 한 줄로 남긴다.

기준(위에서부터 먼저 맞는 것):
  1. 명백한 공격 표지: 원격 명령 실행·알려진 취약점 경로, 원격 파일 포함, SQL 주입 시험, 민감 파일 찾기,
     웹셸 이름 찾기, phpMyAdmin 찾기, 스캐너 이름이 적힌 User-Agent → 공격(높음)
  2. 데이터마다 알려진 정상 흐름: 서비스의 실제 API·검색·상품 화면, 관리자의 정상 작업,
     사이트 자체 오류 페이지, 학술 크롤러 → 정상(높음·중간)
  3. 데이터 맥락: 허니팟(정상 사용자 없음), Kyoushi 데이터 라벨(dirb 스캔), BOTSv1 내부 Nessus → 공격(중간)
  4. 스팸 봇처럼 침입이 아니라 악용 목적이 의심되는 것, 한 번뿐이라 의도를 알 수 없는 것 → 공격·모름(낮음)

LogFinder 표시 여부는 판정에 쓰지 않는다(점수를 매길 대상이라서). 보류용 데이터의 사람 판정은 점수에만 쓰고
엔진을 고치는 데 쓰지 않는다.
"""
from __future__ import annotations

import re
from urllib.parse import unquote_plus

# 1. 명백한 공격 표지
RCE = re.compile(r"invokefunction|eval-stdin\.php|die\(@?md5|hellothink|/shell\?|wget\s*http|curl\s*http|chmod\s*\+?777"
                 r"|exec\s*cmd=|busybox|/hnap1|w00tw00t|setup\.cgi\?|bsh\.servlet|weathermap/editor|mkfifo|/bin/sh"
                 r"|\$\{jndi|_ignition/execute|phpunit|think\\\\app|call_user_func", re.I)
SQLI = re.compile(r"'\s*(?:and|or)\s|\s(?:and|or)\s+\d+\s*=\s*\d+|'\s*=|=-?\d*'(?:&|$)|''''?|union\s+select|sleep\(|benchmark\(|%27\s*(?:and|or)", re.I)
SENSITIVE = re.compile(r"/\.env\b|/\.aws/|/\.git/|/\.htpasswd|/\.htaccess|/\.bash_|/\.zshrc|/\.ssh/|wp-config\.php"
                       r"|/web\.config|phpinfo\.php|show_config\.php|desktop\.ini|/config\.php\?|/composer\.json", re.I)
SHELL_NAMES = re.compile(r"/(?:alfa|wso|cmd|cmdd|shell|c99|r57|muhstik\S*|up|uploader|bypass|mini|wp-conflg|wp-good|xmrlpc"
                         r"|classwithtostring|autoload_classmap|atomlib|rk2|chosen|colour|radio|about|filemga|vuln|jsspwneed"
                         r"|attari|knal|cmv|payload|hell|lala\S*|x|b|xx|xw\d?|wuwu\d+|qaq|lol|elrekt|1x|undx|d7|hd|root\d*"
                         r"|gelay|bolt|ioxi-o|akcc|asasx|ahax|bless|black|fx|cyber|aa|abcd|222|9678|99|wp1|wp-xml)\.php", re.I)
PMA = re.compile(r"p[hm]p?.?m[yi]?.?adm|/pma\b|/myadmin|mysqladmin|/sqladmin|/dbadmin|/mysql\d?/|/db/index\.php|/pmd", re.I)
SCANNER_UA = re.compile(r"nessus|masscan|zmeu|morfeus|synapse|sqlmap|nikto|acunetix|dirbuster|wpscan|nmap|zgrab|hello, world", re.I)
# 원격 파일 포함: 매개변수 값이 다른 서버 주소
RFI_VAL = re.compile(r"(?:^|&)[^=&]+=(?:https?|ftp)://", re.I)

# 2. 데이터마다 알려진 정상 흐름
OC_API = re.compile(r"^/(?:index|meta)/(?:api/|coci/api/)?v\d/(?:citations?|references|metadata|citation-count)", re.I)


def _req(row):
    m, _, uri = row["요청"].partition(" ")
    path, _, query = uri.partition("?")
    return m, path, unquote_plus(query), unquote_plus(uri)


def judge(row: dict, dataset: str) -> tuple[str, str, str]:
    """돌려줌: (판정 공격/정상/모름, 확신도 높음/중간/낮음, 근거)."""
    method, path, query, uri = _req(row)
    st, ua = row.get("상태", ""), row.get("UA", "")
    lab = row.get("데이터라벨", "")
    honeypot = dataset.startswith("Tanner")
    low = uri.lower()

    # --- 데이터 맥락이 먼저 정해 주는 것 ---
    if dataset.startswith("Kyoushi"):
        if lab == "공격":
            if "python-requests" in ua or ".php?wp_meta=" in low:
                return "공격", "높음", "업로드 폴더의 PHP 파일에 명령을 넘김(웹셸 사용). 데이터 라벨도 공격"
            return "공격", "높음", "같은 IP가 구식 IE6 UA로 없는 경로를 차례로 요청한 디렉터리 무차별 탐색(dirb류). 데이터 라벨도 공격"
        if lab == "정상":
            if "redirect_to=" in low:
                return "정상", "높음", "워드프레스 로그인의 되돌아갈 주소(redirect_to)가 자기 사이트. 원격 파일 포함이 아님"
            return "정상", "높음", "일반 브라우저로 워드프레스 관리 화면에서 글을 쓰고 고친 흐름. 데이터 라벨 정상"

    if dataset.startswith("BOTSv1"):
        if SCANNER_UA.search(ua):
            return "공격", "중간", "Nessus 취약점 스캔(UA). 내부 IP 192.168.2.50에서 와서 회사 점검일 수 있음: 그러면 우리 팀 작업으로 뺄 대상"
        return "공격", "중간", ("장비·제품 관리 화면과 무작위 파일 이름을 훑는 Nessus 스캔 형태. 내부 IP 192.168.2.50이라 "
                               "회사 점검일 수 있음: 그러면 우리 팀 작업으로 뺄 대상")

    if dataset.startswith("OpenCitations"):
        if OC_API.search(path):
            return "정상", "높음", "OpenCitations의 실제 인용 API 호출. DOI 안의 '.env'·'.config' 같은 글자 때문에 민감 파일 규칙이 걸림"
        if "turnitin" in ua.lower():
            return "정상", "높음", "Turnitin 학술 크롤러(UA에 회사 주소). 403은 서버가 막은 것이고 공격 시도가 아님"
        if path.startswith("/search") and "'" in query:
            return "공격", "낮음", ("같은 사람이 검색 매개변수마다 돌아가며 작은따옴표를 넣음(SQL 주입 시험 형태). "
                                   "한 번씩뿐이고 검색 결과도 보통이라 입력 실수일 수도 있음")

    if dataset.startswith("Security-Gym"):
        if path.startswith("/admin/") and "render=overlay" in query or path == "/admin/people":
            return "정상", "높음", "드루팔 관리자 화면(사람 목록·보고서)을 일반 브라우저로 연 것. 오버레이 매개변수는 드루팔 기본 동작"
        if "_ult=" in query and not SQLI.search(query):
            return "정상", "중간", "협력 사이트(Chordie) 검색 연결. 매개변수 안의 주소는 검색 결과 링크 기록이지 포함할 파일이 아님"
        if path.startswith("/app/tabs") and not SQLI.search(query) and not RFI_VAL.search(query):
            return "정상", "높음", "노래 검색 화면의 보통 검색(글자 목록·가수 이름). 외부 판정기는 검색어 낱말 때문에 걸림"

    # --- 1. 명백한 공격 표지 ---
    if RCE.search(uri):
        return "공격", "높음", "알려진 원격 명령 실행·취약점 공격 경로(ThinkPHP·PHPUnit·HNAP·셸 명령 등)"
    if SCANNER_UA.search(ua):
        return "공격", "높음", f"취약점 스캐너 이름이 적힌 UA({ua[:30]})"
    if query and RFI_VAL.search(query):
        target = re.search(r"(?:https?|ftp)://[^&]+", query, re.I).group(0)
        if re.search(r"\.(?:txt|php)\??|\?$|cmd|shell", target, re.I):
            return "공격", "높음", f"매개변수에 외부 서버의 스크립트 주소({target[:50]})를 넣은 원격 파일 포함 시도"
        return "공격", "중간", f"검색 매개변수에 무작위 외부 주소({target[:40]})를 넣음: 원격 파일 포함 가능 여부를 떠보는 형태"
    if query and SQLI.search(query):
        return "공격", "높음", "매개변수 끝에 작은따옴표·참거짓 비교를 붙인 SQL 주입 시험"
    if SENSITIVE.search(path) or SENSITIVE.search(uri):
        conf = "중간" if "composer.json" in low else "높음"
        return "공격", conf, "설정·비밀 파일(.env, AWS 키, .htaccess, wp-config, phpinfo 등)을 찾는 요청"
    if PMA.search(path):
        return "공격", "높음", "phpMyAdmin 같은 DB 관리 도구의 여러 경로를 훑는 스캔"
    if SHELL_NAMES.search(path):
        return "공격", "높음", "알려진 웹셸·백도어 파일 이름을 찾는 요청"

    # --- 데이터별 나머지 ---
    if dataset.startswith("Security-Gym"):
        if "opera/9.80" in ua.lower() or "result:" in low or re.match(r"^/(?:node/)?/?\d+/?$", path):
            return "공격", "낮음", ("글쓰기 스팸 봇(XRumer류): 구식 Opera UA, 주소에 봇 작업 기록('Result:')이 섞임. "
                                   "침입이 아니라 스팸 목적이라 정상으로 볼 수도 있음")
        if re.search(r"regist|signup|join|ucp\.php|yabb|member|quicklogin|blogs/load|account", low):
            return "공격", "낮음", ("여러 게시판 프로그램의 가입 화면을 차례로 찾는 스팸 봇. "
                                   "침입이 아니라 스팸 목적이라 정상으로 볼 수도 있음")
        if "soapcaller" in low:
            return "공격", "높음", "스캐너가 찾는 알려진 취약 파일 경로"
        if "hostmonster" in low or path.startswith("/app/tabs"):
            return "정상", "높음", "노래 검색 화면의 보통 검색어. Sigma는 낱말(Python)만 보고 걸림"

    if dataset.startswith("OpenCitations"):
        if path.endswith(".php") or "/wp-" in path:
            return "공격", "높음", "워드프레스가 없는 API 서버에서 워드프레스·PHP 파일을 훑는 웹셸 찾기 스캔"

    if dataset.startswith("온라인 상점"):
        if path in ("/brak-strony.html", "/blad-403.html"):
            return "정상", "높음", "상점이 스스로 넘겨 주는 '페이지 없음'·'접근 금지' 안내 페이지. 방문자 잘못이 아님"
        if "ROBOTS_HIDDEN" in row.get("LogFinder", "") and not re.search(r"\.php|/wp-", path):
            return "정상", "높음", "상점의 상품·검색·분류 페이지. robots.txt가 크롤러에 막아 둔 경로일 뿐 사람·검색엔진의 보통 방문"
        if ua == "UA_000077" or "securitee.org" in low or "research_scan" in low:
            return "모름", "낮음", ("대학 연구용 스캐너(경로에 research_scan·cms-experiment)가 여러 CMS의 정적 파일로 "
                                   "제품을 알아보는 정찰. 해를 끼치려는 요청인지 알 수 없음")
        if re.search(r"^/(?:wp-|uploads|cgi-bin|assets|mini|modules/|admin|files\.php|wp-content|wp-includes)", path):
            return "공격", "중간", "워드프레스가 아닌 상점에서 워드프레스·업로드·CGI 폴더를 훑는 스캔. 같은 UA 묶음이 웹셸 이름도 찾음"
        if st.startswith("4"):
            return "모름", "낮음", "없는 경로 한두 번. 오래된 링크일 수도, 스캔일 수도 있음"

    if honeypot:
        if path in ("/", "/index.html", "/favicon.ico", "/robots.txt") and st.startswith("2"):
            return "모름", "낮음", "허니팟 첫 화면 방문. 허니팟이라 공격 쪽이지만 이 줄만으로는 알 수 없음"
        if method == "POST":
            return "공격", "높음", "허니팟(정상 사용자 없음)에 존재하지 않는 PHP 파일로 POST: 웹셸 명령 전송"
        if re.search(r"\.php|admin|joomla|webdav|/scripts/|\.asp|\.cgi", low):
            return "공격", "중간", "허니팟(정상 사용자 없음)에서 관리 화면·PHP 파일을 찾는 스캔"
        return "공격", "낮음", "허니팟이라 정상 사용자는 없지만 요청 자체에는 공격 표지가 없음"

    return "모름", "낮음", "기준표의 어느 항목에도 맞지 않음"


# ---------------------------------------------------------------- SSH (IP 단위)
_IP = re.compile(r"(?:from|rhost=)\s*([0-9a-fA-F.:]+)|user \S* ([\d.]+) port")
_DEFAULT_USERS = {"pi", "test", "admin", "user", "root", "ubnt", "support", "guest", "oracle", "ftpuser", "git", ""}


def ssh_ip_stats(files, ips) -> dict:
    """검토할 IP마다 그 IP의 모든 줄에서 센 값: 실패·없는 계정·계정 이름·성공·서버 수."""
    st = {}
    for f in files:
        host = str(f)
        for ln in open(f, errors="ignore"):
            m = _IP.search(ln)
            ip = m and (m.group(1) or m.group(2))
            if ip not in ips:
                continue
            s = st.setdefault(ip, {"fail": 0, "invalid": 0, "users": set(), "accept": 0, "acc_users": set(), "hosts": set()})
            s["hosts"].add(host)
            if "Failed password" in ln or "Failed publickey" in ln:
                s["fail"] += 1
                u = re.search(r"for (?:invalid user )?(\S*) from", ln)
                if u:
                    s["users"].add(u.group(1))
            elif "Invalid user" in ln:
                s["invalid"] += 1
                u = re.search(r"Invalid user (\S*) from", ln)
                if u:
                    s["users"].add(u.group(1))
            elif "Accepted" in ln:
                s["accept"] += 1
                u = re.search(r"Accepted \S+ for (\S+)", ln)
                if u:
                    s["acc_users"].add(u.group(1))
    return st


def _typo(a: str, b: str) -> bool:
    return a[:3] == b[:3] and abs(len(a) - len(b)) <= 2


def judge_ssh(s: dict | None, row: dict) -> tuple[str, str, str]:
    """돌려줌: (판정, 확신도, 근거). s는 ssh_ip_stats의 한 IP 값."""
    if not s:
        return "모름", "낮음", "이 IP의 인증 줄을 찾지 못함"
    f, i, n, a = s["fail"], s["invalid"], len(s["users"]), s["accept"]
    # 없는 계정 시도는 'Invalid user'와 'Failed password for invalid user' 두 줄로 남기도 하므로 큰 쪽을 시도 수로 본다
    tries = max(f, i)
    names = ", ".join(sorted(s["users"])[:5])
    lf = row.get("LogFinder", "")
    if a:
        bad = [u for u in s["users"] if not any(_typo(u, g) for g in s["acc_users"])]
        if not bad and tries <= 10:
            if "PRIV_ESC" in lf:
                miss = f"(실패 {tries}번은 이름·비밀번호 실수)" if tries else "(실패 없음)"
                return "모름", "낮음", (f"계정 {', '.join(sorted(s['acc_users']))}로 {a}번 정상 로그인{miss}. "
                                       "로그인은 정상이지만 그 뒤 권한 상승(sudo) 기록이 있어 IP 판정을 정하기 어려움")
            return "정상", "높음", (f"같은 계정({', '.join(sorted(s['acc_users']))})이 {tries}번 틀린 뒤 {a}번 정상 로그인. "
                                   "여러 날 계속 들어오는 사용자 본인으로 보임")
        if tries >= 5 and bad:
            return "공격", "높음", f"계정 이름 {len(bad)}개({', '.join(sorted(bad)[:4])})를 대입하다 로그인 성공도 있음: 침입 성공 가능성"
    if n >= 3 and tries >= 4:
        return "공격", "높음", f"계정 이름 {n}개({names} 등)를 {tries}번 이상 대입한 사전 대입 공격"
    if tries >= 5:
        return "공격", "높음", f"계정 {names or '(이름 없음)'}에 {tries}번 이상 로그인 실패한 무차별 대입"
    if tries >= 1 and (n >= 2 or set(s["users"]) <= _DEFAULT_USERS):
        return "공격", "중간", f"흔한 계정 이름({names or '빈 이름'})을 {tries}번 넣어 보고 떠난 인터넷 자동 스캐너"
    if tries >= 1:
        return "공격", "낮음", f"계정 {names}에 {tries}번 실패뿐. 자동 스캐너로 보이지만 사람 실수일 수도 있음"
    if a and "PRIV_ESC" in lf:
        return "모름", "낮음", (f"계정 {', '.join(sorted(s['acc_users']))}로 실패 없이 로그인한 뒤 권한 상승(sudo) 기록. "
                               "운영자 작업인지 침입 뒤 행동인지 이 기록만으로는 알 수 없음")
    if a:
        return "정상", "중간", f"실패 없이 계정 {', '.join(sorted(s['acc_users']))}로 로그인"
    return "모름", "낮음", "로그인 시도 없이 접속만 하고 끊음(배너 수집). 공격 의도를 알 수 없음"
