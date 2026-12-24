"""
쉬운 말 층(대시보드 '쉽게 보기'). 보안을 잘 모르는 사람이 읽는 문장에서 사건 번호·API 이름·규칙 이름을 빼고
일상어로 바꾼다. AI를 쓰지 않는 고정 규칙이며, 뜻을 바꾸지 않는 범위에서만 바꾼다.
모르는 값은 원문을 그대로 두고(지어내지 않음), 원문은 '자세히 보기'에 그대로 있다.
"""
from __future__ import annotations

import re
from html import escape

from . import briefing as bf

# 가장 심각한 규칙 → 무슨 일이 있었나(주어는 '누군가', 대상은 사건에서 채운다)
WHAT = {
    "CT_INSTANCE_CRED_OUTSIDE": "서버가 쓰는 AWS 열쇠가 회사 밖 컴퓨터{ip}에서 쓰였습니다",
    "GD_FINDING": "AWS가 수상한 활동을 알려 왔습니다",
    "SSH_SUCCESS_AFTER_FAIL": "누군가 비밀번호를 여러 번 넣어 보다가 서버에 로그인했습니다",
    "WEBLOG_AUTH_SUCCESS_AFTER_FAIL": "누군가 비밀번호를 여러 번 넣어 보다가 웹사이트에 로그인했습니다",
    "WEBLOG_UPLOAD_EXEC": "누군가 웹서버에 몰래 파일을 올려 명령을 실행했습니다",
    "WEBLOG_WEBSHELL_ACCESS": "누군가 웹서버에 숨겨 둔 파일로 명령을 실행했습니다",
    "FILE_WEBSHELL": "웹서버에 공격용 파일이 놓여 있습니다",
    "CT_IAM_PERSISTENCE": "누군가 AWS에 새 사용자나 열쇠를 만들어 다시 들어올 길을 만들었습니다",
    "WEBLOG_SQLI": "누군가 웹사이트 입력칸으로 데이터베이스를 건드리려 했습니다",
    "WEBLOG_IDOR_ENUM": "누군가 주소의 번호를 바꿔 가며 다른 사람의 정보를 열어 봤습니다",
    "WEBLOG_LARGE_EXFIL": "웹사이트에서 평소보다 훨씬 많은 데이터가 밖으로 나갔습니다",
    "WEBLOG_BACKUP_LEAK": "웹사이트의 백업 파일이 밖에서 내려받아졌습니다",
    "VPC_REMOTE_ADMIN_EXPOSED": "서버 관리용 문이 인터넷에 열려 있어 밖에서 접속했습니다",
}

# 쉽게 보기 '어떤 문제': 규칙이 본 사실만, 겁주는 말 없이 짧게(뜻은 WHAT과 같다)
CALM = {
    "CT_INSTANCE_CRED_OUTSIDE": "서버가 쓰는 AWS 열쇠가 회사 밖에서 쓰였습니다",
    "GD_FINDING": "AWS 감시 서비스가 수상한 접속을 알려 왔습니다",
    "SSH_SUCCESS_AFTER_FAIL": "비밀번호를 여러 번 틀린 뒤 서버 로그인에 성공한 기록이 있습니다",
    "WEBLOG_AUTH_SUCCESS_AFTER_FAIL": "비밀번호를 여러 번 틀린 뒤 웹사이트 로그인에 성공한 기록이 있습니다",
    "WEBLOG_UPLOAD_EXEC": "웹서버에 몰래 올린 파일로 명령을 실행한 기록이 있습니다",
    "WEBLOG_WEBSHELL_ACCESS": "웹서버에 몰래 올린 파일로 명령을 실행한 기록이 있습니다",
    "FILE_WEBSHELL": "웹서버에 공격용 파일이 있습니다",
    "CT_IAM_PERSISTENCE": "AWS에 새 사용자나 열쇠가 만들어졌습니다",
    "WEBLOG_SQLI": "웹사이트 입력칸으로 데이터베이스를 건드리려는 요청이 있었습니다",
    "WEBLOG_IDOR_ENUM": "주소의 번호를 바꿔 가며 다른 사람 정보를 연 기록이 있습니다",
    "WEBLOG_LARGE_EXFIL": "공격 요청에 평소보다 큰 응답이 나갔습니다",
    "WEBLOG_BACKUP_LEAK": "웹사이트 백업 파일이 밖에서 내려받아졌습니다",
    "VPC_REMOTE_ADMIN_EXPOSED": "서버 관리용 문이 인터넷에 열려 있었습니다",
}

# 같은 화면에서 문제를 보여 줄 순서: 실제로 들어와 무언가를 한 일 → 열쇠·계정 → 시도·노출
PRIORITY = ["CT_INSTANCE_CRED_OUTSIDE", "CT_IAM_PERSISTENCE", "WEBLOG_UPLOAD_EXEC", "WEBLOG_WEBSHELL_ACCESS", "FILE_WEBSHELL",
            "SSH_SUCCESS_AFTER_FAIL", "WEBLOG_AUTH_SUCCESS_AFTER_FAIL", "WEBLOG_BACKUP_LEAK", "WEBLOG_IDOR_ENUM",
            "WEBLOG_LARGE_EXFIL", "WEBLOG_SQLI", "VPC_REMOTE_ADMIN_EXPOSED", "GD_FINDING"]

# 규칙 이름 앞부분 → 어디에서(쉽게 보기 '어디에서'). 모르는 앞부분은 넣지 않는다.
PLACE = {"WEBLOG": "웹사이트", "WAF": "웹사이트", "SSH": "서버", "HOST": "서버", "FILE": "서버",
         "CT": "AWS 계정", "GD": "AWS 계정", "VPC": "서버 접속 통로(네트워크)"}

# 공격 단계 → 비전공자용 한 줄(사실을 바꾸지 않는 일반 설명. 구체적인 주소·경로는 자세히 보기에)
STAGE_PLAIN = {
    "reconnaissance": "밖에서 우리 시스템을 훑어봤습니다",
    "discovery": "안에서 무엇이 있는지 둘러봤습니다",
    "initial-access": "밖에서 들어오려 했거나 들어왔습니다",
    "execution": "명령을 실행했습니다",
    "credential-access": "비밀번호나 열쇠를 얻으려 했습니다",
    "persistence": "다시 들어올 길(뒷문)을 만들었습니다",
    "privilege-escalation": "더 높은 권한을 얻었습니다",
    "defense-evasion": "흔적을 숨기려 했습니다",
    "collection": "자료를 모았습니다",
    "exfiltration": "자료를 밖으로 보냈을 수 있습니다",
    "impact": "서비스나 자료에 피해를 줬을 수 있습니다",
    "lateral-movement": "다른 서버로 옮겨 가려 했습니다",
}

# 피해 범위(쉽게 보기): 대상 이름 없이 종류만
DONE_KIND = {
    "웹셸로 명령 실행": "웹서버에서 명령이 실행됐습니다",
    "공격 요청에 큰 응답(데이터가 나갔을 수 있음)": "공격 요청에 큰 응답이 나갔습니다(자료가 나갔을 수 있음)",
    "남의 데이터 열람": "다른 사람 정보가 열렸습니다",
    "백업·소스 파일 내려받기": "백업·소스 파일이 내려받아졌습니다",
    "관리자 화면 접근": "관리자 화면에 들어왔습니다",
    "웹 로그인": "웹사이트에 로그인했습니다",
    "요청 성공": "공격 요청이 성공했습니다",
    "sudo로 관리자 권한 사용": "서버 관리자 권한을 썼습니다",
    "su로 관리자 권한 사용": "서버 관리자 권한을 썼습니다",
}

# AWS·서버에서 성공한 행동 → 쉬운 말
DONE = {
    "s3:ListBuckets": "저장소(S3) 목록을 봤습니다",
    "s3:GetObject": "저장소의 파일을 열거나 내려받았습니다",
    "s3:PutObject": "저장소에 파일을 올렸습니다",
    "s3:DeleteObject": "저장소의 파일을 지웠습니다",
    "iam:CreateUser": "AWS에 새 사용자를 만들었습니다",
    "iam:CreateAccessKey": "AWS 접속 열쇠를 새로 만들었습니다",
    "iam:AttachUserPolicy": "사용자에게 권한을 더 붙였습니다",
    "iam:PutUserPolicy": "사용자에게 권한을 더 붙였습니다",
    "iam:CreateLoginProfile": "AWS 콘솔 비밀번호를 새로 만들었습니다",
    "rds:ModifyDBInstance": "데이터베이스 설정(관리자 비밀번호 등)을 바꿨습니다",
    "ec2:RunInstances": "새 서버를 켰습니다",
    "서버 로그인": "서버에 로그인했습니다",
}

# 먼저 할 일 → 누가 무엇을 하는지 일상어로(명령은 자세히 보기에)
DO = {
    "IAM_ROLE_SESSION_REVOKE": "서버 열쇠 바꾸기: 지금까지 나간 서버 열쇠를 모두 못 쓰게 막습니다",
    "IAM_KEY_COMPROMISED": "샌 열쇠 끄기: 밖에서 쓰인 AWS 접속 열쇠를 끄고 새로 만듭니다",
    "WEB_FIX_ACCOUNT": "뚫린 계정 잠그기: '{target}' 계정을 잠그고 비밀번호를 바꿉니다",
    "SG_ADMIN_PORT_OPEN": "관리용 문 닫기: 서버 관리 접속을 회사 IP에서만 되게 합니다",
    "SG_DB_PORT_OPEN": "데이터베이스 문 닫기: 데이터베이스를 인터넷에서 못 열게 합니다",
    "NACL_BLOCK_ATTACKER": "공격한 주소 막기: 공격에 쓰인 IP가 다시 못 들어오게 합니다",
    "WAF_SQLI_COUNT": "웹 방화벽 켜기: 지금은 공격을 보고도 기록만 하는 상태라 막도록 바꿉니다",
    "WAF_SQLI_MISSING": "웹 방화벽에 데이터베이스 공격 막는 규칙 넣기",
    "WEB_NO_WAF": "웹 방화벽 달기",
    "IMDSV1_ENABLED": "서버 열쇠 보관함 잠그기: 웹 취약점으로 서버 열쇠를 꺼내 가지 못하게 합니다",
    "IAM_OVERBROAD": "서버 권한 줄이기: 서버가 필요한 일만 하도록 권한을 줄입니다",
    "TRAIL_UNPROTECTED": "기록 보호하기: 공격자가 AWS 활동 기록을 끄거나 지우지 못하게 합니다",
    "WEB_FIX_SQLI": "웹사이트 코드 고치기: 입력칸으로 데이터베이스를 건드리지 못하게 합니다",
    "WEB_FIX_INPUT": "웹사이트 입력 검사 고치기",
    "WEB_FIX_WEBSHELL": "웹서버에 올라온 공격 파일 지우고 업로드 막기",
    "WEB_FIX_PRIVESC": "서버에서 관리자 권한을 얻는 길 막기",
    "WEB_FIX_RATE_LIMIT": "로그인 여러 번 실패하면 잠시 막기",
    "WEB_FIX_LOG_RETENTION": "기록을 더 오래 남기기",
}

# 먼저 할 일 → 왜 해야 하나(쉽게 보기 한 줄)
DO_WHY = {
    "IAM_ROLE_SESSION_REVOKE": "훔쳐 간 열쇠가 살아 있는 동안 공격자가 우리 AWS를 계속 쓸 수 있습니다.",
    "IAM_KEY_COMPROMISED": "훔쳐 간 열쇠가 살아 있는 동안 공격자가 우리 AWS를 계속 쓸 수 있습니다.",
    "WEB_FIX_ACCOUNT": "공격자가 이 계정의 비밀번호를 알고 있어 언제든 다시 로그인할 수 있습니다.",
    "SG_ADMIN_PORT_OPEN": "지금은 인터넷의 누구나 서버 로그인을 시도할 수 있습니다.",
    "SG_DB_PORT_OPEN": "지금은 인터넷의 누구나 데이터베이스 접속을 시도할 수 있습니다.",
    "NACL_BLOCK_ATTACKER": "막지 않으면 같은 주소에서 다시 공격해 올 수 있습니다.",
    "WAF_SQLI_COUNT": "지금은 공격 요청이 걸러지지 않고 웹사이트에 그대로 닿습니다.",
    "WAF_SQLI_MISSING": "지금은 이런 공격 요청이 걸러지지 않고 웹사이트에 닿습니다.",
    "WEB_NO_WAF": "지금은 공격 요청을 걸러 주는 장치가 없습니다.",
    "IMDSV1_ENABLED": "웹사이트 약점 하나로 서버 열쇠까지 빼앗길 수 있습니다.",
    "IAM_OVERBROAD": "열쇠를 빼앗겨도 공격자가 할 수 있는 일이 줄어듭니다.",
    "TRAIL_UNPROTECTED": "기록이 지워지면 무슨 일이 있었는지 알 수 없게 됩니다.",
    "WEB_FIX_SQLI": "고치지 않으면 같은 방법으로 다시 데이터를 빼 갈 수 있습니다.",
    "WEB_FIX_INPUT": "고치지 않으면 같은 방법으로 다시 공격할 수 있습니다.",
    "WEB_FIX_WEBSHELL": "이 파일이 남아 있으면 공격자가 언제든 서버를 조종할 수 있습니다.",
    "WEB_FIX_PRIVESC": "관리자 권한을 얻으면 서버의 모든 것을 바꿀 수 있습니다.",
    "WEB_FIX_RATE_LIMIT": "비밀번호를 끝없이 넣어 보는 공격을 막을 수 있습니다.",
    "WEB_FIX_LOG_RETENTION": "다음에 사고가 났을 때 원인을 찾을 수 있습니다.",
}

STAGE = bf.STAGE_KO  # 단계 이름은 analyze.STAGE_KO 하나만 쓴다

# 쉽게 보기에서 누르면 뜻이 뜨는 말(briefing.GLOSSARY에 일상어 몇 개를 더한다)
TERMS = {
    **bf.GLOSSARY,
    "GuardDuty": "AWS가 계정을 지켜보다 수상한 활동을 알려 주는 서비스.",
    "S3": "AWS의 파일 저장소. 회사 파일·백업·고객 자료가 들어 있는 경우가 많다.",
    "AWS 열쇠": "AWS에 명령을 보낼 때 쓰는 접속 키. 새면 그 권한으로 무엇이든 할 수 있다.",
    "서버 열쇠": "서버가 AWS를 쓸 때 쓰는 임시 키(역할 키). 서버 밖에서 쓰였다면 도둑맞은 것이다.",
    "IP": "인터넷 주소. 공격자가 어디서 들어왔는지 알려 주지만 사람을 특정하지는 못한다.",
    "웹 방화벽": "웹사이트 앞에서 공격 요청을 걸러 내는 장치(AWS WAF).",
    "관리용 문": "서버를 원격으로 관리하는 접속 통로(SSH 22번·원격 데스크톱 3389번 포트).",
    "SSH": "서버에 원격으로 접속해 명령을 내리는 통로(보통 22번 포트).",
    "IAM": "AWS에서 누가 무엇을 할 수 있는지 정하는 권한·계정 관리 기능.",
    "서브넷": "하나의 네트워크를 나눈 구역. 서버가 어느 구역에 있는지 가른다.",
}


# 쉽게 보기 현황판: 이 일이 왜 문제인지 한 줄(규칙이 본 사실에서 바로 따라오는 말만)
WHY = {
    "CT_INSTANCE_CRED_OUTSIDE": "이 열쇠는 우리 서버만 써야 합니다. 밖에서 쓰였다면 누군가 훔쳐 간 것입니다.",
    "CT_IAM_PERSISTENCE": "공격자가 나중에 다시 들어오려고 자기 계정을 만들어 둔 것일 수 있습니다.",
    "WEBLOG_UPLOAD_EXEC": "공격자가 우리 웹서버를 마음대로 조종할 수 있는 상태입니다.",
    "WEBLOG_WEBSHELL_ACCESS": "공격자가 우리 웹서버를 마음대로 조종할 수 있는 상태입니다.",
    "FILE_WEBSHELL": "이 파일이 있으면 공격자가 웹서버를 마음대로 조종할 수 있습니다.",
    "SSH_SUCCESS_AFTER_FAIL": "비밀번호를 맞힐 때까지 넣어 본 것으로 보입니다. 그 계정은 뚫린 것으로 봐야 합니다.",
    "WEBLOG_AUTH_SUCCESS_AFTER_FAIL": "비밀번호를 맞힐 때까지 넣어 본 것으로 보입니다. 그 계정은 뚫린 것으로 봐야 합니다.",
    "WEBLOG_BACKUP_LEAK": "백업 파일에는 비밀번호나 고객 정보가 들어 있을 수 있습니다.",
    "WEBLOG_IDOR_ENUM": "다른 고객의 정보가 밖으로 나갔을 수 있습니다.",
    "WEBLOG_LARGE_EXFIL": "자료가 밖으로 나갔을 수 있어 확인이 필요합니다.",
    "WEBLOG_SQLI": "성공하면 고객 정보 같은 데이터가 새어 나갈 수 있습니다.",
    "VPC_REMOTE_ADMIN_EXPOSED": "누구나 서버 로그인을 시도할 수 있는 상태입니다.",
    "GD_FINDING": "AWS가 자동으로 보낸 경고입니다. 실제 공격인지 확인이 필요합니다.",
}

# 쉽게 보기 방화벽 수정안: (무엇이 문제인가, 무엇을 하면 되는가). {ip}는 수정안에 적힌 주소가 있을 때만 채운다.
FIX = {
    "SG_ADMIN_PORT_OPEN": ("서버 관리용 문이 인터넷 전체에 열려 있습니다", "회사에서만 들어올 수 있게 좁히기"),
    "SG_DB_PORT_OPEN": ("데이터베이스가 인터넷에서 바로 열립니다", "인터넷에서는 못 열게 닫기"),
    "NACL_BLOCK_ATTACKER": ("공격한 주소{ip}가 아직 막혀 있지 않습니다", "그 주소가 다시 못 들어오게 막기"),
    "WAF_SQLI_COUNT": ("웹 방화벽이 공격을 보고도 기록만 하고 통과시킵니다", "기록만 하지 말고 막도록 바꾸기"),
    "WAF_SQLI_MISSING": ("웹 방화벽에 데이터베이스 공격을 막는 규칙이 없습니다", "막는 규칙 넣기"),
    "K8S_POD_QUARANTINE": ("공격받은 것으로 보이는 컨테이너가 아직 다른 곳과 통신할 수 있습니다", "그 컨테이너의 통신을 끊어 격리하기"),
    "EKS_ENDPOINT_RESTRICT": ("쿠버네티스 관리 주소가 인터넷 전체에 열려 있습니다", "관리자만 들어올 수 있게 좁히기"),
    "WEB_NO_WAF": ("웹사이트 앞에 공격을 걸러 주는 장치(웹 방화벽)가 없습니다", "웹 방화벽 달기"),
}
_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

# 공격이 얼마나 깊이 들어왔나(쉽게 보기 3칸): 1 둘러봄·시도 → 2 안으로 들어옴 → 3 열쇠·뒷문·자료까지
DEPTH3 = {"reconnaissance": 1, "discovery": 1, "initial-access": 2, "execution": 2, "lateral-movement": 2, "defense-evasion": 2,
          "collection": 2, "credential-access": 3, "persistence": 3, "privilege-escalation": 3, "exfiltration": 3, "impact": 3}
DEPTH_KO = {0: "단계 기록 없음", 1: "밖에서 시도만 함", 2: "안으로 들어옴", 3: "깊이 들어옴(열쇠·뒷문·자료)"}


# 쉽게 보기 그림: 사건 종류 아이콘(_icons.py 이름), 공격이 닿은 곳 세 칸, 방화벽 수정안의 지금/고친 뒤
ICON = {
    "CT_INSTANCE_CRED_OUTSIDE": "key", "CT_IAM_PERSISTENCE": "key",
    "SSH_SUCCESS_AFTER_FAIL": "lock", "WEBLOG_AUTH_SUCCESS_AFTER_FAIL": "lock",
    "WEBLOG_UPLOAD_EXEC": "terminal", "WEBLOG_WEBSHELL_ACCESS": "terminal", "FILE_WEBSHELL": "terminal",
    "WEBLOG_SQLI": "db", "WEBLOG_IDOR_ENUM": "db", "WEBLOG_LARGE_EXFIL": "dl", "WEBLOG_BACKUP_LEAK": "dl",
    "VPC_REMOTE_ADMIN_EXPOSED": "plug", "GD_FINDING": "cloud",
}
SPOTS = [("웹사이트", "globe"), ("서버", "server"), ("AWS 계정", "cloud")]
_SPOT_OF = {"WEBLOG": "웹사이트", "WAF": "웹사이트", "SSH": "서버", "HOST": "서버", "FILE": "서버", "VPC": "서버",
            "CT": "AWS 계정", "GD": "AWS 계정"}
# (지금: 누가 → 어디 · 결과, 고친 뒤: 누가 → 어디 · 결과). 결과가 '들어옴'이면 열린 길, '막힘'이면 닫힌 길.
FIX_PIC = {
    "SG_ADMIN_PORT_OPEN": (("인터넷 누구나", "서버 관리용 문", "열림"), ("회사에서만", "서버 관리용 문", "열림")),
    "SG_DB_PORT_OPEN": (("인터넷 누구나", "데이터베이스", "열림"), ("우리 서버만", "데이터베이스", "열림")),
    "NACL_BLOCK_ATTACKER": (("공격한 주소", "우리 서버", "들어옴"), ("공격한 주소", "우리 서버", "막힘")),
    "WAF_SQLI_COUNT": (("공격 요청", "웹사이트", "통과"), ("공격 요청", "웹사이트", "막힘")),
    "WAF_SQLI_MISSING": (("공격 요청", "웹사이트", "통과"), ("공격 요청", "웹사이트", "막힘")),
    "WEB_NO_WAF": (("공격 요청", "웹사이트", "통과"), ("공격 요청", "웹사이트", "막힘")),
    "K8S_POD_QUARANTINE": (("공격받은 컨테이너", "다른 서버·인터넷", "통함"), ("공격받은 컨테이너", "다른 서버·인터넷", "막힘")),
    "EKS_ENDPOINT_RESTRICT": (("인터넷 누구나", "쿠버네티스 관리 주소", "열림"), ("관리자만", "쿠버네티스 관리 주소", "열림")),
}


def board_icon(i: dict) -> str:
    if i.get("blocked"):
        return "shield"
    return ICON.get(_top_rule(i.get("rules")) or "", "alert")


def spots(i: dict) -> set[str]:
    """이 사건의 탐지 규칙이 본 곳(웹사이트·서버·AWS 계정). 규칙 이름 앞부분으로만 고른다."""
    return {_SPOT_OF[str(r).split("_")[0]] for r in i.get("rules") or [] if str(r).split("_")[0] in _SPOT_OF}


def _top_rule(rules) -> str | None:
    mine = [r for r in rules or [] if r in CALM]
    return min(mine, key=lambda r: PRIORITY.index(r) if r in PRIORITY else len(PRIORITY)) if mine else None


def board_title(i: dict) -> tuple[str, str]:
    """현황판 사건 한 줄(쉽게 보기): (무슨 일, 왜 문제인가). 아는 규칙이 없으면 원래 제목에서 API·번호만 뺀다."""
    if i.get("blocked"):
        return "공격 시도가 있었지만 이미 막혔습니다", "웹 방화벽이 막아 안으로 들어오지 못했습니다. 따로 할 일은 없습니다."
    r = _top_rule(i.get("rules"))
    if r:
        return CALM[r], WHY.get(r, "")
    return soften(i.get("title") or "확인이 필요한 활동이 있습니다"), ""


def depth(stages) -> int:
    return max([DEPTH3.get(s, 0) for s in stages or []] + [0])


def fix(f: dict) -> tuple[str, str]:
    """방화벽 수정안 한 줄(쉽게 보기): (문제, 할 일). 모르는 수정안은 원문을 그대로 둔다."""
    t = FIX.get(f.get("id") or "")
    if not t:
        return str(f.get("change") or ""), ""
    m = _IP.search(str(f.get("change") or ""))
    return t[0].replace("{ip}", f" {m.group(0)}" if m else ""), t[1]


def headline(result: dict) -> str:
    """결론 한두 문장. 사건 번호·API 이름 없이."""
    rs = result.get("results") or []
    real = [r for r in rs if bf.verdict_of(r) == "attack" and not bf.blocked_single(r["incident"])]
    hl = bf.headline(result)
    if not real:
        s = hl["sentence"]
        return re.sub(r"\bINC-\d+\b의?\s*", "", s)
    top = bf.top_attack(rs)
    inc = top["incident"]
    f = bf.worst_finding(inc) or {}
    ips = inc.get("src_ips") or []
    what = WHAT.get(f.get("rule", ""), "")
    what = what.format(ip=f"({ips[0]})" if ips else "") if what else (f.get("title") or "공격으로 보이는 활동이 있었습니다")
    out = [what.rstrip(".") + "."]
    imp = bf.impact(inc)
    did = list(dict.fromkeys(DONE.get(d["what"], "") for d in imp["done"] if DONE.get(d["what"])))
    if did:
        out.append(_join(did))
    if imp["unknown"]:
        out.append("무엇을 가져갔는지는 기록에 이름이 남지 않아 확인이 필요합니다.")
    return " ".join(out)


def _join(items: list[str]) -> str:
    """['목록을 봤습니다', '파일을 내려받았습니다'] → '그 뒤 목록을 봤고, 파일을 내려받았습니다.'"""
    if len(items) == 1:
        return f"이 과정에서 {items[0]}."
    heads = [re.sub(r"(았|었|했|렸|웠|췄|봤|켰|웠|겼)습니다$", r"\1고", x) for x in items[:-1]]
    heads = [h if h.endswith("고") else re.sub(r"습니다$", "고", h) for h in heads]
    return "이 과정에서 " + ", ".join(heads) + ", " + items[-1] + "."


def live(index: list[dict]) -> list[dict]:
    """쉽게 보기에서 다룰 사건: 공격 판정이고 이미 막힌 한 번짜리가 아닌 것(없으면 확인 필요 사건)."""
    att = [i for i in index if bf.index_verdict(i) == "attack"]
    return att or [i for i in index if bf.index_verdict(i) in ("risky", "unclear", "suspicious")]


def _ordered(index: list[dict], top_id: str | None = None) -> list[dict]:
    """가장 심각한 순서(briefing.rank_key). top_id를 주면 그 사건(요약 문장의 사건)을 맨 앞에."""
    return sorted(live(index), key=lambda i: (i.get("id") != top_id, tuple(-v for v in bf.rank_key(i))))


def where(index: list[dict], top_id: str | None = None) -> list[str]:
    """어디에서: 사건 규칙 이름 앞부분으로 고른 장소(중복 없이, 처음 나온 순서)."""
    out: list[str] = []
    for i in _ordered(index, top_id):
        for rule in i.get("rules") or []:
            p = PLACE.get(str(rule).split("_")[0])
            if p and p not in out:
                out.append(p)
    return out


def problems(index: list[dict], limit: int = 3, top_id: str | None = None) -> list[str]:
    """어떤 문제: 가장 심각한 사건(요약·공격 흐름과 같은 사건)부터 규칙별 짧은 문장(같은 문장은 한 번)."""
    rules: list[str] = []
    for i in _ordered(index, top_id):
        mine = [r for r in i.get("rules") or [] if r in CALM and r not in rules]
        rules += sorted(mine, key=lambda r: PRIORITY.index(r) if r in PRIORITY else len(PRIORITY))  # 사건 안에서 더 깊이 들어온 일부터
    return list(dict.fromkeys(CALM[r] for r in rules))[:limit]


def stage_line(s: str) -> str:
    return STAGE_PLAIN.get(s, "")


def done_kind(d: dict) -> str:
    """피해 범위 한 줄(쉽게 보기): 대상 이름 없이 종류만."""
    w = d.get("what", "")
    if w in DONE_KIND:
        return DONE_KIND[w]
    if w == "서버 로그인":
        return "서버에 로그인했습니다"
    return DONE.get(w) or w


def done_line(d: dict) -> str:
    """피해 범위 한 줄: '저장소의 파일을 열거나 내려받았습니다 (1번)'."""
    p = DONE.get(d.get("what", ""))
    tgt = str(d.get("target") or "")
    if not p:
        return f"{d.get('what')} → {tgt}"
    if tgt and tgt not in ("로그에 이름 없음", "계정의 버킷 목록 전체"):
        return f"{p} ({tgt})"
    return p


def action(a: dict) -> str:
    t = DO.get(a.get("id", ""))
    if not t:
        return a.get("text", "")
    return t.replace("{target}", str(a.get("target") or "").split(" · ")[0])


def action_why(a: dict) -> str:
    return DO_WHY.get(a.get("id", ""), "")


def list_title(result: dict) -> str:
    """경보 목록 한 줄(쉽게 보기): 결론 첫 문장. 만들 수 없으면 빈 글자(목록은 원래 제목을 쓴다)."""
    try:
        s = headline(result)
    except (KeyError, TypeError, ValueError, AttributeError):
        return ""
    return re.split(r"(?<=[.다])\s", s.strip(), maxsplit=1)[0] if s else ""


def stage(s: str) -> str:
    return STAGE.get(s, bf.stage_ko(s))


def terms(html_text: str) -> str:
    """이미 escape한 문장 안의 낯선 말을 '누르면 뜻이 뜨는' 표시로 감싼다. 말마다 처음 한 번만, 태그 밖 글자만."""
    keys = sorted(TERMS, key=len, reverse=True)
    pat = re.compile("|".join(re.escape(escape(k)) for k in keys))
    used: set[str] = set()

    def sub(m: re.Match) -> str:
        k = m.group(0)
        if k in used:
            return k
        used.add(k)
        d = TERMS.get(k) or next(v for kk, v in TERMS.items() if escape(kk) == k)
        return f"<span class=term tabindex=0 data-def='{escape(d)}'>{k}</span>"
    parts = re.split(r"(<[^>]*>)", html_text)
    return "".join(x if x.startswith("<") else pat.sub(sub, x) for x in parts)


API_PAREN = re.compile(r"\s*\((?=[^()]*\b[a-z0-9-]+:[A-Z][A-Za-z]+)[^()]*\)")
SWAP = [(re.compile(r"(?<![\w-])i-[0-9a-f]{8,17}(?![0-9a-f])(에 붙은)?"), "서버"), (re.compile(r"IAM 사용자·키·권한"), "AWS 사용자·열쇠·권한"),
        (re.compile(r"\bIAM\b"), "AWS 계정 관리"), (re.compile(r"\bINC-\d+의?\s*"), "")]


def soften(text: str) -> str:
    """공격 흐름 문장에서 API 이름 괄호·서버 번호·사건 번호를 뺀다(뜻은 그대로, 원문은 자세히 보기에)."""
    out = API_PAREN.sub("", text)
    for pat, rep in SWAP:
        out = pat.sub(rep, out)
    return re.sub(r"\s{2,}", " ", out).strip()
