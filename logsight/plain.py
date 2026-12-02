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

STAGE = {"initial-access": "들어옴", "credential-access": "열쇠·비밀번호를 얻음", "persistence": "다시 들어올 길을 만듦",
         "discovery": "둘러봄", "execution": "명령을 실행함", "privilege-escalation": "권한을 높임",
         "defense-evasion": "흔적을 숨김", "collection": "데이터를 모음", "exfiltration": "데이터를 가져감", "impact": "피해를 줌",
         "lateral-movement": "다른 서버로 옮겨 감", "reconnaissance": "살펴봄"}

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
}


def headline(result: dict) -> str:
    """결론 한두 문장. 사건 번호·API 이름 없이."""
    rs = result.get("results") or []
    real = [r for r in rs if bf.verdict_of(r) == "attack" and not bf.blocked_single(r["incident"])]
    hl = bf.headline(result)
    if not real:
        s = hl["sentence"]
        return re.sub(r"\bINC-\d+\b의?\s*", "", s)
    top = max(real, key=lambda r: bf._finding_weight(bf.worst_finding(r["incident"]) or {},
                                                   {e["ref"]: e for e in r["incident"]["events"]}))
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
