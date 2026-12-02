"""
조직(테넌트) 분리: 한 서버를 여러 회사·단체가 함께 써도 경보·보고서·구성원이 섞이지 않게 한다.

설정 파일(orgs.json, 환경변수 LOGSIGHT_ORGS로 위치를 준다):

    {"orgs": [{"id": "hanbit-shop", "name": "한빛쇼핑몰", "aws_accounts": ["111122223333"],
               "notify": "config/notify.hanbit.json"}],
     "members": [{"id": "kim", "name": "김개발", "email": "dev@hanbit.example",
                  "key_sha256": "<접속 키의 SHA-256>", "roles": {"hanbit-shop": "admin"}}]}

- 경보 폴더는 조직마다 따로 둔다: <경보 루트>/<조직 id>/<경보 폴더>. 경보에 적힌 AWS 계정 번호로 조직을 찾고,
  어느 조직에도 없는 계정의 경보는 _unassigned/ 에 넣어 아무 조직에도 보이지 않게 한다.
- AWS 계정 하나는 조직 하나에만 둘 수 있다(설정을 읽을 때 겹치면 거부).
- 구성원은 조직마다 역할이 다르다: admin(설정·구성원 보기), triage(경보 끝내기·완료 표시), viewer(읽기만).
- 역할(무엇을 할 수 있나)과 따로 보기 수준(얼마나 깊이 보이나)을 둔다: view가 simple이면 결론·쉬운 질문 답·할 일만,
  expert면 명령·원본 로그 줄·사건 목록·규칙까지. 화면 위 스위치로 언제든 바꿀 수 있다(이 브라우저에 기억).
- 접속 키는 원문을 저장하지 않고 SHA-256만 둔다. 키 만들기: python -m logsight member-key
- 권한이 없는 조직 주소는 '없는 조직'과 똑같이 404로 답한다(다른 조직이 있는지조차 알려 주지 않음).

설정 파일이 없으면 예전처럼 조직 하나(default)로 동작한다: 경보 루트 바로 아래 폴더를 쓰고,
LOGSIGHT_TOKEN을 아는 사람(또는 토큰이 없으면 이 컴퓨터에서 연 사람)이 그 조직의 관리자다.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path

ORG_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,39}$")
ACCOUNT_RE = re.compile(r"^\d{12}$")
ROLES = {"admin": "관리자", "triage": "처리 가능", "viewer": "보기 전용"}
VIEWS = {"simple": "쉽게 보기", "expert": "자세히 보기"}
RANK = {"viewer": 0, "triage": 1, "admin": 2}
UNASSIGNED = "_unassigned"
DEFAULT_ID = "default"
SAMPLE_ID = "sample"  # 공개 합성 샘플 조직(앱이 따로 만든다)
RESERVED = {UNASSIGNED, SAMPLE_ID}


class ConfigError(ValueError):
    pass


@dataclass
class Org:
    id: str
    name: str
    aws_accounts: list[str] = field(default_factory=list)
    notify: str | None = None


@dataclass
class Member:
    id: str
    name: str
    email: str = ""
    key_sha256: str = ""
    roles: dict[str, str] = field(default_factory=dict)
    view: str = "simple"  # 처음 보이는 깊이: simple(쉽게, 보안을 잘 모르는 사람) · expert(자세히, 개발자)

    def role(self, org_id: str) -> str | None:
        return self.roles.get(org_id)


@dataclass
class Tenants:
    orgs: dict[str, Org]
    members: list[Member]
    legacy: bool = False  # 설정 파일 없이 조직 하나로 도는 중

    def org(self, org_id: str) -> Org | None:
        return self.orgs.get(org_id)

    def find_member(self, key: str | None) -> Member | None:
        """접속 키로 구성원을 찾는다. 모든 구성원과 같은 시간이 걸리게 비교한다."""
        if not key:
            return None
        h = sha256(key)
        found = None
        for m in self.members:
            if m.key_sha256 and hmac.compare_digest(m.key_sha256, h):
                found = m
        return found

    def orgs_of(self, m: Member) -> list[tuple[Org, str]]:
        return [(self.orgs[o], r) for o, r in m.roles.items() if o in self.orgs]

    def org_for_account(self, account: str | None) -> str | None:
        for o in self.orgs.values():
            if account and account in o.aws_accounts:
                return o.id
        return None

    def alerts_dir(self, root: str | Path, org_id: str) -> Path:
        """조직의 경보 폴더. 예전 방식(조직 하나)이면 루트 그대로."""
        if self.legacy and org_id == DEFAULT_ID:
            return Path(root)
        if not ORG_ID_RE.match(org_id) or org_id in RESERVED:
            raise ValueError(org_id)
        return Path(root) / org_id


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def new_key() -> tuple[str, str]:
    """구성원에게 줄 접속 키와, orgs.json에 넣을 그 SHA-256."""
    k = "lsk_" + secrets.token_urlsafe(24)
    return k, sha256(k)


def legacy(token: str | None, name: str = "내 조직") -> Tenants:
    org = Org(DEFAULT_ID, name)
    members = [Member("admin", "관리자", key_sha256=sha256(token) if token else "", roles={DEFAULT_ID: "admin"}, view="expert")]
    return Tenants({DEFAULT_ID: org}, members, legacy=True)


def load(path: str | Path) -> Tenants:
    """orgs.json을 읽고 검사한다. 형식이 틀리면 ConfigError(서버가 엉뚱하게 열리지 않게 시작을 멈춘다)."""
    try:
        d = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as e:
        raise ConfigError(f"조직 설정을 읽지 못했습니다: {path}: {e}") from e
    if not isinstance(d, dict):
        raise ConfigError("조직 설정은 JSON 객체여야 합니다.")
    orgs: dict[str, Org] = {}
    owner: dict[str, str] = {}
    for o in d.get("orgs") or []:
        oid = str(o.get("id", ""))
        if not ORG_ID_RE.match(oid) or oid in RESERVED:
            raise ConfigError(f"조직 id는 영문 소문자·숫자·-로 2~40자여야 합니다(예약어 제외): {oid!r}")
        if oid in orgs:
            raise ConfigError(f"조직 id가 겹칩니다: {oid}")
        accts = [str(a) for a in o.get("aws_accounts") or []]
        for a in accts:
            if not ACCOUNT_RE.match(a):
                raise ConfigError(f"AWS 계정 번호는 숫자 12자리입니다: {a!r} ({oid})")
            if a in owner:
                raise ConfigError(f"AWS 계정 {a}이(가) 두 조직({owner[a]}, {oid})에 있습니다. 한 조직에만 둘 수 있습니다.")
            owner[a] = oid
        orgs[oid] = Org(oid, str(o.get("name") or oid), accts, o.get("notify"))
    members: list[Member] = []
    seen_ids, seen_keys = set(), set()
    for m in d.get("members") or []:
        mid, key = str(m.get("id", "")), str(m.get("key_sha256", "")).lower()
        if not mid or mid in seen_ids:
            raise ConfigError(f"구성원 id가 비었거나 겹칩니다: {mid!r}")
        if not re.fullmatch(r"[0-9a-f]{64}", key):
            raise ConfigError(f"구성원 {mid}의 key_sha256은 SHA-256(16진수 64자)이어야 합니다. "
                              "python -m logsight member-key 로 만드세요.")
        if key in seen_keys:
            raise ConfigError(f"구성원 {mid}의 접속 키가 다른 구성원과 같습니다.")
        roles = {}
        for oid, r in (m.get("roles") or {}).items():
            if oid not in orgs:
                raise ConfigError(f"구성원 {mid}: 없는 조직 {oid}")
            if r not in ROLES:
                raise ConfigError(f"구성원 {mid}: 역할은 {', '.join(ROLES)} 중 하나입니다({r!r}).")
            roles[oid] = r
        seen_ids.add(mid)
        seen_keys.add(key)
        view = m.get("view", "simple")
        if view not in VIEWS:
            raise ConfigError(f"구성원 {mid}: view는 {', '.join(VIEWS)} 중 하나입니다({view!r}).")
        members.append(Member(mid, str(m.get("name") or mid), str(m.get("email") or ""), key, roles, view))
    if not orgs:
        raise ConfigError("조직이 하나도 없습니다.")
    return Tenants(orgs, members)


def can(role: str | None, need: str) -> bool:
    return role is not None and RANK.get(role, -1) >= RANK[need]
