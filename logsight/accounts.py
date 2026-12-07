"""
로그인 웹서비스용 계정·세션 저장소(사양서 FR-37~40, NFR-26·27).

대시보드를 '설치해서 혼자 보는 화면'에서 '회사·팀이 로그인해서 같이 쓰는 웹서비스'로 쓰기 위한 부분이다.
조직(어느 AWS 계정의 경보가 어느 조직으로 가나)은 지금처럼 orgs.json이 정하고, 사람(계정·비밀번호·조직별 역할·세션)은
여기 SQLite 파일 하나(LOGSIGHT_DB)에 둔다. LOGSIGHT_DB를 주지 않으면 이 모듈은 쓰이지 않고 예전 접속 키 방식 그대로다.

- 비밀번호는 원문을 두지 않고 scrypt(N=2^17·r=8·p=1, OWASP 최소값, 소금값 16바이트) 해시만 둔다. 예전 값(더 약한 N)으로
  저장된 해시는 다음 로그인 때 새 값으로 다시 만든다. 흔한 비밀번호(유출 목록 상위)와 이메일·제품 이름이 든 비밀번호는 받지 않는다.
- 관리자가 준 임시 비밀번호는 TEMP_SECONDS(72시간) 안에 첫 로그인해야 한다. 지나면 관리자가 다시 발급한다.
- 세션은 무작위 32바이트 값을 쿠키로 주고, 서버에는 그 SHA-256만 둔다(DB가 새도 세션을 훔쳐 쓸 수 없음).
  마지막 사용 뒤 IDLE_SECONDS, 로그인 뒤 MAX_SECONDS가 지나면 끝난다. 로그아웃하면 서버에서 지운다.
- 요청마다 계정 상태와 조직 역할을 DB에서 다시 읽는다. 그래서 관리자가 '계정 끄기'(퇴사 처리)를 누르면
  그 사람의 세션이 지워지고 다음 요청부터 바로 막힌다(설정 파일 수정·서버 재시작 필요 없음).
- 같은 이메일로 FAIL_LIMIT번 틀리면 LOCK_SECONDS 동안 로그인을 받지 않는다(맞는 비밀번호여도). 남이 일부러 잠그는 것을
  풀 수 있게, 관리자가 '임시 비밀번호'를 다시 발급하거나 계정을 다시 켜면 실패 기록도 지운다.
- 감사 기록은 지우는 코드가 없다(개인정보 안전성 확보조치 기준 제8조 접속기록 1년 이상 보관을 넘김). 보관 기간은 운영자가 DB 파일로 관리한다.
- 로그인·로그아웃·구성원 변경은 감사 기록(audit)에 남는다. 비밀번호·세션 값은 기록하지 않는다.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import tenants

IDLE_SECONDS = 12 * 3600
MAX_SECONDS = 7 * 24 * 3600
FAIL_LIMIT = 5
LOCK_SECONDS = 15 * 60
IP_FAIL_LIMIT = 30  # 한 IP에서 여러 이메일을 돌려 가며 맞혀 보는 것 막기
MIN_PASSWORD = 15  # NIST SP 800-63B-4: 비밀번호만으로 로그인하면 15자 이상(SHALL). 2단계 인증이 없어서 15자
TOUCH_EVERY = 60  # 마지막 사용 시각은 1분에 한 번만 고쳐 쓴다
TEMP_SECONDS = 72 * 3600  # 임시 비밀번호 유효 시간
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{1,63}$")
_SCRYPT = {"n": 2 ** 17, "r": 8, "p": 1, "dklen": 32}  # OWASP Password Storage Cheat Sheet 최소값(메모리 약 128MB, 0.2~0.4초)
_COMMON: set[str] | None = None
PRODUCT_WORDS = ("logsight", "logfinder")
_DUMMY = None  # 없는 이메일에도 같은 시간이 걸리게 비교할 해시

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  pw_hash TEXT NOT NULL,
  view TEXT NOT NULL DEFAULT 'simple',
  status TEXT NOT NULL DEFAULT 'active',      -- active · disabled
  must_change INTEGER NOT NULL DEFAULT 1,     -- 임시 비밀번호로 만든 계정은 첫 로그인 때 바꾼다
  created REAL NOT NULL,
  disabled_at REAL,
  last_login REAL,
  temp_until REAL                             -- 임시 비밀번호 만료 시각(없으면 만료 없음)
);
CREATE TABLE IF NOT EXISTS memberships (
  user_id INTEGER NOT NULL REFERENCES users(id),
  org_id TEXT NOT NULL,
  role TEXT NOT NULL,
  PRIMARY KEY (user_id, org_id)
);
CREATE TABLE IF NOT EXISTS orgs (                -- 화면 회원가입(LOGSIGHT_SIGNUP)으로 실행 중에 만든 조직. 재시작해도 남는다.
  id TEXT PRIMARY KEY,                           -- orgs.json로 정한 조직은 여기 두지 않는다(그쪽이 그대로 우선).
  name TEXT NOT NULL,
  created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  id_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  created REAL NOT NULL,
  last_seen REAL NOT NULL,
  ip TEXT
);
CREATE TABLE IF NOT EXISTS login_fails (
  email TEXT NOT NULL,
  ip TEXT,
  ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS login_fails_email ON login_fails(email, ts);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  actor TEXT,          -- 한 사람의 이메일(시스템이면 비어 있음)
  action TEXT NOT NULL,
  target TEXT,         -- 대상 계정 이메일
  org_id TEXT,
  detail TEXT,
  ip TEXT
);
"""

ACTIONS = {
    "login": "로그인", "login_fail": "로그인 실패", "login_locked": "잠긴 계정 로그인 시도", "logout": "로그아웃",
    "member_add": "구성원 추가", "role_change": "역할 변경", "member_remove": "조직에서 뺌",
    "account_disable": "계정 끔(퇴사 처리)", "account_enable": "계정 다시 켬", "password_reset": "임시 비밀번호 다시 발급",
    "password_change": "비밀번호 바꿈", "account_create": "계정 만듦",
    "notify_change": "알림 설정 바꿈", "notify_test": "알림 시험 보냄",
}


class AccountError(ValueError):
    """사람에게 그대로 보여 줄 수 있는 이유를 담는다."""


@dataclass
class User:
    id: int
    email: str
    name: str
    view: str
    status: str
    must_change: bool
    roles: dict[str, str] = field(default_factory=dict)
    last_login: float | None = None

    def member(self) -> tenants.Member:
        """대시보드 화면 코드가 쓰는 구성원 모양으로."""
        m = tenants.Member(str(self.id), self.name, self.email, "", dict(self.roles), self.view)
        m.uid = self.id  # type: ignore[attr-defined]
        m.must_change = self.must_change  # type: ignore[attr-defined]
        return m


def _maxmem(n: int, r: int) -> int:
    return 128 * n * r * 2 + 1024 * 1024


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, maxmem=_maxmem(_SCRYPT["n"], _SCRYPT["r"]), **_SCRYPT)
    return f"scrypt${_SCRYPT['n']}${_SCRYPT['r']}${_SCRYPT['p']}${salt.hex()}${dk.hex()}"


def check_password(pw: str, stored: str) -> bool:
    try:
        kind, n, r, p, salt, dk = stored.split("$")
        if kind != "scrypt":
            return False
        got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p), dklen=len(dk) // 2,
                             maxmem=_maxmem(int(n), int(r)))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got.hex(), dk)


def needs_rehash(stored: str) -> bool:
    try:
        _, n, r, p, _, _ = stored.split("$")
        return (int(n), int(r), int(p)) != (_SCRYPT["n"], _SCRYPT["r"], _SCRYPT["p"])
    except ValueError:
        return True


def common_passwords() -> set[str]:
    global _COMMON
    if _COMMON is None:
        f = Path(__file__).parent / "static" / "common_passwords.txt"
        _COMMON = {ln.strip() for ln in f.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("#")}
    return _COMMON


def password_problem(pw: str, email: str = "") -> str | None:
    """받지 않는 비밀번호면 그 이유(NIST SP 800-63B: 길이·유출 목록·문맥 단어만 보고, 문자 종류 섞기는 강제하지 않음)."""
    if len(pw) < MIN_PASSWORD:
        return f"비밀번호는 {MIN_PASSWORD}자 이상이어야 합니다."
    if len(pw) > 256:
        return "비밀번호가 너무 깁니다(256자 이하)."
    if email and pw.lower() == email.lower():
        return "비밀번호를 이메일과 같게 할 수 없습니다."
    if len(set(pw)) < 4:
        return "같은 글자만 반복한 비밀번호는 쓸 수 없습니다."
    low = pw.lower()
    if low in common_passwords():
        return "유출 목록에 자주 나오는 비밀번호입니다. 다른 비밀번호를 쓰세요."
    local = email.split("@")[0].lower() if email else ""
    if any(w in low for w in PRODUCT_WORDS) or (len(local) >= 4 and local in low):
        return "이메일 아이디나 제품 이름(LogFinder)이 든 비밀번호는 쓸 수 없습니다."
    return None


def temp_password() -> str:
    """관리자가 한 번 전해 줄 임시 비밀번호(첫 로그인 때 바꾸게 한다)."""
    return "tmp-" + secrets.token_urlsafe(12)


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def norm_email(email: str) -> str:
    return (email or "").strip().lower()


class Accounts:
    def __init__(self, path: str | Path, orgs: dict[str, tenants.Org] | None = None, now=time.time):
        self.path = str(path)
        self.orgs = orgs or {}
        self.now = now
        self._lock = threading.Lock()
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        if self.path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(users)")}
        if "temp_until" not in cols:  # 12/3 첫 판으로 만든 DB
            self.db.execute("ALTER TABLE users ADD COLUMN temp_until REAL")
        self._load_orgs()

    def _load_orgs(self) -> None:
        """회원가입으로 만든 조직(orgs 표)을 메모리 조직 목록에 넣는다. 재시작 뒤에도 그 조직으로 로그인되게.
        orgs.json로 이미 정한 조직은 건드리지 않는다(그쪽이 그대로 우선)."""
        for r in self._q("SELECT id, name FROM orgs"):
            self.orgs.setdefault(r["id"], tenants.Org(r["id"], r["name"]))

    def add_org(self, org_id: str, name: str) -> tenants.Org:
        """회원가입용 새 조직을 DB와 메모리 둘 다에 더한다(계정마다 다른 회사)."""
        self._x("INSERT INTO orgs(id, name, created) VALUES (?,?,?)", (org_id, name, self.now()))
        org = tenants.Org(org_id, name)
        self.orgs[org_id] = org
        return org

    def close(self) -> None:
        with self._lock:
            self.db.close()

    # ------------------------------------------------------------- 내부
    def _q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self.db.execute(sql, args).fetchall()

    def _x(self, sql: str, args: tuple = ()) -> int:
        """쓰기. INSERT면 새 행 id, 아니면 바뀐 행 수."""
        with self._lock:
            cur = self.db.execute(sql, args)
            return cur.lastrowid if sql.lstrip().upper().startswith("INSERT") else cur.rowcount

    def _user(self, row: sqlite3.Row | None) -> User | None:
        if not row:
            return None
        roles = {r["org_id"]: r["role"] for r in self._q("SELECT org_id, role FROM memberships WHERE user_id=?", (row["id"],))
                 if not self.orgs or r["org_id"] in self.orgs}
        return User(row["id"], row["email"], row["name"], row["view"], row["status"], bool(row["must_change"]), roles,
                    row["last_login"])

    def audit(self, action: str, actor: str | None = None, target: str | None = None, org_id: str | None = None,
              detail: str = "", ip: str | None = None) -> None:
        self._x("INSERT INTO audit(ts, actor, action, target, org_id, detail, ip) VALUES (?,?,?,?,?,?,?)",
                (self.now(), actor, action, target, org_id, detail[:300], ip))

    # ------------------------------------------------------------- 계정
    def get(self, uid: int) -> User | None:
        return self._user((self._q("SELECT * FROM users WHERE id=?", (uid,)) or [None])[0])

    def by_email(self, email: str) -> User | None:
        return self._user((self._q("SELECT * FROM users WHERE email=?", (norm_email(email),)) or [None])[0])

    def users(self) -> list[User]:
        return [u for u in (self._user(r) for r in self._q("SELECT * FROM users ORDER BY id")) if u]

    def members_of(self, org_id: str) -> list[User]:
        rows = self._q("SELECT u.* FROM users u JOIN memberships m ON m.user_id=u.id WHERE m.org_id=? ORDER BY u.name", (org_id,))
        return [u for u in (self._user(r) for r in rows) if u]

    def create(self, email: str, name: str, password: str | None = None, view: str = "simple",
               must_change: bool | None = None, actor: str | None = None, ip: str | None = None) -> tuple[User, str | None]:
        """계정을 만든다. password가 없으면 임시 비밀번호를 만들어 돌려준다(한 번만 보여 주고 저장하지 않음)."""
        email, name = norm_email(email), (name or "").strip()
        if not EMAIL_RE.match(email):
            raise AccountError("이메일 형식이 아닙니다.")
        if not name or len(name) > 60:
            raise AccountError("이름은 1~60자로 넣으세요.")
        if view not in tenants.VIEWS:
            raise AccountError("처음 보기는 simple 또는 expert입니다.")
        if self.by_email(email):
            raise AccountError("이미 있는 이메일입니다.")
        temp = None
        if password is None:
            temp = password = temp_password()
        elif (why := password_problem(password, email)):
            raise AccountError(why)
        mc = (temp is not None) if must_change is None else must_change
        uid = self._x("INSERT INTO users(email, name, pw_hash, view, must_change, created, temp_until) VALUES (?,?,?,?,?,?,?)",
                      (email, name, hash_password(password), view, int(mc), self.now(),
                       self.now() + TEMP_SECONDS if temp else None))
        self.audit("account_create", actor, email, ip=ip)
        return self.get(uid), temp  # type: ignore[return-value]

    def set_role(self, uid: int, org_id: str, role: str | None) -> None:
        """조직 역할을 주거나 바꾸거나(role) 뺀다(None). 바뀌면 그 사람의 세션은 그대로 두되 요청마다 다시 읽힌다."""
        if role is None:
            self._x("DELETE FROM memberships WHERE user_id=? AND org_id=?", (uid, org_id))
            return
        if role not in tenants.ROLES:
            raise AccountError("역할은 관리자·처리 가능·보기 전용 중 하나입니다.")
        if self.orgs and org_id not in self.orgs:
            raise AccountError("없는 조직입니다.")
        self._x("INSERT INTO memberships(user_id, org_id, role) VALUES (?,?,?) "
                "ON CONFLICT(user_id, org_id) DO UPDATE SET role=excluded.role", (uid, org_id, role))

    def admins(self, org_id: str) -> list[User]:
        return [u for u in self.members_of(org_id) if u.roles.get(org_id) == "admin" and u.status == "active"]

    def set_status(self, uid: int, active: bool) -> None:
        self._x("UPDATE users SET status=?, disabled_at=? WHERE id=?",
                ("active" if active else "disabled", None if active else self.now(), uid))
        if not active:
            self.end_sessions(uid)

    def set_password(self, uid: int, pw: str, must_change: bool = False) -> None:
        u = self.get(uid)
        if not u:
            raise AccountError("없는 계정입니다.")
        if not must_change and (why := password_problem(pw, u.email)):
            raise AccountError(why)
        self._x("UPDATE users SET pw_hash=?, must_change=?, temp_until=? WHERE id=?",
                (hash_password(pw), int(must_change), self.now() + TEMP_SECONDS if must_change else None, uid))
        self.end_sessions(uid)

    def clear_fails(self, email: str) -> None:
        """로그인 잠금 풀기(남이 일부러 잠근 관리자 계정을 되살릴 때)."""
        self._x("DELETE FROM login_fails WHERE email=?", (norm_email(email),))

    # ------------------------------------------------------------- 로그인·세션
    def locked(self, email: str, ip: str | None = None) -> bool:
        since = self.now() - LOCK_SECONDS
        n = self._q("SELECT COUNT(*) c FROM login_fails WHERE email=? AND ts>?", (norm_email(email), since))[0]["c"]
        if n >= FAIL_LIMIT:
            return True
        if ip:
            k = self._q("SELECT COUNT(*) c FROM login_fails WHERE ip=? AND ts>?", (ip, since))[0]["c"]
            return k >= IP_FAIL_LIMIT
        return False

    def login(self, email: str, password: str, ip: str | None = None) -> tuple[User | None, str | None, str]:
        """(사용자, 세션 값, 실패 이유). 실패 이유는 화면에 그대로 쓴다. 없는 이메일과 틀린 비밀번호는 같은 문장."""
        global _DUMMY
        email = norm_email(email)
        if self.locked(email, ip):
            self.audit("login_locked", email, email, ip=ip)
            return None, None, f"로그인 실패가 많아 {LOCK_SECONDS // 60}분 동안 잠겼습니다. 잠시 뒤 다시 하세요."
        row = (self._q("SELECT * FROM users WHERE email=?", (email,)) or [None])[0]
        if _DUMMY is None:
            _DUMMY = hash_password(secrets.token_hex(8))
        ok = check_password(password, row["pw_hash"] if row else _DUMMY)
        if not row or not ok:
            self._x("INSERT INTO login_fails(email, ip, ts) VALUES (?,?,?)", (email, ip, self.now()))
            self.audit("login_fail", email if row else None, email if row else None, ip=ip,
                       detail="" if row else "없는 이메일")
            return None, None, "이메일 또는 비밀번호가 맞지 않습니다."
        if row["status"] != "active":
            self.audit("login_fail", email, email, ip=ip, detail="꺼진 계정")
            return None, None, "사용이 중지된 계정입니다. 조직 관리자에게 문의하세요."
        if row["must_change"] and row["temp_until"] and self.now() > row["temp_until"]:
            self.audit("login_fail", email, email, ip=ip, detail="임시 비밀번호 만료")
            return None, None, (f"임시 비밀번호가 만료되었습니다({TEMP_SECONDS // 3600}시간). "
                                "조직 관리자에게 다시 발급해 달라고 하세요.")
        if needs_rehash(row["pw_hash"]):  # 예전 설정으로 만든 해시는 맞는 비밀번호를 받은 지금 새 설정으로
            self._x("UPDATE users SET pw_hash=? WHERE id=?", (hash_password(password), row["id"]))
        self._x("DELETE FROM login_fails WHERE email=?", (email,))
        token = secrets.token_urlsafe(32)
        now = self.now()
        self._x("INSERT INTO sessions(id_hash, user_id, created, last_seen, ip) VALUES (?,?,?,?,?)",
                (_sha(token), row["id"], now, now, ip))
        self._x("UPDATE users SET last_login=? WHERE id=?", (now, row["id"]))
        self.audit("login", email, email, ip=ip)
        return self.get(row["id"]), token, ""

    def session_user(self, token: str | None) -> User | None:
        """세션 값으로 지금 사용자. 만료·꺼진 계정·없는 세션이면 None(만료된 세션은 지운다)."""
        if not token or len(token) > 200:
            return None
        h = _sha(token)
        rows = self._q("SELECT * FROM sessions WHERE id_hash=?", (h,))
        if not rows:
            return None
        s, now = rows[0], self.now()
        if now - s["last_seen"] > IDLE_SECONDS or now - s["created"] > MAX_SECONDS:
            self._x("DELETE FROM sessions WHERE id_hash=?", (h,))
            return None
        u = self.get(s["user_id"])
        if not u or u.status != "active":
            self._x("DELETE FROM sessions WHERE id_hash=?", (h,))
            return None
        if now - s["last_seen"] > TOUCH_EVERY:
            self._x("UPDATE sessions SET last_seen=? WHERE id_hash=?", (now, h))
        return u

    def csrf(self, token: str) -> str:
        """세션마다 다른 폼 확인값(세션 값을 모르면 만들 수 없음)."""
        return hmac.new(_sha(token).encode(), b"logsight-csrf", hashlib.sha256).hexdigest()[:32]

    def logout(self, token: str | None, ip: str | None = None) -> None:
        if not token:
            return
        u = self.session_user(token)
        self._x("DELETE FROM sessions WHERE id_hash=?", (_sha(token),))
        if u:
            self.audit("logout", u.email, u.email, ip=ip)

    def end_sessions(self, uid: int) -> int:
        return self._x("DELETE FROM sessions WHERE user_id=?", (uid,))

    def n_sessions(self, uid: int) -> int:
        return self._q("SELECT COUNT(*) c FROM sessions WHERE user_id=?", (uid,))[0]["c"]

    # ------------------------------------------------------------- 감사 기록
    def audit_for_org(self, org_id: str, limit: int = 200) -> list[dict]:
        """이 조직에서 일어난 일 + 이 조직 구성원의 로그인 기록. 다른 조직의 일은 넣지 않는다."""
        emails = [u.email for u in self.members_of(org_id)]
        marks = ",".join("?" * len(emails)) or "''"
        rows = self._q(f"SELECT * FROM audit WHERE org_id=? OR (org_id IS NULL AND action IN "
                       f"('login','login_fail','login_locked','logout','password_change') AND target IN ({marks})) "
                       "ORDER BY id DESC LIMIT ?", (org_id, *emails, limit))
        return [dict(r) for r in rows]

    # ------------------------------------------------------------- 조직 관리자가 하는 일
    def can_disable(self, actor: User, target: User) -> bool:
        """계정 끄기는 회사 전체에서 막는 일이라, 대상이 속한 모든 조직의 관리자만 할 수 있다."""
        return bool(target.roles) and all(actor.roles.get(o) == "admin" for o in target.roles)

    def _guard_last_admin(self, org_id: str, target: User) -> None:
        if target.roles.get(org_id) == "admin" and [u.id for u in self.admins(org_id)] == [target.id]:
            raise AccountError("조직의 마지막 관리자입니다. 다른 사람을 먼저 관리자로 만드세요.")

    def admin_add(self, actor: User, org_id: str, email: str, name: str, role: str, view: str = "simple",
                  ip: str | None = None) -> tuple[User, str | None]:
        """조직에 사람을 넣는다. 처음 보는 이메일이면 계정을 만들고 임시 비밀번호를 돌려준다."""
        if role not in tenants.ROLES:
            raise AccountError("역할은 관리자·처리 가능·보기 전용 중 하나입니다.")
        u = self.by_email(email)
        temp = None
        if u is None:
            u, temp = self.create(email, name, view=view, actor=actor.email, ip=ip)
        elif org_id in u.roles:
            raise AccountError("이미 이 조직의 구성원입니다. 역할을 바꾸려면 목록에서 바꾸세요.")
        elif u.status != "active":
            raise AccountError("꺼진 계정입니다. 먼저 계정을 다시 켜야 합니다.")
        self.set_role(u.id, org_id, role)
        self.audit("member_add", actor.email, u.email, org_id, f"역할 {tenants.ROLES[role]}", ip)
        return self.get(u.id), temp  # type: ignore[return-value]

    def admin_role(self, actor: User, org_id: str, uid: int, role: str, ip: str | None = None) -> None:
        t = self.get(uid)
        if not t or org_id not in t.roles:
            raise AccountError("이 조직의 구성원이 아닙니다.")
        if t.id == actor.id:
            raise AccountError("내 역할은 내가 바꿀 수 없습니다. 다른 관리자에게 부탁하세요.")
        if role != "admin":
            self._guard_last_admin(org_id, t)
        old = t.roles[org_id]
        self.set_role(uid, org_id, role)
        self.audit("role_change", actor.email, t.email, org_id,
                   f"{tenants.ROLES.get(old, old)} → {tenants.ROLES[role]}", ip)

    def admin_remove(self, actor: User, org_id: str, uid: int, ip: str | None = None) -> None:
        t = self.get(uid)
        if not t or org_id not in t.roles:
            raise AccountError("이 조직의 구성원이 아닙니다.")
        if t.id == actor.id:
            raise AccountError("나를 조직에서 뺄 수 없습니다.")
        self._guard_last_admin(org_id, t)
        self.set_role(uid, org_id, None)
        self.audit("member_remove", actor.email, t.email, org_id, ip=ip)

    def admin_disable(self, actor: User, org_id: str, uid: int, ip: str | None = None) -> int:
        """퇴사 처리: 계정을 끄고 모든 세션을 지운다. 끊은 세션 수를 돌려준다."""
        t = self.get(uid)
        if not t or org_id not in t.roles:
            raise AccountError("이 조직의 구성원이 아닙니다.")
        if t.id == actor.id:
            raise AccountError("내 계정은 내가 끌 수 없습니다.")
        if not self.can_disable(actor, t):
            raise AccountError("이 사람은 내가 관리하지 않는 다른 조직에도 속해 있습니다. 이 조직에서 빼기만 할 수 있습니다.")
        for o in t.roles:
            self._guard_last_admin(o, t)
        n = self.end_sessions(t.id)
        self.set_status(t.id, False)
        self.audit("account_disable", actor.email, t.email, org_id, f"세션 {n}개 끊음", ip)
        return n

    def admin_enable(self, actor: User, org_id: str, uid: int, ip: str | None = None) -> None:
        t = self.get(uid)
        if not t or org_id not in t.roles:
            raise AccountError("이 조직의 구성원이 아닙니다.")
        if not self.can_disable(actor, t):
            raise AccountError("이 사람이 속한 다른 조직의 관리자만 다시 켤 수 있습니다.")
        self.set_status(t.id, True)
        self.clear_fails(t.email)
        self.audit("account_enable", actor.email, t.email, org_id, ip=ip)

    def admin_reset(self, actor: User, org_id: str, uid: int, ip: str | None = None) -> str:
        t = self.get(uid)
        if not t or org_id not in t.roles:
            raise AccountError("이 조직의 구성원이 아닙니다.")
        if t.id == actor.id:
            raise AccountError("내 비밀번호는 '비밀번호 바꾸기'에서 바꾸세요.")
        if not self.can_disable(actor, t):
            raise AccountError("이 사람이 속한 다른 조직의 관리자만 비밀번호를 다시 발급할 수 있습니다.")
        temp = temp_password()
        self.set_password(t.id, temp, must_change=True)
        self.clear_fails(t.email)
        self.audit("password_reset", actor.email, t.email, org_id, "세션 모두 끊음·로그인 잠금 풂", ip)
        return temp

    def change_password(self, u: User, old: str, new: str, ip: str | None = None) -> str:
        """본인이 비밀번호를 바꾼다. 다른 기기의 세션은 모두 끊고 새 세션 값을 돌려준다."""
        row = self._q("SELECT pw_hash FROM users WHERE id=?", (u.id,))[0]
        if not check_password(old, row["pw_hash"]):
            raise AccountError("지금 비밀번호가 맞지 않습니다.")
        if old == new:
            raise AccountError("새 비밀번호가 지금 비밀번호와 같습니다.")
        self.set_password(u.id, new)
        self.audit("password_change", u.email, u.email, ip=ip)
        token = secrets.token_urlsafe(32)
        now = self.now()
        self._x("INSERT INTO sessions(id_hash, user_id, created, last_seen, ip) VALUES (?,?,?,?,?)",
                (_sha(token), u.id, now, now, ip))
        return token
