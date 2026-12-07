"""화면 회원가입(LOGSIGHT_SIGNUP=1): 처음 오는 사람이 이메일·비밀번호로 계정을 만들고, 그 뒤에도 계속 로그인한다.

체험 서버(trial.py)와 다른 점:
- 계정과 조직이 서버 DB(LOGSIGHT_DB)에 그대로 남는다. 서버를 다시 띄워도 같은 이메일·비밀번호로 로그인된다.
- 비밀번호는 가입하는 사람이 직접 정한다(임시 비밀번호가 아니다). 사양의 규칙(15자 이상·유출 목록 거름)을 그대로 쓴다.
- 가입할 때마다 그 사람만의 회사(조직) 하나가 새로 만들어지고, 가입자는 그 회사의 관리자가 된다. 회사 id가 계정마다
  달라서(s-xxxxxxxx) 다른 가입자의 경보·구성원·설정은 서로 보이지 않는다(조직 분리 그대로).

남용을 막으려고 한 IP에서 일정 시간 안에 만들 수 있는 계정 수에 상한을 둔다. 이 모드는 LOGSIGHT_DB가 있어야 켜진다
(계정을 저장할 곳이 있어야 하므로). LOGSIGHT_DEMO·LOGSIGHT_TRIAL과 같이 켜지 않는다.
"""
from __future__ import annotations

import os
import secrets
import threading
import time
from collections import deque
from typing import Callable

ENV = "LOGSIGHT_SIGNUP"
PER_IP_HOUR = 5  # 한 IP에서 1시간에 만들 수 있는 계정 수(장난 가입 막기)
NOTE = "회원가입 · 계정과 회사는 서버에 저장되어 다음에도 같은 이메일·비밀번호로 로그인됩니다"


class SignupError(Exception):
    pass


def enabled(env=os.environ) -> bool:
    return env.get(ENV) == "1"


class Signups:
    def __init__(self, accounts, now: Callable[[], float] = time.time, per_ip_hour: int = PER_IP_HOUR):
        self.acc = accounts
        self.now = now
        self.per_ip_hour = per_ip_hour
        self._by_ip: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _rate_ok(self, ip: str) -> bool:
        q = self._by_ip.setdefault(ip, deque())
        cut = self.now() - 3600
        while q and q[0] < cut:
            q.popleft()
        if len(q) >= self.per_ip_hour:
            return False
        q.append(self.now())
        return True

    def register(self, name: str, email: str, password: str, view: str = "simple",
                 ip: str | None = None) -> tuple[str, str]:
        """새 계정과 그 사람만의 회사를 만든다. (이메일, 조직 id). 이미 있는 이메일·약한 비밀번호 등은 SignupError."""
        from .accounts import AccountError

        with self._lock:
            if not self._rate_ok(ip or "-"):
                raise SignupError("가입을 너무 자주 시도했습니다. 1시간 뒤에 다시 해 주세요.")
            try:
                user, _ = self.acc.create(email, name, password, view=view, must_change=False,
                                          actor="signup", ip=ip)
            except AccountError as ex:
                raise SignupError(str(ex)) from ex
            org_id = f"s-{secrets.token_hex(4)}"
            while org_id in self.acc.orgs:  # 거의 없지만 혹시 겹치면 다시
                org_id = f"s-{secrets.token_hex(4)}"
            label = (name.strip() or "내") + ("" if name.strip().endswith(("회사", "팀")) else "님의 회사")
            self.acc.add_org(org_id, label)
            self.acc.set_role(user.id, org_id, "admin")
            self.acc.audit("signup", "signup", email, org_id, ip=ip)
        return email, org_id
