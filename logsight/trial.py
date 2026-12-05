"""공개 체험 서버(LOGSIGHT_TRIAL=1): 심사위원·처음 보는 사람이 가입부터 직접 눌러 보게 한다.

보기 전용 데모(LOGSIGHT_DEMO=1)와 달리 로그인·조직·경보 처리·구성원 관리·설정·로그 올려 분석까지 실제 코드가 돈다.
대신 아래를 막는다.
- AI: 서버 시작 때 ANTHROPIC_API_KEY를 지운다(누가 와도 우리 키로 비용이 나가지 않음). 분석은 규칙 기반만.
- 외부 발송: 알림 '시험 보내기'를 받지 않는다(이 서버가 남의 웹훅·메일로 스팸을 보내는 통로가 되지 않게).
- 업로드: 로그를 받지 않는다(남의 로그를 서버에 두지 않음). 분석은 버튼으로 서버에 내장된 샘플 로그만 돌린다.
- 남용: IP당 1시간 체험 계정 수, 전체 체험 조직 수에 상한. 넘치면 가장 오래된 체험 조직부터 지운다.
- 데이터: 계정 DB와 경보 폴더는 임시 폴더. 무료 서버가 쉬거나 다시 뜨면 모두 사라진다.

체험 시작 = 새 조직 하나 + 그 조직의 관리자 계정 하나. 조직은 경보 없이 '정상'으로 시작한다.
현황판의 '테스트 실행' 버튼(이 모드에만 있음)을 누를 때마다 다른 상황 하나(위험 5·주의 3, logsight/trial_scenarios.py)를
저장소 로그로 지금 실제로 분석해 넣고, 앞 테스트의 안 끝난 경보는 '해결함'으로 정리한다. 그래서 '정상 → 경보 도착 → 위험 → 처리 → 정상'을 처음부터 끝까지 볼 수 있다.
다른 체험자의 조직은 보이지 않는다(조직 분리 그대로).
"""
from __future__ import annotations

import os
import random
import secrets
import shutil
import threading
import time
from collections import deque
from pathlib import Path
from typing import Callable

from . import tenants
from .trial_scenarios import ORDER

ENV = "LOGSIGHT_TRIAL"
MAX_ORGS = 300
MAX_PRESSES = 40  # 체험 조직 하나에서 '테스트 실행'을 누를 수 있는 횟수(디스크 보호, 8가지를 다섯 바퀴)
PER_IP_HOUR = 10
EMAIL_DOMAIN = "trial.logfinder.invalid"  # 실제로 메일이 갈 수 없는 예약 도메인(RFC 2606)
BUTTON_NOTE = ("서버에 미리 넣어 둔 로그(CloudTrail·VPC Flow·ALB·SSH)와 합성 GuardDuty 경보를 실제 분석 엔진이 지금 돌립니다. "
               "체험 서버 전용 버튼입니다. 실제 서비스에는 없습니다(실제 경보는 AWS에서 옵니다).")
NO_UPLOAD = ("체험 서버는 로그를 받지 않습니다. 체험 조직 현황판의 '테스트 실행'을 누르면 "
             "서버에 들어 있는 로그로 실제 분석해 지금 상황을 보여 줍니다.")
BUTTON_TAG = ("누를 때마다 다른 상황(위험·주의)을 서버에 들어 있는 로그로 실제 분석합니다. 앞 테스트 경보는 해결함으로 정리돼 "
              "경보 기록에 남습니다 · 체험 서버 전용, 실제 서비스에는 없음")
NOTE = "체험 서버 · AI 꺼짐 · 외부 알림 발송 안 함 · 서버가 쉬면 데이터가 지워집니다"


class TrialError(Exception):
    pass


def enabled(env=os.environ) -> bool:
    return env.get(ENV) == "1"


class Trials:
    def __init__(self, ten: tenants.Tenants, accounts, alerts_root: str | Path, make_alert: Callable[[Path, str], None],
                 now: Callable[[], float] = time.time, max_orgs: int = MAX_ORGS, per_ip_hour: int = PER_IP_HOUR):
        self.ten, self.acc, self.root, self.make_alert = ten, accounts, Path(alerts_root), make_alert
        self.now, self.max_orgs, self.per_ip_hour = now, max_orgs, per_ip_hour
        self.acc.orgs = ten.orgs  # 조직을 실행 중에 더하므로 계정 쪽도 같은 목록을 본다
        self._made: deque[tuple[float, str]] = deque()  # (만든 시각, 조직 id) 오래된 순
        self._by_ip: dict[str, deque[float]] = {}
        self._order: dict[str, list[int]] = {}  # 체험 조직마다 무작위로 섞은 테스트 순서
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

    def _evict(self) -> None:
        while len(self._made) >= self.max_orgs:
            _, old = self._made.popleft()
            self.ten.orgs.pop(old, None)
            self._order.pop(old, None)
            shutil.rmtree(self.ten.alerts_dir(self.root, old), ignore_errors=True)

    def start(self, ip: str | None = None) -> tuple[str, str, str]:
        """체험 조직과 관리자 계정을 만든다. (이메일, 비밀번호, 조직 id)."""
        with self._lock:
            if not self._rate_ok(ip or "-"):
                raise TrialError("체험 계정을 너무 자주 만들었습니다. 1시간 뒤에 다시 해 주세요.")
            self._evict()
            tag = secrets.token_hex(4)
            org_id = f"t-{tag}"
            org = tenants.Org(org_id, f"체험 조직 {tag[:4].upper()}")
            self.ten.alerts_dir(self.root, org_id).mkdir(parents=True, exist_ok=True)
            self.ten.orgs[org_id] = org
            self._made.append((self.now(), org_id))
        email = f"trial-{tag}@{EMAIL_DOMAIN}"
        pw = secrets.token_urlsafe(15)  # 20자, 사양의 15자 이상
        u, _ = self.acc.create(email, "체험 사용자", pw, view="simple", must_change=False, actor="trial", ip=ip)
        self.acc.set_role(u.id, org_id, "admin")
        self.acc.audit("trial_start", "trial", email, org_id, ip=ip)
        return email, pw, org_id

    def _n(self, org_id: str) -> int:
        dest = self.ten.alerts_dir(self.root, org_id)
        return sum(1 for p in dest.iterdir() if p.is_dir()) if dest.is_dir() else 0

    def next_scenario(self, org_id: str) -> tuple[str, str, int] | None:
        """다음 '테스트 실행'이 들여올 상황 (키, 이름, 이번 바퀴에서 몇 번째). 상한에 닿았으면 None.
        한 바퀴(8가지)는 겹치지 않고, 다 돌면 새로 섞어 다시 돈다(바퀴가 바뀔 때 직전 것과 같은 게 바로 오지 않게)."""
        n = self._n(org_id)
        if n >= MAX_PRESSES:
            return None
        order = self._order.setdefault(org_id, [])
        while len(order) <= n:
            nxt = random.sample(range(len(ORDER)), len(ORDER))
            if order and nxt[0] == order[-1]:
                nxt.append(nxt.pop(0))
            order += nxt
        k = order[n]
        return (ORDER[k][0], ORDER[k][1], n % len(ORDER) + 1)

    def attack(self, org_id: str) -> str:
        """누를 때마다 다른 공격 경보 하나를 이 조직에 만든다(실제 분석 코드로 지금 분석). 들어온 공격 이름."""
        if org_id not in self.ten.orgs or not org_id.startswith("t-"):
            raise TrialError("체험 조직이 아닙니다.")
        nxt = self.next_scenario(org_id)
        if not nxt:
            raise TrialError(f"이 체험 조직에서는 테스트를 {MAX_PRESSES}번까지 할 수 있습니다. 새 체험 계정을 만들어 주세요.")
        dest = self.ten.alerts_dir(self.root, org_id)
        dest.mkdir(parents=True, exist_ok=True)
        self._close_previous(dest)
        self.make_alert(dest, nxt[0])
        return nxt[1]

    @staticmethod
    def _close_previous(dest: Path) -> None:
        """앞 테스트에서 안 끝낸 경보는 '해결함'으로 정리한다(경보 기록에는 남음). 그래야 현황판이 이번 상황만 보여 준다
        ('주의'만 들어온 테스트는 '주의'로 보임). 누가 정리했는지는 triage 기록에 '체험: 다음 테스트로 정리'로 남는다."""
        from . import dashboard
        for p in dest.iterdir():
            if p.is_dir() and dashboard.folder(dest, p.name):
                t = dashboard.load(p)["triage"]
                if t.get("verdict") not in dashboard.CLOSE:
                    dashboard.save_triage(p, "resolved", by="체험: 다음 테스트로 정리")
