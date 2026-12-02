"""CrowdSec 시나리오(공개 hub)의 '새는 양동이(leaky bucket)' 판정을 흉내 내는 외부 판정기. LogFinder 규칙과 무관하다.
웹: http-probing, http-sensitive-files, http-bad-user-agent, http-path-traversal-probing, http-sqli-probing,
    http-xss-probing, http-backdoors-attempts, http-admin-interface-probing, http-cve-probing, http-wordpress-scan
    (값·목록은 hub 시나리오 YAML과 sec-lists/web 목록 그대로).
SSH: ssh-bf·ssh-bf_user-enum(10초·5), ssh-slow-bf·ssh-slow-bf_user-enum(60초·10).
     실패 인증 줄의 분류는 crowdsecurity/sshd-logs 파서의 ssh_failed-auth 종류를 정규식으로 옮긴 것.
양동이: 이벤트마다 1을 붓고 leakspeed마다 1이 샌다. 용량(capacity)을 넘치면 그때 양동이에 든 이벤트를 '공격'으로 표시한다.
distinct가 있으면 이미 든 값은 붓지 않는다. 넘친 뒤 blackhole 동안은 같은 묶음을 다시 보지 않는다(그동안 온 맞는 이벤트도 표시)."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import timedelta
from pathlib import Path
from urllib.parse import unquote_plus

STATIC = re.compile(r"(?i)\.(?:css|js|png|jpe?g|gif|ico|svg|woff2?|ttf|eot|map|webp|bmp|mp4|webm|txt)$")


class Bucket:
    def __init__(self, name, capacity, leak_s, blackhole_s, key, distinct=None, test=None):
        self.name, self.cap, self.leak = name, capacity, timedelta(seconds=leak_s)
        self.bh, self.key, self.distinct, self.test = timedelta(seconds=blackhole_s), key, distinct, test

    def run(self, events):
        """events: (ts, idx, rec) 시간순. 돌려줌: 공격으로 표시된 idx 집합."""
        hit = set()
        state = {}
        for ts, idx, rec in events:
            if not self.test(rec):
                continue
            k = self.key(rec)
            st = state.get(k)
            if st and st.get("bh_until") and ts <= st["bh_until"]:
                hit.add(idx)
                continue
            if not st or st.get("bh_until"):
                st = state[k] = {"level": 0.0, "last": ts, "items": [], "seen": set()}
            st["level"] = max(0.0, st["level"] - (ts - st["last"]) / self.leak)
            st["last"] = ts
            # 샌 만큼 오래된 이벤트도 양동이에서 뺀다
            while len(st["items"]) > int(st["level"] + 0.999):
                old = st["items"].pop(0)
                st["seen"].discard(old[1])
            if self.distinct:
                v = self.distinct(rec)
                if v in st["seen"]:
                    continue
                st["seen"].add(v)
            st["level"] += 1
            st["items"].append((idx, self.distinct(rec) if self.distinct else None))
            if st["level"] > self.cap:
                hit.update(i for i, _ in st["items"])
                st["bh_until"] = ts + self.bh
        return hit


def _lines(p):
    return [x.strip() for x in Path(p).read_text(errors="ignore").splitlines() if x.strip() and not x.startswith("#")]


def http_buckets(seclists: str):
    w = Path(seclists) / "web"
    sens, trav = _lines(w / "sensitive_data.txt"), _lines(w / "path_traversal.txt")
    sqli = [x.upper() for x in _lines(w / "sqli_probe_patterns.txt")]
    xss = [x.upper() for x in _lines(w / "xss_probe_patterns.txt")]
    back, admin = set(_lines(w / "backdoors.txt")), [x.lower() for x in _lines(w / "admin_interfaces.txt")]
    cves = [json.loads(x)["uri"] for x in _lines(w / "trendy_cves_uris.json")]
    bad_ua = []
    for x in _lines(w / "bad_user_agents.regex.txt"):
        try:
            bad_ua.append(re.compile(x))
        except re.error:
            pass
    ua_rx = re.compile("|".join(f"(?:{r.pattern})" for r in bad_ua)) if bad_ua else None
    ip = lambda r: r["ip"]
    st4 = lambda r: r["status"] in ("404", "403")
    wp = re.compile(r"(?i)(/wp-.*\.php|/wp-content/plugins/.*\.(txt|md))$")
    return [
        Bucket("http-probing", 10, 10, 300, ip, lambda r: r["path"],
               lambda r: r["status"] in ("404", "403", "400") and not STATIC.search(r["path"])),
        Bucket("http-sensitive-files", 4, 5, 300, ip, lambda r: r["req"],
               lambda r: any(r["req"].endswith(s) for s in sens)),
        Bucket("http-bad-user-agent", 1, 60, 120, ip, None, lambda r: bool(ua_rx and r["ua"] and ua_rx.search(r["ua"]))),
        Bucket("http-path-traversal-probing", 3, 10, 120, ip, lambda r: r["path"],
               lambda r: any(t in r["path"] for t in trav)),
        Bucket("http-sqli-probing", 10, 1, 300, ip, lambda r: r["args"],
               lambda r: any(s in r["args"].upper() for s in sqli)),
        Bucket("http-xss-probing", 5, 1, 300, ip, lambda r: r["args"],
               lambda r: any(s in r["args"].upper() for s in xss)),
        Bucket("http-backdoors-attempts", 1, 5, 300, ip, lambda r: r["file"], lambda r: r["file"] in back),
        Bucket("http-admin-interface-probing", 2, 10, 300, ip, lambda r: r["path"],
               lambda r: st4(r) and any(a in r["path"].lower() for a in admin)),
        Bucket("http-cve-probing", 0, 1, 60, ip, None, lambda r: st4(r) and any(c in r["path"] for c in cves)),
        Bucket("http-wordpress-scan", 3, 10, 300, ip, lambda r: r["req"], lambda r: st4(r) and bool(wp.search(r["req"].lower()))),
    ]


def http_rec(ip, method, path, query, status, ua):
    raw_path = path
    return {"ip": ip, "method": method, "path": unquote_plus(raw_path), "req": raw_path + ("?" + query if query else ""),
            "args": unquote_plus(query or ""), "status": str(status), "ua": ua or "",
            "file": raw_path.rsplit("/", 1)[-1]}


def judge_http(buckets, events):
    """events: [(ts, idx, rec)] → {idx: {시나리오 이름}}"""
    events = sorted(events, key=lambda x: x[0])
    out = defaultdict(set)
    for b in buckets:
        for i in b.run(events):
            out[i].add(b.name)
    return out


# --- SSH: sshd-logs 파서의 ssh_failed-auth(실패 인증)로 분류되는 줄
SSH_FAIL = [re.compile(p) for p in (
    r"Failed (?:password|publickey|none|keyboard-interactive(?:/pam)?) for (?:invalid user )?(?P<user>\S*) from (?P<ip>[\d.a-fA-F:]+)",
    r"Invalid user (?P<user>\S*) from (?P<ip>[\d.a-fA-F:]+)",
    r"User (?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+) not allowed",
    r"(?:Disconnected from|Connection closed by|Connection reset by) (?:authenticating|invalid) user (?P<user>\S*) (?P<ip>[\d.a-fA-F:]+) port \d+ \[preauth\]",
    r"authentication failure;.*rhost=(?P<ip>[\d.a-fA-F:]+)(?:\s+user=(?P<user>\S+))?",
    r"Disconnecting(?: authenticating| invalid)? user (?P<user>\S+) (?P<ip>[\d.a-fA-F:]+) port \d+: Too many authentication failures",
    r"error: maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S*) from (?P<ip>[\d.a-fA-F:]+)",
)]


def ssh_fail(line: str):
    if "sshd" not in line:
        return None
    for rx in SSH_FAIL:
        m = rx.search(line)
        if m:
            return m.group("ip"), m.groupdict().get("user") or ""
    return None


def ssh_buckets():
    ip = lambda r: r["ip"]
    t = lambda r: True
    return [Bucket("ssh-bf", 5, 10, 60, ip, None, t), Bucket("ssh-bf_user-enum", 5, 10, 60, ip, lambda r: r["user"], t),
            Bucket("ssh-slow-bf", 10, 60, 60, ip, None, t), Bucket("ssh-slow-bf_user-enum", 10, 60, 60, ip, lambda r: r["user"], t)]
