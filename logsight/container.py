"""
컨테이너·쿠버네티스 영역(EKS 감사 로그, 노드마다 도는 런타임 감시기 Falco 경보)의 파서와 탐지 규칙.

지금까지 LogFinder가 본 것은 계정(CloudTrail)·네트워크(VPC Flow·WAF·ALB)·서버(SSH·웹 로그)까지였다.
클러스터 안에서 일어나는 일(파드에 들어가 명령 실행, 권한 높은 파드·DaemonSet 배포, 비밀값 대량 조회,
클러스터 관리자 권한 부여, 컨테이너 안 셸·컨테이너 탈출)은 CloudTrail에 남지 않아 보이지 않았다.

- 쿠버네티스 감사 로그(audit.k8s.io/v1 Event): EKS 제어 영역 로그(CloudWatch Logs의 kube-apiserver-audit),
  CloudWatch 내보내기·구독 형식, AKS 진단 로그로 감싼 것, 한 줄에 하나(JSON Lines)·배열·EventList 모두 읽는다.
- Falco 경보(JSON 출력, 한 줄에 하나): Falco는 노드마다 DaemonSet으로 떠서 시스템 호출을 보는 감시기다.
  Fluent Bit·CloudWatch가 감싼 {"log": "..."} 형식과 예전 글자 형식 줄도 읽는다.

규칙 ID·기법·단계·기본 심각도는 detect.RULES에, 조건의 근거·사각지대는 rulespec.SPEC에 있다.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, unquote, urlsplit

from .normalize import Event, _iso, _unparsed

# ------------------------------------------------------------------ 공통
# 클러스터 운영 부품이 사는 네임스페이스. 여기서 시스템 계정이 하는 일은 평소 동작이다
SYSTEM_NS = frozenset({"kube-system", "kube-public", "kube-node-lease", "amazon-cloudwatch", "amazon-guardduty",
                       "aws-observability", "amazon-vpc-cni", "karpenter"})
WORKLOADS = frozenset({"pods", "deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "cronjobs",
                       "replicationcontrollers"})
WRITE_VERBS = frozenset({"create", "update", "patch"})
ANON_USERS = frozenset({"system:anonymous", "system:unauthenticated"})
# 인증 없이 열려 있어도 되는 주소(상태 확인·버전·API 목록). 사내 주소에서 오는 것은 로드밸런서 상태 확인이다
_HEALTH = re.compile(r"^/(?:(?:healthz|livez|readyz)(?:/[\w.\-/]*)?|version/?|openapi/v\d[\w/]*|api/?|apis/?)(?:\?.*)?$")
# 컨테이너에서 호스트로 나갈 수 있게 해 주는 호스트 경로
_SENSITIVE_HOST = re.compile(
    r"^/(?:$|etc(?:/|$)|proc(?:/|$)|sys(?:/|$)|root(?:/|$)|home(?:/|$)|dev(?:/|$)|boot(?:/|$)|"
    r"(?:var/)?run/(?:docker\.sock|containerd|crio)|(?:var/)?run/?$|var/?$|var/lib/(?:kubelet|docker|containerd|etcd)|"
    r"var/log/?$|usr/?$|bin/?$|sbin/?$|lib/?$|opt/?$)")
# 묶이면 클러스터를 통째로 다룰 수 있는 역할
ADMIN_ROLES = frozenset({"cluster-admin", "system:masters", "admin", "edit", "system:kube-controller-manager",
                         "system:node", "system:kube-scheduler", "system:controller:clusterrole-aggregation-controller"})
DANGEROUS_CAPS = frozenset({"SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "SYS_BOOT", "NET_ADMIN", "BPF",
                            "PERFMON", "DAC_READ_SEARCH", "ALL"})
# 파드 안에 붙어 있는 서비스 계정 토큰·클라우드 신원 토큰의 위치
_TOKEN_PATH = re.compile(r"/(?:var/)?run/secrets/(?:kubernetes\.io|eks\.amazonaws\.com|azure|tokens)|serviceaccount/token")


def system_user(user: str | None) -> bool:
    """클러스터 운영 부품의 계정인가(제어 영역, 노드, kube-system의 서비스 계정, EKS 관리 계정).
    system:anonymous와 일반 네임스페이스의 서비스 계정(침해된 파드가 쓰는 계정)은 아니다."""
    u = user or ""
    if u in ANON_USERS:
        return False
    return (u.startswith(("system:node:", "system:kube-", "system:serviceaccount:kube-system:", "eks:",
                          "system:serviceaccount:amazon-", "aws-node", "system:cloud-controller"))
            or u in ("system:apiserver", "system:addon-manager", "kubelet", "kube-proxy"))


def _system_op(e: Event) -> bool:
    """시스템 계정이 시스템 네임스페이스(또는 네임스페이스 없는 자원)에 한 일: 평소 동작으로 본다."""
    return system_user(e.actor) and (e.extra.get("k8s_ns") or "kube-system") in SYSTEM_NS


def _json_items(text: str):
    """파일 전체가 JSON(객체·배열)이거나 한 줄에 하나인 JSON을 차례로 돌려준다."""
    t = text.lstrip()
    if t[:1] in "[{":
        try:
            data = json.loads(t)
        except json.JSONDecodeError:
            data = None
        if data is not None:
            yield from (data if isinstance(data, list) else [data])
            return
    for line in t.splitlines():
        line = line.strip().rstrip(",")
        if not line or line in "[]":
            continue
        i = line.find("{")
        if i < 0:
            yield line  # 글자 형식 줄(Falco 예전 출력)
            continue
        try:
            yield json.loads(line[i:])
        except json.JSONDecodeError:
            _unparsed("JSON 아님", line)


def _unwrap(o, depth: int = 0):
    """감싼 형식을 푼다: EventList(items), CloudWatch(events·logEvents의 message), Fluent Bit·AKS(log), 글자열 JSON."""
    if depth > 4:
        return
    if isinstance(o, str):
        s = o.strip()
        if s[:1] == "{":
            try:
                yield from _unwrap(json.loads(s), depth + 1)
            except json.JSONDecodeError:
                yield s
        elif s:
            yield s
        return
    if isinstance(o, list):
        for x in o:
            yield from _unwrap(x, depth + 1)
        return
    if not isinstance(o, dict):
        return
    for k in ("items", "events", "logEvents", "records", "Records"):
        if isinstance(o.get(k), list) and "verb" not in o and "rule" not in o:
            for x in o[k]:
                yield from _unwrap(x, depth + 1)
            return
    for k in ("message", "log", "@message"):
        v = o.get(k)
        if isinstance(v, str) and v.lstrip()[:1] == "{" and "verb" not in o and "rule" not in o:
            yield from _unwrap(v, depth + 1)
            return
    props = o.get("properties")
    if isinstance(props, dict) and isinstance(props.get("log"), (str, dict)) and "verb" not in o:
        yield from _unwrap(props["log"], depth + 1)  # AKS 진단 로그(글자열 또는 객체)
        return
    yield o


def _ts(v) -> datetime | None:
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)):
        n = float(v)
        while n > 1e11:  # 밀리초·마이크로초·나노초
            n /= 1000
        return datetime.fromtimestamp(n, tz=timezone.utc)
    s = str(v).strip()
    if s.isdigit():
        return _ts(int(s))
    try:
        return _iso(re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s.replace(" UTC", "").replace(" ", "T", 1)))
    except ValueError:
        return None


# ------------------------------------------------------------------ 쿠버네티스 감사 로그
_URI = re.compile(r"^/(?:api/v1|apis/[^/]+/[^/]+)(?:/namespaces/([^/?]+))?(?:/([^/?]+))?(?:/([^/?]+))?(?:/([^/?]+))?")


def _ref_from_uri(uri: str) -> dict:
    """objectRef가 없는 기록(낮은 감사 수준)에서 주소로 자원을 알아낸다."""
    m = _URI.match(uri or "")
    if not m:
        return {}
    ns, res, name, sub = m.groups()
    if ns and not res:  # /api/v1/namespaces/foo
        return {"resource": "namespaces", "name": ns}
    return {k: v for k, v in (("namespace", ns), ("resource", res), ("name", name), ("subresource", sub)) if v}


def _pod_spec(obj, resource: str) -> dict:
    """요청 본문에서 파드 명세를 꺼낸다(파드는 spec, 워크로드는 spec.template.spec, CronJob은 한 단계 더)."""
    spec = (obj or {}).get("spec") if isinstance(obj, dict) else None
    if not isinstance(spec, dict):
        return {}
    if resource == "cronjobs":
        spec = ((spec.get("jobTemplate") or {}).get("spec") or {})
    if resource != "pods":
        spec = ((spec.get("template") or {}).get("spec") or {}) if isinstance(spec.get("template"), dict) else {}
    return spec if isinstance(spec, dict) else {}


def _as_list(v) -> list:
    return v if isinstance(v, list) else []


def pod_flags(spec: dict) -> list[str]:
    """파드 명세에서 호스트로 나갈 수 있는 설정을 찾는다."""
    flags: list[str] = []
    containers = [c for k in ("containers", "initContainers", "ephemeralContainers")
                  for c in _as_list(spec.get(k)) if isinstance(c, dict)]
    caps: set[str] = set()
    for c in containers:
        sc = c.get("securityContext") if isinstance(c.get("securityContext"), dict) else {}
        if sc.get("privileged") is True:
            flags.append("privileged")
        add = _as_list((sc.get("capabilities") or {}).get("add")) if isinstance(sc.get("capabilities"), dict) else []
        caps |= {str(x).upper().removeprefix("CAP_") for x in add} & DANGEROUS_CAPS
    for k, f in (("hostPID", "host_pid"), ("hostNetwork", "host_net"), ("hostIPC", "host_ipc")):
        if spec.get(k) is True:
            flags.append(f)
    for v in _as_list(spec.get("volumes")):
        hp = v.get("hostPath") if isinstance(v, dict) else None
        path = hp.get("path") if isinstance(hp, dict) else None
        if isinstance(path, str) and _SENSITIVE_HOST.match(path):
            flags.append(f"host_path:{path[:80]}")
    if caps:
        flags.append("caps:" + ",".join(sorted(caps)))
    return list(dict.fromkeys(flags))


def _rbac_flags(resource: str, verb: str, name: str, obj) -> list[str]:
    flags: list[str] = []
    obj = obj if isinstance(obj, dict) else {}
    if resource in ("clusterrolebindings", "rolebindings"):
        ref = obj.get("roleRef") if isinstance(obj.get("roleRef"), dict) else {}
        subjects = {str(s.get("name")) for s in _as_list(obj.get("subjects")) if isinstance(s, dict)}
        if ref.get("name") in ADMIN_ROLES:
            # 네임스페이스 안 RoleBinding은 그 네임스페이스에서만 관리자가 된다
            flags.append(f"{'bind_admin' if resource == 'clusterrolebindings' else 'bind_ns_admin'}:{ref.get('name')}")
        if subjects & {"system:anonymous", "system:unauthenticated", "system:authenticated"}:
            flags.append("bind_anonymous")
    if resource in ("clusterroles", "roles"):
        for r in _as_list(obj.get("rules")):
            if not isinstance(r, dict):
                continue
            verbs = {str(v) for v in _as_list(r.get("verbs"))}
            res = {str(v) for v in _as_list(r.get("resources"))}
            if "*" in verbs and "*" in res:
                flags.append("role_wildcard")
            elif "*" in verbs:
                flags.append("role_wildcard_verbs")
            if verbs & {"escalate", "bind", "impersonate"}:
                flags.append("role_escalate")
            if res & {"pods/exec", "pods/attach", "nodes/proxy", "nodes/*"} and verbs & {"create", "get", "*"}:
                flags.append("role_exec")
            if res & {"secrets", "*"} and verbs & {"get", "list", "watch", "*"} and "role_wildcard" not in flags:
                flags.append("role_secrets")
        if name.startswith("system:") and name != "system:coredns":  # coredns는 EKS 애드온 갱신 때 바뀐다
            flags.append("system_role")
    return list(dict.fromkeys(flags))


def _audit_event(d: dict, ref: str) -> Event | None:
    if not isinstance(d, dict) or not ("verb" in d or "objectRef" in d or "requestURI" in d
                                       or str(d.get("apiVersion", "")).startswith("audit.k8s.io")):
        return None
    if d.get("stage") == "RequestReceived":
        return None  # 결과가 아직 없는 앞 단계. ResponseStarted(exec·watch처럼 오래 열려 있는 요청)는 아래에서 겹침을 뺀다
    ts = _ts(d.get("requestReceivedTimestamp") or d.get("stageTimestamp") or d.get("timestamp")
             or d.get("p_event_time"))
    if ts is None:
        _unparsed("시각 없음", json.dumps(d, default=str)[:200])
        return None
    uri = str(d.get("requestURI") or "")
    obj = d.get("objectRef") if isinstance(d.get("objectRef"), dict) else {}
    if not obj.get("resource"):
        obj = {**_ref_from_uri(uri), **{k: v for k, v in obj.items() if v}}
    res, sub = str(obj.get("resource") or ""), str(obj.get("subresource") or "")
    ns, name = obj.get("namespace"), str(obj.get("name") or "")
    verb = str(d.get("verb") or "").lower()
    user = d.get("user") if isinstance(d.get("user"), dict) else {}
    imp = d.get("impersonatedUser") if isinstance(d.get("impersonatedUser"), dict) else {}
    status = d.get("responseStatus") if isinstance(d.get("responseStatus"), dict) else {}
    code = status.get("code")
    code = int(code) if isinstance(code, (int, float)) or (isinstance(code, str) and code.isdigit()) else None
    ips = [str(x) for x in _as_list(d.get("sourceIPs")) if x]
    req = d.get("requestObject") if isinstance(d.get("requestObject"), dict) else {}
    flags: list[str] = []
    extra: dict = {"k8s_verb": verb, "k8s_resource": res, "k8s_ns": ns, "k8s_name": name, "code": code,
                   "uri": uri[:300], "userAgent": str(d.get("userAgent") or "")[:200]}
    if sub:
        extra["k8s_sub"] = sub
    groups = [str(g) for g in _as_list(user.get("groups"))]
    if groups:
        extra["groups"] = groups[:8]
    if imp.get("username"):
        extra["impersonated"] = imp["username"]
    if res in WORKLOADS and not sub and verb in WRITE_VERBS:
        flags += pod_flags(_pod_spec(req, res))
        images = [str(c.get("image")) for k in ("containers", "initContainers")
                  for c in _as_list(_pod_spec(req, res).get(k)) if isinstance(c, dict) and c.get("image")]
        if images:
            extra["images"] = images[:4]
        name = name or str((req.get("metadata") or {}).get("name") or "") if isinstance(req.get("metadata"), dict) else name
    if res in ("clusterrolebindings", "rolebindings", "clusterroles", "roles") and verb in WRITE_VERBS | {"delete"}:
        flags += _rbac_flags(res, verb, name or str((req.get("metadata") or {}).get("name") or ""), req)
    if res == "pods" and sub in ("exec", "attach"):
        cmd = [str(c) for c in _as_list(req.get("command"))] or parse_qs(urlsplit(uri).query).get("command", [])
        if cmd:
            extra["command"] = " ".join(unquote(c) for c in cmd)[:300]
            joined = extra["command"]
            if _TOKEN_PATH.search(joined):
                flags.append("token_read")
            if cmd[0].rsplit("/", 1)[-1] == "tar" and len(cmd) > 1 and "c" in cmd[1].lstrip("-") and "x" not in cmd[1]:
                flags.append("copy_out")
    if res == "services" and verb == "create" and isinstance(req.get("spec"), dict) \
            and req["spec"].get("type") == "NodePort":
        flags.append("nodeport")
    if res == "certificatesigningrequests" and verb == "create":
        spec = req.get("spec") if isinstance(req.get("spec"), dict) else {}
        usages = {str(u).lower() for u in _as_list(spec.get("usages"))}
        signer = str(spec.get("signerName") or "")
        # 사람·프로그램이 API 서버에 들어올 수 있는 클라이언트 인증서만. 노드가 처음 붙을 때 받는 것(kubelet)은 뺀다
        if (not usages or "client auth" in usages) and "kubelet" not in signer \
                and not re.search(r"bootstrap|^system:node", str(user.get("username") or "")):
            flags.append("client_cert")
    if res == "configmaps" and name == "aws-auth" and ns == "kube-system" and verb in WRITE_VERBS | {"delete"}:
        flags.append("aws_auth")
    if flags:
        extra["k8s_flags"] = flags
    if res in WORKLOADS and (name or ns):
        extra["workload"] = f"{ns or '-'}/{name}" if name else None
    action = f"{verb} {res}{'/' + sub if sub else ''}".strip() if res else f"{verb} {urlsplit(uri).path[:80]}".strip()
    if d.get("stage") == "ResponseStarted":
        extra["_started"] = True
    if d.get("auditID"):
        extra["audit_id"] = str(d["auditID"])[:64]
    return Event(ts=ts, source="k8saudit", src_ip=ips[0] if ips else None, actor=user.get("username"),
                 action=action or "unknown", outcome=None if code is None else "success" if code < 400 else "failure",
                 raw_ref=ref, extra={k: v for k, v in extra.items() if v not in (None, "", [])})


def parse_k8saudit(text: str, name: str = "k8saudit") -> list[Event]:
    out: list[Event] = []
    n = 0
    for item in _json_items(text):
        for d in _unwrap(item):
            n += 1
            if isinstance(d, dict):
                ev = _audit_event(d, f"{name}:{n}")
                if ev:
                    out.append(ev)
    # 같은 요청(auditID)이 ResponseStarted와 ResponseComplete 둘 다 있으면 끝난 쪽만 남긴다
    done = {e.extra.get("audit_id") for e in out if not e.extra.get("_started")}
    out = [e for e in out if not (e.extra.get("_started") and e.extra.get("audit_id") in done)]
    for e in out:
        e.extra.pop("_started", None)
    out.sort(key=lambda e: e.ts)
    return out


def is_k8saudit(head: str) -> bool:
    return "audit.k8s.io" in head or ('"auditID"' in head and '"verb"' in head) or (
        '"objectRef"' in head and '"verb"' in head and '"requestURI"' in head)


# ------------------------------------------------------------------ Falco 경보
# 예전 글자 형식: "12:18:18.691725165: Notice A shell was spawned ... (k=v k=v)" 또는 ISO 시각으로 시작
_FALCO_TEXT = re.compile(r"^(?:(\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{4})?)|(\d{2}:\d{2}:\d{2})(?:\.\d+)?):\s+"
                         r"(Emergency|Alert|Critical|Error|Warning|Notice|Informational|Info|Debug)\s+(.*)$")
_KV = re.compile(r"([\w.\[\]]+)=((?:[^\s()]|\([^)]*\))+)")
# 출력 문장 → 규칙 이름(글자 형식에는 규칙 이름이 없다)
_TEXT_RULE = (("shell was spawned in a container", "Terminal shell in container"),
              ("Sensitive file opened for reading", "Read sensitive file untrusted"),
              ("Shell spawned by untrusted binary", "Run shell untrusted"),
              ("Privileged container started", "Launch Privileged Container"),
              ("Outbound connection to IP/Port flagged", "Detect outbound connections to common miner pool ports"),
              ("Unexpected connection to K8s API Server", "Contact K8S API Server From Container"),
              ("metadata service", "Contact EC2 Instance Metadata Service From Container"),
              ("Executing binary not part of base image", "Drop and execute new binary in container"))


def _falco_text(line: str) -> dict | None:
    m = _FALCO_TEXT.match(line.strip())
    if not m:
        return None
    iso, hms, prio, msg = m.groups()
    fields = {k.replace("_", ".", 1) if k.startswith(("container_", "evt_", "proc_", "fd_", "user_", "k8s_")) else k: v
              for k, v in _KV.findall(msg)}
    rule = next((r for needle, r in _TEXT_RULE if needle.lower() in msg.lower()), msg.split(" (", 1)[0][:80])
    # 날짜가 없는 줄은 오늘(UTC) 날짜로 읽는다. 다른 로그와 엮으려면 JSON 출력(json_output: true)을 쓴다
    when = iso or f"{datetime.now(timezone.utc):%Y-%m-%d}T{hms}Z"
    return {"time": when, "priority": prio, "rule": rule, "output": msg, "output_fields": fields, "tags": []}


def _pick(f: dict, *keys):
    for k in keys:
        v = f.get(k)
        if v not in (None, "", "<NA>", "N/A", "host"):
            return v
    return None


def _falco_event(d, ref: str) -> Event | None:
    if isinstance(d, str):
        d = _falco_text(d)
    if not isinstance(d, dict) or not d.get("rule") or not d.get("priority"):
        return None
    f = d.get("output_fields") if isinstance(d.get("output_fields"), dict) else {}
    ts = _ts(d.get("time") or f.get("evt.time.iso8601") or f.get("evt.time"))
    if ts is None:
        _unparsed("시각 없음", str(d)[:200])
        return None
    ns, pod = _pick(f, "k8s.ns.name", "k8s.ns", "ka.target.namespace"), _pick(f, "k8s.pod.name", "k8s.pod", "ka.target.name")
    cname, cid = _pick(f, "container.name", "container_name"), _pick(f, "container.id", "container_id")
    image = _pick(f, "container.image.repository", "container.image", "image")
    tag = _pick(f, "container.image.tag")
    extra = {"falco_rule": str(d["rule"])[:120], "priority": str(d["priority"]),
             "tags": [str(t) for t in _as_list(d.get("tags")) if t][:10],
             "output": str(d.get("output") or "")[:400], "node": d.get("hostname"),
             "k8s_ns": ns, "k8s_pod": pod, "container": cname, "container_id": cid,
             "image": f"{image}:{tag}" if image and tag else image,
             "command": str(_pick(f, "proc.cmdline", "command", "proc.name") or "")[:300],
             "file": _pick(f, "fd.name", "file"), "parent": _pick(f, "proc.pname", "parent"),
             "proc_user": _pick(f, "user.name", "user"),  # 컨테이너 안 계정(대개 root). 사람 계정이 아니라 주체로 쓰지 않는다
             "privileged": True if f.get("container.privileged") in (True, "true") else None}
    if pod:
        extra["workload"] = f"{ns or '-'}/{pod}"
    elif cname or cid:
        extra["workload"] = f"container/{cname or cid}"
    port = _pick(f, "fd.sport", "fd.rport")
    return Event(ts=ts, source="falco", src_ip=_pick(f, "fd.cip"), dst_ip=_pick(f, "fd.sip", "fd.rip"),
                 dst_port=int(port) if str(port or "").isdigit() else None,
                 action=str(d["rule"])[:120],
                 # Falco는 이미 일어난 동작을 적는다(막는 장치가 아니다). 시스템 호출이 실패했다고 적힌 것만 실패
                 outcome="failure" if f.get("evt.failed") in (True, "true") else "success", raw_ref=ref, extra={k: v for k, v in extra.items() if v not in (None, "", [])})


def parse_falco(text: str, name: str = "falco") -> list[Event]:
    out: list[Event] = []
    n = 0
    for item in _json_items(text):
        for d in _unwrap(item):
            n += 1
            ev = _falco_event(d, f"{name}:{n}")
            if ev:
                out.append(ev)
            elif isinstance(d, str) and d.strip():
                _unparsed("Falco 경보 형식 아님", d)
    out.sort(key=lambda e: e.ts)
    return out


def is_falco(head: str) -> bool:
    return ('"rule"' in head and '"priority"' in head and ('"output"' in head or '"output_fields"' in head)) or bool(
        _FALCO_TEXT.match(head.splitlines()[0].strip()) if head.strip() else False)


# Falco 규칙 이름 → LogFinder 규칙. 위에서부터 처음 맞는 것. 이름은 Falco 기본 규칙(falco_rules.yaml 및
# incubating·sandbox)의 이름을 소문자로 본다
_FALCO_MAP = (
    ("RT_CRYPTO_MINER", re.compile(r"miner|mining|stratum|xmrig")),
    ("RT_METADATA_ACCESS", re.compile(r"metadata service|instance metadata|imds")),
    ("RT_CONTAINER_ESCAPE", re.compile(
        r"privileged container|sensitive mount|release_agent|container escape|nsenter|debugfs|"
        r"docker (?:client|socket)|container run as root|excessively capable|change thread namespace|"
        r"kernel module|ptrace|bpf|mount launched|launch disallowed container|host ?(?:pid|network)|"
        r"modify container entrypoint|cgroup|symlinks? over sensitive|userfaultfd|dirty ?pipe|chroot")),
    ("RT_CRED_FILE_READ", re.compile(
        r"read sensitive file|sensitive file|search private keys|private keys or passwords|aws credentials|"
        r"find aws|read ssh information|shadow|credential|service ?account token|environment variables|"
        r"dump memory|packet socket")),
    ("RT_DROP_EXECUTE", re.compile(
        r"drop and execute|execution from /dev/shm|fileless|memfd|write below (?:binary|etc|root|rpm|monitored)|"
        r"binary dir|remote file copy|ingress remote file|netcat|reverse shell|redirect stdout/stdin to network|"
        r"package management|base64|unexpected (?:outbound|inbound)|suspicious network tool|"
        r"network tool in container|modify binary dirs|bash_profile|modify shell configuration|"
        r"schedule cron|set setuid|ssh authorized|update package repository|kubectl|curl|wget")),
    ("RT_CONTAINER_SHELL", re.compile(r"shell|interactive|terminal|tty")),
)
_PRIO_SEV = {"emergency": "high", "alert": "high", "critical": "high", "error": "high", "warning": "medium",
             "notice": "low", "informational": "low", "info": "low", "debug": "low"}
_TAG_STAGE = {"mitre_execution": "execution", "mitre_persistence": "persistence",
              "mitre_privilege_escalation": "privilege-escalation", "mitre_defense_evasion": "defense-evasion",
              "mitre_credential_access": "credential-access", "mitre_discovery": "discovery",
              "mitre_lateral_movement": "other", "mitre_collection": "collection",
              "mitre_exfiltration": "exfiltration", "mitre_command_and_control": "other",
              "mitre_impact": "impact", "mitre_initial_access": "initial-access"}
_TECH = re.compile(r"^T\d{4}(?:\.\d{3})?$")


_POD_TAIL = re.compile(r"^(.+)-(?:[a-z0-9]{5}|\d+)$")
_RS_TAIL = re.compile(r"^(.+)-(?=[a-z0-9]*\d)[a-z0-9]{6,10}$")


def workload_keys(wl: str) -> list[str]:
    """'ns/web-7d9f8c6b5-x2kqp' → ['ns/web-7d9f8c6b5-x2kqp', 'ns/web-7d9f8c6b5', 'ns/web']: 파드 이름에서 그 파드를 만든
    DaemonSet·StatefulSet(이름-xxxxx, 이름-0)과 배포(이름-해시-xxxxx)의 이름을 짐작해, 워크로드를 만든 감사 기록과
    그 파드에서 난 런타임 경보를 잇는다."""
    out = [wl]
    ns, _, name = wl.partition("/")
    if ns == "container":
        return out
    m = _POD_TAIL.match(name)
    if m:
        out.append(f"{ns}/{m.group(1)}")
        m2 = _RS_TAIL.match(m.group(1))
        if m2:
            out.append(f"{ns}/{m2.group(1)}")
    return out


def falco_rule(name: str) -> str:
    n = (name or "").lower()
    return next((rid for rid, rx in _FALCO_MAP if rx.search(n)), "RT_FALCO_ALERT")


# ------------------------------------------------------------------ 탐지
# 사람이 손으로 쓰는 도구의 User-Agent(파드 안 프로그램은 client-go·SDK 이름을 남긴다)
_HUMAN_TOOL = re.compile(r"(?i)^(?:kubectl/|curl/|python-requests|wget/|httpie|postman|kubectl-|k9s)")
K8S_SECRET_WINDOW, K8S_SECRET_MIN = timedelta(minutes=10), 5
K8S_DENY_WINDOW, K8S_DENY_MIN = timedelta(minutes=10), 10


def _ok(e: Event) -> bool:
    """요청이 받아들여졌는가(응답 코드가 없으면 실패로 보지 않는다)."""
    return e.outcome != "failure"


def _what(e: Event) -> str:
    x = e.extra
    return f"{x.get('k8s_ns') or '클러스터 전체'}/{x.get('k8s_name') or x.get('k8s_resource') or ''}"


def _names(evs: list[Event], limit: int = 3) -> str:
    seen = list(dict.fromkeys(_what(e) for e in evs))
    return ", ".join(seen[:limit]) + (f" 외 {len(seen) - limit}개" if len(seen) > limit else "")


def _flag_text(flags) -> str:
    ko = {"privileged": "특권 모드(privileged)", "host_pid": "호스트 프로세스 공유(hostPID)",
          "host_net": "호스트 네트워크 공유(hostNetwork)", "host_ipc": "호스트 IPC 공유(hostIPC)"}
    out = []
    for f in flags:
        if f in ko:
            out.append(ko[f])
        elif f.startswith("host_path:"):
            out.append(f"호스트 경로 {f.split(':', 1)[1]} 마운트")
        elif f.startswith("caps:"):
            out.append(f"위험 권한 {f.split(':', 1)[1]}")
    return ", ".join(dict.fromkeys(out))


def container_findings(events: list[Event], bursts, Finding) -> list:
    """쿠버네티스 감사 로그·Falco 경보 규칙. bursts는 detect._bursts, Finding은 detect.Finding(순환 import를 피해 받는다)."""
    out: list = []
    k8s = [e for e in events if e.source == "k8saudit"]
    groups: dict[tuple, list[Event]] = defaultdict(list)
    over: dict[tuple, dict] = {}

    def add(rule: str, key: str, e: Event, **override):
        groups[(rule, key)].append(e)
        if override:
            cur = over.setdefault((rule, key), {})
            rank = {"low": 0, "medium": 1, "high": 2}
            if "severity" in override and rank[override["severity"]] < rank.get(cur.get("severity", "low"), 0):
                override = {k: v for k, v in override.items() if k not in ("severity", "title")}
            cur.update(override)

    from .netaddr import is_internal
    for e in k8s:
        x = e.extra
        res, sub, verb = x.get("k8s_resource", ""), x.get("k8s_sub", ""), x.get("k8s_verb", "")
        ns, flags = x.get("k8s_ns"), x.get("k8s_flags") or []
        who = e.actor or ""
        anon = who in ANON_USERS or "system:unauthenticated" in (x.get("groups") or [])
        if anon:
            public = bool(e.src_ip) and not is_internal(e.src_ip)
            if public or not _HEALTH.match(x.get("uri") or "/healthz"):
                if _ok(e) and res:
                    add("K8S_ANON_ACCESS", e.src_ip or who, e, severity="high",
                        title="인증 없는 사용자가 클러스터 자원에 접근 성공")
                else:
                    add("K8S_ANON_ACCESS", e.src_ip or who, e)
            continue
        if who.startswith("system:serviceaccount:") and e.src_ip and not is_internal(e.src_ip) \
                and _HUMAN_TOOL.match(x.get("userAgent") or ""):
            # 서비스 계정 토큰을 사람용 도구로, 클러스터 밖(공인 IP)에서 씀: 파드에서 꺼낸 토큰을 가져다 쓰는 모습
            add("K8S_SA_TOKEN_OUTSIDE", who, e)
        if not who or _system_op(e):
            continue
        key = who
        if res == "pods" and sub in ("exec", "attach", "portforward") and _ok(e):
            if "token_read" in flags:
                add("K8S_CRED_ISSUE", key, e, severity="high",
                    title="파드 안의 서비스 계정 토큰을 꺼내 읽음")
            elif "copy_out" in flags and ns not in SYSTEM_NS:
                add("K8S_POD_EXEC", key, e, stage="collection", technique="T1560",
                    title="파드 안의 파일을 묶어 밖으로 꺼냄(kubectl cp)")
            else:
                add("K8S_POD_EXEC", key, e)
        if res == "pods" and sub == "ephemeralcontainers" and verb in WRITE_VERBS and _ok(e):
            add("K8S_POD_EXEC", key, e)
        if res in WORKLOADS and not sub and verb in WRITE_VERBS and _ok(e):
            risky = [f for f in flags if f in ("privileged", "host_pid", "host_net", "host_ipc")
                     or f.startswith(("host_path:", "caps:"))]
            if risky:
                soft = all(f in ("host_net", "host_ipc") for f in risky)
                add("K8S_PRIV_WORKLOAD", key, e, **({} if not soft else {"severity": "medium"}))
            if res == "daemonsets" and verb == "create":
                add("K8S_DAEMONSET_CREATE", key, e)
            if res == "cronjobs" and verb == "create":
                add("K8S_CRONJOB_CREATE", key, e)
            if verb == "create" and ns in SYSTEM_NS and not system_user(who):
                add("K8S_SYSTEM_NS_WORKLOAD", key, e)
        if res == "serviceaccounts" and not sub and verb == "create" and ns in SYSTEM_NS and _ok(e) \
                and not system_user(who):
            add("K8S_SYSTEM_NS_WORKLOAD", key, e)
        if _ok(e) and (set(flags) & {"bind_anonymous", "role_wildcard", "role_escalate", "aws_auth", "system_role"}
                       or any(f.startswith("bind_admin") for f in flags)):
            add("K8S_RBAC_ESCALATION", key, e)
        elif _ok(e) and (set(flags) & {"role_exec", "role_secrets", "role_wildcard_verbs"}
                         or any(f.startswith("bind_ns_admin") for f in flags)):
            add("K8S_RBAC_ESCALATION", key, e, severity="medium",
                title="넓은 권한(파드 접속·비밀값 조회·모든 동작·네임스페이스 관리자)을 주는 역할·바인딩 생성·변경")
        if res == "secrets" and verb in ("list", "watch") and not ns and _ok(e) and not x.get("k8s_name"):
            add("K8S_SECRET_ACCESS", key, e)
        if res == "serviceaccounts" and sub == "token" and verb == "create" and _ok(e) and not system_user(who):
            add("K8S_CRED_ISSUE", key, e)
        if "client_cert" in flags and _ok(e) and not system_user(who):
            add("K8S_CRED_ISSUE", key, e)
        if res in ("mutatingwebhookconfigurations", "validatingwebhookconfigurations") and verb in WRITE_VERBS \
                and _ok(e):
            add("K8S_ADMISSION_WEBHOOK", key, e)
        if "nodeport" in flags and _ok(e) and ns not in SYSTEM_NS:
            add("K8S_NODEPORT_SERVICE", key, e)

    for (rule, key), evs in groups.items():
        evs.sort(key=lambda e: e.ts)
        if rule == "K8S_PRIV_WORKLOAD":
            detail = f"{_names(evs)}: " + _flag_text([f for e in evs for f in e.extra.get("k8s_flags") or []])
        elif rule == "K8S_POD_EXEC":
            cmds = list(dict.fromkeys(e.extra.get("command") for e in evs if e.extra.get("command")))
            detail = f"{_names(evs)}에 {len(evs)}회" + (f", 명령: {' | '.join(cmds[:3])}" if cmds else "")
        elif rule == "K8S_RBAC_ESCALATION":
            fl = list(dict.fromkeys(f for e in evs for f in e.extra.get("k8s_flags") or []))
            detail = f"{_names(evs)} ({', '.join(fl[:4])})"
        elif rule == "K8S_ANON_ACCESS":
            ok = sum(1 for e in evs if _ok(e))
            detail = f"{len(evs)}건(허용 {ok}, 거부 {len(evs) - ok})"
        else:
            detail = f"{_names(evs)} · {len(evs)}건"
        out.append(Finding(rule, evs, detail, key, override=over.get((rule, key)) or None))

    # 같은 주체가 짧은 시간에 여러 비밀값을 읽거나(성공·거부 모두), 거부를 연속으로 받음
    by_actor: dict[str, list[Event]] = defaultdict(list)
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in k8s:
        if e.actor and not _system_op(e):
            by_actor[e.actor].append(e)
        if e.src_ip:
            by_ip[e.src_ip].append(e)
    for actor, evs in by_actor.items():
        if actor in ANON_USERS:
            continue
        sec = [e for e in evs if e.extra.get("k8s_resource") == "secrets"
               and e.extra.get("k8s_verb") in ("get", "list", "watch")]
        for seg in bursts(sec, K8S_SECRET_WINDOW, K8S_SECRET_MIN, key=_what):
            ok = sum(1 for e in seg if _ok(e))
            out.append(Finding("K8S_SECRET_ACCESS", seg,
                               f"10분 안에 서로 다른 비밀값 {len({_what(e) for e in seg})}곳 조회(성공 {ok}, 거부 {len(seg) - ok})",
                               actor, override={"severity": "medium", "title": "비밀값을 여러 개 연속 조회"}))
    from .netaddr import is_internal
    seen_deny: set[frozenset] = set()
    for key, evs, need_public in ([(a, v, False) for a, v in by_actor.items()]
                                  + [(ip, v, True) for ip, v in by_ip.items()]):
        if need_public and is_internal(key):
            continue
        denied = [e for e in evs if e.extra.get("code") in (401, 403)]
        for seg in bursts(denied, K8S_DENY_WINDOW, K8S_DENY_MIN, key=lambda e: e.raw_ref):
            k = frozenset(e.raw_ref for e in seg)
            if k in seen_deny:
                continue
            seen_deny.add(k)
            out.append(Finding("K8S_FORBIDDEN_BURST", seg,
                               f"10분 안에 거부 {len(seg)}건, 자원 {len({e.action for e in seg})}종", key))

    # --- Falco 경보: 경보 하나가 탐지 하나. 같은 파드·컨테이너의 같은 규칙은 한 탐지로 모은다
    fal: dict[tuple, list[Event]] = defaultdict(list)
    for e in events:
        if e.source != "falco":
            continue
        rid = falco_rule(e.extra.get("falco_rule", ""))
        prio = str(e.extra.get("priority", "")).lower()
        if prio in ("informational", "info", "debug") or (rid == "RT_FALCO_ALERT" and _PRIO_SEV.get(prio, "low") == "low"):
            continue  # Falco가 참고 등급으로 낸 것과, 분류되지 않은 낮은 등급 경보는 맥락으로만 둔다
        fal[(rid, e.extra.get("workload") or e.extra.get("node") or "", e.extra.get("falco_rule", ""))].append(e)
    for (rid, wl, name), evs in fal.items():
        evs.sort(key=lambda e: e.ts)
        prios = {_PRIO_SEV.get(str(e.extra.get("priority", "")).lower(), "low") for e in evs}
        override: dict = {}
        tags = [t for e in evs for t in e.extra.get("tags") or []]
        if rid == "RT_FALCO_ALERT":
            override["severity"] = "high" if "high" in prios else "medium"
            override["title"] = f"Falco: {name}"
            stage = next((_TAG_STAGE[t] for t in tags if t in _TAG_STAGE), None)
            tech = next((t for t in tags if _TECH.match(t)), None)
            if stage:
                override["stage"] = stage
            if tech:
                override["technique"] = tech
        e0 = evs[0].extra
        bits = [e0.get("command") and f"명령: {e0['command'][:120]}", e0.get("file") and f"파일: {e0['file']}",
                e0.get("image") and f"이미지: {e0['image']}"]
        out.append(Finding(rid, evs, f"{name} · {len(evs)}회" + "".join(f", {b}" for b in bits if b), wl,
                           override=override or None))
    return out
