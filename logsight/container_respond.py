"""
컨테이너·쿠버네티스·서버리스 사건의 초동대응 수정안.

config_audit.audit가 내는 수정안과 같은 형식(id·target·resource·title·why·evidence·current·proposed·cli·
rollback·caution)으로, 사람이 그대로 실행할 수 있는 kubectl·aws 명령과 되돌리는 명령을 함께 낸다.
LogFinder가 직접 실행하지 않는다. 클러스터에 붙는 권한을 받지 않기 때문이다(읽기 전용 원칙).

원칙
- 지우기 전에 남긴다: 파드·워크로드 정의와 로그를 파일로 떠 둔 뒤에 멈춘다(증거 보존, 되돌리기).
- 멈추되 없애지 않는다: 파드는 네트워크를 끊어 격리하고, 워크로드는 0개로 줄이거나 일시 중지한다.
- 좁게 막는다: 사건에 나온 파드·바인딩·접근 항목만 대상으로 한다.
"""
from __future__ import annotations

import json
import re

RUNTIME_RULES = ("RT_CONTAINER_SHELL", "RT_CRED_FILE_READ", "RT_CONTAINER_ESCAPE", "RT_DROP_EXECUTE",
                 "RT_CRYPTO_MINER", "RT_METADATA_ACCESS", "RT_FALCO_ALERT")
# 이 규칙이 걸린 파드는 침해된 것으로 보고 격리 대상에 넣는다(셸 하나만으로는 운영자일 수 있어 뺀다)
QUARANTINE_RULES = frozenset(RUNTIME_RULES) - {"RT_CONTAINER_SHELL", "RT_FALCO_ALERT"}
WORKLOAD_RULES = ("K8S_PRIV_WORKLOAD", "K8S_DAEMONSET_CREATE", "K8S_CRONJOB_CREATE", "K8S_SYSTEM_NS_WORKLOAD")
QUARANTINE_LABEL = "logsight.io/quarantine"
_SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@\-]{0,252}$")


def _q(v) -> str:
    """명령에 넣을 이름. 쿠버네티스·AWS 이름에 쓰이는 글자만 그대로 두고, 아니면 자리 표시로 바꾼다
    (로그에서 온 값을 명령에 그대로 넣지 않는다)."""
    s = str(v or "")
    return s if _SAFE.match(s) else "<이름 확인 필요>"


def _rules_of(e: dict) -> set:
    return set(e.get("rules") or [])


def _events(inc: dict, *rules: str) -> list[dict]:
    want = set(rules)
    return [e for e in inc.get("events", []) if _rules_of(e) & want]


def _refs(evs: list[dict]) -> list[str]:
    return [e["ref"] for e in evs][:10]


def _param(e: dict, *keys: str) -> str | None:
    """CloudTrail 이벤트의 요청 값(params는 잘린 JSON 글자열일 수 있어 정규식으로 꺼낸다)."""
    p = e.get("params")
    txt = p if isinstance(p, str) else json.dumps(p or {}, ensure_ascii=False, default=str)
    for k in keys:
        m = re.search(rf'"{k}"\s*:\s*"([^"]+)"', txt)
        if m:
            return m.group(1)
    return None


def quarantine_policy(ns: str) -> dict:
    """격리 라벨이 붙은 파드의 들어오고 나가는 통신을 모두 막는 NetworkPolicy."""
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": "logsight-quarantine", "namespace": ns},
            "spec": {"podSelector": {"matchLabels": {QUARANTINE_LABEL: "true"}},
                     "policyTypes": ["Ingress", "Egress"]}}


def _pods(inc: dict) -> dict[tuple[str, str], dict]:
    """격리할 파드 {(네임스페이스, 파드): {근거, 노드, 규칙}}. 런타임 경보가 난 파드와 토큰을 읽힌 파드."""
    out: dict[tuple[str, str], dict] = {}
    for e in inc.get("events", []):
        rules = _rules_of(e)
        hit = rules & QUARANTINE_RULES
        token = "K8S_CRED_ISSUE" in rules and "token_read" in (e.get("k8s_flags") or [])
        if not hit and not token:
            continue
        ns = e.get("k8s_ns")
        pod = e.get("k8s_pod") if e.get("source") == "falco" else e.get("k8s_name")
        if e.get("source") == "falco" and not pod:
            wl = str(e.get("workload") or "")
            ns, pod = (wl.split("/", 1) + [""])[:2] if wl and not wl.startswith("container/") else (ns, None)
        if not ns or not pod:
            continue
        d = out.setdefault((ns, pod), {"refs": [], "node": None, "rules": set()})
        d["refs"].append(e["ref"])
        d["node"] = d["node"] or e.get("node")
        d["rules"] |= hit | ({"K8S_CRED_ISSUE"} if token else set())
    return out


def container_fixes(incident: dict) -> list[dict]:
    """컨테이너·쿠버네티스·서버리스 규칙이 걸린 사건의 초동대응 수정안. 환경 설정이 없어도 낸다."""
    out: list[dict] = []
    rules_in = {f["rule"] for f in incident.get("findings", [])}

    # 1) 침해된 파드 격리: 정의·로그를 떠 두고, 라벨 + NetworkPolicy로 통신을 끊는다(파드는 지우지 않는다)
    for (ns, pod), d in list(_pods(incident).items())[:3]:
        n, p = _q(ns), _q(pod)
        out.append({
            "id": "K8S_POD_QUARANTINE", "target": "network", "resource": f"{ns}/{pod}", "severity": "high",
            "title": f"파드 {ns}/{pod} 격리: 통신을 모두 끊고 증거를 남김",
            "why": "이 파드 안에서 공격으로 보이는 동작이 있었다. 지우면 흔적이 사라지고 컨트롤러가 같은 파드를 다시 띄운다. "
                   "네트워크만 끊어 두면 공격자의 연결과 밖으로 나가는 통신이 멈추고 조사할 수 있다.",
            "evidence": d["refs"][:10], "current": {"labels": "확인 필요", "network_policy": "없음(확인 필요)"},
            "proposed": quarantine_policy(ns),
            "cli": [f"kubectl -n {n} get pod {p} -o yaml > logsight-{p}.yaml",
                    f"kubectl -n {n} logs {p} --all-containers --timestamps > logsight-{p}.log",
                    "# 위 proposed를 logsight-quarantine.yaml로 저장",
                    f"kubectl -n {n} apply -f logsight-quarantine.yaml",
                    f"kubectl -n {n} label pod {p} {QUARANTINE_LABEL}=true --overwrite"],
            "rollback": [f"kubectl -n {n} label pod {p} {QUARANTINE_LABEL}-",
                         f"kubectl -n {n} delete networkpolicy logsight-quarantine"],
            "caution": "NetworkPolicy는 클러스터의 네트워크 부품이 지원해야 동작한다(EKS: VPC CNI의 네트워크 정책 기능을 켜거나 "
                       "Calico). 지원하지 않으면 적용해도 막히지 않으니 적용 뒤 파드에서 통신이 끊겼는지 확인한다. "
                       "격리하면 이 파드가 받던 서비스 요청도 끊긴다. 같은 배포의 다른 파드가 요청을 받는지 본다.",
        })
        if d["rules"] & {"RT_CONTAINER_ESCAPE", "RT_METADATA_ACCESS"}:
            node = d["node"]
            nq = _q(node) if node else "<노드 이름>"
            pre = [] if node else [f"kubectl -n {n} get pod {p} -o wide  # NODE 칸에서 노드 이름 확인"]
            out.append({
                "id": "K8S_NODE_CORDON", "target": "kubernetes", "resource": node or f"{ns}/{pod}가 뜬 노드",
                "severity": "high",
                "title": f"노드 {node or '(파드가 뜬 노드)'}에 새 파드를 받지 않게 함(cordon)",
                "why": "컨테이너에서 호스트로 나가려는 동작이 있었다. 성공했다면 같은 노드의 다른 파드와 노드 역할 키까지 "
                       "위험하다. 새 파드가 이 노드에 뜨지 않게 하고 노드를 교체할 준비를 한다.",
                "evidence": d["refs"][:10], "current": {"schedulable": True}, "proposed": {"schedulable": False},
                "cli": pre + [f"kubectl cordon {nq}"], "rollback": [f"kubectl uncordon {nq}"],
                "caution": "cordon은 이미 떠 있는 파드를 건드리지 않는다. 조사 뒤 노드를 비우고(kubectl drain) 인스턴스를 "
                           "교체한다. 노드 수가 적으면 새 파드가 뜰 자리가 모자랄 수 있다.",
            })
        if "RT_METADATA_ACCESS" in d["rules"]:
            out.append({
                "id": "NODE_IMDS_HOP_LIMIT", "target": "ec2", "resource": d["node"] or "파드가 뜬 노드의 인스턴스",
                "severity": "high",
                "title": "노드의 인스턴스 메타데이터를 파드에서 못 읽게 함(IMDSv2 필수·홉 제한 1)",
                "why": "컨테이너가 인스턴스 메타데이터(169.254.169.254)에 접속했다. 홉 제한이 2 이상이면 파드에서 노드 역할 키를 "
                       "꺼낼 수 있다.",
                "evidence": d["refs"][:10], "current": {"HttpPutResponseHopLimit": "확인 필요"},
                "proposed": {"HttpTokens": "required", "HttpPutResponseHopLimit": 1},
                "cli": ["aws ec2 describe-instances --instance-ids <노드 인스턴스 ID> "
                        "--query 'Reservations[].Instances[].MetadataOptions' > logsight-imds-before.json",
                        "aws ec2 modify-instance-metadata-options --instance-id <노드 인스턴스 ID> "
                        "--http-tokens required --http-put-response-hop-limit 1"],
                # 원래 값을 모르므로 지어내지 않는다. 떠 둔 파일의 값을 사람이 넣는다(IMDSv1로 되돌리는 값을 권하지 않는다)
                "rollback": ["aws ec2 modify-instance-metadata-options --instance-id <노드 인스턴스 ID> "
                             "--http-put-response-hop-limit <logsight-imds-before.json의 HttpPutResponseHopLimit>"],
                "caution": "노드 역할을 그대로 쓰는 파드(IRSA·Pod Identity를 쓰지 않는 앱)는 AWS 호출이 끊긴다. 노드 그룹의 "
                           "시작 템플릿에도 같은 값을 넣어야 새 노드에 적용된다. 노드 역할 키가 밖에서 쓰였는지 CloudTrail에서 확인한다.",
            })

    # 2) 위험한 워크로드 멈추기: 정의를 떠 두고 DaemonSet·파드는 지우고, 배포는 0개로, CronJob은 일시 중지
    seen: set[tuple] = set()
    for e in _events(incident, *WORKLOAD_RULES):
        res, ns, name = e.get("k8s_resource"), e.get("k8s_ns"), e.get("k8s_name")
        if not res or not name or (res, ns, name) in seen or res == "serviceaccounts":
            continue
        seen.add((res, ns, name))
        if len(seen) > 4:
            break
        r, n, m = _q(res), _q(ns or "default"), _q(name)
        kind = res.rstrip("s")
        backup = f"kubectl -n {n} get {r} {m} -o yaml > logsight-{kind}-{m}.yaml"
        restore = f"kubectl apply -f logsight-{kind}-{m}.yaml"
        if res == "cronjobs":
            stop = [f"kubectl -n {n} patch cronjob {m} -p '{{\"spec\":{{\"suspend\":true}}}}'"]
            undo = [f"kubectl -n {n} patch cronjob {m} -p '{{\"spec\":{{\"suspend\":false}}}}'"]
            how = "일시 중지(다음 실행부터 돌지 않음)"
        elif res in ("deployments", "statefulsets", "replicasets", "replicationcontrollers"):
            stop = [f"kubectl -n {n} scale {r} {m} --replicas=0"]
            undo = [restore]
            how = "파드 0개로 줄이기"
        else:  # daemonsets·pods·jobs: 줄일 수 없어 지운다
            stop = [f"kubectl -n {n} delete {r} {m}"]
            undo = [restore]
            how = "삭제(정의는 파일로 남김)"
        risky = "K8S_PRIV_WORKLOAD" in _rules_of(e)
        flags = [f for f in e.get("k8s_flags") or [] if not f.startswith(("bind_", "role_"))]
        out.append({
            "id": "K8S_WORKLOAD_STOP", "target": "kubernetes", "resource": f"{res}/{ns or '-'}/{name}",
            "severity": "high" if risky else "medium",
            "title": f"{kind} {ns or '-'}/{name} 멈추기: {how}",
            "why": ("호스트로 나갈 수 있는 설정(" + ", ".join(flags[:4]) + ")으로 배포됐다. " if risky and flags else "")
                   + ("DaemonSet은 모든 노드에 같은 파드를 띄운다. 공격자가 만들었다면 노드 전체에 뒷문이 생긴다. "
                      if res == "daemonsets" else "")
                   + "의도한 배포가 아니면 바로 멈춘다.",
            "evidence": [e["ref"]], "current": {"images": e.get("images"), "created_by": e.get("actor")},
            "proposed": None, "cli": [backup] + stop, "rollback": undo,
            "caution": "누가 만들었는지(만든 사람·이미지)를 먼저 확인한다. 정상 배포(모니터링·로그 에이전트)를 멈추면 그 기능이 "
                       "끊긴다. 이미 뜬 특권 파드가 있었다면 그 노드도 살핀다.",
        })

    # 3) 넓어진 권한 되돌리기: 바인딩·역할을 떠 두고 지운다. aws-auth는 사람이 비교해 고친다
    seen.clear()
    for e in _events(incident, "K8S_RBAC_ESCALATION"):
        res, ns, name = e.get("k8s_resource"), e.get("k8s_ns"), e.get("k8s_name")
        if not res or not name or (res, ns, name) in seen:
            continue
        seen.add((res, ns, name))
        if len(seen) > 4:
            break
        flags = e.get("k8s_flags") or []
        nsopt = f"-n {_q(ns)} " if ns else ""
        r, m = _q(res), _q(name)
        if "aws_auth" in flags:
            cli = ["kubectl -n kube-system get configmap aws-auth -o yaml > logsight-aws-auth.yaml",
                   "# mapRoles·mapUsers에서 모르는 IAM 역할·사용자(특히 system:masters 그룹)를 찾아 지운 뒤",
                   "# kubectl -n kube-system apply -f <고친 파일>"]
            undo = ["kubectl -n kube-system apply -f logsight-aws-auth.yaml"]
            title = "EKS 접근 지도(aws-auth)에 추가된 IAM 역할·사용자 확인·제거"
            caution = "aws-auth를 잘못 고치면 노드가 클러스터에서 떨어지고 관리자도 못 들어온다. 노드 역할 줄은 건드리지 않는다."
        elif "system_role" in flags:
            cli = [f"kubectl {nsopt}get {r} {m} -o yaml > logsight-{m.replace(':', '-')}.yaml",
                   "# 시스템 역할은 API 서버가 다시 맞춰 준다: 주석 rbac.authorization.kubernetes.io/autoupdate=true 확인",
                   f"kubectl auth reconcile -f logsight-{m.replace(':', '-')}.yaml --dry-run=client"]
            undo = []
            title = f"시스템 역할 {name} 변경 내용 확인·원래대로"
            caution = "시스템 역할을 지우면 클러스터 부품이 멈춘다. 지우지 말고 바뀐 규칙만 되돌린다."
        else:
            f = f"logsight-{res.rstrip('s')}-{m.replace(':', '-')}.yaml"
            cli = [f"kubectl {nsopt}get {r} {m} -o yaml > {f}", f"kubectl {nsopt}delete {r} {m}"]
            undo = [f"kubectl apply -f {f}"]
            title = f"{res.rstrip('s')} {name} 제거(권한 되돌리기)"
            caution = "이 바인딩·역할로 일하던 사람·서비스가 있으면 권한이 끊긴다. 누가 묶여 있는지 먼저 본다."
        out.append({
            "id": "K8S_RBAC_REVOKE", "target": "kubernetes", "resource": f"{res}/{name}", "severity": "high",
            "title": title,
            "why": "클러스터를 통째로 다룰 수 있는 권한이 새로 주어졌다(" + ", ".join(flags[:4]) + "). "
                   "공격자가 만든 것이면 다른 조치를 해도 이 권한으로 다시 들어온다.",
            "evidence": [e["ref"]], "current": {"changed_by": e.get("actor"), "flags": flags[:6]}, "proposed": None,
            "cli": cli, "rollback": undo, "caution": caution,
        })

    # 4) 인증 없는 접근: 익명 권한 찾아 지우기 + API 엔드포인트를 관리자 IP로 좁히기(클러스터의 방화벽)
    anon = _events(incident, "K8S_ANON_ACCESS")
    if anon:
        allowed = [e for e in anon if e.get("outcome") != "failure" and e.get("k8s_resource")]
        out.append({
            "id": "EKS_ENDPOINT_RESTRICT", "target": "network", "resource": "EKS API 엔드포인트",
            "severity": "high" if allowed else "medium",
            "title": "클러스터 API 엔드포인트를 관리자 IP에서만 열기",
            "why": ("인증 없는 요청이 자원에 닿았다(허용됨). " if allowed else "인증 없는 요청이 인터넷에서 클러스터 API에 들어온다. ")
                   + "엔드포인트가 0.0.0.0/0에 열려 있으면 누구나 API를 두드릴 수 있다.",
            "evidence": _refs(anon), "current": {"publicAccessCidrs": "확인 필요(기본 0.0.0.0/0)"},
            "proposed": {"endpointPublicAccess": True, "publicAccessCidrs": ["<관리자 IP>/32"],
                         "endpointPrivateAccess": True},
            "cli": ["aws eks describe-cluster --name <클러스터 이름> --query cluster.resourcesVpcConfig",
                    "aws eks update-cluster-config --name <클러스터 이름> --resources-vpc-config "
                    "endpointPublicAccess=true,publicAccessCidrs=<관리자 IP>/32,endpointPrivateAccess=true"],
            "rollback": ["aws eks update-cluster-config --name <클러스터 이름> --resources-vpc-config "
                         "endpointPublicAccess=true,publicAccessCidrs=0.0.0.0/0"],
            "caution": "CI·배포 도구가 클러스터 밖에서 붙는다면 그 IP도 넣어야 한다. 변경에 몇 분 걸리고 그동안 다른 설정 변경은 못 한다.",
        })
        if allowed:
            out.append({
                "id": "K8S_ANON_BINDING_REMOVE", "target": "kubernetes", "resource": "system:anonymous 바인딩",
                "severity": "high", "title": "인증 없는 사용자(system:anonymous)에게 권한을 준 바인딩 찾아 지우기",
                "why": "익명 요청이 허용됐다는 것은 어떤 바인딩이 system:anonymous나 system:unauthenticated에 권한을 주고 있다는 뜻이다.",
                "evidence": _refs(allowed), "current": None, "proposed": None,
                "cli": ["kubectl get clusterrolebindings,rolebindings -A -o json | jq -r '.items[] | "
                        "select(any(.subjects[]?; .name==\"system:anonymous\" or .name==\"system:unauthenticated\")) | "
                        "\"\\(.kind) \\(.metadata.namespace // \"-\") \\(.metadata.name) -> \\(.roleRef.name)\"'",
                        "# 나온 바인딩 중 system:public-info-viewer(버전·상태 확인용 기본값)가 아닌 것을 떠 둔 뒤 지운다:",
                        "# kubectl get clusterrolebinding <이름> -o yaml > logsight-anon-binding.yaml && "
                        "kubectl delete clusterrolebinding <이름>"],
                "rollback": ["kubectl apply -f logsight-anon-binding.yaml"],
                "caution": "기본 바인딩 system:public-info-viewer는 지우지 않는다(로드밸런서 상태 확인이 끊긴다).",
            })

    # 5) 비밀값·토큰이 읽힘: 누가 읽었는지에 따라 권한을 살피고 비밀값을 바꾼다
    sec = _events(incident, "K8S_SECRET_ACCESS", "K8S_CRED_ISSUE", "K8S_SA_TOKEN_OUTSIDE")
    if sec:
        who = next((e.get("actor") for e in sec if e.get("actor")), None)
        sa = re.match(r"^system:serviceaccount:([^:]+):([^:]+)$", who or "")
        cli = [f"kubectl auth can-i --list --as={_q(who)}"] if who else []
        if sa:
            cli += [f"kubectl -n {_q(sa[1])} get pods -o json | jq -r '.items[] | "
                    f"select(.spec.serviceAccountName==\"{_q(sa[2])}\") | .metadata.name'",
                    "# 위 파드가 침해 지점일 수 있다. 토큰을 무효화하려면 서비스 계정을 다시 만들고 파드를 재시작한다"]
        cli += ["# 읽힌 비밀값(DB 비밀번호·API 키)은 원래 시스템에서 새로 발급하고 Secret을 갱신한다"]
        out.append({
            "id": "K8S_SECRET_ROTATE", "target": "kubernetes",
            "resource": who or "비밀값을 읽은 사용자", "severity": "high" if "K8S_SECRET_ACCESS" in rules_in else "medium",
            "title": "읽힌 비밀값·토큰 교체와 읽은 계정의 권한 확인",
            "why": "비밀값이나 서비스 계정 토큰이 조회·발급됐다. 한 번 읽힌 값은 권한을 지워도 계속 쓸 수 있어 새로 발급해야 한다.",
            "evidence": _refs(sec), "current": {"actor": who}, "proposed": None, "cli": cli, "rollback": [],
            "caution": "비밀값을 바꾸면 그 값을 쓰는 앱을 함께 다시 배포해야 한다. 순서를 정해 한 번에 한다.",
        })

    # 6) CloudTrail로 본 ECS·EKS 변경
    for e in _events(incident, "CT_CONTAINER_CHANGE")[:6]:
        a = e.get("action") or ""
        cluster = _param(e, "cluster", "clusterName", "name")
        c = _q(cluster.rsplit("/", 1)[-1]) if cluster else "<클러스터 이름>"
        base = {"target": "ecs" if a.startswith("ecs:") else "eks", "severity": "high", "evidence": [e["ref"]],
                "current": {"called_by": e.get("actor")}, "proposed": None}
        if a == "ecs:ExecuteCommand":
            task = _param(e, "task")
            t = _q(task.rsplit("/", 1)[-1]) if task else "<작업 ID>"
            out.append({**base, "id": "ECS_TASK_STOP", "resource": f"{cluster or '?'}/{task or '?'}",
                        "title": "ECS 작업 멈추기(안에서 명령이 실행된 컨테이너)",
                        "why": "도는 컨테이너 안에서 명령이 실행됐다(ECS Exec). 의도한 접속이 아니면 그 작업은 침해된 것으로 본다.",
                        "cli": [f"aws ecs describe-tasks --cluster {c} --tasks {t} > logsight-task-{t}.json",
                                f"aws ecs stop-task --cluster {c} --task {t} --reason 'LogSight containment'",
                                f"# 다시 못 들어오게: aws ecs update-service --cluster {c} --service <서비스> --disable-execute-command"],
                        "rollback": [],
                        "caution": "서비스에 속한 작업이면 ECS가 같은 정의로 새 작업을 띄운다(서비스는 이어진다). 멈춘 작업의 "
                                   "임시 저장소는 사라지니 필요한 파일은 먼저 꺼낸다. 작업 역할 키가 밖에서 쓰였는지도 확인한다."})
        elif a in ("eks:CreateAccessEntry", "eks:AssociateAccessPolicy"):
            arn = _param(e, "principalArn")
            pa = _q(arn) if arn else "<IAM ARN>"
            pol = _param(e, "policyArn")
            if a == "eks:AssociateAccessPolicy":
                po = _q(pol) if pol else "<정책 ARN>"
                cli = [f"aws eks disassociate-access-policy --cluster-name {c} --principal-arn {pa} --policy-arn {po}"]
                undo = [f"aws eks associate-access-policy --cluster-name {c} --principal-arn {pa} --policy-arn {po} "
                        "--access-scope type=cluster"]
            else:
                cli = [f"aws eks describe-access-entry --cluster-name {c} --principal-arn {pa} > logsight-access-entry.json",
                       f"aws eks delete-access-entry --cluster-name {c} --principal-arn {pa}"]
                undo = [f"aws eks create-access-entry --cluster-name {c} --principal-arn {pa}"]
            out.append({**base, "id": "EKS_ACCESS_REVOKE", "resource": arn or cluster or "EKS 접근 항목",
                        "title": "새로 준 클러스터 접근 권한 회수",
                        "why": "IAM 주체에 클러스터 접근 권한이 새로 주어졌다. 공격자가 자기 역할을 넣은 것이면 클러스터 안 조치를 "
                               "해도 다시 들어온다.",
                        "cli": cli, "rollback": undo,
                        "caution": "배포 도구·새 팀원을 위한 정상 추가인지 먼저 확인한다."})
        elif a in ("eks:UpdateClusterConfig", "eks:CreateCluster"):
            out.append({**base, "id": "EKS_ENDPOINT_RESTRICT", "target": "network", "resource": cluster or "EKS API 엔드포인트",
                        "title": "클러스터 API 엔드포인트를 관리자 IP에서만 열기",
                        "why": "클러스터 API가 인터넷 전체에 열리도록 설정이 바뀌었다.",
                        "current": {"publicAccessCidrs": ["0.0.0.0/0"]},
                        "proposed": {"publicAccessCidrs": ["<관리자 IP>/32"]},
                        "cli": [f"aws eks update-cluster-config --name {c} --resources-vpc-config "
                                "endpointPublicAccess=true,publicAccessCidrs=<관리자 IP>/32,endpointPrivateAccess=true"],
                        "rollback": [f"aws eks update-cluster-config --name {c} --resources-vpc-config "
                                     "endpointPublicAccess=true,publicAccessCidrs=0.0.0.0/0"],
                        "caution": "CI·배포 도구가 밖에서 붙는다면 그 IP도 넣는다."})
        elif a == "ecs:RegisterTaskDefinition":
            fam = _param(e, "family")
            out.append({**base, "id": "ECS_TASKDEF_REVIEW", "resource": fam or "작업 정의",
                        "title": "특권·호스트 공유로 등록된 ECS 작업 정의 확인·등록 해제",
                        "why": "호스트로 나갈 수 있는 설정(privileged·호스트 프로세스 공유·도커 소켓)의 작업 정의가 등록됐다.",
                        "cli": [f"aws ecs list-task-definitions --family-prefix {_q(fam) if fam else '<이름>'} --sort DESC --max-items 3",
                                "aws ecs describe-task-definition --task-definition <이름:번호> > logsight-taskdef.json",
                                "aws ecs deregister-task-definition --task-definition <이름:번호>"],
                        "rollback": ["# logsight-taskdef.json의 정의로 register-task-definition을 다시 실행"],
                        "caution": "등록 해제해도 이미 도는 작업은 계속 돈다. 그 정의로 뜬 작업·서비스를 함께 확인한다."})

    # 7) Lambda: 코드·권한이 바뀐 함수의 실행을 멈춘다(지우지 않는다)
    lam = [e for e in _events(incident, "CT_SERVERLESS_CHANGE") if str(e.get("action", "")).startswith("lambda:")]
    done_fn: set[str] = set()
    for e in lam:
        fn = _param(e, "functionName")
        if not fn or fn in done_fn or len(done_fn) >= 3:
            continue
        done_fn.add(fn)
        f = _q(fn.rsplit(":function:", 1)[-1])
        out.append({
            "id": "LAMBDA_FREEZE", "target": "lambda", "resource": fn, "severity": "medium",
            "title": f"Lambda 함수 {fn.rsplit(':', 1)[-1]} 실행 멈춤(동시 실행 0)과 변경 확인",
            "why": "함수의 코드·권한·설정이 바뀌었다. 의도한 배포가 아니면 바뀐 코드가 함수 역할의 권한으로 돈다.",
            "evidence": [x["ref"] for x in lam if _param(x, "functionName") == fn][:10],
            "current": {"changed_by": e.get("actor")}, "proposed": {"ReservedConcurrentExecutions": 0},
            "cli": [f"aws lambda get-function --function-name {f} > logsight-lambda-{f}.json",
                    f"aws lambda put-function-concurrency --function-name {f} --reserved-concurrent-executions 0",
                    f"aws lambda list-versions-by-function --function-name {f}  # 이전 버전과 비교"],
            "rollback": [f"aws lambda delete-function-concurrency --function-name {f}"],
            "caution": "동시 실행을 0으로 하면 함수가 전혀 돌지 않는다(서비스 기능이 멈춘다). 배포 파이프라인의 정상 변경인지 먼저 확인한다.",
        })
    return out
