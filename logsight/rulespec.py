"""탐지 규칙 명세(Palantir ADS 형식을 줄인 것).

규칙마다 다음을 적는다. 탐지 코드(detect.py, web/webdetect.py, web/webscan.py)의 실제 조건과 맞아야 한다.
- logs:   읽는 로그
- when:   걸리는 조건(코드 그대로의 기준값)
- blind:  사각지대 — 이 규칙이 놓치는 경우. 공개 데이터 측정에서 확인한 것은 [측정]을 붙였다
- fp:     오탐 — 정상인데 걸리는 경우와 줄이는 방법
- first:  걸렸을 때 먼저 할 일

검증(양성·음성 예시)은 tests/test_rule_validation.py에 규칙마다 하나씩 있다.
문서는 python scripts/rule_spec_doc.py 로 docs/규칙_명세.md를 다시 만든다.
"""
from __future__ import annotations

SPEC: dict[str, dict] = {
    # ------------------------------------------------------------------ CloudTrail 단건
    "CT_LOGGING_TAMPER": {
        "logs": "CloudTrail",
        "when": "StopLogging, DeleteTrail, UpdateTrail, PutEventSelectors, DeleteFlowLogs, GuardDuty DeleteDetector·"
                "UpdateDetector, WAF DeleteLoggingConfiguration, Config 기록 중지·삭제, CloudWatch DeleteLogGroup, "
                "Route 53 Resolver 질의 로그 삭제·해제, Security Hub 끄기, Access Analyzer 삭제, Bedrock 호출 로그 끄기, "
                "LeaveOrganization(조직 통제 벗어나기) 호출 1건. 이름에 trail·log·audit가 든 버킷의 수명 주기 설정(로그 자동 삭제)과, "
                "같은 기록 안에서 CloudTrail 저장 버킷으로 확인된 버킷(CreateTrail·UpdateTrail의 s3BucketName, "
                "cloudtrail.amazonaws.com을 허용한 버킷 정책)에 만료 규칙을 거는 것도 포함",
        "blind": ["로그 버킷 이름에 trail·log·audit가 없고, 그 버킷이 CloudTrail 저장 버킷이라는 기록(추적 생성·버킷 정책)도 "
                  "같은 분석 범위에 없으면 수명 주기로 로그 지우기를 놓침",
                  "로그를 끄면 그 뒤 기록이 없으므로, 끄기 전 기록이 있어야 걸림"],
        "fp": ["운영자가 추적(trail) 설정을 바꾸는 정상 작업. 정상 작업 목록에 넣어도 '위험 설정'으로 남음"],
        "first": "누가 껐는지 확인하고 바로 다시 켠다. 끈 계정의 키를 의심한다.",
    },
    "CT_ROOT_USAGE": {
        "logs": "CloudTrail",
        "when": "userIdentity.type이 Root인 호출 1건(AWS 서비스가 대신 남긴 AwsServiceEvent는 뺌), "
                "조직 관리 계정이 멤버 계정의 루트 세션을 받는 sts AssumeRoot 1건",
        "blind": ["루트가 아닌 관리자 계정의 남용은 이 규칙으로 보지 않음"],
        "fp": ["루트로만 할 수 있는 작업(결제, 계정 설정). 그 자체보다 '루트를 일상적으로 쓰는 습관'이 위험",
               "다른 행동(MFA 변경 등) 표본에서 루트 사용으로만 걸려 원래 행동을 가린 사례가 있음 [측정]"],
        "first": "누가 왜 루트를 썼는지 확인하고, 루트에 MFA를 걸고 루트 키는 지운다.",
    },
    "CT_IAM_PERSISTENCE": {
        "logs": "CloudTrail",
        "when": "CreateUser, CreateAccessKey, Create/UpdateLoginProfile, Attach/Put(User|Role)Policy, AddUserToGroup, "
                "CreateRole, UpdateAssumeRolePolicy, Create·SetDefaultPolicyVersion, 임시 연합 토큰(GetFederationToken), "
                "IAM Roles Anywhere 신뢰 앵커·프로필 생성, EC2 키 페어 생성·가져오기, "
                "RDS DB 관리자 비밀번호 재설정(ModifyDBInstance·ModifyDBCluster에 masterUserPassword), "
                "SAML 공급자 생성·변경(IAM Identity Center 자신의 변경은 뺌), Attach/PutGroupPolicy, OIDC 공급자 생성·지문·클라이언트 추가, "
                "권한 경계 지우기(Delete(User|Role)PermissionsBoundary), 서비스 전용 자격증명·SSH 공개 키·서명 인증서 올리기, "
                "꺼 둔 액세스 키 다시 켜기(UpdateAccessKey status=Active), Identity Center 권한 배정(CreateAccountAssignment), "
                "EKS 접근 항목 생성·정책 연결, 조직에 계정 만들기·초대 호출 1건(성공·실패 모두)",
        "blind": ["정책·그룹 삭제는 보지 않음",
                  "역할을 '외부 계정이 맡을 수 있게' 만든 것과 내부용 역할을 구별하지 않음"],
        "fp": ["배포 도구(Terraform·CloudFormation)의 정상 IAM 변경. 배포 역할을 정상 작업 목록에 넣는다"],
        "first": "새로 생긴 사용자·키·권한이 의도한 것인지 확인하고, 아니면 키를 비활성화하고 권한을 되돌린다.",
    },
    "CT_SG_OPENED": {
        "logs": "CloudTrail",
        "when": "AuthorizeSecurityGroupIngress 요청에 0.0.0.0/0 또는 ::/0(IPv6 전체)이 들어 있음. 네트워크 ACL에 0.0.0.0/0 인바운드 허용 "
                "항목을 만들거나 바꾸는 호출(Create·ReplaceNetworkAclEntry)도 포함",
        "blind": ["네트워크 ACL 항목 삭제(DeleteNetworkAclEntry)로 막던 규칙을 없애는 것은 보지 않음",
                  "포트를 가리지 않음(80/443 공개와 22 공개를 같게 취급)"],
        "fp": ["웹 서버의 80/443 공개처럼 의도한 개방. 정상 작업 목록에 넣으면 '위험 설정'으로 표시"],
        "first": "어떤 포트가 열렸는지 보고, 관리 포트(22·3389)면 바로 닫는다.",
    },
    "CT_S3_PUBLIC": {
        "logs": "CloudTrail",
        "when": "PutBucketAcl·PutObjectAcl·PutBucketPolicy 등에서 AllUsers·AuthenticatedUsers 권한, public-read(-write) "
                "ACL, Principal '*' 허용 정책이 들어 있음. 퍼블릭 액세스 차단을 지우거나 끄는 호출도 포함. "
                "버킷 정책이 우리 계정이 아닌 계정 ID를 허용하는 경우도 포함",
        "blind": ["정책에 조건(Condition)이 붙어 실제로는 제한된 경우도 공개로 봄",
                  "공개된 뒤 외부인이 파일을 올리거나 읽은 것은 S3 접근 로그가 필요해 보지 않음 [측정]",
                  "복제 설정으로 다른 계정에 복사는 보지 않음 [측정]",
                  "다른 계정이 우리 조직 계정이어도 외부로 봄(조직 계정 목록을 모름)"],
        "fp": ["정적 웹사이트 호스팅 버킷처럼 일부러 공개한 경우"],
        "first": "공개가 의도한 것인지 확인하고, 아니면 버킷의 퍼블릭 액세스 차단을 켠다.",
    },
    "CT_SNAPSHOT_SHARE": {
        "logs": "CloudTrail",
        "when": "ModifySnapshotAttribute(createVolumePermission) 또는 ModifyImageAttribute(launchPermission) 호출, "
                "RDS ModifyDB(Cluster)SnapshotAttribute로 우리 계정이 아닌 계정·all에 복원 권한을 준 호출",
        "blind": ["공유 대상이 우리 조직 계정인지 외부 계정인지 구별하지 않음",
                  "스냅샷을 다른 계정으로 복사(CopySnapshot)하는 것은 보지 않음"],
        "fp": ["조직 안 다른 계정으로의 정상 백업 공유"],
        "first": "공유 대상 계정 ID를 확인하고, 모르는 계정이면 공유를 취소한다.",
    },
    "CT_SECRET_ACCESS": {
        "logs": "CloudTrail",
        "when": "같은 주체가 10분 안에 서로 다른 비밀값 5개 이상을 성공적으로 읽음(Secrets Manager GetSecretValue, "
                "SSM GetParameter(s) 복호화, 인스턴스 시작 스크립트(userData) 조회). "
                "GetParameters 한 번에 이름이 여러 개면 이름마다 1개로 센다. BatchGetSecretValue 성공, EC2 GetPasswordData(Windows 관리자 암호) 호출은 1건으로도",
        "blind": ["천천히(10분에 4개 이하) 읽으면 걸리지 않음",
                  "앱 자신의 역할로 평소 읽던 비밀값을 공격자가 읽으면 구별하지 못함"],
        "fp": ["배포·시작 때 여러 설정 값을 한꺼번에 읽는 앱. 그 역할을 정상 작업 목록에 넣는다"],
        "first": "읽힌 비밀값 목록을 보고 모두 교체(rotate)한다. 읽은 주체의 키를 의심한다.",
    },
    "CT_INSTANCE_EXEC": {
        "logs": "CloudTrail",
        "when": "SSM SendCommand·StartSession, EC2 Instance Connect·직렬 콘솔로 SSH 키 밀어넣기, "
                "ModifyInstanceAttribute로 시작 스크립트(userData) 바꾸기 호출 1건(성공·실패 모두)",
        "blind": ["명령 내용은 CloudTrail에 남지 않음(SSM 실행 기록이나 서버 로그 필요)",
                  "SSH 키를 서버 안에서 직접 추가한 것은 보지 않음"],
        "fp": ["운영자의 정상 SSM 접속·패치 명령. 이 규칙만 걸린 사건은 '판단 불가'로 두고, 우리 팀 확인(logsight team)으로 뺀다",
               "공방전(개발 데이터)에서 블루팀의 SSM 명령 약 260건이 걸림 [측정]"],
        "first": "어느 인스턴스에 무엇을 했는지 확인하고, 모르는 접속이면 그 주체의 키를 막고 인스턴스를 격리한다.",
    },
    "CT_SERVERLESS_CHANGE": {
        "logs": "CloudTrail",
        "when": "Lambda 함수 생성·코드 바꾸기, 레이어를 붙이는 설정 변경, 다른 계정·모두(*)에 호출 권한 주기, "
                "SageMaker 노트북 시작 스크립트(lifecycle config) 만들기·바꾸기 1건",
        "blind": ["함수 환경 변수만 바꾸는 것은 보지 않음(함수 URL 공개는 CT_RESOURCE_PUBLIC이 봄)",
                  "Glue·ECS 작업 정의 변경은 보지 않음"],
        "fp": ["배포 파이프라인의 정상 배포가 자주 걸린다. 이 규칙만 걸린 사건은 '판단 불가'로 두고, 배포 역할을 정상 작업 목록에 넣는다"],
        "first": "바뀐 함수와 바꾼 주체를 확인한다. 배포가 아니면 이전 버전으로 되돌리고 그 주체의 키를 막는다.",
    },
    "CT_DATA_DESTRUCTION": {
        "logs": "CloudTrail(S3 삭제·암호화는 S3 데이터 이벤트 필요)",
        "when": "같은 주체가 10분 안에 S3 객체·AMI·스냅샷·버킷 삭제 20건 이상, 또는 DeleteObjects(일괄 삭제) 3회 이상, "
                "또는 고객 키(SSE-C)로 객체 5개 이상 다시 쓰기. 버킷 버전 관리 중지, KMS 키 삭제 예약·끄기, "
                "백업 지점·보관함 삭제, 마지막 스냅샷 없이 RDS 삭제, 다른 계정의 KMS 키로 S3 객체 다시 쓰기(SSE-KMS)·"
                "EBS 볼륨 만들기·스냅샷·이미지·RDS 스냅샷 복사는 1건으로도",
        "blind": ["S3 데이터 이벤트가 꺼져 있으면 객체 삭제·암호화를 볼 수 없음",
                  "DeleteObjects 한 번에 지운 객체 개수는 세지 않음(CloudTrail 기록에 객체 목록이 남는지 확인하지 못해 호출 횟수로만 셈)"],
        "fp": ["수명 주기·정리 작업의 정상 대량 삭제, 키 교체 뒤 옛 키 삭제 예약"],
        "first": "삭제·암호화를 한 주체의 키를 바로 막고, 버전 관리·백업에서 복구할 수 있는지 확인한다.",
    },
    "CT_ACCOUNT_SECURITY": {
        "logs": "CloudTrail",
        "when": "MFA 장치 끄기·삭제(DeactivateMFADevice, DeleteVirtualMFADevice), 계정 비밀번호 정책 바꾸기·삭제, "
                "SAML 공급자 삭제, 다른 조직의 초대 수락(organizations AcceptHandshake) 1건",
        "blind": ["콘솔 로그인 연속 실패, MFA 단계 실패, 여러 IP 동시 로그인은 보지 않음 [측정]"],
        "fp": ["MFA 장치를 바꾸는 직원의 정상 작업(끄고 새로 등록)"],
        "first": "누가 바꿨는지 확인하고 MFA를 다시 켠다. 본인이 아니면 그 계정의 비밀번호와 키를 바꾼다.",
    },
    "CT_CONSOLE_BRUTE": {
        "logs": "CloudTrail(signin)",
        "when": "같은 IP 또는 같은 사용자의 콘솔 로그인 실패(responseElements.ConsoleLogin=Failure) 10분 안에 5건 이상. "
                "그 뒤 30분 안에 성공이 있으면 심각도 높음. "
                "한 IP가 30분 안에 서로 다른 사용자 3명 이상에게 실패(5건 미만이라도)하면 비밀번호 스프레이로 봄",
        "blind": ["IP와 사용자를 모두 바꿔 가며 천천히 시도하는 분산 대입(IP마다 사용자 2명 이하)",
                  "없는 사용자 이름의 실패는 AWS가 이름을 가려(HIDDEN_DUE_TO_SECURITY_REASONS) IP로만 묶임"],
        "fp": ["비밀번호를 잊은 직원의 반복 실패"],
        "first": "그 사용자에게 MFA를 켜고 비밀번호를 바꾼다. 성공한 로그인 뒤 무엇을 했는지 같은 사건에서 본다.",
    },
    "CT_CONSOLE_NO_MFA": {
        "logs": "CloudTrail",
        "when": "ConsoleLogin 성공이고 MFAUsed가 No",
        "blind": ["콘솔 로그인 연속 실패(비밀번호 대입)는 보지 않음 [측정]"],
        "fp": ["MFA를 아직 안 건 직원의 정상 로그인. 그 자체로는 공격이 아니라 위험한 습관"],
        "first": "그 계정에 MFA를 건다. 로그인 IP가 평소와 다르면 비밀번호를 바꾼다.",
    },
    "CT_UNTRUSTED_IP": {
        "logs": "CloudTrail + 설정(trusted_ips)",
        "when": "trusted_ips가 있을 때, IAM 사용자·루트의 호출이 목록 밖 IP에서 옴",
        "blind": ["trusted_ips를 적지 않으면 꺼져 있음",
                  "역할(AssumedRole) 세션은 보지 않음"],
        "fp": ["재택·출장·모바일 회선. 목록을 넓게 적거나 VPN 대역을 넣는다"],
        "first": "그 IP가 우리 직원 것인지 확인하고, 아니면 키를 비활성화한다.",
    },
    "CT_INSTANCE_CRED_OUTSIDE": {
        "logs": "CloudTrail + 설정(instances)",
        "when": "설정에 적힌 인스턴스의 역할 자격증명이 그 인스턴스의 공인·사설 IP가 아닌 곳에서 쓰임",
        "blind": ["instances 목록이 없으면 꺼져 있음(대신 CT_INSTANCE_CRED_MULTI_IP가 동작)",
                  "NAT·VPC 엔드포인트를 거치면 출발지 IP가 바뀌어 판단이 어려움"],
        "fp": ["NAT 게이트웨이 IP를 instances에 적지 않은 경우"],
        "first": "인스턴스 역할 세션을 무효화(권한 회수)하고, 메타데이터 서비스를 IMDSv2로 바꾼다.",
    },
    "CT_INSTANCE_CRED_MULTI_IP": {
        "logs": "CloudTrail",
        "when": "같은 인스턴스의 역할 자격증명이 서로 다른 공인 IP 2곳 이상에서 쓰임(가장 많이 쓴 IP를 정상으로 봄)",
        "blind": ["공격자가 가장 많이 썼다면 정상·의심이 뒤바뀜",
                  "사설 IP 호출은 세지 않음"],
        "fp": ["오토스케일링·여러 NAT 출구. 신원 확인(GetCallerIdentity)만 있으면 '판단 불가'로 낮춤"],
        "first": "의심 IP가 우리 것인지 확인하고, 아니면 역할 세션을 무효화한다.",
    },
    # ------------------------------------------------------------------ CloudTrail 시간창
    "CT_ACCESS_DENIED_BURST": {
        "logs": "CloudTrail",
        "when": "같은 공인 IP에서 10분 안에 AccessDenied·UnauthorizedOperation 오류 5건 이상",
        "blind": ["거부가 2~4건이면 걸리지 않음 [측정]",
                  "IP를 바꿔 가며 나눠 시도하면 걸리지 않음",
                  "AssumeRole 실패를 대량으로 시도하는 역할 이름 대입은 오류 코드가 달라 보지 않음 [측정]"],
        "fp": ["권한이 부족한 자동화 도구(모니터링·백업)의 반복 실패. 그 도구 계정을 정상 작업 목록에 넣는다"],
        "first": "어떤 키로 무엇을 시도했는지 보고, 모르는 IP면 그 키를 비활성화한다.",
    },
    "CT_DISCOVERY_BURST": {
        "logs": "CloudTrail",
        "when": "같은 공인 IP에서 10분 안에 정해진 목록 조회 API(ListUsers, DescribeInstances, DescribeInstanceAttribute, "
                "ListSecrets, SES 조회, CloudWatch 로그 그룹 목록·로그 검색(FilterLogEvents), "
                "GetConsoleOutput, Bedrock 모델 목록·호출 로그 설정 조회 등 34종) 중 4종 이상",
        "blind": ["목록에 없는 조회 API, 한 가지 API만 반복하는 조회는 보지 않음",
                  "천천히(10분에 3종 이하) 조회하면 걸리지 않음"],
        "fp": ["보안 점검 도구·콘솔 화면 열기·연동 계정(예: SIEM 수집 계정)의 정기 조회 [측정]"],
        "first": "조회한 계정과 IP를 확인한다. 조회 뒤 변경·생성이 이어졌는지 같은 사건에서 본다.",
    },
    "CT_S3_BULK_READ": {
        "logs": "CloudTrail(S3 데이터 이벤트)",
        "when": "같은 공인 IP에서 10분 안에 서로 다른 GetObject 성공 20건 이상",
        "blind": ["S3 데이터 이벤트를 켜지 않으면 기록 자체가 없음(가장 흔한 경우)",
                  "DataSync·Batch·복제로 옮기는 것은 GetObject가 아니라 보지 않음 [측정]"],
        "fp": ["백업·분석 작업의 정상 대량 읽기"],
        "first": "읽은 객체 목록과 크기를 확인하고, 모르는 IP면 키를 비활성화한다.",
    },
    "CT_RUN_INSTANCES_BURST": {
        "logs": "CloudTrail",
        "when": "같은 공인 IP에서 30분 안에 RunInstances 성공 5건 이상(실패는 권한 거부 규칙이 맡음)",
        "blind": ["모두 실패한 대량 생성 시도는 이 규칙이 아니라 권한 거부 규칙으로만 보임 [측정]",
                  "Lambda·ECS로 자원을 쓰는 경우는 보지 않음"],
        "fp": ["오토스케일링·배포 파이프라인의 정상 생성"],
        "first": "생성된 인스턴스를 멈추고 종류(고성능 GPU 등)와 리전을 확인한다.",
    },
    "CT_RESOURCE_PUBLIC": {
        "status": "experimental",
        "logs": "CloudTrail",
        "when": "RDS 생성·변경·복원에서 publiclyAccessible=true, DB 보안 그룹에 0.0.0.0/0·::/0 허용, "
                "CodeBuild 프로젝트를 PUBLIC_READ로 전환, KMS 키 정책이 다른 계정·*을 허용(정책이 문자열로 들어 있어도, Principal {AWS: *} 꼴도), "
                "Lambda 함수 URL을 인증 없이(authType NONE) 열기, RAM 자원 공유에 다른 계정 넣기, "
                "다른 계정 VPC와 피어링 요청(peerOwnerId가 우리 계정이 아님). 1건으로도",
        "blind": ["보안 그룹(EC2 SG)으로 DB 포트를 연 것은 CT_SG_OPENED가 맡음",
                  "공개 상태로 이미 만들어져 있던 자원은 보지 않음(설정 점검이 맡음)"],
        "fp": ["일부러 공개한 시연용 DB·오픈소스 빌드 프로젝트"],
        "first": "공개가 의도한 것인지 확인하고, 아니면 공개 설정을 끄고 DB 비밀번호를 바꾼다.",
    },
    "CT_DEFENSE_IMPAIR": {
        "status": "experimental",
        "logs": "CloudTrail",
        "when": "WAF 웹 ACL 분리·삭제, EBS 기본 암호화 끄기, Bedrock 가드레일 삭제, GuardDuty 신뢰 IP 목록 생성·변경·"
                "보관(ARCHIVE) 필터 생성·관리 계정 분리, Security Hub 표준 끄기, Macie·Inspector 끄기, "
                "인스턴스 메타데이터를 토큰 없이 쓰게 되돌림(ModifyInstanceMetadataOptions httpTokens=optional). 1건으로도",
        "blind": ["WAF 규칙 내용만 바꿔 막지 않게 하는 것은 보지 않음",
                  "기록 끄기(CloudTrail·Flow Logs 등)는 CT_LOGGING_TAMPER가 맡음"],
        "fp": ["배포 도구(Terraform 등)가 자원을 다시 만들면서 잠깐 분리·삭제하는 경우. 그 역할을 정상 작업 목록에 넣는다"],
        "first": "누가 왜 껐는지 확인하고 다시 켠다. 같은 주체의 다른 행동을 본다.",
    },
    "CT_DATA_EXPORT": {
        "status": "experimental",
        "logs": "CloudTrail",
        "when": "EC2 CreateInstanceExportTask(VM 이미지를 S3로 내보냄), S3 PutBucketReplication의 대상 계정"
                "(Destination.Account)이 우리 계정이 아님, "
                "트래픽 미러링 세션·대상 만들기(CreateTrafficMirrorSession·Target). 1건으로도",
        "blind": ["대상 계정을 적지 않은 복제 설정은 버킷 주인을 몰라 보지 않음",
                  "RDS 스냅샷 내보내기(StartExportTask)는 보지 않음"],
        "fp": ["조직 안 백업 계정으로의 정상 복제"],
        "first": "내보낸 위치·복제 대상 계정을 확인하고, 모르는 곳이면 작업·복제 규칙을 지운다.",
    },
    "CT_KEY_EXPOSED": {
        "status": "experimental",
        "logs": "CloudTrail",
        "when": "AWS가 유출된 액세스 키의 사용자에게 격리 정책(AWSExposedCredentialPolicy_DO_NOT_REMOVE, "
                "AWSCompromisedKeyQuarantine)을 붙임, 또는 User-Agent가 TruffleHog(유출 키가 살아 있는지 확인하는 도구)인 호출. 1건으로도",
        "blind": ["AWS가 발견하지 못한 유출(비공개 저장소, 메신저 등)은 보지 않음",
                  "User-Agent를 바꾼 키 확인 도구는 보지 않음"],
        "fp": ["우리 팀이 직접 TruffleHog로 자기 키를 점검한 경우"],
        "first": "그 키를 바로 비활성화·삭제하고, 키가 노출된 뒤 한 호출을 모두 확인한다.",
    },
    # ------------------------------------------------------------------ VPC Flow / 서버 방화벽
    "VPC_PORT_SCAN": {
        "logs": "VPC Flow Logs 또는 서버 방화벽 로그",
        "when": "같은 외부 IP가 5분 안에 서로 다른 대상 포트 10개 이상(서버 응답 방향 흐름은 뺌). "
                "사내 IP는 웹·서버 로그에서 의심 행동이 잡힌 IP만, 그 행동 앞뒤 6시간 안에서 본다",
        "blind": ["포트 9개 이하만 두드리는 표적 스캔",
                  "출발 포트를 일부러 낮게 고정한 스캔은 응답으로 오인해 뺄 수 있음"],
        "fp": ["외부 서비스와 대량 통신하는 서버(응답 흐름 제외 규칙이 대부분 막음) [측정]"],
        "first": "그 IP가 들어온 포트 중 허용(ACCEPT)된 것이 있는지 본다.",
    },
    "VPC_REMOTE_ADMIN_EXPOSED": {
        "logs": "VPC Flow Logs 또는 서버 방화벽 로그 + 설정(trusted_ips)",
        "when": "외부 IP에서 원격 관리·DB 포트(22, 3389, 23, 445, 1433, 1521, 2375, 3306, 5432, 5900, 6379, 9200, "
                "11211, 27017)로의 접속이 ACCEPT됨(trusted_ips 안의 IP, 서버 응답 방향 흐름은 뺌). "
                "사내 IP는 웹·서버 로그에서 의심 행동이 잡힌 IP만, 그 행동 앞뒤 6시간 안에서 본다",
        "blind": ["표준이 아닌 포트로 바꿔 쓰면(예: SSH 2222) 보지 않음",
                  "접속 허용만 보고 로그인 성공 여부는 SSH 로그가 있어야 앎"],
        "fp": ["인터넷 스캐너가 열린 포트를 두드린 것. 다른 행동이 없으면 '위험 설정'으로 낮춤 [측정]"],
        "first": "관리 포트를 인터넷 전체가 아니라 관리자 IP에만 열어 둔다.",
    },
    # ------------------------------------------------------------------ WAF
    "WAF_SQLI_NOT_BLOCKED": {
        "logs": "AWS WAF",
        "when": "SQL 인젝션 규칙이 걸렸는데(COUNT·라벨) 요청이 허용(ALLOW/COUNT)됨",
        "blind": ["WAF에 SQL 인젝션 규칙 그룹이 없으면 보지 않음"],
        "fp": ["검색어에 따옴표가 든 정상 요청을 관리형 규칙이 오탐한 경우"],
        "first": "그 규칙을 COUNT에서 BLOCK으로 바꾸고, 같은 IP의 다른 요청과 응답 코드를 본다.",
    },
    "WAF_BLOCKED": {
        "logs": "AWS WAF",
        "when": "WAF가 막은(BLOCK) 요청 1건 이상, IP별로 묶음",
        "blind": ["막히지 않고 통과한 공격은 다른 규칙이 맡음"],
        "fp": ["WAF 규칙의 정상 요청 차단. 막혔으므로 피해는 없음(낮음)"],
        "first": "급하지 않다. 같은 IP가 다른 경로로 통과한 요청이 있는지만 본다.",
    },
    # ------------------------------------------------------------------ SSH
    "SSH_BRUTE_FORCE": {
        "logs": "SSH 인증 로그(auth.log)",
        "when": "같은 IP에서 10분 안에 서로 다른 실패 줄 5건 이상(Invalid user 줄 포함, 같은 시도의 중복은 뺌). "
                "같은 계정에 10분 안에 서로 다른 IP 10곳 이상이 실패하면(IP마다 5건 미만) 분산 대입으로 봄",
        "blind": ["IP를 바꿔 가며 천천히(10분에 IP 9곳 이하) 시도하는 분산 대입",
                  "키 인증만 허용한 서버에서의 실패 형식 일부"],
        "fp": ["비밀번호를 잊은 직원의 반복 실패(보통 5건 미만)"],
        "first": "비밀번호 로그인을 끄고 키 인증만 허용한다. 성공한 로그인이 이어졌는지 본다.",
    },
    "SSH_SUCCESS_AFTER_FAIL": {
        "logs": "SSH 인증 로그(auth.log)",
        "when": "같은 IP에서 로그인 성공 직전 30분 안에 실패 2건 이상",
        "blind": ["다른 IP에서 실패하고 새 IP로 성공하면 보지 않음"],
        "fp": ["오타 두 번 뒤 정상 로그인"],
        "first": "그 계정으로 무엇을 했는지 셸 기록을 보고, 모르는 IP면 계정 비밀번호와 키를 바꾼다.",
    },
    # ------------------------------------------------------------------ 서버(auth.log) 권한 상승·계정
    "HOST_PRIV_ESC": {
        "logs": "서버 인증 로그(auth.log, secure)",
        "when": "sudo·su 성공 1건 이상인데 (1) 실행한 계정이 웹 서비스 계정(www-data, apache, nginx, nobody 등)이거나 "
                "(2) sudo 명령이 root 셸을 여는 모양(find -exec, python -c, tar --checkpoint-action, chmod +s, "
                "/etc/shadow·sudoers 덮어쓰기 등)이거나 (3) sudo로 /etc/shadow·/root/.ssh/를 읽거나 "
                "(4) 웹 서비스 계정이 su로 넘어간 계정의 sudo. 계정별로 묶음",
        "blind": ["웹셸이 sudo 없이 커널 취약점 등으로 권한을 올리면 auth.log에 남지 않음",
                  "목록에 없는 이름으로 웹 서비스를 돌리는 서버(예: 직접 만든 app 계정)",
                  "sudo vim 안에서 :!sh 처럼 실행 뒤에 셸로 빠지는 경우는 명령 줄만으로는 보이지 않음(서비스 계정이면 잡힘)"],
        "fp": ["배포 스크립트가 웹 서비스 계정으로 sudo를 쓰도록 만든 서버. 그 계정을 우리 팀으로 확인하면 판정에서 빠짐",
               "관리자가 일부러 find -exec를 sudo로 쓰는 정리 작업"],
        "first": "그 계정의 sudo 권한(sudoers의 NOPASSWD 줄)을 바로 지우고, 같은 시각 웹 로그에서 웹셸 요청을 찾는다.",
    },
    "HOST_PRIV_ESC_FAIL": {
        "logs": "서버 인증 로그(auth.log, secure)",
        "when": "sudo 거부(NOT in sudoers, 비밀번호 틀림)·su 실패. 웹 서비스 계정은 1건부터, 다른 계정은 10분 안에 3건 이상",
        "blind": ["권한이 없는 걸 미리 확인하고(sudo -l) 시도하지 않는 공격자"],
        "fp": ["비밀번호를 세 번 틀린 관리자"],
        "first": "그 계정이 왜 sudo를 시도했는지 본다. 웹 서비스 계정이면 웹셸이 이미 있다고 보고 웹 루트를 점검한다.",
    },
    "HOST_ACCOUNT_CREATED": {
        "logs": "서버 인증 로그(auth.log, secure)",
        "when": "useradd 기록 1건, 또는 sudo로 실행한 useradd·adduser·usermod -aG sudo|wheel·passwd root·sudoers 수정 1건. "
                "설치·부팅 때 생기는 계정은 뺀다: 시스템 UID(1000 미만)에 로그인 셸 없음(nginx·apache 등 패키지 계정), "
                "UID 1000의 클라우드 기본 계정(ec2-user·ubuntu 등 cloud-init). sudo로 만든 것은 빼지 않는다",
        "blind": ["/etc/passwd를 직접 고쳐 계정을 만드는 경우(파일 무결성 점검이 필요)",
                  "SSH 키만 authorized_keys에 넣어 두는 지속성"],
        "fp": ["새 직원 계정을 만드는 정상 작업. 우리 팀 확인이나 정상 작업 목록으로 내림",
               "부팅·패키지 설치 계정은 뺐음 [측정: CTF 리허설의 ec2-user·nginx·apache]"],
        "first": "모르는 계정이면 잠그고(usermod -L), 그 계정의 authorized_keys와 sudo 권한을 확인한다.",
    },
    "GD_FINDING": {
        "logs": "GuardDuty 결과(콘솔 내보내기·EventBridge)",
        "when": "GuardDuty 결과 1건마다 1개. 심각도 7 이상 높음, 4 이상 중간",
        "blind": ["GuardDuty를 켜기 전의 일, ALB·WAF·서버 로그 안의 일은 GuardDuty가 보지 않음"],
        "fp": ["GuardDuty 자체의 오탐. 포트 탐색 결과만 있으면 '위험 설정'으로 낮춤 [측정]"],
        "first": "결과의 대상(인스턴스·키)을 확인하고, 같은 사건에 엮인 다른 로그를 본다.",
    },
    # ------------------------------------------------------------------ 웹서버 로그(웹 모듈)
    "WEBLOG_SQLI": {
        "logs": "웹서버 접근 로그·ALB·WAF(예전 사후 분석 이름 WEB_SQLI_PATTERN)",
        "when": "디코드한 경로+쿼리에 SQL 문맥이 있는 UNION SELECT(앞에 따옴표·괄호·숫자·주석, 또는 뒤에 열 목록·NULL·"
                "FROM·주석), 따옴표 뒤 항상-참 조건·SQL 키워드·주석, 값 끝의 따옴표, "
                "쌓은 질의(;select), sleep(·pg_sleep(·information_schema 등, 또는 따옴표·주석과 함께 SELECT…FROM. "
                "WAF가 막은 요청과 WAF_SQLI_NOT_BLOCKED가 이미 센 IP는 뺀다. 응답 크기로 본 성공 신호를 함께 적는다",
        "blind": ["POST 본문 인젝션", "이중 인코딩을 넘는 난독화"],
        "fp": ["따옴표 없는 일반 문장은 잡지 않도록 좁혀 둠", "값 끝이 따옴표인 검색어(rock')",
               "검색창에 낱말로 친 'union select 1'은 잡지 않도록 좁혀 둠 [측정: CTF 리허설]"],
        "first": "응답 코드와 크기로 성공 여부를 보고, 해당 페이지의 쿼리를 매개변수화한다.",
    },
    "WEBLOG_TRAVERSAL": {
        "logs": "웹서버 접근 로그",
        "when": "경로·쿼리에 ../, ..;/(Tomcat 경로 우회), /etc/passwd, php://filter, /proc/self/, 로그 파일 경로 등",
        "blind": ["응용프로그램이 내부에서 경로를 조합하는 경우(로그에 안 보임)"],
        "fp": ["정상 URL에 ../가 들어가는 일은 드묾"],
        "first": "200 응답이 있었는지 보고, 파일 경로를 입력으로 받는 코드를 막는다.",
    },
    "WEBLOG_RFI": {
        "logs": "웹서버 접근 로그",
        "when": "쿼리 값이 http(s)://·ftp://로 시작. 우리 사이트 이름(own_hosts)으로 돌아오는 주소는 뺀다"
                "(localhost·루프백·내부망 IP는 빼지 않음)",
        "blind": ["주소를 인코딩·축약한 경우 일부"],
        "fp": ["리다이렉트·공유 기능처럼 바깥 URL을 값으로 받는 정상 페이지(우리 사이트 주소는 이미 뺀다)"],
        "first": "그 매개변수가 파일 포함에 쓰이는지 코드를 확인하고, allow_url_include를 끈다.",
    },
    "WEBLOG_CMD_INJECTION": {
        "logs": "웹서버 접근 로그",
        "when": "쿼리에 ;id, |cat, `…`, $(…), &&whoami, wget http 등 또는 base64로 감춘 셸 명령",
        "blind": ["POST 본문으로 보낸 명령"],
        "fp": ["프로그래밍 질문 게시판처럼 명령어 문자열을 정상으로 주고받는 사이트"],
        "first": "서버에서 그 시각 이후 실행된 프로세스와 새 파일을 확인한다.",
    },
    "WEBLOG_XSS": {
        "logs": "웹서버 접근 로그",
        "when": "경로·쿼리에 <script, javascript:, onerror=, onload=, <img src= 등",
        "blind": ["저장형 XSS의 실행 시점(다른 사용자 브라우저)은 로그에 없음"],
        "fp": ["HTML 편집기에서 보내는 정상 요청"],
        "first": "출력 이스케이프를 점검한다. 관리자 쿠키 탈취로 이어졌는지 관리자 접근 기록을 본다.",
    },
    "WEBLOG_SCANNER": {
        "logs": "웹서버 접근 로그",
        "when": "User-Agent에 sqlmap, nikto, nmap, nuclei, wpscan, gobuster 등 알려진 도구 이름(신뢰 IP 제외)",
        "blind": ["User-Agent를 브라우저로 바꾼 도구"],
        "fp": ["우리 팀의 정기 점검. 그 IP를 신뢰 목록에 넣는다"],
        "first": "급하지 않다. 같은 IP의 공격 패턴 요청이 성공했는지 본다.",
    },
    "WEBLOG_ENUM_404": {
        "logs": "웹서버 접근 로그·ALB·WAF(예전 사후 분석 이름 WEB_PATH_PROBE)",
        "when": "같은 IP가 5분 안에 서로 다른 경로 15개 이상에서 404/403(신뢰 IP 제외)",
        "blind": ["느린 열거"],
        "fp": ["검색엔진 봇이 옛 링크를 도는 경우"],
        "first": "급하지 않다. 같은 IP가 200을 받은 경로를 본다.",
    },
    "WEBLOG_SENSITIVE_FILE": {
        "logs": "웹서버 접근 로그 + 사이트 프로필(sensitive_files)",
        "when": "경로에 .env, wp-config.php, id_rsa, .git/config 등 프로필의 민감 파일 이름. 프로필과 상관없이 "
                "정보 노출 화면(/actuator/env·heapdump 등, phpinfo.php, /server-status, .DS_Store, web.config, "
                "/debug/pprof, _profiler 등)도",
        "blind": ["프로필에 없는 민감 파일 이름"],
        "fp": ["404로 끝난 탐색은 피해가 없음(백업 노출은 별도 규칙)"],
        "first": "그 요청이 200이었는지 보고, 200이면 들어 있던 비밀을 모두 바꾼다.",
    },
    "WEBLOG_WEBSHELL_ACCESS": {
        "logs": "웹서버 접근 로그",
        "when": "스크립트 파일에 cmd=·exec= 같은 명령 인자(해시 같은 값·숫자만 있는 값 제외), 또는 c99·wso 같은 웹셸 이름, 응답이 404가 아님. "
                "짧고 흔한 인자(c=·run=)는 값이 명령처럼 생겼을 때만(셸 기호 ;|`$( &&, /usr/·/bin/ 같은 시스템 경로, "
                "공백이 든 명령어, id·whoami·ls 같은 단독 명령)",
        "blind": ["흔한 이름(up.php 등)에 명령 인자 없이 POST로만 쓰는 웹셸 — 업로드 실행 규칙·파일 검사로 보완"],
        "fp": ["cmd= 인자를 정상으로 쓰는 앱(값이 해시이거나 숫자만이면 제외)",
               "c=·run=에 낱말 값(category.php?c=mouse, report.php?run=weekly)은 잡지 않도록 좁혀 둠 [측정: CTF 리허설]"],
        "first": "그 파일을 서버에서 찾아 격리하고, 처음 올라온 시각 전후 요청을 본다.",
    },
    "WEBLOG_UPLOAD_EXEC": {
        "logs": "웹서버 접근 로그 + 사이트 프로필(upload_dirs)",
        "when": "업로드 폴더(/uploads 등) 안의 .php·.jsp·.asp 같은 스크립트 요청",
        "blind": ["업로드 폴더 이름이 프로필·기본값과 다르면 보지 않음"],
        "fp": ["업로드 폴더 안에 일부러 둔 스크립트(드묾)"],
        "first": "업로드 폴더에서 스크립트 실행을 막고, 그 파일을 격리한다.",
    },
    "WEBLOG_AUTH_BRUTE": {
        "logs": "웹서버 접근 로그 + 사이트 프로필(login_paths·admin_paths)",
        "when": "같은 IP가 10분 안에 로그인 경로(WordPress xmlrpc.php 포함)로 POST 10건 이상. "
                "같은 로그인 경로에 10분 안에 서로 다른 IP 10곳 이상이 리다이렉트가 아닌 응답(실패) 30건 이상이면 크리덴셜 스터핑으로 봄",
        "blind": ["로그인 경로가 프로필·기본값과 다르면 보지 않음", "아주 천천히 나눠서 하는 분산 대입(10분에 30건 미만)",
                  "xmlrpc.php 한 요청 안에 든 비밀번호 개수는 본문이라 세지 못함"],
        "fp": ["여러 사용자가 한 NAT IP를 공유하는 회사·학교"],
        "first": "로그인 시도 제한과 잠금을 켜고, 성공한 로그인이 이어졌는지 본다.",
    },
    "WEBLOG_AUTH_SUCCESS_AFTER_FAIL": {
        "logs": "웹서버 접근 로그",
        "when": "같은 IP의 로그인 POST 중 실패 응답 5건 이상 뒤 리다이렉트(301·302·303) 응답",
        "blind": ["실패와 성공 응답 코드가 같은 앱(둘 다 200)"],
        "fp": ["실패해도 리다이렉트하는 앱. 사이트 프로필로 로그인 경로를 좁힌다"],
        "first": "그 계정 비밀번호를 바꾸고, 로그인 뒤 한 작업을 본다.",
    },
    "WEBLOG_CODE_IN_HEADER": {
        "logs": "웹서버 접근 로그",
        "when": "User-Agent·Referer에 <?php, eval(, base64_decode(, system($_ 등 실행 코드",
        "blind": ["로그에 남지 않는 다른 헤더"],
        "fp": ["거의 없음"],
        "first": "그 로그 파일을 웹에서 열 수 있는 경로(LFI)가 있는지 확인한다.",
    },
    "WEBLOG_ADMIN_ACCESS": {
        "logs": "웹서버 접근 로그 + 사이트 프로필(admin_paths·trusted_ips)",
        "when": "신뢰 IP가 아닌 곳에서 관리자 영역(admin_paths 중 로그인 화면이 아닌 것: /admin, /wp-admin, "
                "/manager/html 등) 아래 경로에 2xx, 또는 관리자 로그인 302. trusted_ips를 적지 않았으면 "
                "공인 IP이거나, 내부망 IP는 같은 IP의 다른 공격 신호 앞뒤 1시간 안일 때만",
        "blind": ["admin_paths에 적지 않은 관리자 경로",
                  "trusted_ips가 비었을 때, 내부망에서 다른 공격 신호 없이 도난 계정으로 들어온 관리자 접근",
                  "trusted_ips가 비었을 때, 내부망 IP가 공격 신호와 1시간 넘게 떨어져 관리자 화면에 들어온 것"],
        "fp": ["재택 관리자. trusted_ips에 넣는다"],
        "first": "그 IP가 관리자 것인지 확인하고, 아니면 관리자 비밀번호와 세션을 바꾼다.",
    },
    "WEBLOG_SSRF": {
        "logs": "웹서버 접근 로그",
        "when": "url=·src=·callback= 같은 인자에 127.0.0.1, localhost, 169.254.169.254, 사설 대역 주소, "
                "또는 gopher://·dict://·ldap://·tftp://·file:// 스킴",
        "blind": ["사설 대역을 10진수·IPv6로 바꾼 우회(메타데이터 주소의 우회는 WEBLOG_SSRF_IMDS가 봄)", "POST 본문의 주소"],
        "fp": ["내부 주소를 일부러 받는 관리 도구"],
        "first": "메타데이터 서비스를 IMDSv2로 바꾸고, 그 시각 이후 인스턴스 역할 키 사용을 CloudTrail에서 본다.",
    },
    "WEBLOG_SSRF_IMDS": {
        "logs": "웹서버 접근 로그",
        "when": "요청 인자에 인스턴스 메타데이터 주소(169.254.169.254, fd00:ec2::254, metadata.google.internal, "
                "100.100.100.200, 10진수 2852039166·16진수·8진수·::ffff: 표기)가 있고 응답이 4xx가 아님. iam/security-credentials·user-data 경로에 2xx면 "
                "'역할 키가 나갔을 수 있음'을 덧붙임. 같은 요청은 WEBLOG_SSRF로도 잡힘",
        "blind": ["주소를 POST 본문으로 보낸 SSRF(접근 로그에 본문이 없음). CloudTrail의 서버 역할 키 외부 사용"
                  "(CT_INSTANCE_CRED_OUTSIDE)으로 뒤 단계를 본다", "짧은 URL·DNS 이름(내 도메인이 169.254.169.254를 가리키게 하는 것)으로 바꾼 우회"],
        "fp": ["메타데이터를 일부러 보여 주는 관리 도구(드묾)"],
        "first": "IMDSv2를 강제하고, 그 서버 역할의 임시 키를 무효화한 뒤 CloudTrail에서 그 역할의 외부 사용을 본다.",
    },
    "WEBLOG_ROBOTS_HIDDEN": {
        "status": "experimental",
        "logs": "웹서버 접근 로그",
        "when": "robots.txt를 2xx로 읽은 IP가 30분 안에, robots.txt를 먼저 읽지 않은 다른 사용자는 아무도 가지 않은 "
                "경로(첫 마디 기준)에 2xx. robots.txt를 읽지 않은 사용자가 3 IP 이상일 때만, 정적 파일·검색엔진 봇은 뺌",
        "blind": ["robots.txt 없이 추측·사전 대입으로 찾은 숨은 경로(WEBLOG_ENUM_404가 일부 봄)",
                  "사용자가 적은 사이트(3 IP 미만)", "robots.txt를 읽은 지 30분이 지나 접근한 것"],
        "fp": ["robots.txt를 읽는 검색엔진 외 수집 봇이 인기 없는 페이지를 연 것",
               "새로 연 페이지를 처음 방문한 사용자가 우연히 robots.txt도 읽은 경우"],
        "first": "그 경로가 무엇인지 확인한다. 숨겨야 할 자원이면 robots.txt가 아니라 인증으로 막는다.",
    },
    "WEBLOG_OPEN_REDIRECT": {
        "logs": "웹서버 접근 로그",
        "when": "next=·return=·returnUrl=·redirect=·redirect_uri=·goto= 같은 인자에 외부 http(s) 주소, "
                "//evil.example·/\\evil.example 같은 스킴 생략 주소",
        "blind": ["인자 이름이 목록에 없는 리다이렉트", "주소를 인코딩을 두 번 해 숨긴 경우"],
        "fp": ["외부 결제·로그인 연동으로 정상 리다이렉트"],
        "first": "리다이렉트 대상을 허용 목록으로 제한한다.",
    },
    "WEBLOG_IDOR_ENUM": {
        "logs": "웹서버 접근 로그·ALB·WAF(예전 사후 분석 이름 WEB_OBJECT_ENUM)",
        "when": "(1) 같은 IP가 5분 안에 사이트 프로필·env의 private_object_paths(예: /order.php, /api/orders/{id})에서 "
                "서로 다른 객체 10건 이상 성공 열람(높음, 경로를 적지 않으면 끔), 또는 "
                "(2) 같은 IP가 같은 API의 서로 다른 객체 번호 5개 이상에 10분 안에 403/404(막힌 시도라 중간)",
        "blind": ["(1)은 private_object_paths를 적어야 동작", "(2)는 남의 객체 열람에 성공(200)한 경우를 보지 않음"],
        "fp": ["주문 목록을 넘겨 보는 관리자", "지워진 객체 링크를 여러 번 누른 사용자"],
        "first": "같은 IP가 200을 받은 객체 번호가 있는지 보고, 그 페이지·API의 소유자 확인 로직을 점검한다.",
    },
    "WEBLOG_ADMIN_FORGED": {
        "logs": "웹서버 접근 로그",
        "when": "관리자 페이지 2xx가 있는 IP에 같은 로그 안의 로그인(login.php POST→302) 기록이 없음",
        "blind": ["로그인 경로가 login.php가 아닌 앱"],
        "fp": ["로그 기간 전에 로그인해 세션이 남아 있던 관리자"],
        "first": "관리자 세션·쿠키 서명 키를 바꾼다.",
    },
    "WEBLOG_CSRF_SUSPECT": {
        "logs": "웹서버 접근 로그 + 사이트 프로필(own_hosts)",
        "when": "관리자 경로로의 POST에 다른 사이트 Referer",
        "blind": ["Referer를 보내지 않는 브라우저·설정"],
        "fp": ["own_hosts에 우리 도메인을 적지 않은 경우"],
        "first": "관리자 작업에 CSRF 토큰을 넣는다.",
    },
    "WEBLOG_BACKUP_LEAK": {
        "logs": "웹서버 접근 로그",
        "when": "backup·dump·.sql·.bak·.zip·.tar.gz·/.git/ 경로를 내려받는 요청(GET·POST)이 200으로 응답. "
                "WebDAV로 올리기·살피기·지우기(PUT·PROPFIND·DELETE)와 파일 공유 앱(Nextcloud·ownCloud의 "
                "/remote.php/dav·webdav, /apps/files, 공유 링크 내려받기)에서 받는 것은 빼고 본다",
        "blind": ["다른 이름의 백업 파일", "훔친 계정으로 파일 공유 앱에서 내려받는 것(로그인한 사용자의 정상 내려받기와 구별하지 않음)", "WebDAV COPY·MOVE로 공개 경로에 옮긴 뒤 내려받으면 내려받는 요청만 잡힌다"],
        "fp": ["일부러 내려받게 한 압축 파일"],
        "first": "그 파일을 웹 루트에서 치우고, 안에 든 비밀번호·키를 모두 바꾼다.",
    },
    "WEBLOG_DIR_LISTING": {
        "logs": "웹서버 접근 로그 + 사이트 프로필(upload_dirs)",
        "when": "업로드 폴더 경로(끝이 /)에 GET 200",
        "blind": ["업로드 폴더가 아닌 곳의 목록 공개"],
        "fp": ["폴더 주소에 index 페이지가 있는 경우"],
        "first": "웹서버의 디렉터리 목록 기능을 끈다.",
    },
    "WEBLOG_EXPLOIT_PROBE": {
        "logs": "웹서버 접근 로그",
        "when": "User-Agent·Referer에 ${jndi:(Log4Shell), () { :; }(Shellshock) 같은 공격 문자열. "
                "경로·인자에 ${jndi:, class.module.classLoader(Spring4Shell), %{#·${#(OGNL) 같은 문자열",
        "blind": ["접근 로그에 남지 않는 다른 헤더·본문에 넣은 공격 문자열"],
        "fp": ["거의 없음. 대부분 무차별 스캐너"],
        "first": "해당 취약 버전을 쓰는지 확인한다. 쓰지 않으면 급하지 않다.",
    },
    "WEBLOG_EXPLOIT_5XX": {
        "logs": "웹서버 접근 로그",
        "when": "공격 패턴 요청에 500대 응답",
        "blind": ["오류를 200으로 감추는 앱"],
        "fp": ["이상한 입력에 앱이 원래 500을 내는 경우"],
        "first": "같은 시각 웹 오류 로그를 보고 어떤 코드가 깨졌는지 확인한다.",
    },
    "WEBLOG_LARGE_EXFIL": {
        "logs": "웹서버 접근 로그 + 사이트 프로필(large_response_bytes)",
        "when": "공격 패턴 요청 또는 관리자 경로 요청이 200이고 응답이 large_response_bytes(기본 50,000바이트) 이상",
        "blind": ["작게 나눠 여러 번 가져가는 유출"],
        "fp": ["원래 큰 관리자 페이지(대시보드)"],
        "first": "그 응답에 어떤 데이터가 담겼는지 같은 요청을 재현해 확인한다.",
    },
    # ------------------------------------------------------------------ 2026-11-29 탐지 범위 보강
    "CT_RESOURCE_HIJACK": {
        "logs": "CloudTrail(관리 이벤트)",
        "status": "experimental",
        "when": "Bedrock 모델 사용 신청·약정(PutUseCaseForModelAccess, CreateFoundationModelAgreement, "
                "PutFoundationModelEntitlement), SES 발송 재개(UpdateAccountSendingEnabled enabled=true)·운영 전환 신청"
                "(PutAccountDetails), SNS 문자 설정(SetSMSAttributes)·샌드박스 번호 등록·확인 1건",
        "blind": ["Bedrock 모델 호출(InvokeModel 등) 자체는 정상 앱과 구별할 기준이 없어 보지 않음(호출 로그 설정 조회는 CT_DISCOVERY_BURST 목록에 있음)",
                  "SES 발송(SendEmail 등)은 데이터 이벤트라 켜야 남고, SMTP로 보낸 메일은 CloudTrail에 아예 남지 않음(AWS SES 문서)",
                  "SNS로 전화번호에 바로 보낸 문자는 CloudTrail에 남지 않음(AWS SNS 문서: AWS::SNS::PhoneNumber는 기록 안 됨)"],
        "fp": ["실제로 Bedrock·SES·SNS 문자를 쓰기 시작하는 팀의 정상 설정. 이 규칙만 걸린 사건은 '판단 불가'로 둔다"],
        "first": "그 기능을 쓰기로 한 사람이 있는지 확인한다. 없으면 호출한 키를 막고 Bedrock·SES·SNS 사용량과 요금을 본다.",
    },
    "CT_CROSS_ACCOUNT": {
        "logs": "CloudTrail + environment.json(trusted_accounts, 선택)",
        "status": "experimental",
        "when": "userIdentity.type이 AWSAccount이고 그 계정 번호가 기록의 recipientAccountId(우리 계정)와 다른 호출 1건"
                "(역할 맡기 AssumeRole, 버킷 정책으로 허용된 S3 접근 등, 성공·실패 모두). trusted_accounts에 적은 계정은 뺌",
        "blind": ["외부 계정의 S3 객체 접근은 S3 데이터 이벤트를 켜야 기록에 남음",
                  "외부 계정이 우리 역할을 맡은 뒤의 호출은 우리 역할(AssumedRole)로 남아 이 규칙이 아닌 다른 규칙이 봄"],
        "fp": ["협력사·우리 조직의 다른 계정·보안 도구(감사 SaaS)가 맡는 역할. trusted_accounts에 적는다"],
        "first": "그 계정이 누구 것인지 확인하고, 모르는 계정이면 맡은 역할의 신뢰 정책에서 뺀다.",
    },
    "CT_UNUSED_REGION": {
        "logs": "CloudTrail + environment.json(regions, 선택)",
        "status": "experimental",
        "when": "account EnableRegion(꺼진 리전 켜기) 1건. regions를 적었으면, 그 밖 리전에서 EC2·Lambda·ECS·EKS·SageMaker·"
                "Bedrock·Glue·RDS·Lightsail·Batch·Beanstalk·ECR의 쓰기 호출(Describe·Get·List 등 읽기 제외)이 성공한 것 1건",
        "blind": ["regions를 적지 않으면 리전 켜기만 봄(기본으로 켜져 있는 리전에서 몰래 쓰는 것은 못 봄)",
                  "그 리전의 CloudTrail을 모으지 않으면(단일 리전 추적) 기록이 없음"],
        "fp": ["새 리전으로 서비스를 넓히는 정상 작업. regions를 고친다"],
        "first": "그 리전에 무엇이 만들어졌는지 보고, 모르는 자원이면 멈추고 만든 키를 막는다.",
    },
    "CT_ACCOUNT_LOCKOUT": {
        "logs": "CloudTrail",
        "status": "experimental",
        "when": "같은 주체가 10분 안에 IAM DeleteUser·DeleteLoginProfile·DeleteRole·DeleteAccessKey 성공 5건 이상",
        "blind": ["비밀번호만 바꿔 관리자를 내쫓는 것(UpdateLoginProfile)은 CT_IAM_PERSISTENCE가 1건 단위로 봄",
                  "천천히(10분에 4건 이하) 지우면 걸리지 않음"],
        "fp": ["퇴사자·안 쓰는 역할 정리, Terraform destroy 같은 대량 정리"],
        "first": "지운 주체의 키를 막고, 남은 관리자 계정으로 로그인할 수 있는지 확인한다. 루트 계정 복구 수단도 확인한다.",
    },
    "CT_KEY_MULTI_IP": {
        "logs": "CloudTrail",
        "status": "experimental",
        "when": "인스턴스 역할이 아닌 같은 액세스 키(IAM 사용자 키·역할 세션)가 10분 안에 서로 다른 공인 IPv4 2곳 이상에서 쓰임"
                "(trusted_ips 안의 IP, AWS 서비스가 대신 부른 호출은 뺌). 믿을 IP를 적지 않은 계정에서도 키 도난을 보려는 규칙",
        "blind": ["공격자가 키를 훔친 뒤 원래 주인이 그 시간에 쓰지 않으면 IP가 하나뿐이라 걸리지 않음(trusted_ips를 적으면 CT_UNTRUSTED_IP가 봄)",
                  "IPv6 주소는 보지 않음"],
        "fp": ["여러 공인 IP를 번갈아 쓰는 NAT·모바일 망·VPN, 사무실과 CI가 같은 키를 쓰는 경우. 그래서 시험 중(experimental)으로 둠"],
        "first": "두 IP가 우리 것인지 확인하고, 아니면 그 키를 비활성화한다.",
    },
    "VPC_LATERAL_SCAN": {
        "logs": "VPC Flow Logs 또는 서버 방화벽 로그",
        "status": "experimental",
        "when": "사내(사설) IP가 5분 안에 다른 사내 주소의 서로 다른 (IP, 포트) 15곳 이상으로 접속했다가 거부(REJECT)됨",
        "blind": ["허용된 접속만으로 훑으면(보안 그룹이 다 열려 있으면) 거부가 없어 걸리지 않음",
                  "같은 서브넷 안 통신이 기록에 없는 구성"],
        "fp": ["취약점 스캐너·자산 탐색 도구를 사내에서 돌리는 경우. 그 IP를 정상 작업 목록에 넣는다"],
        "first": "그 사내 IP가 어느 서버인지 찾아, 그 서버에서 다른 공격 흔적(웹셸·SSH 로그인)을 본다.",
    },
    "VPC_MINING_POOL": {
        "logs": "VPC Flow Logs 또는 서버 방화벽 로그 + environment.json(mining_ports, 선택)",
        "status": "experimental",
        "when": "사내 IP에서 외부 IP의 3333·5555·7777·14433·14444 포트로 접속이 ACCEPT됨. "
                "이 포트 목록은 공개 채굴 풀 접속 안내에 흔한 값이라는 관행에 기댄 추정이며 표준이 아님",
        "blind": ["443 같은 흔한 포트나 TLS로 채굴 풀에 붙으면 보지 않음(GuardDuty의 채굴 도메인 탐지가 더 정확)",
                  "응답 방향 흐름만 남은 경우"],
        "fp": ["같은 포트를 쓰는 다른 프로그램(5555 안드로이드 디버그 등). mining_ports로 목록을 바꾼다"],
        "first": "그 서버에서 CPU 사용률과 낯선 프로세스를 보고, 채굴 프로그램이면 서버를 격리한다.",
    },
    "VPC_LARGE_OUTBOUND": {
        "logs": "VPC Flow Logs(bytes 칸) + environment.json(egress_bytes, 선택)",
        "status": "experimental",
        "when": "사내 IP에서 같은 외부 IP로 1시간 안에 허용된 흐름의 bytes 합이 egress_bytes(기본 1GiB) 이상",
        "blind": ["여러 외부 IP로 나눠 보내거나 천천히 보내면 걸리지 않음", "S3 게이트웨이 엔드포인트처럼 Flow Logs에 공인 IP로 안 남는 경로"],
        "fp": ["백업·배포·S3 업로드처럼 AWS 공인 주소로 가는 정상 대용량 전송. 그래서 시험 중(experimental)으로 둠"],
        "first": "받는 쪽 IP가 누구인지(AWS·우리 서비스인지) 확인하고, 모르는 곳이면 그 서버를 격리한다.",
    },
    "HOST_PERSISTENCE": {
        "logs": "서버 인증 로그(auth.log·secure의 sudo 줄)",
        "status": "experimental",
        "when": "sudo 명령이 crontab 편집(crontab -l 제외)·/etc/cron*·/var/spool/cron 쓰기, /etc/systemd/system 쓰기, "
                "systemctl enable, authorized_keys, /etc/rc.local, /etc/init.d, /etc/ld.so.preload를 건드림",
        "blind": ["sudo를 거치지 않은 명령(이미 root인 셸, 웹셸)은 auth.log에 명령이 남지 않음. auditd 같은 명령 기록이 있어야 봄",
                  "편집기 안에서 바꾼 파일 내용은 모름"],
        "fp": ["관리자의 정상 cron·서비스 등록. 이 규칙만 걸린 사건은 '판단 불가'로 둔다"],
        "first": "등록된 cron·서비스·키의 내용을 열어 보고, 모르는 것이면 지우고 그 계정의 접속 기록을 본다.",
    },
    "HOST_LOG_TAMPER": {
        "logs": "서버 인증 로그(auth.log·secure의 sudo 줄)",
        "status": "experimental",
        "when": "sudo 명령이 /var/log·.bash_history·utmp·wtmp를 rm·shred·truncate하거나 > 로 비움, journalctl --vacuum·--rotate, "
                "history -c, unset HISTFILE, auditctl -D·-e 0, rsyslog·auditd·journald·CloudWatch 에이전트 중지",
        "blind": ["sudo를 거치지 않은 명령은 auth.log에 남지 않음", "auth.log 자체를 지우면 이 줄도 사라짐(로그를 서버 밖으로 보내야 함)"],
        "fp": ["디스크가 차서 관리자가 오래된 로그를 지우는 경우"],
        "first": "서버 밖에 보낸 로그(CloudWatch 등)로 지워진 구간을 확인하고, 그 계정을 의심한다.",
    },
    "HOST_FIREWALL_OFF": {
        "logs": "서버 인증 로그(auth.log·secure의 sudo 줄)",
        "status": "experimental",
        "when": "sudo 명령이 iptables·ip6tables -F/--flush, -P INPUT|FORWARD ACCEPT, ufw disable, nft flush ruleset, setenforce 0, "
                "firewalld·ufw·iptables·nftables 서비스 중지",
        "blind": ["sudo를 거치지 않은 명령", "규칙 하나만 지우는 iptables -D"],
        "fp": ["장애 대응 중 관리자가 잠깐 끄는 경우. 정상 작업 목록에 넣어도 '위험 설정'으로 남음"],
        "first": "방화벽을 다시 켜고, 끈 계정과 그 뒤 새로 열린 접속을 본다.",
    },
    "HOST_TOOL_DOWNLOAD": {
        "logs": "서버 인증 로그(auth.log·secure의 sudo 줄)",
        "status": "experimental",
        "when": "sudo 명령이 curl·wget 결과를 sh·bash·python으로 바로 실행하거나, /tmp·/dev/shm·/var/tmp에 내려받음",
        "blind": ["sudo를 거치지 않은 다운로드", "다른 도구(scp, python 내장 기능)로 받은 파일"],
        "fp": ["설치 안내대로 'curl … | sh'를 하는 정상 설치. 이 규칙만 걸린 사건은 '판단 불가'로 둔다"],
        "first": "받은 주소와 파일을 확인하고, 모르는 것이면 서버를 격리한다.",
    },
    "WEBLOG_INJECTION_OTHER": {
        "logs": "웹서버 접근 로그",
        "status": "experimental",
        "when": "경로·인자에 NoSQL 연산자([$ne]·[$gt]·[$regex]·[$where] 등), 서버 쪽 템플릿 인젝션({{7*7}}·${7*7}·#{7*7}·"
                "<%= 7*7·{{config 등), LDAP 필터 조작(*)(|·(uid=*)), CRLF 뒤 응답 헤더(Set-Cookie: 등), "
                "프로토타입 오염(__proto__·constructor[prototype])",
        "blind": ["POST 본문·JSON 본문의 인젝션(접근 로그에 본문이 없음)", "GraphQL 질의(보통 POST 본문), JWT 조작(Authorization 헤더는 접근 로그에 없음)"],
        "fp": ["템플릿 문법을 그대로 검색하는 개발자 문서 사이트"],
        "first": "같은 IP의 응답 코드·크기를 보고, 2xx로 결과가 달라졌으면 그 기능의 입력 처리를 고친다.",
    },
    "WEBLOG_FLOOD": {
        "logs": "웹서버 접근 로그",
        "status": "experimental",
        "when": "한 IP가 1분 안에 600건(초당 10건) 이상 요청(믿을 IP, 검색 봇, 로드밸런서 상태 확인은 뺌)",
        "blind": ["여러 IP로 나눈 분산 공격(DDoS)", "로그를 남기기 전에 막힌 요청(Shield·WAF가 막은 것)"],
        "fp": ["NAT 뒤 여러 사용자, 우리 API를 쓰는 협력사 서버, 부하 테스트. 그래서 시험 중(experimental)으로 둠",
               "AIT wheeler 사내 서버에서 라벨 없는 52줄(44만 줄 중 0.0117%)이 잡힘. 모두 스캐너 공격 IP의 같은 폭주 구간 안 "
               "요청(wpdiscuz 플러그인 등)이라 공격자 줄일 가능성이 크지만, 라벨이 없어 오탐으로 셈 [측정]"],
        "first": "그 IP가 누구인지 보고, 모르는 곳이면 WAF 속도 제한 규칙(rate-based rule)으로 막는다.",
    },
    # ------------------------------------------------------------------ 파일 검사
    "FILE_WEBSHELL": {

        "logs": "웹 루트 파일(읽기 전용 검사)",
        "when": "강한 신호(eval(base64_decode(, system($_GET, 웹셸 표식, 800자 넘는 한 줄 등)가 있고 점수 합 6 이상. 업로드 폴더 안의 스크립트는 +4",
        "blind": ["강하게 난독화한 웹셸", "PHP 외 언어 일부"],
        "fp": ["플러그인 코드의 정상 base64·eval 사용(강한 신호가 없으면 건너뜀)"],
        "first": "파일을 지우지 말고 격리·보관한 뒤, 만든 시각 전후 접근 로그를 본다.",
    },
    "FILE_SUSPICIOUS": {
        "logs": "웹 루트 파일(읽기 전용 검사)",
        "when": "강한 신호(점수 4 이상인 신호 또는 800자 넘는 한 줄)가 있지만 합이 4~5",
        "blind": ["FILE_WEBSHELL과 같음"],
        "fp": ["관리 도구·설치 스크립트"],
        "first": "파일의 출처(배포본에 있는지)를 확인한다.",
    },
}
