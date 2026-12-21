# 파일 엔진의 사용자 인증과 OIDC 키 교체

`stripe-v1`은 HTTPS 보안 프로필의 사용자별 장기 키와 로컬 STS를 지원한다. 설정은 게이트웨이별로 적용된다. SQLCipher에서 파일 엔진으로 버킷을 가져올 때는 원본의 관리자 전용 조건을 계속 적용한다.

| 역할 | 할당된 버킷에서 가능한 동작 |
| --- | --- |
| `reader` | 현재 객체 조회, 목록, HEAD, 태그 조회 |
| `writer` | reader 권한과 PUT, 복사, 태그 변경 |
| `object_manager` | writer 권한과 개별 객체 삭제 |
| `issuer` | 직접 저장소 접근 없이 명시한 로컬 역할로 AssumeRole |

실제 요청은 [파일 엔진](stripe.md)에서 구현한 작업에 한정된다. writer와 object_manager는 본인 이름으로 시작한 멀티파트 업로드를 관리할 수 있다. 사용자 이름을 재사용하면 기존 업로드를 이어받게 된다. 관리자는 모든 업로드를 관리한다. 비관리자의 일괄 삭제, 명시적 버전 접근, 잠금 변경, 버킷 관리 요청은 차단한다. 복사 원본과 대상 모두 같은 사용자에게 할당해야 한다. 복제, 증적, 이벤트, 백업 전용 역할이나 보호 버킷이 필요한 환경은 기존 엔진을 유지한다.

## 보안 프로필

아래는 인증서와 저장소 키를 설정한 파일 엔진 보안 프로필에 병합할 예시다. 각 `secret_file`에는 다른 24자 이상의 무작위 ASCII 비밀값을 둔다. `session_tokens`를 켠 사용자만 장기 키로 GetSessionToken을 호출할 수 있다. `assume_roles`의 발급자는 연결된 키에만 역할을 위임한다.

```json
{
  "bucket_owner_id": "123456789012",
  "users": [
    {"name":"worker","access_key":"worker-key","secret_file":"/run/cutie/worker.secret","role":"writer","buckets":["team-files"],"session_tokens":true},
    {"name":"launcher","access_key":"launcher-key","secret_file":"/run/cutie/launcher.secret","role":"issuer","buckets":[]}
  ],
  "assume_roles": [
    {"name":"App","role":"reader","buckets":["team-files"],"trusted_access_keys":["launcher-key"]}
  ],
  "oidc_trusts": [
    {
      "name":"Reports",
      "issuer":"https://identity.example.org/teams",
      "audience":"cutie",
      "subject":"employee-number-12345",
      "jwks_file":"/run/cutie/teams.jwks.json",
      "role":"reader",
      "buckets":["team-files"]
    }
  ]
}
```

## ID 토큰 교환

신뢰하는 발급자가 이 서비스 전용으로 발급한 ID 토큰을 사용한다. 발급자별로 검증한 공개키 파일을 별도 등록한다. 외부 URL 조회와 자동 키 검색은 수행하지 않는다. 기본 엔진에서도 같은 `oidc_trusts` 설정으로 동작한다. [AWS STS Query API](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html)의 AssumeRoleWithWebIdentity를 같은 HTTPS 엔드포인트에 호출한다.

```python
from pathlib import Path
import boto3
from botocore import UNSIGNED
from botocore.config import Config

settings = dict(endpoint_url="https://storage.example.org", region_name="us-east-1",
                verify="/run/cutie/ca.pem")
sts = boto3.client("sts", config=Config(signature_version=UNSIGNED),
                   aws_access_key_id="unused", aws_secret_access_key="unused", **settings)
reply = sts.assume_role_with_web_identity(
    RoleArn="arn:aws:iam::123456789012:role/Reports",
    RoleSessionName="report-run",
    WebIdentityToken=Path("/run/cutie/id-token").read_text().strip(),
    DurationSeconds=900,
)
cred = reply["Credentials"]
s3 = boto3.client("s3", config=Config(signature_version="s3v4"),
                  aws_access_key_id=cred["AccessKeyId"],
                  aws_secret_access_key=cred["SecretAccessKey"],
                  aws_session_token=cred["SessionToken"], **settings)
s3.head_bucket(Bucket="team-files")
```

- 역할 하나당 발급자, 단일 문자열 audience, subject를 하나씩 정확히 고정한다. `azp`가 있으면 audience와 같아야 한다. 그룹 매핑이나 와일드카드, 추가 세션 정책은 지원하지 않는다.
- JWT 헤더는 RS256, 등록된 `kid`, 선택적인 `typ=JWT`만 허용한다. `iat`, `exp`, 선택적인 `nbf`를 시계 오차 허용 없이 대조한다. 발급자와 서버의 시간을 동기화한다. 요청 본문은 URL 인코딩 후 4,096바이트까지다.
- 요청 기간은 900~3,600초이며 기본 3,600초다. 실제 만료 시각은 ID 토큰의 만료 시각을 넘지 않는다. 호출자는 반환된 Expiration 전에 새 토큰으로 다시 교환한다. 역할의 세션 이름은 권한에 영향을 주지 않는다.
- ID 토큰은 만료 전 여러 번 교환 가능한 자격 증명이다. 저장소 로그에 출력하지 않는다. 프록시에서도 요청 본문과 응답을 기록하지 않는다. [JWT 검증 지침](https://www.rfc-editor.org/rfc/rfc8725.html)에 따라 다른 서비스의 토큰과 audience 및 키를 분리한다.

## LDAP 로그인

기본 엔진에서 `ldap_trusts`를 설정하면 AssumeRoleWithLDAPIdentity(MinIO와 같은 STS 작업)로 디렉터리 계정을 임시 자격 증명으로 바꾼다. 서버는 사용자 DN으로 LDAPS 단순 바인드를 한 번 수행하고, 성공하면 역할 자격 증명을 발급한다.

```json
"bucket_owner_id": "123456789012",
"ldap_trusts": [{
  "name": "Analysts", "role": "reader", "buckets": ["reports"],
  "url": "ldaps://ldap.example.internal:636", "ca_file": "/run/cutie/ldap-ca.pem",
  "user_dn_template": "uid={username},ou=people,dc=example,dc=org",
  "users": ["alice", "bob"]
}]
```

```sh
curl --cacert /run/cutie/ca.pem https://storage.example.org/ \
  --data-urlencode Action=AssumeRoleWithLDAPIdentity --data-urlencode Version=2011-06-15 \
  --data-urlencode LDAPUsername=alice --data-urlencode LDAPPassword@/run/secrets/alice-password
```

- `ldaps://`만 허용한다. 신뢰 항목이 둘 이상이면 `RoleArn`(`arn:aws:iam::<계정>:role/<name>`)을 함께 보낸다. 요청 기간은 900~3,600초다.
- 사용자 이름은 영문자, 숫자, `._-@`로 된 2~64자만 받는다. DN 이스케이프가 필요한 문자와 빈 비밀번호는 디렉터리에 보내기 전에 거부한다. 빈 비밀번호는 많은 디렉터리가 익명 바인드로 통과시키기 때문이다.
- `users` 목록에 있는 사용자만 받는다. 그룹 검색은 지원하지 않는다. 디렉터리에 연결할 수 없으면 503을 반환한다.
- 비밀번호는 저장하거나 기록하지 않는다. 감사 기록에는 사용자 이름의 SHA-256만 남는다. [시험](../tests/ldap.py)은 가짜 LDAPS 디렉터리로 바인드, 목록 밖 사용자, DN 주입, 장애와 감사 기록을 확인한다.

## 서비스 실행 중 공개키 교체

1. 신뢰하는 경로에서 얻은 RSA 서명 공개키만 포함한 JWKS를 준비한다. 각 키에 서로 다른 `kid`, `kty=RSA`, base64url로 인코딩한 `n`과 `e`가 필요하다. 키는 최대 32개, 파일은 최대 64 KiB다. 게이트웨이에는 읽기만 허용하고 설정 디렉터리를 신뢰할 수 있는 관리자가 관리한다.
2. 기존 키와 새 키를 함께 포함한 파일을 같은 디렉터리에 완성한 후 원자적으로 교체한다. 심볼릭 링크는 허용하지 않는다. 모든 게이트웨이에서 두 키의 토큰을 각각 교환해 확인한다.
3. 발급자를 새 키로 전환한다. 기존 토큰 수명이 지나면 기존 키를 제외한 파일로 교체한다. 교환마다 파일을 새로 읽으며 잘못된 파일은 신규 발급을 차단한다.

이미 발급한 STS 세션은 키 제거 후에도 만료까지 유효하다. 기본 설정에서는 세션이 프로세스 메모리에 있으므로 게이트웨이 전환이나 재시작 시 재발급해야 한다. 역할 설정이나 장기 키 변경에는 재시작이 필요하다. 비상 회수 시 모든 게이트웨이의 신뢰 설정을 변경하고 세션을 폐기한다. [재현 시험](../tests/stripe_identity.py)은 임시 RSA 키와 로컬 HTTPS 서버를 사용한다. 실제 조직의 IdP 연동은 별도 검증이 필요하다.

### 게이트웨이 재시작과 STS 공유

`stripe-v1`에서 `CUTIE_STRIPE_STS=1`을 설정하면 발급 전에 암호화된 세션 목록을 저장한다. 로컬에서는 카탈로그 디렉터리의 `sts-sessions-v1` 파일을 사용한다. Raft 환경에서는 etcd에 같은 세대와 수정 번호를 조건으로 기록한다. 암호화된 목록에 임시 비밀 키가 들어가므로 저장소 키와 백업에 대한 접근을 제한한다. 세션 토큰은 SHA-256 해시로만 보관한다. 디렉터리 버킷용 CreateSession은 프로세스에만 남는다.

- 같은 신뢰 영역의 게이트웨이에 동일한 사용자, 역할, 발급자, 시계 설정을 적용한 뒤 함께 켠다. 기존 메모리 세션은 이전되지 않는다. 재시작 시 현재 프로필로 권한을 다시 확인한다. 발급자나 사용자 식별자를 다른 주체에 재사용하지 않는다.
- 실행 중인 다른 게이트웨이는 2초 간격으로 새 세션을 읽는다. 전파 지연과 합의 장애 동안에는 발급한 게이트웨이를 사용한다. 과반수를 잃거나 동시 갱신이 충돌하면 신규 발급에 실패할 수 있다. 기존 세션은 만료까지 남는다.
- 만료 레코드는 다음 발급 때 정리한다. 전체 4,096개, 발급 주체별 64개, Raft에서는 암호화된 목록 384 KiB 중 먼저 도달하는 한도가 적용된다.
- 옵션을 끄면 저장된 세션을 읽지 않는다. 다시 켜면 유효한 세션이 복원될 수 있다. 비상 회수 시 모든 게이트웨이에서 해당 사용자 또는 역할 연결을 제거하고, 기존 자격 증명이 만료되기 전에 같은 연결을 되살리지 않는다.


## 버킷 관리 범위

- CORS는 브라우저에 허용할 출처와 요청 범위를 정한다. 실제 요청에는 별도로 서명과 권한이 필요하다.
- 공개 접근은 차단한다. `CUTIE_PRIVATE_ACLS=1`을 설정하면 소유자에게만 모든 권한을 주는 ACL을 사용할 수 있다.
- 버킷 정책은 객체 조회, 저장, 삭제, 태그, 보존 및 일부 멀티파트 작업에 대한 명시적 Deny만 받는다. 추가 권한을 부여할 수 없다. 태그 조건은 ABAC를 활성화한 버킷의 `s3:BucketTag`에 한정된다. 이때 버킷 태그 변경에는 서명된 S3 Control 요청이 필요하다. 조건을 사용하는 정책을 지우고 나서 ABAC를 해제한다.
- 버킷 복제 설정 API는 규칙을 저장하고 조회한다. 복제 설정만으로 대기 서버에 객체를 전송하지 않는다.

## 객체 키 교체

`CUTIE_SECURITY_FILE`과 함께 `CUTIE_OBJECT_KMS_CONFIG`에 관리자가 보호하는 JSON 파일의 절대 경로를 지정한다. 아래 명령은 구성 예시다. 프로세스 시작 시 각 명령이 5초 안에 표준 출력으로 32바이트의 원시 키를 반환해야 한다. 명령과 인수에는 키 값을 넣지 않는다. 키는 프로세스 메모리에 유지된다. 서비스가 직접 AWS KMS에 접속하거나 비반출형 HSM 키를 사용하는 기능은 없다.

```json
{
  "arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111": ["/opt/cutie/bin/read-key", "objects-2026"]
}
```

관리자는 버전 관리와 계층화가 없는 일반 버킷의 기존 객체에 다음 요청을 보낼 수 있다.

```python
s3.update_object_encryption(
    Bucket="team-files", Key="report.pdf",
    ObjectEncryption={"SSEKMS": {"KMSKeyArn": arn}},
)
```

최초 변환 시 각 파트에 새 데이터 키를 생성하고 암호화한 복사본을 기록한다. 읽기 검증이 끝나면 카탈로그를 전환한다. 디스크에 복사본을 저장할 여유 공간이 필요하다. 기존 사본과 백업은 이전 키로 계속 읽을 수 있다. 참조되지 않는 파일은 오프라인 정리 대상이다. 이후 키 교체는 저장된 데이터 키만 다시 감싸고 본문을 읽어 검증한다. 변환된 객체에서 CopyObject와 UploadPartCopy는 지원하지 않는다. 새 PUT으로 객체를 덮어쓰면 기본 암호화가 적용된다.

교체 시 먼저 이전 키와 새 키를 모두 등록하고 모든 게이트웨이를 재시작한다. 모든 대상의 변환 후 이전 키가 필요한 백업을 별도로 확인한다. 카탈로그에 필요한 키가 빠졌거나 값이 다르면 서버는 기동을 중단한다. 복구할 때 원본 카탈로그와 볼륨, 저장소 마스터 키, 해당 시점의 객체 키를 함께 준비한다.
