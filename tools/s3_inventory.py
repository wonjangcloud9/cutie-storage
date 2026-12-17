"""Generate the operation inventory from the pinned SDK and observed smoke calls."""
import ast
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import botocore.session
from botocore import xform_name

model = botocore.session.get_session().get_service_model("s3")
scripts = (
    "tests/smoke.py", "tests/versions.py", "tests/copy_object.py", "tests/part_copy.py",
    "tests/delete_objects.py", "tests/attachments.py", "tests/cors.py", "tests/tags.py",
    "tests/bucket_controls.py", "tests/object_response.py", "tests/object_kms.py",
    "tests/private_acl.py", "tests/rename.py", "tests/directory.py", "tests/bucket_metadata.py",
    "tests/tiering.py", "tests/derived.py", "tests/bucket_website.py", "tests/bucket_analytics.py",
    "tests/annotations.py", "tests/access_logging.py", "tests/notifications.py", "tests/crc64.py",
    "tests/crc_modes.py", "tests/get_part.py", "tests/inventory.py", "tests/metrics.py",
    "tests/replication.py", "tests/sse.py",
)
tree = ast.parse("\n".join(Path(p).read_text() for p in scripts))
calls = {node.func.attr for node in ast.walk(tree)
         if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
         and isinstance(node.func.value, ast.Name) and node.func.value.id == "s3"}
covered = [name for name in model.operation_names if xform_name(name) in calls]
baseline = Path("tests/sdk_errors.json")
gaps = json.loads(Path("tests/sdk_gaps.json").read_text())
negative = set(gaps["requests"])
if negative != set(model.operation_names) - set(covered):
    sys.exit("Update negative-only SDK cases after changing the positive inventory")
if not set(gaps["errors"]) <= negative or any(not set(skip) <= negative for skip in gaps["unverified"].values()):
    sys.exit("Unexpected operation in SDK gap exceptions")
if sys.argv[1:] in (["--verify"], ["--record-errors"]):
    os.environ.setdefault("CUTIE_BIN", str(Path("target/release/cutie-storage").resolve()))
    errors = {}
    observed = set()
    with tempfile.TemporaryDirectory() as directory:
        for index, script in enumerate(scripts):
            report = Path(directory) / str(index)
            subprocess.run([sys.executable, "tests/sdk_observer.py", script, report], check=True)
            for line in report.read_text().splitlines():
                operation, result = line.split()
                if result == "success":
                    observed.add(operation)
                elif result != "partial" and operation in covered:
                    errors.setdefault(operation, set()).add(result)
    missing = set(covered) - observed
    if missing:
        sys.exit(f"No successful S3 response for {sorted(missing)}")
    print(f"Verified successful SDK responses for {len(covered)}/{len(model.operation_names)} S3 operations")
    subprocess.run([sys.executable, "tests/scope_denials.py", *covered], check=True)
    if sys.argv[1:] == ["--record-errors"]:
        baseline.write_text(json.dumps({k: sorted(v) for k,v in errors.items()}, sort_keys=True, indent=2)+"\n")
    expected = json.loads(baseline.read_text())
    for name, statuses in expected.items():
        absent = set(statuses) - errors.get(name, set())
        if absent:
            sys.exit(f"Missing negative responses for {name}: {sorted(absent)}")
    subprocess.run([sys.executable, "tests/sdk_gaps.py"], check=True)
    print(f"Verified expected non-403 client errors for {len(expected)} operations")
    sys.exit(0)

js = "\n".join(Path(p).read_text() for p in ("tests/js/sdk.test.mjs", "tests/js/virtual.mjs", "tests/js/scope.mjs"))
js_calls = set(re.findall(r"\bs3\.([a-zA-Z0-9]+)\(", js))
js_covered = [name for name in model.operation_names if name[0].lower()+name[1:] in js_calls]
java = "\n".join(p.read_text() for p in Path("tests/java").glob("*.java"))
java_calls = set(re.findall(r"\bs3\.([a-zA-Z0-9]+)\(", java))
if "getObjectTorrentAsBytes" in java_calls:
    java_calls.add("getObjectTorrent")
if re.search(r"\basync\.selectObjectContent\(", java):
    java_calls.add("selectObjectContent")
if "getObjectAnnotationAsBytes" in java_calls:
    java_calls.add("getObjectAnnotation")
if "getPartAsBytes" in java_calls:
    java_calls.add("getPart")
if "getObjectAsBytes" in java_calls:
    java_calls.add("getObject")
java_covered = [name for name in model.operation_names if name[0].lower()+name[1:] in java_calls]
go = "\n".join(p.read_text() for p in Path("tests/go").glob("*.go"))
go_calls = set(re.findall(r"\bclient\.([A-Z][a-zA-Z0-9]+)\(", go))
go_covered = [name for name in model.operation_names if name in go_calls]
if sys.argv[1:2] == ["--operations"]:
    print(json.dumps({"JavaScript": js_covered, "Java": java_covered, "Go": go_covered}[sys.argv[2]]))
    sys.exit(0)
groups = {"Python": covered, "JavaScript": js_covered, "Java": java_covered, "Go": go_covered}
if any(negative.intersection(group) for group in groups.values()):
    sys.exit("Separate positive SDK coverage from negative-only cases")
expected = json.loads(baseline.read_text())
# Keep adapter checks separate from the native method lists returned by --operations.
fixtures = ast.parse(Path("tests/hybrid_server.py").read_text())
legacy = set(next(ast.literal_eval(node.value) for node in fixtures.body
                  if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name)
                  and t.id == "LEGACY_ADAPTERS" for t in node.targets)))
common = set.intersection(*(set(group) for group in groups.values()))
if not legacy <= set(covered) or not {n + "Configuration" for n in legacy} <= common:
    sys.exit("Legacy calls require matching Python methods and native configuration APIs")
adapters = {sdk: (legacy if sdk != "Python" else set()) for sdk in groups}
if any(set(groups[sdk]) & extra for sdk, extra in adapters.items()):
    sys.exit("Native SDK calls must not be counted twice")
print("# S3 작업별 검증 목록\n")
print("기본 SQLite 엔진의 결과입니다. [파일 엔진 검증 범위](stripe.md)는 별도로 관리합니다.\n")
print(f"botocore {botocore.__version__}의 {len(model.operation_names)}개 작업 중 네 SDK에 공통으로 있는 직접 호출은 {len(common)}개입니다. "
      "✓는 SDK의 해당 메서드로 검증한 작업입니다. 변환은 테스트용 어댑터가 이전 수명주기·알림 호출을 신형 Configuration 메서드로 변환한 경우입니다. "
      "서버 동작과 SDK 호출 수는 다를 수 있습니다.\n")
print("직접 호출과 변환 호출 모두 성공 응답, 권한 범위 밖 키의 403, 별도 관리자 오류와 감사 기록을 대조합니다. "
      "일괄 삭제의 부분 실패는 성공에서 제외합니다. 기본 오류는 버킷·업로드 부재(404), 중복 생성(409), 잘못된 목록 토큰(400) 등입니다. "
      "특정 옵션을 사용한 검증이며 AWS 전체 동작이나 운영 가용성을 보장하지 않습니다.\n")
print("[지원 범위와 필수 설정](compatibility.md)에서 로컬 테이블, 논리 보관, 소유자 전용 ACL, 디렉터리 세션, CSV 조회, 키 공급자와 변환 응답의 제약을 확인하세요.\n")
print("[버킷 분석과 비공개 인덱스](bucket-controls.md#버킷-분석과-비공개-인덱스)는 STANDARD 사용량 집계와 서명된 문서 조회 범위입니다. "
      "PutBucketDefaultStorageClass·PutBucketRequestPayment·PutBucketAccelerateConfiguration은 각각 STANDARD·BucketOwner·Suspended만 지원합니다.\n")
print("PutBucketReplication·GetBucketReplication·DeleteBucketReplication은 [단일 접두사 복제](replication.md#s3-복제-규칙으로-전송-제어하기) 범위에서 검증합니다. 실제 전송에는 별도 작업자와 명시적인 역할·대상 고정이 필요합니다. AWS IAM 역할 인수와 다중 대상은 미지원입니다.\n")
print("GetBucketEncryption·PutBucketEncryption·DeleteBucketEncryption은 [본문별 암호화](security.md#버킷의-기본-암호화와-쓰기-정책)를 켠 DB의 AES256 규칙에 한정합니다. 명시적 설정은 쓰기 트랜잭션에서 본문을 다시 읽어 인증하며 삭제 후에도 AES256을 유지합니다. 기존 모드에서는 501을 반환합니다.\n")
print(f"추가 4xx 열은 [개별 시험](../tests/sdk_errors.json)에서 별도로 관측한 403 이외의 상태를 {len(expected)}개 작업에 대해 고정합니다. "
      "기본 오류와 같은 상태가 나올 수 있습니다. 추가 4xx는 Python 시험 결과입니다. 빈칸은 해당 시험에서 미검증입니다.\n")
print("| SDK | 직접 성공 | 변환 성공 | 합계 | 오류만 확인 | 미검증 |\n| --- | ---: | ---: | ---: | ---: | ---: |")
for sdk, group in groups.items():
    failed = len(negative) - len(gaps["unverified"][sdk])
    total = len(group) + len(adapters[sdk])
    print(f"| {sdk} | {len(group)} | {len(adapters[sdk])} | {total} | {failed} | {len(model.operation_names)-total-failed} |")
print()
print("갱신 명령은 `python3 tools/s3_inventory.py > docs/s3.md`입니다. [기여 방법](../CONTRIBUTING.md)과 [공통 권한·오류 시험](../tests/scope_denials.py) 및 [SDK별 검증](../tests/sdk_scope.py)을 참고하세요.\n")
print("| 작업 | Python | 추가 4xx | JavaScript | Java | Go |\n| --- | --- | --- | --- | --- | --- |")
for name in sorted(model.operation_names):
    status = str(gaps["errors"].get(name, [501])[0])
    marks = ["✓" if name in group else "변환" if name in adapters[sdk] else status if name in negative and name not in gaps["unverified"][sdk] else ""
             for sdk, group in groups.items()]
    marks.insert(1, ", ".join(expected.get(name, [])))
    print("| " + " | ".join([name, *marks]) + " |")
