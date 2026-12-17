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
scripts = ("tests/smoke.py", "tests/versions.py", "tests/copy_object.py", "tests/part_copy.py",
           "tests/delete_objects.py", "tests/attachments.py", "tests/cors.py", "tests/tags.py",
           "tests/bucket_controls.py", "tests/bucket_website.py", "tests/bucket_analytics.py", "tests/annotations.py", "tests/access_logging.py",
           "tests/notifications.py", "tests/crc64.py", "tests/crc_modes.py", "tests/get_part.py", "tests/inventory.py", "tests/metrics.py", "tests/replication.py", "tests/sse.py")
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

js = "\n".join(Path(p).read_text() for p in ("tests/js/sdk.test.mjs", "tests/js/virtual.mjs"))
js_calls = set(re.findall(r"\bs3\.([a-zA-Z0-9]+)\(", js))
js_covered = [name for name in model.operation_names if name[0].lower()+name[1:] in js_calls]
java = "\n".join(p.read_text() for p in Path("tests/java").glob("*.java"))
java_calls = set(re.findall(r"\bs3\.([a-zA-Z0-9]+)\(", java))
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
print("# S3 작업별 검증 목록\n")
print(f"botocore {botocore.__version__}의 S3 작업 {len(model.operation_names)}개 중 "
      f"Python에서 {len(covered)}개, JavaScript에서 {len(js_covered)}개, Java에서 {len(java_covered)}개, Go에서 {len(go_covered)}개의 성공 응답과 권한·오류 검사를 확인합니다.\n")
print("CI는 네 SDK에서 ✓로 표시한 각 작업의 성공 응답(2xx, 일괄 삭제의 부분 실패 제외), 허용 범위 밖의 유효한 키로 403과 감사 기록, 관리자 요청의 별도 오류를 확인합니다. "
      "기본 오류는 버킷·업로드 부재(404), CreateBucket 중복(409), ListBuckets 토큰 오류(400)입니다. "
      "이전 수명주기와 알림 API 네 개는 서버에서 신형 작업과 같은 경로를 사용합니다. "
      "비활성 설정 조회도 포함하므로 성공 응답만으로 기능 완성을 판단할 수 없습니다.\n")
print("[버킷 분석과 비공개 인덱스](bucket-controls.md#버킷-분석과-비공개-인덱스)는 STANDARD 사용량 집계와 서명된 문서 조회 범위입니다. "
      "PutBucketDefaultStorageClass·PutBucketRequestPayment·PutBucketAccelerateConfiguration은 각각 STANDARD·BucketOwner·Suspended만 지원합니다.\n")
print("PutBucketReplication·GetBucketReplication·DeleteBucketReplication은 [단일 접두사 복제](replication.md#s3-복제-규칙으로-전송-제어하기) 범위에서 검증합니다. 실제 전송에는 별도 작업자와 명시적인 역할·대상 고정이 필요합니다. AWS IAM 역할 인수와 다중 대상은 미지원입니다.\n")
print("GetBucketEncryption·PutBucketEncryption·DeleteBucketEncryption은 [본문별 암호화](security.md#버킷의-기본-암호화와-쓰기-정책)를 켠 DB의 AES256 규칙에 한정합니다. 명시적 설정은 쓰기 트랜잭션에서 본문을 다시 읽어 인증하며 삭제 후에도 AES256을 유지합니다. 기존 모드에서는 501을 반환합니다.\n")
print(f"추가 4xx 열은 [개별 시험](../tests/sdk_errors.json)에서 별도로 관측한 403 이외의 상태를 {len(expected)}개 작업에 대해 고정합니다. "
      "기본 오류와 같은 상태가 나올 수 있습니다. 추가 4xx는 Python 시험 결과입니다. 빈칸은 해당 시험에서 미검증입니다.\n")
print("[오류만 확인한 요청](../tests/sdk_gaps.py)은 성공 개수에 포함하지 않습니다. "
      "일반 버킷과 로컬 주소에서 SDK 응답, 감사 기록, 원본 내용과 객체 수를 대조합니다. "
      "501은 NotImplemented, ACL 설정의 400은 AccessControlListNotSupported입니다. "
      "ListDirectoryBuckets와 WriteGetObjectResponse는 작업 식별 전에 각각 501과 400(InvalidBucketName)을 반환했습니다. "
      "실제 디렉터리 버킷과 Object Lambda는 검증하지 않았습니다.\n")
print("| SDK | 성공 확인 | 오류만 확인 | 미검증 |\n| --- | ---: | ---: | ---: |")
for sdk, group in groups.items():
    failed = len(negative) - len(gaps["unverified"][sdk])
    print(f"| {sdk} | {len(group)} | {failed} | {len(model.operation_names)-len(group)-failed} |")
print()
print("갱신 명령은 `python3 tools/s3_inventory.py > docs/s3.md`입니다. [기여 방법](../CONTRIBUTING.md)과 [공통 권한·오류 시험](../tests/scope_denials.py) 및 [SDK별 검증](../tests/sdk_scope.py)을 참고하세요.\n")
print("| 작업 | Python | 추가 4xx | JavaScript | Java | Go |\n| --- | --- | --- | --- | --- | --- |")
for name in sorted(model.operation_names):
    status = str(gaps["errors"].get(name, [501])[0])
    marks = ["✓" if name in group else status if name in negative and name not in gaps["unverified"][sdk] else ""
             for sdk, group in groups.items()]
    marks.insert(1, ", ".join(expected.get(name, [])))
    print("| " + " | ".join([name, *marks]) + " |")
