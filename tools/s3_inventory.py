"""Generate the operation inventory from the pinned SDK and observed smoke calls."""
import ast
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
           "tests/bucket_controls.py", "tests/annotations.py")
tree = ast.parse("\n".join(Path(p).read_text() for p in scripts))
calls = {node.func.attr for node in ast.walk(tree)
         if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
         and isinstance(node.func.value, ast.Name) and node.func.value.id == "s3"}
covered = [name for name in model.operation_names if xform_name(name) in calls]
if sys.argv[1:] == ["--verify"]:
    observed = set()
    with tempfile.TemporaryDirectory() as directory:
        for index, script in enumerate(scripts):
            report = Path(directory) / str(index)
            subprocess.run([sys.executable, "tests/sdk_observer.py", script, report], check=True)
            observed.update(report.read_text().splitlines())
    missing = set(covered) - observed
    if missing:
        sys.exit(f"No successful S3 response for {sorted(missing)}")
    print(f"Verified successful SDK responses for {len(covered)}/{len(model.operation_names)} S3 operations")
    sys.exit(0)

js = Path("tests/js/sdk.test.mjs").read_text()
js_calls = set(re.findall(r"\bs3\.([a-zA-Z0-9]+)\(", js))
js_covered = [name for name in model.operation_names if name[0].lower()+name[1:] in js_calls]
java = "\n".join(p.read_text() for p in Path("tests/java").glob("*.java"))
java_calls = set(re.findall(r"\bs3\.([a-zA-Z0-9]+)\(", java))
if "getObjectAnnotationAsBytes" in java_calls:
    java_calls.add("getObjectAnnotation")
if "getObjectAsBytes" in java_calls:
    java_calls.add("getObject")
java_covered = [name for name in model.operation_names if name[0].lower()+name[1:] in java_calls]
go = "\n".join(p.read_text() for p in Path("tests/go").glob("*.go"))
go_calls = set(re.findall(r"\bclient\.([A-Z][a-zA-Z0-9]+)\(", go))
go_covered = [name for name in model.operation_names if name in go_calls]
print("# S3 작업별 검증 목록\n")
print(f"botocore {botocore.__version__}의 S3 작업 {len(model.operation_names)}개 중 "
      f"Python에서 {len(covered)}개, JavaScript에서 {len(js_covered)}개, Java에서 {len(java_covered)}개, Go에서 {len(go_covered)}개를 직접 호출합니다.\n")
print("표는 직접 호출을 집계합니다. CI에서 Python 열의 각 작업에 오류 항목 없는 2xx 응답이 한 번 이상 있었는지 확인합니다. 비활성 설정 조회와 구형 API도 각각 포함합니다. "
      "선택 인자, 오류 응답, SDK별 동작은 별도 검증 대상입니다. "
      "이 표의 빈칸은 미검증을 뜻합니다.\n")
print("갱신 명령은 `python3 tools/s3_inventory.py > docs/s3.md`입니다.\n")
print("| 작업 | Python | JavaScript | Java | Go |\n| --- | --- | --- | --- | --- |")
for name in sorted(model.operation_names):
    marks = ["✓" if name in group else "" for group in (covered, js_covered, java_covered, go_covered)]
    print("| " + " | ".join([name, *marks]) + " |")
