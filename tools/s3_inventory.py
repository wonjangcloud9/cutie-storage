"""Generate the operation inventory from the pinned SDK and observed smoke calls."""
import ast
import re
from pathlib import Path

import botocore.session
from botocore import xform_name

model = botocore.session.get_session().get_service_model("s3")
tree = ast.parse("\n".join(Path(p).read_text() for p in ("tests/smoke.py", "tests/versions.py", "tests/copy_object.py", "tests/part_copy.py", "tests/delete_objects.py", "tests/attachments.py", "tests/cors.py", "tests/tags.py")))
calls = {node.func.attr for node in ast.walk(tree)
         if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
         and isinstance(node.func.value, ast.Name) and node.func.value.id == "s3"}
covered = [name for name in model.operation_names if xform_name(name) in calls]
js = Path("tests/js/sdk.test.mjs").read_text()
js_calls = set(re.findall(r"\bs3\.([a-zA-Z0-9]+)\(", js))
js_covered = [name for name in model.operation_names if name[0].lower()+name[1:] in js_calls]
java = "\n".join(p.read_text() for p in Path("tests/java").glob("*.java"))
java_calls = set(re.findall(r"\bs3\.([a-zA-Z0-9]+)\(", java))
if "getObjectAsBytes" in java_calls:
    java_calls.add("getObject")
java_covered = [name for name in model.operation_names if name[0].lower()+name[1:] in java_calls]
go = "\n".join(p.read_text() for p in Path("tests/go").glob("*.go"))
go_calls = set(re.findall(r"\bclient\.([A-Z][a-zA-Z0-9]+)\(", go))
go_covered = [name for name in model.operation_names if name in go_calls]
print("# S3 작업별 검증 목록\n")
print(f"botocore {botocore.__version__}의 S3 작업 {len(model.operation_names)}개 중 "
      f"Python에서 {len(covered)}개, JavaScript에서 {len(js_covered)}개, Java에서 {len(java_covered)}개, Go에서 {len(go_covered)}개를 직접 호출합니다.\n")
print("호출 여부만 자동 집계합니다. 성공 여부는 테스트 결과와 함께 확인하세요. "
      "선택 인자, 오류 응답, SDK별 동작은 별도 검증 대상입니다. "
      "이 표의 빈칸은 미검증을 뜻합니다.\n")
print("갱신 명령은 `python3 tools/s3_inventory.py > docs/s3.md`입니다.\n")
print("| 작업 | Python | JavaScript | Java | Go |\n| --- | --- | --- | --- | --- |")
for name in sorted(model.operation_names):
    marks = ["✓" if name in group else "" for group in (covered, js_covered, java_covered, go_covered)]
    print("| " + " | ".join([name, *marks]) + " |")
