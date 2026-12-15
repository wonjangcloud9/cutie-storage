"""Generate the operation inventory from the pinned SDK and observed smoke calls."""
import ast
from pathlib import Path

import botocore.session
from botocore import xform_name

model = botocore.session.get_session().get_service_model("s3")
tree = ast.parse(Path("tests/smoke.py").read_text())
calls = {node.func.attr for node in ast.walk(tree)
         if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
         and isinstance(node.func.value, ast.Name) and node.func.value.id == "s3"}
covered = [name for name in model.operation_names if xform_name(name) in calls]
print("# S3 작업별 검증 목록\n")
print(f"botocore {botocore.__version__}의 S3 작업 {len(model.operation_names)}개 중 "
      f"기본 통합 테스트에서 직접 호출하는 작업은 {len(covered)}개입니다.\n")
print("호출 여부만 자동 집계합니다. 성공 여부는 테스트 결과와 함께 확인하세요. "
      "선택 인자, 오류 응답, SDK별 동작은 별도 검증 대상입니다. "
      "이 표의 빈칸은 미검증을 뜻합니다.\n")
print("갱신 명령은 `python3 tools/s3_inventory.py > docs/s3.md`입니다.\n")
print("| 작업 | tests/smoke.py 직접 호출 |\n| --- | --- |")
for name in sorted(model.operation_names):
    print(f"| {name} | {'✓' if name in covered else ''} |")
