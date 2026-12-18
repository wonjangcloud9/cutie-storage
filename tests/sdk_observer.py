"""Record operation names and non-sensitive status codes in an isolated test."""
import os
from pathlib import Path
import runpy
import sys
from threading import Lock

import boto3

seen = set()
lock = Lock()


def observe(http_response, parsed, model, **kwargs):
    if os.environ.get("CUTIE_OBSERVE_STRIPE") == "1" and os.environ.get("CUTIE_ENGINE") != "stripe-v1":
        return
    status = http_response.status_code
    if 200 <= status < 300:
        result = "success" if not ({"Error", "Errors"} & parsed.keys()) else "partial"
    elif 400 <= status < 500 and status != 403:
        result = str(status)
    else:
        return
    with lock:
        seen.add(f"{model.name} {result}")


if __name__ == "__main__":
    _, script, report = sys.argv
    boto3.setup_default_session()
    boto3.DEFAULT_SESSION.events.register("after-call.s3", observe)
    sys.argv = [script]
    runpy.run_path(script, run_name="__main__")
    Path(report).write_text("\n".join(sorted(seen)))
