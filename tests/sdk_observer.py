"""Record only operation names for successful SDK calls in an isolated test."""
from pathlib import Path
import runpy
import sys
from threading import Lock

import boto3

seen = set()
lock = Lock()


def observe(http_response, parsed, model, **kwargs):
    if 200 <= http_response.status_code < 300 and not ({"Error", "Errors"} & parsed.keys()):
        with lock:
            seen.add(model.name)


if __name__ == "__main__":
    _, script, report = sys.argv
    boto3.setup_default_session()
    boto3.DEFAULT_SESSION.events.register("after-call.s3", observe)
    sys.argv = [script]
    runpy.run_path(script, run_name="__main__")
    Path(report).write_text("\n".join(sorted(seen)))
