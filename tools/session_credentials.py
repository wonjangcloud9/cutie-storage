"""Issue process credentials for a local Cutie Storage profile. Use only via credential_process."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import sys
from urllib.parse import urlsplit

from botocore.config import Config
from botocore.session import get_session


def private_secret(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError
        raw = stream.read(4097)
        if not 0 < len(raw) <= 4096:
            raise ValueError
        return raw.decode().rstrip("\r\n")


def issue(args):
    url = urlsplit(args.endpoint)
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.path not in ("", "/") or url.query or url.fragment or url.port == 0
            or not args.ca_file.is_file() or not 900 <= args.duration <= 129600):
        raise ValueError
    if args.role_arn is None and (args.external_id_file or args.role_session_name is not None):
        raise ValueError
    session = get_session()
    session.set_config_variable("config_file", os.devnull)
    session.set_config_variable("credentials_file", os.devnull)
    with closing(session.create_client(
        "sts", region_name=args.region, endpoint_url=args.endpoint, verify=str(args.ca_file),
        aws_access_key_id=args.access_key, aws_secret_access_key=private_secret(args.secret_file),
        config=Config(signature_version="v4", proxies={}, connect_timeout=5,
                      read_timeout=10, retries={"max_attempts": 0}),
    )) as client:
        if args.role_arn is None:
            issued = client.get_session_token(DurationSeconds=args.duration)["Credentials"]
        else:
            request = dict(RoleArn=args.role_arn, RoleSessionName=args.role_session_name or "cutie-process",
                           DurationSeconds=args.duration)
            if args.external_id_file:
                request["ExternalId"] = private_secret(args.external_id_file)
            issued = client.assume_role(**request)["Credentials"]
    if issued["Expiration"] <= datetime.now(timezone.utc):
        raise ValueError
    result = {field: issued[field] for field in ("AccessKeyId", "SecretAccessKey", "SessionToken")}
    return dict(result, Version=1, Expiration=issued["Expiration"].isoformat().replace("+00:00", "Z"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--ca-file", type=Path, required=True)
    parser.add_argument("--access-key", required=True)
    parser.add_argument("--secret-file", type=Path, required=True)
    parser.add_argument("--duration", type=int, default=3600)
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--role-arn")
    parser.add_argument("--role-session-name")
    parser.add_argument("--external-id-file", type=Path)
    options = parser.parse_args()
    # The parent selected this process through its profile. The isolated STS
    # client has no profiles and must not try to resolve that same name.
    for variable in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        os.environ.pop(variable, None)
    try:
        if sys.stdout.isatty():
            raise ValueError
        print(json.dumps(issue(options)))
    except Exception:
        sys.exit("Session issuance failed. Check TLS, private key file, profile and session limits.")
