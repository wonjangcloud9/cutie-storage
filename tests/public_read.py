"""Anonymous GET and HEAD only where a bucket policy allows s3:GetObject for everyone."""
import json
import os
from pathlib import Path
import secrets
import ssl
import tempfile
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

from botocore.exceptions import ClientError
from local_store import start, test_certificate
from recovery import server


def anonymous(endpoint, path, method="GET", context=None, data=None):
    """Status and body of an unsigned request."""
    request = Request(endpoint + path, method=method, data=data)
    try:
        with urlopen(request, timeout=5, context=context) as response:
            return response.status, response.read()
    except HTTPError as exc:
        body = exc.read()
        exc.close()
        return exc.code, body


def code(call):
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("request succeeded")


def policy(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


ALLOW = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
         "Resource": "arn:aws:s3:::site/public/*"}
DENY = {"Effect": "Deny", "Principal": "*", "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::site/public/blocked*"}


def exercise(s3, endpoint, context=None):
    s3.create_bucket(Bucket="site")
    for key in ("public/page.html", "public/blocked.txt", "private/secret.txt", "public/a b+c.txt"):
        s3.put_object(Bucket="site", Key=key, Body=key.encode(), ContentType="text/plain")
    get = lambda path, **kw: anonymous(endpoint, path, context=context, **kw)

    # Without a policy every unsigned request is refused.
    assert get("/site/public/page.html")[0] == 403

    # Only Allow s3:GetObject for "*" without conditions is accepted.
    for bad in (
        dict(ALLOW, Action="s3:PutObject"),
        dict(ALLOW, Action=["s3:GetObject", "s3:ListBucket"]),
        dict(ALLOW, Condition={"Bool": {"aws:SecureTransport": "true"}}),
        dict(ALLOW, Principal={"AWS": "arn:aws:iam::123456789012:root"}),
        dict(ALLOW, Resource="arn:aws:s3:::other/*"),
    ):
        assert code(lambda: s3.put_bucket_policy(Bucket="site", Policy=policy(bad))) == "MalformedPolicy", bad
    s3.put_bucket_policy(Bucket="site", Policy=policy(dict(ALLOW, Principal={"AWS": "*"}), DENY))

    status, body = get("/site/public/page.html")
    assert (status, body) == (200, b"public/page.html"), (status, body)
    assert get("/site/public/page.html", method="HEAD")[0] == 200
    assert get("/site/" + quote("public/a b+c.txt"))[1] == b"public/a b+c.txt"
    print("Anonymous GET and HEAD served public/ after an Allow statement")

    # A Deny still wins, other keys stay private, and only plain GET/HEAD is anonymous.
    assert get("/site/public/blocked.txt")[0] == 403
    assert get("/site/private/secret.txt")[0] == 403
    assert get("/site/public/missing.txt")[0] in (403, 404)
    assert get("/site/public/page.html?versionId=null")[0] == 403
    assert get("/site/public/page.html?response-content-type=text/html")[0] == 403
    assert get("/site/public/page.html", method="PUT", data=b"overwrite")[0] == 403
    assert get("/site/public/page.html", method="DELETE")[0] == 403
    assert get("/site?list-type=2")[0] == 403
    assert get("/site/public/page.html?tagging")[0] == 403
    assert get("/site/public/page.html?acl")[0] == 403
    assert get("/")[0] == 403
    assert s3.get_object(Bucket="site", Key="public/page.html")["Body"].read() == b"public/page.html"
    print("Deny, private keys, versions, overrides, writes, listings and subresources stayed refused")

    # Removing the policy closes the bucket again.
    s3.delete_bucket_policy(Bucket="site")
    assert get("/site/public/page.html")[0] == 403
    assert not s3.get_bucket_policy_status(Bucket="site")["PolicyStatus"]["IsPublic"]
    assert code(lambda: s3.get_bucket_policy_status(Bucket="absent-bucket")) == "NoSuchBucket"
    print("Deleting the policy closed anonymous access")

    # Block Public Access: BlockPublicPolicy refuses the grant, RestrictPublicBuckets ignores it.
    block = lambda policy_, restrict: s3.put_public_access_block(
        Bucket="site", PublicAccessBlockConfiguration=dict(
            BlockPublicAcls=True, IgnorePublicAcls=True,
            BlockPublicPolicy=policy_, RestrictPublicBuckets=restrict))
    block(True, False)
    assert code(lambda: s3.put_bucket_policy(Bucket="site", Policy=policy(ALLOW))) == "AccessDenied"
    s3.put_bucket_policy(Bucket="site", Policy=policy(DENY))
    assert not s3.get_bucket_policy_status(Bucket="site")["PolicyStatus"]["IsPublic"]
    block(False, True)
    s3.put_bucket_policy(Bucket="site", Policy=policy(ALLOW))
    assert s3.get_bucket_policy_status(Bucket="site")["PolicyStatus"]["IsPublic"]
    assert get("/site/public/page.html")[0] == 403
    s3.delete_public_access_block(Bucket="site")
    assert get("/site/public/page.html")[0] == 200
    s3.delete_bucket_policy(Bucket="site")
    print("BlockPublicPolicy refused the grant and RestrictPublicBuckets disabled it")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        with start(root / "plain") as (s3, _, _):
            exercise(s3, s3.meta.endpoint_url)

        # The same rules with TLS, SQLCipher and the audit log: the event names the anonymous actor.
        test_certificate(root / "cert", root / "private")
        (root / "key").write_bytes(os.urandom(32))
        (root / "profile.json").write_text(json.dumps(dict(
            certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"), users=[], protected_buckets=[],
            hybrid_only=os.getenv("CUTIE_REQUIRE_HYBRID_PYTHON") == "1")))
        context = ssl.create_default_context(cafile=str(root / "cert"))
        with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (s3, _):
            exercise(s3, s3.meta.endpoint_url, context)
        events = [json.loads(line) for line in (root / "audit").read_text().splitlines() if line.startswith("{")]
        actors = {e.get("request", {}).get("actor") for e in events if e.get("event") == "s3"}
        assert "anonymous" in actors, actors
        print("Security profile: same results, audit events record the anonymous actor")
