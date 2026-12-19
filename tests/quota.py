"""Bucket quotas through the admin API: every write path is counted and only growth is refused."""
import base64
import json
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from botocore.exceptions import ClientError
from local_store import start

MIB = 1024 * 1024


def admin(console, method, path, body=None, content_type="application/json", auth=True):
    headers = {"Authorization": console.get_header("Authorization")} if auth else {}
    if body is not None:
        headers["Content-Type"] = content_type
    url = console.full_url.rstrip("/") + "/admin/" + path
    req = Request(url, method=method, headers=headers,
                  data=None if body is None else json.dumps(body).encode())
    try:
        with urlopen(req) as r:
            text = r.read()
            return r.status, json.loads(text) if text else None
    except HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def code(call, **args):
    try:
        call(**args)
    except ClientError as e:
        return e.response["Error"]["Code"], e.response["ResponseMetadata"]["HTTPStatusCode"]
    return None


def usage(console, bucket):
    status, body = admin(console, "GET", "quotas")
    assert status == 200, body
    return next(b for b in body["buckets"] if b["bucket"] == bucket)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        # Existing data is counted when the quota tables are first installed.
        with start(root) as (s3, _, console):
            s3.create_bucket(Bucket="media")
            s3.put_object(Bucket="media", Key="before", Body=b"x" * 1000)
        db = sqlite3.connect(root / "cutie.db")
        triggers = [n for (n,) in db.execute("SELECT name FROM sqlite_schema WHERE type='trigger' AND name LIKE 'usage_%'")]
        assert len(triggers) == 9, triggers
        db.executescript("".join(f"DROP TRIGGER {n};" for n in triggers) + "DROP TABLE bucket_quotas; DROP TABLE bucket_usage;")
        db.close()

        with start(root) as (s3, _, console):
            assert usage(console, "media") == {"bucket": "media", "used_bytes": 1000, "quota_bytes": None}
            print("Usage of data written before the upgrade was counted at startup")

            # Admin API: credential, media type, body shape, unknown bucket.
            assert admin(console, "GET", "quotas", auth=False)[0] == 401
            assert admin(console, "PUT", "quotas/media", {"bytes": 5}, content_type="text/plain")[0] == 415
            assert admin(console, "PUT", "quotas/media", {"bytes": 0})[0] == 400
            assert admin(console, "PUT", "quotas/media", {"bytes": 5, "x": 1})[0] == 400
            assert admin(console, "PUT", "quotas/absent", {"bytes": 5})[0] == 404
            assert admin(console, "POST", "quotas/media", {"bytes": 5})[0] == 405
            assert admin(console, "GET", "no-such-route")[0] == 404
            print("Admin API refused missing credentials, other media types, bad bodies and unknown buckets")

            assert admin(console, "PUT", "quotas/media", {"bytes": 8 * MIB})[0] == 204
            assert usage(console, "media")["quota_bytes"] == 8 * MIB
            s3.put_object(Bucket="media", Key="a", Body=os.urandom(3 * MIB))
            s3.put_object(Bucket="media", Key="b", Body=os.urandom(3 * MIB))
            assert code(s3.put_object, Bucket="media", Key="c", Body=os.urandom(3 * MIB)) == ("QuotaExceeded", 400)
            assert code(s3.copy_object, Bucket="media", Key="c", CopySource={"Bucket": "media", "Key": "a"}) \
                == ("QuotaExceeded", 400)
            up = s3.create_multipart_upload(Bucket="media", Key="m")
            etag = s3.upload_part(Bucket="media", Key="m", UploadId=up["UploadId"], PartNumber=1,
                                  Body=os.urandom(5 * MIB))["ETag"]
            assert code(s3.complete_multipart_upload, Bucket="media", Key="m", UploadId=up["UploadId"],
                        MultipartUpload={"Parts": [{"ETag": etag, "PartNumber": 1}]}) == ("QuotaExceeded", 400)
            s3.abort_multipart_upload(Bucket="media", Key="m", UploadId=up["UploadId"])
            names = [o["Key"] for o in s3.list_objects_v2(Bucket="media")["Contents"]]
            assert names == ["a", "b", "before"], names
            print("PUT, copy and multipart completion over the quota returned QuotaExceeded and stored nothing")

            # Same-size overwrite, shrinking and deleting pass; then growth fits again.
            s3.put_object(Bucket="media", Key="a", Body=os.urandom(3 * MIB))
            s3.put_object(Bucket="media", Key="b", Body=b"small")
            assert usage(console, "media")["used_bytes"] == 3 * MIB + 5 + 1000
            s3.put_object(Bucket="media", Key="c", Body=os.urandom(3 * MIB))
            s3.delete_objects(Bucket="media", Delete={"Objects": [{"Key": "a"}, {"Key": "c"}]})
            assert usage(console, "media")["used_bytes"] == 5 + 1000

            # Versioned: old versions count, deleting a version frees space.
            s3.put_bucket_versioning(Bucket="media", VersioningConfiguration={"Status": "Enabled"})
            first = s3.put_object(Bucket="media", Key="v", Body=os.urandom(2 * MIB))["VersionId"]
            s3.put_object(Bucket="media", Key="v", Body=os.urandom(2 * MIB))
            assert code(s3.put_object, Bucket="media", Key="w", Body=os.urandom(2 * MIB)) == ("QuotaExceeded", 400)
            s3.delete_object(Bucket="media", Key="v", VersionId=first)
            s3.put_object(Bucket="media", Key="w", Body=os.urandom(1 * MIB))
            print("Overwrites, deletes and version deletes freed space; versioned history counted")

            # A quota below usage blocks growth but not deletes; clearing it lifts the limit.
            assert admin(console, "PUT", "quotas/media", {"bytes": 10})[0] == 204
            assert code(s3.put_object, Bucket="media", Key="tiny", Body=b"1") == ("QuotaExceeded", 400)
            s3.delete_object(Bucket="media", Key="before")
            assert admin(console, "DELETE", "quotas/media")[0] == 204
            s3.put_object(Bucket="media", Key="big", Body=os.urandom(9 * MIB))
            assert usage(console, "media")["quota_bytes"] is None
            s3.create_bucket(Bucket="other")
            assert usage(console, "other") == {"bucket": "other", "used_bytes": 0, "quota_bytes": None}
            print("A quota below usage blocked growth, allowed deletes, and clearing it lifted the limit")

        # Quotas and usage persist across a restart and match a full recount.
        with start(root) as (s3, _, console):
            used = usage(console, "media")["used_bytes"]
        db = sqlite3.connect(root / "cutie.db")
        recount = db.execute("SELECT (SELECT coalesce(sum(length(data)),0) FROM objects WHERE bucket='media')"
                             " + (SELECT coalesce(sum(length(data)),0) FROM history WHERE bucket='media')").fetchone()[0]
        assert used == recount, (used, recount)
        print(f"Usage after restart matched a full recount: {used} bytes")

    # Incremental snapshot of a secure store whose quota sits below its usage.
    import hashlib
    import ssl
    import subprocess
    from local_store import test_certificate
    import recovery
    from recovery import server
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        test_certificate(root / "cert", root / "private")
        (root / "key").write_bytes(os.urandom(32))
        (root / "profile.json").write_text(json.dumps(dict(
            certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
            hybrid_only=False, users=[], protected_buckets=[])))
        env = dict(os.environ, CUTIE_SECURITY_FILE=str(root / "profile.json"), CUTIE_ACCESS_KEY="test",
                   CUTIE_SECRET_KEY=recovery.secret)
        token = base64.b64encode(f"test:{recovery.secret}".encode()).decode()
        context = ssl.create_default_context(cafile=str(root / "cert"))

        def set_quota(endpoint, n):
            req = Request(endpoint + "/_cutie/admin/quotas/media", method="PUT", data=json.dumps({"bytes": n}).encode(),
                          headers={"Authorization": "Basic " + token, "Content-Type": "application/json"})
            assert urlopen(req, context=context).status == 204

        snap = [recovery.release, "--snapshot", root / "live" / "cutie.db", root / "profile.json"]
        with (root / "audit").open("wb") as log, server(root / "live", security=root, error_log=log) as (s3, _):
            s3.create_bucket(Bucket="media")
            s3.put_object(Bucket="media", Key="a", Body=os.urandom(MIB))
            first = subprocess.check_output(snap, env=dict(env, CUTIE_DATA=str(root / "g1")), timeout=60)
            base = json.loads(first.splitlines()[-1])["snapshot_sha256"]
            s3.put_object(Bucket="media", Key="b", Body=os.urandom(2 * MIB))
            set_quota(s3.meta.endpoint_url, 1000)
            second = subprocess.check_output([*snap, root / "g1" / "cutie.db", base],
                                             env=dict(env, CUTIE_DATA=str(root / "g2")), timeout=60)
            latest = json.loads(second.splitlines()[-1])["snapshot_sha256"]
            # Nothing changed: the next generation is byte-identical, quota included.
            idle = subprocess.check_output([*snap, root / "g2" / "cutie.db", latest],
                                           env=dict(env, CUTIE_DATA=str(root / "g3")), timeout=60)
            assert json.loads(idle.splitlines()[-1])["snapshot_sha256"] == latest
        with (root / "audit").open("ab") as log, \
                server(root / "g2", security=root, snapshot=latest, error_log=log) as (s3, _):
            names = [o["Key"] for o in s3.list_objects_v2(Bucket="media")["Contents"]]
            assert names == ["a", "b"], names
        print("An incremental snapshot copied usage and a quota below it unchanged")
