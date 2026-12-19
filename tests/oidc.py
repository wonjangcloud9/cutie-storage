"""OIDC federation on the default engine: token checks, scoped access, JWKS rollover and audit redaction."""
import base64
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

import boto3
from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError
from local_store import test_certificate
from recovery import server

ISSUER = "https://issuer.example.test"
SUBJECT = "repo:example/reports:ref:refs/heads/main"
ARN = "arn:aws:iam::123456789012:role/Reports"


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def signer(root, kid):
    path = root / f"{kid}.pem"
    subprocess.run(["openssl", "genrsa", "-out", path, "2048"], check=True, stderr=subprocess.PIPE)
    modulus = subprocess.check_output(["openssl", "rsa", "-in", path, "-noout", "-modulus"])
    return dict(kid=kid, kty="RSA", alg="RS256", use="sig", e="AQAB",
                n=b64(bytes.fromhex(modulus.decode().split("=")[1])))


def token(root, key="first", algorithm="RS256", **changes):
    now = int(time.time())
    claims = dict(iss=ISSUER, sub=SUBJECT, aud="cutie", iat=now, exp=now + 300)
    claims.update(changes)
    header = dict(alg=algorithm, typ="JWT", kid=key)
    data = ".".join(b64(json.dumps(x).encode()) for x in (header, claims)).encode()
    sig = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", root / f"{key}.pem"], input=data)
    return data.decode() + "." + b64(sig)


def deny(fn, **args):
    try:
        fn(**args)
    except ClientError as e:
        return e.response["Error"]["Code"]
    raise AssertionError(f"{fn.__name__} was allowed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        test_certificate(root / "cert", root / "private")
        (root / "key").write_bytes(os.urandom(32))
        first, second = signer(root, "first"), signer(root, "second")
        jwks = root / "jwks.json"

        def publish(*keys):
            tmp = jwks.with_suffix(".tmp")
            tmp.write_text(json.dumps(dict(keys=keys)))
            tmp.replace(jwks)

        publish(first)
        (root / "profile.json").write_text(json.dumps(dict(
            certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
            hybrid_only=False, users=[], protected_buckets=[], bucket_owner_id="123456789012",
            oidc_trusts=[dict(name="Reports", issuer=ISSUER, subject=SUBJECT, audience="cutie",
                              jwks_file=str(jwks), buckets=["reports"], role="reader"),
                         dict(name="Uploads", issuer=ISSUER, subject=SUBJECT, audience="uploader",
                              jwks_file=str(jwks), buckets=["uploads"], role="writer")])))

        with (root / "audit").open("wb") as log, server(root / "db", security=root, error_log=log) as (admin, _):
            endpoint = admin.meta.endpoint_url
            for b in ("reports", "private", "uploads"):
                admin.create_bucket(Bucket=b)
            admin.put_object(Bucket="reports", Key="q4.csv", Body=b"revenue")
            admin.put_object(Bucket="private", Key="secret", Body=b"no")

            def client(service, creds=None):
                kwargs = dict(endpoint_url=endpoint, region_name="us-east-1", verify=str(root / "cert"))
                if creds is None:
                    kwargs["config"] = Config(signature_version=UNSIGNED, retries={"max_attempts": 0})
                else:
                    kwargs.update(aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
                                  aws_session_token=creds["SessionToken"],
                                  config=Config(signature_version="s3v4", retries={"max_attempts": 0}))
                return boto3.client(service, **kwargs)

            exchange = client("sts").assume_role_with_web_identity
            request = dict(RoleArn=ARN, RoleSessionName="ci", DurationSeconds=900)
            original = token(root)
            reply = exchange(**request, WebIdentityToken=original)
            assert reply["SubjectFromWebIdentityToken"] == SUBJECT
            creds = reply["Credentials"]
            assert creds["Expiration"].timestamp() <= time.time() + 300
            reader = client("s3", creds)
            assert reader.get_object(Bucket="reports", Key="q4.csv")["Body"].read() == b"revenue"
            assert [o["Key"] for o in reader.list_objects_v2(Bucket="reports")["Contents"]] == ["q4.csv"]
            assert deny(reader.put_object, Bucket="reports", Key="x", Body=b"x") == "AccessDenied"
            assert deny(reader.get_object, Bucket="private", Key="secret") == "AccessDenied"
            assert deny(reader.delete_object, Bucket="reports", Key="q4.csv") == "AccessDenied"
            assert deny(reader.list_buckets) == "AccessDenied"
            print("A web identity token became a reader scoped to its bucket")

            up = exchange(RoleArn=ARN.replace("Reports", "Uploads"), RoleSessionName="ci", DurationSeconds=900,
                          WebIdentityToken=token(root, aud="uploader"))["Credentials"]
            writer = client("s3", up)
            writer.put_object(Bucket="uploads", Key="small", Body=b"hi")
            part = os.urandom(5 * 1024 * 1024)
            mp = writer.create_multipart_upload(Bucket="uploads", Key="big")
            etags = [writer.upload_part(Bucket="uploads", Key="big", UploadId=mp["UploadId"], PartNumber=n,
                                        Body=part)["ETag"] for n in (1, 2)]
            writer.complete_multipart_upload(Bucket="uploads", Key="big", UploadId=mp["UploadId"],
                                             MultipartUpload={"Parts": [{"ETag": e, "PartNumber": n}
                                                                        for n, e in zip((1, 2), etags)]})
            assert admin.head_object(Bucket="uploads", Key="big")["ContentLength"] == 10 * 1024 * 1024
            assert deny(writer.put_object, Bucket="reports", Key="x", Body=b"x") == "AccessDenied"
            assert deny(exchange, RoleArn=ARN.replace("Reports", "Uploads"), RoleSessionName="ci",
                        WebIdentityToken=token(root)) == "AccessDenied"
            print("A writer trust uploaded, including multipart, only into its bucket")

            invalid = [token(root, algorithm="none"), token(root, aud="other"), token(root, sub="other"),
                       token(root, iss=ISSUER + "/"), token(root, iat=int(time.time()) + 90), token(root, exp=1),
                       token(root, nbf=int(time.time()) + 90), token(root, azp="other"), token(root, "second"),
                       original[:-6] + "AAAAAA"]
            for bad in invalid:
                deny(exchange, **request, WebIdentityToken=bad)
            deny(exchange, **request, WebIdentityToken=original, Policy="{}")
            deny(exchange, RoleArn=ARN.replace("Reports", "Other"), RoleSessionName="ci", WebIdentityToken=original)
            print("Wrong algorithm, audience, subject, issuer, times, azp, key, signature, policy and role were refused")

            publish(first, second)
            newer = token(root, "second")
            exchange(**request, WebIdentityToken=newer)
            exchange(**request, WebIdentityToken=original)
            publish(second)
            deny(exchange, **request, WebIdentityToken=original)
            exchange(**request, WebIdentityToken=newer)
            publish(second, second)
            deny(exchange, **request, WebIdentityToken=newer)
            print("JWKS rollover took effect on the next exchange, and a duplicate key id was refused")

        log = (root / "audit").read_text()
        assert "AssumeRoleWithWebIdentity" in log
        assert all(v not in log for v in (SUBJECT, original, newer, creds["SessionToken"], creds["SecretAccessKey"]))
        print("Audit recorded the exchange without subject, tokens or credentials")
