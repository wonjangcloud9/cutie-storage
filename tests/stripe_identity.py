"""Offline OIDC federation, JWKS rollover and scoped TLS admission."""

import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
from urllib.parse import urlsplit
import ssl
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import subprocess
import tempfile
import time
from unittest.mock import patch

import boto3
from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError
from recovery import release, server, secret
from local_store import test_certificate
from sealed_parts import setup


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def signer(root, kid):
    path = root / f"{kid}.pem"
    subprocess.run(["openssl", "genrsa", "-out", path, "2048"], check=True, stderr=subprocess.PIPE)
    modulus = subprocess.check_output(["openssl", "rsa", "-in", path, "-noout", "-modulus"])
    return dict(
        kid=kid,
        kty="RSA",
        alg="RS256",
        use="sig",
        e="AQAB",
        n=b64(bytes.fromhex(modulus.decode().split("=")[1])),
    )


def token(key="first", algorithm="RS256", **changes):
    now = int(time.time())
    claims = dict(iss=issuer, sub=subject, aud="cutie", iat=now, exp=now + 300)
    claims.update(changes)
    header = dict(alg=algorithm, typ="JWT", kid=key)
    data = ".".join(b64(json.dumps(x).encode()) for x in (header, claims)).encode()
    sig = subprocess.check_output(
        ["openssl", "dgst", "-sha256", "-sign", root / f"{key}.pem"], input=data
    )
    return data.decode() + "." + b64(sig)


def publish(*keys):
    tmp = jwks.with_suffix(".tmp")
    tmp.write_text(json.dumps(dict(keys=keys)))
    tmp.replace(jwks)


def deny(call, **kwargs):
    try:
        call(**kwargs)
    except ClientError as exc:
        assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 403, exc
        return
    raise AssertionError(call.__name__)


def client(service, credentials=None, key=None):
    if credentials:
        args = dict(
            aws_access_key_id=credentials["AccessKeyId"],
            aws_secret_access_key=credentials["SecretAccessKey"],
            aws_session_token=credentials["SessionToken"],
        )
    elif key:
        args = dict(aws_access_key_id=key, aws_secret_access_key=(root / key).read_text())
    else:
        args = dict(aws_access_key_id="unsigned", aws_secret_access_key="unsigned")
    version = ("s3v4" if service == "s3" else "v4") if credentials or key else UNSIGNED
    return boto3.client(
        service,
        region_name="us-east-1",
        endpoint_url=endpoint,
        verify=str(profile / "cert"),
        config=Config(signature_version=version, retries={"max_attempts": 0}),
        **args,
    )


with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ):
    root = Path(folder).resolve()
    profile = root / "tls"
    setup(profile)
    config = profile / "profile.json"
    catalog = root / "catalog"
    volumes = [root / str(i) for i in range(3)]
    for path in [catalog, *volumes]:
        path.mkdir()
    os.environ.update(
        CUTIE_ENGINE="stripe-v1",
        CUTIE_STRIPE_STS="1",
        CUTIE_DATA=str(catalog),
        CUTIE_SECURITY_FILE=str(config),
        CUTIE_VOLUMES=json.dumps(list(map(str, volumes))),
    )
    if os.environ.get("CUTIE_TEST_RAFT"):
        del os.environ["CUTIE_VOLUMES"]
    issuer = "https://identity.example.org/teams"
    subject = "employee-number-12345"
    jwks = root / "jwks.json"
    first, second = signer(root, "first"), signer(root, "second")
    publish(first)
    settings = json.loads(config.read_text())
    obj = dict(Bucket="team-files", Key="evidence")
    outside = dict(obj, Bucket="other-team")
    users = []
    for key, role in (("team-writer", "writer"), ("another", "writer"), ("launcher", "issuer")):
        path = root / key
        path.write_text(secrets.token_hex(32))
        users.append(
            dict(
                name=key,
                access_key=key,
                secret_file=str(path),
                role=role,
                buckets=["team-files"] if role == "writer" else [],
                session_tokens=role == "writer",
            )
        )
    settings.update(
        bucket_owner_id="123456789012",
        users=users,
        assume_roles=[
            dict(name="App", role="reader", buckets=["team-files"], trusted_access_keys=["launcher"])
        ],
        oidc_trusts=[
            dict(
                name="Reports",
                issuer=issuer,
                subject=subject,
                audience="cutie",
                jwks_file=str(jwks),
                buckets=["team-files"],
                role="reader",
            )
        ],
    )
    config.write_text(json.dumps(settings))
    subprocess.run([release, "--init-stripes"], check=True)
    with (
        (root / "audit").open("w") as audit,
        server(catalog, security=profile, error_log=audit) as (admin, proc),
    ):
        endpoint = admin.meta.endpoint_url
        admin.create_bucket(Bucket=obj["Bucket"])
        assert not admin.get_bucket_policy_status(Bucket=obj["Bucket"])["PolicyStatus"]["IsPublic"]
        admin.create_bucket(Bucket=outside["Bucket"])
        admin.put_object(**outside, Body=b"other")
        client("s3", key="team-writer").put_object(**obj, Body=b"hello")
        grant = client("sts", key="team-writer").get_session_token(DurationSeconds=900)["Credentials"]
        if os.environ.get("CUTIE_TEST_RAFT"):
            peer_path = root / "peer-gateway"
            peer_path.mkdir()
            subprocess.run([release, "--join-stripes"], check=True,
                           env=dict(os.environ, CUTIE_DATA=str(peer_path)))
            with server(peer_path, security=profile, error_log=audit) as (peer_admin, _):
                peer_grant = client("sts", key="team-writer").get_session_token(DurationSeconds=900)["Credentials"]
                endpoint = peer_admin.meta.endpoint_url
                remote = client("s3", peer_grant)
                for attempt in range(40):
                    try:
                        assert remote.get_object(**obj)["Body"].read() == b"hello"
                        break
                    except ClientError as exc:
                        if attempt == 39 or exc.response["ResponseMetadata"]["HTTPStatusCode"] != 403:
                            raise
                        time.sleep(0.2)
                deny(remote.get_object, **outside)
                endpoint = admin.meta.endpoint_url
            print("Live STS session propagated to a second gateway")
        writer = client("s3", grant)
        writer.put_object(**obj, Body=b"updated")
        deny(writer.put_object, **outside, Body=b"denied")
        deny(writer.copy_object, **obj, CopySource=outside)
        deny(writer.delete_object, **obj)
        part_obj = dict(Bucket="team-files", Key="staged")
        upload = dict(**part_obj, UploadId=writer.create_multipart_upload(**part_obj)["UploadId"])
        peer = client("s3", key="another")
        assert not peer.list_multipart_uploads(Bucket=obj["Bucket"]).get("Uploads")
        for action, extra in [
            (peer.list_parts, {}),
            (peer.abort_multipart_upload, {}),
            (peer.upload_part, dict(PartNumber=1, Body=b"bad")),
        ]:
            try:
                action(**upload, **extra)
            except ClientError as exc:
                assert exc.response["Error"]["Code"] == "NoSuchUpload", exc
            else:
                raise AssertionError(action.__name__)
        direct = client("s3", key="team-writer")
        part = direct.upload_part(**upload, PartNumber=1, Body=b"new")
        writer.complete_multipart_upload(
            **upload, MultipartUpload=dict(Parts=[dict(ETag=part["ETag"], PartNumber=1)])
        )
        assert direct.get_object(**part_obj)["Body"].read() == b"new"
        arn = "arn:aws:iam::123456789012:role/"
        sts = client("sts", key="launcher")
        local = sts.assume_role(RoleArn=arn + "App", RoleSessionName="run")["Credentials"]
        assert client("s3", local).get_object(**obj)["Body"].read() == b"updated"
        deny(sts.assume_role, RoleArn=arn + "Reports", RoleSessionName="blocked")
        exchange = client("sts").assume_role_with_web_identity
        request = dict(RoleArn=arn + "Reports", RoleSessionName="test", DurationSeconds=900)
        original = token()
        reply = exchange(**request, WebIdentityToken=original)
        assert reply["SubjectFromWebIdentityToken"] == subject
        credentials = reply["Credentials"]
        assert credentials["Expiration"].timestamp() <= time.time() + 300
        reader = client("s3", credentials)
        assert reader.get_object(**obj)["Body"].read() == b"updated"
        deny(reader.put_object, **obj, Body=b"no")
        deny(reader.get_object, **outside)
        deny(reader.list_buckets)
        for invalid in (
            token(algorithm="none"),
            token(aud="other"),
            token(sub="other"),
            token(iss=issuer + "/"),
            token(iat=int(time.time()) + 90),
            token(exp=1),
            token(nbf=int(time.time()) + 90),
            token(azp="other"),
            token("second"),
            original[:-6] + "AAAAAA",
        ):
            deny(exchange, **request, WebIdentityToken=invalid)
        deny(exchange, **request, WebIdentityToken=original, Policy="{}")
        publish(first, second)
        new_token = token("second")
        exchange(**request, WebIdentityToken=new_token)
        exchange(**request, WebIdentityToken=original)
        publish(second)
        deny(exchange, **request, WebIdentityToken=original)
        exchange(**request, WebIdentityToken=new_token)
        publish(second, second)
        deny(exchange, **request, WebIdentityToken=new_token)
        assert reader.get_object(**obj)["Body"].read() == b"updated"
        target = dict(Bucket=obj["Bucket"])
        origin = "https://portal.example.org"
        rules = [
            dict(
                AllowedMethods=["GET"],
                AllowedOrigins=[origin],
                AllowedHeaders=["x-amz-*"],
                ExposeHeaders=["ETag"],
            )
        ]
        config = dict(CORSConfiguration={"CORSRules": rules})
        deny(reader.get_bucket_cors, **target)
        deny(writer.put_bucket_cors, **target, **config)
        admin.put_bucket_cors(**target, **config)
        deny(writer.delete_bucket_cors, **target)
    publish(second)
    with server(catalog, security=profile) as (admin, _):
        endpoint = admin.meta.endpoint_url
        for saved in (grant, local, credentials):
            restored = client("s3", saved)
            assert restored.get_object(**obj)["Body"].read() == b"updated"
            deny(restored.get_object, **outside)
            deny(client("s3", dict(saved, SessionToken="wrong")).get_object, **obj)
        deny(client("s3", credentials).put_object, **obj, Body=b"denied")
        print("Restored scoped STS credentials after restart and rejected wrong tokens")
        assert admin.get_bucket_cors(**target)["CORSRules"] == rules
        tls = ssl.create_default_context(cafile=str(profile / "cert"))
        url = admin.meta.endpoint_url + "/team-files/evidence"

        def preflight(site, allowed):
            req = Request(
                url,
                method="OPTIONS",
                headers={
                    "Origin": site,
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "x-amz-date",
                },
            )
            try:
                with urlopen(req, context=tls, timeout=5) as result:
                    assert allowed and result.headers["Access-Control-Allow-Origin"] == site
            except HTTPError as exc:
                assert exc.code == 403 and not allowed

        preflight(origin, True)
        preflight("https://blocked.example.org", False)
        signed = admin.generate_presigned_url("get_object", Params=obj)
        with urlopen(Request(signed, headers={"Origin": origin}), context=tls, timeout=5) as reply:
            assert reply.headers["Access-Control-Allow-Origin"] == origin
            assert reply.headers["Access-Control-Expose-Headers"] == "ETag"
            assert reply.read() == b"updated"
        admin.delete_bucket_cors(**target)
        preflight(origin, False)
    users[0]["session_tokens"] = False
    (profile / "profile.json").write_text(json.dumps(settings))
    with server(catalog, security=profile) as (admin, _):
        endpoint = admin.meta.endpoint_url
        deny(client("s3", grant).get_object, **obj)
        assert client("s3", local).get_object(**obj)["Body"].read() == b"updated"
    users[0]["session_tokens"] = True
    (profile / "profile.json").write_text(json.dumps(settings))
    del os.environ["CUTIE_STRIPE_STS"]
    with server(catalog, security=profile) as (admin, _):
        endpoint = admin.meta.endpoint_url
        deny(client("s3", local).get_object, **obj)
    if not os.environ.get("CUTIE_TEST_RAFT"):
        os.environ["CUTIE_STRIPE_STS"] = "1"
        path = catalog / "sts-sessions-v1"
        raw = path.read_bytes()
        for value in (grant["AccessKeyId"], grant["SecretAccessKey"], grant["SessionToken"]):
            assert value.encode() not in raw
        path.write_bytes(raw[:-1])
        try:
            with server(catalog, security=profile, capture_errors=True):
                raise AssertionError("corrupt STS record accepted")
        except RuntimeError as e:
            assert str(e) == "Server did not start"
        path.write_bytes(raw)
        del os.environ["CUTIE_STRIPE_STS"]
    log = (root / "audit").read_text()
    assert "AssumeRoleWithWebIdentity" in log
    assert all(value not in log for value in (subject, original, new_token, credentials["SessionToken"]))
    print(
        "Scoped stripe TLS users, STS, OIDC validation, live JWKS rollover audit redaction and CORS restart passed"
    )

    os.environ["CUTIE_PRIVATE_ACLS"] = "1"
    bucket = dict(Bucket="restricted")
    blob = dict(**bucket, Key="record")
    block = dict(
        BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True
    )
    preferred = dict(Rules=[dict(ObjectOwnership="BucketOwnerPreferred")])

    def refused(code, fn, **kwargs):
        try:
            fn(**kwargs)
        except ClientError as exc:
            assert exc.response["Error"]["Code"] == code, exc
        else:
            raise AssertionError(fn)

    with server(catalog, security=profile) as (admin, _):
        endpoint = admin.meta.endpoint_url
        writer = client("s3", key="team-writer")
        deny(writer.get_bucket_acl, **target)
        deny(writer.put_object_acl, **obj, ACL="private")
        deny(writer.put_public_access_block, **target, PublicAccessBlockConfiguration=block)
        deny(writer.delete_bucket_ownership_controls, **target)
        admin.create_bucket(**bucket, ObjectOwnership="BucketOwnerEnforced")
        admin.put_object(**blob, Body=b"private")
        refused("AccessControlListNotSupported", admin.put_bucket_acl, **bucket, ACL="private")
        admin.put_bucket_ownership_controls(**bucket, OwnershipControls=preferred)
        admin.put_public_access_block(**bucket, PublicAccessBlockConfiguration=block)
        admin.put_bucket_request_payment(**bucket, RequestPaymentConfiguration={"Payer": "BucketOwner"})
        admin.put_bucket_accelerate_configuration(
            **bucket, AccelerateConfiguration={"Status": "Suspended"}
        )
        refused(
            "NotImplemented",
            admin.put_bucket_accelerate_configuration,
            **bucket,
            AccelerateConfiguration={"Status": "Enabled"},
        )
        expected = admin.get_bucket_acl(**bucket)
        policy = {name: expected[name] for name in ("Owner", "Grants")}
        assert (
            admin.list_objects_v2(**bucket, FetchOwner=True)["Contents"][0]["Owner"] == policy["Owner"]
        )
        admin.put_bucket_acl(**bucket, ACL="private")
        admin.put_object_acl(**blob, AccessControlPolicy=policy)
        refused("AccessControlListNotSupported", admin.put_object_acl, **blob, ACL="public-read")
        refused(
            "AccessControlListNotSupported",
            admin.put_bucket_acl,
            **bucket,
            AccessControlPolicy={**policy, "Owner": {"ID": "someone"}},
        )
    with server(catalog, security=profile) as (admin, _):
        assert admin.get_bucket_ownership_controls(**bucket)["OwnershipControls"] == preferred
        assert admin.get_public_access_block(**bucket)["PublicAccessBlockConfiguration"] == block
        assert admin.get_bucket_request_payment(**bucket)["Payer"] == "BucketOwner"
        assert admin.get_bucket_accelerate_configuration(**bucket)["Status"] == "Suspended"
        acl = admin.get_object_acl(**blob)
        assert {name: acl[name] for name in policy} == policy
        admin.delete_public_access_block(**bucket)
        admin.delete_bucket_ownership_controls(**bucket)
        refused("NoSuchPublicAccessBlockConfiguration", admin.get_public_access_block, **bucket)
        refused("OwnershipControlsNotFoundError", admin.get_bucket_ownership_controls, **bucket)
        refused("AccessControlListNotSupported", admin.put_bucket_acl, **bucket, ACL="private")
        assert admin.get_object(**blob)["Body"].read() == b"private"
    print(
        "Stripe canonical owner, private ACL, public access block and local control persistence passed"
    )

    policy_doc = dict(
        Version="2012-10-17",
        Statement=[
            dict(
                Effect="Deny",
                Principal="*",
                Resource="arn:aws:s3:::team-files/evid*",
                Action=[
                    "s3:GetObject",
                    "s3:PutObject",
                    "s3:DeleteObject",
                    "s3:GetObjectTagging",
                    "s3:ListMultipartUploadParts",
                    "s3:AbortMultipartUpload",
                ],
            )
        ],
    )
    with server(catalog, security=profile) as (admin, _):
        endpoint = admin.meta.endpoint_url
        writer = client("s3", key="team-writer")
        upload = dict(**obj, UploadId=admin.create_multipart_upload(**obj)["UploadId"])
        deny(writer.put_bucket_policy, **target, Policy=json.dumps(policy_doc))
        admin.put_bucket_policy(**target, Policy=json.dumps(policy_doc))
        for change in [
            dict(Effect="Allow"),
            dict(Condition={"Null": {"s3:RequestObjectTag/a": "true"}}),
            dict(Resource="arn:aws:s3:::unrelated/*"),
        ]:
            bad = dict(policy_doc, Statement=[dict(policy_doc["Statement"][0], **change)])
            refused("MalformedPolicy", admin.put_bucket_policy, **target, Policy=json.dumps(bad))
        deny(writer.get_object, **obj)
        deny(writer.delete_bucket_policy, **target)
    with server(catalog, security=profile) as (admin, _):
        assert json.loads(admin.get_bucket_policy(**target)["Policy"]) == policy_doc
        assert not admin.get_bucket_policy_status(**target)["PolicyStatus"]["IsPublic"]
        deny(admin.get_object, **obj)
        deny(admin.head_object, **obj)
        deny(admin.put_object, **obj, Body=b"overwritten")
        deny(admin.delete_object, **obj)
        deny(admin.get_object_tagging, **obj)
        deny(admin.copy_object, **outside, CopySource=obj)
        deny(admin.create_multipart_upload, **obj)
        deny(admin.upload_part, **upload, Body=b"blocked", PartNumber=1)
        deny(admin.abort_multipart_upload, **upload)
        deny(admin.list_parts, **upload)
        admin.put_object(**target, Key="permitted", Body=b"ok")
        outcome = admin.delete_objects(
            **target, Delete={"Objects": [{"Key": obj["Key"]}, {"Key": "permitted"}]}
        )
        assert outcome["Errors"][0]["Code"] == "AccessDenied"
        assert outcome["Deleted"][0]["Key"] == "permitted"
        admin.delete_bucket_policy(**target)
        refused("NoSuchBucketPolicy", admin.get_bucket_policy, **target)
        admin.abort_multipart_upload(**upload)
        assert admin.get_object(**obj)["Body"].read() == b"updated"
    print("Stripe bucket deny policy, multipart, copy, batch and owner checks passed")

    replication = dict(
        Role="arn:aws:iam::123456789012:role/Copy",
        Rules=[
            dict(
                ID="archive",
                Prefix="evidence/",
                Status="Enabled",
                Destination=dict(Bucket="arn:aws:s3:::backup-records"),
            )
        ],
    )
    with server(catalog, security=profile) as (admin, _):
        refused(
            "InvalidRequest",
            admin.put_bucket_replication,
            **bucket,
            ReplicationConfiguration=replication,
        )
        admin.put_bucket_versioning(**bucket, VersioningConfiguration={"Status": "Enabled"})
        admin.put_bucket_replication(**bucket, ReplicationConfiguration=replication)
        admin.put_bucket_default_storage_class(
            **bucket, DefaultStorageClassConfiguration={"DefaultStorageClass": "STANDARD"}
        )
    with server(catalog, security=profile) as (admin, _):
        assert admin.get_bucket_replication(**bucket)["ReplicationConfiguration"] == replication
        admin.delete_bucket_replication(**bucket)
        refused("ReplicationConfigurationNotFoundError", admin.get_bucket_replication, **bucket)
        assert (
            admin.get_bucket_default_storage_class(**bucket)["DefaultStorageClassConfiguration"][
                "DefaultStorageClass"
            ]
            == "STANDARD"
        )
    print("Stripe owner-bound multipart, replication controls and STANDARD class passed")

    domain = "s3.cutie.test"
    test_certificate(profile / "cert", profile / "private", domain=domain)
    dns = socket.getaddrinfo

    def resolve(name, *args, **kwargs):
        assert name in ("127.0.0.1", domain) or name.endswith("." + domain)
        return dns("127.0.0.1", *args, **kwargs)

    with (
        patch.dict(os.environ, CUTIE_S3_DOMAIN=domain),
        patch("socket.getaddrinfo", resolve),
        server(catalog, security=profile) as (local, _),
    ):
        endpoint = f"https://{domain}:{urlsplit(local.meta.endpoint_url).port}"

        def api(service):
            return boto3.client(
                service,
                endpoint_url=endpoint,
                verify=str(profile / "cert"),
                aws_access_key_id="test",
                aws_secret_access_key=secret,
                region_name="us-east-1",
                config=Config(
                    proxies={}, s3={"addressing_style": "virtual"}, retries={"max_attempts": 0}
                ),
            )

        s3, control = api("s3"), api("s3control")
        account = dict(AccountId="123456789012", ResourceArn="arn:aws:s3:::team-files")
        clause = dict(
            policy_doc["Statement"][0], Condition={"StringEquals": {"s3:BucketTag/TEAM": "sealed"}}
        )
        document = json.dumps(dict(policy_doc, Statement=[clause]))
        refused("InvalidRequest", s3.put_bucket_policy, **target, Policy=document)
        s3.put_bucket_abac(**target, AbacStatus={"Status": "Enabled"})
        assert s3.get_bucket_abac(**target)["AbacStatus"]["Status"] == "Enabled"
        s3.put_bucket_policy(**target, Policy=document)
        tags = [{"Key": "team", "Value": "sealed"}]
        control.tag_resource(**account, Tags=tags)
        assert control.list_tags_for_resource(**account)["Tags"] == tags
        deny(s3.get_object, **obj)
        refused("InvalidTag", control.tag_resource, **account, Tags=[{"Key": "TEAM", "Value": "open"}])
        refused("InvalidRequest", s3.put_bucket_abac, **target, AbacStatus={"Status": "Disabled"})
        refused("InvalidRequest", s3.delete_bucket_tagging, **target)
        control.untag_resource(**account, TagKeys=["team"])
        assert s3.get_object(**obj)["Body"].read() == b"updated"
        s3.delete_bucket_policy(**target)
        s3.put_bucket_abac(**target, AbacStatus={"Status": "Disabled"})
    print("Stripe S3 Control signature checks and tag-based bucket denial passed")

    test_certificate(profile / "cert", profile / "private")
    arn1 = "arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111"
    arn2 = arn1.replace("11111111-", "22222222-")
    path1, path2 = root / "provider1", root / "provider2"
    path1.write_bytes(os.urandom(32))
    path2.write_bytes(os.urandom(32))
    commands = {arn1: ["/bin/cat", str(path1)], arn2: ["/bin/cat", str(path2)]}
    kms = root / "kms.json"
    kms.write_text(json.dumps(commands))
    os.environ["CUTIE_OBJECT_KMS_CONFIG"] = str(kms)

    def update(arn):
        return dict(ObjectEncryption=dict(SSEKMS=dict(KMSKeyArn=arn)))

    def hashes():
        return {
            f.name: hashlib.sha256(f.read_bytes()).hexdigest()
            for f in Path(os.environ.get("CUTIE_TEST_DISK", volumes[0])).glob("*.shard")
        }

    def refuse_start():
        result = subprocess.run(
            [release],
            env=dict(
                os.environ, CUTIE_BIND="127.0.0.1:0", CUTIE_ACCESS_KEY="test", CUTIE_SECRET_KEY=secret
            ),
            capture_output=True,
            timeout=10,
        )
        assert result.returncode != 0 and b"HTTPS " not in result.stdout

    with server(catalog, security=profile) as (s3, _):
        endpoint = s3.meta.endpoint_url
        clear = b"before conversion" * 50000
        current = s3.put_object(**obj, Body=clear)
        backup = dict(**target, Key="independent-copy")
        s3.copy_object(**backup, CopySource=obj)
        deny(client("s3", key="team-writer").update_object_encryption, **obj, **update(arn1))
        s3.update_object_encryption(**obj, **update(arn1))
        assert s3.get_object(**backup)["Body"].read() == clear
        assert s3.head_object(**backup)["ServerSideEncryption"] == "AES256"
        assert s3.head_object(**obj)["SSEKMSKeyId"] == arn1
        refused(
            "InvalidBucketState",
            s3.put_bucket_versioning,
            **target,
            VersioningConfiguration={"Status": "Enabled"},
        )
        multi = dict(**target, Key="wrapped-multipart")
        blocks = [b"Q" * (5 * 1024 * 1024), b"final"]
        upload = dict(**multi, UploadId=s3.create_multipart_upload(**multi)["UploadId"])
        parts = []
        for number, data in enumerate(blocks, 1):
            part = s3.upload_part(**upload, PartNumber=number, Body=data)
            parts.append({"PartNumber": number, "ETag": part["ETag"]})
        completed = s3.complete_multipart_upload(**upload, MultipartUpload={"Parts": parts})
        s3.update_object_encryption(**multi, **update(arn1))
        first_generation = hashes()
        assert first_generation
        s3.update_object_encryption(**multi, **update(arn2))
        s3.update_object_encryption(**obj, **update(arn2))
        assert hashes() == first_generation
        assert s3.head_object(**obj)["ETag"] == current["ETag"]
        assert s3.get_object(**obj, Range="bytes=42-67")["Body"].read() == clear[42:68]
        # A copy leaves the key of its source, as in S3, unless it names one.
        s3.copy_object(**backup, CopySource=obj)
        assert s3.head_object(**backup)["ServerSideEncryption"] == "AES256"
        assert s3.get_object(**backup)["Body"].read() == clear
        upload = dict(**backup, UploadId=s3.create_multipart_upload(**backup)["UploadId"])
        part = s3.upload_part_copy(**upload, PartNumber=1, CopySource=obj)
        assert part["CopyPartResult"]["ETag"] == current["ETag"]
        s3.abort_multipart_upload(**upload)
        refused("InvalidBucketState", s3.update_object_encryption, **blob, **update(arn2))
        empty = dict(**target, Key="empty")
        s3.put_object(**empty, Body=b"")
        s3.update_object_encryption(**empty, **update(arn2))
        assert s3.get_object(**empty)["Body"].read() == b""
    with patch.dict(os.environ):
        del os.environ["CUTIE_OBJECT_KMS_CONFIG"]
        refuse_start()
    kms.write_text(json.dumps({arn2: commands[arn1]}))
    refuse_start()
    kms.write_text(json.dumps({arn2: commands[arn2]}))
    run = subprocess.run([release, "--scrub-stripes"], check=True)
    with server(catalog, security=profile) as (s3, _):
        joined = s3.get_object(**multi)
        assert joined["ETag"] == completed["ETag"] and joined["Body"].read() == b"".join(blocks)
        restored = s3.get_object(**obj)
        assert restored["SSEKMSKeyId"] == arn2 and restored["ServerSideEncryption"] == "aws:kms"
        assert restored["Body"].read() == clear
    print(
        "Stripe KMS conversion, immutable rewrap, copy isolation, missing and incorrect KEK refusal passed"
    )
