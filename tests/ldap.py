"""AssumeRoleWithLDAPIdentity against a fake LDAPS directory: bind, user list, refusals, outage and audit."""
import json
import os
import socket
import ssl
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
import xml.etree.ElementTree as ET

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from local_store import test_certificate
from recovery import server
from webhooks import authority

TEMPLATE = "uid={username},ou=people,dc=example,dc=test"
ACCOUNTS = {"uid=alice,ou=people,dc=example,dc=test": "correct horse",
            "uid=mallory,ou=people,dc=example,dc=test": "mallory-pass"}
binds = []
directory_up = [True]


def read_element(data, at):
    tag, first = data[at], data[at + 1]
    at += 2
    if first & 0x80:
        count = first & 0x7F
        length = int.from_bytes(data[at:at + count], "big")
        at += count
    else:
        length = first
    return tag, data[at:at + length], at + length


def encode(tag, content):
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    size = len(content).to_bytes(2, "big")
    return bytes([tag, 0x82]) + size + content


def handle(conn):
    try:
        data = b""
        while len(data) < 2 or len(data) < read_element(data + b"\0" * 4, 0)[2]:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk
        _, message, _ = read_element(data, 0)
        _, message_id, after = read_element(message, 0)
        tag, bind, _ = read_element(message, after)
        assert tag == 0x60
        _, version, at = read_element(bind, 0)
        _, dn, at = read_element(bind, at)
        auth_tag, password, _ = read_element(bind, at)
        dn, password = dn.decode(), password.decode()
        binds.append((dn, password, version, auth_tag))
        code = 0 if ACCOUNTS.get(dn) == password and password else 49
        response = encode(0x0A, bytes([code])) + encode(0x04, b"") + encode(0x04, b"")
        conn.sendall(encode(0x30, encode(0x02, message_id) + encode(0x61, response)))
        conn.recv(64)
    except (OSError, ssl.SSLError):
        pass
    finally:
        conn.close()


def serve(listener, context):
    while True:
        try:
            raw, _ = listener.accept()
        except OSError:
            return
        if not directory_up[0]:
            raw.close()
            continue
        try:
            conn = context.wrap_socket(raw, server_side=True)
        except (OSError, ssl.SSLError):
            raw.close()
            continue
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


def ldap_login(endpoint, cert, **fields):
    body = urllib.parse.urlencode(dict(Action="AssumeRoleWithLDAPIdentity", Version="2011-06-15", **fields))
    request = urllib.request.Request(endpoint + "/", data=body.encode(), method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
    context = ssl.create_default_context(cafile=str(cert))
    try:
        with urllib.request.urlopen(request, context=context) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def credentials(xml):
    ns = {"s": "https://sts.amazonaws.com/doc/2011-06-15/"}
    root = ET.fromstring(xml)
    c = root.find(".//s:Credentials", ns)
    return {k: c.find(f"s:{k}", ns).text for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")}, \
        root.find(".//s:AssumedRoleUser/s:Arn", ns).text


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
        authority(root)
        (root / "key").write_bytes(os.urandom(32))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / "leaf.pem", root / "leaf.key")
        listener = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=serve, args=(listener, context), daemon=True).start()
        port = listener.getsockname()[1]
        (root / "profile.json").write_text(json.dumps(dict(
            certificate=str(root / "cert"), private_key=str(root / "private"), db_key_file=str(root / "key"),
            hybrid_only=False, users=[], protected_buckets=[], bucket_owner_id="123456789012",
            ldap_trusts=[dict(name="Analysts", url=f"ldaps://127.0.0.1:{port}", ca_file=str(root / "ca.pem"),
                              user_dn_template=TEMPLATE, users=["alice", "bob"], buckets=["reports"],
                              role="reader")])))

        with (root / "audit").open("w") as log, server(root / "db", security=root, error_log=log) as (admin, _):
            endpoint = admin.meta.endpoint_url
            for b in ("reports", "private"):
                admin.create_bucket(Bucket=b)
            admin.put_object(Bucket="reports", Key="q4.csv", Body=b"revenue")

            status, body = ldap_login(endpoint, root / "cert", LDAPUsername="alice",
                                      LDAPPassword="correct horse", DurationSeconds="900")
            assert status == 200, body
            creds, arn = credentials(body)
            assert arn == "arn:aws:sts::123456789012:assumed-role/Analysts/alice", arn
            assert binds[-1] == ("uid=alice,ou=people,dc=example,dc=test", "correct horse", b"\x03", 0x80)
            reader = boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1", verify=str(root / "cert"),
                                  aws_access_key_id=creds["AccessKeyId"],
                                  aws_secret_access_key=creds["SecretAccessKey"],
                                  aws_session_token=creds["SessionToken"],
                                  config=Config(signature_version="s3v4", retries={"max_attempts": 0}))
            assert reader.get_object(Bucket="reports", Key="q4.csv")["Body"].read() == b"revenue"
            assert deny(reader.put_object, Bucket="reports", Key="x", Body=b"x") == "AccessDenied"
            assert deny(reader.list_objects_v2, Bucket="private") == "AccessDenied"
            print("An LDAP bind became a reader scoped to its bucket")

            before = len(binds)
            cases = [
                dict(LDAPUsername="alice", LDAPPassword="wrong"),
                dict(LDAPUsername="mallory", LDAPPassword="mallory-pass"),
                dict(LDAPUsername="alice", LDAPPassword=""),
                dict(LDAPUsername="alice,ou=admins", LDAPPassword="correct horse"),
                dict(LDAPUsername="*", LDAPPassword="correct horse"),
                dict(LDAPUsername="alice", LDAPPassword="correct horse", DurationSeconds="7200"),
                dict(LDAPUsername="alice", LDAPPassword="correct horse", Policy="{}"),
                dict(LDAPUsername="alice", LDAPPassword="correct horse",
                     RoleArn="arn:aws:iam::123456789012:role/Other"),
            ]
            for case in cases:
                status, body = ldap_login(endpoint, root / "cert", **case)
                assert status == 403, (case, status, body)
            # Only the wrong password and the unlisted but valid user reached the directory.
            assert [b[0].split(",")[0] for b in binds[before:]] == ["uid=alice", "uid=mallory"], binds[before:]
            print("Wrong password, unlisted user, empty password, DN injection, duration, policy and role were refused")

            directory_up[0] = False
            status, _ = ldap_login(endpoint, root / "cert", LDAPUsername="alice", LDAPPassword="correct horse")
            assert status == 503, status
            directory_up[0] = True
            status, _ = ldap_login(endpoint, root / "cert", LDAPUsername="alice", LDAPPassword="correct horse")
            assert status == 200
            print("A directory outage answered 503 and recovered without a restart")

        time.sleep(0.2)
        log_text = (root / "audit").read_text()
        assert "correct horse" not in log_text and "mallory-pass" not in log_text
        events = [json.loads(line) for line in log_text.splitlines() if line.startswith("{")]
        ldap_events = [e for e in events if e.get("request", {}) and
                       e["request"].get("operation") == "AssumeRoleWithLDAPIdentity"]
        assert ldap_events and all("ldap_user_sha256" in e["request"] for e in ldap_events), events[-3:]
        assert '"alice"' not in json.dumps(ldap_events)
        assert "directory unavailable" in log_text
        print("Audit records hold a username hash and never the password")
        listener.close()
