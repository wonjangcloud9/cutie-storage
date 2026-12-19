"""Background scrub: clean passes, then a damaged body found without any GET."""
import base64
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import tempfile
import time
from urllib.request import Request, urlopen

from local_store import binary, new_client


def serve(folder, secret, rate, errors):
    env = dict(os.environ, CUTIE_BIND="127.0.0.1:0", CUTIE_DATA=str(folder), CUTIE_ACCESS_KEY="test",
               CUTIE_SECRET_KEY=secret, CUTIE_SCRUB_MIB_PER_MINUTE=str(rate))
    env.pop("CUTIE_SECURITY_FILE", None)
    proc = subprocess.Popen([binary], env=env, stdout=subprocess.PIPE, stderr=errors)
    address = proc.stdout.readline().decode().split("HTTP ")[1].split()[0]
    return proc, "http://" + address


def metrics(endpoint, secret):
    token = base64.b64encode(f"test:{secret}".encode()).decode()
    text = urlopen(Request(endpoint + "/_cutie/metrics", headers={"Authorization": "Basic " + token})).read().decode()
    return {m[1]: float(m[2]) for m in re.finditer(r"^(cutie_scrub_\w+) (\S+)$", text, re.M)}


def wait(endpoint, secret, done, seconds=40):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        m = metrics(endpoint, secret)
        if done(m):
            return m
        time.sleep(0.5)
    raise AssertionError(f"scrub did not get there: {m}")


def stop(proc):
    proc.terminate()
    proc.wait(timeout=15)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        secret = secrets.token_hex(32)
        errors = root / "errors"
        with errors.open("wb") as log:
            proc, endpoint = serve(root, secret, 60000, log)
            try:
                s3 = new_client(endpoint, secret)
                s3.create_bucket(Bucket="archive")
                s3.put_bucket_versioning(Bucket="archive", VersioningConfiguration={"Status": "Enabled"})
                for i in range(40):
                    s3.put_object(Bucket="archive", Key=f"small/{i}", Body=os.urandom(1000 + i),
                                  ChecksumAlgorithm="CRC32")
                s3.put_object(Bucket="archive", Key="private-name", Body=b"old version " * 100)
                s3.put_object(Bucket="archive", Key="private-name", Body=os.urandom(3 * 1024 * 1024))
                part = os.urandom(5 * 1024 * 1024)
                up = s3.create_multipart_upload(Bucket="archive", Key="multi")
                etags = [s3.upload_part(Bucket="archive", Key="multi", UploadId=up["UploadId"], PartNumber=n,
                                        Body=part)["ETag"] for n in (1, 2)]
                s3.complete_multipart_upload(Bucket="archive", Key="multi", UploadId=up["UploadId"],
                                             MultipartUpload={"Parts": [{"ETag": e, "PartNumber": n}
                                                                        for n, e in zip((1, 2), etags)]})
                # Two passes after the writes contain at least one full pass over 44 bodies:
                # 42 live objects and 2 versions of private-name, one of them old.
                start = metrics(endpoint, secret)
                first = wait(endpoint, secret,
                             lambda m: m["cutie_scrub_passes_total"] >= start["cutie_scrub_passes_total"] + 2)
                assert first["cutie_scrub_mismatches_total"] == 0, first
                assert first["cutie_scrub_skipped_total"] == 0, first
                bodies = first["cutie_scrub_verified_bodies_total"] - start["cutie_scrub_verified_bodies_total"]
                moved = first["cutie_scrub_verified_bytes_total"] - start["cutie_scrub_verified_bytes_total"]
                assert bodies >= 44 and moved >= 13 * 1024 * 1024, (start, first)
                assert first["cutie_scrub_last_pass_timestamp_seconds"] > time.time() - 60, first
                print(f"Clean passes verified {int(first['cutie_scrub_verified_bodies_total'])} bodies, "
                      f"{int(first['cutie_scrub_verified_bytes_total']) >> 20} MiB, no mismatch")
            finally:
                stop(proc)

        # Damage one old version on disk, as a bad sector would, keeping its length and checksums.
        db = sqlite3.connect(root / "cutie.db")
        db.create_function("cutie_history_writer", 0, lambda: 1)
        changed = db.execute("UPDATE history SET data=zeroblob(length(data)) WHERE key='private-name' AND length(data)=1200").rowcount
        db.commit()
        db.close()
        assert changed == 1, changed

        with errors.open("wb") as log:
            proc, endpoint = serve(root, secret, 60000, log)
            try:
                found = wait(endpoint, secret, lambda m: m["cutie_scrub_mismatches_total"] >= 1)
                assert found["cutie_scrub_mismatches_total"] == 1, found
                s3 = new_client(endpoint, secret)
                assert s3.head_object(Bucket="archive", Key="private-name")["ContentLength"] == 3 * 1024 * 1024
            finally:
                stop(proc)
        text = errors.read_text()
        assert "scrub: stored body does not match its checksums: bucket archive" in text, text
        assert "history seq" in text and "private-name" not in text, text
        print("Scrub reported the damaged old version by bucket and key hash, without a GET")

        # 0 turns it off: no metric moves.
        with errors.open("wb") as log:
            proc, endpoint = serve(root, secret, 0, log)
            try:
                time.sleep(6)
                off = metrics(endpoint, secret)
                assert off["cutie_scrub_verified_bodies_total"] == 0 and off["cutie_scrub_passes_total"] == 0, off
            finally:
                stop(proc)
        print("CUTIE_SCRUB_MIB_PER_MINUTE=0 turned the scrub off")
