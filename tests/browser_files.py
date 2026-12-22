"""Run with Python Playwright and Chrome. All mutations use a disposable SQLite server."""

import json
import os
import secrets
import tempfile
from pathlib import Path
from urllib.request import urlopen

from local_store import start, test_certificate
from playwright.sync_api import expect, sync_playwright

import recovery

secret = secrets.token_hex(32)
with (
    tempfile.TemporaryDirectory() as root,
    start(Path(root) / "db", secret=secret) as (s3, _, _),
    sync_playwright() as pw,
):
    browser = pw.chromium.launch(channel="chrome")
    p = browser.new_page(locale="en-US")
    p.set_default_timeout(4000)
    p.on(
        "response",
        lambda r: (
            print(r.status, r.url.split("?")[0], flush=True)
            if r.status >= 400
            else None
        ),
    )
    p.on("pageerror", lambda error: print("JS error", error))
    p.on("dialog", lambda d: d.accept(d.default_value or "cutie-demo"))
    p.goto(s3.meta.endpoint_url + "/_cutie/files")
    p.fill("#access", "test")
    p.fill("#secret", secret)
    p.click("#login button")
    p.click("#create")
    expect(p.locator("#buckets button")).to_have_text("cutie-demo")
    expect(p.locator("#error")).to_be_empty()
    bucket = "cutie-demo"
    assert s3.get_bucket_versioning(Bucket=bucket).get("Status") == "Enabled", (
        p.inner_text("body")
    )
    key = "새 파일 +#%.txt"
    file = {"name": key, "mimeType": "text/plain", "buffer": b"Hello Cutie"}
    p.set_input_files("#picker", file)
    expect(p.locator("button.row")).to_contain_text(key)
    p.set_input_files("#picker", dict(file, buffer=b"oops"))
    expect(p.locator("#error")).to_contain_text("412")
    p.click("button.row")

    def click(name):
        p.get_by_text(name, exact=True).first.click()

    click("Preview")
    expect(p.locator("#detail pre")).to_have_text("Hello Cutie")
    click("Share")
    click("Create link")
    p.wait_for_function("document.querySelector('textarea').value.length > 0")
    assert urlopen(p.input_value("textarea")).read() == b"Hello Cutie"
    click("Delete")
    expect(p.locator("button.row")).to_have_count(0)
    p.click("#history")
    expect(p.locator("button.row")).to_have_count(2)
    p.locator("button.row").last.click()
    click("Restore copy")
    expect(p.locator("#modal")).not_to_be_visible()
    assert s3.get_object(Bucket=bucket, Key=key)["Body"].read() == b"Hello Cutie"
    p.click("#history")
    p.locator("button.row").last.click()
    click("Compare with current")
    expect(p.locator("#detail strong")).to_have_text("Identical bytes")
    p.click("#close")
    click("Bucket settings")
    p.fill("#detail input", "2")
    click("Save limit")
    expect(p.locator("#usage")).to_contain_text("2.0 MiB")
    p.click("#traffic")
    expect(p.locator("#detail")).to_contain_text("2xx")
    p.click("#close")
    p.click("#connect")
    expect(p.locator("#detail pre")).to_contain_text(bucket)
    assert secret not in p.inner_text("body")
    p.click("#close")
    click("Bucket settings")
    click("Remove limit")
    expect(p.locator("#usage")).to_contain_text("no quota")
    # Pass a real file to Chrome. Sending a 33 MiB buffer over Playwright's
    # control channel can time out before the browser even starts uploading.
    large = Path(root) / "movie.mp4"
    with large.open("wb") as stream:
        for i in range(33):
            stream.write(bytes([i]) * (1024 * 1024))
    p.set_input_files("#picker", large)
    expect(p.locator("#list")).to_contain_text("movie.mp4", timeout=30000)
    stored = s3.get_object(Bucket=bucket, Key=large.name)
    assert stored["ContentLength"] == large.stat().st_size
    with large.open("rb") as source, stored["Body"] as body:
        while chunk := source.read(1024 * 1024):
            assert body.read(len(chunk)) == chunk
        assert not body.read(1)
    p.click("#theme")
    p.set_viewport_size({"width": 375, "height": 812})
    assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
    p.click("#logout")
    expect(p.locator("#login")).to_be_visible()
    assert not p.input_value("#secret")
    security = Path(root) / "secure"
    security.mkdir()
    test_certificate(security / "cert", security / "private")
    (security / "key").write_bytes(os.urandom(32))
    (security / "profile.json").write_text(
        json.dumps(
            {
                "certificate": str(security / "cert"),
                "private_key": str(security / "private"),
                "db_key_file": str(security / "key"),
                "hybrid_only": False,
                "users": [],
                "protected_buckets": [],
            }
        )
    )
    with (
        (security / "audit").open("wb") as log,
        recovery.server(security / "db", security=security, error_log=log) as (live, _),
    ):
        live.create_bucket(Bucket="media")
        live.put_object(Bucket="media", Key="folder/sample.txt", Body=b"test")
        p = browser.new_page(locale="ko-KR", ignore_https_errors=True)
        p.on("dialog", lambda d: d.accept("alice"))
        p.goto(live.meta.endpoint_url + "/_cutie/files")
        p.fill("#access", "test")
        p.fill("#secret", recovery.secret)
        p.click("#login button")
        p.click("button.row")
        expect(p.locator("button.row")).to_contain_text("sample.txt")
        p.click("button.row")
        with p.expect_download() as download:
            click("다운로드")
        assert download.value.path().read_bytes() == b"test"
        p.click("#close")
        p.click("#keys")
        click("키 발급")
        expect(p.locator("#detail code")).to_contain_text("CUTI")
        p.click("#close")
        p.click("#keys")
        expect(p.locator("#detail code")).to_contain_text("alice")
        click("폐기")
        expect(p.locator("#detail .panel")).to_have_count(0)
    browser.close()
    print(
        "Browser upload, overwrite protection, preview, share, delete, restore, comparison, quota and traffic passed"
    )
