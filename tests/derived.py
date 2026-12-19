"""Exercise real event frames, v1 piece boundaries and GET policy inheritance."""
import hashlib
import json
import tempfile

from botocore.exceptions import ClientError
from local_store import start


def reject(code, call, **args):
    try:
        call(**args)
    except ClientError as exc:
        assert exc.response["Error"]["Code"] == code, exc
    else:
        raise AssertionError(code)


def select(s3, args, expression, source=None):
    stream = s3.select_object_content(**args, Expression=expression)["Payload"]
    try:
        events = list(stream)
    finally:
        stream.close()
    assert events[-1] == {"End": {}}
    payload = b"".join(e["Records"]["Payload"] for e in events[:-2])
    stats = events[-2]["Stats"]["Details"]
    assert stats["BytesReturned"] == len(payload)
    assert stats["BytesProcessed"] == stats["BytesScanned"] == len(data if source is None else source)
    return payload


with tempfile.TemporaryDirectory() as folder, start(folder) as (s3, _, _):
    bucket = dict(Bucket="dataset")
    s3.create_bucket(**bucket)
    obj = dict(**bucket, Key="reports/records.csv")
    query = dict(**obj, ExpressionType="SQL", InputSerialization={"CSV":{"FileHeaderInfo":"IGNORE"}},
                 OutputSerialization={"CSV":{}})
    sql = "SELECT * FROM S3Object"
    reject("NoSuchKey", s3.get_object_torrent, **obj)
    reject("NoSuchKey", s3.select_object_content, **query, Expression=sql)
    rows = '1,"a,b"\n2,"한""글"\n'.encode() * 20000
    data = b"code,name\n# omitted\n" + rows
    s3.put_object(**obj, Body=data)
    assert select(s3, query, sql) == rows
    assert select(s3, query, "SELECT s._2, s._1 FROM S3Object AS s LIMIT 1") == b'"a,b",1\n'
    reject("InvalidArgument", s3.select_object_content, **query, Expression="SELECT * FROM objects")
    # WHERE, header names, CAST, LIKE, IN, BETWEEN, IS NULL and COUNT(*).
    table = b"name,age,city\nalice,30,Seoul\nbob,25,Busan\n\"carol, jr\",41,Seoul\ndave,n/a\n"
    s3.put_object(**obj, Body=table)
    named = dict(query, InputSerialization={"CSV": {"FileHeaderInfo": "USE"}})
    assert select(s3, query, "SELECT * FROM S3Object s WHERE s._3 = 'Seoul'", table) == \
        b'alice,30,Seoul\n"carol, jr",41,Seoul\n'
    assert select(s3, named, "SELECT s.name FROM S3Object s WHERE city = 'Seoul' AND age < 35", table) \
        == b"alice\n"
    assert select(s3, named, "SELECT name, age FROM S3Object WHERE age BETWEEN 25 AND 30 OR name LIKE 'c%'", table) \
        == b'alice,30\nbob,25\n"carol, jr",41\n'
    assert select(s3, named, "SELECT * FROM S3Object WHERE city IS NULL", table) == b"dave,n/a\n"
    assert select(s3, named, "SELECT COUNT(*) FROM S3Object WHERE name NOT IN ('bob', 'dave')", table) == b"2\n"
    assert select(s3, named, "SELECT name FROM S3Object WHERE city = 'Seoul' LIMIT 1", table) == b"alice\n"
    reject("InvalidArgument", s3.select_object_content, **query, Expression="SELECT * FROM S3Object WHERE city = 'x'")
    reject("InvalidArgument", s3.select_object_content, **query, Expression="SELECT * FROM S3Object WHERE _1 ~ 'x'")
    reject("InvalidArgument", s3.select_object_content, **named,
           Expression="SELECT * FROM S3Object WHERE CAST(age AS INT) > 1")
    s3.put_object(**obj, Body=data)
    size = 262144
    for content in [data, data[:size], b""]:
        s3.put_object(**obj, Body=content)
        with s3.get_object_torrent(**obj)["Body"] as body:
            torrent = body.read()
        hashes = b"".join(hashlib.sha1(content[n:n+size]).digest() for n in range(0,len(content),size))
        assert torrent == (f"d4:infod6:lengthi{len(content)}e4:name11:records.csv12:piece lengthi{size}e"
                           f"6:pieces{len(hashes)}:").encode() + hashes + b"7:privatei1eee"
    s3.put_object(**obj, Body=b'1,"unfinished')
    reject("InvalidArgument", s3.select_object_content, **dict(query, InputSerialization={"CSV":{}}), Expression=sql)
    s3.put_bucket_policy(**bucket, Policy=json.dumps(dict(Version="2012-10-17", Statement=[
        dict(Effect="Deny",Principal="*",Action="s3:GetObject",Resource="arn:aws:s3:::dataset/*")])))
    reject("AccessDenied", s3.get_object_torrent, **obj)
    reject("AccessDenied", s3.select_object_content, **query, Expression=sql)
    print("CSV projection, framing, private torrent piece hashes and read policy passed")
