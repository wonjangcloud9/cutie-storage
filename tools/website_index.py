"""Read a private index document through an existing authenticated boto3 client."""


def get_index(s3, bucket, directory=""):
    """Return a GetObject response. The caller must close its streaming Body."""
    if directory and (
        not directory.endswith("/")
        or any(part in ("", ".", "..") for part in directory[:-1].split("/"))
        or "\\" in directory
    ):
        raise ValueError("expected a relative directory ending in /")
    config = s3.get_bucket_website(Bucket=bucket)
    suffix = config["IndexDocument"]["Suffix"]
    if suffix in ("", ".", "..") or "/" in suffix or "\\" in suffix:
        raise ValueError("invalid index document")
    # Sign the resolved object separately so policies, audit and retention
    # checks see the exact key. Never follow redirects or render untrusted HTML.
    return s3.get_object(Bucket=bucket, Key=directory + suffix)
