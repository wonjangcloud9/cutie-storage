"""Generate or rewrap a protected database key, or unwrap it for the provider pipe."""
import argparse
import os
import re
import tempfile
from pathlib import Path
import sys

from botocore.config import Config
from botocore.session import get_session


KEY_ARN = re.compile(
    r"arn:[^:]+:kms:[^:]+:[0-9]{12}:key/"
    r"(mrk-[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})"
)


def check_identity(requested, returned, require_arn=False):
    # A key ARN pins an immutable KMS key. Aliases are resolved by KMS.
    if requested.startswith("arn:") and ":key/" in requested and requested != returned:
        raise ValueError("KMS returned a different key ARN")
    if require_arn:
        match = KEY_ARN.fullmatch(returned or "")
        if not match:
            raise ValueError("KMS did not identify the wrapping key")
        return match.group(1)


def unwrap(client, key_id, ciphertext, context):
    result = client.decrypt(KeyId=key_id, CiphertextBlob=ciphertext,
                            EncryptionContext={"cutie-store": context})
    check_identity(key_id, result.get("KeyId"))
    key = result["Plaintext"]
    if len(key) != 32 or not any(key):
        raise ValueError("KMS returned an invalid database key")
    return key


def protect(client, key_id, path, context, rewrap=None, *, require_key_change=False):
    if require_key_change and not rewrap:
        raise ValueError("Key change requires rewrap")
    binding = {"cutie-store": context}
    if rewrap:
        destination, output = rewrap
        result = client.re_encrypt(
            SourceKeyId=key_id, DestinationKeyId=destination,
            SourceEncryptionContext=binding, DestinationEncryptionContext=binding,
            CiphertextBlob=path.read_bytes())
        source = check_identity(key_id, result.get("SourceKeyId"), require_key_change)
        target = check_identity(destination, result.get("KeyId"), require_key_change)
        # Related multi-Region keys share a key ID even when the ARNs differ.
        if require_key_change and source == target:
            raise ValueError("KMS wrapping key did not change")
        path = Path(output)
    else:
        result = client.generate_data_key_without_plaintext(
            KeyId=key_id, KeySpec="AES_256", EncryptionContext=binding)
        check_identity(key_id, result.get("KeyId"))
    blob = result["CiphertextBlob"]
    if not blob:
        raise ValueError("KMS returned empty ciphertext")
    # Publish only a complete, private file. Never replace an existing key or symlink.
    with tempfile.NamedTemporaryFile(dir=path.parent) as temp:
        temp.write(blob)
        temp.flush()
        os.fsync(temp.fileno())
        os.link(temp.name, path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("region")
    parser.add_argument("key_id")
    parser.add_argument("ciphertext", type=Path)
    parser.add_argument("context")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--generate", action="store_true")
    mode.add_argument("--rewrap", nargs=2, metavar=("NEW_KEY_ID", "NEW_FILE"))
    parser.add_argument("--require-key-change", action="store_true",
                        help="Require different source and destination KMS key IDs before publishing")
    args = parser.parse_args()
    if args.require_key_change and not args.rewrap:
        parser.error("--require-key-change needs --rewrap")
    provider = not (args.generate or args.rewrap)
    if provider and sys.stdout.isatty():
        parser.error("Refusing to write key material to a terminal")
    kms = get_session().create_client("kms", region_name=args.region,
                                      config=Config(connect_timeout=5, read_timeout=10,
                                                    retries={"max_attempts": 1}))
    if not provider:
        protect(kms, args.key_id, args.ciphertext, args.context, args.rewrap,
                require_key_change=args.require_key_change)
    else:
        sys.stdout.buffer.write(unwrap(kms, args.key_id, args.ciphertext.read_bytes(), args.context))
