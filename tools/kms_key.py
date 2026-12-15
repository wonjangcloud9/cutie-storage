"""Generate or rewrap a protected database key, or unwrap it for the provider pipe."""
import argparse
import os
import tempfile
from pathlib import Path
import sys

from botocore.config import Config
from botocore.session import get_session


def unwrap(client, key_id, ciphertext, context):
    result = client.decrypt(KeyId=key_id, CiphertextBlob=ciphertext,
                            EncryptionContext={"cutie-store": context})
    key = result["Plaintext"]
    if len(key) != 32:
        raise ValueError("KMS returned an invalid database key")
    return key


def protect(client, key_id, path, context, rewrap=None):
    binding = {"cutie-store": context}
    if rewrap:
        destination, output = rewrap
        result = client.re_encrypt(
            SourceKeyId=key_id, DestinationKeyId=destination,
            SourceEncryptionContext=binding, DestinationEncryptionContext=binding,
            CiphertextBlob=path.read_bytes())
        path = Path(output)
    else:
        result = client.generate_data_key_without_plaintext(
            KeyId=key_id, KeySpec="AES_256", EncryptionContext=binding)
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
    args = parser.parse_args()
    provider = not (args.generate or args.rewrap)
    if provider and sys.stdout.isatty():
        parser.error("Refusing to write key material to a terminal")
    kms = get_session().create_client("kms", region_name=args.region,
                                      config=Config(connect_timeout=5, read_timeout=10,
                                                    retries={"max_attempts": 1}))
    if not provider:
        protect(kms, args.key_id, args.ciphertext, args.context, args.rewrap)
    else:
        sys.stdout.buffer.write(unwrap(kms, args.key_id, args.ciphertext.read_bytes(), args.context))
