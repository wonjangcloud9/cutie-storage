"""Unwrap a 32-byte database key for the Cutie Storage provider pipe only."""
import argparse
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("region")
    parser.add_argument("key_id")
    parser.add_argument("ciphertext", type=Path)
    parser.add_argument("context")
    args = parser.parse_args()
    if sys.stdout.isatty():
        parser.error("Refusing to write key material to a terminal")
    kms = get_session().create_client("kms", region_name=args.region,
                                      config=Config(connect_timeout=5, read_timeout=10,
                                                    retries={"max_attempts": 1}))
    sys.stdout.buffer.write(unwrap(kms, args.key_id, args.ciphertext.read_bytes(), args.context))
