"""Seal a database key or return it to Cutie Storage via a private provider pipe."""
import argparse
from pathlib import Path
import secrets
import sys

import pkcs11


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--module", required=True, type=Path)
    parser.add_argument("--token", required=True)
    parser.add_argument("--label", required=True)
    parser.add_argument("--pin-file", required=True, type=Path)
    parser.add_argument("--context", required=True)
    parser.add_argument("--seal", type=Path, help="Wrap a binary 32-byte key into a new file")
    parser.add_argument("wrapped", type=Path)
    args = parser.parse_args()
    if not args.context or not args.module.is_absolute():
        parser.error("Use an absolute PKCS#11 module path and a non-empty store context")
    if not args.seal and sys.stdout.isatty():
        parser.error("Refusing to write key material to a terminal")
    token = pkcs11.lib(str(args.module)).get_token(token_label=args.token)
    with token.open(user_pin=args.pin_file.read_text().rstrip("\r\n")) as session:
        key = session.get_key(object_class=pkcs11.ObjectClass.SECRET_KEY,
                              key_type=pkcs11.KeyType.AES, label=args.label)
        aad = b"cutie-db-v1\x00" + args.context.encode()
        if args.seal:
            raw = args.seal.read_bytes()
            if len(raw) != 32 or not any(raw):
                parser.error("Expected a 32-byte random database key")
            nonce = secrets.token_bytes(12)
            encrypted = key.encrypt(raw, mechanism=pkcs11.Mechanism.AES_GCM,
                                    mechanism_param=pkcs11.GCMParams(nonce, aad, 128))
            if len(encrypted) != 48:
                raise ValueError("Unexpected AES-GCM result")
            with args.wrapped.open("xb") as output:
                output.write(nonce + encrypted)
        else:
            wrapped = args.wrapped.read_bytes()
            if len(wrapped) != 60:
                raise ValueError("Invalid wrapped key length")
            raw = key.decrypt(wrapped[12:], mechanism=pkcs11.Mechanism.AES_GCM,
                              mechanism_param=pkcs11.GCMParams(wrapped[:12], aad, 128))
            if len(raw) != 32:
                raise ValueError("Invalid unwrapped key length")
            sys.stdout.buffer.write(raw)


if __name__ == "__main__":
    main()
