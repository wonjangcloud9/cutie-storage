"""Seal or rewrap a database key, or return it through the private provider pipe."""
import argparse
import os
from pathlib import Path
import secrets
import sys
import tempfile

import pkcs11


def lookup(session, label):
    return session.get_key(object_class=pkcs11.ObjectClass.SECRET_KEY,
                           key_type=pkcs11.KeyType.AES, label=label)


def unseal(key, wrapped, aad):
    if len(wrapped) != 60:
        raise ValueError("Invalid wrapped key length")
    raw = key.decrypt(wrapped[12:], mechanism=pkcs11.Mechanism.AES_GCM,
                      mechanism_param=pkcs11.GCMParams(wrapped[:12], aad, 128))
    if len(raw) != 32 or not any(raw):
        raise ValueError("Invalid database key")
    return raw


def seal(key, raw, aad):
    attr = pkcs11.Attribute
    if (not key[attr.TOKEN] or not key[attr.SENSITIVE] or key[attr.EXTRACTABLE]
            or key[attr.VALUE_LEN] != 32):
        raise ValueError("Expected a persistent, sensitive, non-extractable AES-256 key")
    if len(raw) != 32 or not any(raw):
        raise ValueError("Expected a 32-byte random database key")
    nonce = secrets.token_bytes(12)
    encrypted = key.encrypt(raw, mechanism=pkcs11.Mechanism.AES_GCM,
                            mechanism_param=pkcs11.GCMParams(nonce, aad, 128))
    wrapped = nonce + encrypted
    # Verify the exact serialized IV and tag before publishing. Some providers
    # generate their own IV instead of accepting the caller's nonce.
    if not secrets.compare_digest(unseal(key, wrapped, aad), raw):
        raise ValueError("Wrapped key verification failed")
    return wrapped


def publish(path, wrapped):
    with tempfile.NamedTemporaryFile(dir=path.parent) as output:
        output.write(wrapped)
        output.flush()
        os.fsync(output.fileno())
        os.link(output.name, path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--module", required=True, type=Path)
    parser.add_argument("--token", required=True)
    parser.add_argument("--label", required=True)
    parser.add_argument("--pin-file", required=True, type=Path)
    parser.add_argument("--context", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--seal", type=Path, help="Wrap a binary 32-byte key into a new file")
    mode.add_argument("--rewrap", nargs=2, metavar=("NEW_LABEL", "NEW_FILE"),
                      help="Rewrap under another AES key on this token")
    parser.add_argument("wrapped", type=Path)
    args = parser.parse_args()
    if not args.context or not args.label or not args.module.is_absolute():
        parser.error("Use an absolute PKCS#11 module path and non-empty label and store context")
    if args.rewrap and args.rewrap[0] in ("", args.label):
        parser.error("Rewrapping requires a different key label")
    if not (args.seal or args.rewrap) and sys.stdout.isatty():
        parser.error("Refusing to write key material to a terminal")
    token = pkcs11.lib(str(args.module)).get_token(token_label=args.token)
    with token.open(user_pin=args.pin_file.read_text().rstrip("\r\n")) as session:
        key = lookup(session, args.label)
        aad = b"cutie-db-v1\x00" + args.context.encode()
        if args.seal:
            publish(args.wrapped, seal(key, args.seal.read_bytes(), aad))
        elif args.rewrap:
            label, destination = args.rewrap
            target = lookup(session, label)
            if target.handle == key.handle:
                raise ValueError("Wrapping key did not change")
            raw = unseal(key, args.wrapped.read_bytes(), aad)
            publish(Path(destination), seal(target, raw, aad))
        else:
            sys.stdout.buffer.write(unseal(key, args.wrapped.read_bytes(), aad))


if __name__ == "__main__":
    main()
