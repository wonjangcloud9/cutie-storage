"""Fault injection for provider output. Real AES-GCM is covered by softhsm.py."""
from contextlib import nullcontext
from pathlib import Path
import runpy
import secrets
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

provider = MagicMock()
provider.GCMParams = lambda nonce, aad, bits: (nonce, aad, bits)
with patch.dict(sys.modules, pkcs11=provider):
    main = runpy.run_path("tools/pkcs11_key.py")["main"]

attrs = provider.Attribute
source = MagicMock(handle=1)
target = MagicMock(handle=2)
target.__getitem__.side_effect = {attrs.TOKEN: True, attrs.SENSITIVE: True, attrs.EXTRACTABLE: False,
                                  attrs.VALUE_LEN: 32}.__getitem__
session = SimpleNamespace(get_key=lambda **kwargs: {"old": source, "new": target}[kwargs["label"]])
provider.lib.return_value.get_token.return_value.open.return_value = nullcontext(session)
raw = secrets.token_bytes(32)
source.decrypt.return_value = raw
encrypted = secrets.token_bytes(48)
target.encrypt.return_value = encrypted

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    pin, old, new = root / "pin", root / "old", root / "new"
    pin.write_text("fixture")
    original = secrets.token_bytes(60)
    old.write_bytes(original)
    argv = ["pkcs11_key.py", "--module", str(root / "fixture"), "--token", "fixture",
            "--pin-file", str(pin), "--label", "old", "--context", "site-a",
            str(old), "--rewrap", "new", str(new)]
    with patch.object(sys, "argv", argv):
        for result in (b"", bytes(32), secrets.token_bytes(32)):
            target.decrypt.return_value = result
            try:
                main()
            except ValueError:
                assert not new.exists() and old.read_bytes() == original
            else:
                raise AssertionError("published an unverifiable envelope")
        target.decrypt.return_value = raw
        main()
        saved = new.read_bytes()
        assert saved[12:] == encrypted and new.stat().st_mode & 0o077 == 0
        assert target.decrypt.call_args.kwargs["mechanism_param"] == (saved[:12], b"cutie-db-v1\x00site-a", 128)
        try:
            main()
        except FileExistsError:
            assert new.read_bytes() == saved
        else:
            raise AssertionError("replaced a wrapped key")
        assert set(root.iterdir()) == {pin, old, new}
print("PKCS#11 verification failure, private publication and existing path checks passed")
