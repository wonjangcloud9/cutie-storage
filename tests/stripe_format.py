"""Notice every change of what stripe-v1 stores.

A gateway writes back whole records. A field that it does not know is lost, so
two versions may only share a cluster if they store the same fields. This
compares all stored structures with the recorded fingerprint.

If it fails, the stored format changed. Decide which case it is:

1. Older gateways may run beside the new version. Show it: run
   tests/stripe_mixed.py with a binary of OLDEST, and extend that test so that it
   uses the new field from both sides. Then record the new fingerprint.
2. They may not. Add a suffix for the new format to Cluster::binding in
   src/store/stripe/consensus.rs, so that older binaries refuse to start and
   running ones are cut off once the marker is rewritten. Provide that step,
   describe it in docs/kubernetes.md, set OLDEST to the new commit and record
   the new fingerprint."""

import hashlib
from pathlib import Path
import re
import sys

# The oldest commit that may run beside this version. CI builds and tests it.
OLDEST = "20de5809522be36c0005dd371e3ad9291d8d0107"
FINGERPRINT = "01e373a15dd6b86773b82938d91a6ffc06c4924a92fb8b3dd1596e569c7b1c0b"
ROOT = Path(__file__).resolve().parents[1] / "src/store"


def structures():
    """The text of every type that is both written and read, without comments."""
    for path in [ROOT / "stripe.rs", *sorted((ROOT / "stripe").rglob("*.rs"))]:
        text = re.sub(r"//[^\n]*", "", path.read_text())
        for found in re.finditer(r"#\[derive\(([^)]*)\)\]\s*((?:#\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?(struct|enum)\s+(\w+)", text):
            if not {"Serialize", "Deserialize"} <= {name.strip() for name in found[1].split(",")}:
                continue
            end, depth = found.end(), 0
            while True:
                char = text[end]
                depth += (char in "{(") - (char in "})")
                end += 1
                if depth == 0 and char in "});":
                    break
            body = re.sub(r"pub(\([^)]*\))?\s", "", found[2] + text[found.end():end])
            yield f"{path.relative_to(ROOT)} {found[3]} {found[4]} {''.join(body.split())}"


def main():
    found = sorted(structures())
    digest = hashlib.sha256("\n".join(found).encode()).hexdigest()
    if "--show" in sys.argv:
        print("\n".join(found), digest, sep="\n")
    elif "--oldest" in sys.argv:
        print(OLDEST)
    elif digest != FINGERPRINT:
        raise SystemExit(f"The stored format of stripe-v1 changed ({digest}).\n\n{__doc__}")
    else:
        print(f"{len(found)} stored structures of stripe-v1 are unchanged")


if __name__ == "__main__":
    main()
