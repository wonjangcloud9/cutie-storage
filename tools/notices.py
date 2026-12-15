"""Collect crate license files for release review. Run from repository root."""
import json
import subprocess
from collections import defaultdict
from pathlib import Path

crates = {}
for platform in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-apple-darwin"):
    metadata = subprocess.check_output(["cargo", "metadata", "--format-version", "1",
                                         "--locked", "--filter-platform", platform])
    for crate in json.loads(metadata)["packages"]:
        if crate["source"]:
            crates[crate["id"]] = crate

texts = defaultdict(list)
with open("THIRD_PARTY.txt", "w", encoding="utf-8") as out:
    print("Cutie Storage | Cargo dependency notices (including build dependencies)\n", file=out)
    for key in sorted(crates):
        crate = crates[key]
        name = crate["name"] + " " + crate["version"]
        print(name, crate["license"], crate["repository"] or "", file=out)
        root = Path(crate["manifest_path"]).parent
        files = sorted(p for p in root.iterdir() if p.is_file() and
                       p.name.upper().startswith(("LICENSE", "COPYING", "NOTICE")))
        if crate["name"] == "sqlcipher-src":
            files.append(root / "sqlcipher" / "LICENSE-sqlcipher")
        if not files:
            if crate["repository"] == "https://github.com/Nugine/simd":
                files = [Path("tools/simd.LICENSE")]
            elif crate["license"] == "Apache-2.0":
                files = [Path("LICENSE")]
            else:
                raise ValueError(name)
        for path in files:
            texts[path.read_text().strip()].append(name + " / " + path.name)
    for body, packages in texts.items():
        print("\n" + "=" * 72, *packages, "", body, sep="\n", file=out)
