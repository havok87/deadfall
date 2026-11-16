#!/usr/bin/env python3
"""Generate checksums, CycloneDX inventory and local provenance; never publishes."""

import argparse
import hashlib
import json
import subprocess
import tomllib
from pathlib import Path


def generate(root, output):
    root, output = Path(root), Path(output)
    artifacts = sorted(
        p
        for p in output.iterdir()
        if p.is_file() and not p.is_symlink() and (p.name.endswith(".whl") or p.name.endswith(".tar.gz"))
    )
    if not artifacts:
        raise ValueError("no wheel or source archive to attest")
    sums = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in artifacts}
    (output / "SHA256SUMS").write_text("".join(f"{value}  {name}\n" for name, value in sums.items()))
    lock = tomllib.loads((root / "uv.lock").read_text())
    components = [
        {"type": "library", "name": p["name"], "version": p["version"], "purl": f"pkg:pypi/{p['name']}@{p['version']}"}
        for p in lock["package"]
        if p.get("version") and "registry" in p.get("source", {})
    ]
    frontend = json.loads((root / "web/package-lock.json").read_text())
    for name, package in frontend.get("packages", {}).items():
        if name and package.get("version"):
            components.append(
                {"type": "library", "name": name.rsplit("node_modules/", 1)[-1], "version": package["version"]}
            )
    (output / "sbom.cdx.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "components": components,
            },
            indent=2,
        )
        + "\n"
    )
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True, text=True
    ).stdout.strip()
    dirty = bool(
        subprocess.run(
            ["git", "status", "--porcelain"], cwd=root, check=True, capture_output=True, text=True
        ).stdout.strip()
    )
    (output / "provenance.json").write_text(
        json.dumps(
            {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": name, "digest": {"sha256": value}} for name, value in sums.items()],
                "predicateType": "https://deadfall.local/provenance/local-build/v1",
                "predicate": {
                    "git_commit": commit,
                    "dirty": dirty,
                    "signed": False,
                    "uv_lock_sha256": hashlib.sha256((root / "uv.lock").read_bytes()).hexdigest(),
                    "frontend_lock_sha256": hashlib.sha256((root / "web/package-lock.json").read_bytes()).hexdigest(),
                    "note": "Local build record. CI release attestation supplies authenticated provenance.",
                },
            },
            indent=2,
        )
        + "\n"
    )
    return sums


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--dist", default="dist")
    args = parser.parse_args()
    generate(args.root, args.dist)
