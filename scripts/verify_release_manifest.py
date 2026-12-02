#!/usr/bin/env python3
"""Verify a release manifest against the current working tree.

Usage:
    python3 scripts/verify_release_manifest.py .factory/EVIDENCE/release-manifest.json

Exit codes: 0 = all tracked files match, 1 = mismatch or malformed manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest")
    args = parser.parse_args()
    path = Path(args.manifest)
    if not path.is_absolute():
        path = ROOT / path
    if not path.is_file():
        print(f"manifest not found: {path}")
        return 1
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"invalid manifest JSON: {exc}")
        return 1
    if manifest.get("format") != "hispanshield-release-manifest-v1":
        print("unsupported manifest format")
        return 1
    mismatches: list[str] = []
    missing: list[str] = []
    for relative, record in manifest.get("files", {}).items():
        file_path = ROOT / relative
        if not file_path.is_file():
            missing.append(relative)
            continue
        current = sha256_file(file_path)
        if current != record.get("sha256"):
            mismatches.append(relative)
    for name, record in manifest.get("sbom", {}).items():
        sbom_path = ROOT / ".factory" / "EVIDENCE" / "sbom" / name
        if not sbom_path.is_file():
            missing.append(f"sbom/{name}")
            continue
        if sha256_file(sbom_path) != record.get("sha256"):
            mismatches.append(f"sbom/{name}")
    if mismatches or missing:
        print("release manifest verification FAILED")
        for item in mismatches:
            print(f"  hash mismatch: {item}")
        for item in missing:
            print(f"  missing: {item}")
        return 1
    print("release manifest verification PASS")
    print(f"  files checked: {len(manifest.get('files', {}))}")
    print(f"  sbom checked: {len(manifest.get('sbom', {}))}")
    print(
        "  note: signatures are verified by the release custody process, not by this script"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
