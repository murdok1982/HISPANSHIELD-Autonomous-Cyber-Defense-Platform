#!/usr/bin/env python3
"""Generate a reproducible release manifest for supply-chain evidence.

The manifest binds a commit to the artefacts that are actually shipped:

* application versions (backend/frontend);
* SHA-256 of the lockfiles, migrations and deploy manifests;
* SBOM artefact hashes when present;
* the migration head derived from the migration files.

It does not sign artefacts. Signing (cosign/GPG/KMS) is a separate custody step
that must be executed in the release environment.

Usage:
    python3 scripts/release_manifest.py --output .factory/EVIDENCE/release-manifest.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = ROOT / "backend" / "migrations" / "versions"
SBOM = ROOT / ".factory" / "EVIDENCE" / "sbom"

TRACKED = [
    "backend/pyproject.toml",
    "frontend/package.json",
    "frontend/package-lock.json",
    "Dockerfile",
    "deploy/compose/docker-compose.yml",
    "deploy/k8s/manifests.yaml",
    ".github/workflows/ci.yml",
    "SECURITY.md",
    "README.md",
]


def sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git(*args: str) -> str:
    try:
        return subprocess.run(
            ["git", *args], cwd=ROOT, check=True, capture_output=True, text=True
        ).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return ""


def migration_heads() -> list[str]:
    revisions: set[str] = set()
    referenced: set[str] = set()
    for path in MIGRATIONS.glob("*.py"):
        content = path.read_text(encoding="utf-8", errors="ignore")
        revision = re.search(
            r"^revision\s*=\s*['\"]([^'\"]+)['\"]", content, re.MULTILINE
        )
        down = re.search(r"^down_revision\s*=\s*(.+)$", content, re.MULTILINE)
        if not revision:
            continue
        revisions.add(revision.group(1))
        if down:
            referenced.update(re.findall(r"['\"]([^'\"]+)['\"]", down.group(1)))
    return sorted(revisions - referenced)


def package_version(path: Path) -> str | None:
    if not path.is_file():
        return None
    content = path.read_text(encoding="utf-8", errors="ignore")
    match = re.search(r'^version\s*=\s*["\']([^"\']+)["\']', content, re.MULTILINE)
    if match:
        return match.group(1)
    try:
        parsed = json.loads(content)
    except json.JSONDecodeError:
        return None
    return parsed.get("version")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default=".factory/EVIDENCE/release-manifest.json")
    args = parser.parse_args()
    target = Path(args.output)
    if not target.is_absolute():
        target = ROOT / target

    files = {}
    for relative in TRACKED:
        path = ROOT / relative
        files[relative] = {"sha256": sha256_file(path), "present": path.is_file()}

    sbom = {}
    if SBOM.is_dir():
        for path in sorted(SBOM.iterdir()):
            if path.is_file():
                sbom[path.name] = {
                    "sha256": sha256_file(path),
                    "size_bytes": path.stat().st_size,
                }

    manifest = {
        "format": "hispanshield-release-manifest-v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "git": {
            "commit": git("rev-parse", "HEAD"),
            "branch": git("rev-parse", "--abbrev-ref", "HEAD"),
            "dirty": bool(git("status", "--porcelain", "--untracked-files=no")),
            "tag": git("describe", "--tags", "--always"),
        },
        "versions": {
            "backend": package_version(ROOT / "backend" / "pyproject.toml"),
            "frontend": package_version(ROOT / "frontend" / "package.json"),
        },
        "migrations": {
            "head": migration_heads(),
            "files": sorted(path.name for path in MIGRATIONS.glob("*.py")),
        },
        "files": files,
        "sbom": sbom,
        "signing": {
            "status": "not_signed_by_this_script",
            "required_before_release": [
                "cosign or GPG signature",
                "SBOM signature",
                "provenance attestation",
            ],
        },
    }
    payload = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(payload, encoding="utf-8")
    print(f"release manifest written: {target}")
    print(f"sha256: {hashlib.sha256(payload.encode()).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
