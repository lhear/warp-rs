#!/usr/bin/env python3
"""Stamp the Cargo package version from a release tag before building.

Release tags (for example ``v1.4.0``) are the single source of truth for the
published version. The committed Cargo.toml version stays a development
fallback and is not bumped by hand for a release.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEMVER = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


def version_from_tag(tag: str) -> str:
    if not tag.startswith("v"):
        raise SystemExit(f"release tag {tag!r} must start with 'v' (for example v1.2.3)")
    version = tag[1:]
    if not SEMVER.fullmatch(version):
        raise SystemExit(f"release tag {tag!r} is not a valid vMAJOR.MINOR.PATCH tag")
    return version


def stamp_manifest(text: str, version: str) -> tuple[str, str]:
    package_start = re.search(r"(?m)^\[package\]\s*$", text)
    if package_start is None:
        raise SystemExit("Cargo.toml has no [package] section")
    next_section = re.search(r"(?m)^\[", text[package_start.end() :])
    region_end = (
        package_start.end() + next_section.start()
        if next_section is not None
        else len(text)
    )
    region = text[package_start.end() : region_end]
    updated_region, count = re.subn(
        r'(?m)^(version\s*=\s*)"[^"]*"',
        lambda match: f'{match.group(1)}"{version}"',
        region,
        count=1,
    )
    if count != 1:
        raise SystemExit("Cargo.toml [package] section has no version field")
    name_match = re.search(r'(?m)^name\s*=\s*"([^"]+)"', region)
    if name_match is None:
        raise SystemExit("Cargo.toml [package] section has no name field")
    updated = text[: package_start.end()] + updated_region + text[region_end:]
    return updated, name_match.group(1)


def stamp_lock(text: str, package_name: str, version: str) -> str:
    pattern = re.compile(
        r'(?ms)(^\[\[package\]\]\nname = "'
        + re.escape(package_name)
        + r'"\nversion = ")([^"]*)(")'
    )
    updated, count = pattern.subn(
        lambda match: match.group(1) + version + match.group(3), text
    )
    if count != 1:
        raise SystemExit(
            f"Cargo.lock has {count} package entries for {package_name!r}; expected 1"
        )
    return updated


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--tag",
        help="release tag to use; defaults to GITHUB_REF_NAME when GITHUB_REF_TYPE=tag",
    )
    args = parser.parse_args()

    tag = args.tag
    if tag is None and os.environ.get("GITHUB_REF_TYPE") == "tag":
        tag = os.environ.get("GITHUB_REF_NAME")
    if not tag:
        print("Not building a release tag; leaving the Cargo.toml version unchanged.")
        return 0

    version = version_from_tag(tag)
    manifest_path = ROOT / "Cargo.toml"
    lock_path = ROOT / "Cargo.lock"
    manifest = manifest_path.read_text(encoding="utf-8")
    lock = lock_path.read_text(encoding="utf-8")

    previous = tomllib.loads(manifest)["package"]["version"]
    manifest, package_name = stamp_manifest(manifest, version)
    lock = stamp_lock(lock, package_name, version)
    tomllib.loads(manifest)

    manifest_path.write_text(manifest, encoding="utf-8", newline="")
    lock_path.write_text(lock, encoding="utf-8", newline="")
    print(f"Stamped {package_name} version {previous} -> {version} (tag {tag}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
