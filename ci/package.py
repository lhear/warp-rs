#!/usr/bin/env python3
"""Package a compiled warp-rs binary into a versioned release archive."""

from __future__ import annotations

import argparse
import gzip
import os
import sys
import tarfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLATFORMS = ("linux-x64-gnu", "linux-x64-musl", "linux-arm64-gnu", "linux-arm64-musl")
EXTRA_FILES = (
    ("README.md", "README.md", 0o644),
    ("LICENSE", "LICENSE", 0o644),
    ("packaging/warp-rs.service.example", "warp-rs.service.example", 0o644),
)


def project_version() -> str:
    manifest = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    return manifest["package"]["version"]


def add_file(tar: tarfile.TarFile, source: Path, arcname: str, mode: int, epoch: int) -> None:
    info = tar.gettarinfo(str(source), arcname=arcname)
    info.mode = mode
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    info.mtime = epoch
    with source.open("rb") as handle:
        tar.addfile(info, handle)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", required=True, choices=PLATFORMS)
    parser.add_argument("--binary", required=True, type=Path, help="compiled ELF executable")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "dist",
        help="directory for the .tar.gz archive (default: dist/)",
    )
    args = parser.parse_args()

    binary = args.binary.resolve()
    if not binary.is_file():
        raise SystemExit(f"compiled binary not found: {binary}")

    version = project_version()
    stem = f"warp-rs-{version}-{args.platform}"
    args.output_dir.mkdir(parents=True, exist_ok=True)
    archive = args.output_dir / f"{stem}.tar.gz"
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))

    with archive.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=epoch) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.GNU_FORMAT) as tar:
                add_file(tar, binary, f"{stem}/warp-rs", 0o755, epoch)
                for relative, name, mode in EXTRA_FILES:
                    add_file(tar, ROOT / relative, f"{stem}/{name}", mode, epoch)

    print(archive)
    return 0


if __name__ == "__main__":
    sys.exit(main())
