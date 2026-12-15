#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import tarfile
import tomllib


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--asset", required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    cargo = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    version = cargo["workspace"]["package"]["version"]

    args.output.mkdir(parents=True, exist_ok=True)
    archive_name = f"seal-{version}-{args.asset}.tar.gz"
    archive_path = args.output / archive_name

    with tarfile.open(archive_path, "w:gz") as tar:
        tar.add(args.binary, arcname="seal")

    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    sha_path = args.output / f"{archive_name}.sha256"
    sha_path.write_text(f"{digest}  {archive_name}\n", encoding="utf-8")
    print(f"Packaged {archive_path} ({digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
