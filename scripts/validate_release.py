#!/usr/bin/env python3
from __future__ import annotations

from pathlib import Path
import re
import sys
import tomllib


def main() -> int:
    if len(sys.argv) != 2:
        sys.stderr.write("Usage: validate_release.py vX.Y.Z[-rc.N]\n")
        return 2
    tag = sys.argv[1]
    if not re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?", tag):
        sys.stderr.write(f"Invalid release tag: {tag}\n")
        return 1
    expected = tag[1:]
    root = Path(__file__).resolve().parent.parent
    cargo = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    actual = cargo["workspace"]["package"]["version"]
    if actual != expected:
        sys.stderr.write(f"Cargo.toml version ({actual}) does not match tag ({tag})\n")
        return 1
    print(f"Validated release tag {tag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
