#!/usr/bin/env python3
from __future__ import annotations

import io
from pathlib import Path
import sys
import tokenize

SKIP_DIRS = {".git", "target", "dist", "__pycache__"}


def find_rust_comment(src: str) -> tuple[int, str] | None:
    n = len(src)
    i = 0
    line = 1
    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            if src[i + 1] == "/":
                return (line, "//")
            if src[i + 1] == "*":
                return (line, "/*")
        if ch in ("r", "b") and i + 1 < n:
            j = i + 1
            if ch == "b" and src[j] == "r" and j + 1 < n:
                j += 1
            if ch == "r" or (ch == "b" and j == i + 2):
                hashes = 0
                while j < n and src[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and src[j] == '"':
                    j += 1
                    closing = '"' + ("#" * hashes)
                    end = src.find(closing, j)
                    if end == -1:
                        return None
                    line += src[j : end + len(closing)].count("\n")
                    i = end + len(closing)
                    continue
        if ch == '"':
            i += 1
            while i < n:
                if src[i] == "\n":
                    line += 1
                if src[i] == "\\":
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "'":
            if i + 1 < n and src[i + 1] == "\\":
                j = i + 2
                while j < n and src[j] not in ("'", "\n"):
                    j += 1
                if j < n and src[j] == "'":
                    i = j + 1
                    continue
            elif i + 2 < n and src[i + 2] == "'":
                i += 3
                continue
        i += 1
    return None


def find_sql_comment(src: str) -> tuple[int, str] | None:
    for idx, line in enumerate(src.splitlines(), start=1):
        in_single = False
        i = 0
        while i < len(line):
            if line[i] == "'":
                in_single = not in_single
                i += 1
                continue
            if not in_single and i + 1 < len(line):
                pair = line[i : i + 2]
                if pair in ("--", "/*"):
                    return (idx, pair)
            i += 1
    return None


def find_python_comment(src: str) -> tuple[int, str] | None:
    for tok in tokenize.generate_tokens(io.StringIO(src).readline):
        if tok.type == tokenize.COMMENT:
            if tok.start == (1, 0) and tok.string.startswith("#!"):
                continue
            return (tok.start[0], "#")
    return None


def find_shell_comment(src: str) -> tuple[int, str] | None:
    for idx, line in enumerate(src.splitlines(), start=1):
        if idx == 1 and line.startswith("#!"):
            continue
        stripped = line.lstrip()
        if stripped.startswith("#"):
            return (idx, "#")
    return None


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    violations: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        ext = path.suffix
        if ext not in {".rs", ".sql", ".py", ".sh"}:
            continue
        content = path.read_text(encoding="utf-8")
        hit: tuple[int, str] | None = None
        if ext == ".rs":
            hit = find_rust_comment(content)
        elif ext == ".sql":
            hit = find_sql_comment(content)
        elif ext == ".py":
            hit = find_python_comment(content)
        elif ext == ".sh":
            hit = find_shell_comment(content)
        if hit is not None:
            rel = path.relative_to(root)
            violations.append(f"{rel}:{hit[0]}: forbidden comment ({hit[1]})")

    if violations:
        sys.stderr.write("Zero-comment lint failed:\n")
        for v in violations:
            sys.stderr.write(f"  {v}\n")
        return 1
    print("Zero-comment lint passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
