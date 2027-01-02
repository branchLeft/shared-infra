#!/usr/bin/env python3
"""Check the export-bundler's vendored dist/ against a rebuild at its pinned commit.

Two subcommands, both run by .github/workflows/export-bundler-dist.yml:

  pin <defaults/main.yml>
      Print the ghost-platform commit the bundler is pinned to.

  compare <rebuilt-dist> <vendored-dist>
      Exit 0 only when both directories hold the same file names with the same
      bytes. Any difference (a changed, added or missing file) exits 1 and is
      printed, one line per file.
"""

from __future__ import annotations

import filecmp
import re
import sys
from pathlib import Path

PIN_PATTERN = re.compile(r"^export_bundler_source_sha:\s*([0-9a-f]{40})\s*$", re.MULTILINE)


def read_pin(defaults_file: Path) -> str:
    """Return the 40-hex commit named by export_bundler_source_sha."""
    text = defaults_file.read_text(encoding="utf-8")
    matches = PIN_PATTERN.findall(text)
    if len(matches) != 1:
        raise SystemExit(
            f"expected exactly one export_bundler_source_sha in {defaults_file}, found {len(matches)}"
        )
    return matches[0]


def list_files(root: Path) -> set[str]:
    """Return every regular file under root, as POSIX paths relative to root."""
    return {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}


def differences(rebuilt: Path, vendored: Path) -> list[str]:
    """Return one line per file that is missing, extra or byte-different."""
    rebuilt_files = list_files(rebuilt)
    vendored_files = list_files(vendored)
    lines: list[str] = []
    for name in sorted(rebuilt_files - vendored_files):
        lines.append(f"only in rebuilt: {name}")
    for name in sorted(vendored_files - rebuilt_files):
        lines.append(f"only in vendored: {name}")
    for name in sorted(rebuilt_files & vendored_files):
        if not filecmp.cmp(rebuilt / name, vendored / name, shallow=False):
            lines.append(f"bytes differ: {name}")
    return lines


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[1] == "pin":
        print(read_pin(Path(argv[2])))
        return 0
    if len(argv) == 4 and argv[1] == "compare":
        rebuilt, vendored = Path(argv[2]), Path(argv[3])
        if not rebuilt.is_dir() or not vendored.is_dir():
            print("both arguments must be directories", file=sys.stderr)
            return 2
        found = differences(rebuilt, vendored)
        if not list_files(rebuilt):
            print("the rebuilt dist/ is empty: the build wrote nothing", file=sys.stderr)
            return 1
        for line in found:
            print(line)
        return 1 if found else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
