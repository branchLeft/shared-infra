"""Compare two container snapshots made by container_probe.py and print what differs.

Usage: python compare_snapshots.py LEFT.json RIGHT.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def load(path: str) -> dict[str, object]:
    """Read one snapshot."""
    loaded: dict[str, object] = json.loads(Path(path).read_text(encoding="utf-8"))
    return loaded


def diff_files(
    left: dict[str, dict[str, object]], right: dict[str, dict[str, object]]
) -> list[str]:
    """Return one line per path that is only on one side or differs."""
    lines: list[str] = []
    for path in sorted(set(left) | set(right)):
        a, b = left.get(path), right.get(path)
        if a is None:
            lines.append(f"ONLY-RIGHT {path} {b}")
        elif b is None:
            lines.append(f"ONLY-LEFT  {path} {a}")
        elif a != b:
            keys = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
            lines.append(
                f"CHANGED    {path} fields={keys} left={ {k: a.get(k) for k in keys} } right={ {k: b.get(k) for k in keys} }"
            )
    return lines


def diff_lists(name: str, left: list[str], right: list[str]) -> list[str]:
    """Return the set difference of two string lists, both ways."""
    return [f"ONLY-LEFT  {name}: {x}" for x in sorted(set(left) - set(right))] + [
        f"ONLY-RIGHT {name}: {x}" for x in sorted(set(right) - set(left))
    ]


def main(argv: list[str]) -> int:
    """Print the differences; exit 0 whether or not there are any."""
    left, right = load(argv[0]), load(argv[1])
    lines = diff_files(left["files"], right["files"])  # type: ignore[arg-type]
    for key in ("unit_files", "units_loaded", "packages", "passwd", "group"):
        lines += diff_lists(key, left[key], right[key])  # type: ignore[arg-type]
    print(f"files: left={len(left['files'])} right={len(right['files'])}")  # type: ignore[arg-type]
    print(f"differences: {len(lines)}")
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
