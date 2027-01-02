"""Write the weekly media backup's two textfile metrics for node_exporter.

``switch`` writes ``branchleft_media_backup_enabled`` (1 when the timer is asked on, 0
when it is off) on every apply. ``success`` writes
``branchleft_media_backup_last_success_timestamp_seconds``; the media backup service starts
``branchleft-media-backup-success.service`` with OnSuccess=, so only a run that exits 0
records a success. A run that a tenant failed exits 1 and records nothing.

The two rules that read these are in hetzner/monitoring/render.ts (MediaBackupNoRecentSuccess).
"""

from __future__ import annotations

import argparse
import os
import pathlib
import sys
import time
from collections.abc import Sequence

ENABLED_FILE = "media_backup_enabled.prom"
SUCCESS_FILE = "media_backup_success.prom"


def enabled_text(enabled: bool) -> str:
    """The switch's textfile body: 1 when the timer is asked on, else 0."""
    return (
        "# HELP branchleft_media_backup_enabled 1 when the weekly media backup timer is asked on, 0 when it is off.\n"
        "# TYPE branchleft_media_backup_enabled gauge\n"
        f"branchleft_media_backup_enabled {1 if enabled else 0}\n"
    )


def success_text(now: float) -> str:
    """The success textfile body: the Unix time of the latest successful run."""
    return (
        "# HELP branchleft_media_backup_last_success_timestamp_seconds Unix time of the last weekly media backup run that exited 0.\n"
        "# TYPE branchleft_media_backup_last_success_timestamp_seconds gauge\n"
        f"branchleft_media_backup_last_success_timestamp_seconds {now:.0f}\n"
    )


def write_atomic(path: pathlib.Path, text: str) -> None:
    """Replace the file in one step, so node_exporter never reads half of it."""
    temp = path.with_name(f".{path.name}.tmp")
    temp.write_text(text, encoding="utf-8")
    os.chmod(temp, 0o644)
    os.replace(temp, path)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    switch = commands.add_parser("switch", help="write the timer switch")
    switch.add_argument("--dir", required=True, type=pathlib.Path)
    switch.add_argument("--enabled", required=True, choices=("0", "1"))
    success = commands.add_parser("success", help="record a successful run at the current time")
    success.add_argument("--dir", required=True, type=pathlib.Path)
    args = parser.parse_args(argv)
    if args.command == "switch":
        write_atomic(args.dir / ENABLED_FILE, enabled_text(args.enabled == "1"))
    else:
        write_atomic(args.dir / SUCCESS_FILE, success_text(time.time()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
