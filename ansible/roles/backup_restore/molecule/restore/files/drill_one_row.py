#!/usr/bin/env python3
"""Stand in for python3 while the restore proof runs (the proof's PYTHON).

The proof script calls `"$PYTHON" "$DRILL" ...` for every drill and `"$PYTHON" -`
for its helpers. The first drill call comes after the proof has taken a real backup,
so this wrapper runs one self-test then, once, in this process, before it hands
over to the real interpreter with the same arguments:

  1. red: the drill restores a copy, the wrapper deletes one `members` row from the
     restored copy, and the manifest comparison is stubbed out. The drill must pass.
     This records that the drill alone cannot see a lost row.
  2. green: the same deletion, the real comparison. The drill must fail on `members`,
     write no success metric, and leave no drill container or dump behind.

Each run writes its metrics to its own directory, cleared before the run, so the
self-test cannot leave a success time for the proof's own drill to read. The
results go to RESULT_FILE, which verify.yml asserts.

Every call after the first, and every helper call, runs the real interpreter.
"""

from __future__ import annotations

import contextlib
import importlib
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from typing import Protocol, cast

REAL_PYTHON = sys.executable


class RunCommand(Protocol):
    """The release's container runner: argv, environment, check; returns the completed process."""

    def __call__(
        self, argv: Sequence[str], *, env: Mapping[str, str], check: bool
    ) -> subprocess.CompletedProcess[str]: ...


class RestoreOnly(Protocol):
    """The release's restore_only: keyword arguments only."""

    def __call__(self, **kwargs: object) -> None: ...


class NamingModule(Protocol):
    """The release's naming helpers, as this wrapper uses them."""

    TENANT_DB_PREFIX: str

    def sql_identifier(self, name: str) -> str: ...


class BackupWorkerModule(Protocol):
    """The release's backup_worker module, as this wrapper reaches it."""

    _naming: NamingModule


class RestoreDrainedModule(Protocol):
    """The release's restore_drained module, as this wrapper patches it."""

    restore_only: RestoreOnly


class DrillLocations(Protocol):
    """The release's DrillConfig, as far as this wrapper reads where a run leaves files."""

    work_dir: pathlib.Path
    flag_root: pathlib.Path


class DrillModule(Protocol):
    """The release's restore_drill module, as this wrapper drives it."""

    CONTAINER_LABEL: str
    bw: BackupWorkerModule
    restore_drained: RestoreDrainedModule
    compare_with_manifest: Callable[[object, object], None]
    config_from_env: Callable[[Mapping[str, str]], DrillLocations]

    def main(self, argv: Sequence[str]) -> int: ...


STATE_DIR = pathlib.Path("/var/lib/branchleft-restore-proof")
RESULT_FILE = STATE_DIR / "one-row-result.json"
MARK_FILE = STATE_DIR / "one-row-done"
METRICS_ROOT = STATE_DIR / "one-row-metrics"
TENANT = "synthetic"
TRIGGER_FLAG = "--copy"
DRILL_NAME = "restore_drill.py"
ROW_DELETE = "DELETE FROM members LIMIT 1"
# The drill's own FAIL line for a restore short of its backup. At the pinned commit the report
# error is f"{type(exc).__name__}: {exc}" (restore_drill.py, run_drill) and format_report prints
# f"restore_drill: FAIL {report.error}"; compare_with_manifest raises ContentFloorError.
MEMBERS_MISMATCH = re.compile(
    r"restore_drill: FAIL ContentFloorError: the restore does not match its backup -- "
    r"members: restored (?P<restored>\d+), backed up (?P<backed_up>\d+)$",
    re.MULTILINE,
)


def hand_over(args: Sequence[str]) -> None:
    """Replace this process with the real interpreter, given the same arguments."""
    os.execv(REAL_PYTHON, [REAL_PYTHON, *args])  # noqa: S606 - replaces this process by design


def load_drill(drill_path: pathlib.Path) -> DrillModule:
    """Import restore_drill from the release tree the proof script was given."""
    scripts = str(drill_path.parent)
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    return cast(DrillModule, importlib.import_module("restore_drill"))


def deleting_restore(drill: DrillModule, original: RestoreOnly) -> RestoreOnly:
    """Wrap restore_only: restore as the release does, then delete one members row."""

    def restore_and_delete(**kwargs: object) -> None:  # the release's keyword arguments
        original(**kwargs)
        naming = drill.bw._naming
        database = naming.TENANT_DB_PREFIX + naming.sql_identifier(TENANT)
        run = cast(RunCommand, kwargs["run"])
        done = run(
            [
                "mysql",
                "--host",
                str(kwargs["host"]),
                "--user",
                "root",
                "--database",
                database,
                "-e",
                ROW_DELETE,
            ],
            env={"MYSQL_PWD": str(kwargs["password"])},
            check=True,
        )
        if done.returncode != 0:
            msg = "the one-row deletion failed"
            raise RuntimeError(msg)

    return restore_and_delete


def run_once(
    drill: DrillModule, argv: Sequence[str], *, stub_compare: bool, metrics: pathlib.Path
) -> tuple[int, str, bool]:
    """Run the drill's main once. Returns (exit status, its output, success metric written)."""
    drained = drill.restore_drained
    original_restore = drained.restore_only
    original_compare = drill.compare_with_manifest
    original_env = os.environ.get("BACKUP_DRILL_METRICS_DIR")
    shutil.rmtree(metrics, ignore_errors=True)
    metrics.mkdir(mode=0o755, parents=True)
    os.environ["BACKUP_DRILL_METRICS_DIR"] = str(metrics)
    drained.restore_only = deleting_restore(drill, original_restore)
    if stub_compare:
        drill.compare_with_manifest = lambda content, manifest: None  # the stubbed comparison
    captured = io.StringIO()
    try:
        with contextlib.redirect_stdout(captured), contextlib.redirect_stderr(captured):
            status = drill.main(list(argv))
    finally:
        drained.restore_only = original_restore
        drill.compare_with_manifest = original_compare
        if original_env is None:
            os.environ.pop("BACKUP_DRILL_METRICS_DIR", None)
        else:
            os.environ["BACKUP_DRILL_METRICS_DIR"] = original_env
    success = any(
        "last_success_timestamp_seconds" in path.read_text() for path in metrics.glob("*.prom")
    )
    return status, captured.getvalue(), success


def short_members_line(output: str) -> bool:
    """True when the drill's FAIL line names members, restored exactly one short of backed up."""
    found = MEMBERS_MISMATCH.search(output)
    if found is None:
        return False
    return int(found.group("backed_up")) - int(found.group("restored")) == 1


def leftovers(drill: DrillModule) -> list[str]:
    """What a finished run left behind: labelled containers, and run-* directories.

    A failed check of docker ps is raised, never read as an empty list (fail closed).

    Raises:
        RuntimeError: docker ps exits non-zero, so the leftovers are unknown.
    """
    listing = subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["docker", "ps", "-aq", "--filter", f"label={drill.CONTAINER_LABEL}"],  # noqa: S607 - docker is the nested daemon's CLI
        capture_output=True,
        text=True,
        check=False,
    )
    if listing.returncode != 0:
        msg = f"docker ps failed while checking for leftovers: {listing.stderr.strip()}"
        raise RuntimeError(msg)
    found = [f"container {cid}" for cid in listing.stdout.split()]
    config = drill.config_from_env(os.environ)
    for root in (config.work_dir, config.flag_root):
        if root.is_dir():
            found.extend(f"directory {path}" for path in sorted(root.glob("run-*")))
    return found


def self_test(drill_path: pathlib.Path, argv: Sequence[str]) -> None:
    """Run the red and the green pass once and record both."""
    drill = load_drill(drill_path)
    run_args = [*argv, "--tenant", TENANT]
    red_status, red_out, red_success = run_once(
        drill, run_args, stub_compare=True, metrics=METRICS_ROOT / "red"
    )
    green_status, green_out, green_success = run_once(
        drill, run_args, stub_compare=False, metrics=METRICS_ROOT / "green"
    )
    result: dict[str, object] = {
        "red": {"status": red_status, "success_metric": red_success, "output": red_out[-2000:]},
        "green": {
            "status": green_status,
            "success_metric": green_success,
            "members_short_by_one": short_members_line(green_out),
            "leftovers": leftovers(drill),
            "output": green_out[-2000:],
        },
    }
    RESULT_FILE.write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    MARK_FILE.touch()


def main() -> None:
    """Self-test once, on the first drill call; every other call goes straight through."""
    args = sys.argv[1:]
    is_drill = bool(args) and pathlib.Path(args[0]).name == DRILL_NAME
    if not is_drill or TRIGGER_FLAG not in args or MARK_FILE.exists():
        hand_over(args)
    self_test(pathlib.Path(args[0]).resolve(), args[1:])
    hand_over(args)


if __name__ == "__main__":
    main()
