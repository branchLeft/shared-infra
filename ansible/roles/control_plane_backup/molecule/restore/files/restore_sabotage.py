"""Sabotage cases of the control-plane restore proof.

Each mode loads the installed program, takes a backup from the seeded database, breaks
one thing after the restore loads, and prints one JSON object of facts. The Molecule
verify asserts the facts. A red case is a pass the control must not allow, and a green
case is the refusal the control must make.

Modes:
  g3-red    drop a table of the restored portal copy, comparison stubbed, through verify
  g3-green  the same, comparison unchanged, through the run command: run must refuse
            before it seals or puts anything
  g4-red    copy B loses a row in the restore, comparison stubbed; prune then keeps B
            and pushes out the proven copy A
  g4-green  the same, comparison unchanged: B is refused and swept, A stays
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import importlib.util
import json
import pathlib
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterator, Sequence
from types import ModuleType
from typing import Protocol, cast
from unittest import mock

PROGRAM_NAME = "branchleft_control_plane_backup"
MODES = ("g3-red", "g3-green", "g4-red", "g4-green")
TAKEN_A = datetime.datetime(2026, 12, 21, 10, 0, tzinfo=datetime.UTC)
TAKEN_B = TAKEN_A + datetime.timedelta(minutes=1)
PRUNE_AT = TAKEN_B + datetime.timedelta(hours=4)
# A path that names no copy, so prune's protect argument neither keeps A nor B.
UNRELATED = "20991231T000000Z"

# Each mutation runs in the restored database after the real load, before the counts.
MUTATIONS: dict[str, tuple[str, str]] = {
    "drop-table": ("portal", "DROP TABLE posts"),
    "delete-row": ("portal", "DELETE FROM members WHERE id = (SELECT min(id) FROM members)"),
}

Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
LoadFn = Callable[[object, str, pathlib.Path], None]


class ProgramNotLoadedError(ImportError):
    """The installed program could not be loaded as a module."""


class MutationNotAppliedError(RuntimeError):
    """The sabotage did not apply to the restored copy, so the case proves nothing."""


class TakeFn(Protocol):
    def __call__(
        self,
        *,
        root: pathlib.Path,
        now: datetime.datetime,
        say: Callable[[str], None],
    ) -> pathlib.Path: ...


class VerifyFn(Protocol):
    def __call__(self, argv: Sequence[str], *, say: Callable[[str], None]) -> int: ...


class RunFn(Protocol):
    def __call__(self, argv: Sequence[str], *, say: Callable[[str], None]) -> int: ...


class PruneFn(Protocol):
    def __call__(
        self,
        root: pathlib.Path,
        keep: int,
        *,
        protect: pathlib.Path,
        now: datetime.datetime,
        say: Callable[[str], None],
    ) -> None: ...


def load_program(path: pathlib.Path) -> ModuleType:
    """Import the installed program as a module, without running its command line.

    Raises:
        ProgramNotLoadedError: the file cannot be loaded as a Python module.
    """
    spec = importlib.util.spec_from_file_location(PROGRAM_NAME, path)
    if spec is None or spec.loader is None:
        raise ProgramNotLoadedError
    module = importlib.util.module_from_spec(spec)
    # Registered before it runs: a dataclass in the program resolves its own module by name
    # while the class is built, and fails on a module that is not in sys.modules yet.
    sys.modules[PROGRAM_NAME] = module
    spec.loader.exec_module(module)
    return module


def breaking_load(original: LoadFn, mutation: str) -> LoadFn:
    """Wrap Throwaway.load: run the real load, then apply one mutation to the restored copy."""
    target_db, sql = MUTATIONS[mutation]

    def load(self: object, database: str, dump: pathlib.Path) -> None:
        original(self, database, dump)
        if database != target_db:
            return
        name = cast(str, self.name)  # type: ignore[attr-defined]
        runner = cast(Runner, self._runner)  # type: ignore[attr-defined]
        result = runner(
            [
                "docker",
                "exec",
                name,
                "psql",
                "-X",
                "-q",
                "-U",
                "postgres",
                "-d",
                database,
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                sql,
            ]
        )
        if result.returncode != 0:
            raise MutationNotAppliedError

    return load


@contextlib.contextmanager
def sabotaged(program: ModuleType, mutation: str, *, stub: bool) -> Iterator[None]:
    """Apply a mutation for the duration of the block, and stub the comparison when asked."""
    throwaway = program.Throwaway
    original: LoadFn = throwaway.load
    with mock.patch.object(throwaway, "load", new=breaking_load(original, mutation)):
        if stub:
            with mock.patch.object(program, "compare_counts", new=lambda *args, **kwargs: None):
                yield
        else:
            yield


def count_files(root: pathlib.Path) -> int:
    return sum(1 for p in root.rglob("*") if p.is_file())


def take_copy(program: ModuleType, root: pathlib.Path, when: datetime.datetime) -> pathlib.Path:
    take: TakeFn = program.take
    return take(root=root, now=when, say=lambda _message: None)


def verify_copy(program: ModuleType, copy: pathlib.Path) -> tuple[int, list[str]]:
    """Run the program's verify command on one copy, and return its exit code and output lines."""
    main: VerifyFn = program.main
    messages: list[str] = []
    code = main(["verify", str(copy)], say=messages.append)
    return code, messages


def run_g3_red(program: ModuleType, scratch: pathlib.Path) -> dict[str, object]:
    root = scratch / "g3"
    copy = take_copy(program, root, TAKEN_A)
    with sabotaged(program, "drop-table", stub=True):
        code, messages = verify_copy(program, copy)
    return {
        "verify_rc": code,
        "proven": bool(program.is_proven(copy)),
        "messages": messages,
    }


def run_g3_green(
    program: ModuleType, scratch: pathlib.Path, bucket: pathlib.Path
) -> dict[str, object]:
    """The run command, with the comparison unchanged and the same dropped table.

    run takes, verifies, seals, puts and prunes, in that order. A refused comparison stops it
    at verify, so no ciphertext may be left under the backup root and no object may be put.
    """
    root = scratch / "g3-run"
    lock = scratch / "g3-run-lock"
    metrics = scratch / "g3-run-metrics"
    lock.mkdir(parents=True)
    metrics.mkdir(parents=True)
    before = count_files(bucket)
    messages: list[str] = []
    main: RunFn = program.main
    with sabotaged(program, "drop-table", stub=False):
        code = main(
            [
                "--backup-root",
                str(root),
                "--lock-dir",
                str(lock),
                "--metrics-dir",
                str(metrics),
                "run",
            ],
            say=messages.append,
        )
    takes = [p for p in root.iterdir() if p.is_dir()] if root.exists() else []
    return {
        "verify_rc": code,
        "proven": any(bool(program.is_proven(p)) for p in takes),
        "sealed": any(root.rglob("*.tar.age")) if root.exists() else False,
        "bucket_before": before,
        "bucket_after": count_files(bucket),
        "messages": messages,
    }


def run_g4(program: ModuleType, scratch: pathlib.Path, *, stub: bool) -> dict[str, object]:
    root = scratch / "g4"
    copy_a = take_copy(program, root, TAKEN_A)
    code_a, _ = verify_copy(program, copy_a)
    copy_b = take_copy(program, root, TAKEN_B)
    with sabotaged(program, "delete-row", stub=stub):
        code_b, messages_b = verify_copy(program, copy_b)
    prune: PruneFn = program.prune
    prune(root, 1, protect=root / UNRELATED, now=PRUNE_AT, say=lambda _message: None)
    return {
        "verify_a_rc": code_a,
        "verify_b_rc": code_b,
        "b_proven": bool(program.is_proven(copy_b)),
        "a_exists": copy_a.exists(),
        "b_exists": copy_b.exists(),
        "messages_b": messages_b,
    }


def run_mode(
    program: ModuleType, mode: str, scratch: pathlib.Path, bucket: pathlib.Path
) -> dict[str, object]:
    """Run one case and return its facts."""
    if mode == "g3-red":
        return run_g3_red(program, scratch)
    if mode == "g3-green":
        return run_g3_green(program, scratch, bucket)
    if mode == "g4-red":
        return run_g4(program, scratch, stub=True)
    return run_g4(program, scratch, stub=False)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run one sabotage case of the restore proof.")
    parser.add_argument("mode", choices=MODES)
    parser.add_argument("--program", type=pathlib.Path, required=True)
    parser.add_argument("--scratch", type=pathlib.Path, required=True)
    parser.add_argument("--bucket-dir", type=pathlib.Path, required=True)
    args = parser.parse_args(argv)
    scratch: pathlib.Path = args.scratch / args.mode
    shutil.rmtree(scratch, ignore_errors=True)
    scratch.mkdir(parents=True)
    program = load_program(args.program)
    try:
        facts = run_mode(program, args.mode, scratch, args.bucket_dir)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    print(json.dumps(facts, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
