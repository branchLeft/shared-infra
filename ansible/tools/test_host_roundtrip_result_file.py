# ruff: noqa: TRY003, DOC501
"""Tests that result.json is replaced whole or not at all.

The file is written twice, before the canary pass and when the run ends, and a job can be
cancelled at any moment. So the new text goes to a temporary file in the same directory and
replaces the old file in one step: a cancel leaves the earlier valid file or the new one, never
half of one. Nothing here starts a container.
"""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import TracebackType
from typing import IO
from unittest import mock

import host_roundtrip as rt
from test_host_roundtrip_canary import ModelEngine, run_model, states

BEFORE = '{"verdict": "not proven", "note": "the file written before the canary pass"}\n'


class Cancelled(BaseException):
    """What a cancelled job is to the process: it ends in the middle of whatever it is doing."""


class Cut:
    """A file handle that takes half of what it is given and then the job is cancelled."""

    def __init__(self, handle: IO[str]) -> None:
        self.handle = handle

    def __enter__(self) -> Cut:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self.handle.close()

    def write(self, text: str) -> int:
        self.handle.write(text[: len(text) // 2])
        self.handle.flush()
        raise Cancelled


def cut_write_text(path: Path, data: str, encoding: str | None = None) -> int:
    """`Path.write_text` that is cancelled halfway, after it has truncated and begun writing."""
    with path.open("w", encoding=encoding) as handle:
        handle.write(data[: len(data) // 2])
    raise Cancelled


REAL_FDOPEN = os.fdopen


def cut_fdopen(fd: int, mode: str, encoding: str | None = None) -> Cut:
    """`os.fdopen` whose handle is cancelled halfway through the write."""
    return Cut(REAL_FDOPEN(fd, mode, encoding=encoding))


def a_result() -> rt.Result:
    return run_model(ModelEngine(states()))


def check_a_cancel_mid_write_leaves_a_whole_file(test: unittest.TestCase) -> None:
    """Cancelled while the final file is being written, result.json is still the earlier one."""
    result = a_result()
    with tempfile.TemporaryDirectory() as directory:
        out = Path(directory)
        target = out / "result.json"
        target.write_text(BEFORE, encoding="utf-8")
        with (
            mock.patch.object(Path, "write_text", cut_write_text),
            mock.patch.object(os, "fdopen", cut_fdopen),
        ):
            try:
                rt.write_result(result, out)
            except Cancelled:
                pass
            else:
                test.fail("the write was not cancelled, so nothing was tested")
        text = target.read_text(encoding="utf-8")
        if text != BEFORE:
            test.fail(f"fail-open: a cancel mid-write left a file that is not whole: {text[:60]!r}")
        left = sorted(p.name for p in out.iterdir())
        if left != ["result.json"]:
            test.fail(f"a cancelled write left something beside result.json: {left}")


class WriteResultTest(unittest.TestCase):
    def test_a_cancel_mid_write_leaves_the_earlier_file_whole(self) -> None:
        check_a_cancel_mid_write_leaves_a_whole_file(self)

    def test_sabotage_a_write_in_place_leaves_half_a_file(self) -> None:
        def in_place(result: rt.Result, out: Path | None) -> None:
            if out is not None:
                out.mkdir(parents=True, exist_ok=True)
                (out / "result.json").write_text(rt.result_json(result), encoding="utf-8")

        with (
            mock.patch.object(rt, "write_result", in_place),
            self.assertRaisesRegex(AssertionError, "fail-open: a cancel mid-write left a file"),
        ):
            check_a_cancel_mid_write_leaves_a_whole_file(self)

    def test_the_file_is_the_whole_result_and_the_directory_holds_nothing_else(self) -> None:
        result = a_result()
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "made" / "here"
            rt.write_result(result, out)
            self.assertEqual(
                json.loads((out / "result.json").read_text(encoding="utf-8")),
                json.loads(rt.result_json(result)),
            )
            self.assertEqual(sorted(p.name for p in out.iterdir()), ["result.json", "units.json"])

    def test_a_second_write_replaces_the_first(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            (out / "result.json").write_text(BEFORE, encoding="utf-8")
            result = a_result()
            rt.write_result(result, out)
            self.assertEqual(
                (out / "result.json").read_text(encoding="utf-8"), rt.result_json(result)
            )

    def test_the_file_is_readable_by_others_as_a_plain_write_would_leave_it(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            rt.write_result(a_result(), out)
            mode = stat.S_IMODE((out / "result.json").stat().st_mode)
            self.assertEqual(mode & 0o644, 0o644)

    def test_a_failure_to_replace_leaves_the_earlier_file_and_no_temporary_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            (out / "result.json").write_text(BEFORE, encoding="utf-8")
            with (
                mock.patch.object(os, "replace", side_effect=OSError("no")),
                self.assertRaises(OSError),
            ):
                rt.write_result(a_result(), out)
            self.assertEqual((out / "result.json").read_text(encoding="utf-8"), BEFORE)
            self.assertEqual([p.name for p in out.iterdir()], ["result.json"])

    def test_no_directory_means_nothing_is_written(self) -> None:
        rt.write_result(a_result(), None)


if __name__ == "__main__":
    unittest.main()
