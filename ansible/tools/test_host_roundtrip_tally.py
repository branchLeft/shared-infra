"""Tests for host_roundtrip_tally.py: how many legs of a run proved something."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from collections.abc import Sequence
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import host_roundtrip_summary as summary
import host_roundtrip_tally as tally


def proofs(*standings: str, extra: dict[str, str] | None = None) -> Path:
    root = Path(tempfile.mkdtemp())
    for index, standing in enumerate(standings):
        body = {"standing": standing, "proved": standing in summary.PROVING}
        (root / f"proof-{index}.json").write_text(json.dumps(body), encoding="utf-8")
    for name, text in (extra or {}).items():
        (root / name).write_text(text, encoding="utf-8")
    return root


def run(argv: Sequence[str]) -> tuple[int, str]:
    out = io.StringIO()
    with redirect_stdout(out), redirect_stderr(io.StringIO()):
        code = tally.main(argv)
    return code, out.getvalue()


LEGS = json.dumps(["a1", "b1", "c1", "d1"])


class TallyTest(unittest.TestCase):
    def test_it_counts_the_legs_that_proved_something_of_the_legs_started(self) -> None:
        root = proofs("clean", "leftover", "nothing changed", "not proven")
        code, text = run([str(root), LEGS])
        self.assertEqual(code, 0)
        self.assertIn("**2 of 4 legs proved something.**", text)
        self.assertNotIn("WARNING", text)
        self.assertIn("- 1 had a pair that changed nothing on the host, so proved nothing", text)

    def test_a_night_where_no_leg_proved_anything_says_so_in_one_prominent_line_and_exits_zero(
        self,
    ) -> None:
        root = proofs("nothing changed", "nothing changed", "not proven", "no result")
        code, text = run([str(root), LEGS])
        self.assertEqual(code, 0)
        self.assertIn("**0 of 4 legs proved something.**", text)
        self.assertIn("> [!WARNING]", text)
        self.assertEqual(text.count("No leg proved anything tonight."), 1)

    def test_sabotage_counting_a_vacuous_leg_as_proof_is_red(self) -> None:
        def check() -> None:
            _, text = run([str(proofs("nothing changed", "not proven")), json.dumps(["a1", "b1"])])
            if "**0 of 2 legs proved something.**" not in text:
                self.fail("fail-open: a leg that proved nothing was counted as proof")

        check()
        with (
            mock.patch.object(summary, "PROVING", ("clean", "leftover", "nothing changed")),
            self.assertRaisesRegex(AssertionError, "fail-open: a leg that proved nothing"),
        ):
            check()

    def test_a_leg_with_no_proof_file_is_said_and_counts_for_nothing(self) -> None:
        root = proofs("clean", "clean")
        _, text = run([str(root), LEGS])
        self.assertIn("**2 of 4 legs proved something.**", text)
        self.assertIn("- 2 left no proof file", text)

    def test_a_proof_file_that_lies_or_is_unreadable_is_not_a_proof(self) -> None:
        root = proofs(
            "clean",
            extra={
                "proof-x.json": json.dumps({"standing": "nothing changed", "proved": True}),
                "proof-y.json": "{not json",
                "proof-z.json": json.dumps({"standing": "wat", "proved": True}),
                "proof-w.json": "[]",
            },
        )
        _, text = run([str(root), LEGS])
        self.assertIn("**1 of 4 legs proved something.**", text)
        self.assertIn("- 4 left a proof file that could not be read", text)

    def test_more_proof_files_than_legs_never_count_beyond_the_legs(self) -> None:
        _, text = run([str(proofs("clean", "clean", "clean")), json.dumps(["a1"])])
        self.assertIn("**1 of 1 legs proved something.**", text)
        self.assertIn("2 more proof files than legs", text)

    def test_no_legs_started_says_nothing_was_proven(self) -> None:
        _, text = run([str(proofs()), "[]"])
        self.assertIn("**0 of 0 legs proved something.**", text)
        self.assertIn("> [!WARNING]", text)
        self.assertIn("no leg ran, so nothing was proven", text)

    def test_a_list_that_is_not_a_list_of_names_leaves_the_number_of_legs_unknown(self) -> None:
        for legs in ("", "{", '{"a": 1}', "[1, 2]", "null"):
            with self.subTest(legs):
                _, text = run([str(proofs("clean")), legs])
                self.assertIn("**1 legs proved something** (the number of legs is not known)", text)

    def test_a_directory_that_does_not_exist_counts_no_proof(self) -> None:
        _, text = run([str(Path(tempfile.mkdtemp()) / "absent"), LEGS])
        self.assertIn("**0 of 4 legs proved something.**", text)
        self.assertIn("- 4 left no proof file", text)

    def test_no_leg_is_named_and_no_word_matched_is_printed(self) -> None:
        _, text = run([str(proofs("clean", "leftover")), json.dumps(["micros1", "app1"])])
        self.assertNotIn("micros1", text)
        self.assertNotIn("app1", text)
        self.assertNotIn("matched", text.lower())

    def test_the_wrong_number_of_arguments_is_refused(self) -> None:
        self.assertEqual(run([])[0], 2)
        self.assertEqual(run(["only"])[0], 2)

    def test_every_standing_has_words_so_none_is_dropped(self) -> None:
        for standing in summary.STANDINGS:
            self.assertIn(standing, tally.WORDS)


if __name__ == "__main__":
    unittest.main()
