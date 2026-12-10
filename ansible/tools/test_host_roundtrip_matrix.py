"""Tests for host_roundtrip_matrix.py: which scenarios a scheduled or dispatched run covers."""

from __future__ import annotations

import json
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from unittest import mock

import host_roundtrip as tool
import host_roundtrip_matrix as matrix


def directory_with(*names: str) -> Path:
    root = Path(tempfile.mkdtemp())
    for name in names:
        (root / name).write_text("x: 1\n", encoding="utf-8")
    return root


class ScenarioTest(unittest.TestCase):
    def test_every_scenario_file_is_named_and_a_prepare_play_is_not_one(self) -> None:
        root = directory_with("b1.yml", "a1.yml", "a1.prepare.yml", "notes.txt", "Upper.yml")
        self.assertEqual(matrix.scenarios(root), ["a1", "b1"])

    def test_a_directory_with_no_scenario_names_none(self) -> None:
        self.assertEqual(matrix.scenarios(directory_with("a1.prepare.yml")), [])

    def test_the_real_scenarios_are_all_found_and_each_loads_in_the_tool(self) -> None:
        found = matrix.scenarios()
        self.assertGreaterEqual(len(found), 3)
        for host in found:
            with self.subTest(host):
                self.assertEqual(tool.load_scenario(host).host, host)

    def test_a_scenario_added_to_the_directory_is_covered_with_no_list_to_edit(self) -> None:
        root = directory_with("a1.yml")
        before = matrix.choose("schedule", "", matrix.scenarios(root))
        (root / "z9.yml").write_text("x: 1\n", encoding="utf-8")
        after = matrix.choose("schedule", "", matrix.scenarios(root))
        self.assertEqual((before, after), (["a1"], ["a1", "z9"]))

    def test_the_name_rule_is_the_one_the_tool_holds(self) -> None:
        self.assertEqual(matrix.HOST_NAME.pattern, tool.HOST_NAME.pattern)


class ChooseTest(unittest.TestCase):
    def test_a_scheduled_run_covers_every_scenario_whatever_host_is_set(self) -> None:
        self.assertEqual(matrix.choose("schedule", "a1", ["a1", "b1"]), ["a1", "b1"])

    def test_a_dispatched_run_covers_only_the_one_it_names(self) -> None:
        self.assertEqual(matrix.choose("workflow_dispatch", "b1", ["a1", "b1"]), ["b1"])

    def test_a_dispatched_name_that_is_not_a_scenario_is_refused(self) -> None:
        for host in (" ", "c1", "a1.prepare", "../a1", "A1", "a1 b1", "a1,b1"):
            with self.subTest(host), self.assertRaises(matrix.MatrixError):
                matrix.choose("workflow_dispatch", host, ["a1", "b1"])

    def test_a_dispatch_that_names_no_host_covers_every_scenario_never_one_default(self) -> None:
        found = ["a1", "b1", "c1"]
        self.assertEqual(matrix.choose("workflow_dispatch", "", found), found)
        self.assertEqual(
            matrix.choose("workflow_dispatch", "", found), matrix.choose("schedule", "", found)
        )

    def test_sabotage_an_empty_host_that_skips_legs_is_red(self) -> None:
        def check() -> None:
            found = ["a1", "b1", "c1"]
            if matrix.choose("workflow_dispatch", "", found) != found:
                self.fail("fail-open: an empty dispatch host did not cover every scenario")

        check()
        real = matrix.choose

        def first_only(event: str, host: str, found: Sequence[str]) -> list[str]:
            return real(event, host or found[0], found)

        with (
            mock.patch.object(matrix, "choose", first_only),
            self.assertRaisesRegex(AssertionError, "fail-open: an empty dispatch host"),
        ):
            check()

    def test_the_host_input_of_a_dispatch_is_never_skipped_by_a_blank_env(self) -> None:
        root = directory_with("a1.yml", "b1.yml")
        out = root / "out.txt"
        code = matrix.main({"EVENT_NAME": "workflow_dispatch", "GITHUB_OUTPUT": str(out)}, root)
        self.assertEqual(code, 0)
        self.assertEqual(out.read_text(encoding="utf-8"), 'hosts=["a1","b1"]\n')

    def test_no_scenario_and_any_other_event_are_refused(self) -> None:
        with self.assertRaises(matrix.MatrixError):
            matrix.choose("schedule", "", [])
        for event in ("", "push", "pull_request", "workflow_run"):
            with self.subTest(event), self.assertRaises(matrix.MatrixError):
                matrix.choose(event, "a1", ["a1"])


class MainTest(unittest.TestCase):
    def test_the_hosts_are_appended_to_the_github_output_file_as_json(self) -> None:
        root = directory_with("a1.yml", "b1.yml")
        out = root / "out.txt"
        out.write_text("earlier=1\n", encoding="utf-8")
        code = matrix.main({"EVENT_NAME": "schedule", "HOST": "", "GITHUB_OUTPUT": str(out)}, root)
        self.assertEqual(code, 0)
        lines = out.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[0], "earlier=1")
        key, _, value = lines[1].partition("=")
        self.assertEqual((key, json.loads(value)), ("hosts", ["a1", "b1"]))

    def test_a_refused_run_writes_nothing_and_exits_2(self) -> None:
        root = directory_with("a1.yml")
        out = root / "out.txt"
        code = matrix.main(
            {"EVENT_NAME": "workflow_dispatch", "HOST": "nope", "GITHUB_OUTPUT": str(out)}, root
        )
        self.assertEqual(code, 2)
        self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
