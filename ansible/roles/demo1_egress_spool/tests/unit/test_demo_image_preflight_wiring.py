"""The image preflight, the drain token hash and the spool restart are wired as designed.

The behaviour of each step is the Molecule refusals scenario's (converge.yml, the cases tagged with
_image_preflight.yml). This module is the CI guard that those steps stay in the role: a deleted
include, an include moved after a write, a preflight made conditional, a restart condition that
drops the token write, or a refusals case that is removed, each turns this module red.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks"
REFUSALS = ROLE / "molecule" / "refusals" / "converge.yml"


def mapping(value: object) -> dict[str, object]:
    """Narrow a value read from YAML to a mapping."""
    assert isinstance(value, dict), f"{value!r} is not a mapping"  # noqa: S101 - narrows the type
    return value


def listed(value: object) -> list[object]:
    """Narrow a value read from YAML to a list."""
    assert isinstance(value, list), f"{value!r} is not a list"  # noqa: S101 - narrows the type
    return value


def load(path: Path) -> list[dict[str, object]]:
    """Read an Ansible task or play file as a list of mappings."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, list), f"{path} is not a list"  # noqa: S101 - narrows the type
    return [mapping(item) for item in data]


def includes(tasks: list[dict[str, object]]) -> list[str]:
    """Return the file each include_tasks task names, in order."""
    names: list[str] = []
    for task in tasks:
        inc = task.get("ansible.builtin.include_tasks")
        if inc is not None:
            names.append(str(inc))
    return names


def converge_cases(
    plays: list[dict[str, object]],
) -> list[tuple[dict[str, object], dict[str, object]]]:
    """Pair each play that declares a converge_case with that case."""
    return [
        (play, mapping(mapping(play["vars"])["converge_case"]))
        for play in plays
        if "converge_case" in mapping(play.get("vars", {}))
    ]


class MainOrderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.main = load(TASKS / "main.yml")
        self.order = includes(self.main)

    def test_the_preflight_is_included_unconditionally(self) -> None:
        for task in self.main:
            if task.get("ansible.builtin.include_tasks") == "_image_preflight.yml":
                self.assertNotIn("when", task, "the preflight include must not be conditional")
                return
        self.fail("main.yml does not include _image_preflight.yml")

    def test_the_preflight_runs_after_the_host_checks_and_before_the_egress_install(self) -> None:
        self.assertIn("_image_preflight.yml", self.order)
        pre = self.order.index("_image_preflight.yml")
        self.assertLess(self.order.index("_preconditions.yml"), pre)
        self.assertLess(pre, self.order.index("_egress.yml"))

    def test_the_preflight_runs_before_the_drain_token_hash_is_written(self) -> None:
        pre = self.order.index("_image_preflight.yml")
        self.assertLess(pre, self.order.index("_drain_hash_line.yml"))
        self.assertLess(pre, self.order.index("_spool.yml"))

    def test_the_hash_is_written_before_the_spool_is_delivered(self) -> None:
        self.assertLess(self.order.index("_drain_hash_line.yml"), self.order.index("_spool.yml"))


class PreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tasks = load(TASKS / "_image_preflight.yml")
        block = next(t for t in self.tasks if "block" in t)["block"]
        self.block = [mapping(item) for item in listed(block)]

    def test_the_whole_check_is_gated_on_the_hash(self) -> None:
        gate = next(t for t in self.tasks if "block" in t)
        self.assertIn("demo1_egress_spool_drain_token_sha256", str(gate.get("when", "")))

    def test_the_vendored_compose_is_read_on_the_controller(self) -> None:
        read = next(
            t
            for t in self.block
            if str(t.get("name", "")).startswith("Read the vendored Compose file")
        )
        self.assertEqual(read.get("delegate_to"), "localhost")
        self.assertIs(read.get("become"), False)

    def test_the_refusal_carries_its_message(self) -> None:
        assertion = next(t for t in self.block if "ansible.builtin.assert" in t)
        self.assertIn(
            "is not on this host", str(mapping(assertion["ansible.builtin.assert"])["fail_msg"])
        )


class SpoolRestartTests(unittest.TestCase):
    def test_the_hash_write_is_registered_and_restarts_the_spool(self) -> None:
        write = next(t for t in load(TASKS / "_drain_hash_line.yml") if "ansible.builtin.copy" in t)
        self.assertEqual(write.get("register"), "demo1_egress_spool_token_write")
        spool = load(TASKS / "_spool.yml")
        start = next(
            t for t in spool if str(t.get("name", "")).startswith("Enable the spool's unit")
        )
        self.assertIn(
            "demo1_egress_spool_token_write.changed",
            str(mapping(start["vars"])["demo1_egress_spool_compose_files_changed"]),
        )


class HashWriteTests(unittest.TestCase):
    """The hash line's name, mode and refusal are read from the task, not only its register."""

    def setUp(self) -> None:
        self.tasks = load(TASKS / "_drain_hash_line.yml")
        self.assert_task = next(t for t in self.tasks if "ansible.builtin.assert" in t)
        self.copy_task = next(t for t in self.tasks if "ansible.builtin.copy" in t)

    def test_the_refusal_is_a_64_lower_case_hex_assert(self) -> None:
        that = " ".join(
            str(x) for x in listed(mapping(self.assert_task["ansible.builtin.assert"])["that"])
        )
        self.assertIn(r"^[0-9a-f]{64}\Z", that)

    def test_the_line_is_named_shim_drain_token_sha256(self) -> None:
        content = str(mapping(self.copy_task["ansible.builtin.copy"])["content"])
        self.assertTrue(content.startswith("SHIM_DRAIN_TOKEN_SHA256="), content)
        self.assertTrue(content.endswith("\n"), content)

    def test_the_file_is_root_0600_and_not_logged(self) -> None:
        args = mapping(self.copy_task["ansible.builtin.copy"])
        self.assertEqual(args["mode"], "0600")
        self.assertEqual(args["owner"], "root")
        self.assertIs(self.copy_task.get("no_log"), True)


class ReadbackHashTests(unittest.TestCase):
    def test_the_readback_asserts_the_container_carries_the_hash(self) -> None:
        tasks = load(TASKS / "_readback_spool.yml")
        flat = tasks + [mapping(x) for t in tasks if "block" in t for x in listed(t["block"])]
        task = next(
            t for t in flat if "does not carry the drain token hash" in str(t.get("name", ""))
        )
        self.assertIn(
            "SHIM_DRAIN_TOKEN_SHA256=", str(mapping(task["ansible.builtin.assert"])["that"])
        )
        self.assertIn(".Env", str(mapping(task["ansible.builtin.assert"])["that"]))
        self.assertIn("demo1_egress_spool_drain_token_sha256", str(task.get("when", "")))

    def test_the_spool_restarts_when_the_running_hash_is_stale(self) -> None:
        start = next(
            t
            for t in load(TASKS / "_spool.yml")
            if str(t.get("name", "")).startswith("Enable the spool's unit")
        )
        self.assertIn(
            "demo1_egress_spool_env_stale",
            str(mapping(start["vars"])["demo1_egress_spool_compose_files_changed"]),
        )


class RefusalCaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.plays = load(REFUSALS)

    def test_the_preflight_cases_exist_with_an_accept_and_a_refusal(self) -> None:
        cases = [
            case
            for play, case in converge_cases(self.plays)
            if "ansible.builtin.import_playbook" in play
            and case.get("tasks_from") == "_image_preflight.yml"
        ]
        self.assertGreaterEqual(len(cases), 4)
        self.assertTrue(any(c.get("accepted") for c in cases), "no accepting preflight case")
        self.assertTrue(
            any(c.get("expect") == "is not on this host" for c in cases),
            "no refusing preflight case",
        )
        for case in cases:
            self.assertRegex(str(case["drain_token_sha256"]), r"^[0-9a-f]{64}$")

    def test_the_hash_write_is_read_back_by_the_scenario(self) -> None:
        plays = [
            p
            for p in self.plays
            if str(p.get("name", "")).startswith("Write the drain token hash line")
        ]
        self.assertEqual(len(plays), 1, "the refusals scenario has no read-back of the hash write")
        first = mapping(listed(plays[0]["tasks"])[0])
        names = [str(mapping(t).get("name", "")) for t in listed(first["block"])]
        self.assertTrue(any("Read the drain token file back" in n for n in names))
        self.assertTrue(any("Assert the file holds the one hash line" in n for n in names))

    def test_the_bad_hashes_are_refused_by_the_write(self) -> None:
        expects = [
            case
            for _, case in converge_cases(self.plays)
            if case.get("tasks_from") == "_drain_hash_line.yml"
        ]
        refusals = [c for c in expects if c.get("expect") == "must be the SHA-256 of demo1"]
        self.assertGreaterEqual(len(refusals), 2, "the hash write has fewer than two refusal cases")
        for case in refusals:
            value = str(case.get("drain_token_sha256", ""))
            self.assertIsNone(
                re.match(r"^[0-9a-f]{64}\Z", value),
                f"the refused value {value!r} passes the hash pattern",
            )


if __name__ == "__main__":
    unittest.main()
