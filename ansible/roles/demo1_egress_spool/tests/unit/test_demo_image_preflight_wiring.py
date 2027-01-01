"""The image preflight, the drain token hash and the spool restart are wired as the role's design needs.

The behaviour of each step is the Molecule refusals scenario's (converge.yml, the cases tagged with
_image_preflight.yml). This module is the CI guard that those steps stay in the role: a deleted
include, an include moved after a write, a preflight made conditional, a restart condition that
drops the token write, or a refusals case that is removed, each turns this module red.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from typing import Any

import yaml

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks"
REFUSALS = ROLE / "molecule" / "refusals" / "converge.yml"


def load(path: Path) -> list[dict[str, Any]]:
    """Read an Ansible task or play file as a list of mappings."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, list), f"{path} is not a list"
    return data


def includes(tasks: list[dict[str, Any]]) -> list[str]:
    """Return the file each include_tasks task names, in order."""
    names: list[str] = []
    for task in tasks:
        inc = task.get("ansible.builtin.include_tasks")
        if inc is not None:
            names.append(str(inc))
    return names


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
        self.assertLess(pre, self.order.index("_drain_token_hash.yml"))
        self.assertLess(pre, self.order.index("_spool.yml"))

    def test_the_hash_is_written_before_the_spool_is_delivered(self) -> None:
        self.assertLess(self.order.index("_drain_token_hash.yml"), self.order.index("_spool.yml"))


class PreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tasks = load(TASKS / "_image_preflight.yml")
        self.block = next(t for t in self.tasks if "block" in t)["block"]

    def test_the_whole_check_is_gated_on_the_hash(self) -> None:
        gate = next(t for t in self.tasks if "block" in t)
        self.assertIn("demo1_egress_spool_drain_token_sha256", str(gate.get("when", "")))

    def test_the_vendored_compose_is_read_on_the_controller(self) -> None:
        read = next(t for t in self.block if t.get("name", "").startswith("Read the vendored Compose file"))
        self.assertEqual(read.get("delegate_to"), "localhost")
        self.assertIs(read.get("become"), False)

    def test_the_refusal_carries_its_message(self) -> None:
        assertion = next(t for t in self.block if "ansible.builtin.assert" in t)
        self.assertIn("is not on this host", assertion["ansible.builtin.assert"]["fail_msg"])


class SpoolRestartTests(unittest.TestCase):
    def test_the_hash_write_is_registered_and_restarts_the_spool(self) -> None:
        write = next(
            t for t in load(TASKS / "_drain_token_hash.yml") if "ansible.builtin.copy" in t
        )
        self.assertEqual(write.get("register"), "demo1_egress_spool_token_write")
        spool = load(TASKS / "_spool.yml")
        start = next(t for t in spool if t.get("name", "").startswith("Enable the spool's unit"))
        self.assertIn(
            "demo1_egress_spool_token_write.changed",
            str(start["vars"]["demo1_egress_spool_compose_files_changed"]),
        )


class RefusalCaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.plays = load(REFUSALS)

    def test_the_preflight_cases_exist_with_an_accept_and_a_refusal(self) -> None:
        cases = [
            p["vars"]["converge_case"]
            for p in self.plays
            if "ansible.builtin.import_playbook" in p
            and p.get("vars", {}).get("converge_case", {}).get("tasks_from") == "_image_preflight.yml"
        ]
        self.assertGreaterEqual(len(cases), 4)
        self.assertTrue(any(c.get("accepted") for c in cases), "no accepting preflight case")
        self.assertTrue(any(c.get("expect") == "is not on this host" for c in cases), "no refusing preflight case")
        for case in cases:
            self.assertRegex(case["drain_token_sha256"], r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
