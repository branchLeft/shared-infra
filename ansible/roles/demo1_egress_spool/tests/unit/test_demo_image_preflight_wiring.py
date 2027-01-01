"""The image preflight, the drain token hash and the spool restart are wired as the role's design needs.

The behaviour of each step is the Molecule refusals scenario's (converge.yml, the cases tagged with
_image_preflight.yml). This module is the CI guard that those steps stay in the role: a deleted
include, an include moved after a write, a preflight made conditional, a restart condition that
drops the token write, or a refusals case that is removed, each turns this module red.
"""

from __future__ import annotations

import re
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


class HashWriteTests(unittest.TestCase):
    """The hash line's name, mode and refusal are read from the task itself, not only its register."""

    def setUp(self) -> None:
        self.tasks = load(TASKS / "_drain_token_hash.yml")
        self.assert_task = next(t for t in self.tasks if "ansible.builtin.assert" in t)
        self.copy_task = next(t for t in self.tasks if "ansible.builtin.copy" in t)

    def test_the_refusal_is_a_64_lower_case_hex_assert(self) -> None:
        that = " ".join(self.assert_task["ansible.builtin.assert"]["that"])
        self.assertIn(r"^[0-9a-f]{64}\Z", that)

    def test_the_line_is_named_shim_drain_token_sha256(self) -> None:
        content = self.copy_task["ansible.builtin.copy"]["content"]
        self.assertTrue(content.startswith("SHIM_DRAIN_TOKEN_SHA256="), content)
        self.assertTrue(content.endswith("\n"), content)

    def test_the_file_is_root_0600_and_not_logged(self) -> None:
        args = self.copy_task["ansible.builtin.copy"]
        self.assertEqual(args["mode"], "0600")
        self.assertEqual(args["owner"], "root")
        self.assertIs(self.copy_task.get("no_log"), True)


class ReadbackHashTests(unittest.TestCase):
    def test_the_readback_asserts_the_container_carries_the_hash(self) -> None:
        tasks = load(TASKS / "_readback_spool.yml")
        flat = [t for t in tasks] + [x for t in tasks if "block" in t for x in t["block"]]
        task = next(t for t in flat if "does not carry the drain token hash" in str(t.get("name", "")))
        self.assertIn("SHIM_DRAIN_TOKEN_SHA256=", str(task["ansible.builtin.assert"]["that"]))
        self.assertIn(".Env", str(task["ansible.builtin.assert"]["that"]))
        self.assertIn("demo1_egress_spool_drain_token_sha256", str(task.get("when", "")))

    def test_the_spool_restarts_when_the_running_hash_is_stale(self) -> None:
        start = next(
            t for t in load(TASKS / "_spool.yml") if t.get("name", "").startswith("Enable the spool's unit")
        )
        self.assertIn("demo1_egress_spool_env_stale", str(start["vars"]["demo1_egress_spool_compose_files_changed"]))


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

    def test_the_hash_write_is_read_back_by_the_scenario(self) -> None:
        plays = [p for p in self.plays if p.get("name", "").startswith("Write the drain token hash line")]
        self.assertEqual(len(plays), 1, "the refusals scenario has no read-back of the hash write")
        names = [str(t.get("name", "")) for t in plays[0]["tasks"][0]["block"]]
        self.assertTrue(any("Read the drain token file back" in n for n in names))
        self.assertTrue(any("Assert the file holds the one hash line" in n for n in names))

    def test_the_bad_hashes_are_refused_by_the_write(self) -> None:
        expects = [
            p["vars"]["converge_case"]
            for p in self.plays
            if p.get("vars", {}).get("converge_case", {}).get("tasks_from") == "_drain_token_hash.yml"
        ]
        refusals = [c for c in expects if c.get("expect") == "must be the SHA-256 of demo1"]
        self.assertGreaterEqual(len(refusals), 2, "the hash write has fewer than two refusal cases")
        for case in refusals:
            value = case.get("drain_token_sha256", "")
            self.assertIsNone(
                re.match(r"^[0-9a-f]{64}\Z", value),
                f"the refused value {value!r} passes the hash pattern",
            )


if __name__ == "__main__":
    unittest.main()
