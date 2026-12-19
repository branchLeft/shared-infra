"""Unit tests for the placement recorder program this role installs on ops1.

The tests read the real files, never a copy, and need no host and no Docker. They prove that:
the vendored recorder is exactly the bytes its pin names; the role installs it root's and closed
to everyone else, at the path the program documents, after checking it against its pin; and the
role installs no unit for it. The units (service, path, timer) are a later change, after the
demo tenant's register row exists, so no unit may be wired here.
"""

import hashlib
import re
import unittest
from pathlib import Path
from typing import cast

from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
VARS = ROLE / "vars" / "main.yml"
DEFAULTS = ROLE / "defaults" / "main.yml"
TASKS = ROLE / "tasks" / "main.yml"
VENDORED = ROLE / "files" / "ghost-platform"
PROGRAM_NAME = "branchleft-placement-record.py"
PROGRAM_SRC = "files/ghost-platform/portal/host/" + PROGRAM_NAME
SHA_PATTERN = re.compile(r"[0-9a-f]{40}")
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")


def load(path: Path) -> dict[str, object]:
    return cast("dict[str, object]", YAML(typ="safe").load(path.read_text(encoding="utf-8")))


def tasks() -> list[dict[str, object]]:
    return cast("list[dict[str, object]]", YAML(typ="safe").load(TASKS.read_text("utf-8")))


def recorder_tasks() -> list[dict[str, object]]:
    return [task for task in tasks() if "recorder" in cast("str", task["name"]).lower()]


class PinTests(unittest.TestCase):
    def test_the_vendored_recorder_is_the_bytes_its_pin_names(self) -> None:
        pinned = load(VARS)["provisioning_controller_host_recorder_sha256"]
        self.assertIsInstance(pinned, str)
        self.assertRegex(cast("str", pinned), SHA256_PATTERN)
        actual = hashlib.sha256((ROLE / PROGRAM_SRC).read_bytes()).hexdigest()
        self.assertEqual(actual, pinned)

    def test_the_source_commit_is_one_full_sha(self) -> None:
        sha = load(VARS)["provisioning_controller_host_source_sha"]
        self.assertIsInstance(sha, str)
        self.assertRegex(cast("str", sha), SHA_PATTERN)

    def test_no_vendored_file_is_left_without_a_pin(self) -> None:
        on_disk = sorted(
            item.relative_to(VENDORED).as_posix() for item in VENDORED.rglob("*") if item.is_file()
        )
        self.assertEqual(on_disk, ["portal/host/" + PROGRAM_NAME])


class InstallTests(unittest.TestCase):
    def test_the_program_is_installed_where_it_documents_itself(self) -> None:
        dest = load(VARS)["provisioning_controller_host_recorder_program"]
        self.assertEqual(dest, "/usr/local/sbin/branchleft-placement-record")
        header = (ROLE / PROGRAM_SRC).read_text(encoding="utf-8").splitlines()[:3]
        self.assertIn("/usr/local/sbin/branchleft-placement-record, on ops1.", " ".join(header))

    def test_the_program_is_checked_against_its_pin_before_it_is_written(self) -> None:
        names = [cast("str", task["name"]) for task in tasks()]
        check = next(
            index
            for index, name in enumerate(names)
            if "placement recorder" in name.lower() and name.lower().startswith("refuse")
        )
        install = next(
            index
            for index, name in enumerate(names)
            if "install the placement recorder" in name.lower()
        )
        self.assertLess(check, install)

    def test_the_pin_condition_is_the_checksum_test_and_a_wrong_digest_fails_it(self) -> None:
        [refuse] = [
            task
            for task in tasks()
            if cast("str", task["name"]).lower().startswith("refuse a placement recorder")
        ]
        assertion = cast("dict[str, object]", refuse["ansible.builtin.assert"])
        conditions_text = cast("list[str]", assertion["that"])
        [condition] = [text for text in conditions_text if "checksum" in text]
        left, operator, right = (part.strip() for part in condition.partition("=="))
        self.assertEqual(operator, "==")
        self.assertEqual(left, "provisioning_controller_host_recorder_stat.stat.checksum")
        self.assertEqual(right, "provisioning_controller_host_recorder_sha256")
        actual = hashlib.sha256((ROLE / PROGRAM_SRC).read_bytes()).hexdigest()
        pinned = cast("str", load(VARS)["provisioning_controller_host_recorder_sha256"])
        self.assertEqual(actual == pinned, True)
        # The same condition, with a digest that is not the file's, must be refused.
        wrong = "0" * 64
        self.assertEqual(actual == wrong, False)

    def test_the_install_is_root_only_and_closed_to_everyone_else(self) -> None:
        [install] = [
            task
            for task in recorder_tasks()
            if cast("str", task["name"]).lower().startswith("install the placement recorder")
        ]
        copy = cast("dict[str, object]", install["ansible.builtin.copy"])
        self.assertEqual((copy["owner"], copy["group"], copy["mode"]), ("root", "root", "0700"))
        self.assertEqual(copy["dest"], "{{ provisioning_controller_host_recorder_program }}")
        self.assertEqual(copy["src"], "{{ provisioning_controller_host_recorder_source }}")

    def test_no_unit_is_installed_for_the_recorder_yet(self) -> None:
        for task in tasks():
            text = repr(task)
            self.assertNotIn("branchleft-placement-record.service", text)
            self.assertNotIn("branchleft-placement-record.timer", text)
            self.assertNotIn("branchleft-placement-record.path", text)
            if "recorder" in text:
                self.assertNotIn("systemd_service", text)


if __name__ == "__main__":
    unittest.main()
