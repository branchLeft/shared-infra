"""A missing directory above the host inputs file is refused only on a host that needs an input.

The expressions are the role's own text, rendered by Ansible's templar with fake stat results,
so the test reads what the role does and not a copy of it.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from typing import Any, cast

import yaml  # type: ignore[import-untyped]
from ansible.parsing.dataloader import DataLoader  # type: ignore[import-untyped]
from ansible.template import Templar, trust_as_template  # type: ignore[import-untyped]

ROLE = Path(__file__).resolve().parents[2]
BAD_DIRS = "Find the directories above the file that are not root-only real directories"
MAY_BE_ABSENT = "Work out whether this host reads no required input (no value is shown)"


def _load(relative: str) -> Any:
    return yaml.safe_load((ROLE / relative).read_text(encoding="utf-8"))


def _task(name: str) -> dict[str, Any]:
    for task in _load("tasks/main.yml"):
        if task.get("name") == name:
            return cast(dict[str, Any], task)
    raise AssertionError(f"no task named {name!r}")


def _stat(path: str, *, exists: bool, uid: int = 0, wgrp: bool = False, woth: bool = False) -> dict:
    return {
        "item": path,
        "stat": {
            "exists": exists,
            "isdir": exists,
            "uid": uid,
            "wgrp": wgrp,
            "woth": woth,
        },
    }


def _bad_dirs(host: str, stats: list[dict]) -> list[str]:
    defaults = _load("vars/main.yml")
    variables: dict[str, Any] = {
        "enrolled_host": host,
        "host_inputs_ancestors": defaults["host_inputs_ancestors"],
        "host_inputs_required_by_host": defaults["host_inputs_required_by_host"],
        "host_inputs_optional_by_host": defaults["host_inputs_optional_by_host"],
        "host_inputs_owner_uid": defaults["host_inputs_owner_uid"],
        "host_inputs_ancestor_stats": {"results": stats},
    }
    templar = Templar(loader=DataLoader())
    for name in (MAY_BE_ABSENT, BAD_DIRS):
        for key, expr in _task(name)["ansible.builtin.set_fact"].items():
            templar.available_variables = variables
            variables[key] = templar.template(trust_as_template(expr))
    return cast(list[str], variables["host_inputs_bad_dirs"])


GOOD_ROOT = [
    _stat("/", exists=True),
    _stat("/etc", exists=True),
]


class MissingDirectory(unittest.TestCase):
    def test_mx1_with_no_branchleft_folder_is_not_refused(self) -> None:
        stats = [*GOOD_ROOT, _stat("/etc/branchleft", exists=False)]
        self.assertEqual(_bad_dirs("mx1", stats), [])

    def test_a_host_with_a_required_input_is_still_refused_without_the_folder(self) -> None:
        stats = [*GOOD_ROOT, _stat("/etc/branchleft", exists=False)]
        self.assertEqual(_bad_dirs("edge1", stats), ["/etc/branchleft"])

    def test_mx1_with_a_group_writable_folder_is_still_refused(self) -> None:
        stats = [*GOOD_ROOT, _stat("/etc/branchleft", exists=True, wgrp=True)]
        self.assertEqual(_bad_dirs("mx1", stats), ["/etc/branchleft"])

    def test_mx1_with_a_folder_not_owned_by_root_is_still_refused(self) -> None:
        stats = [*GOOD_ROOT, _stat("/etc/branchleft", exists=True, uid=1000)]
        self.assertEqual(_bad_dirs("mx1", stats), ["/etc/branchleft"])

    def test_mx1_with_a_missing_etc_is_not_exempt_when_etc_is_bad(self) -> None:
        stats = [_stat("/", exists=True), _stat("/etc", exists=True, woth=True)]
        stats.append(_stat("/etc/branchleft", exists=False))
        self.assertEqual(_bad_dirs("mx1", stats), ["/etc"])


if __name__ == "__main__":
    unittest.main()
