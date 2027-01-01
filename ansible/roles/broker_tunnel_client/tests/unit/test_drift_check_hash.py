"""A check run's 'would be written' notices compare a host's drop-in with the file an apply copies.

The host's side is the stat module's sha256 over the file's raw bytes. The role's side is the
file lookup, which strips trailing whitespace unless rstrip=False is passed, so without that option
the two hashes never match and every nightly drift check reports a change on a settled host.

This test renders each notice's changed_when with the two values ansible would give, the lookup
emulated as the file lookup behaves by default and with rstrip=False, and asserts that an identical
file reports changed=0 and a different file reports changed=1.

Sabotage: dropping rstrip=False from either lookup turns the identical-file test red, naming the notice.
"""

from __future__ import annotations

import hashlib
import re
import unittest
from pathlib import Path
from typing import Any

import jinja2
import yaml  # type: ignore[import-untyped]

ROLE = Path(__file__).resolve().parent.parent.parent
TRIAL_TASKS = ROLE / "tasks" / "_trial_broker.yml"
DEBUG_NOTICES = (
    "Say that the nftables drop-in would be written",
    "Say that the drop-in would be written",
)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_lookup(path: str, rstrip: bool = True) -> str:
    """Ansible's file lookup: the file's text, trailing whitespace stripped unless rstrip is False."""
    text = Path(path).read_bytes().decode("utf-8")
    return text.rstrip() if rstrip else text


def notice_expression(name: str) -> tuple[str, str]:
    """Return (changed_when expression, the register it reads) for one debug notice."""
    tasks: list[dict[str, Any]] = yaml.safe_load(TRIAL_TASKS.read_text(encoding="utf-8"))
    for task in tasks:
        if task.get("name") == name:
            expr = str(task["changed_when"])
            match = re.match(r"\((\w+)\.stat\.checksum", expr)
            assert match, f"changed_when of {name!r} does not read a stat checksum: {expr}"
            return expr, match.group(1)
    raise AssertionError(f"no task named {name!r} in {TRIAL_TASKS}")


def changed(name: str, host_bytes: bytes | None) -> bool:
    """Evaluate the notice's changed_when as ansible would, with the host's drop-in bytes."""
    expr, register = notice_expression(name)
    if host_bytes is None:
        stat_checksum = ""
    else:
        stat_checksum = sha256_hex(host_bytes)
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    env.filters["hash"] = lambda value, algorithm: hashlib.new(algorithm, value.encode("utf-8")).hexdigest()
    env.globals["lookup"] = lambda plugin, path, **kwargs: file_lookup(path, **kwargs)
    template = env.from_string("{{ " + expr + " }}")
    out = template.render(
        role_path=str(ROLE),
        **{register: {"stat": {"checksum": stat_checksum}}},
    )
    return out.strip() == "True"


class DriftNoticeHashTests(unittest.TestCase):
    def test_an_identical_nftables_drop_in_reports_no_change(self) -> None:
        data = (ROLE / "files" / "branchleft-never-runs.conf").read_bytes()
        self.assertFalse(
            changed(DEBUG_NOTICES[0], data),
            "an identical nftables drop-in must report changed=0: the lookup strips the newline "
            "the stat hash keeps (pass rstrip=False)",
        )

    def test_an_identical_tunnel_drop_in_reports_no_change(self) -> None:
        data = (ROLE / "files" / "trial-broker.conf").read_bytes()
        self.assertFalse(
            changed(DEBUG_NOTICES[1], data),
            "an identical tunnel drop-in must report changed=0: the lookup strips the newline "
            "the stat hash keeps (pass rstrip=False)",
        )

    def test_a_missing_drop_in_still_reports_a_change(self) -> None:
        self.assertTrue(changed(DEBUG_NOTICES[0], None))
        self.assertTrue(changed(DEBUG_NOTICES[1], None))

    def test_a_different_drop_in_still_reports_a_change(self) -> None:
        self.assertTrue(changed(DEBUG_NOTICES[1], b"# something else\n"))


if __name__ == "__main__":
    unittest.main()
