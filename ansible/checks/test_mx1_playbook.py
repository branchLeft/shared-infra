"""mx1's playbook applies the mail host's five roles in the order they depend on, and no further.

See test_mx1_playbook.comments.md, block 1.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from typing import cast

import yaml  # type: ignore[import-untyped]
from check_enrolment import ROOT, read_host_roles_raw

ANSIBLE = ROOT / "ansible"
PULL_ROLES = 2
MX1_ROLES = [
    "host_inputs",
    "host_baseline",
    "owner_login_keys",
    "mx1_stack",
    "mx1_abuse_page",
    "mail_reconcilers",
]
MAIL_ONLY = ("mx1_stack", "mail_reconcilers", "mx1_abuse_page")

Rows = dict[str, list[str]]


def _text_of(relative: str) -> str:
    return (ANSIBLE / relative).read_text(encoding="utf-8")


def _applied_after_the_pull_roles() -> list[str]:
    plays = cast(
        list[dict[str, list[dict[str, str]]]], yaml.safe_load(_text_of("playbooks/mx1.yml"))
    )
    return [Path(entry["role"]).name for entry in plays[0]["roles"][PULL_ROLES:]]


def _host_roles() -> Rows:
    return cast(Rows, read_host_roles_raw(ANSIBLE))


class Mx1Playbook(unittest.TestCase):
    def test_the_playbook_applies_the_five_roles_in_order(self) -> None:
        self.assertEqual(_applied_after_the_pull_roles(), MX1_ROLES)

    def test_host_roles_lists_the_same_five(self) -> None:
        self.assertEqual(_host_roles()["mx1"], MX1_ROLES)

    def test_mail_reconcilers_is_the_last_role_so_its_zone_refusal_stops_no_other_role(self) -> None:
        # The zone check refuses by design. Every role after mail_reconcilers would be stopped by it,
        # so the abuse-report page, which only needs mx1_stack, must come before it.
        self.assertEqual(_applied_after_the_pull_roles()[-1], "mail_reconcilers")
        self.assertEqual(_host_roles()["mx1"][-1], "mail_reconcilers")
        self.assertEqual(MX1_ROLES[-1], "mail_reconcilers")

    def test_the_two_mail_roles_are_on_no_other_hosts_row(self) -> None:
        for host, roles in _host_roles().items():
            if host != "mx1":
                for role in MAIL_ONLY:
                    with self.subTest(host=host, role=role):
                        self.assertNotIn(role, roles)

    def test_no_playbook_but_mx1_applies_a_mail_role(self) -> None:
        for path in sorted((ANSIBLE / "playbooks").glob("*.yml")):
            if path.stem == "mx1":
                continue
            text = path.read_text(encoding="utf-8")
            for role in MAIL_ONLY:
                with self.subTest(playbook=path.name, role=role):
                    self.assertNotIn(f"../roles/{role}", text)

    def test_the_host_loads_its_owner_file_which_holds_only_the_three_switches(self) -> None:
        self.assertTrue((ANSIBLE / "owner_vars" / "mx1.yml").exists())
        self.assertIn("../owner_vars/mx1.yml", _text_of("playbooks/mx1.yml"))
        self.assertNotIn("no owner_vars file", _text_of("playbooks/mx1.yml"))


if __name__ == "__main__":
    unittest.main()
