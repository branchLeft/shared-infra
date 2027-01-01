"""The wrapping key's public line the role accepts, read from the role's own defaults and tasks.

The role refuses to switch on unless `tenant_backup_enrol_wrapping_recipient` matches
`tenant_backup_enrol_wrapping_recipient_pattern`, and the committed default must match it too.
A classic age line and a post-quantum one (age1pq1, from age 1.3.0) are both accepted.
"""

import os
import re
import unittest

ROLE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CLASSIC = "age1" + "q" * 58
POST_QUANTUM = "age1pq1" + "q" * 1952


def _defaults_text() -> str:
    with open(os.path.join(ROLE, "defaults", "main.yml"), encoding="utf-8") as handle:
        return handle.read()


def _pattern() -> re.Pattern[str]:
    match = re.search(
        r"^tenant_backup_enrol_wrapping_recipient_pattern: '(.*)'$", _defaults_text(), re.M
    )
    assert match is not None, "the pattern variable is not in defaults/main.yml"  # noqa: S101 - narrows the type for the checker
    return re.compile(match.group(1))


def _committed_recipient() -> str:
    match = re.search(r"^tenant_backup_enrol_wrapping_recipient: '(.*)'$", _defaults_text(), re.M)
    assert match is not None, "the recipient default is not in defaults/main.yml"  # noqa: S101 - narrows the type for the checker
    return match.group(1)


class WrappingRecipientShape(unittest.TestCase):
    def test_classic_and_post_quantum_lines_are_accepted(self) -> None:
        self.assertIsNotNone(_pattern().match(CLASSIC))
        self.assertIsNotNone(_pattern().match(POST_QUANTUM))

    def test_wrong_lengths_and_other_text_are_refused(self) -> None:
        for bad in (
            "age1pq1" + "q" * 1951,
            "age1pq1" + "q" * 1953,
            "age1" + "q" * 57,
            "age1" + "q" * 59,
            "AGE1" + "q" * 58,
            "",
            "age1" + "q" * 58 + "\n",
            "AKIDEXAMPLE0001",
            "age1pq1" + "b" * 1952,
        ):
            self.assertIsNone(_pattern().match(bad), bad)

    def test_the_committed_default_is_accepted(self) -> None:
        self.assertIsNotNone(_pattern().match(_committed_recipient()))

    def test_the_molecule_scenario_wraps_to_a_post_quantum_recipient(self) -> None:
        # A classic test key would let the scenario pass on a host whose age cannot wrap to age1pq1.
        path = os.path.join(ROLE, "molecule", "default", "vars", "test.yml")
        with open(path, encoding="utf-8") as handle:
            match = re.search(
                r"^tenant_backup_enrol_wrapping_recipient: (\S+)$", handle.read(), re.M
            )
        assert match is not None, "the scenario's wrapping recipient is not in vars/test.yml"  # noqa: S101 - narrows the type for the checker
        recipient = match.group(1)
        self.assertTrue(recipient.startswith("age1pq1"), recipient[:12])
        self.assertIsNotNone(_pattern().match(recipient))

    def test_the_role_checks_the_value_through_the_pattern_variable(self) -> None:
        with open(os.path.join(ROLE, "tasks", "main.yml"), encoding="utf-8") as handle:
            tasks = handle.read()
        self.assertIn(
            "tenant_backup_enrol_wrapping_recipient "
            "is match(tenant_backup_enrol_wrapping_recipient_pattern)",
            tasks,
        )


if __name__ == "__main__":
    unittest.main()
