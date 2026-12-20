"""The environment file the enrolment reads, rendered from the role's real template.

The enrolment (ghost-platform infra/provisioning/scripts/enrol_tenant_backup.py, read_env_file)
takes one NAME=VALUE per line, with `_ENV_LINE` as its rule. This test renders the role's real
template and reads it with that same rule. A folded value that puts both credentials on one line,
which is what the earlier `>-` task did, fails here.
"""

import os
import re
import unittest

import jinja2

# ansible-core ships no type information, so mypy cannot read these two modules.
from ansible.plugins.filter.core import FilterModule as CoreFilters  # type: ignore[import-untyped]
from ansible.plugins.test.core import TestModule as CoreTests  # type: ignore[import-untyped]

ROLE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
# The enrolment's _ENV_LINE, copied verbatim; the ghost-platform side pins the same text.
ENROL_ENV_LINE = re.compile(r"\A([A-Za-z_][A-Za-z0-9_]*)=(.*)\Z")
VARS = {
    "tenant_backup_enrol_spare_bucket": "branchleft-backup-spare",
    "tenant_backup_enrol_spare_endpoint": "hel1.your-objectstorage.com",
    "tenant_backup_enrol_spare_region": "hel1",
    "tenant_backup_enrol_wrapping_recipient": "age1" + "q" * 58,
    "tenant_backup_enrol_access_key_id": "AKIDEXAMPLE0001",
    "tenant_backup_enrol_secret_access_key": "SECRETEXAMPLE0001+/=",
}


def render() -> str:
    # A text template, not HTML: there is no markup for autoescape to protect.
    env = jinja2.Environment(  # noqa: S701
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True
    )
    env.filters.update(CoreFilters().filters())
    env.tests.update(CoreTests().tests())
    with open(
        os.path.join(ROLE, "templates", "enrol-tenant-backup.env.j2"), encoding="utf-8"
    ) as handle:
        return env.from_string(handle.read()).render(**VARS)


def read_like_the_enrolment(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = ENROL_ENV_LINE.match(stripped)
        if match:
            values[match.group(1)] = match.group(2)
    return values


class EnvironmentFile(unittest.TestCase):
    def test_both_credentials_are_read_as_their_own_names(self) -> None:
        values = read_like_the_enrolment(render())
        self.assertEqual(values["ENROL_BACKUP_SPARE_ACCESS_KEY_ID"], "AKIDEXAMPLE0001")
        self.assertEqual(values["ENROL_BACKUP_SPARE_SECRET_ACCESS_KEY"], "SECRETEXAMPLE0001+/=")

    def test_no_line_holds_two_names(self) -> None:
        for line in render().splitlines():
            self.assertLessEqual(line.count("ENROL_BACKUP_SPARE_"), 1, line)

    def test_every_setting_the_enrolment_needs_is_present(self) -> None:
        values = read_like_the_enrolment(render())
        for name in (
            "ENROL_BACKUP_SPARE_BUCKET",
            "ENROL_BACKUP_SPARE_ENDPOINT",
            "ENROL_BACKUP_SPARE_REGION",
            "ENROL_BACKUP_SPARE_WRAPPING_RECIPIENT",
            "ENROL_BACKUP_SPARE_WRAPPING_RECIPIENT_SHA256",
            "ENROL_BACKUP_SPARE_ACCESS_KEY_ID",
            "ENROL_BACKUP_SPARE_SECRET_ACCESS_KEY",
        ):
            self.assertIn(name, values)
            self.assertTrue(values[name], name)

    def test_the_folded_form_the_earlier_task_used_would_fail_this_test(self) -> None:
        folded = (
            "ENROL_BACKUP_SPARE_ACCESS_KEY_ID=AKIDEXAMPLE0001 "
            "ENROL_BACKUP_SPARE_SECRET_ACCESS_KEY=SECRET"
        )
        self.assertNotIn("ENROL_BACKUP_SPARE_SECRET_ACCESS_KEY", read_like_the_enrolment(folded))


if __name__ == "__main__":
    unittest.main()
