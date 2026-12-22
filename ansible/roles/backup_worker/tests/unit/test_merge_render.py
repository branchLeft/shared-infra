"""The merge that keeps an enrolled tenant, rendered with the role's own expressions.

The test reads backup_worker's real tasks (the set_fact that reads what the enrolment listed) and
renders the real templates through Ansible's own template engine, with a tenant on the host that
the host inputs do not name. A tenant the enrolment listed must survive an apply: it stays in the
tenants file and in the recipients file.

BACKUP_WORKER_TEMPLATES_DIR points the same test at other templates, so the red case can be shown:
the templates on main drop the enrolled tenant, and the test fails on them.
"""

import base64
import os
import re
import unittest

import jinja2
import yaml
from ansible.plugins.filter.core import FilterModule as CoreFilters  # type: ignore[import-untyped]
from ansible.plugins.test.core import TestModule as CoreTests  # type: ignore[import-untyped]

ROLE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
RECIPIENT = "age1" + "q" * 58
ENROLLED = "zeta"
HOST_TENANTS = [
    {"slug": "alpha", "recipient": "age1" + "a" * 58},
    {"slug": "bravo", "recipient": "age1" + "b" * 58},
]


def _env() -> jinja2.Environment:
    """Jinja2 with Ansible's own core filters and tests: the ones the role's expressions use."""
    env = jinja2.Environment(  # noqa: S701 - plain text files, not HTML
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True
    )
    env.filters.update(CoreFilters().filters())
    env.tests.update(CoreTests().tests())
    return env


def _evaluate(expression: str, variables: dict[str, object]) -> object:
    """A folded `{{ ... }}` set_fact value, evaluated to the Python object it names."""
    match = re.fullmatch(r"\s*\{\{(.*)\}\}\s*", expression, re.DOTALL)
    if match is None:
        raise AssertionError(f"not a single expression: {expression!r}")
    value: object = _env().compile_expression(match.group(1).strip(), undefined_to_none=False)(
        **variables
    )
    return value


def _tasks() -> list[dict[str, object]]:
    with open(os.path.join(ROLE, "tasks", "main.yml"), encoding="utf-8") as handle:
        tasks: list[dict[str, object]] = yaml.safe_load(handle)
    return tasks


def _templates_dir() -> str:
    return os.environ.get("BACKUP_WORKER_TEMPLATES_DIR", os.path.join(ROLE, "templates"))


def render_apply(listed_text: str) -> tuple[str, str]:
    """Runs the role's merge: the set_fact that reads the listed file, then both templates."""
    variables: dict[str, object] = {
        "backup_worker_tenants": HOST_TENANTS,
        "backup_worker_listed_stat": {"stat": {"exists": True}},
        "backup_worker_listed_raw": {"content": base64.b64encode(listed_text.encode()).decode()},
    }
    for task in _tasks():
        facts = task.get("ansible.builtin.set_fact")
        if not isinstance(facts, dict) or "backup_worker_listed_lines" not in facts:
            continue
        for key, expression in facts.items():
            variables[key] = _evaluate(expression, variables)
    rendered = []
    for name in ("backup-worker-tenants.j2", "backup-worker-recipients.j2"):
        with open(os.path.join(_templates_dir(), name), encoding="utf-8") as handle:
            rendered.append(_env().from_string(handle.read()).render(**variables))
    return rendered[0], rendered[1]


class MergeKeepsEnrolledTenants(unittest.TestCase):
    def setUp(self) -> None:
        self.listed = f"{ENROLLED} {RECIPIENT}\n"

    def test_an_enrolled_tenant_stays_in_the_tenants_file_after_an_apply(self) -> None:
        tenants, _ = render_apply(self.listed)
        names = tenants.split()
        self.assertIn(ENROLLED, names, f"enrolled tenant dropped from the tenants file: {names}")
        self.assertIn("alpha", names)
        self.assertIn("bravo", names)

    def test_an_enrolled_tenant_stays_in_the_recipients_file_after_an_apply(self) -> None:
        _, recipients = render_apply(self.listed)
        lines = [line.split() for line in recipients.splitlines() if line.strip()]
        self.assertIn([ENROLLED, RECIPIENT], lines, f"enrolled recipient dropped: {lines}")
        self.assertIn(["alpha", HOST_TENANTS[0]["recipient"]], lines)

    def test_a_tenant_listed_twice_is_rendered_once(self) -> None:
        tenants, _ = render_apply(f"alpha {HOST_TENANTS[0]['recipient']}\n")
        self.assertEqual(tenants.split().count("alpha"), 1)

    def test_with_nothing_listed_the_host_inputs_are_rendered(self) -> None:
        tenants, recipients = render_apply("")
        self.assertEqual(sorted(tenants.split()), ["alpha", "bravo"])
        self.assertEqual(len([line for line in recipients.splitlines() if line.strip()]), 2)


if __name__ == "__main__":
    unittest.main()
