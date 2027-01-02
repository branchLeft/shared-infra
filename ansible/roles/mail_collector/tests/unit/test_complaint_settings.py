"""Unit tests for the Sweego complaint settings the role writes to the collector's environment file.

The collector reads its complaint path only when COLLECTOR_COMPLAINTS_URL,
COLLECTOR_COMPLAINTS_TOKEN_FILE
and COLLECTOR_SENT_JOURNAL_PATH are all set, and it needs COLLECTOR_SWEEGO_SMTP_HOST beside them
(a partial
set throws). The role therefore takes two public inputs, the receiver's drain URL and the Sweego
host,
which are both set or both empty (a partial set is refused before anything changes). With both
set it
writes the four lines; with both empty it writes none, so today's behaviour is unchanged. The
receiver's
token is never a value here: the owner places it as a file, and the role only checks that the
file is
there, is the collector's and is closed to everyone else. The token is never written by the role.

These tests read the real files. The all-or-none refusal was run red on the role before the task
existed and green after it; the sabotage run is recorded in the pull request.
"""

import re
import unittest

from test_mail_collector import (
    ROLE,
    holds,
    load,
    named,
    render,
    role_defaults,
    role_vars,
    tasks,
)

ENV_TEMPLATE = ROLE / "templates" / "collector.env.j2"
ARG_SPECS = ROLE / "meta" / "argument_specs.yml"
URL = "http://10.20.30.40:8080/complaints"
SWEEGO = "smtp.sweego.example"
# The names ghost-platform's config.ts reads. A renamed name would leave the collector's complaint
# path off.
COMPLAINT_NAMES = (
    "COLLECTOR_SWEEGO_SMTP_HOST",
    "COLLECTOR_COMPLAINTS_URL",
    "COLLECTOR_COMPLAINTS_TOKEN_FILE",
    "COLLECTOR_SENT_JOURNAL_PATH",
)


def _task() -> dict[str, object]:
    return named("Refuse complaint settings given in part")


class AllOrNoneTests(unittest.TestCase):
    def test_a_partial_set_is_refused_in_either_direction(self) -> None:
        task = _task()
        self.assertFalse(
            holds(
                task,
                {"mail_collector_complaints_url": URL, "mail_collector_complaints_sweego_host": ""},
            )
        )
        self.assertFalse(
            holds(
                task,
                {
                    "mail_collector_complaints_url": "",
                    "mail_collector_complaints_sweego_host": SWEEGO,
                },
            )
        )

    def test_none_is_accepted_and_a_set_pair_is_held_by_the_gate(self) -> None:
        task = _task()
        self.assertTrue(
            holds(
                task,
                {"mail_collector_complaints_url": "", "mail_collector_complaints_sweego_host": ""},
            )
        )
        self.assertTrue(
            holds(
                task,
                {
                    "mail_collector_complaints_url": URL,
                    "mail_collector_complaints_sweego_host": SWEEGO,
                },
            )
        )

    def test_a_set_pair_is_refused_until_the_collectors_other_sweego_settings_are_supplied(self) -> None:
        # ghost-platform config.ts sweegoEnv requires COLLECTOR_SWEEGO_MESSAGES_PER_HOUR, _SMTP_USER and
        # _SMTP_PASS_FILE once the host is set; this role supplies none of them, so a set pair must stop
        # before any change rather than let the collector fail at its next start.
        task = named("Refuse the complaint pair until its Sweego settings are supplied")
        self.assertFalse(
            holds(
                task,
                {
                    "mail_collector_complaints_url": URL,
                    "mail_collector_complaints_sweego_host": SWEEGO,
                },
            )
        )
        self.assertTrue(
            holds(
                task,
                {"mail_collector_complaints_url": "", "mail_collector_complaints_sweego_host": ""},
            )
        )

    def test_the_shape_of_a_set_url_and_host_is_refused_before_change(self) -> None:
        task = named("Refuse a complaint URL or Sweego host that is set and malformed")
        for bad_url in (
            "ftp://10.20.30.40/x",
            "http://user:pw@10.20.30.40/x",
            "http://10.20.30.40/x y",
            "not a url",
        ):
            with self.subTest(url=bad_url):
                self.assertFalse(
                    holds(
                        task,
                        {
                            "mail_collector_complaints_url": bad_url,
                            "mail_collector_complaints_sweego_host": SWEEGO,
                        },
                    )
                )
        self.assertFalse(
            holds(
                task,
                {
                    "mail_collector_complaints_url": URL,
                    "mail_collector_complaints_sweego_host": "bad host!",
                },
            )
        )
        self.assertTrue(
            holds(
                task,
                {"mail_collector_complaints_url": "", "mail_collector_complaints_sweego_host": ""},
            )
        )

    def test_the_refusal_is_before_any_change(self) -> None:
        # The assert sits before the first task that changes a file or a unit.
        names = [str(task.get("name", "")) for task in tasks()]
        refusal = names.index("Refuse complaint settings given in part")
        first_change = next(
            index
            for index, task in enumerate(tasks())
            if any(
                module in task
                for module in (
                    "ansible.builtin.copy",
                    "ansible.builtin.template",
                    "ansible.builtin.file",
                    "drain_token",
                )
            )
        )
        self.assertLess(refusal, first_change)


class DefaultsTests(unittest.TestCase):
    def test_both_inputs_have_no_default_and_are_optional_in_the_argument_spec(self) -> None:
        # A host input takes no default in the role (ANS-16): an absent one leaves it unset.
        defaults = role_defaults()
        options = args_of_spec(load(ARG_SPECS))
        for key in ("mail_collector_complaints_url", "mail_collector_complaints_sweego_host"):
            with self.subTest(key=key):
                self.assertNotIn(key, defaults)
                self.assertNotIn("default", options[key])
                self.assertIs(options[key]["required"], False)


def args_of_spec(spec: object) -> dict[str, dict[str, object]]:
    """The options of the role's main entry point, as the argument spec declares them.

    Raises:
        TypeError: when the loaded YAML is not a mapping.
    """
    if not isinstance(spec, dict):
        raise TypeError("spec")
    # The YAML is a mapping: argument_specs -> main -> options.
    main = spec["argument_specs"]["main"]
    options: dict[str, dict[str, object]] = main["options"]
    return options


class TemplateTests(unittest.TestCase):
    def test_no_complaint_line_is_written_when_the_settings_are_not_given(self) -> None:
        text = render(
            ENV_TEMPLATE.read_text(encoding="utf-8"),
            {"mail_collector_complaints_url": "", "mail_collector_complaints_sweego_host": ""},
        )
        for name in COMPLAINT_NAMES:
            with self.subTest(name=name):
                self.assertNotIn(name + "=", text)

    def test_all_four_lines_are_written_with_the_names_the_collector_reads(self) -> None:
        text = render(
            ENV_TEMPLATE.read_text(encoding="utf-8"),
            {"mail_collector_complaints_url": URL, "mail_collector_complaints_sweego_host": SWEEGO},
        )
        lines = {
            line.split("=", 1)[0]: line.split("=", 1)[1]
            for line in text.splitlines()
            if "=" in line and not line.startswith("#")
        }
        self.assertEqual(lines["COLLECTOR_COMPLAINTS_URL"], URL)
        self.assertEqual(lines["COLLECTOR_SWEEGO_SMTP_HOST"], SWEEGO)
        self.assertEqual(lines["COLLECTOR_COMPLAINTS_TOKEN_FILE"], "/dt/complaints-token")
        self.assertEqual(lines["COLLECTOR_SENT_JOURNAL_PATH"], "/state/sent-journal.json")

    def test_the_journal_and_token_live_where_the_container_can_see_them(self) -> None:
        # The journal sits under the state volume and the token in the drain-token folder,
        # which the unit already mounts read-only. The unit is not changed for the complaint path.
        text = render(
            ENV_TEMPLATE.read_text(encoding="utf-8"),
            {"mail_collector_complaints_url": URL, "mail_collector_complaints_sweego_host": SWEEGO},
        )
        self.assertRegex(text, re.compile(r"^COLLECTOR_SENT_JOURNAL_PATH=/state/", re.M))
        self.assertRegex(text, re.compile(r"^COLLECTOR_COMPLAINTS_TOKEN_FILE=/dt/", re.M))


class TokenTests(unittest.TestCase):
    def test_the_role_checks_the_token_file_and_never_writes_it(self) -> None:
        text = repr(tasks())
        self.assertIn("mail_collector_complaints_token_file", text)
        for task in tasks():
            for module in ("ansible.builtin.copy", "ansible.builtin.template", "drain_token"):
                if module in task and "complaints" in repr(task[module]):
                    self.fail("the role writes the complaint token; the owner places it")

    def test_the_token_check_is_skipped_when_the_settings_are_not_given(self) -> None:
        task = named(
            "Require the complaint token file to be the collector's and closed to everyone else"
        )
        self.assertIn("when", task)


class UrlShapeTests(unittest.TestCase):
    def test_the_url_pattern_accepts_a_plain_http_url(self) -> None:
        pattern = re.compile(load_pattern("mail_collector_complaints_url_pattern"))
        self.assertIsNotNone(pattern.match(URL))

    def test_the_url_pattern_refuses_credentials_and_spaces(self) -> None:
        pattern = re.compile(load_pattern("mail_collector_complaints_url_pattern"))
        self.assertIsNone(pattern.match("http://user:pw@10.20.30.40/x"))
        self.assertIsNone(pattern.match("http://10.20.30.40/x y"))


def load_pattern(name: str) -> str:
    """Return a role variable that must be a string, such as a shape pattern.

    Raises:
        TypeError: when the role variable is not a string.
    """
    value = role_vars()[name]
    if not isinstance(value, str):
        raise TypeError(name)
    return value


if __name__ == "__main__":
    unittest.main()
