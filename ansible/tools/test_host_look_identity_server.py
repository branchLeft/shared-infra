#!/usr/bin/env python3
"""Runs the `identity-counts` statements on a real PostgreSQL at the stack's pinned image.

The unit tests stand a fake in for the server, and a fake cannot tell whether a statement is valid
SQL. This starts the database image the stack pins, makes a small table of our own with the name
and the three columns the check reads (the service's event log has more), writes a few rows, and
runs the check's two statements with the same query text the look runs. It needs a local Docker and
the image; without one it fails, because a skipped server test is a check that does not run.
"""

# The programs are docker and the check's own SQL on a throwaway container: nothing is untrusted.

import datetime
import re
import secrets
import shutil
import subprocess
import time
import unittest
import uuid
from pathlib import Path

import host_look as look

TOOLS = Path(__file__).resolve().parent
COMPOSE = TOOLS.parents[1] / "hetzner" / "control-plane" / "stack" / "compose.yml"
IMAGE_PIN = re.compile(r"^\s*image:\s*(\S*postgres\S*@sha256:[0-9a-f]{64})\s*$", re.MULTILINE)
TEST_RUN_LABEL = "branchleft.test-run"
START_TIMEOUT_SECONDS = 90
COMMAND_TIMEOUT_SECONDS = 60
# A name that must never reach the check's output. It sits in a payload, which no statement reads.
PLANTED = "PLANTED-name-0123456789"
PAYLOAD = '{"userName": "' + PLANTED + '"}'
EVENTS_TABLE = (
    "create schema eventstore;\n"
    "create table eventstore.events2 (event_type text not null, creator text not null,"
    " created_at timestamptz not null, payload jsonb);\n"
)
# (event type, creator, days ago). Day 0 is today; each row is at noon UTC on its day.
ROWS: tuple[tuple[str, str, int], ...] = (
    ("org.added", "LOGIN", 3),
    ("org.added", "admin", 40),
    ("org.removed", "admin", 1),
    ("user.human.added", "admin", 40),
    ("user.human.selfregistered", "LOGIN", 1),
    ("user.human.added", "LOGIN", 2),
    ("user.machine.added", "admin", 40),
    ("user.removed", "admin", 1),
    ("user.human.added", "admin", 90),
)


def docker_problem() -> str | None:
    """Why this test cannot use a local container engine, or None when it can."""
    if shutil.which("docker") is None:
        return "there is no docker command"
    try:
        result = subprocess.run(  # noqa: S603 (fixed argument list, local engine)
            ["docker", "info", "--format", "{{.ServerVersion}}"],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "the docker engine did not answer"
    return None if result.returncode == 0 else "the docker engine is not running"


def image_reference() -> str:
    """The database image exactly as the stack pins it, read from compose.yml.

    Raises:
        AssertionError: compose.yml does not hold exactly one PostgreSQL image pin.
    """
    found = IMAGE_PIN.findall(COMPOSE.read_text(encoding="utf-8"))
    if len(found) != 1:
        message = f"expected one PostgreSQL image pin in compose.yml, found {len(found)}"
        raise AssertionError(message)
    return str(found[0])


def _noon(days_ago: int) -> str:
    """The UTC noon of a day, as the check prints a time."""
    today = datetime.datetime.now(datetime.UTC).date()
    return f"{today - datetime.timedelta(days=days_ago):%Y-%m-%d}T12:00:00Z"


def _day(days_ago: int) -> str:
    today = datetime.datetime.now(datetime.UTC).date()
    return f"{today - datetime.timedelta(days=days_ago):%Y-%m-%d}"


def _row_sql(event_type: str, creator: str, days_ago: int) -> str:
    created = (
        "(date_trunc('day', now() at time zone 'UTC')"
        f" - interval '{days_ago} days' + interval '12 hours') at time zone 'UTC'"
    )
    return (
        "insert into eventstore.events2 (event_type, creator, created_at, payload)"  # noqa: S608 (fixed rows)
        f" values ('{event_type}', '{creator}', {created}, '{PAYLOAD}'::jsonb);\n"
    )


class IdentityCountsAgainstARealServerTests(unittest.TestCase):
    """The check's two statements, run on a server and checked there, against rows written here."""

    container: str

    @classmethod
    def setUpClass(cls) -> None:
        problem = docker_problem()
        if problem is not None:
            message = f"this test needs a local Docker and cannot skip: {problem}"
            raise AssertionError(message)
        run_id = uuid.uuid4().hex[:12]
        cls.container = f"hostlook-identity-test-{run_id}"
        admin_password = f"throwaway-{secrets.token_hex(12)}"
        started = subprocess.run(  # noqa: S603 (fixed argument list, local engine)
            [  # noqa: S607
                "docker", "run", "--detach", "--rm", "--name", cls.container,
                "--label", f"{TEST_RUN_LABEL}={run_id}",
                "--env", "POSTGRES_USER=postgres",
                "--env", f"POSTGRES_PASSWORD={admin_password}",
                image_reference(),
            ],
            capture_output=True,
            text=True,
            timeout=START_TIMEOUT_SECONDS,
            check=False,
        )  # fmt: skip
        if started.returncode != 0:
            message = f"the database container did not start: {started.stderr.strip()[:300]}"
            raise AssertionError(message)
        cls.addClassCleanup(cls.remove)
        deadline = time.monotonic() + START_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            # The image restarts its server once after initialising: one answer is not enough.
            if all(cls.answer("postgres", "select 1")[1] == "1" for _ in range(3)):
                break
            time.sleep(1)
        else:
            message = "the database did not become ready in time"
            raise AssertionError(message)
        cls.load("postgres", "create database zitadel;")
        cls.load("zitadel", EVENTS_TABLE)
        rows = "".join(
            _row_sql(event_type, creator, days_ago) for event_type, creator, days_ago in ROWS
        )
        cls.load("zitadel", rows)

    @classmethod
    def remove(cls) -> None:
        subprocess.run(  # noqa: S603 (fixed argument list, local engine)
            ["docker", "rm", "--force", cls.container],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )

    @classmethod
    def load(cls, database: str, sql: str) -> None:
        """Run SQL text on the server as its administrator; a failure stops the test.

        Raises:
            AssertionError: the server refused the text.
        """
        result = subprocess.run(  # noqa: S603 (fixed argument list, local engine)
            [  # noqa: S607
                "docker",
                "exec",
                "-i",
                cls.container,
                "psql",
                "--username=postgres",
                f"--dbname={database}",
                "--no-psqlrc",
                "-X",
                "-q",
                "--set=ON_ERROR_STOP=1",
                "-f",
                "-",
            ],
            input=sql,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
        if result.returncode != 0:
            message = f"loading the test database failed: {result.stderr.strip()[:300]}"
            raise AssertionError(message)

    @classmethod
    def answer(cls, database: str, query: str) -> tuple[int, str]:
        """Run one query in a read-only session, as the look does. Returns (exit code, stdout)."""
        result = subprocess.run(  # noqa: S603 (fixed argument list, local engine)
            [  # noqa: S607
                "docker",
                "exec",
                "--env",
                "PGOPTIONS=-c default_transaction_read_only=on",
                cls.container,
                "psql",
                "--username=postgres",
                f"--dbname={database}",
                "--no-psqlrc",
                "-X",
                "-q",
                "-t",
                "-A",
                "--set=ON_ERROR_STOP=1",
                f"--command={query}",
            ],
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
        return result.returncode, result.stdout.strip()

    def expected_counts(self) -> str:
        """The summary line the rows above must give."""
        return "|".join(
            [
                "2",  # organisations made: the form's and the admin's
                "1",  # organisations removed
                _noon(3),  # the latest organisation made: 3 days ago
                "4",  # people made: three human users added, one self-registered
                "1",  # people and machines removed (user.removed)
                _noon(1),  # the latest person made: the self-registration, 1 day ago
                "1",  # machines made
                "1",  # organisations made by the form
                "2",  # people made by the form
                _noon(1),  # the latest made through a form: 1 day ago
            ]
        )

    def expected_days(self) -> list[str]:
        """The per-day lines for the 60 days, latest first, for days with any made event."""
        return [
            f"{_day(1)} orgs=0 people=1 form=1",
            f"{_day(2)} orgs=0 people=1 form=1",
            f"{_day(3)} orgs=1 people=0 form=1",
            f"{_day(40)} orgs=1 people=1 form=0",
        ]

    def test_the_counts_line_is_what_the_rows_say(self) -> None:
        code, answer = self.answer("zitadel", look.IDENTITY_COUNTS_QUERY)
        self.assertEqual(code, 0)
        self.assertEqual(answer, self.expected_counts())

    def test_the_day_lines_are_what_the_rows_say(self) -> None:
        code, answer = self.answer("zitadel", look.IDENTITY_DAYS_QUERY)
        self.assertEqual(code, 0)
        self.assertEqual(answer.splitlines(), self.expected_days())

    def test_the_check_passes_on_the_real_answers_and_prints_no_payload(self) -> None:
        _, counts = self.answer("zitadel", look.IDENTITY_COUNTS_QUERY)
        _, days = self.answer("zitadel", look.IDENTITY_DAYS_QUERY)
        out = look.Out(look.SCHEMAS["identity-counts"])
        day_rows = look.Raw(0, tuple(days.splitlines()))
        look.fmt_identity_counts(out, (look.Raw(0, (counts,)), day_rows))
        text = out.text()
        self.assertIn("identity_counts_status: read\n", text)
        self.assertNotIn(PLANTED, text)
        self.assertEqual(out.rejected, 0)

    def test_a_write_in_the_read_only_session_is_refused_by_the_server(self) -> None:
        code, _ = self.answer("zitadel", "delete from eventstore.events2")
        self.assertNotEqual(code, 0)
        _, after = self.answer("zitadel", "select count(*) from eventstore.events2")
        self.assertEqual(after, str(len(ROWS)))

    def test_a_missing_table_is_an_error_not_a_zero(self) -> None:
        code, answer = self.answer("postgres", look.IDENTITY_COUNTS_QUERY)
        self.assertNotEqual(code, 0)
        self.assertNotIn("|", answer)


if __name__ == "__main__":
    unittest.main()
