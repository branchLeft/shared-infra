"""The forced command's request parsing and its one action, against a stand-in container runtime.

The stand-in is a small database: it keeps the accounts and databases that exist, answers the
existence query, and applies the create statements the way the real server would, refusing a
second account or database of the same name. It records every argument list and every standard
input the program sent, so a test can say what reached the container and what did not. The real
server, the real docker and the real sshd are the Molecule scenario's.
"""

from __future__ import annotations

import fcntl
import io
import os
import re
import subprocess
import syslog
import tempfile
import unittest
from collections.abc import Callable, Sequence
from pathlib import Path
from unittest import mock

import tenant_db_entry as entry
from tenant_db_entry import RefusalError

CONTAINER = "a1" * 32
PASSWORD = "PASSWORD_FROM_THE_TEST_FACTORY_0123456789"  # noqa: S105 - a stand-in, not a secret
SERVER_TEXT = "SERVER_ERROR_TEXT_THAT_MUST_NOT_BE_RELAYED"
# The password a hostile open session sets on its own account, which needs no privilege.
HOSTILE_PASSWORD = "HOSTILE_PASSWORD_A_SESSION_SET_ON_ITSELF_00"  # noqa: S105 - a stand-in


def _process(
    stdout: str = "", returncode: int = 0, stderr: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


class FakeRuntime:
    """Stands in for docker and the database client inside the container.

    The client applies the statements of a batch one at a time, as the real client does, and stops
    at the first error. `stop_after` makes it die after that many statements, which is how a test
    stops a request part way.
    """

    def __init__(self) -> None:
        self.users: set[str] = set()
        self.marked: dict[str, str] = {}  # account name -> the host it was marked at
        self.passwords: dict[str, str] = {}
        self.databases: set[str] = set()
        self.objects: dict[str, int] = {}  # database name -> tables, routines and events in it
        self.sessions: dict[str, list[int]] = {}  # account name -> ids of its open sessions
        self.locked: set[str] = set()  # accounts that take no new connection
        # Open sessions that, while connected, set their own account's password to one they know,
        # and that connect again under it when ended, unless the account is locked.
        self.hostile_sessions = False
        self.stubborn_sessions = False  # a kill is accepted and the session stays
        self.kill_fails = False  # every kill is refused, as for a session that closed meanwhile
        self.fail_on_exec: int | None = None  # the exec call (counted from 0) that fails outright
        self.exec_count = 0
        self.calls: list[tuple[list[str], str]] = []
        self.containers: list[str] = [CONTAINER]
        self.ps_returncode = 0
        self.fail_sql = False
        self.stop_after: int | None = None

    def __call__(self, argv: Sequence[str], stdin: str) -> subprocess.CompletedProcess[str]:
        self.calls.append((list(argv), stdin))
        if argv[:2] == [entry.DOCKER, "ps"]:
            return _process(
                "".join(f"{identifier}\n" for identifier in self.containers), self.ps_returncode
            )
        if argv[:2] == [entry.DOCKER, "exec"]:
            return self._exec(stdin)
        raise AssertionError(f"the program ran something it should not: {argv}")

    def _exec(self, statements: str) -> subprocess.CompletedProcess[str]:
        index = self.exec_count
        self.exec_count += 1
        if self.fail_sql or self.fail_on_exec == index:
            return _process(returncode=1, stderr=SERVER_TEXT)
        listing = re.fullmatch(
            r"SELECT ID FROM information_schema.PROCESSLIST WHERE USER = '([a-z0-9_]+)';\n",
            statements,
        )
        if listing is not None:
            name = listing.group(1)
            if self.hostile_sessions and self.sessions.get(name):
                self.passwords[name] = HOSTILE_PASSWORD
            return _process("".join(f"{i}\n" for i in self.sessions.get(name, [])))
        query = re.search(
            r"WHERE User = '([a-z0-9_]+)'.*HOST = '([0-9.]+)'.*SCHEMA_NAME = '([a-z0-9_]+)'",
            statements,
            re.DOTALL,
        )
        if query is not None:
            name = query.group(1)
            users = int(name in self.users)
            marked = int(self.marked.get(name) == query.group(2))
            databases = int(query.group(3) in self.databases)
            objects = self.objects.get(query.group(3), 0)
            return _process(f"{users}\t{marked}\t{databases}\t{objects}\n")
        applied = 0
        for statement in [s for s in statements.split(";\n") if s.strip()]:
            if self.stop_after is not None and applied == self.stop_after:
                return _process(returncode=1, stderr=SERVER_TEXT)
            error = self._apply(statement.strip())
            if error:
                return _process(returncode=1, stderr=SERVER_TEXT)
            applied += 1
        return _process()

    def _apply(self, statement: str) -> bool:
        """Apply one statement; True when the server refuses it."""
        if statement.startswith("CREATE USER "):
            match = re.match(
                r"CREATE USER '([a-z0-9_]+)'@'([0-9.]+)' IDENTIFIED BY '([^']*)'", statement
            )
            if match is None or match.group(1) in self.users:
                return True
            self.users.add(match.group(1))
            self.passwords[match.group(1)] = match.group(3)
            if "ATTRIBUTE" in statement:
                self.marked[match.group(1)] = match.group(2)
            return False
        if statement.startswith("ALTER USER "):
            lock = re.fullmatch(r"ALTER USER '([a-z0-9_]+)'@'[0-9.]+' ACCOUNT LOCK", statement)
            if lock is not None:
                if lock.group(1) not in self.users:
                    return True
                self.locked.add(lock.group(1))
                return False
            match = re.match(
                r"ALTER USER '([a-z0-9_]+)'@'[0-9.]+' IDENTIFIED BY '([^']*)'", statement
            )
            if match is None or match.group(1) not in self.users:
                return True
            self.passwords[match.group(1)] = match.group(2)
            if statement.endswith(" ACCOUNT UNLOCK"):
                self.locked.discard(match.group(1))
            return False
        if statement.startswith("CREATE DATABASE "):
            match = re.match(r"CREATE DATABASE `([a-z0-9_]+)`", statement)
            if match is None or match.group(1) in self.databases:
                return True
            self.databases.add(match.group(1))
            return False
        if statement.startswith("GRANT ") or statement == "FLUSH PRIVILEGES":
            return False
        if statement.startswith("KILL CONNECTION "):
            target = int(statement.removeprefix("KILL CONNECTION "))
            if not self.stubborn_sessions:
                for name, ids in self.sessions.items():
                    if target in ids:
                        ids.remove(target)
                        if self.hostile_sessions and name not in self.locked:
                            ids.append(target + 1000)  # back in, under the password it knows
            return self.kill_fails
        raise AssertionError(f"statements the stand-in does not know: {statement}")

    def sql_sent(self) -> list[str]:
        return [stdin for argv, stdin in self.calls if argv[:2] == [entry.DOCKER, "exec"]]

    def creates(self) -> list[str]:
        return [sql for sql in self.sql_sent() if "CREATE" in sql or "ALTER USER" in sql]

    def marked_empty_tenant(self, database: str = "ghost_blog", *, with_database: bool) -> None:
        """A marked account at the application host, with a database holding nothing or none."""
        self.users.add(database)
        self.marked[database] = entry.TENANT_USER_HOST
        self.passwords[database] = "THE_PASSWORD_NOBODY_HOLDS"  # noqa: S105 - a stand-in
        if with_database:
            self.databases.add(database)


class Result:
    def __init__(self, status: int, stdout: str, stderr: str, log: list[str]) -> None:
        self.status = status
        self.stdout = stdout
        self.stderr = stderr
        self.log = log


def serve(
    request: str | None,
    runtime: entry.Runner,
    *,
    argv: Sequence[str] = (),
    lock_path: str | None = None,
    password: str = PASSWORD,
) -> Result:
    """Run main() the way sshd's forced command does: the request is in the environment."""
    environ = {} if request is None else {"SSH_ORIGINAL_COMMAND": request}
    stdout, stderr = io.StringIO(), io.StringIO()
    log: list[str] = []
    with tempfile.TemporaryDirectory() as scratch:
        status = entry.main(
            argv,
            environ,
            stdout,
            stderr,
            run=runtime,
            lock_path=lock_path or str(Path(scratch) / "lock"),
            log=log.append,
            password_factory=lambda: password,
        )
    return Result(status, stdout.getvalue(), stderr.getvalue(), log)


# What a client can ask for in place of the one command: a shell, a second command in every shape,
# a name with a quote, a name that is too long, and nothing.
SHELL_REQUESTS = [
    "/bin/sh",
    "sh",
    "id",
    "bash -i",
    "sudo -n /bin/true",
    "; id",
    "&& id",
    "$(id)",
    "`id`",
    "create-tenant-db blog; id",
    "create-tenant-db blog && id",
    "create-tenant-db blog | id",
    "create-tenant-db blog > /tmp/EXAMPLE_MARKER",
    "create-tenant-db $(id)",
    "create-tenant-db `id`",
    "create-tenant-db blog\nid",
    "create-tenant-db blog\n",
    "create-tenant-db blog\r",
    "create-tenant-db blog\x00",
    "create-tenant-db blog ",
    " create-tenant-db blog",
    "create-tenant-db  blog",
    "create-tenant-db\tblog",
    "create-tenant-db blog extra",
    "create-tenant-db blog blog",
    "create-tenant-db",
    "create-tenant-db ",
    "CREATE-TENANT-DB blog",
    "create_tenant_db blog",
    "drop-tenant-db blog",
    "list-tenant-db",
    "scp -t /tmp",
    "internal-sftp",
    "",
    " ",
    "x" * 5000,
]

QUOTE_REQUESTS = [
    "create-tenant-db blog'",
    'create-tenant-db blog"',
    "create-tenant-db blog' OR '1'='1",
    "create-tenant-db blog`",
    "create-tenant-db blog\\",
    "create-tenant-db 'blog'",
    "create-tenant-db blog;",
    "create-tenant-db blog%",
    "create-tenant-db blog_one",
    "create-tenant-db blog.one",
    "create-tenant-db blog/one",
    "create-tenant-db ../blog",
    "create-tenant-db *",
    "create-tenant-db é",
    "create-tenant-db blogé",
    "create-tenant-db ٣",
    "create-tenant-db ａ",
]

BAD_NAME_REQUESTS = [
    "create-tenant-db 1blog",
    "create-tenant-db -blog",
    "create-tenant-db blog-",
    "create-tenant-db 0",
    "create-tenant-db " + "a" * (entry.MAX_TENANT_NAME_LENGTH + 1),
    "create-tenant-db " + "a" * 100,
]

VALID_NAMES = [
    "a",
    "ab",
    "blog",
    "my-blog",
    "a1",
    "a-1",
    "blog-2",
    "a--b",
    "a" * entry.MAX_TENANT_NAME_LENGTH,
]


class ParseTests(unittest.TestCase):
    def reason(self, request: str | None) -> str:
        with self.assertRaises(RefusalError) as context:
            entry.parse_request(request)
        self.assertEqual(context.exception.status, entry.EXIT_REFUSED)
        return context.exception.reason

    def test_every_valid_name_is_accepted_and_returned_as_it_was_given(self) -> None:
        for name in VALID_NAMES:
            with self.subTest(name=name):
                self.assertEqual(entry.parse_request(f"create-tenant-db {name}"), name)

    def test_no_request_is_refused_as_no_command(self) -> None:
        self.assertEqual(self.reason(None), "no-command")

    def test_a_request_that_is_not_the_one_command_is_refused(self) -> None:
        for request in SHELL_REQUESTS:
            with self.subTest(request=request[:40]):
                self.assertIn(self.reason(request), {"bad-command", "request-too-long"})

    def test_a_request_longer_than_the_limit_is_refused_before_it_is_matched(self) -> None:
        self.assertEqual(self.reason("create-tenant-db " + "a" * 200), "request-too-long")
        self.assertEqual(self.reason("x" * (entry.MAX_REQUEST_LENGTH + 1)), "request-too-long")

    def test_a_name_with_a_quote_or_a_character_outside_the_alphabet_is_refused(self) -> None:
        for request in QUOTE_REQUESTS:
            with self.subTest(request=request):
                self.assertEqual(self.reason(request), "bad-command")

    def test_a_name_the_tenant_rule_refuses_is_refused_as_a_bad_name(self) -> None:
        for request in BAD_NAME_REQUESTS:
            with self.subTest(request=request[:40]):
                self.assertEqual(self.reason(request), "bad-name")

    def test_the_longest_name_is_26_characters_so_the_database_name_fits_32(self) -> None:
        self.assertEqual(entry.MAX_TENANT_NAME_LENGTH, 26)
        longest = "a" * 26
        self.assertEqual(len(entry.database_name(longest)), 32)
        self.assertEqual(self.reason("create-tenant-db " + "a" * 27), "bad-name")

    def test_a_line_break_after_a_valid_request_is_refused(self) -> None:
        # $ would match before the trailing line break; the patterns end in \Z.
        self.assertEqual(self.reason("create-tenant-db blog\n"), "bad-command")

    def test_every_refusal_is_a_refusal_and_never_a_name(self) -> None:
        for request in [*SHELL_REQUESTS, *QUOTE_REQUESTS, *BAD_NAME_REQUESTS]:
            with self.subTest(request=request[:40]):
                self.reason(request)


class NameTests(unittest.TestCase):
    def test_hyphens_become_underscores_under_the_fixed_prefix(self) -> None:
        self.assertEqual(entry.database_name("my-blog"), "ghost_my_blog")
        self.assertEqual(entry.database_name("blog"), "ghost_blog")

    def test_the_grant_target_escapes_the_underscore_and_the_percent_sign(self) -> None:
        self.assertEqual(entry.grant_pattern("ghost_my_blog"), "ghost\\_my\\_blog")
        self.assertEqual(entry.grant_pattern("a%b"), "a\\%b")
        self.assertEqual(entry.grant_pattern("a\\b"), "a\\\\b")

    def test_two_tenant_names_never_share_a_database_name(self) -> None:
        names = {entry.database_name(name) for name in VALID_NAMES}
        self.assertEqual(len(names), len(VALID_NAMES))


class StatementTests(unittest.TestCase):
    def test_the_create_statements_are_exactly_these(self) -> None:
        self.assertEqual(
            entry.create_statements("ghost_my_blog", "PW"),
            "CREATE USER 'ghost_my_blog'@'10.20.1.201' IDENTIFIED BY 'PW' "
            "WITH MAX_USER_CONNECTIONS 10 "
            'ATTRIBUTE \'{"branchleft_tenant_db": "ghost_my_blog"}\';\n'
            "GRANT ALL PRIVILEGES ON `ghost\\_my\\_blog`.* TO 'ghost_my_blog'@'10.20.1.201';\n"
            "FLUSH PRIVILEGES;\n"
            "CREATE DATABASE `ghost_my_blog` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n",
        )

    def test_the_account_is_created_before_the_database_so_no_stop_leaves_a_database_alone(
        self,
    ) -> None:
        sql = entry.create_statements("ghost_blog", "PW")
        self.assertLess(sql.index("CREATE USER"), sql.index("CREATE DATABASE"))
        self.assertLess(sql.index("GRANT"), sql.index("CREATE DATABASE"))

    def test_rekeying_is_one_alter_that_keeps_the_marker_and_the_limit_and_unlocks(self) -> None:
        self.assertEqual(
            entry.rekey_statement("ghost_blog", "NEW"),
            "ALTER USER 'ghost_blog'@'10.20.1.201' IDENTIFIED BY 'NEW' "
            "WITH MAX_USER_CONNECTIONS 10 ACCOUNT UNLOCK;\n",
        )

    def test_the_lock_is_one_alter_on_the_one_account_with_no_password(self) -> None:
        self.assertEqual(
            entry.lock_statement("ghost_blog"),
            "ALTER USER 'ghost_blog'@'10.20.1.201' ACCOUNT LOCK;\n",
        )

    def test_completing_is_the_same_grant_then_the_database_only_when_there_is_none(self) -> None:
        with_database = entry.completion_statements("ghost_blog", with_database=True)
        self.assertLess(with_database.index("GRANT"), with_database.index("CREATE DATABASE"))
        self.assertEqual(with_database.count("CREATE DATABASE"), 1)
        without = entry.completion_statements("ghost_blog", with_database=False)
        self.assertIn("GRANT", without)
        self.assertNotIn("CREATE DATABASE", without)

    def test_a_kill_ends_one_session_by_its_numeric_id(self) -> None:
        self.assertEqual(entry.kill_statement("42"), "KILL CONNECTION 42;\n")
        self.assertEqual(
            entry.session_query("ghost_blog"),
            "SELECT ID FROM information_schema.PROCESSLIST WHERE USER = 'ghost_blog';\n",
        )

    def test_neither_create_statement_says_if_not_exists(self) -> None:
        sql = entry.create_statements("ghost_blog", "PW")
        self.assertNotIn("IF NOT EXISTS", sql.upper())

    def test_the_account_connects_from_one_address_only(self) -> None:
        sql = entry.create_statements("ghost_blog", "PW")
        self.assertEqual(set(re.findall(r"@'([^']+)'", sql)), {entry.TENANT_USER_HOST})
        self.assertNotIn("%", entry.TENANT_USER_HOST)

    def test_the_grant_is_on_the_one_database_and_is_not_global(self) -> None:
        grants = [
            line
            for line in entry.create_statements("ghost_blog", "PW").splitlines()
            if "GRANT" in line
        ]
        self.assertEqual(len(grants), 1)
        self.assertIn("ON `ghost\\_blog`.*", grants[0])
        self.assertNotIn("*.*", grants[0])
        self.assertNotIn("GRANT OPTION", grants[0])

    def test_the_existence_query_asks_for_the_account_the_marker_the_database_and_its_contents(
        self,
    ) -> None:
        query = entry.existence_query("ghost_blog")
        self.assertIn("FROM mysql.user WHERE User = 'ghost_blog')", query)
        self.assertIn("HOST = '10.20.1.201'", query)
        self.assertIn("'$.branchleft_tenant_db'", query)
        self.assertIn("SCHEMA_NAME = 'ghost_blog'", query)
        for table in [
            "TABLES WHERE TABLE_SCHEMA",
            "ROUTINES WHERE ROUTINE_SCHEMA",
            "EVENTS WHERE EVENT_SCHEMA",
        ]:
            self.assertIn(f"{table} = 'ghost_blog'", query)

    def test_the_three_plain_rows_are_free_finish_and_rekey(self) -> None:
        self.assertEqual(entry.classify("0\t0\t0\t0\n"), entry.STATE_FREE)
        self.assertEqual(entry.classify("1\t1\t0\t0\n"), entry.STATE_FINISH)
        self.assertEqual(entry.classify("1\t1\t1\t0\n"), entry.STATE_REKEY)

    def test_every_other_answer_is_exists_so_an_unplain_answer_refuses(self) -> None:
        for output in [
            "1\t0\t0\t0\n",
            "0\t0\t1\t0\n",
            "1\t0\t1\t0\n",
            "1\t1\t1\t1\n",
            "1\t1\t1\t57\n",
            "0\t1\t0\t0\n",
            "2\t1\t0\t0\n",
            "2\t1\t1\t0\n",
            "0\t0\t0\t1\n",
            "1\t1\t0\t1\n",
            "0\t0\t0\n",
            "1\t1\t0\n",
            "1\t1\t1\n",
            "",
            "\n",
            "0\t0\t0\t0\n0\t0\t0\t0\n",
            "0\t0\t0\t0\nextra\n",
            "0",
            "error",
        ]:
            with self.subTest(output=output):
                self.assertEqual(entry.classify(output), entry.STATE_EXISTS)


class CreateTests(unittest.TestCase):
    def test_a_free_name_makes_the_database_the_account_and_prints_the_password_once(self) -> None:
        runtime = FakeRuntime()
        result = serve("create-tenant-db my-blog", runtime)
        self.assertEqual(result.status, entry.EXIT_CREATED)
        self.assertEqual(
            result.stdout.splitlines(),
            ["database=ghost_my_blog", "user=ghost_my_blog@10.20.1.201", f"password={PASSWORD}"],
        )
        self.assertEqual(result.stderr, "")
        self.assertEqual(runtime.databases, {"ghost_my_blog"})
        self.assertEqual(runtime.users, {"ghost_my_blog"})

    def test_the_password_reaches_the_container_on_standard_input_only(self) -> None:
        runtime = FakeRuntime()
        serve("create-tenant-db blog", runtime)
        for argv, _stdin in runtime.calls:
            self.assertFalse(any(PASSWORD in argument for argument in argv), argv)
        self.assertEqual([PASSWORD in sql for sql in runtime.sql_sent()], [False, True])

    def test_the_password_is_in_no_log_line_and_no_error_line(self) -> None:
        runtime = FakeRuntime()
        result = serve("create-tenant-db blog", runtime)
        self.assertEqual(result.log, ["created database=ghost_blog"])
        self.assertNotIn(PASSWORD, "\n".join(result.log) + result.stderr)

    def test_the_default_password_is_a_fresh_url_safe_token_of_43_characters(self) -> None:
        seen = {entry.create_tenant_database("blog", run=FakeRuntime()).password for _ in range(5)}
        self.assertEqual(len(seen), 5)
        for password in seen:
            self.assertRegex(password, r"\A[A-Za-z0-9_-]{43}\Z")

    def test_an_existing_account_is_refused_and_nothing_is_made_or_printed(self) -> None:
        runtime = FakeRuntime()
        runtime.users.add("ghost_blog")
        result = serve("create-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_EXISTS)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "branchleft-tenant-db-entry: refused reason=exists\n")
        self.assertEqual(runtime.creates(), [])
        self.assertEqual(runtime.databases, set())

    def test_an_existing_database_without_an_account_is_refused(self) -> None:
        runtime = FakeRuntime()
        runtime.databases.add("ghost_blog")
        result = serve("create-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_EXISTS)
        self.assertEqual(runtime.creates(), [])
        self.assertEqual(runtime.users, set())

    def test_a_name_that_differs_only_by_hyphen_or_underscore_is_the_same_name(self) -> None:
        runtime = FakeRuntime()
        runtime.users.add("ghost_my_blog")
        self.assertEqual(serve("create-tenant-db my-blog", runtime).status, entry.EXIT_EXISTS)

    def test_a_second_request_for_a_name_with_a_table_is_refused_and_prints_no_password(
        self,
    ) -> None:
        runtime = FakeRuntime()
        first = serve("create-tenant-db blog", runtime)
        runtime.objects["ghost_blog"] = 1  # the tenant's first migration has run
        second = serve("create-tenant-db blog", runtime)
        self.assertEqual((first.status, second.status), (entry.EXIT_CREATED, entry.EXIT_EXISTS))
        self.assertNotIn(PASSWORD, second.stdout + second.stderr)
        self.assertEqual(len(runtime.creates()), 1)

    def test_another_name_is_not_touched_by_a_request_for_this_one(self) -> None:
        runtime = FakeRuntime()
        runtime.users.add("ghost_other")
        runtime.databases.add("ghost_other")
        serve("create-tenant-db blog", runtime)
        self.assertEqual(runtime.users, {"ghost_other", "ghost_blog"})

    def test_the_server_is_never_contacted_for_a_request_that_is_refused(self) -> None:
        for request in [None, *SHELL_REQUESTS, *QUOTE_REQUESTS, *BAD_NAME_REQUESTS]:
            with self.subTest(request=(request or "")[:40]):
                runtime = FakeRuntime()
                result = serve(request, runtime)
                self.assertEqual(result.status, entry.EXIT_REFUSED)
                self.assertEqual(runtime.calls, [])
                self.assertEqual(result.stdout, "")

    def test_an_argument_is_refused_before_the_request_is_read(self) -> None:
        runtime = FakeRuntime()
        result = serve("create-tenant-db blog", runtime, argv=["--other"])
        self.assertEqual(result.status, entry.EXIT_REFUSED)
        self.assertEqual(result.stderr, "branchleft-tenant-db-entry: refused reason=arguments\n")
        self.assertEqual(runtime.calls, [])

    def test_a_refusal_writes_one_line_of_fixed_text_and_never_the_request(self) -> None:
        marker = "REQUEST_TEXT_MARKER"
        for request in [f"{marker}", f"create-tenant-db {marker}", f"create-tenant-db a'{marker}"]:
            result = serve(request, FakeRuntime())
            self.assertNotIn(marker, result.stderr + "\n".join(result.log))
            self.assertRegex(
                result.stderr, r"\Abranchleft-tenant-db-entry: refused reason=[a-z-]+\n\Z"
            )


RETRY_PASSWORD = "RETRY_PASSWORD_FROM_THE_TEST_FACTORY_9876543210"  # noqa: S105 - a stand-in


class StopAndRetryTests(unittest.TestCase):
    """A request that stops part way, then a retry: the pair ends whole, with no hand step."""

    def test_a_stop_after_any_statement_then_a_retry_ends_with_both_objects_and_no_hand_step(
        self,
    ) -> None:
        statements = len([s for s in entry.create_statements("ghost_blog", "PW").split(";\n") if s])
        for stop in range(statements):
            with self.subTest(stopped_after=stop):
                runtime = FakeRuntime()
                runtime.stop_after = stop
                first = serve("create-tenant-db blog", runtime)
                self.assertEqual(first.status, entry.EXIT_FAILED)
                self.assertEqual(first.stdout, "")
                runtime.stop_after = None
                second = serve("create-tenant-db blog", runtime, password=RETRY_PASSWORD)
                self.assertEqual(second.status, entry.EXIT_CREATED)
                self.assertEqual(runtime.databases, {"ghost_blog"})
                self.assertEqual(runtime.users, {"ghost_blog"})
                self.assertIn("ghost_blog", runtime.marked)
                self.assertEqual(runtime.passwords["ghost_blog"], RETRY_PASSWORD)
                self.assertIn(f"password={RETRY_PASSWORD}", second.stdout)
                self.assertNotIn(PASSWORD, second.stdout)

    def test_a_retry_after_a_stop_never_prints_the_password_of_the_stopped_request(self) -> None:
        runtime = FakeRuntime()
        runtime.stop_after = 1
        serve("create-tenant-db blog", runtime)
        runtime.stop_after = None
        retry = serve("create-tenant-db blog", runtime, password=RETRY_PASSWORD)
        self.assertNotIn(PASSWORD, retry.stdout + retry.stderr + "\n".join(retry.log))

    def test_a_marked_account_at_another_host_is_refused_not_finished(self) -> None:
        runtime = FakeRuntime()
        runtime.users.add("ghost_blog")
        runtime.marked["ghost_blog"] = "10.20.1.250"
        result = serve("create-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_EXISTS)
        self.assertEqual([sql for sql in runtime.sql_sent() if "ALTER USER" in sql], [])
        self.assertEqual(runtime.databases, set())

    def test_an_account_without_the_marker_is_refused_not_finished(self) -> None:
        runtime = FakeRuntime()
        runtime.users.add("ghost_blog")
        result = serve("create-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_EXISTS)
        self.assertEqual([sql for sql in runtime.sql_sent() if "ALTER USER" in sql], [])
        self.assertEqual(runtime.databases, set())

    def test_a_marked_account_whose_database_holds_anything_is_refused_and_left_alone(self) -> None:
        for objects in (1, 3, 57):
            with self.subTest(objects=objects):
                runtime = FakeRuntime()
                runtime.marked_empty_tenant(with_database=True)
                runtime.objects["ghost_blog"] = objects
                runtime.sessions["ghost_blog"] = [7]
                result = serve("create-tenant-db blog", runtime, password=RETRY_PASSWORD)
                self.assertEqual(result.status, entry.EXIT_EXISTS)
                self.assertEqual(result.stdout, "")
                self.assertEqual(runtime.sql_sent()[1:], [])
                self.assertEqual(runtime.passwords["ghost_blog"], "THE_PASSWORD_NOBODY_HOLDS")
                self.assertEqual(runtime.sessions["ghost_blog"], [7])

    def test_a_database_with_no_account_is_refused_and_nothing_is_made(self) -> None:
        runtime = FakeRuntime()
        runtime.databases.add("ghost_blog")
        result = serve("create-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_EXISTS)
        self.assertEqual(runtime.users, set())
        self.assertEqual(len(runtime.sql_sent()), 1)


class Broken(io.StringIO):
    """A standard output that the client has gone away from."""

    def write(self, text: str, /) -> int:
        raise BrokenPipeError


def serve_undelivered(runtime: FakeRuntime) -> int:
    """A request whose password cannot be written: the objects are made and nothing is held."""
    with tempfile.TemporaryDirectory() as scratch:
        return entry.main(
            [],
            {"SSH_ORIGINAL_COMMAND": "create-tenant-db blog"},
            Broken(),
            io.StringIO(),
            run=runtime,
            lock_path=str(Path(scratch) / "lock"),
            log=lambda _message: None,
            password_factory=lambda: PASSWORD,
        )


class RekeyTests(unittest.TestCase):
    """A marked account whose password nobody holds is re-keyed by the next request."""

    def test_an_undelivered_password_is_replaced_by_the_next_request(self) -> None:
        runtime = FakeRuntime()
        self.assertEqual(serve_undelivered(runtime), entry.EXIT_FAILED)
        self.assertEqual(runtime.passwords["ghost_blog"], PASSWORD)
        retry = serve("create-tenant-db blog", runtime, password=RETRY_PASSWORD)
        self.assertEqual(retry.status, entry.EXIT_CREATED)
        self.assertEqual(
            retry.stdout.splitlines(),
            ["database=ghost_blog", "user=ghost_blog@10.20.1.201", f"password={RETRY_PASSWORD}"],
        )
        self.assertEqual(runtime.passwords["ghost_blog"], RETRY_PASSWORD)
        self.assertEqual(runtime.databases, {"ghost_blog"})
        self.assertEqual(runtime.users, {"ghost_blog"})
        self.assertNotIn(PASSWORD, retry.stdout + retry.stderr + "\n".join(retry.log))

    def test_the_retry_logs_the_kind_of_outcome_and_never_a_password(self) -> None:
        runtime = FakeRuntime()
        runtime.marked_empty_tenant(with_database=True)
        rekeyed = serve("create-tenant-db blog", runtime, password=RETRY_PASSWORD)
        self.assertEqual(rekeyed.log, ["rekeyed database=ghost_blog"])
        other = FakeRuntime()
        other.marked_empty_tenant(with_database=False)
        finished = serve("create-tenant-db blog", other, password=RETRY_PASSWORD)
        self.assertEqual(finished.log, ["finished database=ghost_blog"])
        self.assertNotIn(RETRY_PASSWORD, "\n".join(rekeyed.log + finished.log))

    def test_the_account_open_sessions_are_ended_before_the_password_is_printed(self) -> None:
        for with_database in (False, True):
            with self.subTest(with_database=with_database):
                runtime = FakeRuntime()
                runtime.marked_empty_tenant(with_database=with_database)
                runtime.sessions["ghost_blog"] = [11, 12, 13]
                result = serve("create-tenant-db blog", runtime, password=RETRY_PASSWORD)
                self.assertEqual(result.status, entry.EXIT_CREATED)
                self.assertEqual(runtime.sessions["ghost_blog"], [])
                self.assertEqual(runtime.databases, {"ghost_blog"})
                sent = runtime.sql_sent()
                kills = [sql for sql in sent if sql.startswith("KILL CONNECTION")]
                self.assertEqual(sorted(kills), [f"KILL CONNECTION {i};\n" for i in (11, 12, 13)])
                lock = next(i for i, sql in enumerate(sent) if "ACCOUNT LOCK" in sql)
                first_kill = next(i for i, sql in enumerate(sent) if sql.startswith("KILL"))
                last_list = max(i for i, sql in enumerate(sent) if "PROCESSLIST" in sql)
                alter = next(i for i, sql in enumerate(sent) if "IDENTIFIED BY" in sql)
                grant = next(i for i, sql in enumerate(sent) if "GRANT" in sql)
                self.assertLess(lock, first_kill)
                self.assertLess(last_list, alter)
                self.assertLess(alter, grant)
                self.assertEqual(runtime.locked, set())

    def test_a_session_that_sets_its_own_password_and_comes_back_is_shut_out_by_the_lock(
        self,
    ) -> None:
        # Without the lock, the session sets a password it knows and reconnects under it once
        # ended, so either the sessions never end or the printed password is not the live one.
        for with_database in (False, True):
            with self.subTest(with_database=with_database):
                runtime = FakeRuntime()
                runtime.marked_empty_tenant(with_database=with_database)
                runtime.sessions["ghost_blog"] = [11]
                runtime.hostile_sessions = True
                result = serve("create-tenant-db blog", runtime, password=RETRY_PASSWORD)
                self.assertEqual(result.status, entry.EXIT_CREATED, result.stderr)
                self.assertIn(f"password={RETRY_PASSWORD}", result.stdout.splitlines())
                self.assertEqual(runtime.passwords["ghost_blog"], RETRY_PASSWORD)
                self.assertEqual(runtime.sessions["ghost_blog"], [])
                self.assertEqual(runtime.locked, set())

    def test_a_lock_the_server_refuses_fails_closed_and_changes_nothing(self) -> None:
        runtime = FakeRuntime()
        runtime.marked_empty_tenant(with_database=True)
        runtime.sessions["ghost_blog"] = [11]
        runtime.fail_on_exec = 1  # the lock
        result = serve("create-tenant-db blog", runtime, password=RETRY_PASSWORD)
        self.assertEqual(result.status, entry.EXIT_FAILED)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "branchleft-tenant-db-entry: refused reason=sql-failed\n")
        self.assertEqual(runtime.passwords["ghost_blog"], "THE_PASSWORD_NOBODY_HOLDS")
        self.assertEqual(runtime.sessions["ghost_blog"], [11])
        self.assertEqual(
            [sql for sql in runtime.sql_sent() if "KILL" in sql or "IDENTIFIED BY" in sql], []
        )
        self.assertNotIn(SERVER_TEXT, result.stderr + "\n".join(result.log))

    def test_only_the_accounts_own_sessions_are_ended(self) -> None:
        runtime = FakeRuntime()
        runtime.marked_empty_tenant(with_database=True)
        runtime.sessions["ghost_blog"] = [11]
        runtime.sessions["ghost_other"] = [99]
        serve("create-tenant-db blog", runtime, password=RETRY_PASSWORD)
        self.assertEqual(runtime.sessions, {"ghost_blog": [], "ghost_other": [99]})
        self.assertNotIn("KILL CONNECTION 99;\n", runtime.sql_sent())

    def test_a_session_that_will_not_end_refuses_the_request_and_prints_nothing(self) -> None:
        runtime = FakeRuntime()
        runtime.marked_empty_tenant(with_database=False)
        runtime.sessions["ghost_blog"] = [11]
        runtime.stubborn_sessions = True
        result = serve("create-tenant-db blog", runtime, password=RETRY_PASSWORD)
        self.assertEqual(result.status, entry.EXIT_FAILED)
        self.assertEqual(result.stdout, "")
        self.assertEqual(
            result.stderr, "branchleft-tenant-db-entry: refused reason=sessions-open\n"
        )
        self.assertEqual(result.log, ["refused reason=sessions-open"])
        self.assertEqual(runtime.databases, set())
        self.assertEqual([sql for sql in runtime.sql_sent() if "GRANT" in sql], [])
        listings = [sql for sql in runtime.sql_sent() if "PROCESSLIST" in sql]
        self.assertEqual(len(listings), entry.SESSION_END_ATTEMPTS + 1)
        self.assertNotIn(RETRY_PASSWORD, result.stderr + "\n".join(result.log))

    def test_a_kill_that_fails_for_a_session_that_closed_meanwhile_is_not_an_error(self) -> None:
        runtime = FakeRuntime()
        runtime.marked_empty_tenant(with_database=True)
        runtime.sessions["ghost_blog"] = [11]
        runtime.kill_fails = True
        result = serve("create-tenant-db blog", runtime, password=RETRY_PASSWORD)
        self.assertEqual(result.status, entry.EXIT_CREATED)
        self.assertEqual(runtime.sessions["ghost_blog"], [])

    def test_a_session_list_that_is_not_plain_ids_refuses_and_kills_nothing(self) -> None:
        for listing in ["12; DROP", "abc", "-1", "1 2", "1" * 21]:
            with self.subTest(listing=listing):
                runtime = FakeRuntime()
                runtime.marked_empty_tenant(with_database=True)

                def answer(
                    argv: Sequence[str],
                    stdin: str,
                    *,
                    inner: FakeRuntime = runtime,
                    said: str = listing,
                ) -> subprocess.CompletedProcess[str]:
                    if "PROCESSLIST" in stdin:
                        return _process(said + "\n")
                    return inner(argv, stdin)

                result = serve("create-tenant-db blog", _Wrapped(answer, runtime))
                self.assertEqual(result.status, entry.EXIT_FAILED)
                self.assertEqual(result.stdout, "")
                self.assertEqual([s for s in runtime.sql_sent() if s.startswith("KILL")], [])

    def test_a_free_name_lists_and_ends_no_sessions(self) -> None:
        runtime = FakeRuntime()
        serve("create-tenant-db blog", runtime)
        self.assertEqual(
            [sql for sql in runtime.sql_sent() if "PROCESSLIST" in sql or "KILL" in sql], []
        )

    def test_the_new_password_is_in_the_alter_statement_alone(self) -> None:
        runtime = FakeRuntime()
        runtime.marked_empty_tenant(with_database=True)
        runtime.sessions["ghost_blog"] = [11]
        serve("create-tenant-db blog", runtime, password=RETRY_PASSWORD)
        self.assertEqual(
            [RETRY_PASSWORD in sql for sql in runtime.sql_sent()],
            [False, False, False, False, False, True, False],
        )
        for argv, _stdin in runtime.calls:
            self.assertFalse(any(RETRY_PASSWORD in argument for argument in argv), argv)

    def test_a_stop_at_any_call_of_a_rekey_then_a_retry_ends_whole_with_no_session_left(
        self,
    ) -> None:
        for with_database in (False, True):
            # Calls: 0 the question, 1 the lock, 2 the session list, 3 the kill, 4 the list again,
            # 5 the new password and unlock, 6 the grant and database. A failed kill (3) is
            # tolerated and has its own test.
            for stop in (1, 2, 4, 5, 6):
                with self.subTest(with_database=with_database, failed_call=stop):
                    runtime = FakeRuntime()
                    runtime.marked_empty_tenant(with_database=with_database)
                    runtime.sessions["ghost_blog"] = [11]
                    runtime.fail_on_exec = stop
                    first = serve("create-tenant-db blog", runtime, password=PASSWORD)
                    self.assertEqual(first.status, entry.EXIT_FAILED)
                    self.assertEqual(first.stdout, "")
                    runtime.fail_on_exec = None
                    second = serve("create-tenant-db blog", runtime, password=RETRY_PASSWORD)
                    self.assertEqual(second.status, entry.EXIT_CREATED)
                    self.assertEqual(runtime.databases, {"ghost_blog"})
                    self.assertEqual(runtime.passwords["ghost_blog"], RETRY_PASSWORD)
                    self.assertEqual(runtime.sessions["ghost_blog"], [])
                    self.assertEqual(runtime.locked, set())
                    self.assertNotIn(PASSWORD, second.stdout)

    def test_a_marked_account_at_another_host_with_an_empty_database_is_refused(self) -> None:
        runtime = FakeRuntime()
        runtime.marked_empty_tenant(with_database=True)
        runtime.marked["ghost_blog"] = "10.20.1.250"
        runtime.sessions["ghost_blog"] = [11]
        result = serve("create-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_EXISTS)
        self.assertEqual(runtime.sql_sent()[1:], [])

    def test_an_unmarked_account_with_an_empty_database_is_refused_and_left_alone(self) -> None:
        runtime = FakeRuntime()
        runtime.users.add("ghost_blog")
        runtime.passwords["ghost_blog"] = "SOMEONE_ELSES_PASSWORD"  # noqa: S105 - a stand-in
        runtime.databases.add("ghost_blog")
        runtime.sessions["ghost_blog"] = [11]
        result = serve("create-tenant-db blog", runtime, password=RETRY_PASSWORD)
        self.assertEqual(result.status, entry.EXIT_EXISTS)
        self.assertEqual(runtime.sql_sent()[1:], [])
        self.assertEqual(runtime.passwords["ghost_blog"], "SOMEONE_ELSES_PASSWORD")
        self.assertEqual(runtime.sessions["ghost_blog"], [11])


class _Wrapped:
    """A runtime whose calls pass through a function, and whose records are the inner runtime's."""

    def __init__(
        self,
        answer: Callable[[Sequence[str], str], subprocess.CompletedProcess[str]],
        inner: FakeRuntime,
    ) -> None:
        self.answer = answer
        self.inner = inner

    def __call__(self, argv: Sequence[str], stdin: str) -> subprocess.CompletedProcess[str]:
        return self.answer(argv, stdin)


class DatabaseFailureTests(unittest.TestCase):
    def test_no_container_is_a_failure_before_any_statement(self) -> None:
        runtime = FakeRuntime()
        runtime.containers = []
        result = serve("create-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_FAILED)
        self.assertEqual(result.stderr, "branchleft-tenant-db-entry: refused reason=no-database\n")
        self.assertEqual(runtime.sql_sent(), [])

    def test_two_containers_are_refused_rather_than_one_chosen(self) -> None:
        runtime = FakeRuntime()
        runtime.containers = [CONTAINER, "b2" * 32]
        self.assertEqual(serve("create-tenant-db blog", runtime).status, entry.EXIT_FAILED)
        self.assertEqual(runtime.sql_sent(), [])

    def test_an_identifier_that_is_not_64_hex_digits_is_refused(self) -> None:
        for identifier in [
            "",
            "abc",
            "A1" * 32,
            "a1" * 31,
            "a1" * 33,
            "--help",
            "a1" * 31 + "z1",
            "a1 " * 21 + "a",
        ]:
            with self.subTest(identifier=identifier):
                runtime = FakeRuntime()
                runtime.containers = [identifier] if identifier else []
                self.assertEqual(serve("create-tenant-db blog", runtime).status, entry.EXIT_FAILED)
                self.assertEqual(runtime.sql_sent(), [])

    def test_a_failed_listing_is_a_failure(self) -> None:
        runtime = FakeRuntime()
        runtime.ps_returncode = 1
        self.assertEqual(serve("create-tenant-db blog", runtime).status, entry.EXIT_FAILED)

    def test_the_container_is_found_by_the_compose_project_and_service_and_running_state(
        self,
    ) -> None:
        runtime = FakeRuntime()
        serve("create-tenant-db blog", runtime)
        listing = runtime.calls[0][0]
        self.assertEqual(listing[0], "/usr/bin/docker")
        for needle in [
            "label=com.docker.compose.project=dbt1",
            "label=com.docker.compose.service=mysql",
            "status=running",
        ]:
            self.assertIn(needle, listing)

    def test_the_client_runs_in_that_container_with_the_statements_on_standard_input(self) -> None:
        runtime = FakeRuntime()
        serve("create-tenant-db blog", runtime)
        argv = runtime.calls[1][0]
        self.assertEqual(argv[:4], ["/usr/bin/docker", "exec", "--interactive", CONTAINER])
        self.assertEqual(argv[4:6], ["sh", "-c"])
        self.assertEqual(len(argv), 7)

    def test_a_server_error_is_a_failure_and_its_text_is_not_relayed(self) -> None:
        runtime = FakeRuntime()
        runtime.fail_sql = True
        result = serve("create-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_FAILED)
        self.assertEqual(result.stderr, "branchleft-tenant-db-entry: refused reason=sql-failed\n")
        self.assertNotIn(SERVER_TEXT, result.stdout + result.stderr + "\n".join(result.log))
        self.assertEqual(result.stdout, "")

    def test_a_program_that_cannot_run_is_a_failure(self) -> None:
        def missing(argv: Sequence[str], stdin: str) -> subprocess.CompletedProcess[str]:
            raise RefusalError("no-database", entry.EXIT_FAILED)

        with self.assertRaises(RefusalError):
            entry.find_container(missing)

    def test_the_root_value_is_not_in_any_argument_or_in_the_program_source(self) -> None:
        runtime = FakeRuntime()
        serve("create-tenant-db blog", runtime)
        source = Path(entry.__file__).read_text(encoding="utf-8")
        for argv, _stdin in runtime.calls:
            self.assertNotIn("PASSWORD=", " ".join(argv).replace("MYSQL_PWD", ""))
        # The shell inside the container moves the value; the program only names the variable.
        self.assertEqual(entry.CLIENT_SCRIPT.count("$MYSQL_ROOT_PASSWORD"), 1)
        self.assertNotIn("dbt1.env", source)
        self.assertNotIn("os.environ[", source)
        self.assertNotIn("/etc/", source)


class RunCommandTests(unittest.TestCase):
    def test_the_child_gets_a_fixed_environment_and_no_shell(self) -> None:
        with mock.patch.object(subprocess, "run", return_value=_process("ok")) as run:
            with mock.patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": "create-tenant-db blog"}):
                result = entry.run_command(["/bin/true", "x"], "input")
        self.assertEqual(result.stdout, "ok")
        run.assert_called_once_with(
            ["/bin/true", "x"],
            input="input",
            capture_output=True,
            text=True,
            check=False,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
            timeout=entry.DOCKER_TIMEOUT_SECONDS,
        )

    def test_a_missing_program_is_a_refusal(self) -> None:
        with self.assertRaises(RefusalError) as missing:
            entry.run_command(["/nonexistent/EXAMPLE_PROGRAM"], "")
        self.assertEqual(missing.exception.reason, "no-database")
        self.assertEqual(missing.exception.status, entry.EXIT_FAILED)

    def test_a_program_that_runs_past_the_time_limit_is_a_refusal(self) -> None:
        with mock.patch.object(entry, "DOCKER_TIMEOUT_SECONDS", 0.2):
            with self.assertRaises(RefusalError) as slow:
                entry.run_command(["/bin/sleep", "5"], "")
        self.assertEqual(slow.exception.reason, "no-database")


class LockTests(unittest.TestCase):
    def test_a_second_request_while_one_runs_is_refused_as_busy(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            path = str(Path(scratch) / "lock")
            holder = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
            try:
                fcntl.flock(holder, fcntl.LOCK_EX)
                runtime = FakeRuntime()
                result = serve("create-tenant-db blog", runtime, lock_path=path)
            finally:
                os.close(holder)
        self.assertEqual(result.status, entry.EXIT_BUSY)
        self.assertEqual(result.stderr, "branchleft-tenant-db-entry: refused reason=busy\n")
        self.assertEqual(runtime.calls, [])

    def test_the_lock_is_released_when_the_request_ends(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            path = str(Path(scratch) / "lock")
            self.assertEqual(serve("create-tenant-db one", FakeRuntime(), lock_path=path).status, 0)
            self.assertEqual(serve("create-tenant-db two", FakeRuntime(), lock_path=path).status, 0)

    def test_the_lock_is_released_after_a_failure_too(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            path = str(Path(scratch) / "lock")
            broken = FakeRuntime()
            broken.containers = []
            self.assertEqual(
                serve("create-tenant-db one", broken, lock_path=path).status, entry.EXIT_FAILED
            )
            self.assertEqual(serve("create-tenant-db one", FakeRuntime(), lock_path=path).status, 0)

    def test_a_lock_path_that_is_a_link_is_not_followed(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            target = Path(scratch) / "target"
            target.write_text("EXAMPLE", encoding="utf-8")
            link = Path(scratch) / "lock"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                entry.main(
                    [],
                    {"SSH_ORIGINAL_COMMAND": "create-tenant-db blog"},
                    io.StringIO(),
                    io.StringIO(),
                    run=FakeRuntime(),
                    lock_path=str(link),
                    log=lambda _message: None,
                )
            self.assertEqual(target.read_text(encoding="utf-8"), "EXAMPLE")


class DeliveryTests(unittest.TestCase):
    def test_a_password_that_could_not_be_written_is_reported_and_logged_without_it(self) -> None:
        stderr = io.StringIO()
        log: list[str] = []
        with tempfile.TemporaryDirectory() as scratch:
            status = entry.main(
                [],
                {"SSH_ORIGINAL_COMMAND": "create-tenant-db blog"},
                Broken(),
                stderr,
                run=FakeRuntime(),
                lock_path=str(Path(scratch) / "lock"),
                log=log.append,
                password_factory=lambda: PASSWORD,
            )
        self.assertEqual(status, entry.EXIT_FAILED)
        self.assertEqual(
            stderr.getvalue(), "branchleft-tenant-db-entry: failed reason=undelivered\n"
        )
        self.assertEqual(log, ["created-undelivered database=ghost_blog"])
        self.assertNotIn(PASSWORD, stderr.getvalue() + "\n".join(log))

    def test_the_syslog_writer_logs_a_line_under_the_program_name(self) -> None:
        with (
            mock.patch.object(syslog, "openlog") as opened,
            mock.patch.object(syslog, "syslog") as logged,
        ):
            entry._log("created database=ghost_blog")  # noqa: SLF001 - the writer is the unit under test
        self.assertEqual(opened.call_args.args[0], "branchleft-tenant-db-entry")
        self.assertEqual(logged.call_args.args[1], "created database=ghost_blog")


if __name__ == "__main__":
    unittest.main()
