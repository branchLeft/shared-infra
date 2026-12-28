"""The departure forced command's request parsing and its two actions, against a stand-in runtime.

The stand-in is a small database: it keeps the accounts and databases that exist, answers the
count query, and applies the drop statements the way the real server would. It records every
argument list and every statement the program sent, so a test can say what reached the container
and what did not. The real server, the real docker and the real sshd are the Molecule scenario's.
"""

from __future__ import annotations

import fcntl
import io
import os
import re
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from unittest import mock

import tenant_db_depart_entry as entry
from tenant_db_depart_entry import RefusalError

CONTAINER = "a1" * 32
SERVER_TEXT = "SERVER_ERROR_TEXT_THAT_MUST_NOT_BE_RELAYED"
OTHER_HOST = "10.99.99.99"


def _process(
    stdout: str = "", returncode: int = 0, stderr: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


class FakeRuntime:
    """Stands in for docker and the database client inside the container."""

    def __init__(self) -> None:
        # (user, host) pairs, and database names.
        self.users: set[tuple[str, str]] = set()
        self.databases: set[str] = set()
        self.calls: list[tuple[list[str], str]] = []
        self.containers: list[str] = [CONTAINER]
        self.ps_returncode = 0
        self.fail_sql = False
        # A server that accepts the drop and keeps the rows, to prove the read back is read.
        self.ignore_drops = False
        # Open sessions of each account, by account name.
        self.connections: dict[str, int] = {}
        # When set, the answer to the open-session count whatever the accounts are: an error, empty
        # output or garbled output, to test that the count's failure is never read as no session.
        self.sessions_reply: subprocess.CompletedProcess[str] | None = None

    def add_tenant(self, database: str) -> None:
        self.users.add((database, entry.TENANT_USER_HOST))
        self.databases.add(database)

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
        if self.fail_sql:
            return _process(returncode=1, stderr=SERVER_TEXT)
        sessions = re.search(r"information_schema.PROCESSLIST WHERE USER = '([a-z0-9_]+)';", statements)
        if sessions is not None:
            if self.sessions_reply is not None:
                return self.sessions_reply
            return _process(f"{self.connections.get(sessions.group(1), 0)}\n")
        query = re.search(r"WHERE User = '([a-z0-9_]+)' AND Host = '[0-9.]+'\), .*", statements)
        if query is not None:
            name = query.group(1)
            local = sum(
                1 for user, host in self.users if user == name and host == entry.TENANT_USER_HOST
            )
            foreign = sum(
                1 for user, host in self.users if user == name and host != entry.TENANT_USER_HOST
            )
            return _process(f"{local}\t{foreign}\t{int(name in self.databases)}\n")
        account = re.search(r"DROP USER IF EXISTS '([a-z0-9_]+)'@'([0-9.]+)';", statements)
        database = re.search(r"DROP DATABASE IF EXISTS `([a-z0-9_]+)`;", statements)
        if account is None or database is None:
            raise AssertionError(f"statements the stand-in does not know: {statements}")
        if not self.ignore_drops:
            self.users.discard((account.group(1), account.group(2)))
            self.databases.discard(database.group(1))
        return _process()

    def sql_sent(self) -> list[str]:
        return [stdin for argv, stdin in self.calls if argv[:2] == [entry.DOCKER, "exec"]]

    def drops(self) -> list[str]:
        return [sql for sql in self.sql_sent() if "DROP" in sql]


class Result:
    def __init__(self, status: int, stdout: str, stderr: str, log: list[str]) -> None:
        self.status = status
        self.stdout = stdout
        self.stderr = stderr
        self.log = log


def serve(
    request: str | None,
    runtime: FakeRuntime,
    *,
    argv: Sequence[str] = (),
    lock_path: str | None = None,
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
        )
    return Result(status, stdout.getvalue(), stderr.getvalue(), log)


# What a client can ask for in place of the two requests: a shell, a second command in every shape,
# the onboarding verb, a name with a quote, a name that is too long, and nothing.
SHELL_REQUESTS = [
    "/bin/sh",
    "sh",
    "id",
    "sudo -n /bin/true",
    "; id",
    "&& id",
    "$(id)",
    "`id`",
    "drop-tenant-db blog; id",
    "drop-tenant-db blog && id",
    "drop-tenant-db blog | id",
    "drop-tenant-db blog > /tmp/EXAMPLE_MARKER",
    "drop-tenant-db $(id)",
    "drop-tenant-db `id`",
    "drop-tenant-db blog\nid",
    "drop-tenant-db blog\n",
    "drop-tenant-db blog\r",
    "drop-tenant-db blog\x00",
    "drop-tenant-db blog ",
    " drop-tenant-db blog",
    "drop-tenant-db  blog",
    "drop-tenant-db\tblog",
    "drop-tenant-db blog extra",
    "drop-tenant-db blog blog",
    "drop-tenant-db",
    "drop-tenant-db ",
    "DROP-TENANT-DB blog",
    "drop_tenant_db blog",
    "read-tenant-db blog; id",
    "read-tenant-db",
    "read-tenant-db blog extra",
    "create-tenant-db blog",
    "list-tenant-db",
    "drop-database blog",
    "scp -t /tmp",
    "internal-sftp",
    "",
    " ",
    "x" * 5000,
]

QUOTE_REQUESTS = [
    "drop-tenant-db blog'",
    'drop-tenant-db blog"',
    "drop-tenant-db blog' OR '1'='1",
    "drop-tenant-db x'; DROP DATABASE mysql; --",
    "drop-tenant-db blog`",
    "drop-tenant-db blog\\",
    "drop-tenant-db 'blog'",
    "drop-tenant-db blog;",
    "drop-tenant-db blog%",
    "drop-tenant-db blog_one",
    "drop-tenant-db blog.one",
    "drop-tenant-db blog/one",
    "drop-tenant-db ../blog",
    "drop-tenant-db *",
    "drop-tenant-db %",
    "drop-tenant-db é",
    "drop-tenant-db ٣",
    "drop-tenant-db ａ",
    "read-tenant-db blog'",
]

BAD_NAME_REQUESTS = [
    "drop-tenant-db 1blog",
    "drop-tenant-db -blog",
    "drop-tenant-db blog-",
    "drop-tenant-db 0",
    "drop-tenant-db " + "a" * (entry.MAX_TENANT_NAME_LENGTH + 1),
    "drop-tenant-db " + "a" * 100,
    "read-tenant-db 1blog",
]

VALID_NAMES = [
    "a",
    "ab",
    "blog",
    "my-blog",
    "a1",
    "a-1",
    "a--b",
    "a" * entry.MAX_TENANT_NAME_LENGTH,
]


class ParseTests(unittest.TestCase):
    def reason(self, request: str | None) -> str:
        with self.assertRaises(RefusalError) as context:
            entry.parse_request(request)
        self.assertEqual(context.exception.status, entry.EXIT_REFUSED)
        return context.exception.reason

    def test_every_valid_name_is_accepted_for_both_verbs(self) -> None:
        for name in VALID_NAMES:
            for word in (entry.DROP_WORD, entry.READ_WORD):
                with self.subTest(name=name, word=word):
                    self.assertEqual(
                        entry.parse_request(f"{word} {name}"), entry.Request(word, name)
                    )

    def test_the_two_words_are_the_only_two(self) -> None:
        self.assertEqual({entry.DROP_WORD, entry.READ_WORD}, {"drop-tenant-db", "read-tenant-db"})

    def test_no_request_is_refused_as_no_command(self) -> None:
        self.assertEqual(self.reason(None), "no-command")

    def test_a_request_that_is_not_one_of_the_two_is_refused(self) -> None:
        for request in SHELL_REQUESTS:
            with self.subTest(request=request[:40]):
                self.assertIn(self.reason(request), {"bad-command", "request-too-long"})

    def test_the_creation_verb_is_not_accepted_here(self) -> None:
        self.assertEqual(self.reason("create-tenant-db blog"), "bad-command")

    def test_a_request_longer_than_the_limit_is_refused_before_it_is_matched(self) -> None:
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
        self.assertEqual(len(entry.database_name("a" * 26)), 32)
        self.assertEqual(self.reason("drop-tenant-db " + "a" * 27), "bad-name")

    def test_a_line_break_after_a_valid_request_is_refused(self) -> None:
        # $ would match before the trailing line break; the patterns end in \Z.
        self.assertEqual(self.reason("drop-tenant-db blog\n"), "bad-command")


class NameTests(unittest.TestCase):
    def test_hyphens_become_underscores_under_the_fixed_prefix(self) -> None:
        self.assertEqual(entry.database_name("my-blog"), "ghost_my_blog")

    def test_two_tenant_names_never_share_a_database_name(self) -> None:
        names = {entry.database_name(name) for name in VALID_NAMES}
        self.assertEqual(len(names), len(VALID_NAMES))


class StatementTests(unittest.TestCase):
    def test_the_drop_statements_are_exactly_these(self) -> None:
        self.assertEqual(
            entry.drop_statements("ghost_my_blog"),
            "DROP DATABASE IF EXISTS `ghost_my_blog`;\n"
            "DROP USER IF EXISTS 'ghost_my_blog'@'10.20.1.201';\n"
            "FLUSH PRIVILEGES;\n",
        )

    def test_the_database_is_dropped_before_the_account_so_a_stop_between_leaves_the_account(
        self,
    ) -> None:
        sql = entry.drop_statements("ghost_blog")
        self.assertEqual(re.findall(r"DROP (\w+)", sql), ["DATABASE", "USER"])

    def test_the_drop_names_one_database_one_account_and_no_pattern(self) -> None:
        sql = entry.drop_statements("ghost_blog")
        self.assertEqual(re.findall(r"DROP (\w+)", sql), ["DATABASE", "USER"])
        for forbidden in ["*", "%", "ALL", "mysql", "information_schema", "TABLE", "TRUNCATE"]:
            self.assertNotIn(forbidden, sql)
        self.assertEqual(set(re.findall(r"@'([^']+)'", sql)), {entry.TENANT_USER_HOST})

    def test_the_counts_query_separates_this_host_from_every_other(self) -> None:
        query = entry.counts_query("ghost_blog")
        self.assertIn("Host = '10.20.1.201'", query)
        self.assertIn("Host <> '10.20.1.201'", query)
        self.assertIn("SCHEMA_NAME = 'ghost_blog'", query)

    def test_only_one_row_of_three_numbers_is_counts(self) -> None:
        self.assertEqual(entry.parse_counts("1\t0\t1\n"), entry.Counts(1, 0, 1))
        for output in ["", "\n", "1\t0\n", "1\t0\t1\n1\t0\t1\n", "a\tb\tc\n", "error", "1 0 1"]:
            with self.subTest(output=output):
                with self.assertRaises(RefusalError) as context:
                    entry.parse_counts(output)
                self.assertEqual(context.exception.reason, "sql-failed")


class DropTests(unittest.TestCase):
    def test_a_tenant_with_an_open_session_is_refused_as_busy_and_nothing_is_dropped(self) -> None:
        runtime = FakeRuntime()
        runtime.add_tenant("ghost_blog")
        runtime.connections["ghost_blog"] = 1
        result = serve("drop-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_BUSY)
        self.assertEqual(result.stdout, "")
        self.assertEqual(
            result.stderr, "branchleft-tenant-db-depart-entry: refused reason=connected\n"
        )
        self.assertEqual(runtime.drops(), [])
        self.assertEqual(runtime.databases, {"ghost_blog"})

    def test_once_the_sessions_have_closed_the_drop_goes_ahead(self) -> None:
        runtime = FakeRuntime()
        runtime.add_tenant("ghost_blog")
        runtime.connections["ghost_blog"] = 1
        self.assertEqual(serve("drop-tenant-db blog", runtime).status, entry.EXIT_BUSY)
        runtime.connections["ghost_blog"] = 0
        result = serve("drop-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_SERVED)
        self.assertEqual(result.stdout.splitlines(), ["database=ghost_blog", "result=dropped"])

    def test_a_tenant_that_is_there_is_dropped_and_read_back(self) -> None:
        runtime = FakeRuntime()
        runtime.add_tenant("ghost_my_blog")
        result = serve("drop-tenant-db my-blog", runtime)
        self.assertEqual(result.status, entry.EXIT_SERVED)
        self.assertEqual(result.stdout.splitlines(), ["database=ghost_my_blog", "result=dropped"])
        self.assertEqual(result.stderr, "")
        self.assertEqual((runtime.users, runtime.databases), (set(), set()))
        # Counted before, sessions checked, dropped, counted after.
        self.assertEqual(len(runtime.sql_sent()), 4)

    def test_a_second_request_changes_nothing_and_says_so(self) -> None:
        runtime = FakeRuntime()
        runtime.add_tenant("ghost_blog")
        first = serve("drop-tenant-db blog", runtime)
        second = serve("drop-tenant-db blog", runtime)
        self.assertEqual((first.status, second.status), (entry.EXIT_SERVED, entry.EXIT_SERVED))
        self.assertEqual(second.stdout.splitlines(), ["database=ghost_blog", "result=absent"])
        self.assertEqual(len(runtime.drops()), 1)

    def test_a_tenant_that_never_existed_is_absent_and_nothing_is_sent_but_the_count(self) -> None:
        runtime = FakeRuntime()
        result = serve("drop-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_SERVED)
        self.assertEqual(result.stdout.splitlines(), ["database=ghost_blog", "result=absent"])
        self.assertEqual(runtime.drops(), [])

    def test_a_database_with_no_account_is_refused_and_nothing_is_dropped(self) -> None:
        runtime = FakeRuntime()
        runtime.databases.add("ghost_blog")
        result = serve("drop-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_FOREIGN)
        self.assertEqual(result.stdout, "")
        self.assertEqual(
            result.stderr, "branchleft-tenant-db-depart-entry: refused reason=orphan-database\n"
        )
        self.assertEqual(runtime.drops(), [])
        self.assertEqual(runtime.databases, {"ghost_blog"})

    def test_an_account_left_without_its_database_is_still_dropped(self) -> None:
        runtime = FakeRuntime()
        runtime.users.add(("ghost_blog", entry.TENANT_USER_HOST))
        self.assertEqual(
            serve("drop-tenant-db blog", runtime).stdout.splitlines()[1], "result=dropped"
        )
        self.assertEqual(runtime.users, set())

    def test_another_tenant_is_never_touched(self) -> None:
        runtime = FakeRuntime()
        runtime.add_tenant("ghost_blog")
        runtime.add_tenant("ghost_blog_two")
        runtime.add_tenant("ghost_my_blog")
        serve("drop-tenant-db blog", runtime)
        self.assertEqual(runtime.databases, {"ghost_blog_two", "ghost_my_blog"})
        self.assertEqual(
            runtime.users,
            {("ghost_blog_two", entry.TENANT_USER_HOST), ("ghost_my_blog", entry.TENANT_USER_HOST)},
        )

    def test_an_account_of_the_name_at_another_host_is_refused_and_nothing_is_dropped(self) -> None:
        runtime = FakeRuntime()
        runtime.add_tenant("ghost_blog")
        runtime.users.add(("ghost_blog", OTHER_HOST))
        result = serve("drop-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_FOREIGN)
        self.assertEqual(result.stdout, "")
        self.assertEqual(
            result.stderr, "branchleft-tenant-db-depart-entry: refused reason=foreign-account\n"
        )
        self.assertEqual(runtime.drops(), [])
        self.assertIn("ghost_blog", runtime.databases)

    def test_a_server_that_keeps_the_rows_is_reported_and_is_not_a_success(self) -> None:
        runtime = FakeRuntime()
        runtime.add_tenant("ghost_blog")
        runtime.ignore_drops = True
        result = serve("drop-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_FAILED)
        self.assertEqual(result.stdout, "")
        self.assertIn("reason=still-present", result.stderr)

    def test_a_statement_that_fails_is_reported_by_a_fixed_word_never_the_servers_text(
        self,
    ) -> None:
        runtime = FakeRuntime()
        runtime.add_tenant("ghost_blog")
        runtime.fail_sql = True
        result = serve("drop-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_FAILED)
        self.assertNotIn(SERVER_TEXT, result.stderr + result.stdout + "\n".join(result.log))
        self.assertIn("reason=sql-failed", result.stderr)

    def test_the_log_names_the_verb_and_the_database_and_nothing_else(self) -> None:
        runtime = FakeRuntime()
        runtime.add_tenant("ghost_blog")
        result = serve("drop-tenant-db blog", runtime)
        self.assertEqual(result.log, ["served word=drop-tenant-db database=ghost_blog"])


class ReadTests(unittest.TestCase):
    def test_a_tenant_that_is_there_reads_present_and_nothing_is_changed(self) -> None:
        runtime = FakeRuntime()
        runtime.add_tenant("ghost_blog")
        result = serve("read-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_SERVED)
        self.assertEqual(
            result.stdout.splitlines(),
            ["database=ghost_blog", "database-present=yes", "account-present=yes"],
        )
        self.assertEqual(runtime.drops(), [])
        self.assertEqual(len(runtime.sql_sent()), 1)

    def test_a_tenant_that_is_gone_reads_absent(self) -> None:
        result = serve("read-tenant-db blog", FakeRuntime())
        self.assertEqual(
            result.stdout.splitlines(),
            ["database=ghost_blog", "database-present=no", "account-present=no"],
        )

    def test_an_account_at_another_host_reads_as_an_account(self) -> None:
        runtime = FakeRuntime()
        runtime.users.add(("ghost_blog", OTHER_HOST))
        self.assertIn("account-present=yes", serve("read-tenant-db blog", runtime).stdout)


class RefusalTests(unittest.TestCase):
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
        result = serve("drop-tenant-db blog", runtime, argv=["--extra"])
        self.assertEqual(result.status, entry.EXIT_REFUSED)
        self.assertIn("reason=arguments", result.stderr)
        self.assertEqual(runtime.calls, [])

    def test_a_missing_or_doubled_container_is_refused_before_any_statement(self) -> None:
        for containers in ([], [CONTAINER, "b2" * 32], ["not-a-container-id"]):
            with self.subTest(containers=containers):
                runtime = FakeRuntime()
                runtime.containers = containers
                result = serve("drop-tenant-db blog", runtime)
                self.assertEqual(result.status, entry.EXIT_FAILED)
                self.assertIn("reason=no-database", result.stderr)
                self.assertEqual(runtime.sql_sent(), [])

    def test_a_listing_that_fails_is_refused(self) -> None:
        runtime = FakeRuntime()
        runtime.ps_returncode = 1
        self.assertEqual(serve("drop-tenant-db blog", runtime).status, entry.EXIT_FAILED)

    def test_the_container_is_found_by_the_two_compose_labels_and_the_running_state(self) -> None:
        runtime = FakeRuntime()
        serve("read-tenant-db blog", runtime)
        listing = runtime.calls[0][0]
        self.assertEqual(listing[:2], [entry.DOCKER, "ps"])
        self.assertIn("label=com.docker.compose.project=dbt1", listing)
        self.assertIn("label=com.docker.compose.service=mysql", listing)
        self.assertIn("status=running", listing)

    def test_the_client_runs_in_the_container_and_takes_the_root_value_from_its_environment(
        self,
    ) -> None:
        runtime = FakeRuntime()
        serve("read-tenant-db blog", runtime)
        argv = runtime.calls[1][0]
        self.assertEqual(argv[:4], [entry.DOCKER, "exec", "--interactive", CONTAINER])
        self.assertIn("$MYSQL_ROOT_PASSWORD", argv[-1])
        self.assertNotIn("password=", " ".join(argv).lower().replace("mysql_pwd=", ""))

    def test_a_request_made_while_another_is_running_is_busy_and_does_nothing(self) -> None:
        runtime = FakeRuntime()
        runtime.add_tenant("ghost_blog")
        with tempfile.TemporaryDirectory() as scratch:
            lock_path = str(Path(scratch) / "lock")
            holder = os.open(lock_path, os.O_WRONLY | os.O_CREAT, 0o600)
            try:
                fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
                result = serve("drop-tenant-db blog", runtime, lock_path=lock_path)
            finally:
                os.close(holder)
        self.assertEqual(result.status, entry.EXIT_BUSY)
        self.assertEqual(runtime.calls, [])
        self.assertIn("reason=busy", result.stderr)

    def test_the_lock_is_not_followed_through_a_link(self) -> None:
        runtime = FakeRuntime()
        with tempfile.TemporaryDirectory() as scratch:
            target = Path(scratch) / "target"
            target.write_text("keep", encoding="utf-8")
            link = Path(scratch) / "lock"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                serve("drop-tenant-db blog", runtime, lock_path=str(link))
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")


class SessionCountFailureTests(unittest.TestCase):
    """A count of open sessions that fails is a failed request, never a tenant with no session."""

    def _refused_without_a_drop(self, reply: subprocess.CompletedProcess[str]) -> None:
        runtime = FakeRuntime()
        runtime.add_tenant("ghost_blog")
        runtime.sessions_reply = reply
        result = serve("drop-tenant-db blog", runtime)
        self.assertEqual(result.status, entry.EXIT_FAILED)
        self.assertEqual(result.stdout, "")
        self.assertEqual(
            result.stderr, "branchleft-tenant-db-depart-entry: refused reason=sql-failed\n"
        )
        self.assertEqual(runtime.drops(), [])
        self.assertEqual(runtime.databases, {"ghost_blog"})
        self.assertEqual(runtime.users, {("ghost_blog", entry.TENANT_USER_HOST)})

    def test_an_error_from_the_count_is_exit_5_and_no_drop(self) -> None:
        self._refused_without_a_drop(_process("", returncode=1, stderr=SERVER_TEXT))

    def test_empty_output_from_the_count_is_exit_5_and_no_drop(self) -> None:
        self._refused_without_a_drop(_process(""))

    def test_garbled_output_from_the_count_is_exit_5_and_no_drop(self) -> None:
        self._refused_without_a_drop(_process("two sessions\n"))

    def test_more_than_one_line_from_the_count_is_exit_5_and_no_drop(self) -> None:
        self._refused_without_a_drop(_process("1\n2\n"))

    def test_a_count_that_is_a_negative_number_is_exit_5_and_no_drop(self) -> None:
        self._refused_without_a_drop(_process("-1\n"))


class RunCommandTests(unittest.TestCase):
    def test_a_program_that_cannot_start_is_no_database(self) -> None:
        with self.assertRaises(RefusalError) as context:
            entry.run_command(["/nonexistent/EXAMPLE_PROGRAM"], "")
        self.assertEqual(context.exception.reason, "no-database")

    def test_a_program_that_times_out_is_no_database(self) -> None:
        with mock.patch.object(entry, "DOCKER_TIMEOUT_SECONDS", 0.2):
            with self.assertRaises(RefusalError) as context:
                entry.run_command(["/bin/sleep", "5"], "")
        self.assertEqual(context.exception.reason, "no-database")

    def test_a_child_gets_a_fixed_environment_and_nothing_from_the_request(self) -> None:
        with mock.patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": "EXAMPLE", "LD_PRELOAD": "x"}):
            done = entry.run_command(["/usr/bin/env"], "")
        names = {line.split("=", 1)[0] for line in done.stdout.splitlines()}
        self.assertTrue(names <= {"PATH", "LC_ALL", "PWD", "SHLVL", "_"}, names)

    def test_standard_output_that_cannot_be_written_is_reported_and_not_a_success(self) -> None:
        class Broken(io.StringIO):
            def write(self, text: str, /) -> int:
                raise OSError("broken pipe")

        runtime = FakeRuntime()
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as scratch:
            status = entry.main(
                [],
                {"SSH_ORIGINAL_COMMAND": "read-tenant-db blog"},
                Broken(),
                stderr,
                run=runtime,
                lock_path=str(Path(scratch) / "lock"),
                log=lambda _message: None,
            )
        self.assertEqual(status, entry.EXIT_FAILED)
        self.assertIn("reason=undelivered", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
