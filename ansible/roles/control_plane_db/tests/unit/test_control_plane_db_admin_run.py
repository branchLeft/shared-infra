"""Unit tests for control_plane_db_admin_run: the URL is made in memory, sent to standard input.

The database container and the program are stood in for by a fake that records what it was sent.
That the real image's program reads the URL from standard input and creates what is absent is shown
by the role's container scenario against a stand-in and by the program's own tests (ghost-platform).
"""

import subprocess
import unittest
from collections.abc import Sequence

import control_plane_db_admin_run as admin_run

CONTAINER = "control-plane-db-1"
HOST = "db"
# Made for the test run; none is a real secret. The second needs escaping in a URL.
PLAIN = "THROWAWAY-admin-password-0123456789"  # noqa: S105
AWKWARD = "THROWAWAY/a:b@c%d"  # noqa: S105
ARGV = ["docker", "run", "--rm", "-i", "IMAGE", "node", "program.js", "--add-principals"]


def completed(
    stdout: str = "", returncode: int = 0, stderr: str = ""
) -> "subprocess.CompletedProcess[str]":
    """A finished program."""
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


class Fake:
    """A fake docker: answers the password read, and runs the program with what it prints."""

    def __init__(
        self,
        password: str = PLAIN,
        read_rc: int = 0,
        program: "subprocess.CompletedProcess[str] | None" = None,
    ) -> None:
        self.password = password
        self.read_rc = read_rc
        self.program = program or completed("portal principals complete\n")
        self.calls: list[tuple[list[str], str]] = []

    def __call__(self, argv: Sequence[str], stdin: str) -> "subprocess.CompletedProcess[str]":
        self.calls.append((list(argv), stdin))
        if list(argv[:2]) == ["docker", "exec"]:
            return completed(self.password if self.read_rc == 0 else "", self.read_rc, "oops")
        return self.program


class UrlTests(unittest.TestCase):
    def test_the_url_names_the_administrator_the_host_and_the_maintenance_database(self) -> None:
        self.assertEqual(
            admin_run.administrator_url(PLAIN, HOST),
            f"postgres://postgres:{PLAIN}@db:5432/postgres\n",
        )

    def test_a_password_is_escaped_as_one_url_component(self) -> None:
        url = admin_run.administrator_url(AWKWARD, HOST)
        self.assertEqual(url, "postgres://postgres:THROWAWAY%2Fa%3Ab%40c%25d@db:5432/postgres\n")


class RunTests(unittest.TestCase):
    def test_the_url_goes_to_the_program_on_standard_input_and_nowhere_else(self) -> None:
        fake = Fake()
        result = admin_run.run_with_url("docker", CONTAINER, HOST, ARGV, fake)
        self.assertEqual(result["rc"], 0)
        self.assertEqual(result["stdout_lines"], ["portal principals complete"])
        (read, _), (program, stdin) = fake.calls
        self.assertEqual(read[:4], ["docker", "exec", CONTAINER, "sh"])
        self.assertEqual(program, ARGV)
        self.assertEqual(stdin, f"postgres://postgres:{PLAIN}@db:5432/postgres\n")
        # No argument of either call, and not the read's own input, carries the password.
        for argv, _ in fake.calls:
            self.assertFalse(any(PLAIN in word for word in argv), argv)
        self.assertEqual(fake.calls[0][1], "")

    def test_the_password_is_read_from_the_container_environment_never_named_on_this_host(
        self,
    ) -> None:
        fake = Fake()
        admin_run.run_with_url("docker", CONTAINER, HOST, ARGV, fake)
        script = fake.calls[0][0][-1]
        self.assertIn("${POSTGRES_PASSWORD:?", script)
        self.assertNotIn(PLAIN, script)

    def test_the_password_and_the_url_are_removed_from_what_the_program_printed(self) -> None:
        for password in (PLAIN, AWKWARD):
            url = admin_run.administrator_url(password, HOST).rstrip("\n")
            leak = completed(
                f"debug: {url}\nthe password is {password}\nkept line\n",
                1,
                f"connect failed for {url}\n",
            )
            result = admin_run.run_with_url(
                "docker", CONTAINER, HOST, ARGV, Fake(password, 0, leak)
            )
            text = repr(result)
            with self.subTest(password=password):
                self.assertNotIn(password, text)
                self.assertNotIn(url, text)
                self.assertEqual(result["rc"], 1)
                self.assertIn("kept line", result["stdout_lines"])
                self.assertIn("connect failed for <hidden>", result["stderr_lines"])

    def test_a_program_that_fails_returns_its_exit_and_its_lines(self) -> None:
        failed = completed("", 1, "provision failed: add-principals refused: a reason\n")
        result = admin_run.run_with_url("docker", CONTAINER, HOST, ARGV, Fake(program=failed))
        self.assertEqual(result["rc"], 1)
        self.assertEqual(
            result["stderr_lines"], ["provision failed: add-principals refused: a reason"]
        )


class RefusalTests(unittest.TestCase):
    def test_a_container_with_no_password_is_refused_by_exit_and_the_program_never_starts(
        self,
    ) -> None:
        fake = Fake(read_rc=1)
        with self.assertRaises(admin_run.AdminRunError) as caught:
            admin_run.run_with_url("docker", CONTAINER, HOST, ARGV, fake)
        self.assertIn("exit 1", str(caught.exception))
        self.assertNotIn("oops", str(caught.exception))
        self.assertEqual(len(fake.calls), 1)

    def test_an_empty_password_is_refused(self) -> None:
        with self.assertRaises(admin_run.AdminRunError):
            admin_run.run_with_url("docker", CONTAINER, HOST, ARGV, Fake(password=""))

    def test_only_a_docker_run_that_keeps_standard_input_open_is_run(self) -> None:
        params = {"container": CONTAINER, "host": HOST}
        admin_run.check_params(params, ARGV, "docker")
        for argv in (
            ["docker", "exec", "-i", CONTAINER, "sh"],
            ["sh", "-c", "docker run -i x"],
            ["docker", "run", "--rm", "IMAGE"],
            [],
        ):
            with self.subTest(argv=argv), self.assertRaises(admin_run.AdminRunError):
                admin_run.check_params(params, argv, "docker")

    def test_a_container_or_host_that_is_not_a_name_is_refused(self) -> None:
        for params in (
            {"container": "--rm", "host": HOST},
            {"container": "a b", "host": HOST},
            {"container": "", "host": HOST},
            {"container": CONTAINER, "host": "Db"},
            {"container": CONTAINER, "host": "db; id"},
        ):
            with self.subTest(params=params), self.assertRaises(admin_run.AdminRunError):
                admin_run.check_params(params, ARGV, "docker")


if __name__ == "__main__":
    unittest.main()
