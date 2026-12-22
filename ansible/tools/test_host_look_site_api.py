"""Tests for the `site-api-counts` check: request counts for one site's API, read from the edge's
access log through the Caddy container's root.

Real log files are written in a temporary directory, and `PROC_ROOT` is pointed at it, as the
`caddy-config` tests do. Every refusal is the one line `site_api_status: unreadable`. Nothing the
log holds (an address, a key, a path, a user agent, a file name, an error text) reaches the output.
"""

from __future__ import annotations

import gzip
import itertools
import json
import os
import tempfile
import unittest
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

import host_look as look
import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "host-look.yml"
CHECK = "site-api-counts"
BY_FILE = "site-api-counts-by-file"
PID = "4242"
SITE = "blog.branchleft.co.uk"
OTHER_URI = "/ghost/api/content/posts/?key=1"
UNREADABLE = "site_api_status: unreadable\n"
LOG_DIR = Path("var") / "log" / "caddy"


def at(year: int, month: int, day: int, hour: int = 12, minute: int = 0, second: int = 0) -> float:
    """A UTC moment as the `ts` of a log line (seconds, with no fraction)."""
    return datetime(year, month, day, hour, minute, second, tzinfo=UTC).timestamp()


def entry(
    ts: float,
    uri: str = "/ghost/api/content/settings?key=abc",
    *,
    method: str = "GET",
    status: int = 200,
    host: str = SITE,
    ip: str = "198.51.100.1",
    size: int = 100,
) -> bytes:
    """One Caddy JSON access-log line, as the edge writes it."""
    obj = {
        "ts": ts,
        "request": {"remote_ip": ip, "method": method, "host": host, "uri": uri},
        "status": status,
        "size": size,
    }
    return (json.dumps(obj) + "\n").encode()


def fields(text: str, check: str = CHECK) -> dict[str, str]:
    """The output as name and value, each line checked against the check's schema.

    Raises:
        AssertionError: a line is not an allowed field.
    """
    schema = look.SCHEMAS[check]
    pairs: dict[str, str] = {}
    for line in text.splitlines():
        name, separator, value = line.partition(": ")
        if not separator or not look.field_ok(schema, name, value):
            raise AssertionError(line)
        pairs[name] = value
    return pairs


def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
    """The two fixed docker commands: the container is running, and its init pid is PID.

    Raises:
        AssertionError: any other command is asked for.
    """
    if tuple(argv) == look.SITE_API_PS_ARGV:
        return 0, "edge-caddy-1\tcaddy:2\tUp 3 days\n"
    if tuple(argv) == look.CADDY_PID_ARGV:
        return 0, f"{PID}\n"
    raise AssertionError(argv)


class SiteApiTestCase(unittest.TestCase):
    """Each test gets an empty container log directory under a temporary `PROC_ROOT`."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.proc = Path(self.tmp.name) / "proc"
        self.logs = self.proc / PID / "root" / LOG_DIR
        self.logs.mkdir(parents=True)
        patch = mock.patch.object(look, "PROC_ROOT", str(self.proc))
        patch.start()
        self.addCleanup(patch.stop)

    def write(self, name: str, data: bytes) -> None:
        (self.logs / name).write_bytes(data)

    def write_gz(self, name: str, data: bytes) -> None:
        self.write(name, gzip.compress(data))

    def answer(self, run: Callable[[Sequence[str], int], tuple[int, str]] = runner) -> str:
        return look.run_check(CHECK, run, look.Files())

    def counts(self) -> dict[str, str]:
        return fields(self.answer())


class RegistrationTests(unittest.TestCase):
    def test_the_check_is_in_the_table_the_schema_and_the_formatters(self) -> None:
        self.assertEqual(tuple(look.CHECKS[CHECK]), (look.SiteApiLog(),))
        self.assertEqual(tuple(look.CHECKS[BY_FILE]), (look.SiteApiLog(by_file=True),))
        for check in (CHECK, BY_FILE):
            self.assertIn(check, look.SCHEMAS)
            self.assertIn(check, look.FORMATTERS)

    def test_the_check_is_one_of_the_workflow_choices(self) -> None:
        doc = yaml.safe_load(WORKFLOW.read_text())
        options = doc[True]["workflow_dispatch"]["inputs"]["check"]["options"]
        self.assertIn(CHECK, options)
        self.assertIn(BY_FILE, options)
        self.assertEqual(options, sorted(look.CHECKS))


class GroupTests(SiteApiTestCase):
    """Right examples and near misses in each group, on one day, in one live file."""

    def log(self) -> bytes:
        t = at(2026, 11, 22)
        right = [
            entry(t, "/ghost/api/content/settings?key=abc"),
            entry(t, "/ghost/api/content/newsletters/?key=abc&limit=100", method="HEAD"),
            entry(
                t,
                "/ghost/api/content/tiers?key=abc&limit=100&include=monthly_price,yearly_price,benefits",
            ),
            entry(t, "/ghost/api/content/settings?key=abc", host="Blog.Branchleft.co.uk:443."),
        ]
        searches = [entry(t, "/ghost/api/content/search-index/posts/?key=abc")]
        notices = [entry(t, "/webmentions/receive/", method="POST", status=202)]
        near = [
            entry(t, "/ghost/api/content/settings?key=abc&extra=1", ip="198.51.100.1"),
            entry(t, "/ghost/api/content/settings?key=abc&key=def", ip="198.51.100.2"),
            entry(t, "/ghost/api/content/newsletters?key=abc&limit=50", ip="198.51.100.3"),
            entry(t, "/ghost/api/content/%73ettings?key=abc", ip="198.51.100.1"),
            entry(t, "/ghost//api/content/settings?key=abc", ip="198.51.100.2"),
            entry(t, "/Ghost/api/content/settings?key=abc", ip="198.51.100.3"),
            entry(t, "/ghost/api/v5/content/settings/?key=abc", ip="198.51.100.1"),
            entry(t, "/ghost/api/content/settings?key=abc", method="POST", ip="198.51.100.2"),
            entry(t, "/ghost/api/content/search-index/pages?key=abc", ip="198.51.100.3"),
            entry(t, "/ghost/api/content/search-index/posts?key=abc&x=1", ip="198.51.100.1"),
        ]
        ignored = [
            entry(t, "/webmentions/receive/", ip="198.51.100.9"),
            entry(t, "/ghost/api/content/settings?key=abc", host="example.org", ip="198.51.100.9"),
        ]
        return b"".join(right + searches + notices + near + ignored)

    def test_each_group_takes_its_right_examples_and_its_near_misses_go_to_other(self) -> None:
        self.write("access.log", self.log())
        got = self.counts()
        self.assertEqual(got["site_api_status"], "read")
        self.assertEqual(got["site_api_pages_total"], "4")
        self.assertEqual(got["site_api_search_total"], "1")
        self.assertEqual(got["site_api_notices_total"], "1")
        self.assertEqual(got["site_api_other_total"], "10")

    def test_other_callers_are_the_distinct_addresses_of_other_requests(self) -> None:
        self.write("access.log", self.log())
        self.assertEqual(self.counts()["site_api_other_callers"], "3")

    def test_requests_with_dot_segments_are_still_counted(self) -> None:
        t = at(2026, 11, 22)
        reads = ("/ghost/./api/content/posts/", "/ghost/api/x/../content/posts/")
        posts = ("/webmentions/receive/", "/x/%2e%2e/webmentions/receive/")
        self.write(
            "access.log",
            b"".join(entry(t, uri) for uri in reads)
            + b"".join(entry(t, uri, method="POST") for uri in posts),
        )
        got = self.counts()
        self.assertEqual(got["site_api_other_total"], "2")
        self.assertEqual(got["site_api_notices_total"], "2")

    def test_a_webmention_read_and_other_hosts_are_not_counted_anywhere(self) -> None:
        self.write("access.log", self.log())
        got = self.counts()
        self.assertEqual(got["site_api_lines_not_read"], "0")
        self.assertNotIn("198.51.100.9", self.answer())


class StatusTests(SiteApiTestCase):
    def test_status_classes_and_status_zero(self) -> None:
        t = at(2026, 11, 22)
        statuses = [200, 301, 404, 500, 0, 150, 600]
        self.write("access.log", b"".join(entry(t, status=s) for s in statuses))
        self.assertEqual(
            self.counts()["site_api_pages_day_01"],
            "2026-11-22 2xx=1 3xx=1 4xx=1 5xx=1 none=3",
        )


class DayTests(SiteApiTestCase):
    def test_days_are_utc_and_the_latest_day_is_first(self) -> None:
        self.write(
            "access.log",
            entry(at(2026, 11, 22, 23, 59, 59)) + entry(at(2026, 11, 23, 0, 0, 0)),
        )
        got = self.counts()
        self.assertEqual(got["site_api_pages_day_01"], "2026-11-23 2xx=1 3xx=0 4xx=0 5xx=0 none=0")
        self.assertEqual(got["site_api_pages_day_02"], "2026-11-22 2xx=1 3xx=0 4xx=0 5xx=0 none=0")
        self.assertNotIn("site_api_pages_day_03", got)
        self.assertEqual(got["site_api_log_to"], "2026-11-23T00:00:00Z")
        self.assertEqual(got["site_api_log_from"], "2026-11-22T23:59:59Z")

    def test_callers_count_once_per_day_and_once_overall(self) -> None:
        a, b = "198.51.100.1", "198.51.100.2"
        lines = (
            entry(at(2026, 11, 22, 9), OTHER_URI, ip=a, method="GET")
            + entry(at(2026, 11, 22, 10), OTHER_URI, ip=a)
            + entry(at(2026, 11, 22, 11), OTHER_URI, ip=b)
            + entry(at(2026, 11, 23, 9), OTHER_URI, ip=a)
        )
        self.write("access.log", lines)
        got = self.counts()
        self.assertEqual(got["site_api_other_callers"], "2")
        self.assertEqual(
            got["site_api_other_day_01"],
            "2026-11-23 2xx=1 3xx=0 4xx=0 5xx=0 none=0 callers=1 largest=100",
        )
        self.assertEqual(
            got["site_api_other_day_02"],
            "2026-11-22 2xx=3 3xx=0 4xx=0 5xx=0 none=0 callers=2 largest=100",
        )

    def test_largest_is_taken_from_successful_other_requests_only(self) -> None:
        t = at(2026, 11, 22)
        self.write(
            "access.log",
            entry(t, OTHER_URI, status=200, size=500)
            + entry(t, OTHER_URI, status=201, size=700)
            + entry(t, OTHER_URI, status=404, size=9000)
            + entry(t, OTHER_URI, status=0, size=9999),
        )
        got = self.counts()
        self.assertEqual(got["site_api_other_largest_bytes"], "700")
        self.assertIn("largest=700", got["site_api_other_day_01"])

    def test_sixty_days_are_read_and_sixty_one_are_refused(self) -> None:
        start = datetime(2026, 1, 1, 12, tzinfo=UTC)
        sixty = b"".join(entry((start + timedelta(days=i)).timestamp()) for i in range(60))
        self.write("access.log", sixty)
        self.assertEqual(self.counts()["site_api_status"], "read")
        self.write("access.log", sixty + entry((start + timedelta(days=60)).timestamp()))
        self.assertEqual(self.answer(), UNREADABLE)


class RollTests(SiteApiTestCase):
    def test_the_live_file_and_both_kinds_of_roll_are_summed(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)))
        self.write(
            "access-2026-11-21T10-00-00.123-rotated.log",
            entry(at(2026, 11, 21), "/ghost/api/content/search-index/tags/?key=1"),
        )
        self.write_gz(
            "access-2026-11-20T10-00-00.456-rotated.log.gz",
            entry(at(2026, 11, 20, 10, 0, 5), OTHER_URI),
        )
        got = self.counts()
        self.assertEqual(got["site_api_files_read"], "3")
        self.assertEqual(got["site_api_pages_total"], "1")
        self.assertEqual(got["site_api_search_total"], "1")
        self.assertEqual(got["site_api_other_total"], "1")
        self.assertEqual(got["site_api_log_from"], "2026-11-20T10:00:05Z")

    def test_a_roll_being_compressed_is_counted_once_from_its_plain_file(self) -> None:
        roll = entry(at(2026, 11, 21), OTHER_URI)
        self.write("access.log", entry(at(2026, 11, 22), OTHER_URI))
        self.write("access-2026-11-21T10-00-00.123-size.log", roll)
        half_written = gzip.compress(roll)[:-12]
        self.write("access-2026-11-21T10-00-00.123-size.log.gz", half_written)
        got = self.counts()
        self.assertEqual(got["site_api_files_read"], "2")
        self.assertEqual(got["site_api_other_total"], "2")

    def test_other_names_and_an_impossible_roll_date_are_ignored(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)))
        self.write("probe.log", entry(at(2000, 1, 1)))
        self.write("access-2026-13-40T10-00-00.123-rotated.log", entry(at(2000, 1, 2)))
        self.write("notes.txt", b"not a log\n")
        got = self.counts()
        self.assertEqual(got["site_api_files_read"], "1")
        self.assertEqual(got["site_api_log_from"], "2026-11-22T12:00:00Z")

    def test_the_first_line_of_each_file_gives_the_start_of_the_log(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22, 8)) + entry(at(2026, 11, 22, 9)))
        self.write(
            "access-2026-11-21T10-00-00.123-rotated.log",
            entry(at(2026, 11, 21, 7)) + entry(at(2026, 11, 21, 6)),
        )
        self.assertEqual(self.counts()["site_api_log_from"], "2026-11-21T07:00:00Z")


class RefusalTests(SiteApiTestCase):
    """Each refusal is the one line, and nothing else."""

    def assert_refused(self, run: Callable[[Sequence[str], int], tuple[int, str]] = runner) -> None:
        self.assertEqual(self.answer(run), UNREADABLE)

    def test_a_missing_container_refuses(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)))

        def absent(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            return (0, "other-1\tcaddy:2\n") if tuple(argv) == look.SITE_API_PS_ARGV else (0, PID)

        self.assert_refused(absent)

    def test_a_failed_listing_or_a_bad_pid_refuses(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)))
        self.assert_refused(lambda argv, timeout: (1, ""))

        def bad_pid(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            if tuple(argv) == look.SITE_API_PS_ARGV:
                return (0, "edge-caddy-1\tcaddy:2\n")
            return (0, "0x1\n")

        self.assert_refused(bad_pid)

    def test_a_missing_live_log_refuses(self) -> None:
        self.write_gz("access-2026-11-20T10-00-00.456-rotated.log.gz", entry(at(2026, 11, 20)))
        self.assert_refused()

    def test_a_missing_log_directory_refuses(self) -> None:
        for child in self.logs.iterdir():
            child.unlink()
        self.logs.rmdir()
        self.assert_refused()

    def test_a_truncated_gzip_roll_refuses(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)))
        whole = gzip.compress(entry(at(2026, 11, 20)) * 50)
        self.write("access-2026-11-20T10-00-00.456-rotated.log.gz", whole[:-12])
        self.assert_refused()

    def test_a_roll_that_is_not_a_regular_file_refuses(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)))
        (self.logs / "access-2026-11-20T10-00-00.456-rotated.log").mkdir()
        self.assert_refused()

    def test_a_named_pipe_refuses_and_does_not_wait_for_a_writer(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)))
        os.mkfifo(self.logs / "access-2026-11-20T10-00-00.456-rotated.log")
        self.assert_refused()

    def test_a_symlink_is_never_followed(self) -> None:
        target = Path(self.tmp.name) / "elsewhere.log"
        target.write_bytes(entry(at(2026, 11, 20)))
        self.write("access.log", entry(at(2026, 11, 22)))
        os.symlink(target, self.logs / "access-2026-11-20T10-00-00.456-rotated.log")
        self.assert_refused()

    def test_a_file_that_vanishes_twice_refuses(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)))
        self.write("access-2026-11-20T10-00-00.456-rotated.log", entry(at(2026, 11, 20)))
        real = look._open_log

        def vanishing(path: str) -> int:
            if path.endswith("rotated.log"):
                raise FileNotFoundError(path)
            return real(path)

        with mock.patch.object(look, "_open_log", side_effect=vanishing):
            self.assert_refused()

    def test_the_time_budget_spent_before_a_file_refuses(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)))
        with mock.patch("time.monotonic", side_effect=[0.0] + [61.0] * 50):
            self.assert_refused()

    def test_the_time_budget_spent_during_a_long_file_refuses(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)) * 1001)
        with mock.patch("time.monotonic", side_effect=[0.0, 0.0] + [61.0] * 50):
            self.assert_refused()


class VanishTests(SiteApiTestCase):
    def test_a_file_that_vanishes_once_is_read_again_and_answers(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)))
        self.write("access-2026-11-20T10-00-00.456-rotated.log", entry(at(2026, 11, 20)))
        real = look._open_log
        calls = itertools.count()

        def once(path: str) -> int:
            if path.endswith("rotated.log") and next(calls) == 0:
                raise FileNotFoundError(path)
            return real(path)

        with mock.patch.object(look, "_open_log", side_effect=once):
            got = self.counts()
        self.assertEqual(got["site_api_status"], "read")
        self.assertEqual(got["site_api_files_read"], "2")


class ByFileTests(SiteApiTestCase):
    """The same counts, going on past a file that cannot be read whole."""

    ROLL = "access-2026-11-20T10-00-00.456-rotated.log"

    def by_file(self) -> dict[str, str]:
        return fields(look.run_check(BY_FILE, runner, look.Files()), BY_FILE)

    def test_a_whole_log_gives_the_same_counts_and_no_file_not_read(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)))
        self.write_gz(self.ROLL + ".gz", entry(at(2026, 11, 20)) * 3)
        got = self.by_file()
        self.assertEqual(got.pop("site_api_files_not_read"), "0")
        self.assertEqual(got, self.counts())
        self.assertEqual(got["site_api_pages_total"], "4")

    def test_a_roll_that_cannot_be_read_is_counted_and_the_rest_is_read(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)))
        os.mkfifo(self.logs / self.ROLL)
        self.write("access-2026-11-21T10-00-00.456-rotated.log.gz", b"not gzip")
        self.assertEqual(self.answer(), UNREADABLE)
        got = self.by_file()
        self.assertEqual(got["site_api_files_not_read"], "2")
        self.assertEqual(got["site_api_files_read"], "1")
        self.assertEqual(got["site_api_pages_total"], "1")

    def test_what_was_counted_in_a_truncated_roll_stays(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)))
        lines = b"".join(entry(at(2026, 11, 20), ip=f"198.51.100.{n % 250}") for n in range(5000))
        whole = gzip.compress(lines)
        self.write(self.ROLL + ".gz", whole[: len(whole) // 2])
        got = self.by_file()
        self.assertEqual(got["site_api_files_not_read"], "1")
        self.assertGreater(int(got["site_api_pages_total"]), 1)
        self.assertLess(int(got["site_api_pages_total"]), 5001)

    def test_it_has_fifteen_minutes_and_then_counts_the_files_left(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)))
        self.write(self.ROLL, entry(at(2026, 11, 20)))
        with mock.patch("time.monotonic", side_effect=[0.0, 899.0] + [900.0] * 50):
            got = self.by_file()
        self.assertEqual(got["site_api_files_read"], "1")
        self.assertEqual(got["site_api_files_not_read"], "1")
        self.assertEqual(got["site_api_log_from"], "2026-11-22T12:00:00Z")

    def test_a_roll_that_appears_during_the_read_is_a_file_not_read(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)))
        with mock.patch.object(
            look, "_log_names", side_effect=[["access.log"], [self.ROLL, "access.log"]]
        ):
            got = self.by_file()
        self.assertEqual(got["site_api_files_not_read"], "1")
        self.assertEqual(got["site_api_pages_total"], "1")

    def test_a_roll_compressed_during_the_read_is_not_a_second_file(self) -> None:
        self.write("access.log", entry(at(2026, 11, 22)))
        self.write(self.ROLL, entry(at(2026, 11, 20)))
        names = [[self.ROLL, "access.log"], [self.ROLL + ".gz", "access.log"]]
        with mock.patch.object(look, "_log_names", side_effect=names):
            self.assertEqual(self.by_file()["site_api_files_not_read"], "0")

    def test_no_live_log_is_still_unreadable(self) -> None:
        self.write(self.ROLL, entry(at(2026, 11, 20)))
        self.assertEqual(look.run_check(BY_FILE, runner, look.Files()), UNREADABLE)


class LineTests(SiteApiTestCase):
    def test_a_line_that_is_not_an_object_or_is_mistyped_is_counted_not_read(self) -> None:
        bad = [
            b"blog.branchleft.co.uk not json\n",
            b'["blog.branchleft.co.uk"]\n',
            b'{"request": {"host": "blog.branchleft.co.uk", "method": "GET", "uri": "/x"}, '
            b'"status": 200}\n',
            b'{"ts": "1", "status": 200, "request": {"host": "blog.branchleft.co.uk", '
            b'"method": "GET", "uri": "/x"}}\n',
        ]
        other_host = (
            b'{"ts": "x", "request": {"host": "example.org", "method": "GET", "uri": "/"}}\n'
        )
        self.write("access.log", entry(at(2026, 11, 22)) + b"".join(bad) + other_host)
        got = self.counts()
        self.assertEqual(got["site_api_lines_not_read"], str(len(bad)))
        self.assertEqual(got["site_api_pages_total"], "1")

    def test_the_unfinished_last_line_of_the_live_file_is_ignored(self) -> None:
        unfinished = entry(at(2026, 11, 22, 13))[:-1]
        self.write("access.log", entry(at(2026, 11, 22)) + unfinished)
        got = self.counts()
        self.assertEqual(got["site_api_pages_total"], "1")
        self.assertEqual(got["site_api_lines_not_read"], "0")
        self.assertEqual(got["site_api_log_to"], "2026-11-22T12:00:00Z")

    def test_a_request_with_a_very_large_header_is_still_counted_in_its_group(self) -> None:
        line = json.loads(entry(at(2026, 11, 22), OTHER_URI))
        line["request"]["headers"] = {"Cookie": ["c" * 3_000_000]}
        self.write("access.log", (json.dumps(line) + "\n").encode())
        got = self.counts()
        self.assertEqual(got["site_api_other_total"], "1")
        self.assertEqual(got["site_api_lines_not_read"], "0")

    def test_a_long_line_with_the_site_name_is_counted_and_one_without_is_ignored(self) -> None:
        long_site = b"x" * (look.SITE_API_LINE_BYTES + 10) + b" blog.branchleft.co.uk\n"
        long_other = b"y" * (look.SITE_API_LINE_BYTES + 10) + b"\n"
        self.write("access.log", long_site + long_other + entry(at(2026, 11, 22)))
        got = self.counts()
        self.assertEqual(got["site_api_lines_not_read"], "1")
        self.assertEqual(got["site_api_pages_total"], "1")


class PlantedValueTests(SiteApiTestCase):
    """A log that carries planted values in every field and a planted file name: none reaches the
    output, and the output is only allowed fields."""

    PLANTS = ("203.0.113.99", "SECRETKEY123", "PLANTPATH", "PLANTUA", "plantname", "PLANTERR")

    def test_no_planted_value_reaches_the_output(self) -> None:
        t = at(2026, 11, 22)
        planted = (
            entry(t, "/ghost/api/content/settings/PLANTPATH?key=SECRETKEY123", ip="203.0.113.99")
            + entry(t, "/ghost/api/content/PLANTPATH?key=SECRETKEY123", ip="203.0.113.99")
            + b'{"ts": 1, "request": {"host": "blog.branchleft.co.uk", "ua": "PLANTUA"}, '
            b'"status": "PLANTERR"}\n'
        )
        self.write("access.log", planted)
        self.write_gz(
            "access-2026-11-20T10-00-00.456-plantname.log.gz",
            entry(at(2026, 11, 20), OTHER_URI, ip="203.0.113.99"),
        )
        text = self.answer()
        self.assertEqual(fields(text)["site_api_status"], "read")
        for plant in self.PLANTS:
            self.assertNotIn(plant, text)
        self.assertNotIn("fields_rejected", text)
        self.assertNotIn("check_format_error", text)

    def test_the_planted_runner_of_the_other_checks_gives_one_line(self) -> None:
        def planted(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            return 0, "SECRETKEY123 203.0.113.99 plantname\n"

        text = look.run_check(CHECK, planted, look.Files())
        self.assertEqual(text, UNREADABLE)


class GuardTests(unittest.TestCase):
    """The read-only guard holds the step's two commands to the fixed ones.

    Sabotage, recorded when the check was written: with the branch that holds `SiteApiLog` to its
    fixed commands made to return without a check, `test_the_guard_refuses_a_changed_command` went
    red (no `NotReadOnly` was raised); with the branch restored it is green.
    """

    def test_the_fixed_commands_pass_the_guard(self) -> None:
        look.assert_read_only(look.SiteApiLog())

    def test_the_guard_refuses_a_changed_command(self) -> None:
        rogue = (look.DOCKER, "exec", look.EDGE_CADDY_CONTAINER, "cat")
        with (
            mock.patch.object(look, "SITE_API_PS_ARGV", rogue),
            self.assertRaises(look.NotReadOnly),
        ):
            look.assert_read_only(look.SiteApiLog())
        with (
            mock.patch.object(look, "CADDY_PID_ARGV", rogue),
            self.assertRaises(look.NotReadOnly),
        ):
            look.assert_read_only(look.SiteApiLog())

    def test_the_guard_is_what_refuses_the_changed_command(self) -> None:
        rogue = (look.DOCKER, "exec", look.EDGE_CADDY_CONTAINER, "cat")
        with (
            mock.patch.object(look, "SITE_API_PS_ARGV", rogue),
            mock.patch.object(look, "_assert_command", lambda argv: None),
        ):
            look.assert_read_only(look.SiteApiLog())


if __name__ == "__main__":
    unittest.main()
