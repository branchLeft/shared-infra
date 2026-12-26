"""Unit tests for the tenant metrics reader: what it copies, what it refuses, and what it removes.

The program is read from files/ and run on a temporary tree that stands in for Docker's volume
directory, so these tests need no host and no Docker. They prove the no-follow rule, the label
rule (compared after parsing), the read limit, the refusal and stale-output rules, the atomic
write, and that the series list equals the monitoring's own list.
"""

import importlib.util
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from unittest import mock

ROLE = Path(__file__).resolve().parents[2]
PROGRAM = ROLE / "files" / "branchleft_tenant_metrics_reader.py"
REPO = Path(__file__).resolve().parents[5]
CROSSCHECK = REPO / "hetzner" / "monitoring" / "metricCrosscheck.ts"

SERIES_OK = 'scanning_storage_unconfigured_instances{tenant="blog"} 0\n'


def load_program() -> ModuleType:
    spec = importlib.util.spec_from_file_location("branchleft_tenant_metrics_reader", PROGRAM)
    if spec is None or spec.loader is None:
        raise ImportError(str(PROGRAM))
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


PROG = load_program()


class Tree:
    """A stand-in for Docker's volume directory: ghost-<slug>-metrics/_data/scanner.prom."""

    def __init__(self, root: Path, outside: Path) -> None:
        self.root = root
        self.outside = outside

    def data(self, slug: str) -> Path:
        directory = self.root / f"ghost-{slug}-metrics" / "_data"
        directory.mkdir(parents=True, exist_ok=True)
        return directory

    def put(self, slug: str, text: str | bytes) -> Path:
        path = self.data(slug) / "scanner.prom"
        if isinstance(text, bytes):
            path.write_bytes(text)
        else:
            path.write_text(text, encoding="utf-8")
        return path


class ReaderTest(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        base = Path(self._dir.name)
        self.tree = Tree(base / "volumes", base / "outside")
        self.tree.root.mkdir()
        self.tree.outside.mkdir()
        self.out = base / "exporter"
        self.out.mkdir()

    def tearDown(self) -> None:
        self._dir.cleanup()

    def run_reader(self) -> tuple[int, list[str]]:
        result: tuple[int, list[str]] = PROG.run(self.tree.root, self.out, 1_700_000_000.0)
        return result

    def tenant_text(self, slug: str) -> str:
        return (self.out / f"{slug}.prom").read_text(encoding="utf-8")

    def assertNoSeries(self, slug: str) -> None:  # noqa: N802
        self.assertFalse((self.out / f"{slug}.prom").exists())


class DesignFixtures(ReaderTest):
    def test_held_stuck_is_exported_so_its_alert_can_fire(self) -> None:
        self.tree.put("blog", 'scanning_storage_held_stuck{tenant="blog"} 1\n')
        self.run_reader()
        self.assertIn('scanning_storage_held_stuck{tenant="blog"} 1.0', self.tenant_text("blog"))

    def test_four_fixtures_keep_only_the_valid_blog_file(self) -> None:
        self.tree.put(
            "blog",
            SERIES_OK
            + 'scanning_storage_uploads_refused_total{tenant="blog",reason="verdict"} 2\n',
        )
        self.tree.put("news", 'scanning_storage_unconfigured_instances{tenant="blog"} 9\n')
        link = self.tree.outside / "outside.prom"
        link.write_text(
            'scanning_storage_unconfigured_instances{tenant="link"} 0\n', encoding="utf-8"
        )
        data = self.tree.data("link")
        os.symlink(link, data / "scanner.prom")
        self.tree.put(
            "big", 'scanning_storage_unconfigured_instances{tenant="big"} 1\n' + "# x\n" * 70000
        )

        written, notes = self.run_reader()

        self.assertEqual(written, 1)
        self.assertEqual(
            sorted(p.name for p in self.out.glob("*.prom")), ["blog.prom", "reader.prom"]
        )
        text = self.tenant_text("blog")
        for line in text.splitlines():
            if line and not line.startswith("#"):
                self.assertIn('tenant="blog"', line)
        self.assertNotIn("} 9", text)
        self.assertTrue(any("news: refused" in note for note in notes))
        self.assertTrue(any("link: refused" in note for note in notes))
        self.assertTrue(any("big: refused" in note for note in notes))


class Refusals(ReaderTest):
    def test_hard_link_is_refused(self) -> None:
        path = self.tree.put("blog", SERIES_OK)
        os.link(path, self.tree.outside / "other.prom")
        self.run_reader()
        self.assertNoSeries("blog")

    def test_fifo_is_refused_without_blocking(self) -> None:
        os.mkfifo(self.tree.data("blog") / "scanner.prom")
        _, notes = self.run_reader()
        self.assertNoSeries("blog")
        self.assertTrue(any("blog: refused" in note for note in notes))

    def test_symlink_to_a_valid_file_for_its_own_slug_is_refused(self) -> None:
        # The target passes every rule except the link itself, so only the no-follow check
        # refuses it.
        target = self.tree.outside / "scanner.prom"
        target.write_text(
            'scanning_storage_unconfigured_instances{tenant="blog"} 0\n', encoding="utf-8"
        )
        os.symlink(target, self.tree.data("blog") / "scanner.prom")
        self.run_reader()
        self.assertNoSeries("blog")

    def test_directory_named_as_the_file_is_refused(self) -> None:
        (self.tree.data("blog") / "scanner.prom").mkdir()
        self.run_reader()
        self.assertNoSeries("blog")

    def test_symlinked_volume_directory_is_refused(self) -> None:
        real = self.tree.outside / "vol"
        (real / "_data").mkdir(parents=True)
        (real / "_data" / "scanner.prom").write_text(SERIES_OK, encoding="utf-8")
        os.symlink(real, self.tree.root / "ghost-blog-metrics")
        self.run_reader()
        self.assertNoSeries("blog")

    def test_invalid_utf8_is_refused(self) -> None:
        self.tree.put("blog", b'scanning_storage_unconfigured_instances{tenant="blog"} \xff\n')
        self.run_reader()
        self.assertNoSeries("blog")

    def test_a_non_sample_line_is_refused(self) -> None:
        self.tree.put("blog", SERIES_OK + "this is not a sample\n")
        self.run_reader()
        self.assertNoSeries("blog")

    def test_an_other_comment_is_refused(self) -> None:
        self.tree.put("blog", "# a plain comment\n" + SERIES_OK)
        self.run_reader()
        self.assertNoSeries("blog")

    def test_a_growing_file_is_refused(self) -> None:
        path = self.tree.put("blog", SERIES_OK)
        real_read = os.read

        def growing_read(fd: int, count: int) -> bytes:
            with path.open("a", encoding="utf-8") as handle:
                handle.write("# HELP scanning_storage_held_stuck x\n")
            return real_read(fd, count)

        with mock.patch.object(PROG.os, "read", growing_read):
            self.run_reader()
        self.assertNoSeries("blog")

    def test_a_refused_file_is_refused_whole_even_with_valid_lines(self) -> None:
        self.tree.put("blog", SERIES_OK + "bad line here\n")
        self.run_reader()
        self.assertNoSeries("blog")

    def test_the_reserved_slug_cannot_overwrite_the_heartbeat(self) -> None:
        self.tree.put("reader", 'scanning_storage_unconfigured_instances{tenant="reader"} 0\n')
        self.run_reader()
        heartbeat = (self.out / "reader.prom").read_text(encoding="utf-8")
        self.assertIn(
            "branchleft_tenant_metrics_reader_run_timestamp_seconds 1700000000.000", heartbeat
        )
        self.assertNotIn("scanning_storage", heartbeat)


def replace_by_rename(path: Path, text: str) -> None:
    """Replace a file the way the site does: write a new file beside it, then rename it over."""
    fresh = path.with_name("scanner.prom.fresh")
    fresh.write_text(text, encoding="utf-8")
    os.replace(fresh, path)


class RenameRace(ReaderTest):
    def test_a_rename_between_the_read_and_the_last_check_is_retried(self) -> None:
        path = self.tree.put("blog", SERIES_OK)
        real_fstat = os.fstat
        calls = {"n": 0}

        def rename_before_second_check(fd: int) -> os.stat_result:
            calls["n"] += 1
            if calls["n"] == 2:
                replace_by_rename(
                    path, 'scanning_storage_unconfigured_instances{tenant="blog"} 7\n'
                )
            return real_fstat(fd)

        with mock.patch.object(PROG.os, "fstat", rename_before_second_check):
            self.run_reader()
        self.assertIn("} 7", self.tenant_text("blog"))
        self.assertEqual(calls["n"], 4)

    def test_a_file_unlinked_before_the_first_check_is_retried(self) -> None:
        path = self.tree.put("blog", SERIES_OK)
        real_fstat = os.fstat
        calls = {"n": 0}

        def rename_before_first_check(fd: int) -> os.stat_result:
            calls["n"] += 1
            if calls["n"] == 1:
                replace_by_rename(
                    path, 'scanning_storage_unconfigured_instances{tenant="blog"} 8\n'
                )
            return real_fstat(fd)

        with mock.patch.object(PROG.os, "fstat", rename_before_first_check):
            self.run_reader()
        self.assertIn("} 8", self.tenant_text("blog"))

    def test_a_file_replaced_on_every_try_is_refused_after_three_tries(self) -> None:
        path = self.tree.put("blog", SERIES_OK)
        real_fstat = os.fstat
        calls = {"n": 0}

        def rename_before_every_check(fd: int) -> os.stat_result:
            calls["n"] += 1
            replace_by_rename(path, SERIES_OK)
            return real_fstat(fd)

        with mock.patch.object(PROG.os, "fstat", rename_before_every_check):
            self.run_reader()
        self.assertNoSeries("blog")
        self.assertEqual(calls["n"], PROG.READ_ATTEMPTS)
        self.assertIn(
            'branchleft_tenant_metrics_file_state{tenant="blog",state="refused"} 1',
            self.state_text(),
        )

    def test_a_hard_link_is_refused_at_once_without_a_retry(self) -> None:
        path = self.tree.put("blog", SERIES_OK)
        os.link(path, self.tree.outside / "other.prom")
        with mock.patch.object(PROG, "read_pinned", wraps=PROG.read_pinned) as spy:
            self.run_reader()
        self.assertEqual(spy.call_count, 1)
        self.assertNoSeries("blog")

    def state_text(self) -> str:
        return (self.out / "reader.prom").read_text(encoding="utf-8")


class StateGauge(ReaderTest):
    def state_text(self) -> str:
        return (self.out / "reader.prom").read_text(encoding="utf-8")

    def test_each_volume_has_one_state_series_named_by_its_volume(self) -> None:
        self.tree.put("blog", SERIES_OK)
        self.tree.data("news")  # a volume with no metrics file yet
        os.symlink(self.tree.outside / "nowhere.prom", self.tree.data("link") / "scanner.prom")
        self.run_reader()
        text = self.state_text()
        self.assertIn('branchleft_tenant_metrics_file_state{tenant="blog",state="ok"} 1', text)
        self.assertIn('branchleft_tenant_metrics_file_state{tenant="news",state="missing"} 1', text)
        self.assertIn('branchleft_tenant_metrics_file_state{tenant="link",state="refused"} 1', text)
        self.assertEqual(text.count("branchleft_tenant_metrics_file_state{"), 3)

    def test_a_bad_line_leaves_a_refused_series_and_no_tenant_file(self) -> None:
        self.tree.put("blog", SERIES_OK + "bad line\n")
        self.run_reader()
        self.assertIn(
            'branchleft_tenant_metrics_file_state{tenant="blog",state="refused"} 1',
            self.state_text(),
        )
        self.assertNoSeries("blog")

    def test_the_slug_comes_from_the_volume_not_the_file(self) -> None:
        self.tree.put("blog", 'scanning_storage_unconfigured_instances{tenant="news"} 0\n')
        self.run_reader()
        text = self.state_text()
        self.assertIn('{tenant="blog",state="refused"} 1', text)
        self.assertNotIn('tenant="news"', text)


BAD_PAYLOADS = {
    "label_starting_with_two_underscores": SERIES_OK.replace("} 0", ',__x="1"} 0'),
    "unknown_label": 'scanning_storage_unconfigured_instances{tenant="blog",host="a"} 0\n',
    "unknown_label_on_refused_uploads": (
        'scanning_storage_uploads_refused_total{tenant="blog",kind="x"} 1\n'
    ),
    "allowed_label_missing": 'scanning_storage_uploads_refused_total{tenant="blog"} 1\n',
    "nan_value": 'scanning_storage_unconfigured_instances{tenant="blog"} NaN\n',
    "infinite_value": 'scanning_storage_unconfigured_instances{tenant="blog"} +Inf\n',
    "negative_value": 'scanning_storage_unconfigured_instances{tenant="blog"} -1\n',
    "over_long_line": "# HELP scanning_storage_unconfigured_instances "
    + "x" * 1100
    + "\n"
    + SERIES_OK,
    "duplicate_series": SERIES_OK + 'scanning_storage_unconfigured_instances{tenant="blog"} 1\n',
    "twenty_thousand_digits": 'scanning_storage_unconfigured_instances{tenant="blog"} '
    + "1" * 20000
    + "x\n",
}


class Hardening(ReaderTest):
    def test_a_label_name_starting_with_two_underscores_refuses_the_file(self) -> None:
        self.tree.put("blog", BAD_PAYLOADS["label_starting_with_two_underscores"])
        self.run_reader()
        self.assertNoSeries("blog")

    def test_an_unknown_label_refuses_the_file(self) -> None:
        for key in ("unknown_label", "unknown_label_on_refused_uploads"):
            with self.subTest(key=key):
                self.tree.put("blog", BAD_PAYLOADS[key])
                self.run_reader()
                self.assertNoSeries("blog")

    def test_an_allowed_label_that_is_missing_refuses_the_file(self) -> None:
        self.tree.put("blog", BAD_PAYLOADS["allowed_label_missing"])
        self.run_reader()
        self.assertNoSeries("blog")

    def test_the_output_line_is_built_from_the_parsed_values(self) -> None:
        self.tree.put(
            "blog",
            'scanning_storage_uploads_refused_total{reason="verdict",tenant="blog"} 2 '
            "1700000000000\n",
        )
        self.run_reader()
        self.assertIn(
            'scanning_storage_uploads_refused_total{tenant="blog",reason="verdict"} 2.0',
            self.tenant_text("blog"),
        )
        self.assertNotIn("1700000000000", self.tenant_text("blog"))

    def test_a_number_node_exporter_would_refuse_refuses_the_file(self) -> None:
        for key in ("nan_value", "infinite_value", "negative_value"):
            with self.subTest(key=key):
                self.tree.put("blog", BAD_PAYLOADS[key])
                self.run_reader()
                self.assertNoSeries("blog")

    def test_twenty_thousand_digits_then_x_is_refused_within_a_second(self) -> None:
        import time

        self.tree.put("blog", BAD_PAYLOADS["twenty_thousand_digits"])
        started = time.monotonic()
        self.run_reader()
        elapsed = time.monotonic() - started
        self.assertNoSeries("blog")
        self.assertLess(elapsed, 1.0)

    def test_an_over_long_line_refuses_the_file(self) -> None:
        self.tree.put("blog", BAD_PAYLOADS["over_long_line"])
        self.run_reader()
        self.assertNoSeries("blog")

    def test_too_many_lines_refuses_the_file(self) -> None:
        self.tree.put("blog", SERIES_OK + "\n" * 5000)
        self.run_reader()
        self.assertNoSeries("blog")

    def test_a_duplicate_series_in_one_file_refuses_the_file(self) -> None:
        self.tree.put("blog", BAD_PAYLOADS["duplicate_series"])
        self.run_reader()
        self.assertNoSeries("blog")

    def test_a_good_site_next_to_each_bad_one_is_still_copied(self) -> None:
        for key, payload in BAD_PAYLOADS.items():
            with self.subTest(key=key):
                self.tree.put("blog", SERIES_OK)
                self.tree.put("news", payload.replace('tenant="blog"', 'tenant="news"'))
                self.run_reader()
                self.assertTrue((self.out / "blog.prom").exists())
                self.assertFalse((self.out / "news.prom").exists())
                shutil.rmtree(self.tree.root / "ghost-news-metrics")
                (self.out / "blog.prom").unlink()

    def test_an_unexpected_error_at_one_site_does_not_stop_the_next(self) -> None:
        self.tree.put("blog", SERIES_OK)
        self.tree.put("news", SERIES_OK.replace("blog", "news"))
        real_read_site = PROG.read_site

        def failing_for_news(root_fd: int, volume: str) -> bytes:
            if volume == "ghost-news-metrics":
                message = "an unexpected failure at one site"
                raise RuntimeError(message)
            data: bytes = real_read_site(root_fd, volume)
            return data

        with mock.patch.object(PROG, "read_site", failing_for_news):
            self.run_reader()
        self.assertTrue((self.out / "blog.prom").exists())
        self.assertIn(
            "branchleft_tenant_metrics_reader_run_timestamp_seconds",
            (self.out / "reader.prom").read_text(encoding="utf-8"),
        )


class NoDocker(ReaderTest):
    def test_a_host_with_no_volumes_root_has_no_series_and_still_writes_its_heartbeat(self) -> None:
        self.tree.put("blog", SERIES_OK)
        self.run_reader()
        shutil.rmtree(self.tree.root)
        written, _ = self.run_reader()
        self.assertEqual(written, 0)
        self.assertNoSeries("blog")
        heartbeat = (self.out / "reader.prom").read_text(encoding="utf-8")
        self.assertIn(
            "branchleft_tenant_metrics_reader_run_timestamp_seconds 1700000000.000", heartbeat
        )


class LabelRule(ReaderTest):
    def test_a_different_tenant_label_is_refused(self) -> None:
        self.tree.put("blog", 'scanning_storage_unconfigured_instances{tenant="news"} 0\n')
        self.run_reader()
        self.assertNoSeries("blog")

    def test_a_second_tenant_label_is_refused(self) -> None:
        self.tree.put(
            "blog", 'scanning_storage_unconfigured_instances{tenant="blog",tenant="news"} 0\n'
        )
        self.run_reader()
        self.assertNoSeries("blog")

    def test_a_missing_tenant_label_is_refused(self) -> None:
        self.tree.put("blog", "scanning_storage_unconfigured_instances 0\n")
        self.run_reader()
        self.assertNoSeries("blog")

    def test_text_that_looks_like_the_label_inside_a_value_does_not_pass(self) -> None:
        self.tree.put(
            "blog",
            'scanning_storage_unconfigured_instances{tenant="news",note="tenant=\\"blog\\""} 0\n',
        )
        self.run_reader()
        self.assertNoSeries("blog")

    def test_escapes_are_read_and_written_back_correctly(self) -> None:
        self.tree.put(
            "blog",
            'scanning_storage_uploads_refused_total{tenant="blog",reason="a\\"b\\\\c"} 1\n',
        )
        self.run_reader()
        self.assertIn('reason="a\\"b\\\\c"', self.tenant_text("blog"))

    def test_an_unknown_escape_is_refused(self) -> None:
        self.tree.put("blog", 'scanning_storage_unconfigured_instances{tenant="b\\tog"} 0\n')
        self.run_reader()
        self.assertNoSeries("blog")


class StaleOutput(ReaderTest):
    def test_a_refused_file_removes_yesterdays_output(self) -> None:
        path = self.tree.put("blog", SERIES_OK)
        self.run_reader()
        self.assertTrue((self.out / "blog.prom").exists())
        path.unlink()
        os.symlink(self.tree.outside / "x.prom", path)
        self.run_reader()
        self.assertNoSeries("blog")

    def test_a_missing_file_removes_yesterdays_output(self) -> None:
        path = self.tree.put("blog", SERIES_OK)
        self.run_reader()
        path.unlink()
        self.run_reader()
        self.assertNoSeries("blog")

    def test_a_gone_volume_removes_only_the_files_the_reader_wrote(self) -> None:
        self.tree.put("blog", SERIES_OK)
        self.run_reader()
        (self.out / "hand.prom").write_text("# made by someone else\n", encoding="utf-8")
        os.symlink(self.tree.outside, self.out / "news.prom")
        shutil.rmtree(self.tree.root)
        self.tree.root.mkdir()
        self.run_reader()
        self.assertNoSeries("blog")
        self.assertTrue((self.out / "hand.prom").exists())
        self.assertTrue((self.out / "news.prom").is_symlink())

    def test_the_heartbeat_is_written_with_no_tenant_label(self) -> None:
        self.run_reader()
        heartbeat = (self.out / "reader.prom").read_text(encoding="utf-8")
        self.assertNotIn("tenant=", heartbeat)
        self.assertIn(
            "branchleft_tenant_metrics_reader_run_timestamp_seconds 1700000000.000", heartbeat
        )


class Shape(ReaderTest):
    def test_only_listed_series_are_kept(self) -> None:
        self.tree.put(
            "blog",
            SERIES_OK
            + 'scanning_storage_held_uploads{tenant="blog"} 4\n'
            + "# HELP scanning_storage_unconfigured_instances Adapter instances.\n"
            + "# TYPE scanning_storage_unconfigured_instances gauge\n",
        )
        self.run_reader()
        text = self.tenant_text("blog")
        self.assertIn('scanning_storage_unconfigured_instances{tenant="blog"} 0', text)
        self.assertNotIn("held_uploads", text)

    def test_a_duplicate_series_is_refused(self) -> None:
        self.tree.put("blog", SERIES_OK + SERIES_OK)
        self.run_reader()
        self.assertNoSeries("blog")

    def test_the_output_is_replaced_atomically_and_is_mode_0644(self) -> None:
        self.tree.put("blog", SERIES_OK)
        self.run_reader()
        mode = (self.out / "blog.prom").stat().st_mode & 0o777
        self.assertEqual(mode, 0o644)
        self.assertEqual([p.name for p in self.out.iterdir() if p.name.endswith(".tmp")], [])


class SeriesListParity(unittest.TestCase):
    def test_the_program_list_equals_the_monitoring_list(self) -> None:
        text = CROSSCHECK.read_text(encoding="utf-8")
        block = text.split("export const EXTERNAL_METRICS", 1)[1].split("\n};", 1)[0]
        # The reader's own two names are listed beside the adapter's five, so the rule that reads
        # them is covered by the same list.
        names = set(
            re.findall(
                r"^\s{2}((?:scanning_storage_|branchleft_tenant_metrics_)[a-z_]+):",
                block,
                re.MULTILINE,
            )
        )
        expected = set(PROG.SERIES) | {PROG.HEARTBEAT_METRIC, PROG.STATE_METRIC}
        self.assertEqual(names, expected)
        self.assertEqual(len(names), 9)


class RealAdapterOutput(unittest.TestCase):
    """The adapter's own full render, with every series present, read by the reader.

    The fixture is generated once from ScannerMetrics.render() in the adapter's metrics module and
    committed. Its first line names that source and is not part of the exposition.
    """

    FIXTURE = ROLE / "tests" / "unit" / "fixtures" / "scanning_storage_render.txt"
    SLUG = "fixture-town"
    TENANT = ("tenant", "fixture-town")

    def setUp(self) -> None:
        lines = self.FIXTURE.read_text(encoding="utf-8").split("\n")
        self.assertTrue(lines[0].startswith("# source:"))
        self.body = "\n".join(lines[1:])

    def test_every_series_the_reader_exports_is_in_the_real_output(self) -> None:
        present = {
            line.split("{")[0].split(" ")[0]
            for line in self.body.split("\n")
            if line and not line.startswith("#")
        }
        self.assertEqual(sorted(set(PROG.SERIES) - present), [])

    def test_each_exported_series_comes_out_with_the_right_number(self) -> None:
        kept = PROG.parse_text(self.body, self.SLUG)
        got = {(sample.name, sample.labels): sample.value for sample in kept}
        t = self.TENANT
        expected = {
            ("scanning_storage_freeze_incomplete_total", (t,)): 1.0,
            ("scanning_storage_held_stuck", (t,)): 0.0,
            ("scanning_storage_metrics_written_timestamp_seconds", (t,)): 1700000000.0,
            ("scanning_storage_reporting_clock_started_timestamp_seconds", (t,)): 1700000000.0,
            ("scanning_storage_unconfigured_instances", (t,)): 1.0,
            ("scanning_storage_uploads_refused_total", (t, ("reason", "unconfigured"))): 1.0,
            ("scanning_storage_uploads_refused_total", (t, ("reason", "verdict"))): 0.0,
            ("scanning_storage_uploads_refused_total", (t, ("reason", "sealed"))): 0.0,
            ("scanning_storage_uploads_refused_total", (t, ("reason", "video-audio"))): 1.0,
            ("scanning_storage_verdict_errors_total", (t, ("kind", "timeout"))): 1.0,
            ("scanning_storage_verdict_errors_total", (t, ("kind", "error"))): 0.0,
        }
        self.assertEqual(got, expected)


if __name__ == "__main__":
    unittest.main()
