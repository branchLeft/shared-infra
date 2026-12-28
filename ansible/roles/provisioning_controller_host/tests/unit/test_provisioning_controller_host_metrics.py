"""Unit tests for the step-stopped gauge the pass program writes with `--metrics`.

The gauge names the tenant and the step of each run the pass judged stopped, and clears when none
is. The program is imported as a module, and the executor is a recording stand-in handed in as the
runner, so nothing is started.
"""

import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

import provisioning_controller_pass as program

HEADER = (
    "# HELP provisioning_step_stopped Provisioning runs judged stopped, by tenant and step.\n"
    "# TYPE provisioning_step_stopped gauge\n"
)


def line(
    approval: str,
    event: str,
    *,
    key: str | None = None,
    at: str = "2026-01-01T00:00:00Z",
    reason: str | None = None,
) -> str:
    """Return one state record as the executor writes it."""
    record: dict[str, object] = {"at": at, "approvalId": approval, "event": event}
    if key is not None:
        record["key"] = key
    if reason is not None:
        record["reason"] = reason
    return json.dumps(record) + "\n"


def stamp(hours: float) -> str:
    """Return an `at` stamp this many hours after 2026-01-01T00:00Z."""
    base = datetime(2026, 1, 1, tzinfo=UTC).timestamp() + hours * 3600
    return datetime.fromtimestamp(base, UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


class Case(unittest.TestCase):
    """A directory with a ledger, a state file and a metrics file, and a recording runner."""

    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.approvals = self.root / "approvals.json"
        self.state = self.root / "run-state.jsonl"
        self.metrics = self.root / "provisioning_controller_steps.prom"
        self.settings = program.Settings(
            "/exec", "/config.json", str(self.approvals), str(self.state)
        )
        self.codes: dict[str, int] = {}
        self.appends: dict[str, str] = {}
        self.now = datetime(2026, 1, 1, 1, 0, tzinfo=UTC)
        # The executor creates the state file at the unit's umask, 0600; the program refuses it
        # otherwise, so the fixture makes it the same way.
        self.state.touch()
        self.state.chmod(0o600)

    def ledger(self, *ids: str) -> None:
        """Write a ledger holding these approvals."""
        body = {"approvals": [{"approvalId": i} for i in ids]}
        self.approvals.write_text(json.dumps(body), encoding="utf-8")
        self.approvals.chmod(0o600)

    def history(self, text: str) -> None:
        """Write the state file."""
        self.state.write_text(text, encoding="utf-8")
        self.state.chmod(0o600)

    def runner(self, argv: Sequence[str], env: dict[str, str]) -> int:
        """Answer with the code set for the approval, 0 by default, and append what it writes."""
        approval = argv[-1]
        if approval in self.appends:
            with self.state.open("a", encoding="utf-8") as handle:
                handle.write(self.appends[approval])
        return self.codes.get(approval, 0)

    def run_pass(self, metrics: str | None = None) -> tuple[int, str]:
        """Run one pass with the recording runner; return its status and what it printed."""
        out = io.StringIO()
        target = str(self.metrics) if metrics is None else metrics
        with contextlib.redirect_stdout(out):
            status = program.run_pass(
                self.settings,
                self.runner,
                clock=lambda: self.now,
                metrics=target,
            )
        return status, out.getvalue()

    def gauge(self) -> str:
        """Return the metrics file as written."""
        return self.metrics.read_text(encoding="utf-8")


class StoppedTests(Case):
    """Which runs the gauge names."""

    def test_a_stopped_step_names_its_tenant_and_step(self) -> None:
        self.ledger("appr-1")
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line(
            "appr-1", "step-failed", key="t1/drop-database", at=stamp(1), reason="x"
        )
        status, _ = self.run_pass()
        self.assertEqual(status, program.EXIT_STOPPED)
        self.assertEqual(
            self.gauge(),
            HEADER + 'provisioning_step_stopped{tenant="t1",step="drop-database"} 1\n',
        )

    def test_a_waiting_run_is_not_in_the_gauge(self) -> None:
        self.ledger("appr-1")
        self.history(line("appr-1", "attempt-failed", key="t1/create-database", at=stamp(0)))
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line(
            "appr-1", "attempt-failed", key="t1/create-database", at=stamp(1)
        )
        status, _ = self.run_pass()
        self.assertEqual(status, program.EXIT_OK)
        self.assertEqual(self.gauge(), HEADER)

    def test_two_tenants_give_two_lines(self) -> None:
        self.ledger("appr-1", "appr-2")
        self.codes = {"appr-1": 1, "appr-2": 1}
        self.appends = {
            "appr-1": line("appr-1", "step-failed", key="t1/drop-database", at=stamp(1)),
            "appr-2": line("appr-2", "step-failed", key="t2/take-final-export", at=stamp(1)),
        }
        self.run_pass()
        self.assertEqual(
            self.gauge(),
            HEADER
            + 'provisioning_step_stopped{tenant="t1",step="drop-database"} 1\n'
            + 'provisioning_step_stopped{tenant="t2",step="take-final-export"} 1\n',
        )

    def test_the_same_tenant_and_step_twice_is_one_line(self) -> None:
        self.ledger("appr-1", "appr-2")
        self.codes = {"appr-1": 1, "appr-2": 1}
        self.appends = {
            "appr-1": line("appr-1", "step-failed", key="t1/drop-database", at=stamp(1)),
            "appr-2": line("appr-2", "step-failed", key="t1/drop-database", at=stamp(1)),
        }
        self.run_pass()
        self.assertEqual(self.gauge().count("provisioning_step_stopped{"), 1)

    def test_a_stopped_run_with_no_printable_key_is_unknown(self) -> None:
        self.ledger("appr-1")
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line(
            "appr-1", "step-failed", key="t1/bad key;rm", at=stamp(1), reason="x"
        )
        self.run_pass()
        self.assertEqual(
            self.gauge(),
            HEADER + 'provisioning_step_stopped{tenant="unknown",step="unknown"} 1\n',
        )

    def test_a_stopped_run_that_wrote_nothing_is_unknown(self) -> None:
        self.ledger("appr-1")
        self.codes["appr-1"] = 1
        self.run_pass()
        self.assertEqual(
            self.gauge(),
            HEADER + 'provisioning_step_stopped{tenant="unknown",step="unknown"} 1\n',
        )

    def test_the_gauge_holds_no_approval_id_and_no_reason(self) -> None:
        marker = "MARKER-REASON-TEXT-9042"
        self.ledger("appr-secret-7")
        self.codes["appr-secret-7"] = 1
        self.appends["appr-secret-7"] = line(
            "appr-secret-7", "step-failed", key="t1/drop-database", at=stamp(1), reason=marker
        )
        self.run_pass()
        text = self.gauge()
        self.assertNotIn(marker, text)
        self.assertNotIn("appr-secret-7", text)


class ClearTests(Case):
    """The gauge clears when no run is stopped."""

    def test_a_run_that_completes_clears_the_gauge(self) -> None:
        self.ledger("appr-1")
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line("appr-1", "step-failed", key="t1/drop-database", at=stamp(1))
        self.run_pass()
        self.assertIn("provisioning_step_stopped{", self.gauge())

        self.codes["appr-1"] = 0
        self.appends["appr-1"] = line("appr-1", "run-complete", at=stamp(2))
        status, _ = self.run_pass()
        self.assertEqual(status, program.EXIT_OK)
        self.assertEqual(self.gauge(), HEADER)

    def test_an_empty_ledger_still_clears_the_gauge(self) -> None:
        self.metrics.write_text(
            HEADER + 'provisioning_step_stopped{tenant="t1",step="drop-database"} 1\n',
            encoding="utf-8",
        )
        self.ledger()
        self.run_pass()
        self.assertEqual(self.gauge(), HEADER)


class RefusalTests(Case):
    """A refused pass leaves the file alone; a metrics failure never changes the status."""

    def test_a_refused_pass_leaves_the_old_file_as_it_is(self) -> None:
        old = HEADER + 'provisioning_step_stopped{tenant="t1",step="drop-database"} 1\n'
        self.metrics.write_text(old, encoding="utf-8")
        # A ledger that names one id twice is refused before anything runs.
        body = {"approvals": [{"approvalId": "appr-1"}, {"approvalId": "appr-1"}]}
        self.approvals.write_text(json.dumps(body), encoding="utf-8")
        self.approvals.chmod(0o600)
        status, out = self.run_pass()
        self.assertEqual(status, program.EXIT_REFUSED)
        self.assertIn("pass: refused", out)
        self.assertEqual(self.gauge(), old)

    def test_a_missing_directory_keeps_the_exit_status(self) -> None:
        self.ledger("appr-1")
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line("appr-1", "step-failed", key="t1/drop-database", at=stamp(1))
        missing = str(self.root / "no-such-directory" / "steps.prom")
        status, out = self.run_pass(metrics=missing)
        self.assertEqual(status, program.EXIT_STOPPED)
        self.assertIn("pass: metrics not written (FileNotFoundError)", out)
        self.assertFalse(os.path.exists(missing))

    def test_an_unwritable_directory_keeps_the_exit_status_and_leaves_no_temporary(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("a root account can write a directory whatever its mode")
        self.ledger("appr-1")
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line("appr-1", "step-failed", key="t1/drop-database", at=stamp(1))
        folder = self.root / "closed"
        folder.mkdir()
        folder.chmod(0o500)
        self.addCleanup(folder.chmod, 0o700)
        status, out = self.run_pass(metrics=str(folder / "steps.prom"))
        self.assertEqual(status, program.EXIT_STOPPED)
        self.assertIn("pass: metrics not written (PermissionError)", out)
        self.assertEqual(os.listdir(folder), [])


class ModeTests(Case):
    """The file is readable by another account whatever the unit's umask."""

    def test_the_file_is_mode_0644_under_a_umask_of_0077(self) -> None:
        self.ledger("appr-1")
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line("appr-1", "step-failed", key="t1/drop-database", at=stamp(1))
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)
        self.run_pass()
        self.assertEqual(self.metrics.stat().st_mode & 0o777, 0o644)


class CommandLineTests(Case):
    """The metrics path is optional, and when given it is absolute."""

    def test_a_relative_metrics_path_is_refused(self) -> None:
        argv = [
            "--program", "/exec", "--config", "/c", "--approvals", "/a",
            "--state", "/s", "--metrics", "steps.prom",
        ]  # fmt: skip
        self.assertEqual(program.main(argv), program.EXIT_REFUSED)


class TimeoutAndKillTests(Case):
    """A hung run is named; a pass killed part way keeps the lines it has written."""

    def test_a_timed_out_run_names_its_tenant_and_step(self) -> None:
        self.ledger("appr-1")

        def hung(argv: Sequence[str], env: dict[str, str]) -> int:
            with self.state.open("a", encoding="utf-8") as handle:
                handle.write(line("appr-1", "step-failed", key="t1/drop-database", at=stamp(1)))
            raise subprocess.TimeoutExpired(list(argv), program.RUN_TIMEOUT_SECONDS)

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = program.run_pass(
                self.settings, hung, clock=lambda: self.now, metrics=str(self.metrics)
            )
        self.assertEqual(status, program.EXIT_STOPPED)
        self.assertEqual(
            self.gauge(),
            HEADER + 'provisioning_step_stopped{tenant="t1",step="drop-database"} 1\n',
        )

    def test_a_run_that_hung_before_it_wrote_anything_is_named_by_its_last_record(self) -> None:
        self.ledger("appr-1")
        self.history(line("appr-1", "step-failed", key="t1/drop-database", at=stamp(0)))

        def hung(argv: Sequence[str], env: dict[str, str]) -> int:
            raise subprocess.TimeoutExpired(list(argv), program.RUN_TIMEOUT_SECONDS)

        with contextlib.redirect_stdout(io.StringIO()):
            program.run_pass(self.settings, hung, clock=lambda: self.now, metrics=str(self.metrics))
        self.assertEqual(
            self.gauge(),
            HEADER + 'provisioning_step_stopped{tenant="t1",step="drop-database"} 1\n',
        )

    def test_a_pass_killed_after_the_second_of_three_runs_keeps_their_lines(self) -> None:
        self.ledger("appr-1", "appr-2", "appr-3")
        # The third run was stopped on an earlier pass: its line and its record are both there.
        self.history(line("appr-3", "step-failed", key="t3/take-final-export", at=stamp(0)))
        self.metrics.write_text(
            HEADER + 'provisioning_step_stopped{tenant="t3",step="take-final-export"} 1\n',
            encoding="utf-8",
        )
        self.codes = {"appr-1": 1, "appr-2": 1}
        self.appends = {
            "appr-1": line("appr-1", "step-failed", key="t1/drop-database", at=stamp(1)),
            "appr-2": line("appr-2", "step-failed", key="t2/drop-database", at=stamp(1)),
        }

        def killed_third(argv: Sequence[str], env: dict[str, str]) -> int:
            if argv[-1] == "appr-3":
                raise KeyboardInterrupt
            return self.runner(argv, env)

        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(KeyboardInterrupt):
            program.run_pass(
                self.settings, killed_third, clock=lambda: self.now, metrics=str(self.metrics)
            )
        self.assertEqual(
            self.gauge(),
            HEADER
            + 'provisioning_step_stopped{tenant="t1",step="drop-database"} 1\n'
            + 'provisioning_step_stopped{tenant="t2",step="drop-database"} 1\n'
            + 'provisioning_step_stopped{tenant="t3",step="take-final-export"} 1\n',
        )

    def test_a_run_that_got_past_its_step_loses_its_line(self) -> None:
        self.ledger("appr-1")
        self.history(line("appr-1", "step-failed", key="t1/drop-database", at=stamp(0)))
        self.metrics.write_text(
            HEADER + 'provisioning_step_stopped{tenant="t1",step="drop-database"} 1\n',
            encoding="utf-8",
        )
        self.codes["appr-1"] = 0
        self.appends["appr-1"] = line("appr-1", "run-complete", at=stamp(1))
        self.run_pass()
        self.assertEqual(self.gauge(), HEADER)

    def test_a_malformed_old_file_gives_no_line_and_no_crash(self) -> None:
        self.ledger("appr-1")
        self.metrics.write_bytes(
            b"\xff\xfe garbage\n"
            b'provisioning_step_stopped{tenant="t1",step="x"} 1 extra\n'
            b'provisioning_step_stopped{tenant="t 1",step="drop-database"} 1\n'
        )
        self.codes["appr-1"] = 0
        self.appends["appr-1"] = line("appr-1", "run-complete", at=stamp(1))
        status, _ = self.run_pass()
        self.assertEqual(status, program.EXIT_OK)
        self.assertEqual(self.gauge(), HEADER)


if __name__ == "__main__":
    unittest.main()
