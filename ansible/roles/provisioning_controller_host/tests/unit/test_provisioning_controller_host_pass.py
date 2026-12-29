"""Unit tests for the pass program: which approvals it runs, and which it never runs again.

Each control that a test names was run red on a sabotaged copy and green on the file as shipped
(the pull request records both). The program is imported as a module, and the executor is a
recording stand-in handed in as the runner, so nothing is started.
"""

import contextlib
import io
import json
import os
import stat
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

import provisioning_controller_pass as program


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


def at(hours: float) -> str:
    """Return the `at` stamp of a record written this many hours after 2026-01-01T00:00Z."""
    stamp = datetime(2026, 1, 1, tzinfo=UTC).timestamp() + hours * 3600
    return datetime.fromtimestamp(stamp, UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


class Case(unittest.TestCase):
    """A directory with a ledger and a state file, and a runner that records its calls."""

    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.approvals = self.root / "approvals.json"
        self.state = self.root / "run-state.jsonl"
        self.settings = program.Settings(
            "/exec", "/config.json", str(self.approvals), str(self.state)
        )
        self.calls: list[list[str]] = []
        self.codes: dict[str, int] = {}
        # What the executor appends to the state file when it is run, by approval id.
        self.appends: dict[str, str] = {}
        # The pass's clock. A test moves it to set how long a step has waited.
        self.now = datetime(2026, 1, 1, 1, 0, tzinfo=UTC)

    def ledger(self, *ids: str, mode: int = 0o600) -> None:
        """Write a ledger holding these approvals."""
        body = {"approvals": [{"approvalId": i} for i in ids]}
        self.approvals.write_text(json.dumps(body), encoding="utf-8")
        self.approvals.chmod(mode)

    def history(self, text: str, mode: int = 0o600) -> None:
        """Write the state file."""
        self.state.write_text(text, encoding="utf-8")
        self.state.chmod(mode)

    def runner(self, argv: Sequence[str], env: dict[str, str]) -> int:
        """Record the call and answer with the code set for its approval, 0 by default."""
        self.assertEqual(env, {"PATH": program.FIXED_PATH})
        self.calls.append(list(argv))
        if argv[-1] in self.appends:
            with self.state.open("a", encoding="utf-8") as handle:
                handle.write(self.appends[argv[-1]])
        return self.codes.get(argv[-1], 0)

    def run_pass(self) -> int:
        """Run one pass with the recording runner and the test's clock."""
        return program.run_pass(self.settings, self.runner, clock=lambda: self.now)


class PendingTests(Case):
    """Which approvals a pass runs."""

    def test_no_ledger_is_a_clean_pass_that_runs_nothing(self) -> None:
        self.assertEqual(self.run_pass(), program.EXIT_OK)
        self.assertEqual(self.calls, [])

    def test_an_empty_ledger_is_a_clean_pass_that_runs_nothing(self) -> None:
        self.ledger()
        self.assertEqual(self.run_pass(), program.EXIT_OK)
        self.assertEqual(self.calls, [])

    def test_a_recorded_approval_is_run_with_its_id_and_nothing_typed(self) -> None:
        self.ledger("appr-1")
        self.assertEqual(self.run_pass(), program.EXIT_OK)
        self.assertEqual(
            self.calls, [["/exec", "--config", "/config.json", "--approval-id", "appr-1"]]
        )

    def test_a_complete_approval_is_never_run_again(self) -> None:
        """The guard: a run-complete record takes an approval out of the pass."""
        self.ledger("appr-1", "appr-2")
        self.history(line("appr-1", "run-complete"))
        self.assertEqual(self.run_pass(), program.EXIT_OK)
        self.assertEqual([c[-1] for c in self.calls], ["appr-2"])

    def test_an_approval_whose_hosts_report_it_finished_is_never_run_again(self) -> None:
        """The restore guard: a run record restored to an earlier minute lacks run-complete, so
        the hosts that report the work finished take the approval out of the pass, and it stops."""
        self.ledger("appr-1", "appr-2")
        self.history("")
        status = program.run_pass(
            self.settings,
            self.runner,
            clock=lambda: self.now,
            hosts_finished=lambda: {"appr-1"},
        )
        self.assertEqual([c[-1] for c in self.calls], ["appr-2"])
        self.assertEqual(status, program.EXIT_STOPPED)

    def test_an_approval_that_only_started_or_halted_is_run_again(self) -> None:
        self.ledger("appr-1", "appr-2")
        self.history(line("appr-1", "run-halted") + line("appr-2", "step-started"))
        self.run_pass()
        self.assertEqual([c[-1] for c in self.calls], ["appr-1", "appr-2"])

    def test_a_torn_last_line_is_ignored_as_the_executor_ignores_it(self) -> None:
        self.ledger("appr-1")
        self.history(line("appr-1", "run-complete")[:-1])
        self.run_pass()
        self.assertEqual([c[-1] for c in self.calls], ["appr-1"])

    def test_a_stopped_run_ends_the_pass_with_a_failure_and_the_others_still_run(self) -> None:
        self.ledger("appr-1", "appr-2")
        self.codes["appr-1"] = 1
        self.assertEqual(self.run_pass(), program.EXIT_STOPPED)
        self.assertEqual([c[-1] for c in self.calls], ["appr-1", "appr-2"])

    def test_a_program_that_cannot_be_started_is_its_own_status(self) -> None:
        self.ledger("appr-1")

        def missing(argv: Sequence[str], env: dict[str, str]) -> int:
            raise FileNotFoundError(argv[0])

        self.assertEqual(program.run_pass(self.settings, missing), program.EXIT_NOT_STARTED)

    def test_a_run_that_times_out_is_a_stopped_run(self) -> None:
        self.ledger("appr-1")

        def slow(argv: Sequence[str], env: dict[str, str]) -> int:
            raise subprocess.TimeoutExpired(list(argv), 1)

        self.assertEqual(program.run_pass(self.settings, slow), program.EXIT_STOPPED)


class RefusalTests(Case):
    """Files the pass will not act on."""

    def refused(self) -> None:
        """Run a pass and require it to refuse and to run nothing."""
        self.assertEqual(self.run_pass(), program.EXIT_REFUSED)
        self.assertEqual(self.calls, [])

    def test_a_ledger_others_can_write(self) -> None:
        self.ledger("appr-1", mode=0o666)
        self.refused()

    def test_a_ledger_that_is_a_link(self) -> None:
        real = self.root / "real.json"
        real.write_text('{"approvals": []}', encoding="utf-8")
        self.approvals.symlink_to(real)
        self.refused()

    def test_a_ledger_that_is_not_json_or_has_no_list(self) -> None:
        for text in ("not json", "[]", '{"approvals": 3}', '{"approvals": [3]}'):
            with self.subTest(text):
                self.approvals.write_text(text, encoding="utf-8")
                self.approvals.chmod(0o600)
                self.refused()

    def test_an_approval_id_the_executor_would_refuse(self) -> None:
        for bad in ("", "-x", "a b", "a/b", "x" * 129, "line\nbreak"):
            with self.subTest(bad):
                self.ledger(bad)
                self.refused()

    def test_an_id_twice(self) -> None:
        self.ledger("appr-1", "appr-1")
        self.refused()

    def test_a_state_file_other_users_can_read(self) -> None:
        self.ledger("appr-1")
        self.history(line("appr-1", "run-complete"), mode=0o644)
        self.refused()

    def test_a_damaged_state_file_stops_every_run(self) -> None:
        self.ledger("appr-1")
        self.history("not json\n")
        self.refused()

    def test_a_fifo_in_the_ledger_place_does_not_hang_the_pass(self) -> None:
        os.mkfifo(self.approvals)
        self.assertTrue(stat.S_ISFIFO(self.approvals.stat().st_mode))
        self.refused()

    def test_a_ledger_that_is_too_big(self) -> None:
        self.approvals.write_text(" " * (program.MAX_FILE_BYTES + 1), encoding="utf-8")
        self.approvals.chmod(0o600)
        self.refused()

    def test_the_refusal_names_a_code_and_a_path_and_no_content(self) -> None:
        self.approvals.write_text(
            '{"approvals": [{"approvalId": "PLANTED-TEXT"}]', encoding="utf-8"
        )
        self.approvals.chmod(0o600)
        with self.assertRaises(program.RefusalError) as caught:
            program.pending(self.settings)
        self.assertNotIn("PLANTED-TEXT", str(caught.exception))
        self.assertEqual(str(caught.exception), f"E-LEDGER-FORM: {self.approvals}")


class WaitingTests(Case):
    """A run that exits 1 is waiting or stopped by the state file it writes, never by its status."""

    def waiting_step(self, approval: str = "appr-1", start: float = 0) -> None:
        """A step that failed its first attempt at `start` hours and is still waiting."""
        self.ledger(approval)
        self.history(
            line(approval, "attempt-failed", key="t1/create-database", at=at(start), reason="x")
        )

    def test_waiting_only_ends_the_pass_with_ok(self) -> None:
        self.waiting_step()
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line(
            "appr-1", "attempt-failed", key="t1/create-database", at=at(1)
        )
        self.assertEqual(self.run_pass(), program.EXIT_OK)
        self.assertEqual([c[-1] for c in self.calls], ["appr-1"])

    def test_one_waiting_and_one_stopped_ends_the_pass_with_one(self) -> None:
        self.waiting_step("appr-1")
        self.ledger("appr-1", "appr-2")
        self.history(
            line("appr-1", "attempt-failed", key="t1/create-database", at=at(0))
            + line("appr-2", "step-failed", key="t2/render-host-secrets", at=at(0))
        )
        self.codes = {"appr-1": 1, "appr-2": 1}
        self.appends = {
            "appr-1": line("appr-1", "attempt-failed", key="t1/create-database", at=at(1)),
            "appr-2": line("appr-2", "step-failed", key="t2/render-host-secrets", at=at(1)),
        }
        self.assertEqual(self.run_pass(), program.EXIT_STOPPED)

    def test_waiting_for_thirty_six_hours_is_still_waiting(self) -> None:
        self.waiting_step()
        self.codes["appr-1"] = 1
        self.now = datetime(2026, 1, 2, 12, 0, tzinfo=UTC)
        self.appends["appr-1"] = line(
            "appr-1", "attempt-failed", key="t1/create-database", at=at(36)
        )
        self.assertEqual(self.run_pass(), program.EXIT_OK)

    def test_waiting_for_37_hours_counts_as_stopped(self) -> None:
        self.waiting_step()
        self.codes["appr-1"] = 1
        self.now = datetime(2026, 1, 2, 13, 0, tzinfo=UTC)
        self.appends["appr-1"] = line(
            "appr-1", "attempt-failed", key="t1/create-database", at=at(37)
        )
        self.assertEqual(self.run_pass(), program.EXIT_STOPPED)

    def test_the_wait_starts_after_the_last_complete_of_that_approval(self) -> None:
        # An old first failure, then a complete step: the wait is counted from the new failure.
        self.ledger("appr-1")
        self.history(
            line("appr-1", "attempt-failed", key="t1/create-database", at=at(-100))
            + line("appr-1", "complete", key="t1/create-database", at=at(-99))
        )
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line("appr-1", "attempt-failed", key="t1/first-deploy", at=at(0))
        self.assertEqual(self.run_pass(), program.EXIT_OK)

    def test_a_step_failed_last_record_ends_the_pass_with_one(self) -> None:
        self.waiting_step()
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line(
            "appr-1", "step-failed", key="t1/create-database", at=at(1), reason="x"
        )
        self.assertEqual(self.run_pass(), program.EXIT_STOPPED)

    def test_a_crash_that_leaves_no_new_record_ends_the_pass_with_one(self) -> None:
        self.waiting_step()
        self.codes["appr-1"] = 1
        self.assertEqual(self.run_pass(), program.EXIT_STOPPED)

    def test_an_exit_other_than_zero_or_one_is_stopped_whatever_the_state(self) -> None:
        self.waiting_step()
        self.codes["appr-1"] = 7
        self.appends["appr-1"] = line(
            "appr-1", "attempt-failed", key="t1/create-database", at=at(1)
        )
        self.assertEqual(self.run_pass(), program.EXIT_STOPPED)

    def test_a_state_file_refused_after_the_run_counts_as_stopped(self) -> None:
        self.waiting_step()
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line(
            "appr-1", "attempt-failed", key="t1/create-database", at=at(1)
        )

        def refuse_after(argv: Sequence[str], env: dict[str, str]) -> int:
            self.runner(argv, env)
            self.state.chmod(0o666)
            return 1

        self.assertEqual(program.run_pass(self.settings, refuse_after, lambda: self.now), 1)

    def test_the_journal_line_names_waiting_or_stopped_and_the_step_key(self) -> None:
        self.waiting_step("appr-1")
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line(
            "appr-1", "attempt-failed", key="t1/create-database", at=at(1)
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.run_pass()
        self.assertIn("appr-1 executor exit 1 waiting step t1/create-database", out.getvalue())

    def test_a_key_that_does_not_match_the_pattern_is_not_printed(self) -> None:
        self.waiting_step("appr-1")
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line(
            "appr-1", "step-failed", key="t1/bad key;rm", at=at(1), reason="x"
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.run_pass()
        text = out.getvalue()
        self.assertIn("appr-1 executor exit 1 stopped", text)
        self.assertNotIn("bad key", text)

    def test_the_reason_text_is_never_printed(self) -> None:
        marker = "MARKER-REASON-TEXT-7731"
        self.ledger("appr-1", "appr-2")
        self.history(line("appr-2", "attempt-failed", key="t2/create-database", at=at(0)))
        self.codes = {"appr-1": 1, "appr-2": 1}
        self.appends = {
            "appr-1": line(
                "appr-1", "step-failed", key="t1/create-database", at=at(1), reason=marker
            ),
            "appr-2": line(
                "appr-2", "attempt-failed", key="t2/create-database", at=at(1), reason=marker
            ),
        }
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.run_pass()
        self.assertNotIn(marker, out.getvalue())


class CommandLineTests(Case):
    """The four paths are required and absolute."""

    def test_a_relative_path_is_refused_before_anything_is_read(self) -> None:
        argv = ["--program", "exec", "--config", "/c", "--approvals", "/a", "--state", "/s"]
        self.assertEqual(program.main(argv), program.EXIT_REFUSED)

    def test_a_missing_option_is_a_usage_error(self) -> None:
        with self.assertRaises(SystemExit):
            program.main(["--program", "/exec"])


class TextfileTests(Case):
    """The textfile the pass writes for the rule that names the customer and the step.

    A stopped run writes one sample with its tenant and step, the rule joins it on instance and
    name. A clean pass or a waiting run writes an empty file, so the sample clears.
    """

    def setUp(self) -> None:
        super().setUp()
        self.textfile = self.root / "provisioning_controller_run_stopped.prom"
        self.settings = program.Settings(
            "/exec", "/config.json", str(self.approvals), str(self.state), str(self.textfile)
        )

    def test_a_stopped_run_writes_its_tenant_and_step(self) -> None:
        self.ledger("appr-1")
        self.history(line("appr-1", "attempt-failed", key="t1/create-database", at=at(0)))
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line("appr-1", "step-failed", key="t1/create-database", at=at(1))
        self.assertEqual(self.run_pass(), program.EXIT_STOPPED)
        self.assertEqual(
            self.textfile.read_text(encoding="utf-8"),
            'provisioning_controller_run_stopped{name="provisioning-controller.service",'
            'tenant="t1",step="create-database"} 1\n',
        )

    def test_the_textfile_is_readable_by_node_exporter_under_the_units_umask(self) -> None:
        """The unit sets UMask=0077. The sample must stay 0644, or node_exporter cannot read it."""
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)
        self.ledger("appr-1")
        self.history(line("appr-1", "attempt-failed", key="t1/create-database", at=at(0)))
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line("appr-1", "step-failed", key="t1/create-database", at=at(1))
        self.run_pass()
        self.assertEqual(stat.S_IMODE(self.textfile.stat().st_mode), 0o644)

    def test_a_stop_with_no_key_does_not_hide_a_later_named_customer(self) -> None:
        """Medium 1: a run halted with no step key first must not blank the later named stop."""
        self.history("", mode=0o600)
        self.ledger("appr-1", "appr-2")
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line("appr-1", "run-halted", at=at(1))
        self.codes["appr-2"] = 1
        self.appends["appr-2"] = line(
            "appr-2", "step-failed", key="bravo/create-database", at=at(1)
        )
        self.assertEqual(self.run_pass(), program.EXIT_STOPPED)
        self.assertEqual(
            self.textfile.read_text(encoding="utf-8"),
            'provisioning_controller_run_stopped{name="provisioning-controller.service",'
            'tenant="bravo",step="create-database"} 1\n',
        )

    def test_two_stopped_customers_are_each_written(self) -> None:
        """Medium 2: one sample per stopped run, so a shared cause names both customers."""
        self.history("", mode=0o600)
        self.ledger("appr-1", "appr-2")
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line(
            "appr-1", "step-failed", key="alpha/create-database", at=at(1)
        )
        self.codes["appr-2"] = 1
        self.appends["appr-2"] = line(
            "appr-2", "step-failed", key="bravo/create-database", at=at(1)
        )
        self.assertEqual(self.run_pass(), program.EXIT_STOPPED)
        self.assertEqual(
            self.textfile.read_text(encoding="utf-8"),
            'provisioning_controller_run_stopped{name="provisioning-controller.service",'
            'tenant="alpha",step="create-database"} 1\n'
            'provisioning_controller_run_stopped{name="provisioning-controller.service",'
            'tenant="bravo",step="create-database"} 1\n',
        )

    def test_a_clean_pass_writes_an_empty_file(self) -> None:
        self.ledger("appr-1")
        self.assertEqual(self.run_pass(), program.EXIT_OK)
        self.assertEqual(self.textfile.read_text(encoding="utf-8"), "")

    def test_a_waiting_run_writes_an_empty_file(self) -> None:
        self.ledger("appr-1")
        self.history(line("appr-1", "attempt-failed", key="t1/first-backup", at=at(0)))
        self.codes["appr-1"] = 1
        self.appends["appr-1"] = line("appr-1", "attempt-failed", key="t1/first-backup", at=at(1))
        self.assertEqual(self.run_pass(), program.EXIT_OK)
        self.assertEqual(self.textfile.read_text(encoding="utf-8"), "")


if __name__ == "__main__":
    unittest.main()
