# ruff: noqa: TRY003, DOC501, S101, S603, S607, PLR2004
"""Tests for the post-release health gate.

Every test drives the gate through ``main`` with a fake reader (one small interface over systemctl,
the compose and Docker reads and the socket table), a fake clock and a list for the journal, so no
test touches a host or waits. The one test of a hung read uses the real subprocess runner against a
shell that sleeps.

The sabotage cases at the end break one mechanism at a time (a baseline taken from live state, a
vanished tenant stack ignored, a hung read left running, a re-ask that re-reads, a name on standard
output, one good read counted as green, a baseline that compares names only), run the test that
guards it against the broken stand-in, and require that test to go red.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import signal
import stat
import tempfile
import time
import unittest
from collections.abc import Callable, Sequence
from pathlib import Path
from unittest import mock

import health_gate as tool

COMMIT_A = "a" * 40
COMMIT_B = "b" * 40
COMMIT_C = "c" * 40
STDOUT_LINE = re.compile(r"health=(green|red|known-red) count=[0-9]+\n")
TENANT_SLUG = "acme-books"
TENANT_SLUG_2 = "zed-garden"

MANIFEST: dict[str, object] = {
    "schema": 1,
    "host": "edge1",
    "units": ["docker.service"],
    "timers": [{"timer": "backup.timer", "service": "backup.service"}],
    "compose": [{"instance": "edge", "services": ["caddy"]}],
    "ports": [80, 443],
    "tenants": False,
    "removed": {"compose": [], "timers": []},
}


def unit(active: str = "active", sub: str = "running", result: str = "success") -> tool.UnitState:
    return tool.UnitState("loaded", active, sub, result, 0, 0)


MISSING = tool.UnitState("not-found", "inactive", "dead", "success", 0, 0)


def container(
    service: str,
    state: str = "running",
    health: str = "healthy",
    restarts: int = 0,
    exit_code: int = 0,
) -> tool.ContainerState:
    return tool.ContainerState(service, state, health, restarts, exit_code)


class FakeReader:
    """The one small interface the gate reads the host through, held in dictionaries."""

    def __init__(self) -> None:
        self.units: dict[str, tool.UnitState] = {}
        self.failed: set[str] = set()
        self.compose: set[str] = set()
        self.containers: dict[str, list[tool.ContainerState]] = {}
        self.ports: set[int] = set()
        self.calls = 0
        self.error: BaseException | None = None

    def _touch(self) -> None:
        self.calls += 1
        if self.error is not None:
            raise self.error

    def unit(self, name: str) -> tool.UnitState:
        self._touch()
        return self.units.get(name, MISSING)

    def failed_units(self) -> frozenset[str]:
        self._touch()
        return frozenset(self.failed)

    def compose_instances(self) -> frozenset[str]:
        self._touch()
        return frozenset(self.compose)

    def containers_of(self, instance: str) -> tuple[tool.ContainerState, ...]:
        self._touch()
        return tuple(self.containers.get(instance, []))

    def listening_ports(self) -> frozenset[int]:
        self._touch()
        return frozenset(self.ports)

    def add_stack(self, instance: str, services: Sequence[str]) -> None:
        self.units[f"branchleft-compose@{instance}.service"] = unit("active", "exited")
        self.compose.add(instance)
        self.containers[instance] = [container(name) for name in services]


def healthy_world() -> FakeReader:
    reader = FakeReader()
    reader.units["docker.service"] = unit()
    reader.units["backup.timer"] = unit("active", "waiting")
    reader.units["backup.service"] = unit("inactive", "dead")
    reader.add_stack("edge", ["caddy"])
    reader.ports = {80, 443}
    return reader


class Answer:
    def __init__(self, code: int, out: str) -> None:
        self.code = code
        self.out = out


class Rig:
    """One host: a state directory, a manifest, a reader, a clock and a journal."""

    def __init__(self, test: unittest.TestCase, manifest: dict[str, object] | None = None) -> None:
        self.directory = Path(tempfile.mkdtemp())
        test.addCleanup(shutil.rmtree, self.directory, True)
        self.state = self.directory / "state"
        self.manifest_path = self.directory / "edge1.json"
        self.set_manifest(manifest or MANIFEST)
        self.tenants_path = self.directory / "tenants.json"
        self.reader = healthy_world()
        self.journal: list[str] = []
        self.now = 1000.0
        self.sleeps: list[float] = []
        self.script: Callable[[int, FakeReader], None] | None = None

    def set_manifest(self, manifest: dict[str, object]) -> None:
        self.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    def write_tenants(
        self, slugs: Sequence[str], removed: Sequence[str] = (), mode: int = 0o600
    ) -> None:
        body = {"schema": 1, "slugs": list(slugs), "removed": list(removed)}
        self.tenants_path.write_text(json.dumps(body), encoding="utf-8")
        self.tenants_path.chmod(mode)

    def sleep(self, seconds: float) -> None:
        index = len(self.sleeps)
        self.sleeps.append(seconds)
        self.now += seconds
        if self.script is not None:
            self.script(index, self.reader)

    def ask(self, commit: str, mode: str = "apply") -> Answer:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = tool.main(
                [
                    "--mode",
                    mode,
                    "--commit",
                    commit,
                    "--manifest",
                    str(self.manifest_path),
                    "--state-dir",
                    str(self.state),
                    "--tenants-file",
                    str(self.tenants_path),
                ],
                reader=self.reader,
                journal=self,
                clock=lambda: self.now,
                sleep=self.sleep,
            )
        return Answer(code, out.getvalue())

    def write(self, line: str) -> None:
        """The journal: the gate writes one line at a time."""
        self.journal.append(line)

    def journal_text(self) -> str:
        return "\n".join(self.journal)

    def record(self) -> tool.Record | None:
        return tool.RecordStore(self.state).load()

    def seed(self, record: tool.Record) -> None:
        tool.RecordStore(self.state).save(record)

    def go_green_record(self, commit: str = COMMIT_A) -> None:
        answer = self.ask(commit)
        assert answer.out == "health=green count=0\n", answer.out


class ManifestTests(unittest.TestCase):
    def parse(self, **changes: object) -> tool.Manifest:
        body = dict(MANIFEST)
        body.update(changes)
        return tool.parse_manifest(json.dumps(body))

    def test_valid_manifest_parses(self) -> None:
        manifest = self.parse()
        self.assertEqual(manifest.host, "edge1")
        self.assertEqual(manifest.units, ("docker.service",))
        self.assertEqual(manifest.ports, (80, 443))
        self.assertFalse(manifest.has_tenants)

    def test_unknown_key_is_refused(self) -> None:
        with self.assertRaises(tool.ManifestError):
            self.parse(extra=1)

    def test_wrong_types_are_refused(self) -> None:
        for field, value in (
            ("units", "docker.service"),
            ("ports", [80, "443"]),
            ("ports", [70000]),
            ("tenants", "yes"),
            ("units", ["../docker.service"]),
            ("units", ["docker.service\n"]),
            ("schema", 2),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(tool.ManifestError):
                self.parse(**{field: value})

    def test_duplicate_key_and_constants_are_refused(self) -> None:
        with self.assertRaises(tool.ManifestError):
            tool.parse_manifest('{"schema": 1, "schema": 1}')
        with self.assertRaises(tool.ManifestError):
            tool.parse_manifest("not json")
        with self.assertRaises(tool.ManifestError):
            tool.parse_manifest('{"schema": NaN}')

    def test_a_removed_name_may_not_also_be_declared(self) -> None:
        with self.assertRaises(tool.ManifestError):
            self.parse(removed={"compose": ["edge"], "timers": []})
        with self.assertRaises(tool.ManifestError):
            self.parse(removed={"compose": [], "timers": ["backup.timer"]})

    def test_window_is_bounded(self) -> None:
        self.assertEqual(self.parse(window_seconds=60).window_seconds, 60)
        for bad in (0, 5, 290, 301, "60"):
            with self.subTest(bad=bad), self.assertRaises(tool.ManifestError):
                self.parse(window_seconds=bad)


class FileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.directory, True)
        self.store = tool.RecordStore(self.directory / "state")

    def test_files_are_root_only_and_written_whole(self) -> None:
        record = tool.Record(COMMIT_A, (), ("compose:edge",))
        self.store.save(record)
        path = self.directory / "state" / tool.RECORD_NAME
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.directory / "state").stat().st_mode), 0o700)
        self.assertEqual(self.store.load(), record)
        left = [p.name for p in (self.directory / "state").iterdir()]
        self.assertEqual(left, [tool.RECORD_NAME])

    def test_a_failed_write_leaves_the_old_record_and_no_temporary_file(self) -> None:
        old = tool.Record(COMMIT_A, (), ())
        self.store.save(old)
        with (
            mock.patch.object(os, "fsync", side_effect=OSError("disk")),
            self.assertRaises(OSError),
        ):
            self.store.save(tool.Record(COMMIT_B, (), ()))
        self.assertEqual(self.store.load(), old)
        left = sorted(p.name for p in (self.directory / "state").iterdir())
        self.assertEqual(left, [tool.RECORD_NAME])

    def test_a_damaged_record_is_refused_not_ignored(self) -> None:
        self.store.save(tool.Record(COMMIT_A, (), ()))
        path = self.directory / "state" / tool.RECORD_NAME
        path.chmod(0o644)
        with self.assertRaises(tool.StateError):
            self.store.load()
        path.chmod(0o600)
        path.write_text("{", encoding="utf-8")
        with self.assertRaises(tool.StateError):
            self.store.load()
        path.unlink()
        path.symlink_to(self.directory / "elsewhere")
        with self.assertRaises(tool.StateError):
            self.store.load()

    def test_a_state_directory_others_can_read_is_refused(self) -> None:
        state = self.directory / "state"
        state.mkdir()
        state.chmod(0o755)
        with self.assertRaises(tool.StateError):
            self.store.save(tool.Record(COMMIT_A, (), ()))

    def test_no_record_is_none(self) -> None:
        self.assertIsNone(self.store.load())


class GateTests(unittest.TestCase):
    def test_three_good_reads_after_a_settle_is_green(self) -> None:
        rig = Rig(self)
        answer = rig.ask(COMMIT_A)
        self.assertEqual((answer.code, answer.out), (0, "health=green count=0\n"))
        self.assertEqual(rig.sleeps, [tool.SETTLE_SECONDS, 5, 5])
        record = rig.record()
        assert record is not None
        self.assertEqual(record.commit, COMMIT_A)
        self.assertEqual(record.red, ())
        self.assertEqual(record.present, ("compose:edge", "timer:backup.timer"))

    def test_no_record_means_any_red_is_red(self) -> None:
        rig = Rig(self)
        rig.reader.units["docker.service"] = unit("failed", "failed", "exit-code")
        answer = rig.ask(COMMIT_A)
        self.assertEqual((answer.code, answer.out), (30, "health=red count=1\n"))
        self.assertIsNone(rig.record())

    def test_known_red_needs_the_same_name_and_signature(self) -> None:
        rig = Rig(self)
        bad = unit("failed", "failed", "exit-code")
        rig.seed(
            tool.Record(
                COMMIT_A,
                (tool.Finding("unit:docker.service", tool.unit_signature(bad)),),
                ("compose:edge", "timer:backup.timer"),
            )
        )
        rig.reader.units["docker.service"] = bad
        answer = rig.ask(COMMIT_B)
        self.assertEqual((answer.code, answer.out), (10, "health=known-red count=1\n"))
        record = rig.record()
        assert record is not None
        self.assertEqual(record.commit, COMMIT_B)
        self.assertEqual(len(record.red), 1)

    def test_a_known_red_that_got_better_leaves_the_red_set(self) -> None:
        rig = Rig(self)
        bad = unit("failed", "failed", "exit-code")
        rig.seed(
            tool.Record(
                COMMIT_A,
                (tool.Finding("unit:docker.service", tool.unit_signature(bad)),),
                ("compose:edge", "timer:backup.timer"),
            )
        )
        answer = rig.ask(COMMIT_B)
        self.assertEqual(answer.out, "health=green count=0\n")
        record = rig.record()
        assert record is not None
        self.assertEqual(record.red, ())

    def test_a_changed_failure_signature_is_not_known_red(self) -> None:
        rig = Rig(self)
        old = unit("failed", "failed", "exit-code")
        rig.seed(
            tool.Record(
                COMMIT_A,
                (tool.Finding("unit:docker.service", tool.unit_signature(old)),),
                ("compose:edge", "timer:backup.timer"),
            )
        )
        rig.reader.units["docker.service"] = unit("failed", "failed", "signal")
        answer = rig.ask(COMMIT_B)
        self.assertEqual((answer.code, answer.out), (30, "health=red count=1\n"))

    def test_a_new_red_beside_a_known_red_is_red(self) -> None:
        rig = Rig(self)
        bad = unit("failed", "failed", "exit-code")
        rig.seed(
            tool.Record(
                COMMIT_A,
                (tool.Finding("unit:docker.service", tool.unit_signature(bad)),),
                ("compose:edge", "timer:backup.timer"),
            )
        )
        rig.reader.units["docker.service"] = bad
        rig.reader.ports = {80}
        answer = rig.ask(COMMIT_B)
        self.assertEqual((answer.code, answer.out), (30, "health=red count=1\n"))
        self.assertIn("port:443", rig.journal_text())

    def test_a_red_release_is_never_recorded_and_never_becomes_the_baseline(self) -> None:
        rig = Rig(self)
        rig.go_green_record(COMMIT_A)
        rig.reader.units["docker.service"] = unit("failed", "failed", "exit-code")
        self.assertEqual(rig.ask(COMMIT_B).out, "health=red count=1\n")
        record = rig.record()
        assert record is not None
        self.assertEqual(record.commit, COMMIT_A)
        # The host is still broken, and the next release does not fix it: still red, because
        # the baseline is the record of the last good release and not the host as it is.
        self.assertEqual(rig.ask(COMMIT_C).out, "health=red count=1\n")
        record = rig.record()
        assert record is not None
        self.assertEqual(record.commit, COMMIT_A)

    def test_a_vanished_compose_instance_is_red_unless_a_removal_list_names_it(self) -> None:
        rig = Rig(self)
        rig.seed(tool.Record(COMMIT_A, (), ("compose:edge", "compose:old", "timer:backup.timer")))
        answer = rig.ask(COMMIT_B)
        self.assertEqual((answer.code, answer.out), (30, "health=red count=1\n"))
        self.assertIn("compose:old", rig.journal_text())
        removed = dict(MANIFEST)
        removed["removed"] = {"compose": ["old"], "timers": []}
        rig.set_manifest(removed)
        answer = rig.ask(COMMIT_C)
        self.assertEqual(answer.out, "health=green count=0\n")
        record = rig.record()
        assert record is not None
        self.assertNotIn("compose:old", record.present)

    def test_a_vanished_timer_is_red_unless_a_removal_list_names_it(self) -> None:
        rig = Rig(self)
        rig.seed(
            tool.Record(COMMIT_A, (), ("compose:edge", "timer:backup.timer", "timer:gone.timer"))
        )
        self.assertEqual(rig.ask(COMMIT_B).out, "health=red count=1\n")
        removed = dict(MANIFEST)
        removed["removed"] = {"compose": [], "timers": ["gone.timer"]}
        rig.set_manifest(removed)
        self.assertEqual(rig.ask(COMMIT_C).out, "health=green count=0\n")

    def test_a_declared_unit_the_host_lacks_is_red(self) -> None:
        rig = Rig(self)
        del rig.reader.units["docker.service"]
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        self.assertIn("unit:docker.service", rig.journal_text())

    def test_a_declared_timer_not_active_or_with_a_failed_last_run_is_red(self) -> None:
        rig = Rig(self)
        rig.reader.units["backup.service"] = unit("failed", "failed", "exit-code")
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        other = Rig(self)
        other.reader.units["backup.timer"] = unit("inactive", "dead")
        self.assertEqual(other.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_closed_port_a_missing_service_and_an_unhealthy_service_are_red(self) -> None:
        changes: list[Callable[[FakeReader], object]] = [
            lambda r: r.ports.discard(443),
            lambda r: r.containers.update(edge=[]),
            lambda r: r.containers.update(edge=[container("caddy", health="unhealthy")]),
            lambda r: r.containers.update(edge=[container("caddy", state="exited", exit_code=0)]),
            lambda r: r.containers.update(edge=[container("caddy", state="restarting")]),
        ]
        for change in changes:
            rig = Rig(self)
            change(rig.reader)
            self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_failed_unit_nobody_declared_is_red(self) -> None:
        rig = Rig(self)
        rig.reader.failed.add("stray.service")
        rig.reader.units["stray.service"] = unit("failed", "failed", "exit-code")
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        self.assertIn("failed:stray.service", rig.journal_text())

    def test_an_undeclared_stopped_instance_is_ignored_and_a_failed_one_is_red(self) -> None:
        rig = Rig(self)
        rig.reader.units["branchleft-compose@spare.service"] = unit("inactive", "dead")
        rig.reader.compose.add("spare")
        self.assertEqual(rig.ask(COMMIT_A).out, "health=green count=0\n")
        rig.reader.units["branchleft-compose@spare.service"] = unit("failed", "failed", "exit-code")
        self.assertEqual(rig.ask(COMMIT_B).out, "health=red count=1\n")

    def test_flapping_unit_is_red(self) -> None:
        rig = Rig(self)

        def flap(step: int, reader: FakeReader) -> None:
            reader.units["docker.service"] = unit("active") if step % 2 == 0 else unit("failed")

        rig.script = flap
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

    def test_restart_count_rising_is_red(self) -> None:
        rig = Rig(self)

        def restarting(step: int, reader: FakeReader) -> None:
            reader.units["docker.service"] = tool.UnitState(
                "loaded", "active", "running", "success", step, 0
            )

        rig.script = restarting
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        self.assertIn("restarts-rising", rig.journal_text())

    def test_a_container_restart_count_rising_is_red(self) -> None:
        rig = Rig(self)

        def restarting(step: int, reader: FakeReader) -> None:
            reader.containers["edge"] = [container("caddy", restarts=step)]

        rig.script = restarting
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_red_read_restarts_the_count_and_three_more_good_reads_make_green(self) -> None:
        rig = Rig(self)

        def one_bad_read(step: int, reader: FakeReader) -> None:
            reader.units["docker.service"] = unit("failed") if step == 1 else unit()

        rig.script = one_bad_read
        answer = rig.ask(COMMIT_A)
        self.assertEqual(answer.out, "health=green count=0\n")
        self.assertEqual(len(rig.sleeps), 1 + 4)  # settle, then four gaps between five reads

    def test_a_host_that_never_settles_is_red_inside_the_window(self) -> None:
        rig = Rig(self)

        def never(step: int, reader: FakeReader) -> None:
            reader.units["docker.service"] = unit("failed") if step % 2 else unit()

        rig.script = never
        start = rig.now
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        self.assertLessEqual(rig.now - start, tool.GATE_DEADLINE_SECONDS)

    def test_the_whole_gate_stops_at_its_deadline(self) -> None:
        rig = Rig(self)
        start = rig.now

        def slow(step: int, reader: FakeReader) -> None:
            rig.now += 200

        rig.script = slow
        answer = rig.ask(COMMIT_A)
        self.assertEqual((answer.code, answer.out), (30, "health=red count=1\n"))
        self.assertIn("gate:deadline", rig.journal_text())
        self.assertLessEqual(rig.now - start, tool.GATE_DEADLINE_SECONDS + 200)
        self.assertIsNone(rig.record())

    def test_an_unreadable_answer_is_red_never_green(self) -> None:
        rig = Rig(self)
        rig.reader.error = tool.ReadError("garbled")
        answer = rig.ask(COMMIT_A)
        self.assertEqual((answer.code, answer.out), (30, "health=red count=1\n"))
        self.assertIsNone(rig.record())

    def test_a_crash_of_the_reader_is_red_never_green(self) -> None:
        rig = Rig(self)
        rig.reader.error = RuntimeError("boom")
        answer = rig.ask(COMMIT_A)
        self.assertEqual((answer.code, answer.out), (30, "health=red count=1\n"))
        self.assertIn("gate:crash", rig.journal_text())

    def test_a_missing_or_bad_manifest_is_red(self) -> None:
        rig = Rig(self)
        rig.manifest_path.write_text("{", encoding="utf-8")
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        rig.manifest_path.unlink()
        self.assertEqual(rig.ask(COMMIT_B).out, "health=red count=1\n")

    def test_a_record_that_cannot_be_written_is_red_and_stays_red_on_a_re_ask(self) -> None:
        rig = Rig(self)
        with mock.patch.object(tool.RecordStore, "save", side_effect=OSError("disk full")):
            self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        self.assertIsNone(rig.record())

    def test_a_damaged_record_is_red_and_is_left_alone(self) -> None:
        rig = Rig(self)
        rig.go_green_record(COMMIT_A)
        path = rig.state / tool.RECORD_NAME
        path.write_text("{", encoding="utf-8")
        self.assertEqual(rig.ask(COMMIT_B).out, "health=red count=1\n")
        self.assertEqual(path.read_text(encoding="utf-8"), "{")

    def test_check_mode_is_refused_and_writes_nothing(self) -> None:
        rig = Rig(self)
        answer = rig.ask(COMMIT_A, mode="check")
        self.assertEqual((answer.code, answer.out), (20, ""))
        self.assertEqual(rig.reader.calls, 0)
        self.assertFalse(rig.state.exists())

    def test_step_and_return_modes_run(self) -> None:
        for mode in ("step", "return"):
            rig = Rig(self)
            self.assertEqual(rig.ask(COMMIT_A, mode=mode).out, "health=green count=0\n")

    def test_standard_output_is_one_fixed_line_and_names_go_to_the_journal(self) -> None:
        rig = Rig(self)
        rig.reader.units["docker.service"] = unit("failed", "failed", "exit-code")
        rig.reader.ports = {80}
        answer = rig.ask(COMMIT_A)
        self.assertRegex(answer.out, STDOUT_LINE)
        for secret in ("docker", "port", "edge", "failed"):
            self.assertNotIn(secret, answer.out)
        text = rig.journal_text()
        self.assertIn("unit:docker.service", text)
        self.assertIn("port:443", text)

    def test_files_the_gate_writes_are_root_only(self) -> None:
        rig = Rig(self)
        rig.go_green_record(COMMIT_A)
        self.assertEqual(stat.S_IMODE(rig.state.stat().st_mode), 0o700)
        seen = list(rig.state.rglob("*"))
        self.assertTrue(seen)
        for path in seen:
            mode = stat.S_IMODE(path.stat().st_mode)
            self.assertEqual(mode & 0o077, 0, path.name)

    def test_a_signal_backstop_answers_red_and_leaves(self) -> None:
        out = io.StringIO()
        with (
            contextlib.redirect_stdout(out),
            mock.patch.object(os, "_exit") as leave,
        ):
            tool.backstop(signal.SIGALRM, None)
        self.assertEqual(out.getvalue(), "health=red count=1\n")
        leave.assert_called_once_with(tool.EXIT_RED)


class TenantTests(unittest.TestCase):
    def rig(self) -> Rig:
        body = dict(MANIFEST)
        body["tenants"] = True
        rig = Rig(self, body)
        rig.reader.add_stack(TENANT_SLUG, ["web", "db"])
        rig.reader.add_stack(TENANT_SLUG_2, ["web"])
        rig.write_tenants([TENANT_SLUG, TENANT_SLUG_2])
        return rig

    def test_tenant_stacks_are_read_from_the_file_and_recorded(self) -> None:
        rig = self.rig()
        rig.go_green_record(COMMIT_A)
        record = rig.record()
        assert record is not None
        self.assertIn(f"tenant:{TENANT_SLUG}", record.present)
        self.assertIn(f"tenant:{TENANT_SLUG_2}", record.present)

    def test_a_missing_tenant_file_is_red_where_the_host_has_tenants(self) -> None:
        rig = self.rig()
        rig.tenants_path.unlink()
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

    def test_an_unreadable_tenant_file_is_red(self) -> None:
        for damage in ("mode", "text", "link"):
            rig = self.rig()
            if damage == "mode":
                rig.tenants_path.chmod(0o644)
            elif damage == "text":
                rig.tenants_path.write_text("[]", encoding="utf-8")
                rig.tenants_path.chmod(0o600)
            else:
                rig.tenants_path.unlink()
                rig.tenants_path.symlink_to(rig.directory / "elsewhere")
            with self.subTest(damage=damage):
                self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

    def test_the_tenant_file_is_ignored_where_the_host_has_no_tenants(self) -> None:
        rig = Rig(self)
        rig.write_tenants([TENANT_SLUG], mode=0o644)
        self.assertEqual(rig.ask(COMMIT_A).out, "health=green count=0\n")

    def test_a_tenant_stack_gone_from_the_file_is_red_when_the_record_had_it(self) -> None:
        rig = self.rig()
        rig.go_green_record(COMMIT_A)
        rig.write_tenants([TENANT_SLUG])
        answer = rig.ask(COMMIT_B)
        self.assertEqual((answer.code, answer.out), (30, "health=red count=1\n"))

    def test_a_tenant_stack_that_never_started_is_red(self) -> None:
        rig = self.rig()
        del rig.reader.units[f"branchleft-compose@{TENANT_SLUG_2}.service"]
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_tenant_stack_with_nothing_running_or_unhealthy_is_red(self) -> None:
        rig = self.rig()
        rig.reader.containers[TENANT_SLUG] = []
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        other = self.rig()
        other.reader.containers[TENANT_SLUG] = [container("web", health="unhealthy")]
        self.assertEqual(other.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_tenant_the_file_says_was_retired_is_not_red(self) -> None:
        rig = self.rig()
        rig.go_green_record(COMMIT_A)
        rig.write_tenants([TENANT_SLUG], removed=[TENANT_SLUG_2])
        del rig.reader.units[f"branchleft-compose@{TENANT_SLUG_2}.service"]
        rig.reader.compose.discard(TENANT_SLUG_2)
        self.assertEqual(rig.ask(COMMIT_B).out, "health=green count=0\n")

    def test_tenant_names_never_reach_standard_output_or_the_journal(self) -> None:
        rig = self.rig()
        rig.go_green_record(COMMIT_A)
        rig.reader.containers[TENANT_SLUG] = [container("web", health="unhealthy")]
        rig.write_tenants([TENANT_SLUG])  # the second stack has vanished too
        answer = rig.ask(COMMIT_B)
        self.assertEqual(answer.out, "health=red count=2\n")
        for text in (answer.out, rig.journal_text()):
            self.assertNotIn(TENANT_SLUG, text)
            self.assertNotIn(TENANT_SLUG_2, text)
        self.assertRegex(rig.journal_text(), r"tenant#[0-9]+")


class VerdictTests(unittest.TestCase):
    def test_a_verdict_is_stored_per_commit_and_replayed(self) -> None:
        rig = Rig(self)
        self.assertEqual(rig.ask(COMMIT_A).out, "health=green count=0\n")
        calls = rig.reader.calls
        sleeps = len(rig.sleeps)
        again = rig.ask(COMMIT_A)
        self.assertEqual((again.code, again.out), (0, "health=green count=0\n"))
        self.assertEqual(rig.reader.calls, calls)
        self.assertEqual(len(rig.sleeps), sleeps)

    def test_a_red_is_never_turned_green_by_asking_again(self) -> None:
        rig = Rig(self)
        rig.reader.units["docker.service"] = unit("failed", "failed", "exit-code")
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        rig.reader.units["docker.service"] = unit()  # the host has healed
        again = rig.ask(COMMIT_A)
        self.assertEqual((again.code, again.out), (30, "health=red count=1\n"))
        self.assertIsNone(rig.record())
        self.assertEqual(rig.ask(COMMIT_A, mode="return").out, "health=red count=1\n")

    def test_a_red_from_a_timeout_or_crash_is_also_kept(self) -> None:
        rig = Rig(self)
        rig.reader.error = RuntimeError("boom")
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        rig.reader.error = None
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_known_red_verdict_is_replayed_as_it_was(self) -> None:
        rig = Rig(self)
        bad = unit("failed", "failed", "exit-code")
        rig.seed(
            tool.Record(
                COMMIT_A,
                (tool.Finding("unit:docker.service", tool.unit_signature(bad)),),
                ("compose:edge", "timer:backup.timer"),
            )
        )
        rig.reader.units["docker.service"] = bad
        self.assertEqual(rig.ask(COMMIT_B).out, "health=known-red count=1\n")
        self.assertEqual(rig.ask(COMMIT_B).out, "health=known-red count=1\n")

    def test_a_return_reads_the_host_again_and_can_find_it_red(self) -> None:
        rig = Rig(self)
        self.assertEqual(rig.ask(COMMIT_A).out, "health=green count=0\n")
        rig.reader.ports = {80}
        self.assertEqual(rig.ask(COMMIT_A).out, "health=green count=0\n")  # a re-ask replays
        self.assertEqual(rig.ask(COMMIT_A, mode="return").out, "health=red count=1\n")
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")  # and now stays red

    def test_a_damaged_verdict_is_red_never_recomputed(self) -> None:
        rig = Rig(self)
        self.assertEqual(rig.ask(COMMIT_A).out, "health=green count=0\n")
        path = rig.state / tool.VERDICT_DIRECTORY / f"{COMMIT_A}.json"
        path.write_text("{", encoding="utf-8")
        path.chmod(0o600)
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_bad_commit_is_refused_before_anything_is_written(self) -> None:
        rig = Rig(self)
        out = io.StringIO()
        with (
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(io.StringIO()),
            contextlib.suppress(SystemExit),
        ):
            rig.ask("../../etc/passwd")
        self.assertEqual(out.getvalue(), "")
        self.assertFalse(rig.state.exists())


class HungReadTests(unittest.TestCase):
    """The real subprocess runner against a shell that sleeps and starts a child."""

    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.directory, True)
        self.pid_file = self.directory / "pid"
        self.addCleanup(self.cleanup_group)

    def cleanup_group(self) -> None:
        if self.pid_file.exists():
            with contextlib.suppress(ProcessLookupError, ValueError, PermissionError):
                os.killpg(int(self.pid_file.read_text(encoding="utf-8")), signal.SIGKILL)

    def group_is_gone(self) -> bool:
        group = int(self.pid_file.read_text(encoding="utf-8"))
        for _ in range(40):
            try:
                os.killpg(group, 0)
            except ProcessLookupError:
                return True
            time.sleep(0.05)
        return False

    def test_a_hung_read_is_red_and_its_process_group_is_killed(self) -> None:
        script = f"echo $$ > {self.pid_file}; sleep 30 & sleep 30"
        deadline = tool.Deadline(time.monotonic, 2.0)
        runner = tool.SubprocessRunner(deadline)
        begun = time.monotonic()
        with self.assertRaises(tool.DeadlineExceededError):
            runner.run(["sh", "-c", script])
        self.assertLess(time.monotonic() - begun, 10)
        self.assertTrue(self.pid_file.exists())
        self.assertTrue(self.group_is_gone(), "the hung read's process group is still alive")

    def test_a_gate_whose_reader_hangs_answers_red(self) -> None:
        script = f"echo $$ > {self.pid_file}; sleep 30 & sleep 30"
        outcome: list[tool.Verdict] = []

        class Hanging(FakeReader):
            def __init__(self, runner: tool.SubprocessRunner) -> None:
                super().__init__()
                self.runner = runner

            def unit(self, name: str) -> tool.UnitState:
                self.runner.run(["sh", "-c", script])
                return unit()

        directory = self.directory
        deadline = tool.Deadline(time.monotonic, 2.0)
        reader = Hanging(tool.SubprocessRunner(deadline))
        manifest = tool.parse_manifest(json.dumps(MANIFEST))
        request = tool.Request(COMMIT_A, "apply", manifest, directory / "state", None)
        outcome.append(
            tool.run_gate(
                request,
                reader,
                _Journal(),
                deadline,
                time.monotonic,
                lambda seconds: time.sleep(min(seconds, 0.01)),
            )
        )
        self.assertEqual(outcome[0].health, "red")
        self.assertTrue(self.group_is_gone())


class _Journal:
    def write(self, line: str) -> None:
        self.last = line


class SystemReaderTests(unittest.TestCase):
    """The parsing of what systemctl, Docker and ss print, with a canned runner."""

    def reader(self, answers: dict[str, str]) -> tool.SystemReader:
        def run(argv: Sequence[str]) -> str:
            key = " ".join(argv)
            for needle, text in answers.items():
                if needle in key:
                    return text
            raise tool.ReadError(f"no answer for {key}")

        return tool.SystemReader(run)

    def test_unit_properties_are_parsed(self) -> None:
        text = (
            "LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\n"
            "NRestarts=3\nExecMainStatus=1\n"
        )
        state = self.reader({"show": text}).unit("x.service")
        self.assertEqual(state, tool.UnitState("loaded", "failed", "failed", "exit-code", 3, 1))

    def test_a_timer_has_no_restart_count(self) -> None:
        text = "LoadState=loaded\nActiveState=active\nSubState=waiting\nResult=success\n"
        state = self.reader({"show": text}).unit("x.timer")
        self.assertEqual(state.restarts, 0)

    def test_garbled_unit_output_is_a_read_error(self) -> None:
        with self.assertRaises(tool.ReadError):
            self.reader({"show": "nonsense"}).unit("x.service")

    def test_failed_units_and_compose_instances(self) -> None:
        listing = "a.service loaded failed failed A\n● b.timer loaded failed failed B\n"
        reader = self.reader({"--failed": listing})
        self.assertEqual(reader.failed_units(), frozenset({"a.service", "b.timer"}))
        compose = "branchleft-compose@edge.service loaded active exited X\n"
        self.assertEqual(
            self.reader({"branchleft-compose@*": compose}).compose_instances(),
            frozenset({"edge"}),
        )

    def test_containers_are_read_with_two_commands(self) -> None:
        reader = self.reader(
            {
                "ps -aq": "abc123def456\n0123456789ab\n",
                "inspect": "caddy|running|healthy|0|0\nweb|exited|none|2|1\n",
            }
        )
        self.assertEqual(
            reader.containers_of("edge"),
            (container("caddy"), container("web", "exited", "none", 2, 1)),
        )
        empty = self.reader({"ps -aq": ""})
        self.assertEqual(empty.containers_of("edge"), ())

    def test_listening_ports_come_from_the_socket_table(self) -> None:
        table = (
            "LISTEN 0 4096 0.0.0.0:443 0.0.0.0:*\n"
            "LISTEN 0 4096 [::]:8080 [::]:*\n"
            "LISTEN 0 128 127.0.0.1:9090 0.0.0.0:*\n"
        )
        self.assertEqual(
            self.reader({"ss -H": table}).listening_ports(), frozenset({443, 8080, 9090})
        )
        with self.assertRaises(tool.ReadError):
            self.reader({"ss -H": "LISTEN garbage\n"}).listening_ports()


def passes(case: type[unittest.TestCase], name: str) -> bool:
    """Run one test of ``case`` and say whether it passed."""
    suite = unittest.TestSuite([case(name)])
    result = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
    return result.wasSuccessful()


def names_only(finding: tool.Finding, baseline: frozenset[tool.Finding]) -> bool:
    return any(finding.name == known.name for known in baseline)


class SabotageTests(unittest.TestCase):
    """Break one mechanism, and the test that guards it must go red; restore it, green."""

    def goes_red(
        self,
        case: type[unittest.TestCase],
        name: str,
        patcher: contextlib.AbstractContextManager[object],
    ) -> None:
        self.assertTrue(passes(case, name), f"{name} is red before it is sabotaged")
        with patcher:
            self.assertFalse(passes(case, name), f"{name} stayed green with its guard broken")
        self.assertTrue(passes(case, name), f"{name} is not green again once restored")

    def test_baseline_taken_from_live_state_is_caught(self) -> None:
        def live_baseline(record: tool.Record | None) -> frozenset[tool.Finding]:
            # What a gate that read the host before the apply would hold: the host as it is.
            return frozenset({tool.Finding("unit:docker.service", "failed.failed.exit-code")})

        self.goes_red(
            GateTests,
            "test_a_red_release_is_never_recorded_and_never_becomes_the_baseline",
            mock.patch.object(tool, "baseline_of", live_baseline),
        )
        self.goes_red(
            GateTests,
            "test_no_record_means_any_red_is_red",
            mock.patch.object(tool, "baseline_of", live_baseline),
        )

    def test_a_vanished_tenant_stack_ignored_is_caught(self) -> None:
        self.goes_red(
            TenantTests,
            "test_a_tenant_stack_gone_from_the_file_is_red_when_the_record_had_it",
            mock.patch.object(tool, "vanished", lambda *args: frozenset()),
        )
        self.goes_red(
            GateTests,
            "test_a_vanished_compose_instance_is_red_unless_a_removal_list_names_it",
            mock.patch.object(tool, "vanished", lambda *args: frozenset()),
        )

    def test_a_hung_read_left_running_is_caught(self) -> None:
        # A kill that does nothing leaves the group alive; the test kills it itself afterwards.
        self.goes_red(
            HungReadTests,
            "test_a_hung_read_is_red_and_its_process_group_is_killed",
            mock.patch.object(tool, "kill_group", lambda group: None),
        )

    def test_a_re_ask_that_reads_again_is_caught(self) -> None:
        self.goes_red(
            VerdictTests,
            "test_a_red_is_never_turned_green_by_asking_again",
            mock.patch.object(tool.VerdictStore, "load", lambda self, commit: None),
        )

    def test_a_name_on_standard_output_is_caught(self) -> None:
        def with_names(health: str, count: int) -> str:
            return f"health={health} count={count} unit:docker.service"

        self.goes_red(
            GateTests,
            "test_standard_output_is_one_fixed_line_and_names_go_to_the_journal",
            mock.patch.object(tool, "format_line", with_names),
        )

    def test_one_good_read_counting_as_green_is_caught(self) -> None:
        self.goes_red(
            GateTests,
            "test_flapping_unit_is_red",
            mock.patch.object(tool, "GOOD_READS_NEEDED", 1),
        )

    def test_a_changed_failure_signature_still_known_red_is_caught(self) -> None:
        self.goes_red(
            GateTests,
            "test_a_changed_failure_signature_is_not_known_red",
            mock.patch.object(tool, "is_known", names_only),
        )


if __name__ == "__main__":
    unittest.main()
