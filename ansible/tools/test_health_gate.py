# ruff: noqa: TRY003, DOC501, PLR2004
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

import argparse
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
    "removed": {"compose": [], "timers": [], "units": [], "ports": []},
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
    policy: str = "no",
) -> tool.ContainerState:
    return tool.ContainerState(service, state, health, restarts, exit_code, policy)


class FakeReader:
    """The one small interface the gate reads the host through, held in dictionaries."""

    def __init__(self) -> None:
        self.units: dict[str, tool.UnitState] = {}
        self.failed: set[str] = set()
        self.unparsed_failed: list[str] = []
        self.compose: set[str] = set()
        self.unparsed_compose: list[str] = []
        self.containers: dict[str, list[tool.ContainerState]] = {}
        self.defined: dict[str, tuple[str, ...]] = {}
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

    def failed_units(self) -> tool.Listing:
        self._touch()
        return tool.Listing(frozenset(self.failed), tuple(self.unparsed_failed))

    def compose_instances(self) -> tool.Listing:
        self._touch()
        return tool.Listing(frozenset(self.compose), tuple(self.unparsed_compose))

    def containers_of(self, instance: str) -> tuple[tool.ContainerState, ...]:
        self._touch()
        return tuple(self.containers.get(instance, []))

    def defined_services(self, instance: str) -> tuple[str, ...]:
        self._touch()
        return self.defined.get(instance, ())

    def listening_ports(self) -> frozenset[int]:
        self._touch()
        return frozenset(self.ports)

    def add_stack(self, instance: str, services: Sequence[str]) -> None:
        self.units[f"branchleft-compose@{instance}.service"] = unit("active", "exited")
        self.compose.add(instance)
        self.containers[instance] = [container(name) for name in services]
        self.defined[instance] = tuple(services)


def healthy_world() -> FakeReader:
    reader = FakeReader()
    reader.units["docker.service"] = unit()
    reader.units["backup.timer"] = unit("active", "waiting")
    reader.units["backup.service"] = unit("inactive", "dead")
    reader.add_stack("edge", ["caddy"])
    reader.ports = {80, 443}
    return reader


class FailingWrite:
    """``write_private`` that fails on its nth call and does the real write on every other."""

    def __init__(self, nth: int, error: BaseException) -> None:
        self._real = tool.write_private
        self._nth = nth
        self._error = error
        self._calls = 0

    def __call__(self, path: Path, text: str) -> None:
        self._calls += 1
        if self._calls == self._nth:
            raise self._error
        self._real(path, text)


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

    def saved(self) -> tool.Record:
        record = self.record()
        if record is None:
            raise AssertionError("the host has no record")
        return record

    def seed(self, record: tool.Record) -> None:
        tool.RecordStore(self.state).save(record)

    def go_green_record(self, commit: str = COMMIT_A) -> None:
        answer = self.ask(commit)
        if answer.out != "health=green count=0\n":
            raise AssertionError(answer.out)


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
        for removed in (
            {"compose": ["edge"], "timers": [], "units": [], "ports": []},
            {"compose": [], "timers": ["backup.timer"], "units": [], "ports": []},
            {"compose": [], "timers": [], "units": ["docker.service"], "ports": []},
            {"compose": [], "timers": [], "units": [], "ports": [443]},
        ):
            with self.subTest(removed=removed), self.assertRaises(tool.ManifestError):
                self.parse(removed=removed)

    def test_removed_needs_all_four_lists(self) -> None:
        with self.assertRaises(tool.ManifestError):
            self.parse(removed={"compose": [], "timers": []})

    def test_an_empty_manifest_is_refused(self) -> None:
        with self.assertRaises(tool.ManifestError):
            self.parse(units=[], timers=[], compose=[], ports=[])
        with self.assertRaises(tool.ManifestError):
            self.parse(units=[], timers=[], compose=[], ports=[], tenants=True)

    def test_window_is_bounded_and_longer_than_the_quiet_time(self) -> None:
        self.assertEqual(self.parse(window_seconds=70).window_seconds, 70)
        self.assertGreater(70, tool.STABLE_SECONDS)
        for bad in (0, 10, 69, 281, 301, "70"):
            with self.subTest(bad=bad), self.assertRaises(tool.ManifestError):
                self.parse(window_seconds=bad)

    def test_last_run_is_only_outside_and_is_optional(self) -> None:
        listed = [{"timer": "backup.timer", "service": "backup.service", "last_run": "outside"}]
        self.assertEqual(self.parse(timers=listed).timers[0].last_run, "outside")
        self.assertIsNone(self.parse().timers[0].last_run)
        for bad in ("inside", "Outside", "", None, 1):
            with self.subTest(bad=bad), self.assertRaises(tool.ManifestError):
                self.parse(
                    timers=[{"timer": "backup.timer", "service": "backup.service", "last_run": bad}]
                )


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
        # The settle, then a read every five seconds until sixty quiet seconds have passed.
        self.assertEqual(rig.sleeps, [tool.SETTLE_SECONDS] + [5] * 12)
        record = rig.saved()
        self.assertEqual(record.commit, COMMIT_A)
        self.assertEqual(record.red, ())
        self.assertEqual(
            record.present,
            (
                "compose:edge",
                "port:443",
                "port:80",
                "timer:backup.timer",
                "unit:docker.service",
            ),
        )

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
        record = rig.saved()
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
        record = rig.saved()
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
        record = rig.saved()
        self.assertEqual(record.commit, COMMIT_A)
        # The host is still broken, and the next release does not fix it: still red, because
        # the baseline is the record of the last good release and not the host as it is.
        self.assertEqual(rig.ask(COMMIT_C).out, "health=red count=1\n")
        record = rig.saved()
        self.assertEqual(record.commit, COMMIT_A)

    def test_a_vanished_compose_instance_is_red_unless_a_removal_list_names_it(self) -> None:
        rig = Rig(self)
        rig.seed(tool.Record(COMMIT_A, (), ("compose:edge", "compose:old", "timer:backup.timer")))
        answer = rig.ask(COMMIT_B)
        self.assertEqual((answer.code, answer.out), (30, "health=red count=1\n"))
        self.assertIn("compose:old", rig.journal_text())
        removed = dict(MANIFEST)
        removed["removed"] = {"compose": ["old"], "timers": [], "units": [], "ports": []}
        rig.set_manifest(removed)
        answer = rig.ask(COMMIT_C)
        self.assertEqual(answer.out, "health=green count=0\n")
        record = rig.saved()
        self.assertNotIn("compose:old", record.present)

    def test_a_vanished_timer_is_red_unless_a_removal_list_names_it(self) -> None:
        rig = Rig(self)
        rig.seed(
            tool.Record(COMMIT_A, (), ("compose:edge", "timer:backup.timer", "timer:gone.timer"))
        )
        self.assertEqual(rig.ask(COMMIT_B).out, "health=red count=1\n")
        removed = dict(MANIFEST)
        removed["removed"] = {"compose": [], "timers": ["gone.timer"], "units": [], "ports": []}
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

    def outside_manifest(self) -> dict[str, object]:
        body = dict(MANIFEST)
        body["timers"] = [
            {"timer": "backup.timer", "service": "backup.service", "last_run": "outside"}
        ]
        return body

    def test_an_outside_timer_with_a_failed_last_run_is_green(self) -> None:
        rig = Rig(self, self.outside_manifest())
        rig.reader.units["backup.service"] = unit("failed", "failed", "exit-code")
        self.assertEqual(rig.ask(COMMIT_A).out, "health=green count=0\n")

    def test_an_outside_timer_stopped_or_with_its_service_missing_is_red(self) -> None:
        rig = Rig(self, self.outside_manifest())
        rig.reader.units["backup.timer"] = unit("inactive", "dead")
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        other = Rig(self, self.outside_manifest())
        other.reader.units["backup.service"] = MISSING
        self.assertEqual(other.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_failed_unit_beside_an_outside_timer_is_still_red(self) -> None:
        rig = Rig(self, self.outside_manifest())
        rig.reader.units["backup.service"] = unit("failed", "failed", "exit-code")
        rig.reader.failed.add("stray.service")
        rig.reader.units["stray.service"] = unit("failed", "failed", "exit-code")
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        self.assertIn("stray.service", rig.journal_text())

    def test_a_timer_without_the_key_with_a_failed_last_run_is_still_red(self) -> None:
        rig = Rig(self)
        rig.reader.units["backup.service"] = unit("failed", "failed", "exit-code")
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

    def test_the_real_edge1_list_with_the_feed_service_failed_is_green(self) -> None:
        path = Path(__file__).resolve().parents[2] / "ansible" / "tools" / "health" / "edge1.json"
        body = json.loads(path.read_text(encoding="utf-8"))
        reader = FakeReader()
        for spec in body["timers"]:
            reader.units[spec["timer"]] = unit("active", "waiting")
            reader.units[spec["service"]] = unit("inactive", "dead")
        for name in body["units"]:
            reader.units[name] = unit()
        reader.units["snds-collector.timer"] = unit("active", "waiting")
        reader.units["snds-collector.service"] = unit("failed", "failed", "exit-code")
        reader.failed.add("snds-collector.service")
        reader.add_stack("edge", ["caddy", "crowdsec"])
        rig = Rig(self, body)
        rig.reader = reader
        answer = rig.ask(COMMIT_A)
        self.assertEqual(answer.out, "health=green count=0\n", rig.journal_text())

    def first_delivery(self, host: str, reader_service: str) -> tuple[str, str]:
        """Ask the gate about a host's real list, healthy but for the metrics reader's service.

        The timer is active; its service is what `systemctl show` prints in the text given.
        """
        path = Path(__file__).resolve().parents[2] / "ansible" / "tools" / "health" / f"{host}.json"
        body = json.loads(path.read_text(encoding="utf-8"))
        name = "branchleft-tenant-metrics-reader"
        self.assertIn({"timer": f"{name}.timer", "service": f"{name}.service"}, body["timers"])
        reader = FakeReader()
        for spec in body["timers"]:
            reader.units[spec["timer"]] = unit("active", "waiting")
            reader.units[spec["service"]] = unit("inactive", "dead")
        for listed in body["units"]:
            reader.units[listed] = unit()
        for stack in body["compose"]:
            reader.add_stack(stack["instance"], stack["services"])
        reader.ports = set(body["ports"])
        reader.units[f"{name}.service"] = tool.SystemReader(lambda _argv: reader_service).unit(name)
        rig = Rig(self, body)
        rig.reader = reader
        return rig.ask(COMMIT_A).out, rig.journal_text()

    def test_a_new_timer_whose_service_has_not_run_yet_is_green_on_every_host(self) -> None:
        # The state after the first delivery, and after a reboot, until the timer first fires; then
        # the state while that first run is under way.
        idle = "ActiveState=inactive\nSubState=dead\nResult=success\n"
        running = "ActiveState=activating\nSubState=start\nResult=success\n"
        failed = "ActiveState=failed\nSubState=failed\nResult=exit-code\n"
        rest = "LoadState=loaded\nNRestarts=0\nExecMainStatus=0\n"
        for host in ("app1", "appt1", "db1", "dbt1", "edge1", "edget", "ops1"):
            for state, text in (("never run", idle), ("first run under way", running)):
                with self.subTest(host=host, state=state):
                    out, journal = self.first_delivery(host, rest + text)
                    self.assertEqual(out, "health=green count=0\n", journal)
            with self.subTest(host=host, state="first run failed"):
                self.assertEqual(
                    self.first_delivery(host, rest + failed)[0], "health=red count=1\n"
                )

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
        # A bad read is not a restart: the quiet minute still runs from the first read.
        self.assertEqual(len(rig.sleeps), 1 + 12)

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

    def test_a_crash_loop_slower_than_the_reads_is_red(self) -> None:
        """A unit that restarts every twenty seconds, though no two reads see it twice."""
        rig = Rig(self)

        def loop(step: int, reader: FakeReader) -> None:
            restarts = step // 4
            reader.units["docker.service"] = tool.UnitState(
                "loaded", "active", "running", "success", restarts, 0
            )

        rig.script = loop
        answer = rig.ask(COMMIT_A)
        self.assertEqual((answer.code, answer.out), (30, "health=red count=1\n"))
        self.assertIsNone(rig.record())

    def test_a_restart_in_the_quiet_minute_starts_the_minute_again(self) -> None:
        rig = Rig(self)

        def one_restart(step: int, reader: FakeReader) -> None:
            restarts = 1 if step >= 5 else 0
            reader.units["docker.service"] = tool.UnitState(
                "loaded", "active", "running", "success", restarts, 0
            )

        rig.script = one_restart
        self.assertEqual(rig.ask(COMMIT_A).out, "health=green count=0\n")
        # The restart is seen at the read after the fifth sleep; sixty quiet seconds follow it.
        self.assertEqual(len(rig.sleeps), 1 + 5 + 12)

    def test_an_unreadable_failed_unit_line_is_red_counted_and_named_in_the_journal(self) -> None:
        rig = Rig(self)
        rig.reader.unparsed_failed = ["systemd-fsck?dev-disk-by?x2d?", "weird?name"]
        answer = rig.ask(COMMIT_A)
        self.assertEqual((answer.code, answer.out), (30, "health=red count=2\n"))
        self.assertIn("systemd-fsck", rig.journal_text())
        self.assertNotIn("systemd-fsck", answer.out)

    def test_an_unreadable_compose_listing_line_is_red(self) -> None:
        rig = Rig(self)
        rig.reader.unparsed_compose = ["branchleft-compose@?"]
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_record_that_cannot_be_written_is_red_and_the_green_is_never_replayed(self) -> None:
        rig = Rig(self)
        with mock.patch.object(tool.RecordStore, "save", side_effect=OSError("disk full")):
            self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        calls = rig.reader.calls
        self.assertIsNone(rig.record())
        # The verdict file says green, but no record names the commit: judge again.
        again = rig.ask(COMMIT_A)
        self.assertGreater(rig.reader.calls, calls)
        self.assertEqual(again.out, "health=green count=0\n")

    def test_each_write_failing_in_turn_never_leaves_a_green_behind_a_red_answer(self) -> None:
        for failing in (1, 2):
            for error in (OSError("disk full"), KeyboardInterrupt()):
                with self.subTest(failing=failing, error=type(error).__name__):
                    rig = Rig(self)
                    out = io.StringIO()
                    with (
                        mock.patch.object(tool, "write_private", FailingWrite(failing, error)),
                        contextlib.redirect_stdout(out),
                        contextlib.suppress(KeyboardInterrupt),
                    ):
                        self.ask_into(rig, COMMIT_A)
                    self.assertNotIn("green", out.getvalue())
                    calls = rig.reader.calls
                    again = rig.ask(COMMIT_A)
                    if failing == 2:
                        # A green verdict was written, no record names the commit: not replayed.
                        self.assertGreater(rig.reader.calls, calls)
                    self.assertEqual(again.out, "health=green count=0\n")

    def ask_into(self, rig: Rig, commit: str) -> None:
        tool.main(
            [
                "--mode",
                "apply",
                "--commit",
                commit,
                "--manifest",
                str(rig.manifest_path),
                "--state-dir",
                str(rig.state),
                "--tenants-file",
                str(rig.tenants_path),
            ],
            reader=rig.reader,
            journal=rig,
            clock=lambda: rig.now,
            sleep=rig.sleep,
        )

    def test_a_stored_green_is_replayed_only_when_the_record_names_the_commit(self) -> None:
        rig = Rig(self)
        rig.go_green_record(COMMIT_A)
        calls = rig.reader.calls
        self.assertEqual(rig.ask(COMMIT_A).out, "health=green count=0\n")
        self.assertEqual(rig.reader.calls, calls)  # replayed
        other = tool.Record(COMMIT_B, (), ())
        rig.seed(other)
        rig.reader.ports = {80}  # the host has since lost a port
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")  # judged again
        self.assertGreater(rig.reader.calls, calls)

    def test_a_stored_green_with_no_record_is_judged_again(self) -> None:
        rig = Rig(self)
        rig.go_green_record(COMMIT_A)
        (rig.state / tool.RECORD_NAME).unlink()
        rig.reader.ports = {80}
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_stored_green_with_a_damaged_record_is_red(self) -> None:
        rig = Rig(self)
        rig.go_green_record(COMMIT_A)
        (rig.state / tool.RECORD_NAME).write_text("{", encoding="utf-8")
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_crashed_return_leaves_no_older_green_to_replay(self) -> None:
        rig = Rig(self)
        rig.go_green_record(COMMIT_A)
        rig.reader.error = RuntimeError("boom")
        self.assertEqual(rig.ask(COMMIT_A, mode="return").out, "health=red count=1\n")
        self.assertFalse((rig.state / tool.VERDICT_DIRECTORY / f"{COMMIT_A}.json").exists())
        rig.reader.error = None
        rig.reader.ports = {80}  # the host is broken now
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_timeout_in_a_second_judging_leaves_no_older_green_to_replay(self) -> None:
        rig = Rig(self)
        rig.go_green_record(COMMIT_A)
        rig.reader.ports = {80}

        def slow(step: int, reader: FakeReader) -> None:
            rig.now += 400

        rig.script = slow
        rig.ask(COMMIT_A, mode="return")
        rig.script = None
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_verdict_that_cannot_be_deleted_is_red_and_nothing_is_read(self) -> None:
        rig = Rig(self)
        rig.go_green_record(COMMIT_A)
        calls = rig.reader.calls
        with mock.patch.object(tool.VerdictStore, "discard", side_effect=OSError("read-only")):
            answer = rig.ask(COMMIT_A, mode="return")
        self.assertEqual((answer.code, answer.out), (30, "health=red count=1\n"))
        self.assertEqual(rig.reader.calls, calls)

    def test_a_red_seen_before_the_last_read_failed_is_kept(self) -> None:
        rig = Rig(self)
        rig.reader.ports = {80}

        def breaks(step: int, reader: FakeReader) -> None:
            if step == 3:
                reader.error = tool.ReadError("garbled")

        rig.script = breaks
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=2\n")
        self.assertIn("port:443", rig.journal_text())
        rig.script = None
        rig.reader.error = None
        rig.reader.ports = {80, 443}  # healed
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=2\n")  # kept, as it was stored

    def test_a_red_seen_before_a_timeout_is_kept(self) -> None:
        rig = Rig(self)
        rig.reader.ports = {80}

        def slow(step: int, reader: FakeReader) -> None:
            if step == 3:
                rig.now += 400

        rig.script = slow
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=2\n")
        rig.script = None
        rig.reader.ports = {80, 443}
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=2\n")

    def test_a_slow_start_followed_by_good_reads_is_not_kept_when_the_run_then_fails(self) -> None:
        rig = Rig(self)
        rig.reader.ports = {80}

        def slow_start(step: int, reader: FakeReader) -> None:
            if step == 2:
                reader.ports = {80, 443}
            if step == 6:
                reader.error = tool.ReadError("garbled")

        rig.script = slow_start
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")  # only the read trouble
        self.assertIn("gate:read", rig.journal_text())
        rig.script = None
        rig.reader.error = None
        self.assertEqual(rig.ask(COMMIT_A).out, "health=green count=0\n")

    def test_a_crash_is_answered_red_but_may_be_judged_again(self) -> None:
        rig = Rig(self)
        rig.reader.error = RuntimeError("boom")
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        self.assertFalse(list((rig.state / tool.VERDICT_DIRECTORY).glob("*.json")))
        rig.reader.error = None
        self.assertEqual(rig.ask(COMMIT_A).out, "health=green count=0\n")

    def test_a_red_that_was_observed_stays_red(self) -> None:
        rig = Rig(self)
        rig.reader.ports = {80}
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        rig.reader.ports = {80, 443}
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_return_only_records_the_commit_the_record_already_names(self) -> None:
        rig = Rig(self)
        rig.go_green_record(COMMIT_A)
        self.assertEqual(rig.ask(COMMIT_A, mode="return").out, "health=green count=0\n")
        answer = rig.ask(COMMIT_B, mode="return")
        self.assertEqual((answer.code, answer.out), (30, "health=red count=1\n"))
        record = rig.saved()
        self.assertEqual(record.commit, COMMIT_A)
        self.assertFalse((rig.state / tool.VERDICT_DIRECTORY / f"{COMMIT_B}.json").exists())

    def test_a_return_with_no_record_is_red_and_records_nothing(self) -> None:
        rig = Rig(self)
        self.assertEqual(rig.ask(COMMIT_A, mode="return").out, "health=red count=1\n")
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

    def test_step_mode_runs(self) -> None:
        rig = Rig(self)
        self.assertEqual(rig.ask(COMMIT_A, mode="step").out, "health=green count=0\n")

    def test_help_and_bad_arguments_print_nothing_on_standard_output(self) -> None:
        for argv in (["--help"], ["-h"], [], ["--mode", "apply", "--commit", "short"], ["--com"]):
            with self.subTest(argv=argv):
                out, err = io.StringIO(), io.StringIO()
                with (
                    contextlib.redirect_stdout(out),
                    contextlib.redirect_stderr(err),
                    self.assertRaises(SystemExit) as caught,
                ):
                    tool.main(argv, reader=FakeReader(), journal=_Journal())
                self.assertEqual(out.getvalue(), "")
                self.assertNotEqual(caught.exception.code, 0)

    def test_a_manifest_that_is_a_link_or_too_large_is_red_and_judged_again(self) -> None:
        rig = Rig(self)
        real = rig.directory / "real.json"
        real.write_text(rig.manifest_path.read_text(encoding="utf-8"), encoding="utf-8")
        rig.manifest_path.unlink()
        rig.manifest_path.symlink_to(real)
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        rig.manifest_path.unlink()
        rig.manifest_path.write_text(" " * (tool.MAX_FILE_BYTES + 1), encoding="utf-8")
        self.assertEqual(rig.ask(COMMIT_B).out, "health=red count=1\n")
        rig.manifest_path.write_text(real.read_text(encoding="utf-8"), encoding="utf-8")
        self.assertEqual(rig.ask(COMMIT_A).out, "health=green count=0\n")

    def test_a_release_whose_manifest_drops_a_unit_or_a_port_is_red(self) -> None:
        rig = Rig(self)
        rig.go_green_record(COMMIT_A)
        body = dict(MANIFEST)
        body["units"] = []
        body["ports"] = [80]
        rig.set_manifest(body)
        answer = rig.ask(COMMIT_B)
        self.assertEqual((answer.code, answer.out), (30, "health=red count=2\n"))
        self.assertIn("unit:docker.service", rig.journal_text())
        self.assertIn("port:443", rig.journal_text())

    def test_a_dropped_unit_or_port_is_not_red_when_removed_names_it(self) -> None:
        rig = Rig(self)
        rig.go_green_record(COMMIT_A)
        body = dict(MANIFEST)
        body["units"] = []
        body["ports"] = [80]
        body["removed"] = {"compose": [], "timers": [], "units": ["docker.service"], "ports": [443]}
        rig.set_manifest(body)
        self.assertEqual(rig.ask(COMMIT_B).out, "health=green count=0\n")
        record = rig.saved()
        self.assertNotIn("unit:docker.service", record.present)
        self.assertNotIn("port:443", record.present)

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
        record = rig.saved()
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
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=2\n")  # web and db both missing
        other = self.rig()
        other.reader.containers[TENANT_SLUG] = [
            container("web", health="unhealthy"),
            container("db"),
        ]
        self.assertEqual(other.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_service_the_compose_file_defines_but_never_created_is_red(self) -> None:
        rig = self.rig()
        rig.reader.containers[TENANT_SLUG] = [container("web")]  # db was never created
        answer = rig.ask(COMMIT_A)
        self.assertEqual((answer.code, answer.out), (30, "health=red count=1\n"))
        self.assertIn("/db", rig.journal_text())
        self.assertNotIn(TENANT_SLUG, rig.journal_text())

    def test_an_instance_whose_compose_file_defines_nothing_is_red(self) -> None:
        rig = self.rig()
        rig.reader.defined[TENANT_SLUG] = ()
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_container_that_exited_cleanly_is_good_only_when_its_policy_is_no(self) -> None:
        rig = self.rig()
        rig.reader.containers[TENANT_SLUG] = [
            container("web"),
            container("db", state="exited", health="none", exit_code=0, policy="no"),
        ]
        self.assertEqual(rig.ask(COMMIT_A).out, "health=green count=0\n")
        for policy in ("always", "unless-stopped", "on-failure"):
            with self.subTest(policy=policy):
                other = self.rig()
                other.reader.containers[TENANT_SLUG] = [
                    container("web"),
                    container("db", state="exited", health="none", exit_code=0, policy=policy),
                ]
                self.assertEqual(other.ask(COMMIT_A).out, "health=red count=1\n")

    def test_a_container_that_exited_with_an_error_is_red_whatever_its_policy(self) -> None:
        rig = self.rig()
        rig.reader.containers[TENANT_SLUG] = [
            container("web"),
            container("db", state="exited", health="none", exit_code=1, policy="no"),
        ]
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")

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
        rig.reader.containers[TENANT_SLUG] = [container("web", health="unhealthy"), container("db")]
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

    def test_a_red_from_a_timeout_is_judged_again_but_an_observed_red_is_kept(self) -> None:
        rig = Rig(self)

        def slow(step: int, reader: FakeReader) -> None:
            rig.now += 200

        rig.script = slow
        self.assertEqual(rig.ask(COMMIT_A).out, "health=red count=1\n")
        rig.script = None
        self.assertEqual(rig.ask(COMMIT_A).out, "health=green count=0\n")
        rig.reader.ports = {80}
        self.assertEqual(rig.ask(COMMIT_B).out, "health=red count=1\n")
        rig.reader.ports = {80, 443}
        self.assertEqual(rig.ask(COMMIT_B).out, "health=red count=1\n")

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


class PruneTests(unittest.TestCase):
    """The verdict directory keeps its newest files; nothing else in or out of it is touched."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="hg-prune-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.root.chmod(0o700)
        self.directory = self.root / tool.VERDICT_DIRECTORY
        self.directory.mkdir(mode=0o700, parents=True)

    def make_verdict(self, index: int) -> str:
        """Write one verdict file with a modification time that orders it by ``index``."""
        name = f"{index:040x}"
        path = self.directory / f"{name}.json"
        path.write_text("{}", encoding="utf-8")
        os.utime(path, ns=(index * 10**9, index * 10**9))
        return name

    def test_the_newest_twenty_are_kept_and_the_older_are_removed(self) -> None:
        names = [self.make_verdict(index) for index in range(25)]
        tool.VerdictStore(self.root).prune()
        kept = sorted(path.name for path in self.directory.iterdir())
        self.assertEqual(sorted(f"{name}.json" for name in names[5:]), kept)

    def test_a_link_is_never_followed_nor_removed_and_is_not_counted(self) -> None:
        outside = self.root / "outside.json"
        outside.write_text("keep", encoding="utf-8")
        link = self.directory / f"{'f' * 40}.json"
        link.symlink_to(outside)
        os.utime(link, ns=(0, 0), follow_symlinks=False)
        names = [self.make_verdict(index) for index in range(1, 22)]
        tool.VerdictStore(self.root).prune()
        self.assertEqual("keep", outside.read_text(encoding="utf-8"))
        self.assertTrue(link.is_symlink())
        self.assertFalse((self.directory / f"{names[0]}.json").exists())
        self.assertTrue((self.directory / f"{names[-1]}.json").exists())

    def test_a_failure_to_prune_is_ignored_and_the_verdict_is_still_saved(self) -> None:
        store = tool.VerdictStore(self.root)
        verdict = tool.Verdict(COMMIT_A, tool.GREEN, 0)
        with mock.patch.object(os, "scandir", side_effect=OSError("denied")):
            store.save(verdict)
        self.assertIsNotNone(store.load(COMMIT_A))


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
        self.assertEqual(
            reader.failed_units(), tool.Listing(frozenset({"a.service", "b.timer"}), ())
        )
        compose = "branchleft-compose@edge.service loaded active exited X\n"
        self.assertEqual(
            self.reader({"branchleft-compose@*": compose}).compose_instances(),
            tool.Listing(frozenset({"edge"}), ()),
        )

    def test_a_line_the_reader_cannot_parse_is_kept_not_dropped(self) -> None:
        listing = (
            "systemd-fsck@dev-disk-by\\x2duuid-1234.service loaded failed failed fsck\n"
            "a.service loaded failed failed A\n"
        )
        failed = self.reader({"--failed": listing}).failed_units()
        self.assertEqual(failed.names, frozenset({"a.service"}))
        self.assertEqual(len(failed.unparsed), 1)
        self.assertNotIn("\\", failed.unparsed[0])
        compose = (
            "branchleft-compose@Weird_Name.service loaded active exited X\n"
            "branchleft-compose@ok.service loaded active exited X\n"
        )
        found = self.reader({"branchleft-compose@*": compose}).compose_instances()
        self.assertEqual(found.names, frozenset({"ok"}))
        self.assertEqual(len(found.unparsed), 1)
        self.assertNotIn("Weird", found.unparsed[0])  # a tenant-looking name is never kept

    def test_containers_are_read_with_two_commands(self) -> None:
        reader = self.reader(
            {
                "ps -aq": "abc123def456\n0123456789ab\n",
                "inspect": "caddy|running|healthy|0|0|no\nweb|exited|none|2|1|always\n",
            }
        )
        self.assertEqual(
            reader.containers_of("edge"),
            (container("caddy"), container("web", "exited", "none", 2, 1, "always")),
        )
        empty = self.reader({"ps -aq": ""})
        self.assertEqual(empty.containers_of("edge"), ())

    def test_the_services_a_compose_file_defines_are_read_by_name(self) -> None:
        reader = self.reader({"config --services": "web\ndb\n"})
        self.assertEqual(reader.defined_services("acme"), ("web", "db"))
        with self.assertRaises(tool.ReadError):
            self.reader({"config --services": "web\n../db\n"}).defined_services("acme")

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

    def test_a_crash_loop_passing_on_three_reads_is_caught(self) -> None:
        self.goes_red(
            GateTests,
            "test_a_crash_loop_slower_than_the_reads_is_red",
            mock.patch.object(tool, "STABLE_SECONDS", 0),
        )
        self.goes_red(
            GateTests,
            "test_a_restart_in_the_quiet_minute_starts_the_minute_again",
            mock.patch.object(tool, "STABLE_SECONDS", 0),
        )

    def test_unreadable_failed_unit_lines_dropped_are_caught(self) -> None:
        self.goes_red(
            GateTests,
            "test_an_unreadable_failed_unit_line_is_red_counted_and_named_in_the_journal",
            mock.patch.object(tool, "unparsed_findings", lambda *args: frozenset()),
        )
        self.goes_red(
            GateTests,
            "test_an_unreadable_compose_listing_line_is_red",
            mock.patch.object(tool, "unparsed_findings", lambda *args: frozenset()),
        )

        def dropping(text: str, pattern: re.Pattern[str]) -> tool.Listing:
            names = {tool.first_unit(line, pattern) for line in text.splitlines()} - {""}
            return tool.Listing(frozenset(names), ())

        self.goes_red(
            SystemReaderTests,
            "test_a_line_the_reader_cannot_parse_is_kept_not_dropped",
            mock.patch.object(tool, "split_listing", dropping),
        )

    def test_a_green_replayed_without_a_record_naming_it_is_caught(self) -> None:
        for name in (
            "test_a_stored_green_with_no_record_is_judged_again",
            "test_a_stored_green_is_replayed_only_when_the_record_names_the_commit",
            "test_each_write_failing_in_turn_never_leaves_a_green_behind_a_red_answer",
            "test_a_record_that_cannot_be_written_is_red_and_the_green_is_never_replayed",
        ):
            with self.subTest(name=name):
                self.goes_red(
                    GateTests,
                    name,
                    mock.patch.object(tool, "replayable", lambda *args: True),
                )

    def test_a_return_recording_another_commit_is_caught(self) -> None:
        self.goes_red(
            GateTests,
            "test_a_return_only_records_the_commit_the_record_already_names",
            mock.patch.object(tool, "return_allowed", lambda *args: True),
        )
        self.goes_red(
            GateTests,
            "test_a_return_with_no_record_is_red_and_records_nothing",
            mock.patch.object(tool, "return_allowed", lambda *args: True),
        )

    def test_a_clean_exit_counted_good_whatever_the_policy_is_caught(self) -> None:
        self.goes_red(
            TenantTests,
            "test_a_container_that_exited_cleanly_is_good_only_when_its_policy_is_no",
            mock.patch.object(tool, "clean_exit_is_good", lambda item: True),
        )

    def test_judging_only_the_containers_that_exist_is_caught(self) -> None:
        def from_containers(reader: tool.Reader, instance: str) -> tuple[str, ...]:
            return tuple(item.service for item in reader.containers_of(instance))

        for name in (
            "test_a_service_the_compose_file_defines_but_never_created_is_red",
            "test_an_instance_whose_compose_file_defines_nothing_is_red",
        ):
            with self.subTest(name=name):
                self.goes_red(
                    TenantTests,
                    name,
                    mock.patch.object(tool, "tenant_services", from_containers),
                )

    def test_a_manifest_that_hides_a_break_is_caught(self) -> None:
        self.goes_red(
            GateTests,
            "test_a_release_whose_manifest_drops_a_unit_or_a_port_is_red",
            mock.patch.object(tool, "vanished", lambda *args: frozenset()),
        )
        self.goes_red(
            ManifestTests,
            "test_an_empty_manifest_is_refused",
            mock.patch.object(tool, "refuse_empty", lambda manifest: None),
        )

    def test_help_on_standard_output_is_caught(self) -> None:
        def plain_parser() -> argparse.ArgumentParser:
            parser = argparse.ArgumentParser()
            parser.add_argument("--mode")
            parser.add_argument("--commit")
            return parser

        self.goes_red(
            GateTests,
            "test_help_and_bad_arguments_print_nothing_on_standard_output",
            mock.patch.object(tool, "_parser", plain_parser),
        )

    def test_a_manifest_read_through_a_link_is_caught(self) -> None:
        def follows(path: Path, *, shared: bool = False) -> str:
            return path.read_text(encoding="ascii")

        self.goes_red(
            GateTests,
            "test_a_manifest_that_is_a_link_or_too_large_is_red_and_judged_again",
            mock.patch.object(tool, "read_private", follows),
        )

    def test_an_older_green_left_to_replay_is_caught(self) -> None:
        for name in (
            "test_a_crashed_return_leaves_no_older_green_to_replay",
            "test_a_timeout_in_a_second_judging_leaves_no_older_green_to_replay",
        ):
            with self.subTest(name=name):
                self.goes_red(
                    GateTests,
                    name,
                    mock.patch.object(tool, "forget_verdict", lambda *args: None),
                )

    def test_a_failed_deletion_ignored_is_caught(self) -> None:
        def ignoring(store: tool.VerdictStore, commit: str) -> None:
            with contextlib.suppress(OSError):
                store.discard(commit)

        self.goes_red(
            GateTests,
            "test_a_verdict_that_cannot_be_deleted_is_red_and_nothing_is_read",
            mock.patch.object(tool, "forget_verdict", ignoring),
        )

    def test_a_red_dropped_when_the_last_read_fails_is_caught(self) -> None:
        for name in (
            "test_a_red_seen_before_the_last_read_failed_is_kept",
            "test_a_red_seen_before_a_timeout_is_kept",
        ):
            with self.subTest(name=name):
                self.goes_red(
                    GateTests,
                    name,
                    mock.patch.object(tool, "with_seen_red", lambda seen, trouble: trouble),
                )

    def test_a_crash_kept_as_a_permanent_red_is_caught(self) -> None:
        for name in (
            "test_a_crash_is_answered_red_but_may_be_judged_again",
            "test_a_red_from_a_timeout_is_judged_again_but_an_observed_red_is_kept",
        ):
            with self.subTest(name=name):
                self.goes_red(
                    VerdictTests if "timeout" in name else GateTests,
                    name,
                    mock.patch.object(tool, "UNSTORED_NAMES", frozenset()),
                )


class GateLimitTests(unittest.TestCase):
    """The gate ends its own run before the program stops it (both files are read as text)."""

    def test_the_gate_ends_its_own_run_before_the_program_stops_it(self) -> None:
        here = Path(__file__).resolve().parent
        gate = (here / "health_gate.py").read_text(encoding="utf-8")
        program = (here.parent / "roles" / "pull_trigger" / "files" / "pull_trigger.py").read_text(
            encoding="utf-8"
        )
        deadline = int(re.findall(r"^GATE_DEADLINE_SECONDS: Final = (\d+)$", gate, re.M)[0])
        margin = int(re.findall(r"^BACKSTOP_MARGIN_SECONDS: Final = (\d+)$", gate, re.M)[0])
        limit = int(re.findall(r"^HEALTH_GATE_TIMEOUT_SECONDS: Final = (\d+)$", program, re.M)[0])
        self.assertLess(deadline + margin, limit)


if __name__ == "__main__":
    unittest.main()
