"""Tests for the canaries of a round trip: a clean result is worth something only if the comparison
would have seen a leftover.

After the return the harness plants one known canary for each boundary the comparison reads and
captures again; every one must be named, else the result is `not proven` and says which boundary
it is blind to. Each boundary has a check that fails saying `fail-open: blind to ...`, and a test
that makes the comparison blind to that boundary and expects the check to fail naming it. The file
boundaries run against the real probe's walk in a temporary root; the rest run against a model
container whose probe can be told to leave a kind of name out. Nothing here starts a container.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from unittest import mock

import host_roundtrip as rt
import host_roundtrip_canary as canary
import host_roundtrip_plant as plant
import host_roundtrip_probe as scope
from test_host_roundtrip import FakeEngine, FakeRunner, complete_state, make_runner

IMAGE = "image@sha256:" + "0" * 64
LISTING_EMPTY = "driver=local project=none listing=0000 entries=0 config=abc"
LISTING_FILLED = "driver=local project=none listing=1111 entries=1 config=abc"
PRESENT = {scope.LAYER_KEY: scope.LAYER_PRESENT, "network:bridge": "driver=bridge"}
DPKG_LOCKED = "dpkg: error: dpkg frontend lock was locked"
PLANT_FAILED = "planting in x exited 3: plant failed: dpkg exited 1"
PROBE_FAILED = "the probe in x exited 3: capture failed"


def reading_for(
    scenario: rt.Scenario, docker: bool = False, grouped: bool = True
) -> canary.Reading:
    """What the comparison reads for a scenario, as the runner gives it to the planner."""
    return canary.Reading(
        policy=scope.make_policy(rt.probe_policy(scenario)),
        patterns=tuple(pattern for pattern, _ in (*scenario.excludes, *rt.DEFAULT_EXCLUDES)),
        matches=lambda pattern, name: rt.pattern_regex(pattern).fullmatch(name) is not None,
        docker=docker,
        grouped=grouped,
    )


def demo_scenario(**fields: object) -> rt.Scenario:
    """A scenario with no Docker, no exclusion, no tree of its own and no stand-in play (a file
    the container names are read from)."""
    base = rt.Scenario("demo", {"beta": "needs a kernel"}, {}, None, {}, ())
    return dataclasses.replace(base, **fields)  # type: ignore[arg-type]


class RecordingRun:
    """Stands in for the commands the planting script runs (accounts, units, packages, Docker)."""

    def __init__(
        self, fail_first: int = 0, volume: str = "/var/lib/docker/volumes/v/_data"
    ) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.stdin: list[bytes | None] = []
        self.fail_first = fail_first
        self.volume = volume

    def __call__(self, argv: Sequence[str], stdin: bytes | None = None) -> str:
        self.calls.append(tuple(argv))
        self.stdin.append(stdin)
        if argv[0] == "dpkg" and self.fail_first > 0:
            self.fail_first -= 1
            raise plant.PlantError(DPKG_LOCKED)
        if argv[:3] == ["docker", "volume", "inspect"]:
            return self.volume + "\n"
        return ""


FILE_VALUE = "file 0644 0:0 14 sha256=planted"
DIR_VALUE = "dir 0644 0:0"


def listed(operation: Mapping[str, object], key: str) -> list[str]:
    """The strings of a list field of an operation, or none."""
    value = operation.get(key, [])
    return [str(item) for item in value] if isinstance(value, list) else []


class ReadingTest(unittest.TestCase):
    """The plan names a canary for each boundary the shipped scenarios claim to read."""

    def test_every_exclusion_rule_and_tree_gets_a_neighbour_and_every_tree_a_name(self) -> None:
        for host in ("micros1", "app1"):
            scenario = rt.load_scenario(host)
            reading = reading_for(scenario)
            plan = canary.build(reading)
            names = {c.name for c in plan.canaries}
            for pattern, _ in (*scenario.excludes, *rt.DEFAULT_EXCLUDES):
                neighbour = canary.beside_rule(pattern, reading)
                self.assertIn(canary.file_name(neighbour), names, f"{host}: {pattern}")
                for _, path in canary.neighbours_of_rule(pattern, reading):
                    self.assertIn(canary.file_name(path), names, f"{host}: {pattern}")
                    self.assertFalse(
                        rt.pattern_regex(pattern).fullmatch(canary.file_name(path)),
                        f"{host}: the neighbour {path} of {pattern} is excluded by it",
                    )
            for tree in reading.policy.excluded:
                for base in (f"{tree}-{canary.MARK}", f"{tree}x", f"{tree}.{canary.MARK}"):
                    inner = f"file:{base}/{canary.MARK}-inner"
                    self.assertIn(inner, names, f"{host}: nothing is planted beside {tree}")
            beside = [c for c in plan.canaries if " beside excluded tree " in c.boundary]
            self.assertEqual(len(beside), 4 * len(reading.policy.excluded), host)
            self.assertEqual(
                sorted(plan.names_only),
                sorted(reading.policy.names_only),
                f"{host}: a names-only tree has no canary",
            )
            under = [c for c in plan.canaries if "directories-only tree" in c.boundary]
            self.assertEqual(len(under), len(reading.policy.dirs_only), host)

    def test_one_canary_for_each_kind_of_boundary_without_docker(self) -> None:
        plan = canary.build(reading_for(rt.load_scenario("micros1")))
        labels = {c.boundary for c in plan.canaries}
        for wanted in (
            "file in a compared tree",
            "directory",
            "systemd unit",
            "armed timer",
            "account",
            "group",
            "package",
            "directory named __pycache__, which keeps its own entry",
        ):
            self.assertIn(wanted, labels)
        self.assertFalse(any("docker" in label for label in labels))
        self.assertIn("no docker canary: the capture reads no Docker layer here", plan.notes)
        self.assertEqual(plan.later, ())

    def test_docker_canaries_are_planned_only_where_a_layer_is_read(self) -> None:
        plan = canary.build(reading_for(rt.load_scenario("app1"), docker=True))
        labels = {c.boundary for c in plan.canaries}
        for wanted in (
            "docker image tag",
            "docker container",
            "docker container with a generated name",
            "docker compose project",
            "docker volume",
            "docker network",
            "file in a docker volume",
        ):
            self.assertIn(wanted, labels)
        self.assertEqual([op["op"] for op in plan.later], ["volume_file"])
        (volume_file,) = (c for c in plan.canaries if c.boundary == "file in a docker volume")
        self.assertEqual((volume_file.expect, volume_file.field), ("changed", "listing"))
        self.assertEqual(volume_file.phase, canary.PHASE_VOLUME)
        generated = [c for c in plan.canaries if "generated name" in c.boundary]
        self.assertTrue(generated[0].prefix)
        ungrouped = canary.build(reading_for(rt.load_scenario("app1"), docker=True, grouped=False))
        (named,) = (c for c in ungrouped.canaries if "generated name" in c.boundary)
        self.assertEqual(named.name, "container:hostrt_canary")

    def test_a_neighbour_is_in_the_directory_of_its_rule_and_not_matched_by_it(self) -> None:
        reading = reading_for(demo_scenario())
        self.assertEqual(
            canary.beside_rule("file:/etc/machine-id", reading), "/etc/machine-id.hostrt-canary"
        )
        wildcard = canary.beside_rule("file:/etc/ssh/ssh_host_*", reading)
        self.assertEqual(wildcard, "/etc/ssh/ssh_host-hostrt-canary")
        self.assertIsNone(
            rt.pattern_regex("file:/etc/ssh/ssh_host_*").fullmatch(f"file:{wildcard}")
        )

    def test_every_rule_gets_the_names_a_wider_rule_would_swallow(self) -> None:
        """One character longer, a suffix after a dot, and a sibling with the same start."""
        reading = reading_for(demo_scenario())
        exact = canary.neighbours_of_rule("file:/etc/machine-id", reading)
        self.assertEqual(
            exact,
            [
                ("", "/etc/machine-id.hostrt-canary"),
                (canary.LONGER, "/etc/machine-idx"),
                (canary.SIBLING, "/etc/machine-i-hostrt-canary"),
            ],
        )
        wild = canary.neighbours_of_rule("file:/etc/ssh/ssh_host_*", reading)
        self.assertEqual(
            wild,
            [
                ("", "/etc/ssh/ssh_host-hostrt-canary"),
                (canary.LONGER, "/etc/ssh/ssh_hostx"),
                (canary.DOTTED, "/etc/ssh/ssh_host.hostrt-canary"),
            ],
        )

    def test_a_neighbour_the_rule_itself_matches_is_left_out_not_planted(self) -> None:
        reading = reading_for(demo_scenario())
        found = canary.neighbours_of_rule("file:/etc/hostrt-canary-*", reading)
        self.assertEqual(
            found,
            [("", "/etc/hostrt-canaryx"), (canary.DOTTED, "/etc/hostrt-canary.hostrt-canary")],
        )
        for pattern in ("file:/etc/a*", "file:/etc/*"):
            with self.assertRaisesRegex(canary.CanaryError, "no neighbour of it can be told"):
                canary.neighbours_of_rule(pattern, reading)

    def test_a_rule_that_no_canary_can_sit_beside_is_refused_by_name(self) -> None:
        reading = reading_for(demo_scenario())
        for pattern in (
            "unit:thing.service",
            "package:thing:amd64",
            "file:/etc/**",
            "file:/etc/*/thing",
            "file:thing",
        ):
            with self.assertRaisesRegex(canary.CanaryError, re.escape(pattern)):
                canary.beside_rule(pattern, reading)

    def test_a_neighbour_inside_another_excluded_tree_is_left_out_and_said_so(self) -> None:
        scenario = demo_scenario(excludes=(("file:/tmp/thing", "scratch"),))
        plan = canary.build(reading_for(scenario))
        self.assertTrue(any("exclusion rule file:/tmp/thing" in note for note in plan.notes))
        self.assertFalse(any("exclusion rule file:/tmp/thing" in c.boundary for c in plan.canaries))

    def test_two_canaries_on_one_path_are_refused(self) -> None:
        reading = reading_for(demo_scenario())
        with (
            mock.patch.object(canary, "COMPARED_DIR", canary.COMPARED_FILE),
            self.assertRaisesRegex(canary.CanaryError, "two canaries want the path"),
        ):
            canary.build(reading)

    def test_two_rules_of_one_directory_that_share_a_neighbour_plant_it_once(self) -> None:
        scenario = demo_scenario(
            excludes=(("file:/etc/thing", "a file"), ("file:/etc/thing.*", "a family"))
        )
        plan = canary.build(reading_for(scenario))
        paths = [op["path"] for op in plan.first if op["op"] in ("file", "dir")]
        self.assertEqual(len(paths), len(set(paths)))
        self.assertIn("/etc/thingx", paths)

    def test_the_canaries_name_nothing_a_role_could_own(self) -> None:
        """Every name carries the mark, but the one-character neighbours of a rule or a tree:
        they are the names a wider rule would swallow, and a name a role owns is refused when it
        is already in the capture."""
        reading = reading_for(rt.load_scenario("app1"), docker=True)
        plan = canary.build(reading)
        longer = {
            path
            for pattern in reading.patterns
            for kind, path in canary.neighbours_of_rule(pattern, reading)
            if kind == canary.LONGER or path.endswith("x")
        }
        for op in (*plan.first, *plan.later, *plan.change):
            for key in ("path", "tree", "name", "tag", "volume", "unit"):
                value = op.get(key)
                if isinstance(value, str) and op["op"] != "names_only" and value not in longer:
                    self.assertIn("canary", value.replace("_", "-"), f"{op['op']} {key} {value}")


class JudgeTest(unittest.TestCase):
    def test_left_changed_prefix_and_phase_are_each_read_as_they_are_written(self) -> None:
        left_one = canary.Canary("a file", "file:/x")
        prefixed = canary.Canary("a group", "container:unnamed image=i command=", prefix=True)
        changed = canary.Canary("a volume", "volume:v", "changed", field="listing", phase=2)
        every = [left_one, prefixed, changed]
        first = canary.judge(
            every, 1, {"file:/x", "container:unnamed image=i command=abc"}, {"volume:v": ["config"]}
        )
        self.assertEqual([o.seen for o in first], [True, True])
        self.assertEqual([o.canary for o in first], [left_one, prefixed])
        second = canary.judge(every, 2, set(), {"volume:v": ["config"]})
        self.assertEqual([o.seen for o in second], [False])
        second = canary.judge(every, 2, set(), {"volume:v": ["config", "listing"]})
        self.assertEqual([o.seen for o in second], [True])
        self.assertFalse(canary.judge(every, 1, set(), {"file:/x": ["value"]})[0].seen)

    def test_a_name_already_in_the_capture_is_found_before_it_can_read_as_seen(self) -> None:
        state = {"file:/x": "f", "container:unnamed image=i command=abc": "v"}
        found = canary.present(
            [
                canary.Canary("a", "file:/x"),
                canary.Canary("b", "container:unnamed image=i command=", prefix=True),
                canary.Canary("c", "file:/y"),
                canary.Canary("d", "file:/x", "changed"),
            ],
            state,
        )
        self.assertEqual(found, ["container:unnamed image=i command=", "file:/x"])


class PlanterTest(unittest.TestCase):
    """The script that runs in the container, against a temporary root."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.run_ = RecordingRun()
        self.planter = plant.Planter(self.root, self.run_, pause=lambda seconds: None)

    def test_a_file_and_a_directory_are_made_and_never_overwritten(self) -> None:
        self.planter.plant([{"op": "file", "path": "/etc/a/f"}, {"op": "dir", "path": "/opt/d/e"}])
        self.assertEqual((self.root / "etc/a/f").read_text(encoding="utf-8"), plant.CONTENT)
        self.assertTrue((self.root / "opt/d/e").is_dir())
        for operation in ({"op": "file", "path": "/etc/a/f"}, {"op": "dir", "path": "/opt/d/e"}):
            with self.assertRaisesRegex(plant.PlantError, "already exists"):
                self.planter.plant([operation])

    def test_a_path_that_climbs_out_of_the_root_or_is_not_absolute_is_refused(self) -> None:
        for path in ("/etc/../x", "etc/x"):
            with self.assertRaises(plant.PlantError):
                self.planter.plant([{"op": "file", "path": path}])

    def test_a_names_only_tree_gets_a_new_file_or_a_file_tree_a_flipped_mode(self) -> None:
        reports = self.planter.plant([{"op": "names_only", "tree": "/var/lib/systemd"}])
        self.assertEqual(
            reports,
            [
                {
                    "tree": "/var/lib/systemd",
                    "name": "file:/var/lib/systemd/hostrt-canary-names-only",
                    "expect": "left",
                }
            ],
        )
        target = self.root / "var/lib/fail2ban/fail2ban.sqlite3"
        target.parent.mkdir(parents=True)
        target.write_text("db", encoding="utf-8")
        target.chmod(0o640)
        (report,) = self.planter.plant(
            [{"op": "names_only", "tree": "/var/lib/fail2ban/fail2ban.sqlite3"}]
        )
        self.assertEqual(report["expect"], "changed")
        self.assertEqual(report["name"], "file:/var/lib/fail2ban/fail2ban.sqlite3")
        self.assertEqual(target.stat().st_mode & 0o777, 0o641)
        self.assertEqual(target.read_text(encoding="utf-8"), "db")

    def test_an_account_a_group_a_unit_and_a_timer_are_made_with_the_system_tools(self) -> None:
        self.planter.plant(
            [
                {"op": "group", "name": "hostrt-canary"},
                {"op": "user", "name": "hostrt-canary", "group": "hostrt-canary"},
                {"op": "unit", "name": "hostrt-canary.service", "text": "[Unit]\n"},
                {"op": "start", "unit": "hostrt-canary-armed.timer"},
            ]
        )
        self.assertEqual(self.run_.calls[0], ("groupadd", "--system", "hostrt-canary"))
        user = self.run_.calls[1]
        self.assertEqual(user[0], "useradd")
        self.assertIn("--no-user-group", user)
        self.assertEqual(user[-1], "hostrt-canary")
        self.assertEqual(self.run_.calls[2], ("systemctl", "daemon-reload"))
        self.assertEqual(self.run_.calls[3], ("systemctl", "start", "hostrt-canary-armed.timer"))
        self.assertTrue((self.root / "etc/systemd/system/hostrt-canary.service").is_file())
        with self.assertRaisesRegex(plant.PlantError, "not a unit name"):
            self.planter.plant([{"op": "unit", "name": "a/b.service", "text": "x"}])

    def test_a_package_is_built_and_installed_and_waits_for_the_lock(self) -> None:
        self.run_.fail_first = 2
        self.planter.plant([{"op": "package", "name": "hostrt-canary"}])
        kinds = [call[0] for call in self.run_.calls]
        self.assertEqual(kinds, ["dpkg-deb", "dpkg", "dpkg", "dpkg"])
        self.assertIn("--build", self.run_.calls[0])
        self.run_.calls.clear()
        self.run_.fail_first = 99
        with self.assertRaisesRegex(plant.PlantError, "locked"):
            self.planter.plant([{"op": "package", "name": "hostrt-canary"}])
        self.assertEqual(len(self.run_.calls), 1 + plant.DPKG_TRIES)

    def test_docker_objects_are_imported_not_pulled_and_a_volume_file_lands_in_the_volume(
        self,
    ) -> None:
        self.planter.plant(
            [
                {"op": "docker_image", "tag": "hostrt-canary:canary"},
                {
                    "op": "docker_container",
                    "name": "hostrt-canary",
                    "image": "hostrt-canary:canary",
                    "labels": ["com.docker.compose.project=hostrt-canary"],
                },
                {"op": "docker_volume", "name": "hostrt-canary"},
                {"op": "docker_network", "name": "hostrt-canary"},
                {"op": "volume_file", "volume": "hostrt-canary", "name": "hostrt-canary-file"},
            ]
        )
        self.assertEqual(self.run_.calls[0], ("docker", "import", "-", "hostrt-canary:canary"))
        archive = self.run_.stdin[0]
        self.assertIsNotNone(archive)
        self.assertEqual(self.run_.stdin[1], None)
        create = self.run_.calls[1]
        self.assertEqual(create[:4], ("docker", "create", "--name", "hostrt-canary"))
        self.assertIn("--label", create)
        self.assertEqual(create[-2:], ("hostrt-canary:canary", "/hostrt-canary"))
        self.assertEqual(self.run_.calls[2], ("docker", "volume", "create", "hostrt-canary"))
        self.assertEqual(self.run_.calls[3], ("docker", "network", "create", "hostrt-canary"))
        written = self.root / "var/lib/docker/volumes/v/_data/hostrt-canary-file"
        self.assertTrue(written.is_file())

    def test_a_file_is_changed_in_content_at_the_same_size_in_mode_and_in_owner(self) -> None:
        owners: list[tuple[Path, int, int]] = []
        planter = plant.Planter(
            self.root, self.run_, chown=lambda path, uid, gid: owners.append((path, uid, gid))
        )
        planter.plant([{"op": "file", "path": "/etc/a"}, {"op": "file", "path": "/etc/b"}])
        target = self.root / "etc/a"
        planter.plant([{"op": "rewrite", "path": "/etc/a"}])
        self.assertEqual(target.read_text(encoding="utf-8"), "HOSTRT-CANARY\n")
        self.assertEqual(len(target.read_bytes()), len(plant.CONTENT))
        planter.plant([{"op": "chmod", "path": "/etc/b", "mode": "0600"}])
        self.assertEqual((self.root / "etc/b").stat().st_mode & 0o7777, 0o600)
        planter.plant([{"op": "chown", "path": "/etc/b", "uid": 1, "gid": 2}])
        self.assertEqual(owners, [(self.root / "etc/b", 1, 2)])

    def test_a_change_of_what_is_not_there_or_is_not_what_was_planted_is_refused(self) -> None:
        for operation in (
            {"op": "rewrite", "path": "/etc/missing"},
            {"op": "chmod", "path": "/etc/missing", "mode": "0600"},
            {"op": "chown", "path": "/etc/missing", "uid": 1, "gid": 1},
        ):
            with self.assertRaisesRegex(plant.PlantError, "not a file to change"):
                self.planter.plant([operation])
        (self.root / "etc").mkdir()
        (self.root / "etc/other").write_text("a role's own file\n", encoding="utf-8")
        with self.assertRaisesRegex(plant.PlantError, "not the file that was planted"):
            self.planter.plant([{"op": "rewrite", "path": "/etc/other"}])
        for bad in ("rw", "9"):
            with self.assertRaisesRegex(plant.PlantError, "not an octal mode"):
                self.planter.plant([{"op": "chmod", "path": "/etc/other", "mode": bad}])
        for operation in (
            {"op": "chown", "path": "/etc/other", "uid": "1", "gid": 1},
            {"op": "chown", "path": "/etc/other", "uid": True, "gid": 1},
        ):
            with self.assertRaisesRegex(plant.PlantError, "not a whole number"):
                self.planter.plant([operation])

    def test_a_package_is_rebuilt_at_a_higher_version_and_a_unit_is_enabled(self) -> None:
        self.planter.plant(
            [
                {"op": "package", "name": "hostrt-canary", "version": "2"},
                {"op": "enable", "unit": "hostrt-canary-enabled.service"},
            ]
        )
        self.assertEqual(
            self.run_.calls[-1], ("systemctl", "enable", "hostrt-canary-enabled.service")
        )
        self.assertIn("dpkg", [call[0] for call in self.run_.calls])
        control = plant.PACKAGE_CONTROL.format(name="hostrt-canary", version="2")
        self.assertIn("Version: 2\n", control)
        self.assertIn("Version: 1\n", plant.PACKAGE_CONTROL.format(name="x", version="1"))

    def test_a_docker_object_is_made_again_under_its_name_with_what_differs(self) -> None:
        base = {"image": "hostrt-canary:canary", "labels": []}
        self.planter.plant(
            [
                {"op": "docker_image", "tag": "hostrt-canary:retag", "content": "changed"},
                {
                    "op": "docker_container",
                    "name": "c",
                    "env": ["A=b"],
                    "command": ["/hostrt-canary", "x"],
                    "replace": True,
                    **base,
                },
                {
                    "op": "docker_network",
                    "name": "n",
                    "options": ["o=1"],
                    "internal": True,
                    "replace": True,
                },
                {"op": "docker_volume", "name": "v", "labels": ["k=v"], "replace": True},
            ]
        )
        calls = self.run_.calls
        self.assertEqual(calls[0], ("docker", "import", "-", "hostrt-canary:retag"))
        layer = self.run_.stdin[0]
        self.assertIsNotNone(layer)
        self.assertIn(b"changed", layer or b"")
        self.assertEqual(calls[1], ("docker", "rm", "--force", "--volumes", "c"))
        create = ("docker", "create", "--name", "c", "--env", "A=b")
        self.assertEqual(calls[2], (*create, "hostrt-canary:canary", "/hostrt-canary", "x"))
        self.assertEqual(calls[3], ("docker", "network", "rm", "n"))
        self.assertEqual(
            calls[4], ("docker", "network", "create", "--opt", "o=1", "--internal", "n")
        )
        self.assertEqual(calls[5], ("docker", "volume", "rm", "v"))
        self.assertEqual(calls[6], ("docker", "volume", "create", "--label", "k=v", "v"))

    def test_an_object_is_not_removed_unless_it_is_to_be_replaced(self) -> None:
        self.planter.plant(
            [{"op": "docker_volume", "name": "v"}, {"op": "docker_network", "name": "n"}]
        )
        self.assertFalse([c for c in self.run_.calls if "rm" in c])

    def test_an_unknown_operation_a_missing_field_and_a_bad_shape_are_refused(self) -> None:
        for operations in (
            [{"op": "format"}],
            [{"op": "file"}],
            [{"op": "file", "path": ""}],
            ["file"],
            [{"op": "docker_container", "name": "n", "image": "i", "labels": "x"}],
        ):
            with self.assertRaises(plant.PlantError, msg=str(operations)):
                self.planter.plant(operations)

    def test_the_script_stands_alone_and_prints_reports_or_the_reason(self) -> None:
        with plant_path().open("rb") as handle:
            done = subprocess.run(  # noqa: S603
                [sys.executable, "-I", "-", "[]"],
                stdin=handle,
                capture_output=True,
                check=False,
                timeout=60,
            )
        self.assertEqual((done.returncode, json.loads(done.stdout)), (0, {"reports": []}))
        for argument in ("not json", '{"op": "file"}', '[{"op": "format"}]'):
            with plant_path().open("rb") as handle:
                bad = subprocess.run(  # noqa: S603
                    [sys.executable, "-I", "-", argument],
                    stdin=handle,
                    capture_output=True,
                    check=False,
                    timeout=60,
                )
            self.assertEqual(bad.returncode, 3, argument)
            self.assertIn(b"plant failed", bad.stderr)
            self.assertEqual(bad.stdout, b"")


def plant_path() -> Path:
    return Path(plant.__file__)


class EnginePlantTest(unittest.TestCase):
    """What the harness does with the script's answer."""

    def engine(self) -> rt.Engine:
        return rt.Engine({}, IMAGE, "fake")

    def answer(self, code: int, out: bytes, err: bytes = b"") -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(["docker"], code, out, err)

    def test_the_script_is_fed_on_stdin_with_the_operations_as_its_argument(self) -> None:
        done = self.answer(
            0, b'{"reports": [{"tree": "/t", "name": "file:/t/x", "expect": "left"}]}'
        )
        with mock.patch.object(subprocess, "run", return_value=done) as called:
            reports = self.engine().plant("c", [{"op": "dir", "path": "/opt/x"}])
        self.assertEqual(reports, [{"tree": "/t", "name": "file:/t/x", "expect": "left"}])
        argv = called.call_args.args[0]
        self.assertEqual(argv[:6], ["docker", "exec", "-i", "c", "python3", "-"])
        self.assertEqual(json.loads(argv[6]), [{"op": "dir", "path": "/opt/x"}])

    def test_a_script_that_fails_or_prints_what_is_not_a_report_is_not_proven(self) -> None:
        for done in (
            self.answer(3, b"", b"plant failed: dpkg exited 1"),
            self.answer(0, b""),
            self.answer(0, b"[]"),
            self.answer(0, b'{"reports": "x"}'),
            self.answer(0, b'{"reports": [{"name": 1}]}'),
        ):
            with (
                mock.patch.object(subprocess, "run", return_value=done),
                self.assertRaises(rt.CaptureError, msg=repr(done)),
            ):
                self.engine().plant("c", [])
        for error in (subprocess.TimeoutExpired(["docker"], 600), OSError("gone")):
            with (
                mock.patch.object(subprocess, "run", side_effect=error),
                self.assertRaises(rt.CaptureError),
            ):
                self.engine().plant("c", [])


class ModelEngine(FakeEngine):
    """An engine whose container shows what was planted in it, to the extent the probe reads it.

    `blind` says which names its probe leaves out (a capture blind to a kind), `reads` rewrites a
    name's value as a probe that does not read some property of it would (a value with the mode
    left out), `forget_timers` makes the quiet record forget an armed timer, and `stale_listing`
    makes a volume's fingerprint ignore the files in it. The container's world is gone when it is
    removed, as in a real run.
    """

    def __init__(
        self,
        states: Sequence[rt.State],
        blind: Callable[[str], bool] = lambda name: False,
        forget_timers: bool = False,
        stale_listing: bool = False,
        grouped: bool = True,
        reads: Callable[[str, str], str] = lambda name, value: value,
    ) -> None:
        super().__init__(states)
        self.blind = blind
        self.reads = reads
        self.forget_timers = forget_timers
        self.stale_listing = stale_listing
        self.grouped = grouped
        self.world: dict[str, str] = {}
        self.timers: list[str] = []
        self.last: rt.State = {}
        self.planted: list[Sequence[Mapping[str, object]]] = []

    def remove(self, name: str) -> None:
        self.events.append("remove")
        self.world = {}
        self.timers = []

    def quiesce(self, name: str, docker_mode: str = scope.MODE_AUTO) -> rt.Quiet:
        if self.forget_timers:
            return rt.Quiet()
        return rt.Quiet(tuple((timer, "active") for timer in self.timers))

    def probe(self, name: str, policy: Mapping[str, object]) -> rt.State:
        if not self.world and not self.timers:
            self.last = super().probe(name, policy)
            return self.last
        self.events.append("capture")
        state = {**self.last, **self.world}
        return {key: self.reads(key, value) for key, value in state.items() if not self.blind(key)}

    def plant(self, name: str, operations: Sequence[Mapping[str, object]]) -> list[dict[str, str]]:
        self.events.append("plant")
        self.planted.append(operations)
        reports: list[dict[str, str]] = []
        for operation in operations:
            reports += self.make(operation)
        return reports

    def make(self, operation: Mapping[str, object]) -> list[dict[str, str]]:
        kind = str(operation["op"])
        word = {key: str(value) for key, value in operation.items()}
        if kind in ("file", "dir"):
            self.world[f"file:{word['path']}"] = FILE_VALUE if kind == "file" else DIR_VALUE
        elif kind == "names_only":
            child = f"{word['tree']}/{plant.NAMES_ONLY_CHILD}"
            self.world[f"file:{child}"] = FILE_VALUE
            return [{"tree": word["tree"], "name": f"file:{child}", "expect": "left"}]
        elif kind == "group":
            self.world[f"group:{word['name']}"] = "999"
        elif kind == "user":
            self.world[f"user:{word['name']}"] = "999:999"
        elif kind in ("unit", "start", "enable"):
            self.unit(kind, operation)
        elif kind == "package":
            self.world[f"package:{word['name']}:all"] = word.get("version", "1")
        elif kind in ("rewrite", "chmod", "chown"):
            self.change_file(kind, word)
        elif kind == "volume_file" and not self.stale_listing:
            self.world[f"volume:{word['volume']}"] = LISTING_FILLED
        elif kind.startswith("docker_"):
            self.docker_object(kind, operation)
        return []

    def change_file(self, kind: str, word: Mapping[str, str]) -> None:
        """Change a file the model holds, as the planting script does."""
        key = f"file:{word['path']}"
        shape, mode, owner, size, content = self.world[key].split()
        if kind == "rewrite":
            content = "sha256=rewritten"
        elif kind == "chmod":
            mode = word["mode"]
        else:
            owner = f"{word['uid']}:{word['gid']}"
        self.world[key] = f"{shape} {mode} {owner} {size} {content}"

    def unit(self, kind: str, operation: Mapping[str, object]) -> None:
        """A unit file, its enabling, and the start of a service or a timer."""
        name = str(operation.get("name") or operation["unit"])
        key = f"unit:{name}"
        if kind == "unit":
            enabled = "disabled" if "[Install]" in str(operation["text"]) else "static"
            self.world[key] = f"enabled-state={enabled}"
            self.world[f"file:/etc/systemd/system/{name}"] = FILE_VALUE
        elif kind == "enable":
            self.world[key] = "enabled-state=enabled"
        elif name.endswith(".timer"):
            self.timers.append(name)
            self.world[key] = "enabled-state=static active=active/waiting"
        else:
            enabled = self.world[key].split()[0]
            self.world[key] = f"{enabled} load=loaded active=active/running"

    def docker_object(self, kind: str, operation: Mapping[str, object]) -> None:
        """A Docker object: an image by its content, a container by its configuration, a volume
        by its project label, a network by its options. Made again under a name, it differs."""
        name = str(operation.get("name") or operation["tag"])
        if kind == "docker_image":
            ident = hash(str(operation.get("content", "")))
            self.world[f"image:{name}"] = f"id=sha256:{ident} digests=none"
        elif kind == "docker_container":
            self.container(operation)
        elif kind == "docker_volume":
            labels = dict(item.split("=", 1) for item in listed(operation, "labels"))
            project = labels.get(scope.COMPOSE_PROJECT, "none")
            names = ",".join(sorted(labels)) or "none"
            changed = hash(tuple(sorted(labels.items())))
            self.world[f"volume:{name}"] = LISTING_EMPTY.replace(
                "project=none", f"project={project} labels={names} label_hash={changed}"
            )
        else:
            options = hash(tuple(listed(operation, "options")))
            internal = str(bool(operation.get("internal"))).lower()
            self.world[f"network:{name}"] = (
                f"driver=bridge scope=local internal={internal} config={options}"
            )

    def container(self, operation: Mapping[str, object]) -> None:
        name = str(operation["name"])
        environment = hash(tuple(listed(operation, "env")))
        command = hash(tuple(listed(operation, "command")))
        value = f"image=x state=created config=e{environment}c{command}"
        if operation["labels"]:
            self.world[f"compose:{canary.MARK}"] = "services=none containers=1"
        elif self.grouped and scope.GENERATED_NAME.fullmatch(name):
            image = str(operation["image"])
            self.world[f"container:unnamed image={image} command=abc123"] = "count=1"
            return
        self.world[f"container:{name}"] = value


def run_model(
    engine: ModelEngine,
    scenario: rt.Scenario | None = None,
    runner: type[FakeRunner] = FakeRunner,
    canaries: bool = True,
) -> rt.Result:
    """Run the whole round trip against the model, with the canary pass on."""
    driver = make_runner(engine, runner, scenario or demo_scenario())
    driver.canaries = canaries
    return driver.run()


def states(docker: bool = False, leftover: bool = False) -> list[rt.State]:
    """The four real captures: older, newer, older again, control."""
    base = complete_state(PRESENT if docker else None)
    after = {**base, "file:/etc/new": "x"}
    returned = {**base, "file:/etc/left": "x"} if leftover else base
    return [base, after, returned, base]


class RunTest(unittest.TestCase):
    def test_a_clean_return_with_every_canary_named_says_how_many(self) -> None:
        result = run_model(ModelEngine(states()))
        self.assertEqual(result.verdict, "clean")
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.captures_compared, 4)
        self.assertGreater(result.canaries_planted, 20)
        self.assertEqual(result.canaries_seen, result.canaries_planted)
        text = rt.render(result)
        self.assertIn(
            f"canaries planted: {result.canaries_planted}, seen: {result.canaries_seen}", text
        )
        self.assertIn("captures compared: 4 of 4", text)
        data = json.loads(rt.result_json(result))["canaries"]
        self.assertEqual(data["planted"], result.canaries_planted)
        self.assertEqual(data["seen"], result.canaries_seen)
        self.assertEqual((data["required"], data["blind"], data["failure"]), (True, [], ""))
        self.assertEqual(len(data["boundaries"]), data["planted"])
        self.assertTrue(all(item["seen"] for item in data["boundaries"]))

    def test_with_docker_every_object_is_planted_and_the_volume_file_takes_a_second_pass(
        self,
    ) -> None:
        engine = ModelEngine(states(docker=True))
        scenario = demo_scenario(docker_expected="a daemon")
        result = run_model(engine, scenario)
        self.assertEqual(result.verdict, "clean", result.reason)
        self.assertEqual(len(engine.planted), 3)
        self.assertEqual([op["op"] for op in engine.planted[1]], ["volume_file"])
        kinds = {str(op["op"]) for op in engine.planted[2]}
        files = {"rewrite", "chmod", "chown", "package", "enable", "start"}
        docker = {"docker_image", "docker_container", "docker_network", "docker_volume"}
        self.assertEqual(kinds, files | docker)
        self.assertEqual(engine.events.count("plant"), 3)
        boundaries = {o.canary.boundary for o in result.canary_outcomes}
        self.assertIn("file in a docker volume", boundaries)
        self.assertEqual(result.canaries_seen, result.canaries_planted)
        plain = run_model(ModelEngine(states()))
        self.assertGreater(result.canaries_planted, plain.canaries_planted)

    def test_a_canary_is_never_a_leftover_and_never_changes_the_real_comparison(self) -> None:
        for leftover in (False, True):
            with_canaries = run_model(ModelEngine(states(leftover=leftover)))
            without = run_model(ModelEngine(states(leftover=leftover)), canaries=False)
            self.assertEqual(
                [d.line() for d in with_canaries.differences],
                [d.line() for d in without.differences],
            )
            self.assertEqual(with_canaries.newer_changed_state, without.newer_changed_state)
            self.assertEqual(with_canaries.captures_compared, without.captures_compared)
            self.assertNotIn(
                "hostrt-canary", "\n".join(d.line() for d in with_canaries.differences)
            )
            self.assertEqual(with_canaries.verdict, "leftover" if leftover else "clean")
            self.assertEqual(with_canaries.exit_code, 1 if leftover else 0)
        self.assertEqual(without.verdict, "leftover")

    def test_the_canaries_are_planted_after_the_last_real_capture_and_die_with_the_container(
        self,
    ) -> None:
        engine = ModelEngine(states(docker=True))
        run_model(engine, demo_scenario(docker_expected="a daemon"))
        events = engine.events
        first = events.index("plant")
        self.assertEqual(events[:first].count("capture"), 4, "a canary came before a real capture")
        self.assertEqual(events[first:].index("remove") > 0, True)
        self.assertEqual(events.count("capture"), 4 + 3)
        self.assertEqual(events[-1], "remove")
        self.assertEqual(engine.world, {})

    def test_the_real_verdict_is_complete_before_the_first_canary_is_planted(self) -> None:
        """The control is the container the canaries go in, so the real comparison, control
        included, is made before anything is planted."""
        engine = ModelEngine(states(leftover=True))
        driver = make_runner(engine, FakeRunner, demo_scenario())
        driver.canaries = True
        at_plant: list[tuple[list[str], int, int]] = []
        real_plant = engine.plant

        def watching(name: str, operations: Sequence[Mapping[str, object]]) -> list[dict[str, str]]:
            at_plant.append(
                (
                    [d.name for d in driver.result.differences],
                    driver.result.newer_changed_state,
                    driver.result.captures_compared,
                )
            )
            return real_plant(name, operations)

        with mock.patch.object(engine, "plant", watching):
            result = driver.run()
        self.assertEqual(at_plant[0], (["file:/etc/left"], 1, 4))
        self.assertEqual(result.verdict, "leftover")

    def test_a_run_where_the_canary_pass_is_off_says_nothing_about_canaries(self) -> None:
        result = run_model(ModelEngine(states()), canaries=False)
        self.assertEqual(result.verdict, "clean")
        self.assertNotIn("canaries planted", rt.render(result))
        self.assertFalse(json.loads(rt.result_json(result))["canaries"]["required"])


# Each boundary: what the comparison is blind to (the names its probe leaves out), the label the
# result must give it, and the names that must be the only ones read as not seen.
FAILURES: tuple[tuple[str, Callable[[str], bool], set[str]], ...] = (
    (
        "file in a compared tree",
        lambda n: n == "file:/etc/hostrt-canary-file",
        {"file:/etc/hostrt-canary-file"},
    ),
    ("directory", lambda n: n == "file:/opt/hostrt-canary-dir", {"file:/opt/hostrt-canary-dir"}),
    (
        "systemd unit",
        lambda n: n == "unit:hostrt-canary.service",
        {"unit:hostrt-canary.service"},
    ),
    ("account", lambda n: n == "user:hostrt-canary", {"user:hostrt-canary"}),
    ("group", lambda n: n == "group:hostrt-canary", {"group:hostrt-canary"}),
    ("package", lambda n: n.startswith("package:hostrt-canary"), {"package:hostrt-canary:all"}),
    (
        "directory named __pycache__, which keeps its own entry",
        lambda n: n.endswith("/__pycache__"),
        {"file:/opt/hostrt-canary-dirname-0/__pycache__"},
    ),
    (
        "file beside exclusion rule file:/etc/machine-id",
        lambda n: n == "file:/etc/machine-id.hostrt-canary",
        {"file:/etc/machine-id.hostrt-canary"},
    ),
    (
        "file beside exclusion rule file:/etc/machine-id (one character longer)",
        lambda n: n == "file:/etc/machine-idx",
        {"file:/etc/machine-idx"},
    ),
    (
        "file beside exclusion rule file:/etc/machine-id (a sibling with the same start)",
        lambda n: n == "file:/etc/machine-i-hostrt-canary",
        {"file:/etc/machine-i-hostrt-canary"},
    ),
    (
        "file beside exclusion rule file:/etc/ssh/ssh_host_* (a suffix after a dot)",
        lambda n: n == "file:/etc/ssh/ssh_host.hostrt-canary",
        {"file:/etc/ssh/ssh_host.hostrt-canary"},
    ),
    (
        "file in a directory beside excluded tree /tmp",
        lambda n: n == "file:/tmp-hostrt-canary/hostrt-canary-inner",
        {"file:/tmp-hostrt-canary/hostrt-canary-inner"},
    ),
    (
        "file in a directory beside excluded tree /tmp (one character longer)",
        lambda n: n == "file:/tmpx/hostrt-canary-inner",
        {"file:/tmpx/hostrt-canary-inner"},
    ),
    (
        "file in a directory beside excluded tree /tmp (a suffix after a dot)",
        lambda n: n == "file:/tmp.hostrt-canary/hostrt-canary-inner",
        {"file:/tmp.hostrt-canary/hostrt-canary-inner"},
    ),
    (
        "file in a directory beside excluded tree /tmp (a sibling with the same start)",
        lambda n: n == "file:/tm-hostrt-canary/hostrt-canary-inner",
        {"file:/tm-hostrt-canary/hostrt-canary-inner"},
    ),
    (
        "dir in a directory beside excluded tree /var/log/journal",
        lambda n: n == "file:/var/log/journal-hostrt-canary/hostrt-canary-inner",
        {"file:/var/log/journal-hostrt-canary/hostrt-canary-inner"},
    ),
    (
        "new file in names-only tree /var/lib/systemd",
        lambda n: n == "file:/var/lib/systemd/hostrt-canary-names-only",
        {"file:/var/lib/systemd/hostrt-canary-names-only"},
    ),
    (
        "new directory under directories-only tree /var/log",
        lambda n: n == "file:/var/log/hostrt-canary-dir",
        {"file:/var/log/hostrt-canary-dir"},
    ),
)
DOCKER_FAILURES: tuple[tuple[str, Callable[[str], bool], set[str]], ...] = (
    (
        "docker image tag",
        lambda n: n == "image:hostrt-canary:canary",
        {"image:hostrt-canary:canary"},
    ),
    (
        "docker container",
        lambda n: n == "container:hostrt-canary",
        {"container:hostrt-canary"},
    ),
    (
        "docker container with a generated name",
        lambda n: n.startswith("container:unnamed"),
        {"container:unnamed image=hostrt-canary:canary command="},
    ),
    ("docker compose project", lambda n: n.startswith("compose:"), {"compose:hostrt-canary"}),
    ("docker volume", lambda n: n == "volume:hostrt-canary", {"volume:hostrt-canary"}),
    ("docker network", lambda n: n == "network:hostrt-canary", {"network:hostrt-canary"}),
)


class BlindTest(unittest.TestCase):
    """Each boundary the comparison is blind to turns the result `not proven`, naming it."""

    def check_blind_is_named(
        self,
        engine: ModelEngine,
        label: str,
        names: set[str],
        scenario: rt.Scenario | None = None,
        also: Sequence[str] = (),
    ) -> None:
        """Run the model and require the result to be not proven, blind to exactly `label` (and
        to the boundaries in `also`, which a blindness to this one brings with it)."""
        labels = [label, *also]
        result = run_model(engine, scenario)
        text = rt.render(result)
        blind = {o.canary.name for o in result.canary_outcomes if not o.seen}
        self.assertEqual(result.verdict, "not proven", label)
        self.assertEqual(result.exit_code, 3, label)
        self.assertEqual(blind, names, label)
        self.assertIn(f"not proven: blind to {label}: ", text, label)
        self.assertEqual(result.canaries_planted - result.canaries_seen, len(labels), label)
        self.assertEqual(result.captures_compared, 4, label)
        data = json.loads(rt.result_json(result))
        self.assertEqual(data["verdict"], "not proven")
        self.assertEqual([item["boundary"] for item in data["canaries"]["blind"]], labels)
        self.assertIn(f"blind to {label}", data["reason"])

    def test_every_file_system_and_account_boundary_is_named_when_the_probe_is_blind_to_it(
        self,
    ) -> None:
        for label, blind, names in FAILURES:
            with self.subTest(label):
                # A package that is not read cannot be read at a higher version either.
                also = ["change of package version"] if label == "package" else []
                self.check_blind_is_named(
                    ModelEngine(states(), blind=blind), label, names, also=also
                )

    def test_every_docker_boundary_is_named_when_the_probe_is_blind_to_it(self) -> None:
        scenario = demo_scenario(docker_expected="a daemon")
        for label, blind, names in DOCKER_FAILURES:
            with self.subTest(label):
                engine = ModelEngine(states(docker=True), blind=blind)
                # A probe that cannot read volumes cannot read the file in one either.
                also = ["file in a docker volume"] if label == "docker volume" else []
                self.check_blind_is_named(engine, label, names, scenario, also)

    def test_a_volume_whose_files_are_not_read_is_named(self) -> None:
        scenario = demo_scenario(docker_expected="a daemon")
        engine = ModelEngine(states(docker=True), stale_listing=True)
        self.check_blind_is_named(
            engine, "file in a docker volume", {"volume:hostrt-canary"}, scenario
        )

    def test_a_quiet_record_that_forgets_an_armed_timer_is_named(self) -> None:
        engine = ModelEngine(states(), forget_timers=True)
        self.check_blind_is_named(
            engine, "armed timer", {"quiesce:timer:hostrt-canary-armed.timer"}
        )

    def test_a_generated_name_read_by_name_when_a_role_names_containers_in_a_way_not_read(
        self,
    ) -> None:
        scenario = demo_scenario(docker_expected="a daemon")
        engine = ModelEngine(states(docker=True), grouped=False)
        with mock.patch.object(
            rt, "container_names", lambda *a, **k: rt.ContainerNames(frozenset(), False)
        ):
            result = run_model(engine, scenario)
        self.assertEqual(result.verdict, "clean", result.reason)
        (generated,) = (o for o in result.canary_outcomes if "generated name" in o.canary.boundary)
        self.assertEqual(generated.canary.name, "container:hostrt_canary")

    def test_sabotage_a_judge_that_calls_everything_seen_is_red(self) -> None:
        def calls_all_seen(
            canaries: Sequence[canary.Canary], phase: int, left: object, changed: object
        ) -> list[canary.Outcome]:
            return [canary.Outcome(c, True) for c in canaries if c.phase == phase]

        def check() -> None:
            label, blind, names = FAILURES[0]
            self.check_blind_is_named(ModelEngine(states(), blind=blind), label, names)

        check()
        with (
            mock.patch.object(canary, "judge", calls_all_seen),
            self.assertRaises(AssertionError),
        ):
            check()

    def test_sabotage_a_verdict_that_ignores_the_canaries_is_red(self) -> None:
        def check() -> None:
            label, blind, names = FAILURES[0]
            self.check_blind_is_named(ModelEngine(states(), blind=blind), label, names)

        check()
        with (
            mock.patch.object(rt.Result, "canary_reason", property(lambda self: "")),
            self.assertRaises(AssertionError),
        ):
            check()


def without(prefix: str, pattern: str, replacement: str) -> Callable[[str, str], str]:
    """A probe that does not read one property of the names that start with `prefix`: what
    `pattern` finds in their value reads as `replacement`, every time."""

    def reads(name: str, value: str) -> str:
        return re.sub(pattern, replacement, value) if name.startswith(prefix) else value

    return reads


CONTENT_NAME = "file:/etc/hostrt-canary-content"
MODE_NAME = "file:/etc/hostrt-canary-mode"
OWNER_NAME = "file:/etc/hostrt-canary-owner"
# Each change: the label the result must give, a probe that does not read the property, the one
# name that must read as not seen, and whether the layer of Docker is read.
CHANGES: tuple[tuple[str, Callable[[str, str], str], str, bool], ...] = (
    (
        "change of file content",
        without(CONTENT_NAME, r"sha256=\S+", "sha256=x"),
        CONTENT_NAME,
        False,
    ),
    ("change of file mode", without(MODE_NAME, r"^(\w+) \d{4} ", r"\1 0000 "), MODE_NAME, False),
    ("change of file owner", without(OWNER_NAME, r" \d+:\d+ ", " 0:0 "), OWNER_NAME, False),
    (
        "change of package version",
        without("package:hostrt-canary", r".+", "x"),
        "package:hostrt-canary:all",
        False,
    ),
    (
        "change of unit enabled state",
        without("unit:hostrt-canary-enabled", r"enabled-state=\S+", "enabled-state=x"),
        "unit:hostrt-canary-enabled.service",
        False,
    ),
    (
        "change of active state of a service",
        without("unit:hostrt-canary-running", r" (load|active)=\S+", ""),
        "unit:hostrt-canary-running.service",
        False,
    ),
    (
        "change of image id under one tag",
        without("image:hostrt-canary:retag", r"id=\S+", "id=x"),
        "image:hostrt-canary:retag",
        True,
    ),
    (
        "change of container environment",
        without("container:hostrt-canary-env", r"config=\S+", "config=x"),
        "container:hostrt-canary-env",
        True,
    ),
    (
        "change of container command",
        without("container:hostrt-canary-command", r"config=\S+", "config=x"),
        "container:hostrt-canary-command",
        True,
    ),
    (
        "change of network option",
        without("network:hostrt-canary-option", r"config=\S+", "config=x"),
        "network:hostrt-canary-option",
        True,
    ),
    (
        "change of network internal flag",
        without("network:hostrt-canary-internal", r"internal=\S+", "internal=x"),
        "network:hostrt-canary-internal",
        True,
    ),
    (
        "change of volume label",
        without("volume:hostrt-canary-label", r"project=\S+", "project=none"),
        "volume:hostrt-canary-label",
        True,
    ),
    (
        "change of volume label other than the compose project",
        without("volume:hostrt-canary-other-label", r"label_hash=\S+", "label_hash=x"),
        "volume:hostrt-canary-other-label",
        True,
    ),
)


class ChangeTest(unittest.TestCase):
    """A change of something already there is named by the property that changed, or the result
    is `not proven`, blind to the change of that property."""

    def blind(self, reads: Callable[[str, str], str], docker: bool) -> rt.Result:
        scenario = demo_scenario(docker_expected="a daemon") if docker else None
        return run_model(ModelEngine(states(docker=docker), reads=reads), scenario)

    def test_every_change_is_named_in_the_property_that_changed(self) -> None:
        for docker in (False, True):
            result = run_model(
                ModelEngine(states(docker=docker)),
                demo_scenario(docker_expected="a daemon") if docker else None,
            )
            self.assertEqual(result.verdict, "clean", result.reason)
            changes = [o for o in result.canary_outcomes if o.canary.phase == canary.PHASE_CHANGE]
            wanted = [label for label, _, _, needs in CHANGES if docker or not needs]
            self.assertEqual([o.canary.boundary for o in changes], wanted)
            self.assertTrue(all(o.seen for o in changes))
            self.assertTrue(all(o.canary.expect == "changed" and o.canary.field for o in changes))

    def test_a_probe_that_does_not_read_a_property_is_not_proven_naming_the_change(self) -> None:
        for label, reads, name, docker in CHANGES:
            with self.subTest(label):
                result = self.blind(reads, docker)
                blind = [o.canary for o in result.canary_outcomes if not o.seen]
                self.assertEqual(result.verdict, "not proven", label)
                self.assertEqual(result.exit_code, 3, label)
                self.assertEqual([(c.boundary, c.name) for c in blind], [(label, name)], label)
                self.assertIn(f"not proven: blind to {label}: ", rt.render(result), label)
                self.assertIn(f"{name} was changed and not named as differing in ", result.reason)
                data = json.loads(rt.result_json(result))["canaries"]
                self.assertEqual([item["boundary"] for item in data["blind"]], [label])

    def test_a_change_named_in_another_property_is_not_seen(self) -> None:
        for field in ("owner", "size", "value"):
            wrong = canary.Canary(
                "a", "file:/x", "changed", field="mode", phase=canary.PHASE_CHANGE
            )
            self.assertFalse(canary.named(wrong, set(), {"file:/x": [field]}))
        right = canary.Canary("a", "file:/x", "changed", field="mode", phase=canary.PHASE_CHANGE)
        self.assertTrue(canary.named(right, set(), {"file:/x": ["mode"]}))

    def test_the_comparison_names_a_file_by_the_word_that_differs(self) -> None:
        base = "file 0644 0:0 14 sha256=aa"
        for after, fields in (
            ("file 0644 0:0 14 sha256=bb", ["content"]),
            ("file 0600 0:0 14 sha256=aa", ["mode"]),
            ("file 0644 1:1 14 sha256=aa", ["owner"]),
            ("file 0644 0:0 15 sha256=bb", ["size", "content"]),
            ("dir 0644 0:0", ["kind", "size", "content"]),
            ("file 0644 0:0 14 sha256=aa", ["value"]),
        ):
            self.assertEqual(rt.changed_fields("file:/x", after, base), fields, after)
        self.assertEqual(rt.changed_fields("file:/x", "link 0:0 -> a", "link 0:0 -> b"), ["value"])
        self.assertEqual(rt.changed_fields("package:p:all", "2", "1"), ["version"])
        self.assertEqual(
            rt.changed_fields("unit:u", "enabled-state=enabled", "enabled-state=disabled"),
            ["enabled-state"],
        )

    def test_a_change_the_probe_reads_in_a_name_that_was_not_planted_first_is_refused(self) -> None:
        taken = complete_state({"unit:hostrt-canary-running.service": "enabled-state=static"})
        result = run_model(ModelEngine([taken, taken, taken, taken]))
        self.assertEqual(result.verdict, "not proven")
        self.assertIn("unit:hostrt-canary-running.service", result.reason)

    def test_with_no_docker_layer_no_docker_change_is_planned(self) -> None:
        plan = canary.build(reading_for(demo_scenario()))
        self.assertFalse([op for op in plan.change if str(op["op"]).startswith("docker_")])
        docker = canary.build(reading_for(demo_scenario(), docker=True))
        self.assertTrue([op for op in docker.change if str(op["op"]).startswith("docker_")])

    def test_sabotage_a_judge_that_calls_every_change_seen_is_red(self) -> None:
        label, reads, name, docker = CHANGES[2]

        def check() -> None:
            result = self.blind(reads, docker)
            blind = [o.canary.name for o in result.canary_outcomes if not o.seen]
            if blind != [name]:
                self.fail(f"fail-open: {label} was not named: {blind}")

        check()

        def calls_all_seen(
            canaries: Sequence[canary.Canary], phase: int, left: object, changed: object
        ) -> list[canary.Outcome]:
            return [canary.Outcome(c, True) for c in canaries if c.phase == phase]

        with (
            mock.patch.object(canary, "judge", calls_all_seen),
            self.assertRaisesRegex(AssertionError, "fail-open: change of file owner"),
        ):
            check()


class Wrong(ModelEngine):
    """An engine whose planting fails in a way nothing expects: a bug, not a refusal."""

    def plant(self, name: str, operations: Sequence[Mapping[str, object]]) -> list[dict[str, str]]:
        raise KeyError("boom")


class RealResultTest(unittest.TestCase):
    """The canary pass never costs the real result, whatever goes wrong in it."""

    def check_the_real_leftover_survives(self) -> None:
        result = run_model(Wrong(states(leftover=True)))
        text = rt.render(result)
        problems = [
            (result.verdict, "leftover"),
            (result.exit_code, 1),
            (result.captures_compared, 4),
            ([d.name for d in result.differences], ["file:/etc/left"]),
            ("left behind: file:/etc/left = x" in text, True),
            (result.not_proven, ""),
        ]
        for got, wanted in problems:
            if got != wanted:
                self.fail(f"fail-open: a canary bug cost the real result: {problems}")

    def test_a_bug_in_the_pass_leaves_a_real_leftover_a_leftover_with_its_differences(self) -> None:
        self.check_the_real_leftover_survives()
        result = run_model(Wrong(states(leftover=True)))
        self.assertEqual(result.canary_failure, "unexpected KeyError: 'boom'")
        self.assertIn(
            "not proven (canaries): canary pass: unexpected KeyError: 'boom'", rt.render(result)
        )
        self.assertEqual(result.newer_changed_state, 1)

    def test_a_bug_in_the_pass_turns_a_real_clean_not_proven_naming_it(self) -> None:
        result = run_model(Wrong(states()))
        self.assertEqual((result.verdict, result.exit_code), ("not proven", 3))
        self.assertEqual(result.differences, [])
        self.assertEqual(result.captures_compared, 4)
        self.assertIn("not proven: canary pass: unexpected KeyError: 'boom'", rt.render(result))
        data = json.loads(rt.result_json(result))
        self.assertEqual(data["canaries"]["failure"], "unexpected KeyError: 'boom'")

    def test_a_bug_in_the_planner_or_the_judge_is_caught_the_same_way(self) -> None:
        for name in ("build", "judge", "present"):
            with (
                self.subTest(name),
                mock.patch.object(canary, name, mock.Mock(side_effect=KeyError(name))),
            ):
                result = run_model(ModelEngine(states(leftover=True)))
                self.assertEqual(result.verdict, "leftover")
                self.assertEqual([d.name for d in result.differences], ["file:/etc/left"])
                self.assertEqual(result.canary_failure, f"unexpected KeyError: {name!r}")

    def test_sabotage_a_pass_that_catches_only_what_it_expects_is_red(self) -> None:
        def narrow(self: rt.Runner, name: str, captured: list[rt.State]) -> None:
            self.result.canary_required = True
            try:
                self.plant_and_compare(name, captured[-1])
            except (rt.RoundTripError, canary.CanaryError) as error:
                self.result.canary_failure = str(error)

        self.check_the_real_leftover_survives()
        with (
            mock.patch.object(rt.Runner, "canary_pass", narrow),
            self.assertRaisesRegex(AssertionError, "fail-open: a canary bug cost the real result"),
        ):
            self.check_the_real_leftover_survives()


class FailureTest(unittest.TestCase):
    def test_a_pass_that_cannot_be_done_turns_clean_not_proven_and_keeps_a_leftover(
        self,
    ) -> None:
        class Broken(ModelEngine):
            def plant(
                self, name: str, operations: Sequence[Mapping[str, object]]
            ) -> list[dict[str, str]]:
                raise rt.CaptureError(PLANT_FAILED)

        result = run_model(Broken(states(leftover=True)))
        self.assertEqual(result.verdict, "leftover")
        self.assertEqual(result.reason, "")
        self.assertIn("canary pass: planting in x exited 3", result.canary_reason)
        self.assertEqual(result.captures_compared, 4)
        self.assertEqual([d.name for d in result.differences], ["file:/etc/left"])
        text = rt.render(result)
        self.assertIn("left behind: file:/etc/left = x", text)
        self.assertIn("canaries planted: 0, seen: 0 (canary pass failed:", text)
        self.assertIn("not proven (canaries): canary pass: planting in x exited 3", text)
        self.assertEqual(result.exit_code, 1)
        clean = run_model(Broken(states()))
        self.assertEqual((clean.verdict, clean.exit_code), ("not proven", 3))
        self.assertIn("canary pass: planting in x exited 3", rt.render(clean))

    def test_a_canary_capture_that_fails_is_not_proven(self) -> None:
        class Failing(ModelEngine):
            def probe(self, name: str, policy: Mapping[str, object]) -> rt.State:
                if self.world:
                    raise rt.CaptureError(PROBE_FAILED)
                return super().probe(name, policy)

        result = run_model(Failing(states()))
        self.assertEqual(result.verdict, "not proven")
        self.assertTrue(result.reason.startswith("canary pass: the probe in x exited 3"))
        self.assertEqual(result.canaries_planted, 0)

    def test_a_canary_name_already_in_the_capture_is_not_proven(self) -> None:
        taken = complete_state({"user:hostrt-canary": "1:1"})
        result = run_model(ModelEngine([taken, taken, taken, taken]))
        self.assertEqual(result.verdict, "not proven")
        self.assertIn("canary names already in the capture: user:hostrt-canary", result.reason)

    def test_a_names_only_tree_the_container_did_not_report_is_not_proven(self) -> None:
        class Silent(ModelEngine):
            def plant(
                self, name: str, operations: Sequence[Mapping[str, object]]
            ) -> list[dict[str, str]]:
                super().plant(name, operations)
                return []

        result = run_model(Silent(states()))
        self.assertEqual(result.verdict, "not proven")
        self.assertIn("no canary was reported for the names-only tree", result.reason)

    def test_a_scenario_that_excludes_a_canary_makes_the_result_not_proven(self) -> None:
        scenario = demo_scenario(excludes=(("file:/etc/hostrt-canary-file", "a careless rule"),))
        result = run_model(ModelEngine(states()), scenario)
        self.assertEqual(result.verdict, "not proven")
        self.assertIn("blind to file in a compared tree", result.reason)
        self.assertEqual(result.canaries_planted - result.canaries_seen, 1)

    def test_a_rule_that_no_neighbour_can_be_told_from_is_not_proven_not_skipped(self) -> None:
        scenario = demo_scenario(excludes=(("file:/etc/a*", "a careless rule"),))
        result = run_model(ModelEngine(states()), scenario)
        self.assertEqual(result.verdict, "not proven")
        self.assertIn("exclusion rule file:/etc/a*", result.reason)
        self.assertEqual(result.canaries_planted, 0)

    def test_a_rule_that_swallows_the_canaries_is_not_proven_naming_them(self) -> None:
        scenario = demo_scenario(excludes=(("file:/etc/hostrt-canary-*", "a careless rule"),))
        result = run_model(ModelEngine(states()), scenario)
        self.assertEqual(result.verdict, "not proven")
        self.assertIn("blind to file in a compared tree", result.reason)

    def test_a_scenario_that_hides_a_neighbour_of_its_own_rule_is_named_by_the_other_rule(
        self,
    ) -> None:
        scenario = demo_scenario(
            excludes=(("file:/etc/thing", "a file"), ("file:/etc/thing.*", "a family"))
        )
        result = run_model(ModelEngine(states()), scenario)
        self.assertEqual(result.verdict, "not proven")
        self.assertIn("blind to file beside exclusion rule file:/etc/thing: ", result.reason)

    def test_no_result_is_clean_when_no_canary_was_planted(self) -> None:
        for result in (
            rt.Result("demo", "a", "b", captures_compared=4, canary_required=True),
            rt.Result(
                "demo", "a", "b", captures_compared=4, canary_required=True, canary_failure="x"
            ),
        ):
            self.assertEqual(result.verdict, "not proven")
            self.assertEqual(result.exit_code, 3)
        self.assertTrue(
            rt.Result("demo", "a", "b", captures_compared=4).verdict.startswith("clean")
        )

    def test_a_leftover_stays_a_leftover_with_a_blind_canary_said_beside_it(self) -> None:
        engine = ModelEngine(states(leftover=True), blind=lambda n: n == "user:hostrt-canary")
        result = run_model(engine)
        text = rt.render(result)
        self.assertEqual((result.verdict, result.exit_code), ("leftover", 1))
        self.assertIn("left behind: file:/etc/left = x", text)
        self.assertIn("not proven (canaries): blind to account", text)
        self.assertNotIn("not proven: blind to account", text)


class WiringTest(unittest.TestCase):
    """Every real run turns the canaries on; there is no way to turn them off."""

    def check_round_trip_turns_them_on(self, runner: type[rt.Runner]) -> None:
        seen: list[bool] = []

        class Capturing(runner):  # type: ignore[valid-type, misc]
            def run(self) -> rt.Result:
                seen.append(self.canaries)
                return rt.Result("demo", "a" * 8, "b" * 8)

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)

        def fake_tree(repo: Path, commit: str, where: Path, env: object) -> rt.Tree:
            return rt.Tree(commit, root / commit)

        scenario = rt.Scenario("demo", {}, {}, None, {}, ())
        args = mock.Mock(host="demo", older="aaaaaaa", newer="bbbbbbb", repo=root)
        with (
            mock.patch.object(rt, "load_scenario", lambda host: scenario),
            mock.patch.object(rt, "resolve", lambda repo, commit, env: commit),
            mock.patch.object(rt, "pinned_image", lambda: IMAGE),
            mock.patch.object(rt, "add_tree", fake_tree),
            mock.patch.object(rt, "drop_tree", lambda repo, tree, env: None),
            mock.patch.object(rt.Engine, "refuse_if_busy", lambda self: None),
        ):
            rt.round_trip(args, {}, root, root, Capturing)
        if seen != [True]:
            self.fail(f"fail-open: a real run did not plant canaries: {seen}")

    def test_round_trip_turns_the_canaries_on(self) -> None:
        self.check_round_trip_turns_them_on(rt.Runner)

    def test_sabotage_a_round_trip_that_leaves_them_off_is_red(self) -> None:
        class Deaf(rt.Runner):
            def __setattr__(self, key: str, value: object) -> None:
                if key != "canaries":
                    super().__setattr__(key, value)

        with self.assertRaisesRegex(AssertionError, "fail-open: a real run did not plant"):
            self.check_round_trip_turns_them_on(Deaf)

    def test_the_command_line_has_no_switch_for_them(self) -> None:
        source = Path(rt.__file__).read_text(encoding="utf-8")
        self.assertNotRegex(source, r'add_argument\("--[a-z-]*canar')


class FilesystemTest(unittest.TestCase):
    """The file boundaries against the real probe's walk, in a temporary root.

    The planting script makes the files below the root, the probe walks the root with every tree
    of the policy moved under it, and the comparison is the real one. A change that makes the walk
    or the rules blind to a boundary must turn the check red naming that boundary.
    """

    def setUp(self) -> None:
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.scenario = rt.load_scenario("app1")
        self.reading = reading_for(self.scenario)
        self.plan = canary.build(self.reading)
        self.rules = [*self.scenario.excludes, *rt.DEFAULT_EXCLUDES]

    def moved(self, policy: scope.Policy, excluded: Sequence[str] = ()) -> scope.Policy:
        """The policy with every tree below the root, and the given trees excluded as well."""
        under = [self.root + tree for tree in policy.excluded]
        under += [self.root + tree for tree in excluded]
        return dataclasses.replace(
            policy,
            excluded=tuple(under),
            names_only=tuple(self.root + tree for tree in policy.names_only),
            dirs_only=tuple(self.root + tree for tree in policy.dirs_only),
        )

    def walked(self, policy: scope.Policy) -> rt.State:
        """What the real walk captures below the root, named as in the container."""
        found = scope.walk([self.root], policy)
        return {
            f"file:{key[len('file:') + len(self.root) :]}": value for key, value in found.items()
        }

    def outcomes(
        self, excluded: Sequence[str] = (), widen: Mapping[str, str] | None = None
    ) -> list[canary.Outcome]:
        """Plant the file canaries in an empty root, walk it, and judge what is named."""
        shutil.rmtree(self.root)
        Path(self.root).mkdir()
        operations = [op for op in self.plan.first if op["op"] in ("file", "dir", "names_only")]
        reports = plant.Planter(Path(self.root), RecordingRun()).plant(operations)
        canaries = [c for c in self.plan.with_reports(reports) if c.name.startswith("file:")]
        policy = self.moved(self.reading.policy, excluded)
        rules = [((widen or {}).get(pattern, pattern), why) for pattern, why in self.rules]
        left, changed = rt.named_differences(self.walked(policy), {}, rules)
        return canary.judge(canaries, canary.PHASE_FIRST, left, changed)

    def check_files_are_named(
        self, excluded: Sequence[str] = (), widen: Mapping[str, str] | None = None
    ) -> int:
        outcomes = self.outcomes(excluded, widen)
        blind = [canary.blind_reason(o) for o in outcomes if not o.seen]
        if blind:
            self.fail("fail-open: " + "; ".join(blind))
        return len(outcomes)

    def test_every_file_canary_is_named_by_the_real_walk_and_the_real_comparison(self) -> None:
        self.assertGreater(self.check_files_are_named(), 30)

    def red(self, label: str, **sabotage: object) -> None:
        with self.assertRaisesRegex(
            AssertionError, "fail-open: .*" + re.escape(f"blind to {label}")
        ):
            self.check_files_are_named(**sabotage)  # type: ignore[arg-type]

    def test_sabotage_a_walk_that_skips_a_compared_tree_is_red(self) -> None:
        self.check_files_are_named()
        self.red("file in a compared tree", excluded=["/etc"])

    def test_sabotage_a_walk_that_skips_the_tree_of_a_directory_is_red(self) -> None:
        self.red("directory", excluded=["/opt"])

    def test_sabotage_a_walk_that_skips_a_names_only_tree_is_red(self) -> None:
        self.red("new file in names-only tree /var/lib/systemd", excluded=["/var/lib/systemd"])

    def test_sabotage_a_walk_that_skips_a_directories_only_tree_is_red(self) -> None:
        self.red("new directory under directories-only tree /var/log", excluded=["/var/log"])

    def test_sabotage_a_rule_widened_over_its_neighbour_is_red(self) -> None:
        self.red(
            "file beside exclusion rule file:/etc/machine-id",
            widen={"file:/etc/machine-id": "file:/etc/machine-id*"},
        )
        self.red(
            "file beside exclusion rule file:/etc/ssh/ssh_host_*",
            widen={"file:/etc/ssh/ssh_host_*": "file:/etc/ssh/ssh_*"},
        )

    def test_sabotage_an_excluded_tree_that_hides_what_is_beside_it_is_red(self) -> None:
        def prefix_pruned(path: str, policy: scope.Policy) -> bool:
            return any(path.startswith(tree) for tree in policy.excluded)

        with mock.patch.object(scope, "pruned", prefix_pruned):
            self.red("file in a directory beside excluded tree /tmp")

    def test_sabotage_a_walk_that_drops_the_entry_of_a_pruned_directory_is_red(self) -> None:
        real = scope.describe

        def drops(path: str, content: bool = True) -> str | None:
            return None if path.endswith("/__pycache__") else real(path, content)

        with mock.patch.object(scope, "describe", drops):
            self.red("directory named __pycache__, which keeps its own entry")

    def change_outcomes(
        self, probe: Callable[[str, bool], str | None] | None = None
    ) -> list[canary.Outcome]:
        """Plant the file canaries, walk, change the files, walk again with the real walk (an
        owner is changed in what `lstat` says, as the test is not root), and judge what the real
        comparison names. `probe` stands in for `describe`, to sabotage what the walk reads."""
        shutil.rmtree(self.root)
        Path(self.root).mkdir()
        owners: dict[str, tuple[int, int]] = {}
        real_lstat = os.lstat

        def lstat(path: str) -> os.stat_result:
            info = real_lstat(path)
            owner = owners.get(str(path))
            if owner is None:
                return info
            return os.stat_result(
                (info.st_mode, info.st_ino, info.st_dev, info.st_nlink, *owner, info.st_size)
                + (int(info.st_atime), int(info.st_mtime), int(info.st_ctime))
            )

        def remember(path: Path, uid: int, gid: int) -> None:
            owners[str(path)] = (uid, gid)

        planter = plant.Planter(Path(self.root), RecordingRun(), chown=remember)
        planter.plant([op for op in self.plan.first if op["op"] in ("file", "dir", "names_only")])
        policy = self.moved(self.reading.policy)
        changes = [op for op in self.plan.change if op["op"] in ("rewrite", "chmod", "chown")]
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(os, "lstat", lstat))
            if probe is not None:
                stack.enter_context(mock.patch.object(scope, "describe", probe))
            before = self.walked(policy)
            planter.plant(changes)
            after = self.walked(policy)
        left, changed = rt.named_differences(after, before, self.rules)
        wanted = [
            c
            for c in self.plan.canaries
            if c.phase == canary.PHASE_CHANGE and c.name.startswith("file:")
        ]
        return canary.judge(wanted, canary.PHASE_CHANGE, left, changed)

    def check_changes_are_named(
        self, probe: Callable[[str, bool], str | None] | None = None
    ) -> int:
        outcomes = self.change_outcomes(probe)
        blind = [canary.blind_reason(o) for o in outcomes if not o.seen]
        if blind:
            self.fail("fail-open: " + "; ".join(blind))
        return len(outcomes)

    def reading_without(self, pattern: str, replacement: str) -> Callable[[str, bool], str | None]:
        """A walk that describes a path as the real one does, with a property left out."""
        real = scope.describe

        def describe(path: str, content: bool = True) -> str | None:
            value = real(path, content)
            return None if value is None else re.sub(pattern, replacement, value, count=1)

        return describe

    def test_every_file_change_is_named_by_the_real_walk_and_the_real_comparison(self) -> None:
        self.assertEqual(self.check_changes_are_named(), 3)

    def test_sabotage_a_walk_that_does_not_read_the_content_of_a_file_is_red(self) -> None:
        self.check_changes_are_named()
        with self.assertRaisesRegex(AssertionError, "fail-open: .*blind to change of file content"):
            self.check_changes_are_named(self.reading_without(r"sha256=\S+", "sha256=x"))

    def test_sabotage_a_walk_that_does_not_read_the_mode_of_a_file_is_red(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-open: .*blind to change of file mode"):
            self.check_changes_are_named(self.reading_without(r"^(\w+) \d{4} ", r"\1 0000 "))

    def test_sabotage_a_walk_that_does_not_read_the_owner_of_a_file_is_red(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-open: .*blind to change of file owner"):
            self.check_changes_are_named(self.reading_without(r" \d+:\d+", " 0:0"))

    def test_sabotage_a_rule_that_hides_what_a_wider_rule_would_is_red(self) -> None:
        """Each name a wider rule would swallow is read: a rule that reaches one more character,
        or past a dot, or into a sibling, is named by the canary beside it."""
        for pattern, wider, label in (
            (
                "file:/etc/machine-id",
                "file:/etc/machine-id?",
                "file beside exclusion rule file:/etc/machine-id (one character longer)",
            ),
            (
                "file:/etc/machine-id",
                "file:/etc/machine-id.*",
                "file beside exclusion rule file:/etc/machine-id: ",
            ),
            (
                "file:/etc/machine-id",
                "file:/etc/machine-*",
                "file beside exclusion rule file:/etc/machine-id (a sibling with the same start)",
            ),
        ):
            with self.subTest(label):
                self.red(label, widen={pattern: wider})

    def test_a_names_only_file_is_read_by_its_mode(self) -> None:
        target = Path(self.root) / "var/lib/fail2ban/fail2ban.sqlite3"
        target.parent.mkdir(parents=True)
        target.write_text("db", encoding="utf-8")
        target.chmod(0o640)
        policy = self.moved(self.reading.policy)
        before = self.walked(policy)
        operations = [{"op": "names_only", "tree": "/var/lib/fail2ban/fail2ban.sqlite3"}]
        reports = plant.Planter(Path(self.root), RecordingRun()).plant(operations)
        after = self.walked(policy)
        (report,) = reports
        self.assertEqual(report["expect"], "changed")
        left, changed = rt.named_differences(after, before, self.rules)
        self.assertEqual(left, set())
        self.assertIn("file:/var/lib/fail2ban/fail2ban.sqlite3", changed)
        flipped = canary.Canary("m", report["name"], report["expect"])
        self.assertTrue(canary.named(flipped, left, changed))


if __name__ == "__main__":
    unittest.main()
