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

import dataclasses
import json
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
                self.assertFalse(
                    rt.pattern_regex(pattern).fullmatch(canary.file_name(neighbour)),
                    f"{host}: the neighbour of {pattern} is excluded by it",
                )
            for tree in reading.policy.excluded:
                inner = f"file:{tree}-{canary.MARK}/{canary.MARK}-inner"
                self.assertIn(inner, names, f"{host}: nothing is planted beside {tree}")
            beside = [c for c in plan.canaries if " beside excluded tree " in c.boundary]
            self.assertEqual(len(beside), len(reading.policy.excluded), host)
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
        twice = dataclasses.replace(reading, patterns=("file:/etc/thing", "file:/etc/thing"))
        with self.assertRaisesRegex(canary.CanaryError, "two canaries want the path"):
            canary.build(twice)

    def test_the_canaries_name_nothing_a_role_could_own(self) -> None:
        plan = canary.build(reading_for(rt.load_scenario("app1"), docker=True))
        for op in (*plan.first, *plan.later):
            for key in ("path", "tree", "name", "tag", "volume", "unit"):
                value = op.get(key)
                if isinstance(value, str) and op["op"] != "names_only":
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

    `blind` says which names its probe leaves out (a capture blind to a kind), `forget_timers`
    makes the quiet record forget an armed timer, and `stale_listing` makes a volume's fingerprint
    ignore the files in it. The container's world is gone when it is removed, as in a real run.
    """

    def __init__(
        self,
        states: Sequence[rt.State],
        blind: Callable[[str], bool] = lambda name: False,
        forget_timers: bool = False,
        stale_listing: bool = False,
        grouped: bool = True,
    ) -> None:
        super().__init__(states)
        self.blind = blind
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
        return {key: value for key, value in state.items() if not self.blind(key)}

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
            self.world[f"file:{word['path']}"] = f"{kind} 0644 0:0"
        elif kind == "names_only":
            child = f"{word['tree']}/{plant.NAMES_ONLY_CHILD}"
            self.world[f"file:{child}"] = "file 0644 0:0"
            return [{"tree": word["tree"], "name": f"file:{child}", "expect": "left"}]
        elif kind == "group":
            self.world[f"group:{word['name']}"] = "999"
        elif kind == "user":
            self.world[f"user:{word['name']}"] = "999:999"
        elif kind == "unit":
            self.world[f"unit:{word['name']}"] = "enabled-state=static"
            self.world[f"file:/etc/systemd/system/{word['name']}"] = "file 0644 0:0"
        elif kind == "start":
            self.timers.append(word["unit"])
            self.world["unit:" + word["unit"]] = "enabled-state=static active=active/waiting"
        elif kind == "package":
            self.world[f"package:{word['name']}:all"] = "1"
        elif kind == "docker_image":
            self.world[f"image:{word['tag']}"] = "id=sha256:x digests=none"
        elif kind == "docker_container":
            self.container(operation)
        elif kind == "docker_volume":
            self.world[f"volume:{word['name']}"] = LISTING_EMPTY
        elif kind == "docker_network":
            self.world[f"network:{word['name']}"] = "driver=bridge scope=local"
        elif kind == "volume_file" and not self.stale_listing:
            self.world[f"volume:{word['volume']}"] = LISTING_FILLED
        return []

    def container(self, operation: Mapping[str, object]) -> None:
        name = str(operation["name"])
        value = "image=x state=created"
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
        self.assertEqual(len(engine.planted), 2)
        self.assertEqual([op["op"] for op in engine.planted[1]], ["volume_file"])
        self.assertEqual(engine.events.count("plant"), 2)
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
        self.assertEqual(events[:first].count("capture"), 3, "a canary came before the return")
        self.assertEqual(events[first:].index("remove") > 0, True)
        self.assertEqual(events.count("capture"), 3 + 2 + 1)
        self.assertEqual(events[-1], "remove")
        self.assertEqual(engine.world, {})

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
        "file in a directory beside excluded tree /tmp",
        lambda n: n == "file:/tmp-hostrt-canary/hostrt-canary-inner",
        {"file:/tmp-hostrt-canary/hostrt-canary-inner"},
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
    ("docker image tag", lambda n: n.startswith("image:"), {"image:hostrt-canary:canary"}),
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
    ("docker volume", lambda n: n.startswith("volume:"), {"volume:hostrt-canary"}),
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
                self.check_blind_is_named(ModelEngine(states(), blind=blind), label, names)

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


class FailureTest(unittest.TestCase):
    def test_a_pass_that_cannot_be_done_leaves_the_result_not_proven_and_the_comparison_made(
        self,
    ) -> None:
        class Broken(ModelEngine):
            def plant(
                self, name: str, operations: Sequence[Mapping[str, object]]
            ) -> list[dict[str, str]]:
                raise rt.CaptureError(PLANT_FAILED)

        result = run_model(Broken(states(leftover=True)))
        self.assertEqual(result.verdict, "not proven")
        self.assertIn("canary pass: planting in x exited 3", result.reason)
        self.assertEqual(result.captures_compared, 4)
        self.assertEqual([d.name for d in result.differences], ["file:/etc/left"])
        text = rt.render(result)
        self.assertIn("left behind: file:/etc/left = x", text)
        self.assertIn("canaries planted: 0, seen: 0 (canary pass failed:", text)
        self.assertEqual(result.exit_code, 3)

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
        scenario = demo_scenario(excludes=(("file:/etc/hostrt-canary-*", "a careless rule"),))
        result = run_model(ModelEngine(states()), scenario)
        self.assertEqual(result.verdict, "not proven")
        self.assertIn("exclusion rule file:/etc/hostrt-canary-*", result.reason)
        self.assertEqual(result.canaries_planted, 0)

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

    def test_a_leftover_and_a_blind_canary_read_not_proven_with_the_leftover_listed(self) -> None:
        engine = ModelEngine(states(leftover=True), blind=lambda n: n == "user:hostrt-canary")
        result = run_model(engine)
        text = rt.render(result)
        self.assertEqual(result.verdict, "not proven")
        self.assertIn("left behind: file:/etc/left = x", text)
        self.assertIn("blind to account", text)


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
