"""Tests for the quiet capture: a container is brought quiet before it is captured.

A small model of a container stands in for the engine: it answers the systemctl and docker
commands the harness asks, one tick of its own clock for each, and starts services on a timer's
schedule. Nothing here starts a container or touches Docker. Each guarantee has a check that fails
saying what read as clean (`fail-open`) or what read as noisy (`fail-noisy`), and a test that
breaks the mechanism and expects that check to fail.
"""

from __future__ import annotations

import time
import unittest
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from unittest import mock

import host_roundtrip as rt
import host_roundtrip_probe as probe
from test_host_roundtrip import FakeEngine, FakeRunner, complete_state, make_runner

SCENARIO = rt.Scenario("demo", {}, {}, None, {}, ())
STAND_IN = replace(SCENARIO, docker_stand_in="the client is a stand-in with no daemon behind it")
TIMER_ARMED = "active/waiting"


@dataclass(frozen=True)
class Unit:
    """One systemd unit as `systemctl list-units` shows it."""

    enabled: str
    active: str
    sub: str


@dataclass(frozen=True)
class Box:
    """One nested container as `docker inspect` shows it."""

    status: str
    health: str = "none"
    restart: str = "no"


@dataclass(frozen=True)
class Plan:
    """What one container does while it is captured, on its own clock."""

    # The ticks at which job.timer starts job.service, which runs a one-off container.
    fires: frozenset[int] = frozenset()
    job_ticks: int = 4
    # Units that stay activating and never settle.
    stuck: tuple[str, ...] = ()
    extra_units: Mapping[str, Unit] = field(default_factory=dict)
    extra_boxes: Mapping[str, Box] = field(default_factory=dict)
    # The tick at which every restarting or starting container comes up.
    settles_at: int = 0
    # Something begins reloading a service just as the probe has read the container.
    moves_after_probe: bool = False
    no_client: bool = False


def base_units() -> dict[str, Unit]:
    """The units every container holds."""
    return {
        "app.service": Unit("enabled", "active", "running"),
        "job.service": Unit("static", "inactive", "dead"),
        "job.timer": Unit("enabled", "active", "waiting"),
    }


class SimHost(FakeEngine):
    """An engine whose container is a model: it answers commands and moves on one tick each."""

    def __init__(self, *plans: Plan) -> None:
        super().__init__([])
        self.plans = plans or (Plan(),)
        self.plan = self.plans[0]
        self.starts = 0
        self.tick = 0
        self.job_left = 0
        self.table: dict[str, Unit] = {}
        self.boxes: dict[str, Box] = {}
        self.asked: list[tuple[str, ...]] = []
        self.stopped: list[str] = []

    def start(self, name: str, image: str | None = None) -> None:
        super().start(name, image)
        self.plan = self.plans[min(self.starts, len(self.plans) - 1)]
        self.starts += 1
        self.tick = 0
        self.job_left = 0
        self.table = {**base_units(), **self.plan.extra_units}
        self.table |= {
            unit: Unit("static", "activating", "auto-restart") for unit in self.plan.stuck
        }
        self.boxes = {"app": Box("running", restart="always"), **self.plan.extra_boxes}

    def quiesce(self, name: str, docker_mode: str = probe.MODE_AUTO) -> rt.Quiet:
        self.events.append("quiesce")
        return rt.Engine.quiesce(self, name, docker_mode)

    def still_quiet(self, name: str, docker_mode: str) -> None:
        rt.Engine.still_quiet(self, name, docker_mode)

    def resume(self, name: str, quiet: rt.Quiet) -> None:
        self.events.append("resume")
        rt.Engine.resume(self, name, quiet)

    def begin_job(self) -> None:
        self.table["job.service"] = Unit("static", "activating", "start")
        self.boxes["job-run"] = Box("running")
        self.job_left = self.plan.job_ticks

    def finish_job(self) -> None:
        self.table["job.service"] = Unit("static", "inactive", "dead")
        del self.boxes["job-run"]

    def step(self) -> None:
        """Move the model's clock on by one command."""
        self.tick += 1
        if self.job_left:
            self.job_left -= 1
            if not self.job_left:
                self.finish_job()
        if self.tick in self.plan.fires and self.table["job.timer"].active == "active":
            self.begin_job()
        if self.plan.settles_at and self.tick >= self.plan.settles_at:
            self.boxes = {
                name: Box("running", "healthy" if box.health == "starting" else box.health)
                if box.status in rt.TRANSIENT_CONTAINERS or box.health == "starting"
                else box
                for name, box in self.boxes.items()
            }

    def answer(self, command: tuple[str, ...]) -> tuple[int, str]:
        """Answer one command the way the real program would."""
        if command[:2] == ("systemctl", "list-jobs"):
            starting = [
                u for u, v in self.table.items() if (v.active, v.sub) == ("activating", "start")
            ]
            return 0, "".join(f"{40 + i} {u} start running\n" for i, u in enumerate(starting))
        if command[:2] == ("systemctl", "list-units"):
            return 0, "".join(
                f"{u} loaded {v.active} {v.sub} description\n" for u, v in self.table.items()
            )
        if command[:2] in (("systemctl", "stop"), ("systemctl", "start")):
            stopping = command[1] == "stop"
            for unit in command[2:]:
                if unit not in self.table:
                    return 5, f"Unit {unit} not loaded."
                kept = self.table[unit]
                if stopping:
                    self.stopped.append(unit)
                    self.table[unit] = replace(kept, active="inactive", sub="dead")
                else:
                    sub = "waiting" if unit.endswith(".timer") else "running"
                    self.table[unit] = replace(kept, active="active", sub=sub)
            return 0, ""
        if command[:2] == ("docker", "ps"):
            if self.plan.no_client:
                return rt.NO_PROGRAM, "executable file not found in $PATH"
            return 0, "".join(f"{name}\n" for name in self.boxes)
        if command[:2] == ("docker", "inspect"):
            ids = command[command.index(rt.CONTAINER_FIELDS) + 1 :]
            return 0, "".join(f"/{n}|{self.boxes[n].status}|{self.boxes[n].health}\n" for n in ids)
        return 1, f"not understood: {command}"

    def docker(self, *argv: str, limit: int = 120) -> tuple[int, str]:
        self.asked.append(argv)
        self.step()
        if argv[0] != "exec":
            return 0, ""
        return self.answer(tuple(argv[2:]))

    def probe(self, name: str, policy: Mapping[str, object]) -> rt.State:
        self.step()
        state = complete_state(
            {
                f"unit:{u}": f"enabled-state={v.enabled} load=loaded active={v.active}/{v.sub}"
                for u, v in self.table.items()
            }
        )
        if self.plan.no_client:
            state[probe.LAYER_KEY] = probe.LAYER_ABSENT
        else:
            state[probe.LAYER_KEY] = probe.LAYER_PRESENT
            state["network:bridge"] = "driver=bridge scope=local internal=false project=none"
            state |= {
                f"container:{n}": f"image=i state={b.status} health={b.health} restart={b.restart}"
                for n, b in self.boxes.items()
            }
        self.events.append("capture")
        if self.plan.moves_after_probe:
            self.table["app.service"] = Unit("enabled", "reloading", "reload")
        return state


class SkipsQuiesce(SimHost):
    """Sabotage: the capture is taken as the container is, with no timer stopped and no wait."""

    def quiesce(self, name: str, docker_mode: str = probe.MODE_AUTO) -> rt.Quiet:
        return rt.Quiet()

    def still_quiet(self, name: str, docker_mode: str) -> None:
        return None


class StopsAndDrops(SimHost):
    """Sabotage: to get quiet it stops every service and container and forgets them."""

    def quiesce(self, name: str, docker_mode: str = probe.MODE_AUTO) -> rt.Quiet:
        quiet = super().quiesce(name, docker_mode)
        for unit, held in list(self.table.items()):
            if not unit.endswith(".timer") and held.active == "active":
                self.asked.append(("exec", name, "systemctl", "stop", unit))
                del self.table[unit]
        for box in list(self.boxes):
            self.asked.append(("exec", name, "docker", "rm", "-f", box))
            del self.boxes[box]
        return quiet


class ForgetsTimers(SimHost):
    """Sabotage: the timers are stopped and nothing says they were running."""

    def quiesce(self, name: str, docker_mode: str = probe.MODE_AUTO) -> rt.Quiet:
        super().quiesce(name, docker_mode)
        return rt.Quiet()


class NeverResumes(SimHost):
    """Sabotage: the timers stopped for the capture stay stopped."""

    def resume(self, name: str, quiet: rt.Quiet) -> None:
        self.events.append("resume")


class ForgetsOnRefusal(SimHost):
    """Sabotage: a container that cannot be made quiet is refused with its timers left stopped."""

    def quiesce(self, name: str, docker_mode: str = probe.MODE_AUTO) -> rt.Quiet:
        self.stop_timers(name)
        refusal = f"{name} was not quiet"
        raise rt.CaptureError(refusal)


class IgnoresContainers(SimHost):
    """Sabotage: containers on their way up or down are not waited for."""

    def container_reasons(self, name: str, docker_mode: str) -> list[str]:
        return []


class ExpectsNoQuietCheck(SimHost):
    """Sabotage: nothing checks that the container stayed quiet while it was captured."""

    def still_quiet(self, name: str, docker_mode: str) -> None:
        return None


def captured(
    engine_class: type[SimHost], *plans: Plan, scenario: rt.Scenario = SCENARIO
) -> tuple[SimHost, rt.State]:
    """Start a model container and capture it, as the harness does, without sleeping."""
    engine = engine_class(*plans)
    engine.start("c")
    with mock.patch.object(time, "sleep", lambda seconds: None):
        return engine, rt.capture(engine, "c", scenario)


def named(returned: rt.State, control: rt.State) -> list[str]:
    """The names on which two captures differ, under the harness's own default rules."""
    return [d.name for d in rt.compare(returned, control, rt.DEFAULT_EXCLUDES)]


def newer_release_extras() -> Plan:
    """What the newer release added and the return left behind: a service, a timer, a container."""
    return Plan(
        extra_units={
            "newer.service": Unit("enabled", "active", "running"),
            "newer.timer": Unit("enabled", "active", "waiting"),
        },
        extra_boxes={"newer": Box("running", restart="always")},
    )


def check_noise_is_quieted(test: unittest.TestCase, engine_class: type[SimHost]) -> None:
    """Two captures of one release agree though a timer started a service just as one began."""
    _, returned = captured(engine_class, Plan(fires=frozenset({1})))
    _, control = captured(engine_class, Plan())
    found = named(returned, control)
    if found:
        test.fail(f"fail-noisy: two captures of one release differ: {found}")


def check_leftover_is_named(test: unittest.TestCase, engine_class: type[SimHost]) -> None:
    """A unit, a timer and a container the newer release added are named after the return."""
    _, returned = captured(engine_class, newer_release_extras())
    _, control = captured(engine_class, Plan())
    wanted = {
        "unit:newer.service",
        "unit:newer.timer",
        "container:newer",
        f"{rt.QUIET_RECORD}newer.timer",
    }
    missing = sorted(wanted - set(named(returned, control)))
    if missing:
        test.fail(f"fail-open: what the newer release left behind read as clean: {missing}")


def check_a_running_timer_is_recorded(test: unittest.TestCase, engine_class: type[SimHost]) -> None:
    """A timer that was running on one side only is named, though both end stopped."""
    running = Plan(extra_units={"ghost.timer": Unit("disabled", "active", "waiting")})
    stopped = Plan(extra_units={"ghost.timer": Unit("disabled", "inactive", "dead")})
    _, returned = captured(engine_class, running)
    _, control = captured(engine_class, stopped)
    if f"{rt.QUIET_RECORD}ghost.timer" not in named(returned, control):
        test.fail("fail-open: a timer left running read as clean")


def check_unquiet_is_not_proven(test: unittest.TestCase, engine_class: type[SimHost]) -> None:
    """A container that never goes quiet is refused by name, never captured and read."""
    with mock.patch.object(rt, "QUIET_SECONDS", 0):
        try:
            captured(engine_class, Plan(stuck=("slow.service",)))
        except rt.CaptureError as error:
            if "slow.service" not in str(error):
                test.fail(f"the refusal does not name the unit that never settled: {error}")
            return
    test.fail("fail-open: a container that never went quiet was captured and read")


def check_timers_start_again(test: unittest.TestCase, engine_class: type[SimHost]) -> None:
    """A timer stopped for a capture runs again after it."""
    engine, _ = captured(engine_class)
    if engine.table["job.timer"].active != "active":
        test.fail("fail-open: a timer stopped for the capture was left stopped")


def check_timers_start_again_after_a_refusal(
    test: unittest.TestCase, engine_class: type[SimHost]
) -> None:
    """A timer stopped for a capture that was refused runs again too."""
    engine = engine_class(Plan(stuck=("slow.service",)))
    engine.start("c")
    with (
        mock.patch.object(rt, "QUIET_SECONDS", 0),
        mock.patch.object(time, "sleep", lambda s: None),
    ):
        try:
            rt.capture(engine, "c", SCENARIO)
        except rt.CaptureError:
            pass
        else:
            test.fail("the container that never went quiet was not refused")
    if engine.table["job.timer"].active != "active":
        test.fail("fail-open: a refusal left the timers stopped")


def check_only_timers_are_stopped(test: unittest.TestCase, engine_class: type[SimHost]) -> None:
    """Quiet is reached by waiting: no service or container is stopped, killed or removed."""
    engine, _ = captured(engine_class, Plan(fires=frozenset({1})), newer_release_extras())
    for argv in engine.asked:
        command = argv[2:]
        stops = command[:2] == ("systemctl", "stop") and not all(
            unit.endswith(".timer") for unit in command[2:]
        )
        harms = command[:1] == ("docker",) and command[1] in {"stop", "kill", "rm", "restart"}
        other = command[:2] in {("systemctl", v) for v in ("restart", "kill", "mask", "disable")}
        if stops or harms or other:
            test.fail(f"fail-open: quiesce touched what was running: {' '.join(command)}")


def check_containers_on_the_move_are_waited_for(
    test: unittest.TestCase, engine_class: type[SimHost]
) -> None:
    """A container restarting or still starting is waited for, not captured in that phase."""
    plan = Plan(
        extra_boxes={"coming": Box("restarting"), "slow": Box("running", health="starting")},
        settles_at=8,
    )
    _, state = captured(engine_class, plan)
    seen = [s for key, s in state.items() if key.startswith("container:") and "running" not in s]
    starting = [key for key, s in state.items() if "health=starting" in s]
    if seen or starting:
        test.fail(f"fail-noisy: containers on the move were captured: {seen} {starting}")


def check_still_quiet_after_the_probe(test: unittest.TestCase, engine_class: type[SimHost]) -> None:
    """A service that began to move while the container was read makes the capture unproven."""
    try:
        captured(engine_class, Plan(moves_after_probe=True))
    except rt.CaptureError as error:
        if "app.service" not in str(error):
            test.fail(f"the refusal does not name the unit that moved: {error}")
        return
    test.fail("fail-open: a capture taken while a unit began to move was read")


class QuietTest(unittest.TestCase):
    def test_two_captures_of_one_release_agree_when_a_timer_starts_a_service_as_one_begins(
        self,
    ) -> None:
        check_noise_is_quieted(self, SimHost)

    def test_sabotage_quiesce_skipped_two_captures_of_one_release_differ(self) -> None:
        with self.assertRaisesRegex(
            AssertionError,
            r"fail-noisy: two captures .* differ: .*container:job-run.*unit:job\.service",
        ):
            check_noise_is_quieted(self, SkipsQuiesce)

    def test_what_the_newer_release_left_behind_is_still_named(self) -> None:
        check_leftover_is_named(self, SimHost)

    def test_sabotage_quiesce_that_stops_and_drops_a_newer_unit_reads_clean(self) -> None:
        with self.assertRaisesRegex(
            AssertionError, r"fail-open: what the newer release left behind read as clean: "
        ):
            check_leftover_is_named(self, StopsAndDrops)

    def test_sabotage_the_names_that_read_as_clean_are_the_unit_and_the_container(self) -> None:
        with self.assertRaisesRegex(
            AssertionError, r"\['container:newer', 'unit:newer\.service'\]"
        ):
            check_leftover_is_named(self, StopsAndDrops)

    def test_a_timer_that_was_running_on_one_side_only_is_named(self) -> None:
        check_a_running_timer_is_recorded(self, SimHost)

    def test_sabotage_stopped_timers_that_are_not_recorded_read_as_clean(self) -> None:
        with self.assertRaisesRegex(
            AssertionError, "fail-open: a timer left running read as clean"
        ):
            check_a_running_timer_is_recorded(self, ForgetsTimers)

    def test_a_container_that_cannot_be_made_quiet_is_not_proven_and_named(self) -> None:
        check_unquiet_is_not_proven(self, SimHost)

    def test_sabotage_a_quiesce_that_gives_up_waiting_reads_the_unquiet_container(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-open: a container that never went quiet"):
            check_unquiet_is_not_proven(self, SkipsQuiesce)

    def test_timers_stopped_for_a_capture_run_again_and_so_after_a_refusal(self) -> None:
        check_timers_start_again(self, SimHost)
        check_timers_start_again_after_a_refusal(self, SimHost)

    def test_sabotage_timers_left_stopped_after_a_capture(self) -> None:
        with self.assertRaisesRegex(AssertionError, "a timer stopped for the capture was left"):
            check_timers_start_again(self, NeverResumes)

    def test_sabotage_timers_left_stopped_after_a_refusal(self) -> None:
        with self.assertRaisesRegex(AssertionError, "a refusal left the timers stopped"):
            check_timers_start_again_after_a_refusal(self, ForgetsOnRefusal)

    def test_only_timers_are_ever_stopped(self) -> None:
        check_only_timers_are_stopped(self, SimHost)

    def test_sabotage_a_quiesce_that_stops_a_service_or_a_container_is_named(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-open: quiesce touched what was running"):
            check_only_timers_are_stopped(self, StopsAndDrops)

    def test_containers_restarting_or_starting_are_waited_for(self) -> None:
        check_containers_on_the_move_are_waited_for(self, SimHost)

    def test_sabotage_containers_not_waited_for_are_captured_on_the_move(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-noisy: containers on the move"):
            check_containers_on_the_move_are_waited_for(self, IgnoresContainers)

    def test_a_unit_that_moves_while_the_container_is_read_is_not_proven(self) -> None:
        check_still_quiet_after_the_probe(self, SimHost)

    def test_sabotage_no_check_after_the_probe_reads_the_capture_taken_in_motion(self) -> None:
        with self.assertRaisesRegex(AssertionError, "fail-open: a capture taken while a unit"):
            check_still_quiet_after_the_probe(self, ExpectsNoQuietCheck)

    def test_a_running_container_is_not_waited_for_and_is_captured_running(self) -> None:
        engine, state = captured(SimHost, newer_release_extras())
        self.assertIn("state=running", state["container:newer"])
        self.assertEqual(engine.boxes["newer"], Box("running", restart="always"))

    def test_the_wait_ends_at_the_bound(self) -> None:
        now = [0.0]

        def sleep(seconds: float) -> None:
            now[0] += seconds

        engine = SimHost(Plan(stuck=("slow.service",)))
        engine.start("c")
        with (
            mock.patch.object(time, "monotonic", lambda: now[0]),
            mock.patch.object(time, "sleep", sleep),
            self.assertRaisesRegex(rt.CaptureError, f"not quiet after {rt.QUIET_SECONDS}s"),
        ):
            rt.capture(engine, "c", SCENARIO)
        self.assertGreaterEqual(now[0], rt.QUIET_SECONDS)
        self.assertLess(now[0], rt.QUIET_SECONDS + rt.QUIET_POLL_SECONDS + 1)

    def test_a_container_goes_quiet_only_after_polls_in_a_row_find_it_so(self) -> None:
        engine = SimHost(Plan(fires=frozenset({1}), job_ticks=6))
        engine.start("c")
        with mock.patch.object(time, "sleep", lambda seconds: None):
            engine.quiesce("c")
        lists = [a for a in engine.asked if a[2:4] == ("systemctl", "list-jobs")]
        self.assertGreaterEqual(len(lists), rt.QUIET_POLLS + 1)

    def test_a_systemd_that_cannot_be_asked_is_never_quiet(self) -> None:
        engine = SimHost()
        engine.start("c")
        with mock.patch.object(rt.Engine, "units", lambda self, name: None):
            self.assertIn("systemd cannot be asked what is running", engine.busy("c", "auto"))

    def test_a_docker_daemon_that_does_not_answer_is_not_quiet(self) -> None:
        engine = SimHost()
        engine.start("c")
        with mock.patch.object(engine, "answer", lambda command: (1, "Cannot connect")):
            reasons = engine.container_reasons("c", probe.MODE_AUTO)
        self.assertEqual(len(reasons), 1)
        self.assertIn("does not answer", reasons[0])

    def test_no_docker_client_is_not_asked_again_and_a_stand_in_is_never_asked(self) -> None:
        engine, _ = captured(SimHost, Plan(no_client=True))
        self.assertEqual(engine.container_reasons("c", probe.MODE_AUTO), [])
        stand_in, _ = captured(SimHost, Plan(no_client=True), scenario=STAND_IN)
        self.assertFalse([a for a in stand_in.asked if a[2:3] == ("docker",)])

    def test_timers_are_recorded_by_name_with_what_they_were(self) -> None:
        quiet = rt.Quiet((("a.timer", TIMER_ARMED),))
        self.assertEqual(quiet.record(), {"quiesce:timer:a.timer": f"was {TIMER_ARMED}"})
        self.assertEqual(rt.Quiet().record(), {})

    def test_the_record_cannot_be_excluded_by_a_scenario(self) -> None:
        for pattern in ("unit:*", "file:/**", "package:*", "user:*", "group:*"):
            self.assertFalse(rt.pattern_regex(pattern).fullmatch("quiesce:timer:a.timer"), pattern)

    def check_every_capture_is_quiesced_first(
        self, capture: Callable[[rt.Engine, str, rt.Scenario], rt.State]
    ) -> None:
        engine = SimHost()
        engine.start("c")
        engine.events.clear()
        with mock.patch.object(time, "sleep", lambda seconds: None):
            capture(engine, "c", SCENARIO)
        if engine.events != ["settle", "quiesce", "capture", "resume"]:
            self.fail(
                f"fail-open: a capture was read before the container was quiet: {engine.events}"
            )

    def test_every_capture_settles_then_quiesces_then_reads_then_resumes(self) -> None:
        self.check_every_capture_is_quiesced_first(rt.capture)

    def test_sabotage_a_capture_that_does_not_quiesce_is_red(self) -> None:
        def unquiet(engine: rt.Engine, container: str, scenario: rt.Scenario) -> rt.State:
            engine.settle(container)
            return rt.check_complete(engine.probe(container, rt.probe_policy(scenario)))

        with self.assertRaisesRegex(AssertionError, "fail-open: a capture was read before"):
            self.check_every_capture_is_quiesced_first(unquiet)


class RunTest(unittest.TestCase):
    def run_with(self, engine: SimHost, bound: int | None = None) -> rt.Result:
        with (
            mock.patch.object(time, "sleep", lambda seconds: None),
            mock.patch.object(rt, "QUIET_SECONDS", rt.QUIET_SECONDS if bound is None else bound),
        ):
            return make_runner(engine, FakeRunner).run()

    def test_a_release_pair_reads_clean_though_a_timer_would_start_a_service_in_a_capture(
        self,
    ) -> None:
        self.check_noise_does_not_reach_the_result(SimHost)

    def check_noise_does_not_reach_the_result(self, engine_class: type[SimHost]) -> None:
        result = self.run_with(engine_class(Plan(), Plan(fires=frozenset({3})), Plan()))
        if result.verdict != rt.CLEAN:
            names = [d.name for d in result.differences]
            self.fail(f"fail-noisy: a pair that changed nothing read {result.verdict}: {names}")

    def test_sabotage_the_same_pair_reads_a_leftover_when_quiesce_is_skipped(self) -> None:
        with self.assertRaisesRegex(
            AssertionError, r"fail-noisy: a pair that changed nothing read leftover: .*job-run"
        ):
            self.check_noise_does_not_reach_the_result(SkipsQuiesce)

    def check_the_newer_unit_is_named_in_the_result(self, engine_class: type[SimHost]) -> None:
        result = self.run_with(engine_class(Plan(), newer_release_extras(), Plan()))
        lines = [d.line() for d in result.differences]
        wanted = (
            "left behind: unit:newer.service = enabled-state=enabled load=loaded "
            "active=active/running",
            f"left behind: {rt.QUIET_RECORD}newer.timer = was {TIMER_ARMED}",
        )
        missing = [line for line in wanted if line not in lines]
        if result.verdict != rt.LEFTOVER or missing:
            self.fail(
                f"fail-open: the newer release's unit read as {result.verdict}: not named {missing}"
            )

    def test_a_leftover_the_newer_release_added_is_named_in_the_result(self) -> None:
        self.check_the_newer_unit_is_named_in_the_result(SimHost)

    def test_sabotage_a_quiesce_that_drops_the_newer_unit_reads_clean_in_the_result(self) -> None:
        with self.assertRaisesRegex(
            AssertionError,
            r"fail-open: the newer release's unit read as leftover: not named .*newer\.service",
        ):
            self.check_the_newer_unit_is_named_in_the_result(StopsAndDrops)

    def check_the_unquiet_run_is_not_proven(self, engine_class: type[SimHost]) -> None:
        result = self.run_with(engine_class(Plan(), Plan(stuck=("slow.service",)), Plan()), bound=0)
        if result.verdict != rt.NOT_PROVEN or result.exit_code != rt.EXIT_NOT_PROVEN:
            self.fail(f"fail-open: a container that never went quiet read {result.verdict}")
        if "slow.service is activating/auto-restart" not in result.reason:
            self.fail(f"the reason does not name the unit that never settled: {result.reason}")
        if result.captures_compared >= rt.CAPTURES_REQUIRED:
            self.fail("fail-open: every capture was compared though one was refused")

    def test_a_container_that_never_goes_quiet_is_not_proven_and_the_run_says_why(self) -> None:
        self.check_the_unquiet_run_is_not_proven(SimHost)

    def test_sabotage_a_quiesce_that_skips_the_wait_reads_the_unquiet_container(self) -> None:
        with self.assertRaisesRegex(
            AssertionError, "fail-open: a container that never went quiet read"
        ):
            self.check_the_unquiet_run_is_not_proven(SkipsQuiesce)


if __name__ == "__main__":
    unittest.main()
