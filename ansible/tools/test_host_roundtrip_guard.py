# ruff: noqa: TRY003, DOC501
"""Tests of the runner guard: the disk floor, the samples, the pull, and the failure class.

What must hold: a run on a disk below the floor is stopped as `not proven: disk` before the step
that would write to it; a class of `infrastructure` is only ever a result that was `not proven`
already, is never given to a leftover or a clean result, and never changes a verdict or an exit
code; and a failed apply is read as the runner's only by a fixed table of messages from named
modules, every other message being the playbook's. Nothing here starts a container; the real
callback and the real `Runner.play` are tested in test_host_roundtrip_guard_apply.py.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from collections.abc import Callable, Sequence
from pathlib import Path
from unittest import mock

import host_roundtrip as rt
import host_roundtrip_guard as guard
from test_host_roundtrip import FakeEngine, FakeRunner, ScriptedDocker, complete_state, make_runner
from test_host_roundtrip_canary import ModelEngine, demo_scenario, states

ROW = Path(__file__).resolve().parent / "README.md"
IMAGE = "image@sha256:" + "0" * 64


class ScriptedMeter(guard.Meter):
    """A meter whose disk reading is chosen by the sample's label, and whose memory is fixed."""

    def __init__(self, disk: Callable[[str], int | None]) -> None:
        super().__init__(lambda: [])
        self.disk_for = disk

    def read(self, label: str) -> guard.Sample:
        return guard.Sample(label, self.disk_for(label), 8000)


class PullingEngine(ModelEngine):
    """A model engine that can also be asked to pull, with the pull scripted."""

    def __init__(
        self, *args: object, pull_error: Exception | None = None, **kwargs: object
    ) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.pull_error = pull_error
        self.pulled = 0

    def pull(self) -> guard.Pull:
        self.pulled += 1
        self.events.append("pull")
        if self.pull_error is not None:
            raise self.pull_error
        return guard.Pull(12.4, 400 * guard.MIB, False)


def watched(
    engine: FakeEngine,
    disk: Callable[[str], int | None],
    floor: int = guard.DEFAULT_FLOOR_MIB,
    runner: type[FakeRunner] = FakeRunner,
) -> FakeRunner:
    driver = make_runner(engine, runner, demo_scenario())
    driver.watching = guard.Watch(ScriptedMeter(disk), floor)
    return driver


class FloorTest(unittest.TestCase):
    ROOMY = 20000

    def run_clean(self) -> tuple[rt.Result, FakeRunner, PullingEngine]:
        engine = PullingEngine(states())
        driver = watched(engine, lambda label: self.ROOMY)
        driver.canaries = True
        return driver.run(), driver, engine

    def test_a_normal_run_is_clean_samples_around_each_step_and_pulls_first(self) -> None:
        result, driver, engine = self.run_clean()
        self.assertEqual(result.verdict, "clean")
        self.assertEqual(result.failure_class, "none")
        self.assertEqual(result.exit_code, 0)
        labels = [sample.label for sample in result.samples]
        for step in ("older", "newer", "older again", "control older"):
            self.assertIn(f"before {step}", labels)
            self.assertIn(f"after {step}", labels)
        self.assertEqual(labels[0], "at the start")
        self.assertEqual(labels[-1], "at the end")
        self.assertEqual(engine.events[0], "pull")
        self.assertEqual(engine.pulled, 1)
        self.assertIsNotNone(result.pull)
        self.assertEqual(result.floor_mib, guard.DEFAULT_FLOOR_MIB)
        self.assertEqual(driver.steps, ["older", "newer", "older again", "control older"])
        text = rt.render(result)
        self.assertIn("runner at the start: disk free 20000 MiB, memory available 8000 MiB", text)
        self.assertIn("image pull: 12s, 400 MiB (fetched)", text)
        self.assertIn(f"runner disk floor: {guard.DEFAULT_FLOOR_MIB} MiB free is needed", text)
        self.assertIn("failure class: none", text)

    def check_a_low_disk_stops_the_run_before_any_apply(self, floor: int) -> None:
        engine = PullingEngine(states())
        driver = watched(engine, lambda label: floor - 1, floor)
        result = driver.run()
        self.assertEqual(
            result.verdict,
            "not proven",
            f"fail-open: a disk below the floor read as {result.verdict}",
        )
        self.assertEqual(
            driver.steps, [], "fail-open: a step was applied on a disk below the floor"
        )
        self.assertEqual(engine.started, [], "fail-open: a container was started on a full disk")
        self.assertTrue(result.reason.startswith("disk: "), result.reason)
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(result.failure_class, "infrastructure")
        self.assertEqual(result.infrastructure_kind, "disk")
        self.assertIn(f"below the floor of {floor} MiB", result.reason)

    def test_a_disk_below_the_floor_stops_the_run_as_not_proven_disk(self) -> None:
        # Sabotage target: `below_floor` returning False lets the apply begin on a full disk.
        self.check_a_low_disk_stops_the_run_before_any_apply(guard.DEFAULT_FLOOR_MIB)
        self.check_a_low_disk_stops_the_run_before_any_apply(50000)

    def test_sabotage_a_floor_that_never_refuses_is_red(self) -> None:
        with (
            mock.patch.object(guard, "below_floor", lambda sample, floor: False),
            self.assertRaisesRegex(AssertionError, "fail-open: a disk below the floor read as"),
        ):
            self.check_a_low_disk_stops_the_run_before_any_apply(guard.DEFAULT_FLOOR_MIB)

    def test_sabotage_a_floor_checked_only_once_is_red(self) -> None:
        # The disk fills during the run: roomy at the start, below the floor from the newer apply.
        def draining(label: str) -> int:
            return 100 if label.startswith("before newer") else self.ROOMY

        def check() -> None:
            driver = watched(PullingEngine(states()), draining)
            result = driver.run()
            if driver.steps != ["older"]:
                self.fail(f"fail-open: the apply began on a disk below the floor: {driver.steps}")
            self.assertEqual(result.verdict, "not proven")
            self.assertEqual(result.captures_compared, 1)
            self.assertEqual(result.failure_class, "infrastructure")

        check()
        original = rt.Runner.watch

        def only_the_first(self: rt.Runner, label: str, floor: bool = True) -> None:
            original(self, label, floor and label == "at the start")

        with (
            mock.patch.object(rt.Runner, "watch", only_the_first),
            self.assertRaisesRegex(AssertionError, "fail-open: the apply began"),
        ):
            check()

    def test_a_disk_that_cannot_be_read_is_a_plain_not_proven_never_an_excuse(self) -> None:
        engine = PullingEngine(states())
        driver = watched(engine, lambda label: None)
        result = driver.run()
        self.assertEqual(result.verdict, "not proven")
        self.assertEqual(result.failure_class, "not proven")
        self.assertEqual(result.infrastructure_kind, "")
        self.assertEqual(driver.steps, [])

    def test_the_floor_is_not_read_in_the_canary_pass_and_the_real_verdict_stands(self) -> None:
        # The disk is roomy until the control container's apply has finished, then below the
        # floor: nothing after the real result may change it, and a leftover stays a leftover.
        def check(leftover: bool) -> rt.Result:
            engine = PullingEngine(states(leftover=leftover))
            driver = watched(engine, lambda label: 1 if label.startswith("after control") else 9000)
            driver.canaries = True
            return driver.run()

        left = check(leftover=True)
        self.assertEqual(left.verdict, "leftover")
        self.assertEqual(left.failure_class, "leftover")
        self.assertEqual(left.exit_code, 1)
        clean = check(leftover=False)
        self.assertEqual(clean.verdict, "clean")
        self.assertEqual(clean.failure_class, "none")
        self.assertEqual(clean.canaries_planted, clean.canaries_seen)

    def test_the_floor_can_be_raised_and_never_lowered(self) -> None:
        out = tempfile.mkdtemp()
        stdout = mock.Mock()
        with mock.patch("builtins.print", stdout):
            code = rt.main(
                [
                    "--host",
                    "micros1",
                    "--older",
                    "abcdef1",
                    "--newer",
                    "abcdef2",
                    "--min-free-mib",
                    str(guard.DEFAULT_FLOOR_MIB - 1),
                    "--out",
                    out,
                ],
                {},
            )
        self.assertEqual(code, rt.EXIT_REFUSED)
        self.assertIn("below", str(stdout.call_args))
        args = mock.Mock(min_free_mib=guard.DEFAULT_FLOOR_MIB - 1, host="demo")
        with self.assertRaisesRegex(rt.RoundTripError, "cannot be lower"):
            rt.round_trip(args, {}, Path(out), Path(out), rt.Runner)

    def test_a_floor_that_is_not_a_number_is_the_default_never_zero(self) -> None:
        seen: list[int] = []

        class Capturing(rt.Runner):
            def run(self) -> rt.Result:
                seen.append(-1 if self.watching is None else self.watching.floor_mib)
                return self.result

        root = Path(tempfile.mkdtemp())

        def fake_tree(repo: Path, commit: str, where: Path, env: object) -> rt.Tree:
            return rt.Tree(commit, root / commit)

        for asked in (mock.Mock(), None, True, "0"):
            args = mock.Mock(host="demo", older="aaaaaaa", newer="bbbbbbb", repo=root)
            args.min_free_mib = asked
            with (
                mock.patch.object(rt, "load_scenario", lambda host: demo_scenario()),
                mock.patch.object(rt, "resolve", lambda repo, commit, env: commit),
                mock.patch.object(rt, "pinned_image", lambda: IMAGE),
                mock.patch.object(rt, "add_tree", fake_tree),
                mock.patch.object(rt, "drop_tree", lambda repo, tree, env: None),
                mock.patch.object(rt.Engine, "refuse_if_busy", lambda self: None),
            ):
                rt.round_trip(args, {}, root, root, Capturing)
        self.assertEqual(seen, [guard.DEFAULT_FLOOR_MIB] * 4)

    def test_a_run_not_watched_samples_nothing_pulls_nothing_and_reads_as_before(self) -> None:
        engine = PullingEngine(states())
        driver = make_runner(engine, FakeRunner, demo_scenario())
        result = driver.run()
        self.assertEqual(result.verdict, "clean")
        self.assertEqual((result.samples, result.pull, engine.pulled), ([], None, 0))


class MeterTest(unittest.TestCase):
    def test_the_lowest_of_the_places_is_read_in_mebibytes(self) -> None:
        free = {Path("/a"): 9 * guard.MIB + 5, Path("/b"): 4 * guard.MIB + 1}
        meter = guard.Meter(lambda: list(free), Path("/nonexistent"), lambda path: free[path])
        self.assertEqual(meter.disk(), 4)

    def test_a_place_that_cannot_be_read_is_left_out_and_none_readable_is_none(self) -> None:
        def free(path: Path) -> int:
            if path.name == "gone":
                raise FileNotFoundError(str(path))
            return 7 * guard.MIB

        both = guard.Meter(lambda: [Path("/gone"), Path("/here")], Path("/x"), free)
        self.assertEqual(both.disk(), 7)
        none = guard.Meter(lambda: [Path("/gone")], Path("/x"), free)
        self.assertIsNone(none.disk())
        self.assertIsNone(guard.Meter(lambda: [], Path("/x"), free).disk())

    def test_memory_is_read_from_meminfo_or_is_none(self) -> None:
        directory = Path(tempfile.mkdtemp())
        info = directory / "meminfo"
        info.write_text("MemTotal: 1 kB\nMemAvailable:   2097152 kB\n", encoding="ascii")
        self.assertEqual(guard.Meter(lambda: [], info).memory(), 2048)
        info.write_text("MemTotal: 1 kB\n", encoding="ascii")
        self.assertIsNone(guard.Meter(lambda: [], info).memory())
        self.assertIsNone(guard.Meter(lambda: [], directory / "absent").memory())

    def test_a_sample_prints_a_label_and_two_numbers_and_nothing_else(self) -> None:
        self.assertEqual(
            guard.Sample("before older", 123, None).line(),
            "runner before older: disk free 123 MiB, memory available unreadable",
        )


class PullTest(unittest.TestCase):
    def engine(self, answers: Sequence[tuple[int, str]]) -> ScriptedDocker:
        return ScriptedDocker(answers)

    def test_a_pull_says_seconds_size_and_whether_it_was_there(self) -> None:
        fetched = self.engine([(1, "no such image"), (0, "sha256:abc\n"), (0, "412000000\n")])
        pull = fetched.pull()
        self.assertFalse(pull.was_present)
        self.assertEqual(pull.size_bytes, 412000000)
        self.assertEqual(
            fetched.asked[1], f"pull --quiet {fetched.image}", "the pull is of the pinned digest"
        )
        unknown = self.engine([(1, ""), (0, ""), (0, "not a number")]).pull()
        self.assertIsNone(unknown.size_bytes)
        self.assertIn("size unknown", unknown.line())

    def test_a_digest_already_on_the_machine_is_not_pulled_again(self) -> None:
        # Offline re-run: with no network a pull would fail, so a present image must not be asked.
        offline = self.engine([(0, "412000000\n")])
        there = offline.pull()
        self.assertEqual(len(offline.asked), 1, "only the inspect was run, never a pull")
        self.assertNotIn("pull", offline.asked[0].split()[0])
        self.assertTrue(there.was_present)
        self.assertEqual((there.seconds, there.size_bytes), (0.0, 412000000))
        self.assertEqual(
            there.line(),
            "image pull: skipped, the pinned digest is already on this machine (392 MiB)",
        )

    def test_an_absent_digest_with_no_network_is_still_a_refusal_with_the_reason(self) -> None:
        text = "dial tcp: lookup registry on 1.1.1.1:53: no such host"
        with self.assertRaises(rt.InfrastructureError) as caught:
            self.engine([(1, ""), (1, text)]).pull()
        self.assertEqual(caught.exception.kind, guard.KIND_PULL)

    def test_a_pull_the_registry_refused_for_rate_is_the_runners_trouble(self) -> None:
        text = "toomanyrequests: You have reached your unauthenticated pull rate limit."
        with self.assertRaises(rt.InfrastructureError) as caught:
            self.engine([(1, ""), (1, text)]).pull()
        self.assertEqual(caught.exception.kind, "image pull")
        self.assertTrue(str(caught.exception).startswith("image pull: "))

    def test_a_pull_that_failed_for_a_reason_not_in_the_list_is_a_plain_refusal(self) -> None:
        for text in (
            "manifest unknown: manifest unknown",
            "pull access denied for x, repository does not exist or may require authorization",
            "unauthorized: authentication required",
            "no matching manifest for linux/arm64/v8",
            "some message nobody has seen",
        ):
            with self.assertRaises(rt.RoundTripError) as caught:
                self.engine([(1, ""), (1, text)]).pull()
            self.assertNotIsInstance(caught.exception, rt.InfrastructureError, text)

    def test_the_daemon_being_down_and_a_full_disk_are_named_for_the_pull_only(self) -> None:
        down = "Cannot connect to the Docker daemon at unix:///var/run/docker.sock."
        full = "write /var/lib/docker/tmp/x: no space left on device"
        self.assertEqual(guard.docker_failure(guard.STAGE_PULL, down), "docker daemon")
        self.assertEqual(guard.docker_failure(guard.STAGE_NETWORK, down), "docker daemon")
        self.assertEqual(guard.docker_failure(guard.STAGE_PULL, full), "disk")
        self.assertIsNone(guard.docker_failure(guard.STAGE_NETWORK, full))
        self.assertIsNone(guard.docker_failure("start", down), "a later command is never read")
        self.assertIsNone(guard.docker_failure(guard.STAGE_NETWORK, "toomanyrequests"))

    def test_a_network_create_that_finds_the_daemon_down_is_the_runners_trouble(self) -> None:
        engine = self.engine([(1, "Cannot connect to the Docker daemon at unix:///x. Is it up?")])
        with self.assertRaises(rt.InfrastructureError) as caught:
            engine.create_network()
        self.assertEqual(caught.exception.kind, "docker daemon")
        plain = self.engine([(1, "Pool overlaps with other one on this address space")])
        with self.assertRaises(rt.RoundTripError) as other:
            plain.create_network()
        self.assertNotIsInstance(other.exception, rt.InfrastructureError)

    def test_a_pull_failure_in_a_run_is_not_proven_with_the_class_and_no_container(self) -> None:
        for error, klass in (
            (rt.InfrastructureError("image pull", "the image pull failed: x"), "infrastructure"),
            (rt.RoundTripError("the image pull failed: manifest unknown"), "not proven"),
        ):
            engine = PullingEngine(states(), pull_error=error)
            driver = watched(engine, lambda label: 9000)
            result = driver.run()
            self.assertEqual(result.verdict, "not proven")
            self.assertEqual(result.failure_class, klass)
            self.assertEqual((engine.started, driver.steps), ([], []))


def a_stopped(kind: str = "disk", **fields: object) -> rt.Result:
    result = rt.Result("demo", "a" * 40, "b" * 40, captures_compared=1)
    result.infrastructure_kind = kind
    result.not_proven = f"{kind}: some reason"
    for key, value in fields.items():
        setattr(result, key, value)
    return result


class ClassTest(unittest.TestCase):
    def check_only_a_stopped_run_reads_infrastructure_a_leftover_or_clean_never_does(self) -> None:
        stopped = a_stopped()
        if stopped.failure_class != "infrastructure":
            self.fail(f"a run stopped by the runner read as {stopped.failure_class}")
        leftover = rt.Result(
            "demo",
            "a" * 40,
            "b" * 40,
            differences=[rt.Difference("file:/x", "1", None)],
            captures_compared=4,
            infrastructure_kind="disk",
        )
        if leftover.failure_class != "leftover":
            self.fail(f"fail-open: a leftover was classed {leftover.failure_class}")
        clean = rt.Result("demo", "a" * 40, "b" * 40, captures_compared=4, newer_changed_state=1)
        clean.infrastructure_kind = "disk"
        if clean.failure_class != "none" or clean.verdict != "clean":
            self.fail(f"fail-open: a clean result was classed {clean.failure_class}")
        # not proven with a complete comparison, a difference or a canary read, or a kind not on
        # the list, or a reason that is not the kind's own: none of these is an excuse.
        for what, doubtful in (
            ("four captures", a_stopped(captures_compared=4)),
            ("a difference", a_stopped(differences=[rt.Difference("file:/x", "1", None)])),
            ("a canary pass", a_stopped(canary_required=True)),
            ("a kind not on the list", a_stopped("sunspots")),
            ("another reason", a_stopped(not_proven="the capture is empty")),
            ("no kind", a_stopped("")),
        ):
            if doubtful.failure_class == "infrastructure":
                self.fail(f"fail-open: a result with {what} was classed infrastructure")

    def test_infrastructure_is_only_for_a_run_that_stopped_and_never_for_a_leftover(self) -> None:
        self.check_only_a_stopped_run_reads_infrastructure_a_leftover_or_clean_never_does()

    def test_sabotage_a_class_that_follows_the_kind_alone_is_red(self) -> None:
        def kind_alone(self: rt.Result) -> str:
            return "infrastructure" if self.infrastructure_kind else "not proven"

        with (
            mock.patch.object(rt.Result, "failure_class", property(kind_alone)),
            self.assertRaisesRegex(AssertionError, "fail-open: a leftover was classed"),
        ):
            self.check_only_a_stopped_run_reads_infrastructure_a_leftover_or_clean_never_does()

    def test_the_class_changes_no_verdict_and_no_exit_code(self) -> None:
        for kind in ("", "disk"):
            stopped = a_stopped(kind)
            self.assertEqual(stopped.verdict, "not proven")
            self.assertEqual(stopped.exit_code, rt.EXIT_NOT_PROVEN)
        self.assertEqual(a_stopped().exit_code, rt.EXIT_NOT_PROVEN)

    def test_a_failed_apply_the_classifier_reads_as_the_runners_stops_as_that_kind(self) -> None:
        class Failing(FakeRunner):
            infrastructure = "registry reply"

            def play(self, step: str, tree: rt.Tree, playbook: Path) -> rt.Apply:
                if step != "newer":
                    return super().play(step, tree, playbook)
                self.steps.append(step)
                return rt.Apply(
                    step, 0.0, 2, failed=1, infrastructure=self.infrastructure, tail="the tail"
                )

        result = make_runner(FakeEngine([complete_state()] * 4), Failing).run()
        self.assertEqual(result.verdict, "not proven")
        self.assertEqual(result.failure_class, "infrastructure")
        self.assertTrue(result.reason.startswith("registry reply: newer failed (rc=2)"))
        self.assertEqual(result.captures_compared, 1)

        class Plain(Failing):
            infrastructure = ""

        plain = make_runner(FakeEngine([complete_state()] * 4), Plain).run()
        self.assertEqual((plain.verdict, plain.failure_class), ("not proven", "not proven"))
        self.assertTrue(plain.reason.startswith("newer failed (rc=2)"))


class ResultFileTest(unittest.TestCase):
    OLD_KEYS = (
        "subject host older newer verdict reason differences captures_compared canaries "
        "docker_layer stand_in_play roles_applied roles_skipped newer_changed_tasks "
        "newer_changed_state capture_scope exclusion_rules cannot_prove seconds applies"
    ).split()

    def test_schema_two_adds_keys_and_removes_none(self) -> None:
        engine = PullingEngine(states())
        driver = watched(engine, lambda label: 9000)
        driver.canaries = True
        driver.result.harness_hash = "h" * 64
        driver.result.scenario_hash = "s" * 64
        data = json.loads(rt.result_json(driver.run()))
        for key in self.OLD_KEYS:
            self.assertIn(key, data)
        self.assertEqual(data["schema"], 2)
        self.assertEqual(data["failure_class"], "none")
        self.assertEqual(data["infrastructure"], "")
        self.assertEqual(data["harness_hash"], "h" * 64)
        self.assertEqual(data["scenario_hash"], "s" * 64)
        self.assertEqual(
            data["image_pull"],
            {"seconds": 12.4, "size_bytes": 400 * guard.MIB, "was_present": False},
        )
        resources = data["resources"]
        self.assertEqual(resources["floor_mib"], guard.DEFAULT_FLOOR_MIB)
        self.assertEqual(resources["lowest_disk_free_mib"], 9000)
        self.assertEqual(
            set(resources["samples"][0]), {"label", "disk_free_mib", "memory_available_mib"}
        )
        self.assertEqual(data["return_changed_tasks"], [])

    def test_a_stopped_run_writes_its_class_and_kind(self) -> None:
        data = json.loads(rt.result_json(a_stopped()))
        self.assertEqual(
            (data["verdict"], data["failure_class"], data["infrastructure"]),
            ("not proven", "infrastructure", "disk"),
        )
        left = json.loads(
            rt.result_json(
                rt.Result(
                    "d",
                    "a" * 40,
                    "b" * 40,
                    captures_compared=4,
                    differences=[rt.Difference("file:/x", "1", None)],
                )
            )
        )
        self.assertEqual(
            (left["verdict"], left["failure_class"], left["infrastructure"]),
            ("leftover", "leftover", ""),
        )

    def test_the_text_and_the_file_carry_numbers_and_fixed_words_only(self) -> None:
        engine = PullingEngine(states())
        driver = watched(engine, lambda label: 9000)
        result = driver.run()
        shown = [*(line for line in rt.runner_lines(result))]
        for line in shown:
            self.assertRegex(
                line,
                r"^(runner [a-z ]+: disk free \d+ MiB, memory available \d+ MiB"
                r"|runner disk floor: \d+ MiB free is needed before each step;"
                r" lowest free seen: \d+ MiB"
                r"|image pull: \d+s, \d+ MiB \(fetched\)"
                r"|image pull: skipped, the pinned digest is already on this machine \(\d+ MiB\)"
                r"|failure class: [a-z ]+( \([a-z ]+\))?)$",
            )

    def test_a_change_to_a_harness_file_or_a_scenario_changes_its_fingerprint(self) -> None:
        directory = Path(tempfile.mkdtemp())
        tools = directory / "tools"
        (tools / "host_roundtrip_callbacks").mkdir(parents=True)
        for name in ("host_roundtrip.py", "host_roundtrip_probe.py", "skipped_reach.py"):
            (tools / name).write_text(name, encoding="utf-8")
        (tools / "host_roundtrip_callbacks" / "roundtrip_failures.py").write_text(
            "c", encoding="utf-8"
        )
        (tools / "test_host_roundtrip.py").write_text("a test", encoding="utf-8")
        files = guard.harness_files(tools)
        self.assertEqual(
            sorted(p.name for p in files),
            [
                "host_roundtrip.py",
                "host_roundtrip_probe.py",
                "roundtrip_failures.py",
                "skipped_reach.py",
            ],
        )
        before = guard.fingerprint(files, tools)
        (tools / "test_host_roundtrip.py").write_text("another test", encoding="utf-8")
        self.assertEqual(guard.fingerprint(guard.harness_files(tools), tools), before)
        (tools / "host_roundtrip_probe.py").write_text("changed", encoding="utf-8")
        changed = guard.fingerprint(guard.harness_files(tools), tools)
        self.assertNotEqual(changed, before)
        (tools / "host_roundtrip_callbacks" / "roundtrip_failures.py").write_text(
            "d", encoding="utf-8"
        )
        self.assertNotEqual(guard.fingerprint(guard.harness_files(tools), tools), changed)
        scenarios = directory / "scenarios"
        scenarios.mkdir()
        (scenarios / "demo.yml").write_text("host: demo\n", encoding="utf-8")
        one = guard.fingerprint(guard.scenario_files(scenarios, "demo"), scenarios)
        (scenarios / "demo.prepare.yml").write_text("- hosts: all\n", encoding="utf-8")
        self.assertNotEqual(
            guard.fingerprint(guard.scenario_files(scenarios, "demo"), scenarios), one
        )

    def test_the_real_tool_has_a_callback_and_a_fingerprint_that_names_it(self) -> None:
        names = {p.name for p in guard.harness_files(rt.TOOLS_DIR)}
        for name in (
            "host_roundtrip.py",
            "host_roundtrip_guard.py",
            "roundtrip_failures.py",
            "skipped_reach.py",
        ):
            self.assertIn(name, names)
        self.assertTrue(all(not name.startswith("test_") for name in names))


def failure(
    action: str,
    msg: str = "",
    stderr: str = "",
    status: int | None = None,
    rc: int | None = None,
    hidden: bool = False,
    items: Sequence[guard.Piece] = (),
) -> guard.Failure:
    return guard.Failure(action, hidden, guard.Piece(msg, stderr, status, rc), tuple(items))


def kind_of(*failures: guard.Failure, rescued: int | None = 0, unreachable: int = 0) -> str | None:
    return guard.classify_apply(
        list(failures),
        returncode=2,
        failed=len(failures),
        unreachable=unreachable,
        rescued=rescued,
    )


RUNNERS = {
    "get_url 503": failure("ansible.builtin.get_url", "Request failed", status=503),
    "get_url 429": failure("get_url", "Request failed", status=429),
    "get_url 502": failure("ansible.builtin.get_url", status=502),
    "get_url 504": failure("ansible.builtin.get_url", status=504),
    "apt 503": failure(
        "ansible.builtin.apt", "E: Failed to fetch http://m/x  503  Service Unavailable"
    ),
    "apt syncing": failure("apt", "E: Mirror sync in progress? [IP: 1.2.3.4 80]"),
    "apt_repository 502": failure("apt_repository", "Failed to fetch  502  Bad Gateway"),
    "docker_image rate": failure(
        "community.docker.docker_image", "Error pulling image x: toomanyrequests: rate"
    ),
    "docker compose pull rate": failure(
        "community.docker.docker_compose_v2",
        "Pull failed",
        stderr="Error response from daemon: You have reached your pull rate limit",
    ),
    "docker_container rate": failure("community.docker.docker_container", "429 Too Many Requests"),
    "role's own docker pull, rate": failure(
        "ansible.builtin.command",
        "non-zero return code",
        stderr="Error response from daemon: toomanyrequests: You have reached your pull rate limit",
        rc=1,
    ),
    "role's own shell pull, 503": failure(
        "shell",
        "non-zero return code",
        stderr="received unexpected HTTP status: 503 Service Unavailable",
    ),
}

PLAYBOOKS = {
    "get_url 404": failure("ansible.builtin.get_url", "Request failed", status=404),
    "get_url 500": failure("ansible.builtin.get_url", "Request failed", status=500),
    "get_url 403": failure("ansible.builtin.get_url", "Request failed", status=403),
    "get_url refused": failure("ansible.builtin.get_url", "Connection refused"),
    "get_url timeout": failure("ansible.builtin.get_url", "The read operation timed out"),
    "get_url name": failure("ansible.builtin.get_url", "Temporary failure in name resolution"),
    "uri 503": failure("ansible.builtin.uri", "Status code was 503", status=503),
    "uri rate": failure("ansible.builtin.uri", "toomanyrequests"),
    "wait_for": failure("ansible.builtin.wait_for", "Timeout when waiting for 127.0.0.1:80"),
    "fail says it": failure("ansible.builtin.fail", "toomanyrequests 503 Service Unavailable"),
    "assert says it": failure("ansible.builtin.assert", "429 Too Many Requests"),
    "debug says it": failure("ansible.builtin.debug", "toomanyrequests"),
    "template says it": failure("ansible.builtin.template", "503  Service Unavailable"),
    "apt not found": failure("ansible.builtin.apt", "E: Unable to locate package foo"),
    "apt 404": failure("apt", "E: Failed to fetch http://m/x  404  Not Found"),
    "apt timeout": failure("apt", "Could not connect to deb.debian.org: Connection timed out"),
    "apt hash sum": failure("apt", "E: Failed to fetch  Hash Sum mismatch"),
    "docker manifest": failure("community.docker.docker_image", "manifest unknown"),
    "docker denied": failure("community.docker.docker_image", "pull access denied for x"),
    "docker unauthorized": failure("community.docker.docker_compose_v2", "unauthorized"),
    "docker timeout": failure("community.docker.docker_image", "net/http: TLS handshake timeout"),
    "docker daemon": failure(
        "community.docker.docker_container", "Cannot connect to the Docker daemon"
    ),
    "own pull: manifest": failure("command", "non-zero return code", stderr="manifest unknown"),
    "own pull: denied": failure("command", "x", stderr="pull access denied for foo"),
    "own pull: unauthorized": failure(
        "command", "x", stderr="unauthorized: authentication required"
    ),
    "own pull: not found": failure("command", "x", stderr="Error: image foo:9 not found"),
    "own pull: timeout": failure("command", "x", stderr="dial tcp: i/o timeout"),
    "own pull: tls": failure("shell", "x", stderr="net/http: TLS handshake timeout"),
    "own pull: refused": failure("shell", "x", stderr="connect: connection refused"),
    "own pull: disk": failure("command", "x", stderr="write: no space left on device"),
    "own command: in msg only": failure("command", "toomanyrequests", stderr=""),
    "no_log task": failure("command", "toomanyrequests", stderr="toomanyrequests", hidden=True),
    "service": failure("ansible.builtin.systemd_service", "503 Service Unavailable"),
    "copy": failure("ansible.builtin.copy", "429 Too Many Requests", stderr="toomanyrequests"),
    "unknown module": failure("some.collection.thing", "toomanyrequests", status=503),
    "template action": failure("{{ the_module }}", "toomanyrequests", status=503),
    "empty": failure(""),
}


class ClassifierTest(unittest.TestCase):
    def check_the_runners_are_read_as_the_runners(self) -> None:
        for name, one in RUNNERS.items():
            self.assertIsNotNone(kind_of(one), f"{name} was not read as the runner's")

    def check_a_playbooks_failures_are_not_the_runners(self) -> None:
        for name, one in PLAYBOOKS.items():
            found = kind_of(one)
            if found is not None:
                self.fail(f"fail-open: a failure of the playbook ({name}) was read as {found}")

    def test_the_messages_in_the_table_are_read_as_the_runners(self) -> None:
        self.check_the_runners_are_read_as_the_runners()
        self.assertEqual(kind_of(RUNNERS["get_url 503"]), "download refused by the server")
        self.assertEqual(kind_of(RUNNERS["apt 503"]), "package mirror")
        self.assertEqual(kind_of(RUNNERS["docker_image rate"]), "registry reply")
        self.assertEqual(kind_of(RUNNERS["role's own docker pull, rate"]), "registry reply")

    def test_every_other_message_is_the_playbooks(self) -> None:
        self.check_a_playbooks_failures_are_not_the_runners()

    def test_sabotage_a_classifier_that_reads_the_message_and_not_the_module_is_red(self) -> None:
        def by_message_alone(self: guard.Rule, action: str, piece: guard.Piece) -> bool:
            texts = {"msg": piece.msg, "stderr": piece.stderr}
            return piece.status_code in self.statuses or (
                self.pattern is not None and any(self.pattern.search(texts[f]) for f in self.read)
            )

        with (
            mock.patch.object(guard.Rule, "matches", by_message_alone),
            self.assertRaisesRegex(AssertionError, "fail-open: a failure of the playbook"),
        ):
            self.check_a_playbooks_failures_are_not_the_runners()

    def test_sabotage_a_classifier_that_calls_any_failed_apply_the_runners_is_red(self) -> None:
        with (
            mock.patch.object(guard, "rule_for", lambda failure: guard.RULES[0]),
            self.assertRaisesRegex(AssertionError, "fail-open: a failure of the playbook"),
        ):
            self.check_a_playbooks_failures_are_not_the_runners()

    def test_a_role_that_runs_docker_pull_itself_is_the_runners_only_for_the_registrys_reply(
        self,
    ) -> None:
        # The decision: the client's stderr is read, never the role's own words, and only the
        # registry's rate-limit or gateway reply counts. A mistake of the role's is the role's.
        pull = "ansible.builtin.command"
        self.assertEqual(
            kind_of(failure(pull, "non-zero return code", stderr="toomanyrequests: rate limit")),
            "registry reply",
        )
        for stderr in (
            "manifest unknown",
            "pull access denied",
            "unauthorized",
            "repository does not exist",
            "no space left on device",
            "i/o timeout",
            "no such host",
            "connection refused",
        ):
            self.assertIsNone(kind_of(failure(pull, "non-zero return code", stderr=stderr)), stderr)
        self.assertIsNone(kind_of(failure("ansible.builtin.fail", "toomanyrequests")))

    def test_one_failure_that_is_the_playbooks_makes_the_whole_apply_the_playbooks(self) -> None:
        runner, playbook = RUNNERS["get_url 503"], PLAYBOOKS["get_url 404"]
        self.assertIsNotNone(kind_of(runner))
        self.assertIsNone(kind_of(runner, playbook))
        self.assertIsNone(kind_of(playbook, runner))
        self.assertIsNotNone(kind_of(runner, RUNNERS["apt 503"]))

    def test_a_loop_is_the_runners_only_if_every_failed_item_is(self) -> None:
        rate = guard.Piece("", "toomanyrequests", None, 1)
        gone = guard.Piece("", "manifest unknown", None, 1)
        loop = "ansible.builtin.command"
        self.assertEqual(
            kind_of(failure(loop, "One or more items failed", items=[rate, rate])), "registry reply"
        )
        self.assertIsNone(kind_of(failure(loop, "One or more items failed", items=[rate, gone])))
        self.assertIsNone(kind_of(failure(loop, "toomanyrequests", items=[gone])))

    def check_doubt_is_the_playbooks(self) -> None:
        one = RUNNERS["get_url 503"]
        self.assertIsNotNone(kind_of(one))
        good = {"returncode": 2, "failed": 1, "unreachable": 0, "rescued": 0}
        self.assertEqual(guard.classify_apply([one], **good), "download refused by the server")
        doubts = {
            "a rescued failure may hide the fatal one": kind_of(one, rescued=1),
            "without a recap nothing is known": kind_of(one, rescued=None),
            "an unreachable host": kind_of(one, unreachable=1),
            "a run that exited 0": guard.classify_apply([one], **{**good, "returncode": 0}),
            "a record is missing": guard.classify_apply([one], **{**good, "failed": 2}),
            "more records than failures": guard.classify_apply([one, one], **good),
            "no failed task in the recap": guard.classify_apply([one], **{**good, "failed": 0}),
            "no record and no failure": guard.classify_apply([], **{**good, "failed": 0}),
            "an unreadable file": guard.classify_apply(None, **good),
        }
        for why, found in doubts.items():
            if found is not None:
                self.fail(f"fail-open: read as the runner's with doubt ({why}): {found}")

    def test_a_record_that_may_be_missing_or_a_run_not_plainly_failed_is_the_playbooks(
        self,
    ) -> None:
        self.check_doubt_is_the_playbooks()

    def test_sabotage_a_classifier_that_ignores_the_recap_counts_is_red(self) -> None:
        def trusts_the_records(
            failures: Sequence[guard.Failure] | None,
            *,
            returncode: int,
            failed: int,
            unreachable: int,
            rescued: int | None,
        ) -> str | None:
            rules = [guard.rule_for(f) for f in failures or []]
            return rules[0].kind if rules and all(rules) and rules[0] else None

        with (
            mock.patch.object(guard, "classify_apply", trusts_the_records),
            self.assertRaisesRegex(AssertionError, "fail-open: read as the runner's with doubt"),
        ):
            self.check_doubt_is_the_playbooks()

    def test_no_module_is_in_two_rules(self) -> None:
        seen: set[str] = set()
        for rule in guard.RULES:
            self.assertFalse(seen & rule.modules, rule.name)
            seen |= rule.modules
            self.assertIn(rule.kind, guard.KINDS)
            self.assertTrue(rule.why.strip())
        for forbidden in ("uri", "wait_for", "fail", "assert", "debug", "wait_for_connection"):
            self.assertNotIn(forbidden, seen)

    def test_the_readme_names_every_kind_and_every_rule(self) -> None:
        text = ROW.read_text(encoding="utf-8")
        for kind in guard.KINDS:
            self.assertIn(f"`{kind}`", text, kind)
        for rule in guard.RULES:
            self.assertIn(rule.name, text, rule.name)


class RecordsTest(unittest.TestCase):
    def write(self, *lines: str) -> Path:
        path = Path(tempfile.mkdtemp()) / "failures.jsonl"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def test_an_absent_file_is_no_failures_and_a_bad_line_is_unreadable(self) -> None:
        self.assertEqual(guard.read_failures(Path(tempfile.mkdtemp()) / "none"), [])
        for bad in (
            "not json",
            "[]",
            json.dumps({"action": 3, "hidden": False, "items": [], "msg": "", "stderr": ""}),
            json.dumps({"action": "x", "hidden": "no", "items": [], "msg": "", "stderr": ""}),
            json.dumps({"action": "x", "hidden": False, "items": "no", "msg": "", "stderr": ""}),
            json.dumps({"action": "x", "hidden": False, "items": [], "msg": 4, "stderr": ""}),
            json.dumps(
                {
                    "action": "x",
                    "hidden": False,
                    "items": [],
                    "msg": "",
                    "stderr": "",
                    "status_code": "503",
                }
            ),
            json.dumps({"action": "x", "hidden": False, "items": [3], "msg": "", "stderr": ""}),
        ):
            self.assertIsNone(guard.read_failures(self.write(bad)), bad)

    def test_a_good_line_is_read_whole_and_a_hidden_one_has_no_text(self) -> None:
        line = json.dumps(
            {
                "action": "get_url",
                "hidden": False,
                "msg": "m",
                "stderr": "",
                "status_code": 503,
                "rc": None,
                "items": [],
            }
        )
        hidden = json.dumps({"action": "command", "hidden": True, "items": []})
        found = guard.read_failures(self.write(line, hidden))
        self.assertEqual(
            found,
            [
                failure("get_url", "m", status=503),
                guard.Failure("command", True, guard.Piece(), ()),
            ],
        )

    def test_the_recap_says_how_many_failures_were_rescued(self) -> None:
        recap = "h : ok=3 changed=0 unreachable=0 failed=1 skipped=0 rescued=2 ignored=0"
        self.assertEqual(guard.rescued_count(recap), 2)
        self.assertIsNone(guard.rescued_count("no recap here"))
        self.assertEqual(rt.parse_apply("s", recap, 2, 1.0).rescued, 2)
        self.assertEqual(rt.parse_apply("s", recap, 2, 1.0).failed, 1)


if __name__ == "__main__":
    unittest.main()
