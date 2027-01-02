"""Tests for the nested Docker daemon opt-in and for the settle diagnosis of host_roundtrip.

No test starts a container: a scripted engine answers every docker command and records it.
"""

from __future__ import annotations

import dataclasses
import tempfile
import time
import unittest
from collections.abc import Sequence
from pathlib import Path
from unittest import mock

import host_roundtrip as rt
import host_roundtrip_probe as probe
from test_host_roundtrip import PLAYBOOK, FakeEngine, FakeRunner, complete_state, make_runner

IMAGE = "image@sha256:" + "0" * 64
COMMON_HEAD = (
    "run",
    "-d",
    "--name",
    "c",
    "--label",
    "branchleft.host-roundtrip=fake",
    "--network",
    "hostrt-fake",
    "--ip",
    "10.20.1.10",
    "--cgroupns=host",
    "-v",
    "/sys/fs/cgroup:/sys/fs/cgroup:rw",
    "--tmpfs",
    "/run",
    "--tmpfs",
    "/run/lock",
)
TAIL = (IMAGE, "/lib/systemd/systemd")


class Recording(rt.Engine):
    """An engine that records the docker commands and answers a settled systemd."""

    def __init__(self, capabilities: Sequence[str] = (), nested: bool = False) -> None:
        super().__init__({}, IMAGE, "fake", capabilities, nested_docker=nested)
        self.commands: list[tuple[str, ...]] = []

    def docker(self, *argv: str, limit: int = 120) -> tuple[int, str]:
        self.commands.append(argv)
        if argv[:1] == ("exec",) and "is-system-running" in argv:
            return 0, "running"
        return 0, ""

    def run_arguments(self) -> tuple[str, ...]:
        self.start("c")
        return next(c for c in self.commands if c[0] == "run")


class StartArgumentsTest(unittest.TestCase):
    def test_a_scenario_without_the_key_starts_exactly_as_it_always_did(self) -> None:
        # Sabotage target: let `privilege` return the nested flags for every engine and this
        # goes red, naming the exact argument list.
        self.assertEqual(Recording().run_arguments(), (*COMMON_HEAD, *TAIL))
        with_caps = Recording(["NET_ADMIN", "SYS_ADMIN"]).run_arguments()
        self.assertEqual(
            with_caps, (*COMMON_HEAD, "--cap-add=NET_ADMIN", "--cap-add=SYS_ADMIN", *TAIL)
        )

    def test_a_nested_docker_scenario_starts_with_exactly_the_nested_flags(self) -> None:
        # Sabotage target: add "--privileged" to NESTED_DOCKER_FLAGS, or drop a flag, and this
        # goes red naming the difference.
        expected = (
            *COMMON_HEAD,
            "--cap-add=SYS_ADMIN",
            "--cap-add=NET_ADMIN",
            "--cap-add=NET_RAW",
            "--cap-add=MKNOD",
            "--cap-add=SYS_RESOURCE",
            "--cap-add=SYS_PTRACE",
            "--security-opt",
            "seccomp=unconfined",
            "--security-opt",
            "apparmor=unconfined",
            "--security-opt",
            "systempaths=unconfined",
            "--sysctl",
            "net.ipv4.ip_forward=1",
            "-v",
            "/var/lib/docker",
            "-v",
            "/var/lib/containerd",
            "-v",
            "/dev/null:/etc/systemd/system/proc-sys-fs-binfmt_misc.automount",
            "-v",
            "/dev/null:/etc/systemd/system/proc-sys-fs-binfmt_misc.mount",
            "-v",
            "/dev/null:/etc/systemd/system/systemd-binfmt.service",
            "-v",
            "/dev/null:/etc/systemd/system/systemd-sysctl.service",
            *TAIL,
        )
        self.assertEqual(Recording(nested=True).run_arguments(), expected)

    def test_a_capability_the_scenario_names_is_not_added_twice_and_others_are_kept(self) -> None:
        command = Recording(["NET_ADMIN", "AUDIT_WRITE"], nested=True).run_arguments()
        self.assertEqual(command.count("--cap-add=NET_ADMIN"), 1)
        self.assertEqual(command.count("--cap-add=AUDIT_WRITE"), 1)

    def test_a_nested_container_is_never_privileged(self) -> None:
        command = Recording(nested=True).run_arguments()
        self.assertNotIn("--privileged", command)
        self.assertNotIn("--pid=host", command)
        self.assertNotIn("--network=host", command)
        self.assertEqual(command[command.index("--network") + 1], "hostrt-fake")

    def test_the_container_sits_on_the_scenarios_address_and_by_default_on_the_estates(
        self,
    ) -> None:
        # Sabotage target: pass CONTAINER_ADDRESS to `--ip` again and the first assertion fails.
        engine = Recording()
        engine.address = "10.20.1.100"
        command = engine.run_arguments()
        self.assertEqual(command[command.index("--ip") + 1], "10.20.1.100")
        default = Recording().run_arguments()
        self.assertEqual(default[default.index("--ip") + 1], rt.CONTAINER_ADDRESS)


class ScenarioKeyTest(unittest.TestCase):
    def load(self, body: str) -> rt.Scenario:
        directory = Path(tempfile.mkdtemp())
        (directory / "demo.yml").write_text(f"host: demo\n{body}", encoding="utf-8")
        return rt.load_scenario("demo", directory)

    def test_the_key_is_read_with_docker_expected_and_defaults_to_empty(self) -> None:
        scenario = self.load(
            "docker_expected: a daemon runs\nnested_docker: the daemon is its own\n"
        )
        self.assertEqual(scenario.nested_docker, "the daemon is its own")
        self.assertEqual(self.load("docker_expected: a daemon runs\n").nested_docker, "")

    def test_the_key_without_docker_expected_is_refused(self) -> None:
        for other in ("", "docker_stand_in: no daemon\n"):
            with self.assertRaisesRegex(rt.RoundTripError, "only together with docker_expected"):
                self.load(f"{other}nested_docker: the daemon is its own\n")

    def test_the_key_without_a_reason_is_refused(self) -> None:
        for empty in ("''", "' '"):
            with self.assertRaisesRegex(rt.RoundTripError, "nested_docker: the reason is missing"):
                self.load(f"docker_expected: a daemon runs\nnested_docker: {empty}\n")

    def test_the_key_relaxes_no_other_refusal(self) -> None:
        with self.assertRaisesRegex(rt.RoundTripError, "cannot both be given"):
            self.load("docker_expected: a\ndocker_stand_in: b\nnested_docker: c\n")
        with self.assertRaisesRegex(rt.RoundTripError, "no kind of state"):
            self.load("docker_expected: a\nnested_docker: c\nexcludes:\n  '/etc/x': y\n")
        with self.assertRaisesRegex(rt.RoundTripError, "unknown key"):
            self.load("docker_expected: a\nnested_docker: c\nnested: d\n")

    def test_the_key_adds_no_exclusion_and_changes_no_comparison(self) -> None:
        plain = self.load("docker_expected: a\n")
        nested = self.load("docker_expected: a\nnested_docker: c\n")
        self.assertEqual(nested.excludes, plain.excludes)
        self.assertEqual(nested.excluded_trees, plain.excluded_trees)
        self.assertEqual(nested.names_only_trees, plain.names_only_trees)
        self.assertEqual(nested.docker_mode, plain.docker_mode)
        self.assertEqual(nested.skip_roles, plain.skip_roles)

    def test_the_address_key_is_read_and_a_bad_one_refused(self) -> None:
        self.assertEqual(self.load("address: 10.20.1.100\n").address, "10.20.1.100")
        self.assertEqual(self.load("").address, rt.CONTAINER_ADDRESS)
        for bad in ("10.20.2.5", "10.20.1.1", "10.20.1.0", "10.20.1.255", "not-an-address"):
            with self.assertRaisesRegex(rt.RoundTripError, "is not an address of"):
                self.load(f"address: {bad}\n")

    def test_edget_container_holds_the_edge_stacks_private_address(self) -> None:
        # edge-crowdsec-1 binds 10.20.1.210 (edget's own private address) inside the container,
        # so the container must hold that address; the scenario's address key gives it.
        self.assertEqual(rt.load_scenario("edget").address, "10.20.1.210")

    def test_micros1_is_unaffected(self) -> None:
        scenario = rt.load_scenario("micros1")
        self.assertEqual(scenario.nested_docker, "")
        self.assertEqual(Recording(list(scenario.capabilities)).run_arguments().count("-v"), 1)

    def test_no_shipped_scenario_without_the_key_gets_it(self) -> None:
        for path in sorted(rt.SCENARIO_DIR.glob("*.yml")):
            if path.name.endswith(".prepare.yml"):
                continue
            scenario = rt.load_scenario(path.stem)
            if scenario.nested_docker:
                continue
            caps = tuple(f"--cap-add={c}" for c in scenario.capabilities)
            self.assertEqual(
                Recording(list(scenario.capabilities)).run_arguments(),
                (*COMMON_HEAD, *caps, *TAIL),
                path.stem,
            )


class GlobalSettingsTest(unittest.TestCase):
    def tree_with_role(self, text: str) -> rt.Tree:
        root = Path(tempfile.mkdtemp())
        tasks = root / "ansible" / "roles" / "alpha" / "tasks"
        tasks.mkdir(parents=True)
        (tasks / "main.yml").write_text(text, encoding="utf-8")
        return rt.Tree("abcdef1", root)

    def test_a_role_that_writes_a_kernel_setting_is_refused_by_name(self) -> None:
        # Sabotage target: empty GLOBAL_SETTING_WORDS and this goes red naming the role.
        for text in (
            "- ansible.posix.sysctl:\n    name: net.ipv4.ip_forward\n",
            "- command: sh -c 'echo 1 > /proc/sys/vm/x'\n",
            "- command: mount -t binfmt_misc none /proc/sys/fs/binfmt_misc\n",
        ):
            with self.assertRaisesRegex(rt.RoundTripError, "role alpha"):
                rt.refuse_global_settings(self.tree_with_role(text), ["alpha"])

    def test_a_role_that_writes_none_is_let_through(self) -> None:
        rt.refuse_global_settings(self.tree_with_role("- ansible.builtin.ping:\n"), ["alpha"])

    def test_a_role_that_is_not_named_is_not_read(self) -> None:
        rt.refuse_global_settings(self.tree_with_role("- ansible.posix.sysctl:\n"), ["beta"])


class Scripted(rt.Engine):
    """An engine whose docker answers are keyed by the systemctl subcommand."""

    def __init__(self, answers: dict[str, tuple[int, str]]) -> None:
        super().__init__({}, IMAGE, "fake")
        self.answers = answers

    def docker(self, *argv: str, limit: int = 120) -> tuple[int, str]:
        for key in ("is-system-running", "list-jobs", "--failed", "inspect"):
            if key in argv:
                return self.answers.get(key, (1, ""))
        return 1, ""


class SettleDiagnosisTest(unittest.TestCase):
    def settle_message(self, engine: rt.Engine) -> str:
        """Run settle through one pass of its loop, then past its deadline."""
        clock = iter([0.0, 0.0])
        with (
            mock.patch.object(time, "sleep", lambda seconds: None),
            mock.patch.object(time, "monotonic", lambda: next(clock, 10_000.0)),
            self.assertRaises(rt.RoundTripError) as raised,
        ):
            engine.settle("c")
        return str(raised.exception)

    def test_the_message_names_the_pending_and_the_failed_units_and_the_state(self) -> None:
        # Sabotage target: make `unsettled` return "" and this goes red naming the units.
        engine = Scripted(
            {
                "is-system-running": (1, "starting"),
                "list-jobs": (
                    0,
                    "41 docker.service start running\n42 docker.socket start waiting\n",
                ),
                "--failed": (0, "containerd.service loaded failed failed containerd\n"),
            }
        )
        message = self.settle_message(engine)
        self.assertIn("systemd in c had not settled in 120s", message)
        self.assertIn("state: starting", message)
        self.assertIn("pending: docker.service, docker.socket", message)
        self.assertIn("failed: containerd.service", message)

    def test_a_container_that_exited_is_named_with_its_exit_code(self) -> None:
        # The case measured on a hosted runner: systemd exited at once, so no unit can be named.
        message = self.settle_message(Scripted({"inspect": (0, "exited 255\n")}))
        self.assertIn("container: exited, exit code 255; state: unreadable", message)
        self.assertIn("pending: unreadable; failed: unreadable", message)
        running = self.settle_message(
            Scripted({"inspect": (0, "running 0\n"), "is-system-running": (1, "starting")})
        )
        self.assertIn("container: running, exit code 0; state: starting", running)

    def test_a_container_status_that_is_not_a_status_is_not_printed(self) -> None:
        for odd in ("Error: No such container: c", "exited 99999", "exited 1\nextra words"):
            message = self.settle_message(Scripted({"inspect": (0, odd)}))
            self.assertIn("container: unreadable", message, odd)
            self.assertNotIn("such container", message)

    def test_the_list_is_bounded_and_says_how_many_more(self) -> None:
        jobs = "".join(f"{n} unit{n}.service start waiting\n" for n in range(20))
        message = self.settle_message(
            Scripted({"is-system-running": (1, "starting"), "list-jobs": (0, jobs)})
        )
        self.assertIn("unit7.service (and 12 more)", message)
        self.assertNotIn("unit8.service", message)

    def test_only_unit_names_are_printed_never_the_rest_of_a_line(self) -> None:
        listing = (
            "7 not a unit start running\n"
            "8 Authorization:Bearer start running\n"
            "9 ok.service start running\n"
        )
        message = self.settle_message(
            Scripted({"is-system-running": (1, "starting"), "list-jobs": (0, listing)})
        )
        self.assertIn("pending: ok.service)", message.replace("; failed", ")"))
        self.assertNotIn("Bearer", message)
        self.assertNotIn("not a unit", message)

    def test_a_listing_that_cannot_be_read_and_an_empty_one_say_so(self) -> None:
        message = self.settle_message(Scripted({"is-system-running": (1, "stopping")}))
        self.assertIn("pending: unreadable; failed: unreadable", message)
        message = self.settle_message(
            Scripted(
                {
                    "is-system-running": (1, "degraded"),
                    "list-jobs": (0, "9 odd start waiting\n"),
                    "--failed": (0, ""),
                }
            )
        )
        self.assertIn("pending: none; failed: none", message)

    def test_a_state_that_is_not_a_state_word_is_not_printed(self) -> None:
        message = self.settle_message(Scripted({"is-system-running": (1, "garbage: with text 1")}))
        self.assertIn("state: unreadable", message)
        self.assertNotIn("garbage", message)


class WiringTest(unittest.TestCase):
    """round_trip hands the scenario's key to the engine and refuses a kernel-setting role."""

    def run_round_trip(self, scenario: rt.Scenario, role_text: str) -> list[rt.Engine]:
        engines: list[rt.Engine] = []
        root = Path(tempfile.mkdtemp())

        class Capturing(rt.Runner):
            def run(self) -> rt.Result:
                engines.append(self.engine)
                return rt.Result("demo", "a" * 8, "b" * 8)

        def fake_tree(repo: Path, commit: str, where: Path, env: object) -> rt.Tree:
            tree = rt.Tree(commit, root / commit)
            playbooks = tree.ansible / "playbooks"
            playbooks.mkdir(parents=True, exist_ok=True)
            (playbooks / "demo.yml").write_text(PLAYBOOK, encoding="utf-8")
            tasks = tree.ansible / "roles" / "beta" / "tasks"
            tasks.mkdir(parents=True, exist_ok=True)
            (tasks / "main.yml").write_text(role_text, encoding="utf-8")
            return tree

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
        return engines

    def scenario(self, nested: str, skip: dict[str, str] | None = None) -> rt.Scenario:
        return rt.Scenario(
            "demo",
            skip or {},
            {"NET_ADMIN": "rules"},
            None,
            {},
            (),
            docker_expected="a daemon",
            nested_docker=nested,
        )

    def test_the_scenario_key_decides_whether_the_engine_is_nested(self) -> None:
        # Sabotage target: drop `nested_docker=` from the Engine call in round_trip.
        (nested,) = self.run_round_trip(self.scenario("its own"), "- ansible.builtin.ping:\n")
        (plain,) = self.run_round_trip(self.scenario(""), "- ansible.builtin.ping:\n")
        self.assertTrue(nested.nested_docker)
        self.assertFalse(plain.nested_docker)

    def test_the_scenarios_address_reaches_the_engine(self) -> None:
        # Sabotage target: drop `address=` from the Engine call in round_trip.
        scenario = self.scenario("its own")
        scenario = dataclasses.replace(scenario, address="10.20.1.100")
        (engine,) = self.run_round_trip(scenario, "- ansible.builtin.ping:\n")
        self.assertEqual(engine.address, "10.20.1.100")

    def test_a_nested_run_refuses_a_role_that_writes_a_kernel_setting(self) -> None:
        with self.assertRaisesRegex(rt.RoundTripError, "role beta"):
            self.run_round_trip(self.scenario("its own"), "- ansible.posix.sysctl:\n")

    def test_a_skipped_role_is_not_read_and_a_plain_run_does_not_read_at_all(self) -> None:
        text = "- ansible.posix.sysctl:\n"
        self.run_round_trip(self.scenario("its own", {"beta": "skipped"}), text)
        self.run_round_trip(self.scenario(""), text)


class PrepareTest(unittest.TestCase):
    """What a nested daemon makes lives in volumes a snapshot does not carry."""

    def run_pair(self, nested: str) -> tuple[FakeEngine, FakeRunner]:
        base = complete_state(
            {probe.LAYER_KEY: probe.LAYER_PRESENT, "network:bridge": "bridge local"}
        )
        engine = FakeEngine([base, base, base, base])
        scenario = rt.Scenario(
            "demo",
            {},
            {},
            Path("demo.prepare.yml"),
            {},
            (),
            docker_expected="a",
            nested_docker=nested,
        )
        runner = make_runner(engine, scenario=scenario)
        runner.run()
        return engine, runner

    def test_a_plain_scenario_prepares_once_and_starts_both_sides_from_the_snapshot(self) -> None:
        engine, runner = self.run_pair("")
        self.assertEqual(runner.steps.count("prepare"), 1)
        self.assertEqual(len(engine.committed), 1)
        self.assertEqual([image for _, image in engine.started[1:]], [engine.committed[0]] * 2)

    def test_a_nested_scenario_prepares_each_container_and_takes_no_snapshot(self) -> None:
        # Sabotage target: drop the `nested` branch from Runner.container and Runner.prepared
        # and this goes red: the volume the stand-in play makes would be gone from both sides.
        engine, runner = self.run_pair("its own")
        self.assertEqual(engine.committed, [])
        self.assertEqual([image for _, image in engine.started], [None, None])
        self.assertEqual(runner.steps[0], "prepare")
        self.assertEqual(runner.steps.count("prepare"), 2)
        self.assertEqual(runner.steps.index("control older") - 1, runner.steps.index("prepare", 1))


if __name__ == "__main__":
    unittest.main()
