# ruff: noqa: S101, D102, ANN401
"""Tests for the second part of the whole-host round trip: a nested Docker daemon, the host's own
address, the pre-roll, the stand-in play after it, and the shipped scenarios of every covered host.
No test starts a container."""

from __future__ import annotations

import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

import host_roundtrip as rt
from test_host_roundtrip import PLAYBOOK, tree_with_playbook

IMAGE = "image@sha256:" + "0" * 64


class RecordingEngine(rt.Engine):
    """An engine that records the docker commands it is asked to run and answers from a script."""

    def __init__(self, nested: bool, answers: dict[str, str] | None = None) -> None:
        super().__init__({}, IMAGE, "fake", ["NET_ADMIN"], nested_docker=nested)
        self.commands: list[tuple[str, ...]] = []
        self.answers = answers or {}

    def docker(self, *argv: str, limit: int = 120) -> tuple[int, str]:
        self.commands.append(argv)
        if argv[0] == "exec" and argv[2:4] == ("systemctl", "is-system-running"):
            return 0, "running"
        if argv[0] == "exec" and argv[2] == "docker":
            return 0, self.answers.get(argv[3], "")
        return 0, ""


def run_command(engine: RecordingEngine) -> tuple[str, ...]:
    engine.start("c")
    return next(c for c in engine.commands if c[0] == "run")


class NestedDockerStartTest(unittest.TestCase):
    def test_a_host_without_nested_docker_gets_no_extra_privilege(self) -> None:
        command = run_command(RecordingEngine(nested=False))
        self.assertNotIn("--cap-add=SYS_ADMIN", command)
        self.assertNotIn("/var/lib/docker", command)
        self.assertIn("--cap-add=NET_ADMIN", command)

    def test_a_nested_daemon_gets_capabilities_a_volume_and_masked_binfmt_never_privilege(
        self,
    ) -> None:
        # Sabotage target: add "--privileged" to NESTED_DOCKER_FLAGS and this goes red, naming it.
        command = run_command(RecordingEngine(nested=True))
        self.assertNotIn("--privileged", command)
        self.assertIn("--cap-add=SYS_ADMIN", command)
        self.assertIn("/var/lib/docker", command)
        self.assertIn("/var/lib/containerd", command)
        for unit in rt.BINFMT_UNITS:
            self.assertIn(f"/dev/null:/etc/systemd/system/{unit}", command)

    def test_the_container_sits_on_the_hosts_own_address(self) -> None:
        engine = RecordingEngine(nested=False)
        engine.address = "10.20.1.100"
        command = run_command(engine)
        self.assertEqual(command[command.index("--ip") + 1], "10.20.1.100")

    def test_the_default_address_is_not_the_estates_gateway(self) -> None:
        self.assertNotEqual(rt.CONTAINER_ADDRESS, "10.20.1.10")
        self.assertRegex(rt.CONTAINER_ADDRESS, rt.ADDRESS)


class DockerStateTest(unittest.TestCase):
    def test_containers_images_volumes_and_networks_are_named_without_ids_or_times(self) -> None:
        engine = RecordingEngine(
            nested=True,
            answers={
                "ps": "web-1 repo/web@sha256:aa running\njob-1 repo/job:1 exited\n",
                "images": "repo/web:<none> sha256:11\n",
                "volume": "web_data local\n",
                "network": "bridge bridge local\nweb_default bridge local\n",
            },
        )
        state = rt.docker_state(engine, "c")
        self.assertEqual(state["docker-container:web-1"], "repo/web@sha256:aa running")
        self.assertEqual(state["docker-container:job-1"], "repo/job:1 exited")
        self.assertEqual(state["docker-image:repo/web:<none>"], "sha256:11")
        self.assertEqual(state["docker-volume:web_data"], "local")
        self.assertIn("docker-network:web_default", state)

    def test_a_daemon_that_does_not_answer_is_refused_not_read_as_empty(self) -> None:
        class Silent(RecordingEngine):
            def docker(self, *argv: str, limit: int = 120) -> tuple[int, str]:
                return 1, ""

        with self.assertRaisesRegex(rt.RoundTripError, "did not answer"):
            rt.docker_state(Silent(nested=True), "c")

    def test_a_returned_container_a_control_does_not_have_is_a_leftover(self) -> None:
        returned = {"docker-container:extra-1": "repo/x running", "docker-volume:v": "local"}
        control = {"docker-volume:v": "local"}
        found = rt.compare(returned, control, ())
        self.assertEqual([d.name for d in found], ["docker-container:extra-1"])


class ScenarioFieldsTest(unittest.TestCase):
    def load(self, body: str) -> rt.Scenario:
        directory = Path(tempfile.mkdtemp())
        (directory / "demo.yml").write_text(f"host: demo\n{body}", encoding="utf-8")
        return rt.load_scenario("demo", directory)

    def test_nested_docker_and_preroll_carry_their_reasons(self) -> None:
        scenario = self.load("nested_docker: the roles need a daemon\npreroll:\n  beta: needs it\n")
        self.assertEqual(scenario.nested_docker, "the roles need a daemon")
        self.assertEqual(dict(scenario.preroll), {"beta": "needs it"})

    def test_a_nested_docker_with_no_reason_is_refused(self) -> None:
        with self.assertRaisesRegex(rt.RoundTripError, "no reason"):
            self.load("nested_docker: ''\n")

    def test_a_preroll_with_no_reason_is_refused(self) -> None:
        with self.assertRaises(rt.RoundTripError):
            self.load("preroll:\n  beta: ''\n")

    def test_an_address_outside_the_estate_or_on_the_network_gateway_is_refused(self) -> None:
        for bad in ("10.20.2.5", "10.20.1.1", "10.20.1.0", "10.20.1.255", "not-an-address"):
            with self.assertRaises(rt.RoundTripError, msg=bad):
                self.load(f"address: {bad}\n")
        self.assertEqual(self.load("address: 10.20.1.100\n").address, "10.20.1.100")

    def test_the_stand_in_play_after_the_pre_roll_is_found_by_name(self) -> None:
        directory = Path(tempfile.mkdtemp())
        (directory / "demo.yml").write_text("host: demo\n", encoding="utf-8")
        (directory / "demo.after.prepare.yml").write_text("---\n", encoding="utf-8")
        scenario = rt.load_scenario("demo", directory)
        self.assertEqual(scenario.prepare_after, directory / "demo.after.prepare.yml")


class PrerollRunner(rt.Runner):
    """A runner that records the playbooks it is asked to run instead of running them."""

    def play(self, step: str, tree: rt.Tree, playbook: Path) -> rt.Apply:
        self.played = getattr(self, "played", [])
        self.played.append(
            (step, playbook.name, rt.host_roles(playbook) if "preroll" in step else [])
        )
        return rt.Apply(step, 0.0, 0, ok=1)


class PrerollTest(unittest.TestCase):
    def test_only_the_listed_roles_are_applied_first_and_from_the_older_commit(self) -> None:
        work = Path(tempfile.mkdtemp())
        trees = []
        for name in ("older", "newer"):
            root = work / name
            tree_with_playbook(root)
            trees.append(rt.Tree(name * 4, root))
        scenario = rt.Scenario(
            "demo", {}, {}, None, {}, (), preroll={"gamma": "needed first"}, prepare_after=None
        )
        runner = PrerollRunner(
            RecordingEngine(nested=False), scenario, trees[0], trees[1], work, {}
        )
        runner.prepare()
        self.assertEqual(runner.played, [("preroll", "demo.preroll.yml", ["gamma"])])
        self.assertEqual(runner.result.prerolled, ["gamma"])

    def test_the_text_of_the_playbook_used_is_the_fixture_one(self) -> None:
        self.assertIn("../roles/gamma", PLAYBOOK)


class ShippedScenariosTest(unittest.TestCase):
    def hosts(self) -> Sequence[str]:
        return sorted(
            p.stem
            for p in rt.SCENARIO_DIR.glob("*.yml")
            if not p.name.endswith(".prepare.yml")
            and not p.name.startswith(("base.", "docker_standin."))
        )

    def test_every_covered_host_has_a_scenario_that_loads_and_an_address_of_its_own(self) -> None:
        addresses = []
        for host in self.hosts():
            scenario = rt.load_scenario(host)
            addresses.append(scenario.address)
        self.assertEqual(len(addresses), len(set(addresses)))
        self.assertNotIn("10.20.1.10", addresses)

    def test_preroll_roles_are_on_the_hosts_playbook_and_are_not_also_skipped(self) -> None:
        for host in self.hosts():
            scenario = rt.load_scenario(host)
            roles = rt.host_roles(rt.ANSIBLE_DIR / "playbooks" / f"{host}.yml")
            self.assertEqual(set(scenario.preroll) - set(roles), set(), host)
            self.assertEqual(set(scenario.preroll) & set(scenario.skip_roles), set(), host)

    def test_a_nested_host_never_stands_in_for_docker_and_any_other_does(self) -> None:
        for host in self.hosts():
            scenario = rt.load_scenario(host)
            if scenario.prepare is None:
                continue
            text = scenario.prepare.read_text(encoding="utf-8")
            self.assertEqual("docker_standin.prepare.yml" in text, not scenario.nested_docker, host)

    def test_every_imported_play_exists(self) -> None:
        for path in rt.SCENARIO_DIR.glob("*.prepare*.yml"):
            for line in path.read_text(encoding="utf-8").splitlines():
                if "import_playbook:" in line:
                    target = line.split("import_playbook:")[1].strip()
                    self.assertTrue((rt.SCENARIO_DIR / target).is_file(), f"{path.name}: {target}")


if __name__ == "__main__":
    unittest.main()


class GlobalSettingsTest(unittest.TestCase):
    def tree_with_role(self, text: str) -> rt.Tree:
        root = Path(tempfile.mkdtemp())
        role = root / "ansible" / "roles" / "alpha" / "tasks"
        role.mkdir(parents=True)
        (role / "main.yml").write_text(text, encoding="utf-8")
        return rt.Tree("abcdef1", root)

    def test_a_role_that_writes_a_kernel_setting_is_refused_in_a_nested_run(self) -> None:
        # Sabotage target: empty GLOBAL_SETTING_WORDS and this goes red, naming the role.
        for text in (
            "- ansible.posix.sysctl:\n    name: net.ipv4.ip_forward\n",
            "- command: sh -c 'echo 1 > /proc/sys/vm/x'\n",
            "- command: mount -t binfmt_misc none /proc/sys/fs/binfmt_misc\n",
        ):
            with self.assertRaisesRegex(rt.RoundTripError, "role alpha"):
                rt.refuse_global_settings(self.tree_with_role(text), ["alpha"])

    def test_a_role_that_writes_none_is_let_through(self) -> None:
        rt.refuse_global_settings(self.tree_with_role("- ansible.builtin.ping:\n"), ["alpha"])

    def test_the_shipped_nested_scenarios_apply_no_role_that_writes_one(self) -> None:
        for path in sorted(rt.SCENARIO_DIR.glob("*.yml")):
            if path.name.endswith(".prepare.yml"):
                continue
            scenario = rt.load_scenario(path.stem)
            if not scenario.nested_docker:
                continue
            playbook = rt.ANSIBLE_DIR / "playbooks" / f"{path.stem}.yml"
            names = set(rt.host_roles(playbook)) - set(scenario.skip_roles)
            if scenario.only_roles:
                names &= set(scenario.only_roles)
            tree = rt.Tree("abcdef1", rt.REPO_ROOT)
            rt.refuse_global_settings(tree, sorted(names))
