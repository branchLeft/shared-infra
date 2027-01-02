# ruff: noqa: TRY003, DOC501
"""Tests for the second round of the Docker layer: what an object is configured to do (one
`config` hash, never printed), a stand-in client that cannot hide a daemon, every file of a volume
read, the rule for a generated container name, and the fields every daemon prints.

Each mechanism has a sabotage test: the same check runs against the real code (green) and against
a stand-in with the mechanism removed, which must be red, and the red names what read as clean.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import unittest
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from unittest import mock

import host_roundtrip as rt
import host_roundtrip_probe as probe
from test_host_roundtrip import FakeEngine, make_runner
from test_host_roundtrip_docker import (
    Daemon,
    FailOpenError,
    Record,
    base_daemon,
    container,
    differences,
    layer,
    names,
    network,
)

CHANGED_ENV = "TOKEN=hunter2-not-a-real-secret"
# The only scenario that may say its Docker client is a stand-in.
SCENARIO_HOSTS_WITH_STAND_IN = ("micros1",)


def fields_of(returned: Daemon, control: Daemon) -> list[tuple[str, list[str]]]:
    """For each object that differs, its name and the fields that differ."""
    return [
        (d.name, rt.differing_fields(d.returned or "", d.control or ""))
        for d in differences(returned, control)
    ]


def only_config(returned: Daemon, control: Daemon, name: str, what: str) -> None:
    """Fail, naming the mechanism, unless exactly `name` differs and only in its `config`."""
    found = fields_of(returned, control)
    if found != [(name, ["config"])]:
        raise FailOpenError(f"fail-open: {what} read as {found}")


CONTAINER_VARIANTS: tuple[tuple[str, Callable[[], Record]], ...] = (
    ("command", lambda: container("web", command=("serve", "--other"))),
    ("entrypoint", lambda: container("web", entrypoint=("/entry",))),
    ("environment", lambda: container("web", env=("A=1", CHANGED_ENV))),
    (
        "mount",
        lambda: container(
            "web", mounts=[{"Type": "bind", "Source": "/srv/x", "Destination": "/d", "RW": True}]
        ),
    ),
    (
        "published port",
        lambda: container("web", ports={"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]}),
    ),
    ("capability", lambda: container("web", cap_add=("NET_ADMIN",))),
    ("privilege", lambda: container("web", privileged=True)),
    ("network mode", lambda: container("web", network_mode="host")),
)
NETWORK_VARIANTS: tuple[tuple[str, Callable[[], Record]], ...] = (
    ("subnet", lambda: network("shop_net", subnet="10.9.0.0/24")),
    ("option", lambda: network("shop_net", options={"com.docker.network.mtu": "1200"})),
    ("attachment", lambda: network("shop_net", attached=("web",))),
)


class ConfigTest(unittest.TestCase):
    def containers(self, record: Record) -> Daemon:
        return Daemon(containers=[record])

    def check_containers(self) -> None:
        for what, variant in CONTAINER_VARIANTS:
            only_config(
                self.containers(variant()),
                self.containers(container("web")),
                "container:web",
                f"a container with another {what}",
            )

    def check_networks(self) -> None:
        for what, variant in NETWORK_VARIANTS:
            only_config(
                Daemon(networks=[*_defaults(), variant()]),
                Daemon(networks=[*_defaults(), network("shop_net")]),
                "network:shop_net",
                f"a network with another {what}",
            )

    def check_volumes(self) -> None:
        returned, control = Daemon(), Daemon()
        returned.volume("v", {"f": "1"}, options={"type": "nfs"})
        control.volume("v", {"f": "1"})
        only_config(returned, control, "volume:v", "a volume with other driver options")

    def test_a_container_with_another_setting_differs_in_config_alone(self) -> None:
        self.check_containers()

    def test_a_network_with_another_setting_differs_in_config_alone(self) -> None:
        self.check_networks()

    def test_a_volume_with_other_options_differs_in_config_alone(self) -> None:
        self.check_volumes()

    def test_a_value_is_never_in_the_state_or_the_result(self) -> None:
        state = layer(
            self.containers(container("web", env=("A=1", CHANGED_ENV), command=("--other",)))
        )
        text = " ".join([*state, *state.values()])
        for value in ("hunter2", "--other", "A=1"):
            self.assertNotIn(value, text)
        found = differences(
            self.containers(container("web", env=("A=1", CHANGED_ENV))),
            self.containers(container("web")),
        )
        self.assertNotIn("hunter2", " ".join(d.line() for d in found))
        self.assertIn("fields that differ: config", found[0].line())

    def test_the_order_in_which_docker_lists_things_does_not_count(self) -> None:
        mount = {"Type": "bind", "Source": "/srv/x", "Destination": "/d", "RW": True}
        other = {"Type": "bind", "Source": "/srv/y", "Destination": "/e", "RW": False}
        ports = {
            "80/tcp": [{"HostIp": "::1", "HostPort": "1"}, {"HostIp": "127.0.0.1", "HostPort": "1"}]
        }
        flipped = {
            "80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "1"}, {"HostIp": "::1", "HostPort": "1"}]
        }
        one = container(
            "web", env=("A=1", "B=2"), mounts=[mount, other], cap_add=("A", "B"), ports=ports
        )
        two = container(
            "web", env=("B=2", "A=1"), mounts=[other, mount], cap_add=("B", "A"), ports=flipped
        )
        self.assertEqual(names(self.containers(one), self.containers(two)), [])
        attached = Daemon(networks=[*_defaults(), network("n", attached=("a", "b"))])
        reversed_ = Daemon(networks=[*_defaults(), network("n", attached=("b", "a"))])
        self.assertEqual(names(attached, reversed_), [])

    def test_a_volume_docker_named_itself_is_the_same_whatever_its_name(self) -> None:
        def anonymous(name: str) -> Record:
            return {"Type": "volume", "Name": name, "Destination": "/d", "RW": True}

        one = container("web", mounts=[anonymous("a" * 64)])
        two = container("web", mounts=[anonymous("b" * 64)])
        self.assertEqual(names(self.containers(one), self.containers(two)), [])
        named = container("web", mounts=[anonymous("data")])
        self.assertEqual(names(self.containers(named), self.containers(two)), ["container:web"])

    def red(self, check: Callable[[], None], mechanism: str, regex: str) -> None:
        with (
            mock.patch.object(probe, mechanism, lambda record, *rest: "same"),
            self.assertRaisesRegex(FailOpenError, regex),
        ):
            check()

    def test_sabotage_a_container_with_no_config_hash_is_red(self) -> None:
        self.red(self.check_containers, "container_config", "a container with another command")

    def test_sabotage_a_network_with_no_config_hash_is_red(self) -> None:
        self.red(self.check_networks, "network_config", "a network with another subnet")

    def test_sabotage_a_volume_with_no_config_hash_is_red(self) -> None:
        self.red(self.check_volumes, "volume_config", "a volume with other driver options")


def _defaults() -> list[Record]:
    """The three networks every daemon has."""
    return [network("bridge"), network("host", driver="host"), network("none", driver="null")]


def stand_in_layer(sign: str) -> dict[str, str]:
    """Read the layer under a stand-in scenario, in a container showing one sign of a daemon."""
    root = Path(tempfile.mkdtemp())
    proc = root / "proc"
    proc.mkdir()
    sockets: tuple[str, ...] = ()
    data = root / "var-lib-docker"
    if sign == "socket":
        (root / "docker.sock").write_text("", encoding="utf-8")
        sockets = (str(root / "docker.sock"),)
    if sign in ("process", "shim", "unrelated process"):
        (proc / "41").mkdir()
        comm = {
            "process": "dockerd",
            "shim": "containerd-shim-runc-v2",
            "unrelated process": "bash",
        }
        (proc / "41" / "comm").write_text(comm[sign] + "\n", encoding="utf-8")
    if sign == "data":
        (data / "image").mkdir(parents=True)
    if sign == "empty data":
        data.mkdir()

    def hangs(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(argv, 1)

    with (
        mock.patch.object(
            subprocess, "run", hangs if sign == "hang" else Daemon(answers=False).run
        ),
        mock.patch.multiple(
            probe, DOCKER_SOCKETS=sockets, PROC_DIR=str(proc), DOCKER_DATA_DIR=str(data)
        ),
    ):
        return probe.docker_layer(probe.MODE_STAND_IN)


REFUSED_SIGNS = ("socket", "process", "shim", "data", "hang")
QUIET_SIGNS = ("none", "empty data", "unrelated process")


def check_stand_in_refuses_every_sign() -> None:
    """Fail unless a stand-in beside any sign of a daemon is refused, whatever its client does."""
    for sign in REFUSED_SIGNS:
        try:
            state = stand_in_layer(sign)
        except probe.CaptureError:
            continue
        raise FailOpenError(f"fail-open: a stand-in client beside a {sign} read as {state}")


class StandInTest(unittest.TestCase):
    def test_a_stand_in_beside_a_sign_of_a_daemon_is_refused_though_its_client_fails(self) -> None:
        check_stand_in_refuses_every_sign()
        with self.assertRaisesRegex(probe.CaptureError, r"docker\.sock exists|exists"):
            stand_in_layer("socket")
        with self.assertRaisesRegex(probe.CaptureError, "dockerd or containerd process"):
            stand_in_layer("process")
        with self.assertRaisesRegex(probe.CaptureError, "is not empty"):
            stand_in_layer("data")
        with self.assertRaisesRegex(probe.CaptureError, "docker info hangs"):
            stand_in_layer("hang")

    def test_a_stand_in_in_a_quiet_container_reads_absent(self) -> None:
        for sign in QUIET_SIGNS:
            self.assertEqual(stand_in_layer(sign), {probe.LAYER_KEY: probe.LAYER_ABSENT}, sign)

    def test_sabotage_a_stand_in_that_only_asks_the_client_is_red(self) -> None:

        def asks_only() -> None:
            try:
                answer = probe.run(["docker", "info", "--format", "{{.ServerVersion}}"])
            except probe.CaptureError:
                return
            if answer.strip():
                raise probe.CaptureError("one answers")

        with (
            mock.patch.object(probe, "refuse_a_daemon_that_answers", asks_only),
            self.assertRaisesRegex(FailOpenError, "a stand-in client beside a socket read as"),
        ):
            check_stand_in_refuses_every_sign()

    def test_sabotage_a_stand_in_that_reads_no_sign_is_red(self) -> None:
        with (
            mock.patch.object(probe, "daemon_signs", lambda: []),
            self.assertRaisesRegex(FailOpenError, "a stand-in client beside a socket read as"),
        ):
            check_stand_in_refuses_every_sign()

    def test_sabotage_a_stand_in_that_forgives_a_hang_is_red(self) -> None:
        real_run = probe.run

        def forgiving(argv: list[str]) -> str:
            try:
                return real_run(argv)
            except probe.CommandTimeoutError:
                return ""

        with (
            mock.patch.object(probe, "run", forgiving),
            mock.patch.object(probe, "daemon_signs", lambda: []),
            self.assertRaisesRegex(FailOpenError, "a stand-in client beside a socket read as"),
        ):
            check_stand_in_refuses_every_sign()

    def test_a_command_that_times_out_is_a_timeout_error_and_still_a_capture_error(self) -> None:
        with (
            mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired(["x"], 1)),
            self.assertRaises(probe.CommandTimeoutError) as caught,
        ):
            probe.run(["x"])
        self.assertIsInstance(caught.exception, probe.CaptureError)


def check_stand_in_hosts(directory: Path) -> None:
    """Fail unless only the listed hosts' scenarios carry `docker_stand_in`."""
    for path in sorted(directory.glob("*.yml")):
        if path.name.endswith(".prepare.yml"):
            continue
        scenario = rt.load_scenario(path.stem, directory)
        if scenario.docker_stand_in and path.stem not in SCENARIO_HOSTS_WITH_STAND_IN:
            raise FailOpenError(f"fail-open: {path.stem} carries docker_stand_in")


class ConfinementTest(unittest.TestCase):
    def test_only_the_listed_scenarios_carry_a_docker_stand_in(self) -> None:
        check_stand_in_hosts(rt.SCENARIO_DIR)
        self.assertEqual(SCENARIO_HOSTS_WITH_STAND_IN, ("micros1",))
        self.assertTrue(rt.load_scenario("micros1").docker_stand_in)

    def test_a_new_scenario_that_takes_the_key_is_red(self) -> None:
        directory = Path(tempfile.mkdtemp())
        for source in rt.SCENARIO_DIR.glob("*.yml"):
            (directory / source.name).write_text(
                source.read_text(encoding="utf-8"), encoding="utf-8"
            )
        check_stand_in_hosts(directory)
        (directory / "app1.yml").write_text(
            "host: app1\nskip_roles: {}\ncapabilities: {}\ndocker_stand_in: to read absent\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(FailOpenError, "app1 carries docker_stand_in"):
            check_stand_in_hosts(directory)


def large_file_daemons(first: str, second: str) -> tuple[Daemon, Daemon]:
    """Two daemons whose volume holds a file of 70,000 bytes of one letter each."""
    pair = []
    for letter in (first, second):
        daemon = Daemon()
        daemon.volume("v", {"small": "s", "big": letter * 70_000})
        pair.append(daemon)
    return pair[0], pair[1]


def check_large_file_change() -> None:
    returned, control = large_file_daemons("z", "q")
    if names(returned, control) != ["volume:v"]:
        raise FailOpenError("fail-open: a changed file of 70,000 bytes read as clean")


class VolumeBytesTest(unittest.TestCase):
    def test_a_large_file_that_changes_is_named(self) -> None:
        check_large_file_change()

    def test_the_cap_is_256_mib_and_a_volume_over_it_is_not_proven(self) -> None:
        self.assertEqual(probe.VOLUME_MAX_BYTES, 256 * 1024 * 1024)
        daemon, _ = large_file_daemons("z", "z")
        with (
            mock.patch.object(probe, "VOLUME_MAX_BYTES", 1000),
            self.assertRaisesRegex(probe.CaptureError, "more than 0 MiB"),
        ):
            layer(daemon)

    def test_sabotage_a_volume_that_names_a_large_file_by_size_is_red(self) -> None:
        real = probe.volume_line

        def sized(path: str, policy: probe.Policy | None = None) -> tuple[str, int] | None:
            info = os.lstat(path)
            if stat.S_ISREG(info.st_mode) and info.st_size > 64 * 1024:
                return f"file {info.st_size}", info.st_size
            return real(path, policy)

        with (
            mock.patch.object(probe, "volume_line", sized),
            self.assertRaisesRegex(FailOpenError, "a changed file of 70,000 bytes read as clean"),
        ):
            check_large_file_change()


def write(root: Path, relative: str, text: str) -> None:
    (root / relative).parent.mkdir(parents=True, exist_ok=True)
    (root / relative).write_text(text, encoding="utf-8")


class ContainerNamesTest(unittest.TestCase):
    def read(self, files: Mapping[str, str]) -> rt.ContainerNames:
        root = Path(tempfile.mkdtemp())
        for relative, text in files.items():
            write(root, relative, text)
        return rt.container_names([root])

    def test_a_literal_name_in_a_unit_or_a_compose_file_is_a_name_a_role_gives(self) -> None:
        found = self.read(
            {
                "files/a.service": "ExecStart=/usr/bin/docker run --rm --name edge_proxy img\n",
                "files/compose.yaml": "services:\n  web:\n    container_name: edge_stack\n",
                "files/b.service": "ExecStart=docker run --name=content-safety img\n",
            }
        )
        self.assertEqual(found.named, {"edge_proxy", "edge_stack", "content-safety"})
        self.assertTrue(found.group_generated)

    def test_any_other_way_to_name_a_container_turns_the_grouping_off(self) -> None:
        for what, text in (
            ("a template", "docker run --name {{ item }} img"),
            ("a variable", "docker run --name ${NAME} img"),
            ("an argument list", 'args = ["docker", "run", "--name", name]'),
            ("the module", "- community.docker.docker_container:\n    name: x\n"),
            ("a templated compose name", "container_name: {{ name }}\n"),
        ):
            self.assertFalse(self.read({"files/x": text}).group_generated, what)

    def test_documentation_tests_and_molecule_are_not_read(self) -> None:
        found = self.read(
            {
                "README.md": "docker run --name {{ x }}",
                "tests/t.py": "docker run --name {{ x }}",
                "molecule/default/prepare.yml": "docker run --name {{ x }}",
                "files/a.service": "docker run --name kept img",
            }
        )
        self.assertEqual(found.named, {"kept"})
        self.assertTrue(found.group_generated)

    def test_a_file_too_large_to_read_is_a_way_of_naming_that_is_not_read(self) -> None:
        with mock.patch.object(rt, "NAME_SCAN_LARGEST", 5):
            self.assertFalse(self.read({"files/x": "x" * 50}).group_generated)

    def test_the_runner_reads_the_applied_roles_of_both_commits_and_not_a_skipped_one(
        self,
    ) -> None:
        scenario = rt.Scenario("demo", {"beta": "needs a kernel"}, {}, None, {}, ())
        runner = make_runner(FakeEngine([]), scenario=scenario)
        write(
            runner.older.path, "ansible/roles/alpha/files/a.service", "docker run --name old_one i"
        )
        write(
            runner.newer.path, "ansible/roles/gamma/files/g.service", "docker run --name new_one i"
        )
        write(
            runner.newer.path, "ansible/roles/beta/files/b.service", "docker run --name skipped i"
        )
        found = runner.read_container_names()
        self.assertEqual(found.named, {"old_one", "new_one"})
        policy = rt.probe_policy(scenario, found)
        self.assertEqual(policy["docker_named"], ["new_one", "old_one"])
        self.assertEqual(policy["docker_group_generated"], True)


def check_a_named_container_is_compared_by_name() -> None:
    """A container a role names `edge_proxy`, swapped for one named `edge_stack`, must differ."""
    root = Path(tempfile.mkdtemp())
    write(root, "files/a.service", "ExecStart=docker run --name edge_proxy img\n")
    found = rt.container_names([root])
    returned = Daemon(containers=[container("edge_stack")])
    control = Daemon(containers=[container("edge_proxy")])
    state = (
        layer(returned, named=found.named, group_generated=found.group_generated),
        layer(control, named=found.named, group_generated=found.group_generated),
    )
    if not rt.compare(state[0], state[1], []):
        raise FailOpenError("fail-open: a container a role names read as a generated name")


class GeneratedNameTest(unittest.TestCase):
    def test_a_name_a_role_gives_is_compared_by_name_whatever_its_shape(self) -> None:
        check_a_named_container_is_compared_by_name()

    def test_without_the_roles_the_same_two_names_read_as_one_group(self) -> None:
        returned = Daemon(containers=[container("edge_stack")])
        control = Daemon(containers=[container("edge_proxy")])
        self.assertEqual(names(returned, control), [])

    def test_a_restart_policy_or_a_setting_of_a_named_container_is_compared(self) -> None:
        returned = Daemon(containers=[container("edge_proxy", restart="always")])
        control = Daemon(containers=[container("edge_proxy")])
        named = ["edge_proxy"]
        self.assertEqual(
            fields_of_with(returned, control, named), [("container:edge_proxy", ["restart"])]
        )
        privileged = Daemon(containers=[container("edge_proxy", privileged=True)])
        self.assertEqual(
            fields_of_with(privileged, control, named), [("container:edge_proxy", ["config"])]
        )

    def test_with_the_grouping_off_no_name_is_taken_as_generated(self) -> None:
        returned = Daemon(containers=[container("quirky_turing")])
        control = Daemon(containers=[container("sleepy_hopper")])
        self.assertEqual(
            sorted(
                d.name
                for d in rt.compare(
                    layer(returned, group_generated=False),
                    layer(control, group_generated=False),
                    [],
                )
            ),
            ["container:quirky_turing", "container:sleepy_hopper"],
        )

    def test_a_compose_container_is_never_grouped(self) -> None:
        returned = Daemon(containers=[container("quirky_turing", project="p", service="s")])
        self.assertIn("container:quirky_turing", layer(returned))

    def test_sabotage_a_run_that_does_not_read_the_roles_is_red(self) -> None:
        with (
            mock.patch.object(
                rt, "container_names", lambda directories, files=(): rt.ContainerNames()
            ),
            self.assertRaisesRegex(FailOpenError, "a container a role names read as a generated"),
        ):
            check_a_named_container_is_compared_by_name()


def fields_of_with(
    returned: Daemon, control: Daemon, named: Sequence[str] = ()
) -> list[tuple[str, list[str]]]:
    found = rt.compare(layer(returned, named=named), layer(control, named=named), [])
    return [(d.name, rt.differing_fields(d.returned or "", d.control or "")) for d in found]


def without(record: Record, path: Sequence[str]) -> Record:
    """A copy of a record with one key removed."""
    copy: Record = json.loads(json.dumps(record))
    node: Record = copy
    for key in path[:-1]:
        child = node[key]
        if not isinstance(child, dict):
            raise TypeError(key)
        node = child
    del node[path[-1]]
    return copy


CONTAINER_FIELDS = (
    ("Image",),
    ("Config", "Image"),
    ("State", "Status"),
    ("HostConfig", "RestartPolicy", "Name"),
)
NETWORK_FIELDS = (("Driver",), ("Scope",), ("Internal",))
VOLUME_FIELDS = (("Driver",),)


def check_missing_fields_are_refused() -> None:
    """Fail unless a record with a field every daemon prints missing is refused."""
    cases: list[tuple[str, Daemon]] = []
    for path in CONTAINER_FIELDS:
        cases.append((".".join(path), Daemon(containers=[without(container("web"), path)])))
    for path in NETWORK_FIELDS:
        cases.append((".".join(path), Daemon(networks=[*_defaults(), without(network("n"), path)])))
    for path in VOLUME_FIELDS:
        daemon = Daemon()
        daemon.volume("v", {"f": "1"})
        daemon.volumes[0] = without(daemon.volumes[0], path)
        cases.append((".".join(path), daemon))
    for what, daemon in cases:
        try:
            state = layer(daemon)
        except probe.CaptureError:
            continue
        raise FailOpenError(f"fail-open: a record with no {what} read as {sorted(state)[:4]}")


class RequiredFieldsTest(unittest.TestCase):
    def test_a_record_without_a_field_every_daemon_prints_is_refused(self) -> None:
        check_missing_fields_are_refused()

    def test_a_field_that_may_be_absent_is_not_refused(self) -> None:
        state = layer(Daemon(containers=[container("web")]))
        self.assertIn("health=none", state["container:web"])

    def test_the_base_daemon_still_reads(self) -> None:
        self.assertEqual(layer(base_daemon())[probe.LAYER_KEY], probe.LAYER_PRESENT)

    def test_sabotage_a_reader_that_defaults_a_missing_field_is_red(self) -> None:
        def lenient(node: object, what: str, *path: str) -> str:
            found = probe.dig(node, *path)
            return found if isinstance(found, str) and found else "none"

        def lenient_flag(node: object, what: str, *path: str) -> str:
            return probe.token(probe.dig(node, *path))

        with (
            mock.patch.object(probe, "must", lenient),
            mock.patch.object(probe, "must_flag", lenient_flag),
            self.assertRaisesRegex(FailOpenError, "a record with no Image read as"),
        ):
            check_missing_fields_are_refused()


if __name__ == "__main__":
    unittest.main()
