# ruff: noqa: TRY003, DOC501
"""Tests for the Docker layer of the host round trip: what the probe captures of a daemon, how the
harness compares and prints it, and what it refuses.

A daemon is stood in by a small fake that answers the commands the probe asks, from records shaped
as `docker inspect` prints them. No test starts a container or runs Docker. Every capture (the
containers, the images, the volumes, the networks, the compose projects, a daemon that does not
answer) has a sabotage test: the same check runs against the real code (green) and against a
stand-in with the mechanism removed, which must be red, and the red names what read as clean.
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import unittest
from collections.abc import Callable, Collection, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from pathlib import Path
from unittest import mock

import host_roundtrip as rt
import host_roundtrip_probe as probe
from test_host_roundtrip import FakeEngine, complete_state, make_runner

Record = dict[str, object]

NO_DAEMON = "Cannot connect to the Docker daemon at unix:///var/run/docker.sock"


def container(
    name: str,
    image: str = "registry.example/app:1",
    state: str = "running",
    project: str | None = None,
    service: str | None = None,
    health: str | None = None,
    restart: str = "no",
    command: Sequence[str] = ("serve",),
    image_id: str = "sha256:aaaa",
    entrypoint: Sequence[str] | None = None,
    env: Sequence[str] = ("A=1", "B=2"),
    mounts: Sequence[Record] = (),
    ports: Mapping[str, object] | None = None,
    cap_add: Sequence[str] = (),
    privileged: bool = False,
    network_mode: str = "default",
) -> Record:
    """A container as `docker inspect` prints it, with the fields the probe reads."""
    labels = {"unrelated": "secret value"}
    if project is not None:
        labels["com.docker.compose.project"] = project
    if service is not None:
        labels["com.docker.compose.service"] = service
    status: Record = {"Status": state}
    if health is not None:
        status["Health"] = {"Status": health}
    return {
        "Id": f"id-{name}",
        "Name": f"/{name}",
        "Image": image_id,
        "Config": {
            "Image": image,
            "Cmd": list(command),
            "Entrypoint": list(entrypoint) if entrypoint is not None else None,
            "Env": list(env),
            "Labels": labels,
        },
        "State": status,
        "Mounts": list(mounts),
        "HostConfig": {
            "RestartPolicy": {"Name": restart},
            "PortBindings": ports or {},
            "NetworkMode": network_mode,
            "Privileged": privileged,
            "CapAdd": list(cap_add) or None,
        },
    }


def image(tag: str | None, image_id: str = "sha256:aaaa", digest: str | None = None) -> Record:
    """An image as `docker inspect` prints it."""
    return {
        "Id": image_id,
        "RepoTags": [tag] if tag else None,
        "RepoDigests": [digest] if digest else [],
    }


def network(
    name: str,
    project: str | None = None,
    driver: str = "bridge",
    subnet: str = "172.20.0.0/16",
    options: Record | None = None,
    attached: Sequence[str] = (),
) -> Record:
    """A network as `docker network inspect` prints it."""
    labels = {"com.docker.compose.project": project} if project else {}
    return {
        "Id": f"id-{name}",
        "Name": name,
        "Driver": driver,
        "Scope": "local",
        "Internal": False,
        "Labels": labels,
        "Options": options or {},
        "IPAM": {"Driver": "default", "Config": [{"Subnet": subnet}]},
        "Containers": {f"id-{c}": {"Name": c} for c in attached},
    }


def default_networks() -> list[Record]:
    """The three networks every daemon has."""
    return [network("bridge"), network("host", driver="host"), network("none", driver="null")]


@dataclass
class Daemon:
    """The state of a fake Docker daemon, and what its client says."""

    containers: list[Record] = field(default_factory=list)
    images: list[Record] = field(default_factory=list)
    volumes: list[Record] = field(default_factory=list)
    networks: list[Record] = field(default_factory=default_networks)
    answers: bool = True
    has_client: bool = True
    asked: list[list[str]] = field(default_factory=list)

    def volume(
        self,
        name: str,
        files: Mapping[str, str],
        project: str | None = None,
        options: Record | None = None,
        label_provided: bool = True,
        labels: Mapping[str, str] | None = None,
    ) -> None:
        """Add a local volume whose directory holds the files. A volume with a name of the kind
        Docker makes up carries the label a daemon puts on it, or, with `label_provided` false,
        no labels at all, as an older daemon prints. `labels` are any others a role gave it."""
        root = Path(tempfile.mkdtemp())
        for relative, text in files.items():
            (root / relative).parent.mkdir(parents=True, exist_ok=True)
            (root / relative).write_text(text, encoding="utf-8")
        made_labels: Record | None = {"com.docker.compose.project": project} if project else {}
        made: Record | None = made_labels
        if probe.ANONYMOUS_VOLUME.fullmatch(name) and project is None:
            made = {probe.ANONYMOUS_LABEL: ""} if label_provided else None
        if labels:
            made = {**(made or {}), **labels}
        self.volumes.append(
            {
                "Name": name,
                "Driver": "local",
                "Mountpoint": str(root),
                "Labels": made,
                "Options": options or {},
            }
        )

    def pick(self, records: list[Record], key: str, wanted: Sequence[str]) -> str:
        found = [record for want in wanted for record in records if record[key] == want]
        return json.dumps(found)

    def answer(self, argv: list[str]) -> tuple[int, str]:
        """What the docker client prints for one command."""
        self.asked.append(argv)
        if not self.answers:
            return 1, NO_DAEMON
        head = argv[1:]
        if head[0] == "info":
            return 0, "29.0.0\n"
        if head[:1] == ["ps"]:
            return 0, "".join(f"{c['Id']}\n" for c in self.containers)
        if head[:3] == ["inspect", "--type", "container"]:
            return 0, self.pick(self.containers, "Id", head[3:])
        if head[:3] == ["image", "ls", "-a"]:
            return 0, "".join(f"{i['Id']}\n" for i in self.images)
        if head[:3] == ["inspect", "--type", "image"]:
            return 0, self.pick(self.images, "Id", head[3:])
        if head[:2] == ["volume", "ls"]:
            return 0, "".join(f"{v['Name']}\n" for v in self.volumes)
        if head[:2] == ["volume", "inspect"]:
            return 0, self.pick(self.volumes, "Name", head[2:])
        if head[:2] == ["network", "ls"]:
            return 0, "".join(f"{n['Id']}\n" for n in self.networks)
        if head[:2] == ["network", "inspect"]:
            return 0, self.pick(self.networks, "Id", head[2:])
        return 2, f"unexpected command {argv}"

    def run(self, argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        """Stands in for subprocess.run in the probe."""
        if not self.has_client:
            raise FileNotFoundError("docker")
        code, out = self.answer(argv)
        return subprocess.CompletedProcess(argv, code, out if code == 0 else "", out)


def quiet_container() -> AbstractContextManager[object]:
    """A container with no socket, no daemon process and no data directory: where the test is."""
    root = Path(tempfile.mkdtemp())
    return mock.patch.multiple(
        probe,
        DOCKER_SOCKETS=(),
        PROC_DIR=str(root),
        DOCKER_DATA_DIR=str(root / "no-such-directory"),
    )


def layer(
    daemon: Daemon,
    mode: str = probe.MODE_AUTO,
    named: Collection[str] = (),
    group_generated: bool = True,
) -> dict[str, str]:
    """Capture the Docker layer of a fake daemon with the real probe code."""
    now = [0.0]

    def pause(seconds: float) -> None:
        now[0] += seconds

    with (
        mock.patch.object(subprocess, "run", daemon.run),
        mock.patch.object(probe, "docker_installed", lambda: daemon.has_client),
        mock.patch.object(probe, "pause", pause),
        mock.patch.object(probe, "clock", lambda: now[0]),
        quiet_container(),
    ):
        return probe.docker_layer(mode, named, group_generated)


def differences(returned: Daemon, control: Daemon) -> list[rt.Difference]:
    """What the harness would name between two daemons' layers."""
    return rt.compare(layer(returned), layer(control), [])


def names(returned: Daemon, control: Daemon) -> list[str]:
    return [d.name for d in differences(returned, control)]


def base_daemon() -> Daemon:
    """A daemon with one stack on it: a container, its image, a volume and a network."""
    daemon = Daemon(
        containers=[
            container("shop-web-1", project="shop", service="web", restart="unless-stopped")
        ],
        images=[image("registry.example/app:1", digest="registry.example/app@sha256:bbbb")],
        networks=[*default_networks(), network("shop_default", project="shop")],
    )
    daemon.volume("shop_data", {"db/file": "one", "note": "two"}, project="shop")
    return daemon


class FailOpenError(AssertionError):
    """A check found that something left behind read as clean."""


def must_name(returned: Daemon, control: Daemon, wanted: str, what: str) -> None:
    """Fail, naming the mechanism, unless the comparison names `wanted`."""
    found = names(returned, control)
    if wanted not in found:
        raise FailOpenError(f"fail-open: {what} read as clean; named {found}")


class CaptureTest(unittest.TestCase):
    def test_a_host_with_no_docker_reads_absent_and_is_not_an_error(self) -> None:
        none = Daemon(has_client=False)
        self.assertEqual(layer(none), {probe.LAYER_KEY: probe.LAYER_ABSENT})
        self.assertEqual(none.asked, [])
        self.assertEqual(names(none, Daemon(has_client=False)), [])

    def test_each_kind_of_object_is_captured_by_name(self) -> None:
        state = layer(base_daemon())
        self.assertEqual(state[probe.LAYER_KEY], probe.LAYER_PRESENT)
        self.assertIn("container:shop-web-1", state)
        self.assertIn("image:registry.example/app:1", state)
        self.assertIn("volume:shop_data", state)
        self.assertIn("network:shop_default", state)
        self.assertIn("network:bridge", state)
        self.assertEqual(state["compose:shop"], "services=web containers=1 volumes=1 networks=1")
        web = state["container:shop-web-1"]
        for word in (
            "image=registry.example/app:1",
            "image-id=sha256:aaaa",
            "state=running",
            "health=none",
            "restart=unless-stopped",
            "project=shop",
            "service=web",
        ):
            self.assertIn(word, web.split())

    def test_two_equal_daemons_compare_equal(self) -> None:
        self.assertEqual(names(base_daemon(), base_daemon()), [])

    def test_a_label_that_is_not_a_compose_label_is_not_recorded(self) -> None:
        self.assertNotIn("secret", " ".join(layer(base_daemon()).values()))

    def test_a_container_that_is_still_starting_is_waited_for(self) -> None:
        daemon = Daemon(containers=[container("web", health="starting")])
        waits: list[float] = []

        def pause(seconds: float) -> None:
            waits.append(seconds)
            daemon.containers[0] = container("web", health="healthy")

        with (
            mock.patch.object(subprocess, "run", daemon.run),
            mock.patch.object(probe, "docker_installed", lambda: True),
            mock.patch.object(probe, "pause", pause),
        ):
            state = probe.docker_layer(probe.MODE_AUTO)
        self.assertEqual(len(waits), 1)
        self.assertIn("health=healthy", state["container:web"])

    def test_a_container_that_never_stops_starting_is_not_proven(self) -> None:
        daemon = Daemon(containers=[container("web", health="starting")])
        now = [0.0]

        def pause(seconds: float) -> None:
            now[0] += seconds * 30

        with (
            mock.patch.object(subprocess, "run", daemon.run),
            mock.patch.object(probe, "docker_installed", lambda: True),
            mock.patch.object(probe, "pause", pause),
            mock.patch.object(probe, "clock", lambda: now[0]),
            self.assertRaisesRegex(probe.CaptureError, "still starting.*web"),
        ):
            probe.docker_layer(probe.MODE_AUTO)

    def test_a_network_list_that_is_empty_is_refused_because_every_daemon_has_three(self) -> None:
        with self.assertRaisesRegex(probe.CaptureError, "default ones"):
            layer(Daemon(networks=[]))

    def test_an_inspect_that_returns_fewer_records_than_listed_is_refused(self) -> None:
        daemon = Daemon(containers=[container("a"), container("b")])
        real = daemon.pick

        def short(records: list[Record], key: str, wanted: Sequence[str]) -> str:
            return real(records, key, list(wanted)[:1])

        with (
            mock.patch.object(daemon, "pick", short),
            self.assertRaisesRegex(probe.CaptureError, "2 listed and not as many inspected"),
        ):
            layer(daemon)

    def test_an_inspect_that_is_not_json_is_refused(self) -> None:
        daemon = Daemon(containers=[container("a")])
        with (
            mock.patch.object(daemon, "pick", lambda records, key, wanted: "not json"),
            self.assertRaisesRegex(probe.CaptureError, "not JSON"),
        ):
            layer(daemon)

    def test_a_record_with_no_name_is_refused(self) -> None:
        broken = container("a")
        del broken["Name"]
        with self.assertRaisesRegex(probe.CaptureError, "no Name"):
            layer(Daemon(containers=[broken]))

    def test_two_networks_with_one_name_are_both_kept(self) -> None:
        twin = {**network("shop_default"), "Id": "id-twin", "Driver": "overlay"}
        daemon = Daemon(networks=[*default_networks(), network("shop_default"), twin])
        state = layer(daemon)
        self.assertIn("network:shop_default", state)
        self.assertIn("network:shop_default#2", state)

    def test_a_volume_with_a_driver_other_than_local_is_named_and_not_read(self) -> None:
        daemon = Daemon(volumes=[{"Name": "far", "Driver": "nfs", "Labels": {}}])
        self.assertIn("listing=not-read", layer(daemon)["volume:far"])

    def test_a_volume_listing_names_every_path_and_reads_every_file(self) -> None:
        one, two = Daemon(), Daemon()
        one.volume("v", {"a/b": "x" * 10, "c": "y"})
        two.volume("v", {"a/b": "x" * 10, "c": "y"})
        self.assertEqual(names(one, two), [])
        self.assertEqual(names(*self.large_files("z", "q")), ["volume:v"])
        self.assertEqual(names(*self.large_files("z", "z")), [])

    def large_files(self, first: str, second: str) -> tuple[Daemon, Daemon]:
        """Two daemons whose volume holds one file of 70,000 bytes, of one letter each."""
        pair = []
        for letter in (first, second):
            daemon = Daemon()
            daemon.volume("v", {"small": "s", "big": letter * 70_000})
            pair.append(daemon)
        return pair[0], pair[1]

    def test_a_volume_over_the_byte_budget_is_refused_not_sized(self) -> None:
        daemon, _ = self.large_files("z", "z")
        with (
            mock.patch.object(probe, "VOLUME_MAX_BYTES", 1000),
            self.assertRaisesRegex(probe.CaptureError, "more than 0 MiB"),
        ):
            layer(daemon)
        self.assertIn("volume:v", layer(daemon))
        self.assertEqual(probe.VOLUME_MAX_BYTES, 256 * 1024 * 1024)

    def test_a_volume_with_too_many_entries_is_refused(self) -> None:
        daemon = Daemon()
        daemon.volume("v", {"a": "1", "b": "2", "c": "3"})
        with (
            mock.patch.object(probe, "VOLUME_MAX_ENTRIES", 2),
            self.assertRaisesRegex(probe.CaptureError, "more than 2 entries"),
        ):
            layer(daemon)

    def test_the_policy_mode_must_be_one_the_probe_knows(self) -> None:
        self.assertEqual(probe.make_policy({}).docker_layer, "auto")
        for mode in probe.DOCKER_MODES:
            self.assertEqual(probe.make_policy({"docker_layer": mode}).docker_layer, mode)
        for bad in ("yes", True, None, ["expected"]):
            with self.assertRaisesRegex(probe.CaptureError, "docker_layer: not one of"):
                probe.make_policy({"docker_layer": bad})

    def test_every_object_kind_has_a_line_in_the_scope_with_its_reason(self) -> None:
        self.assertEqual(
            [what for what, _ in probe.DOCKER_SCOPE],
            ["containers", "images", "volumes", "networks", "compose projects"],
        )
        self.assertTrue(all(why.strip() for _, why in probe.DOCKER_SCOPE))


class ContainerNameTest(unittest.TestCase):
    def generated(self, name: str, image_ref: str = "img:1") -> Daemon:
        return Daemon(containers=[container(name, image=image_ref, command=("run", "--x"))])

    def test_a_generated_name_is_compared_by_image_and_command_not_by_name(self) -> None:
        returned, control = self.generated("quirky_turing"), self.generated("sleepy_hopper")
        self.assertEqual(names(returned, control), [])
        key = next(k for k in layer(returned) if k.startswith("container:unnamed"))
        self.assertIn("image=img:1", key)
        self.assertNotIn("--x", key, "the command is fingerprinted, never printed")

    def test_an_extra_generated_name_container_is_a_difference_and_a_count(self) -> None:
        returned = Daemon(
            containers=[container("quirky_turing"), container("sleepy_hopper")],
        )
        control = Daemon(containers=[container("brave_curie")])
        found = differences(returned, control)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].name.split(" ")[0], "container:unnamed")
        self.assertEqual(
            rt.differing_fields(found[0].returned or "", found[0].control or ""),
            ["config", "count", "states"],
        )

    def test_a_generated_name_container_of_another_image_or_command_is_a_difference(self) -> None:
        for other in (self.generated("quirky_turing", "img:2"),):
            self.assertTrue(names(other, self.generated("sleepy_hopper")))
        changed = Daemon(containers=[container("quirky_turing", command=("other",))])
        self.assertTrue(names(changed, self.generated("sleepy_hopper")))

    def test_a_compose_container_with_an_underscore_name_is_compared_by_name(self) -> None:
        named = Daemon(containers=[container("web_one", project="p", service="web")])
        found = names(named, Daemon(containers=[container("web_two", project="p")]))
        self.assertIn("container:web_one", found)
        self.assertIn("container:web_two", found)


class PlantedTest(unittest.TestCase):
    """Each object planted on the returned side only is named; on the control side only, missing."""

    def check_containers(self) -> None:
        for name in ("planted", "other-leftover", "x1"):
            returned = base_daemon()
            returned.containers.append(container(name))
            must_name(returned, base_daemon(), f"container:{name}", "a container left behind")
        for state in ("exited", "paused"):
            returned = base_daemon()
            returned.containers[0] = container(
                "shop-web-1", state=state, project="shop", service="web", restart="unless-stopped"
            )
            must_name(returned, base_daemon(), "container:shop-web-1", f"a container {state}")
        for field_changed in (
            container(
                "shop-web-1",
                image="registry.example/app:2",
                project="shop",
                service="web",
                restart="unless-stopped",
            ),
            container(
                "shop-web-1",
                image_id="sha256:cccc",
                project="shop",
                service="web",
                restart="unless-stopped",
            ),
            container("shop-web-1", project="shop", service="web", restart="always"),
        ):
            returned = base_daemon()
            returned.containers[0] = field_changed
            must_name(returned, base_daemon(), "container:shop-web-1", "a container changed")
        control = base_daemon()
        control.containers.append(container("only-here"))
        must_name(base_daemon(), control, "container:only-here", "a container the return removed")

    def check_images(self) -> None:
        for tag in ("registry.example/extra:9", "other:latest"):
            returned = base_daemon()
            returned.images.append(image(tag, image_id="sha256:dddd"))
            must_name(returned, base_daemon(), f"image:{tag}", "an image left behind")
        returned = base_daemon()
        returned.images.append(image(None, image_id="sha256:eeee"))
        must_name(returned, base_daemon(), "image:sha256:eeee", "an untagged image left behind")
        retagged = base_daemon()
        retagged.images[0] = image("registry.example/app:1", image_id="sha256:ffff")
        must_name(retagged, base_daemon(), "image:registry.example/app:1", "an image changed")

    def check_volumes(self) -> None:
        for name in ("scratch", "tenant_data"):
            returned = base_daemon()
            returned.volume(name, {"f": "1"})
            must_name(returned, base_daemon(), f"volume:{name}", "a volume left behind")

    def check_volume_contents(self) -> None:
        for change in (
            {"db/file": "changed", "note": "two"},
            {"db/file": "one"},
            {"db/file": "one", "note": "two", "new": "1"},
        ):
            returned = base_daemon()
            returned.volumes.clear()
            returned.volume("shop_data", change, project="shop")
            must_name(
                returned,
                base_daemon(),
                "volume:shop_data",
                f"a volume that changed ({sorted(change)})",
            )

    def check_networks(self) -> None:
        for name in ("leftover_net", "shop_internal"):
            returned = base_daemon()
            returned.networks.append(network(name))
            must_name(returned, base_daemon(), f"network:{name}", "a network left behind")
        removed = base_daemon()
        removed.networks = default_networks()
        must_name(removed, base_daemon(), "network:shop_default", "a network the return removed")

    def check_compose(self) -> None:
        for project in ("leftover", "other"):
            returned = base_daemon()
            returned.volume(f"{project}_data", {"f": "1"}, project=project)
            returned.networks.append(network(f"{project}_default", project=project))
            must_name(
                returned, base_daemon(), f"compose:{project}", "a compose project left behind"
            )
        grown = base_daemon()
        grown.containers.append(container("shop-worker-1", project="shop", service="worker"))
        must_name(grown, base_daemon(), "compose:shop", "a compose project that gained a service")

    def test_a_container_is_named_in_each_way_it_can_differ(self) -> None:
        self.check_containers()

    def test_an_image_is_named_whether_added_untagged_or_changed(self) -> None:
        self.check_images()

    def test_a_volume_is_named_when_left_behind(self) -> None:
        self.check_volumes()

    def test_a_volume_is_named_when_its_contents_change(self) -> None:
        self.check_volume_contents()

    def test_a_network_is_named_when_left_or_removed(self) -> None:
        self.check_networks()

    def test_a_compose_project_is_named_when_left_or_changed(self) -> None:
        self.check_compose()

    def red(
        self, check: Callable[[], None], mechanism: str, replacement: object, regex: str
    ) -> None:
        with (
            mock.patch.object(probe, mechanism, replacement),
            self.assertRaisesRegex(FailOpenError, regex),
        ):
            check()

    def test_sabotage_a_capture_with_no_containers_is_red(self) -> None:
        self.red(
            self.check_containers,
            "container_entries",
            lambda records, *rest: {},
            "a container left behind read as clean",
        )

    def test_sabotage_a_capture_with_no_images_is_red(self) -> None:
        self.red(
            self.check_images,
            "image_entries",
            lambda records, *rest: {},
            "an image left behind read as clean",
        )

    def test_sabotage_a_capture_with_no_volumes_is_red(self) -> None:
        self.red(
            self.check_volumes,
            "volume_entries",
            lambda records, *rest: {},
            "a volume left behind read as clean",
        )

    def test_sabotage_a_volume_read_by_name_alone_is_red(self) -> None:
        self.red(
            self.check_volume_contents,
            "volume_listing",
            lambda root, *rest: "same entries=0",
            "a volume that changed .* read as clean",
        )

    def test_sabotage_a_capture_with_no_networks_is_red(self) -> None:
        self.red(
            self.check_networks,
            "network_entries",
            lambda records, *rest: {},
            "a network left behind read as clean",
        )

    def test_sabotage_a_capture_with_no_compose_projects_is_red(self) -> None:
        self.red(
            self.check_compose,
            "compose_entries",
            lambda a, b, c: {},
            "a compose project left behind read as clean",
        )


class DaemonTest(unittest.TestCase):
    def check_unreachable_is_refused(self) -> None:
        for mode in (probe.MODE_AUTO, probe.MODE_EXPECTED):
            down = Daemon(answers=False)
            try:
                state = layer(down, mode)
            except probe.CaptureError:
                continue
            raise FailOpenError(f"fail-open: a daemon that does not answer read as {state}")

    def test_a_daemon_that_does_not_answer_is_not_proven_where_docker_is_installed(self) -> None:
        self.check_unreachable_is_refused()
        with self.assertRaisesRegex(probe.CaptureError, "expected and cannot be queried"):
            layer(Daemon(answers=False))

    def test_a_daemon_that_answers_late_is_waited_for(self) -> None:
        daemon = Daemon(containers=[container("web")])
        asked = [0]
        real = daemon.answer

        def late(argv: list[str]) -> tuple[int, str]:
            if argv[1] == "info":
                asked[0] += 1
                if asked[0] < 3:
                    return 1, NO_DAEMON
            return real(argv)

        with mock.patch.object(daemon, "answer", late):
            self.assertIn("container:web", layer(daemon))
        self.assertEqual(asked[0], 3)

    def test_the_scenario_can_expect_docker_where_no_client_is_installed(self) -> None:
        with self.assertRaisesRegex(probe.CaptureError, "docker cannot run"):
            layer(Daemon(has_client=False), probe.MODE_EXPECTED)

    def test_a_stand_in_client_with_no_daemon_reads_absent(self) -> None:
        """The micros1 shape: a client that prints nothing and exits 0, no daemon behind it."""
        stub = Daemon(answers=False)

        def silent(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(argv, 0, "", "")

        with mock.patch.object(stub, "run", silent):
            self.assertEqual(
                layer(stub, probe.MODE_STAND_IN), {probe.LAYER_KEY: probe.LAYER_ABSENT}
            )
            with self.assertRaisesRegex(probe.CaptureError, "expected and cannot be queried"):
                layer(stub, probe.MODE_AUTO)

    def check_a_stand_in_over_a_real_daemon_is_refused(self) -> None:
        for daemon in (base_daemon(), Daemon(containers=[container("web")])):
            try:
                state = layer(daemon, probe.MODE_STAND_IN)
            except probe.CaptureError:
                continue
            raise FailOpenError(f"fail-open: a running daemon read as {state} under a stand-in")

    def test_a_scenario_that_says_stand_in_cannot_hide_a_daemon_that_answers(self) -> None:
        self.check_a_stand_in_over_a_real_daemon_is_refused()
        with self.assertRaisesRegex(probe.CaptureError, "one answers"):
            layer(base_daemon(), probe.MODE_STAND_IN)

    def test_sabotage_a_stand_in_that_does_not_ask_the_daemon_is_red(self) -> None:
        with (
            mock.patch.object(probe, "refuse_a_daemon_that_answers", lambda: None),
            self.assertRaisesRegex(FailOpenError, "a running daemon read as .* under a stand-in"),
        ):
            self.check_a_stand_in_over_a_real_daemon_is_refused()

    def test_sabotage_a_layer_that_reads_an_unreachable_daemon_as_absent_is_red(self) -> None:
        real = probe.docker_layer

        def swallowing(
            mode: str, named: Collection[str] = (), group: bool = True
        ) -> dict[str, str]:
            try:
                return real(mode, named, group)
            except probe.CaptureError:
                return {probe.LAYER_KEY: probe.LAYER_ABSENT}

        with (
            mock.patch.object(probe, "docker_layer", swallowing),
            self.assertRaisesRegex(FailOpenError, "a daemon that does not answer read as"),
        ):
            self.check_unreachable_is_refused()


class HarnessTest(unittest.TestCase):
    """What the harness does with the layer: compare, print, and refuse a capture without it."""

    def present(self, extra: Mapping[str, str] | None = None) -> rt.State:
        state = complete_state({probe.LAYER_KEY: probe.LAYER_PRESENT})
        state.update(layer(base_daemon()))
        state.update(extra or {})
        return state

    def run_states(self, states: Sequence[rt.State], mode: str = probe.MODE_AUTO) -> rt.Result:
        scenario = rt.Scenario(
            "demo",
            {"beta": "needs a kernel"},
            {},
            Path("demo.prepare.yml"),
            {},
            (),
            docker_expected="the host runs a stack" if mode == probe.MODE_EXPECTED else "",
            docker_stand_in="the client does nothing" if mode == probe.MODE_STAND_IN else "",
        )
        return make_runner(FakeEngine(states), scenario=scenario).run()

    def test_a_container_left_by_the_newer_release_is_a_leftover_named_without_its_content(
        self,
    ) -> None:
        base = self.present()
        left = {"container:planted": "image=registry.example/secret:7 state=running"}
        result = self.run_states([base, {**base, **left}, {**base, **left}, base])
        self.assertEqual(result.verdict, "leftover")
        self.assertEqual(result.exit_code, 1)
        text = rt.render(result)
        self.assertIn("left behind: container:planted = (value withheld)", text)
        self.assertNotIn("secret:7", text)
        self.assertNotIn("secret:7", rt.result_json(result))
        self.assertEqual(
            json.loads(rt.result_json(result))["differences"],
            ["left behind: container:planted = (value withheld)"],
        )

    def test_a_difference_names_the_fields_that_differ_and_not_their_values(self) -> None:
        base = self.present()
        changed = {
            "container:shop-web-1": base["container:shop-web-1"].replace(
                "state=running", "state=exited"
            )
        }
        result = self.run_states([base, {**base, **changed}, {**base, **changed}, base])
        line = rt.render(result)
        self.assertIn(
            "differs: container:shop-web-1: returned (value withheld) / control (value withheld); "
            "fields that differ: state",
            line,
        )
        self.assertNotIn("exited", line)

    def test_a_removed_object_is_named_as_missing_without_its_value(self) -> None:
        base = self.present()
        without = {k: v for k, v in base.items() if k != "volume:shop_data"}
        result = self.run_states([base, base, without, base])
        self.assertIn(
            "missing after return: volume:shop_data (control has (value withheld))",
            rt.render(result),
        )

    def test_a_file_difference_still_prints_its_value(self) -> None:
        line = rt.Difference("file:/etc/x", "file 0644", None).line()
        self.assertEqual(line, "left behind: file:/etc/x = file 0644")

    def test_a_pair_that_changes_only_the_layer_is_counted_as_a_change(self) -> None:
        base = self.present()
        grown = {**base, "image:new:1": "id=sha256:1 digests=none"}
        result = self.run_states([base, grown, base, base])
        self.assertEqual(result.newer_changed_state, 1)
        self.assertEqual(result.verdict, "clean")

    def test_the_result_says_what_the_layer_was(self) -> None:
        base = self.present()
        result = self.run_states([base, base, base, base])
        self.assertEqual(
            result.docker_layer,
            "present, compared by name: 1 container, 1 image, 1 volume, 4 network, 1 compose",
        )
        self.assertIn("docker layer: present, compared by name", rt.render(result))
        none = self.run_states([complete_state()] * 4)
        self.assertEqual(
            none.docker_layer, "absent on both sides (no Docker daemon in the container)"
        )
        self.assertEqual(json.loads(rt.result_json(none))["docker_layer"], none.docker_layer)

    def test_the_scope_names_each_kind_of_object_the_layer_compares(self) -> None:
        text = rt.render(self.run_states([complete_state()] * 4))
        for what, _ in probe.DOCKER_SCOPE:
            self.assertIn(f"docker layer, compared by name and state only, {what}:", text)

    def check_bad_layers_are_not_proven(self) -> None:
        good = complete_state()
        no_marker = {k: v for k, v in good.items() if k != probe.LAYER_KEY}
        no_network = {**good, probe.LAYER_KEY: probe.LAYER_PRESENT}
        absent_with_names = {**good, "container:x": "state=running"}
        cases = (
            ("a capture that never looked at Docker", no_marker, probe.MODE_AUTO),
            (
                "a capture that reads the layer present and holds no network",
                no_network,
                probe.MODE_AUTO,
            ),
            (
                "a capture that reads absent and holds Docker names",
                absent_with_names,
                probe.MODE_AUTO,
            ),
            ("a daemon the scenario expects, read as absent", good, probe.MODE_EXPECTED),
            (
                "a daemon read where the scenario says there is none",
                {**good, **layer(base_daemon())},
                probe.MODE_STAND_IN,
            ),
        )
        for what, state, mode in cases:
            result = self.run_states([state] * 4, mode)
            if result.verdict != "not proven":
                raise FailOpenError(f"fail-open: {what} read as {result.verdict}")

    def test_a_capture_with_no_layer_or_a_wrong_one_is_not_proven(self) -> None:
        self.check_bad_layers_are_not_proven()
        result = self.run_states(
            [{k: v for k, v in complete_state().items() if k != probe.LAYER_KEY}] * 4
        )
        self.assertIn("no Docker layer", result.reason)
        result = self.run_states([complete_state()] * 4, probe.MODE_EXPECTED)
        self.assertIn("expects a Docker daemon", result.reason)
        result = self.run_states([self.present()] * 4, probe.MODE_STAND_IN)
        self.assertIn("says no Docker daemon runs here", result.reason)

    def test_sabotage_a_run_that_does_not_check_the_layer_is_red(self) -> None:
        with (
            mock.patch.object(rt, "check_docker_layer", lambda state, mode: state),
            self.assertRaisesRegex(FailOpenError, "a capture that never looked at Docker read as"),
        ):
            self.check_bad_layers_are_not_proven()

    def check_values_are_withheld(self) -> None:
        base = self.present()
        left = {"container:planted": "image=registry.example/secret:7 state=running"}
        text = rt.render(self.run_states([base, {**base, **left}, {**base, **left}, base]))
        if "secret:7" in text:
            raise FailOpenError("fail-open: a Docker value was printed in the result")

    def test_sabotage_a_result_that_prints_a_docker_value_is_red(self) -> None:
        self.check_values_are_withheld()
        with (
            mock.patch.object(
                rt.Difference,
                "docker_line",
                lambda self: f"left behind: {self.name} = {self.returned}",
            ),
            self.assertRaisesRegex(FailOpenError, "a Docker value was printed"),
        ):
            self.check_values_are_withheld()

    def check_generated_names_group(self) -> None:
        returned = Daemon(containers=[container("quirky_turing")])
        control = Daemon(containers=[container("sleepy_hopper")])
        found = names(returned, control)
        if found:
            raise FailOpenError(
                f"fail-open: the same container under two generated names read as {found}"
            )

    def test_sabotage_a_name_match_that_never_groups_is_red(self) -> None:
        self.check_generated_names_group()
        with (
            mock.patch.object(probe, "GENERATED_NAME", re.compile(r"(?!)")),
            self.assertRaisesRegex(FailOpenError, "two generated names read as"),
        ):
            self.check_generated_names_group()

    def test_the_whole_run_through_the_real_probe_code_names_a_planted_object(self) -> None:
        """The probe's capture of two fake daemons, through the harness's run, not a unit."""
        base = complete_state()
        returned_daemon, control_daemon = base_daemon(), base_daemon()
        returned_daemon.containers.append(container("planted"))
        returned_daemon.volume("planted_vol", {"f": "1"})
        older = {**base, **layer(control_daemon)}
        newer = {**base, **layer(returned_daemon)}
        result = self.run_states([older, newer, newer, older])
        self.assertEqual(result.verdict, "leftover")
        self.assertEqual(
            [d.name for d in result.differences], ["container:planted", "volume:planted_vol"]
        )


class ScenarioTest(unittest.TestCase):
    def write(self, text: str) -> Path:
        directory = Path(tempfile.mkdtemp())
        (directory / "demo.yml").write_text(text, encoding="utf-8")
        return directory

    def test_a_scenario_can_expect_docker_with_a_reason(self) -> None:
        directory = self.write(
            "host: demo\nskip_roles: {}\ncapabilities: {}\ndocker_expected: the stack runs here\n"
        )
        scenario = rt.load_scenario("demo", directory)
        self.assertEqual(scenario.docker_expected, "the stack runs here")
        self.assertEqual(rt.probe_policy(scenario)["docker_layer"], "expected")

    def test_a_scenario_without_the_key_does_not_expect_it(self) -> None:
        directory = self.write("host: demo\nskip_roles: {}\ncapabilities: {}\n")
        scenario = rt.load_scenario("demo", directory)
        self.assertEqual(scenario.docker_expected, "")
        self.assertEqual(rt.probe_policy(scenario)["docker_layer"], "auto")

    def test_a_stand_in_is_read_as_one(self) -> None:
        directory = self.write(
            "host: demo\nskip_roles: {}\ncapabilities: {}\n"
            "docker_stand_in: the client does nothing\n"
        )
        scenario = rt.load_scenario("demo", directory)
        self.assertEqual(rt.probe_policy(scenario)["docker_layer"], "stand_in")

    def test_an_expectation_or_a_stand_in_with_no_reason_is_refused(self) -> None:
        for key in ("docker_expected", "docker_stand_in"):
            for value in ("''", "null", "true", "'  '"):
                directory = self.write(
                    f"host: demo\nskip_roles: {{}}\ncapabilities: {{}}\n{key}: {value}\n"
                )
                with self.assertRaisesRegex(rt.RoundTripError, f"{key}: the reason is missing"):
                    rt.load_scenario("demo", directory)

    def test_both_at_once_is_refused(self) -> None:
        directory = self.write(
            "host: demo\nskip_roles: {}\ncapabilities: {}\ndocker_expected: a\ndocker_stand_in: b\n"
        )
        with self.assertRaisesRegex(rt.RoundTripError, "cannot both be given"):
            rt.load_scenario("demo", directory)

    def test_the_shipped_scenario_says_its_docker_client_is_a_stand_in(self) -> None:
        self.assertTrue(rt.load_scenario("micros1").docker_stand_in)


if __name__ == "__main__":
    unittest.main()
