# ruff: noqa: TRY003, DOC501
"""Tests that two equal hosts read clean: names Docker makes up (an anonymous volume's, a
generated container's, the id a container joins a network by) are not what is compared, while an
extra or a changed object is still named.

Each mechanism has a sabotage test: the same check runs against the real code (green) and against
the code with the mechanism removed, which must be red and say what read as a difference.
"""

from __future__ import annotations

import os
import re
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path
from unittest import mock

import host_roundtrip as rt
import host_roundtrip_probe as probe
from test_host_roundtrip_docker import (
    Daemon,
    FailOpenError,
    Record,
    container,
    differences,
    layer,
    names,
    network,
)

# The three networks every daemon has, with the default bridge carrying what is attached to it.


def networks(attached: Sequence[str] = ()) -> list[Record]:
    return [
        network("bridge", attached=attached),
        network("host", driver="host"),
        network("none", driver="null"),
    ]


def random_name(letter: str) -> str:
    """A name of the kind Docker gives a volume it made itself: 64 hexadecimal digits."""
    return letter * 64


def mount_of(volume: str, destination: str = "/data") -> Record:
    return {"Type": "volume", "Name": volume, "Destination": destination, "RW": True}


def host(
    anonymous: Mapping[str, Mapping[str, str]],
    image: str = "registry.example/db:1",
) -> Daemon:
    """A host whose one container mounts each anonymous volume (volume name -> its files), at a
    path named for the volume's first file."""
    mounts = [mount_of(name, f"/{next(iter(files))}") for name, files in anonymous.items()]
    daemon = Daemon(containers=[container("db", image=image, mounts=mounts)])
    for name, files in anonymous.items():
        daemon.volume(name, files)
    return daemon


def volume_names(returned: Daemon, control: Daemon) -> list[str]:
    """The volumes that differ (a container that mounts another volume differs as well)."""
    return [name for name in names(returned, control) if name.startswith("volume:")]


def field_names(returned: Daemon, control: Daemon) -> list[tuple[str, list[str]]]:
    return [
        (d.name, rt.differing_fields(d.returned or "", d.control or ""))
        for d in differences(returned, control)
    ]


def check_equal_anonymous_volumes_read_clean() -> None:
    """Two hosts alike but for the random names of their anonymous volumes must not differ."""
    one = host({random_name("a"): {"f": "1"}, random_name("c"): {"g": "2"}})
    two = host({random_name("d"): {"f": "1"}, random_name("b"): {"g": "2"}})
    found = names(one, two)
    if found:
        raise FailOpenError(
            f"fail-open: equal hosts with other random volume names read as {found}"
        )


class AnonymousVolumeTest(unittest.TestCase):
    def test_equal_hosts_with_other_random_names_read_clean(self) -> None:
        check_equal_anonymous_volumes_read_clean()

    def test_the_order_docker_lists_them_in_does_not_count(self) -> None:
        first = {random_name("a"): {"f": "1"}, random_name("b"): {"g": "2"}}
        flipped = dict(reversed(list(first.items())))
        self.assertEqual(names(host(first), host(flipped)), [])

    def test_a_volume_no_container_mounts_pairs_up_too(self) -> None:
        one, two = Daemon(), Daemon()
        one.volume(random_name("a"), {"f": "1"})
        two.volume(random_name("b"), {"f": "1"})
        self.assertEqual(names(one, two), [])
        self.assertIn("volume:anonymous#1", layer(one))
        self.assertNotIn(f"volume:{random_name('a')}", layer(one))

    def test_one_extra_anonymous_volume_is_named(self) -> None:
        one = host({random_name("a"): {"f": "1"}})
        two = host({random_name("b"): {"f": "1"}, random_name("c"): {"g": "2"}})
        self.assertEqual(volume_names(one, two), ["volume:anonymous#2"])
        self.assertEqual(volume_names(two, one), ["volume:anonymous#2"])

    def test_an_extra_one_that_nothing_mounts_is_named(self) -> None:
        returned = host({random_name("a"): {"f": "1"}})
        returned.volume(random_name("c"), {"f": "1"})
        control = host({random_name("b"): {"f": "1"}})
        self.assertEqual(names(returned, control), ["volume:anonymous#2"])

    def test_changed_contents_are_named_by_the_field_that_differs(self) -> None:
        one = host({random_name("a"): {"f": "1"}})
        two = host({random_name("b"): {"f": "2"}})
        self.assertEqual(field_names(one, two), [("volume:anonymous#1", ["listing"])])

    def test_the_image_or_place_it_is_mounted_at_is_part_of_what_it_is(self) -> None:
        one = host({random_name("a"): {"f": "1"}})
        other_image = host({random_name("b"): {"f": "1"}}, image="registry.example/db:2")
        self.assertEqual(volume_names(one, other_image), ["volume:anonymous#1"])
        self.assertIn(("volume:anonymous#1", ["mounted"]), field_names(one, other_image))

    def test_changed_options_are_named_and_a_named_volume_keeps_its_name(self) -> None:
        returned, control = Daemon(), Daemon()
        returned.volume(random_name("a"), {"f": "1"}, options={"type": "tmpfs"})
        control.volume(random_name("b"), {"f": "1"})
        self.assertEqual(field_names(returned, control), [("volume:anonymous#1", ["config"])])
        kept = Daemon()
        kept.volume("data", {"f": "1"})
        self.assertIn("volume:data", layer(kept))

    def test_two_that_differ_only_by_contents_keep_their_places(self) -> None:
        one = host({random_name("a"): {"f": "1"}, random_name("b"): {"g": "2"}})
        two = host({random_name("c"): {"f": "1"}, random_name("d"): {"g": "3"}})
        self.assertEqual(len(names(one, two)), 1)

    def test_sabotage_a_volume_keyed_by_its_random_name_is_red(self) -> None:
        with (
            mock.patch.object(probe, "ANONYMOUS_VOLUME", re.compile(r"(?!)")),
            self.assertRaisesRegex(FailOpenError, "equal hosts with other random volume names"),
        ):
            check_equal_anonymous_volumes_read_clean()


def host_config_of(record: Record) -> Record:
    """The HostConfig of a container record."""
    found = record["HostConfig"]
    if not isinstance(found, dict):
        raise TypeError("HostConfig")
    return found


def with_binds(record: Record, binds: Sequence[str]) -> Record:
    host_config = host_config_of(record)
    host_config["Binds"] = list(binds)
    return record


def joined(name: str, target: str, target_id: str | None = None) -> Record:
    """A container that shares the network of another, by id (or by name where no id is given)."""
    return container(name, network_mode=f"container:{target_id or target}")


def pair_with_a_proxy(generated: str, target_id: str | None = None) -> Daemon:
    """A host holding a proxy and a container that joins its network."""
    proxy = container(generated, command=("proxy",))
    if target_id is not None:
        proxy["Id"] = target_id
    return Daemon(
        containers=[proxy, joined("web", generated, target_id)],
        networks=networks(),
    )


def check_a_joined_network_reads_by_what_it_is() -> None:
    """Two hosts alike but for the generated name (and id) of the container web joins must not
    differ."""
    one = pair_with_a_proxy("quirky_turing", "ab" * 32)
    two = pair_with_a_proxy("sleepy_hopper", "cd" * 32)
    found = names(one, two)
    if found:
        raise FailOpenError(f"fail-open: equal hosts, another joined container, read as {found}")


def check_a_bind_of_an_anonymous_volume_reads_clean() -> None:
    one = Daemon(containers=[with_binds(container("web"), [f"{random_name('a')}:/data:rw"])])
    two = Daemon(containers=[with_binds(container("web"), [f"{random_name('b')}:/data:rw"])])
    found = names(one, two)
    if found:
        raise FailOpenError(f"fail-open: equal hosts, another anonymous bind, read as {found}")


class ConfigNoiseTest(unittest.TestCase):
    def test_a_bind_of_an_anonymous_volume_reads_clean(self) -> None:
        check_a_bind_of_an_anonymous_volume_reads_clean()

    def test_a_bind_of_a_named_volume_or_a_path_is_compared(self) -> None:
        for one, other in (("data:/d", "other:/d"), ("/srv/a:/d", "/srv/b:/d")):
            returned = Daemon(containers=[with_binds(container("web"), [one])])
            control = Daemon(containers=[with_binds(container("web"), [other])])
            self.assertEqual(names(returned, control), ["container:web"], one)

    def test_a_container_joined_by_id_reads_as_the_group_it_is_in(self) -> None:
        check_a_joined_network_reads_by_what_it_is()

    def test_a_container_joined_by_a_short_id_or_a_name_resolves(self) -> None:
        full = "ab" * 32
        one = pair_with_a_proxy("quirky_turing", full)
        short = pair_with_a_proxy("sleepy_hopper", "cd" * 32)
        short_mode = "container:" + "cd" * 6
        web = short.containers[1]
        host_config = host_config_of(web)
        host_config["NetworkMode"] = short_mode
        self.assertEqual(names(one, short), [])

    def test_a_joined_container_that_is_named_is_compared_by_name(self) -> None:
        one = Daemon(containers=[container("edge_proxy"), joined("web", "edge_proxy")])
        two = Daemon(containers=[container("edge_stack"), joined("web", "edge_stack")])
        returned = layer(one, named=["edge_proxy", "edge_stack"])
        control = layer(two, named=["edge_proxy", "edge_stack"])
        self.assertIn("container:web", [d.name for d in rt.compare(returned, control, [])])

    def test_a_joined_container_that_is_not_listed_is_not_proven(self) -> None:
        daemon = Daemon(containers=[joined("web", "gone", "ef" * 32)])
        with self.assertRaisesRegex(probe.CaptureError, "joins the network of a container"):
            layer(daemon)

    def test_a_short_id_under_twelve_digits_is_not_a_prefix(self) -> None:
        daemon = pair_with_a_proxy("quirky_turing", "ab" * 32)
        web = daemon.containers[1]
        host_config = host_config_of(web)
        host_config["NetworkMode"] = "container:abab"
        with self.assertRaisesRegex(probe.CaptureError, "joins the network of a container"):
            layer(daemon)

    def test_sabotage_a_bind_read_with_the_random_name_is_red(self) -> None:
        with (
            mock.patch.object(probe, "bind_form", lambda bind, kinds=None: bind),
            self.assertRaisesRegex(FailOpenError, "another anonymous bind"),
        ):
            check_a_bind_of_an_anonymous_volume_reads_clean()

    def test_sabotage_a_joined_container_read_by_its_id_is_red(self) -> None:
        with (
            mock.patch.object(
                probe,
                "network_mode",
                lambda record, targets: str(probe.dig(record, "HostConfig", "NetworkMode")),
            ),
            self.assertRaisesRegex(FailOpenError, "another joined container"),
        ):
            check_a_joined_network_reads_by_what_it_is()


def attached_pair(first: str, second: str) -> tuple[Daemon, Daemon]:
    """Two hosts that differ only in the generated name of the container on the default bridge."""
    pair = []
    for name in (first, second):
        pair.append(Daemon(containers=[container(name)], networks=networks([name])))
    return pair[0], pair[1]


def check_equal_hosts_with_generated_names_read_clean() -> None:
    one, two = attached_pair("quirky_turing", "sleepy_hopper")
    found = names(one, two)
    if found:
        raise FailOpenError(f"fail-open: equal hosts with other generated names read as {found}")


class NetworkAttachmentTest(unittest.TestCase):
    def test_equal_hosts_with_other_generated_names_read_clean(self) -> None:
        check_equal_hosts_with_generated_names_read_clean()

    def test_the_count_of_what_is_attached_still_counts(self) -> None:
        one = Daemon(containers=[container("quirky_turing")], networks=networks(["quirky_turing"]))
        two = Daemon(
            containers=[container("quirky_turing"), container("sleepy_hopper")],
            networks=networks(["quirky_turing", "sleepy_hopper"]),
        )
        found = field_names(two, one)
        self.assertIn(("network:bridge", ["config"]), found)

    def test_a_named_container_is_still_attached_by_name(self) -> None:
        returned = Daemon(containers=[container("edge_proxy")], networks=networks(["edge_proxy"]))
        control = Daemon(containers=[container("edge_stack")], networks=networks(["edge_stack"]))
        found = rt.compare(
            layer(returned, named=["edge_proxy", "edge_stack"]),
            layer(control, named=["edge_proxy", "edge_stack"]),
            [],
        )
        self.assertIn("network:bridge", [d.name for d in found])

    def test_a_container_that_is_not_listed_is_attached_by_the_name_the_network_gives(self) -> None:
        returned = Daemon(networks=networks(["stray"]))
        control = Daemon(networks=networks(["other"]))
        self.assertEqual(names(returned, control), ["network:bridge"])

    def test_sabotage_a_network_that_lists_the_generated_names_is_red(self) -> None:
        with (
            mock.patch.object(probe, "container_targets", lambda records, named=(), group=True: {}),
            self.assertRaisesRegex(FailOpenError, "equal hosts with other generated names"),
        ):
            check_equal_hosts_with_generated_names_read_clean()


def loop_tree() -> Path:
    """A role directory holding one file that names a container and a link that points back at
    the directory above it."""
    root = Path(tempfile.mkdtemp())
    (root / "files").mkdir()
    (root / "files" / "a.service").write_text("docker run --name kept img\n", encoding="utf-8")
    os.symlink("..", root / "files" / "loop")
    return root


def reads_of(root: Path) -> int:
    """How many files the name scan reads from the tree."""
    count = [0]
    real = rt.scan_names

    def counting(text: str) -> tuple[set[str], bool]:
        count[0] += 1
        return real(text)

    with mock.patch.object(rt, "scan_names", counting):
        found = rt.container_names([root])
    if found.named != {"kept"}:
        raise FailOpenError(f"fail-open: the walk read {found.named}")
    return count[0]


def check_a_link_to_a_parent_is_read_once() -> None:
    reads = reads_of(loop_tree())
    if reads != 1:
        raise FailOpenError(f"fail-open: a link to a parent made the walk read {reads} files")


class RoleWalkTest(unittest.TestCase):
    def test_a_link_that_points_at_a_parent_ends_the_walk(self) -> None:
        check_a_link_to_a_parent_is_read_once()

    def test_a_role_linked_twice_is_read_once_and_a_second_role_is_still_read(self) -> None:
        root = Path(tempfile.mkdtemp())
        (root / "alpha").mkdir()
        (root / "beta").mkdir()
        (root / "alpha" / "a.service").write_text("docker run --name one img", encoding="utf-8")
        (root / "beta" / "b.service").write_text("docker run --name two img", encoding="utf-8")
        os.symlink("alpha", root / "alpha-again")
        self.assertEqual(rt.container_names([root]).named, {"one", "two"})

    def test_sabotage_a_walk_with_no_cycle_guard_is_red(self) -> None:
        with (
            mock.patch.object(os.path, "realpath", lambda path: str(path)),
            self.assertRaisesRegex(FailOpenError, "a link to a parent made the walk read"),
        ):
            check_a_link_to_a_parent_is_read_once()


MARKER = "VOLUME-LABEL-SECRET-VALUE"


def labels_of(volume: Record) -> Record:
    """The labels a fake volume prints, to be given one more."""
    labels = volume["Labels"]
    if not isinstance(labels, dict):
        raise TypeError("this volume prints no labels")
    return labels


def labelled(
    name: str, labels: Mapping[str, str], project: str | None = None, files: str = "1"
) -> Daemon:
    """A daemon with one volume a role gave labels."""
    daemon = Daemon()
    daemon.volume(name, {"f": files}, project=project, labels=labels)
    return daemon


def check_a_label_that_is_not_the_compose_project_is_seen() -> None:
    """Two hosts with a volume alike but for one label a role set must differ, in the label."""
    returned = labelled("data", {"owner": "one"})
    control = labelled("data", {"owner": "two"})
    found = field_names(returned, control)
    if found != [("volume:data", ["label_hash"])]:
        raise FailOpenError(f"fail-open: a changed label of a volume read as {found}")


class VolumeLabelTest(unittest.TestCase):
    """Every label of a volume is compared, by name and by a hash of its value."""

    def test_a_changed_value_of_a_label_the_project_is_not_is_named_in_its_hash(self) -> None:
        check_a_label_that_is_not_the_compose_project_is_seen()

    def test_a_label_a_role_added_is_named_in_its_names_and_its_hash(self) -> None:
        returned = labelled("data", {"owner": "one"})
        control = labelled("data", {})
        self.assertEqual(
            field_names(returned, control), [("volume:data", ["label_hash", "labels"])]
        )
        self.assertEqual(
            field_names(control, returned), [("volume:data", ["label_hash", "labels"])]
        )

    def test_the_compose_project_still_reads_as_the_project_and_in_the_hash(self) -> None:
        found = field_names(labelled("data", {}, project="a"), labelled("data", {}, project="b"))
        self.assertIn(("volume:data", ["label_hash", "project"]), found)

    def test_equal_labels_read_clean_in_any_order(self) -> None:
        one = labelled("data", {"a": "1", "b": "2"})
        two = labelled("data", {"b": "2", "a": "1"})
        self.assertEqual(names(one, two), [])

    def test_no_value_of_a_label_is_in_the_capture_or_in_a_line_of_the_result(self) -> None:
        returned = labelled("data", {"owner": MARKER})
        control = labelled("data", {"owner": "other"})
        self.assertNotIn(MARKER, "\n".join(layer(returned).values()), "a value is in the capture")
        lines = [d.line() for d in differences(returned, control)]
        self.assertTrue(lines)
        self.assertNotIn(MARKER, "\n".join(lines))

    def test_equal_hosts_with_anonymous_volumes_that_carry_a_label_read_clean(self) -> None:
        one = host({random_name("a"): {"f": "1"}, random_name("c"): {"g": "2"}})
        two = host({random_name("d"): {"f": "1"}, random_name("b"): {"g": "2"}})
        for volume in [*one.volumes, *two.volumes]:
            labels_of(volume)["role.label"] = "same"
        self.assertEqual(names(one, two), [])

    def test_an_anonymous_volume_with_another_label_than_its_pair_is_named(self) -> None:
        one = host({random_name("a"): {"f": "1"}})
        two = host({random_name("b"): {"f": "1"}})
        labels_of(two.volumes[0])["role.label"] = "x"
        self.assertEqual(field_names(one, two), [("volume:anonymous#1", ["label_hash", "labels"])])

    def test_a_record_with_no_labels_reads_as_one_with_none(self) -> None:
        old = Daemon()
        old.volume(random_name("a"), {"f": "1"}, label_provided=False)
        old_names, old_hash = probe.volume_labels(old.volumes[0])
        self.assertEqual(old_names, "none")
        self.assertEqual(old_hash, probe.volume_labels({"Labels": {}})[1])

    def test_sabotage_a_capture_that_reads_only_the_project_label_is_red(self) -> None:
        with (
            mock.patch.object(probe, "volume_labels", lambda record: ("none", "0")),
            self.assertRaisesRegex(FailOpenError, "a changed label of a volume read as"),
        ):
            check_a_label_that_is_not_the_compose_project_is_seen()


if __name__ == "__main__":
    unittest.main()
