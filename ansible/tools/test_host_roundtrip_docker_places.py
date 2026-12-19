# ruff: noqa: TRY003, DOC501
"""Tests for what tells one anonymous volume from another (the container that mounts it), how a
daemon says a volume was named by Docker (a label, not the shape of a name), and how a container
that joins another's network finds it (an id, an exact name, or a prefix of one id).

Each mechanism has a sabotage test: the same check runs against the real code (green) and against
the code with the mechanism removed, which must be red and say what read as clean.
"""

from __future__ import annotations

import unittest
from collections.abc import Callable, Mapping, Sequence
from unittest import mock

import host_roundtrip_probe as probe
from test_host_roundtrip_docker import (
    Daemon,
    FailOpenError,
    container,
    layer,
    names,
)
from test_host_roundtrip_docker_equal_hosts import (
    host_config_of,
    joined,
    mount_of,
    networks,
    random_name,
)


def two_like_containers(first: str, second: str, image: str = "registry.example/app:1") -> Daemon:
    """A host with web-a and web-b of one image, each mounting an anonymous volume at /data; the
    first holds `first` and the second `second`."""
    daemon = Daemon(
        containers=[
            container("web-a", image=image, mounts=[mount_of(random_name("a"))]),
            container("web-b", image=image, mounts=[mount_of(random_name("b"))]),
        ]
    )
    daemon.volume(random_name("a"), {"data": first})
    daemon.volume(random_name("b"), {"data": second})
    return daemon


def check_swapped_volumes_of_like_containers_are_seen() -> None:
    """Two containers of one image that mount one path, their volumes' contents swapped, differ."""
    found = names(two_like_containers("one", "two"), two_like_containers("two", "one"))
    if not found:
        raise FailOpenError("fail-open: volumes swapped between two like containers read as clean")


class MountingContainerTest(unittest.TestCase):
    def test_volumes_swapped_between_two_like_containers_are_named(self) -> None:
        check_swapped_volumes_of_like_containers_are_seen()
        found = names(two_like_containers("one", "two"), two_like_containers("two", "one"))
        self.assertTrue(all(name.startswith("volume:anonymous#") for name in found))

    def test_the_same_two_hosts_read_clean(self) -> None:
        self.assertEqual(
            names(two_like_containers("one", "two"), two_like_containers("one", "two")), []
        )

    def test_the_place_names_the_container_and_a_generated_name_its_group(self) -> None:
        daemon = Daemon(
            containers=[
                container("quirky_turing", mounts=[mount_of(random_name("a"))]),
                container("web", mounts=[mount_of(random_name("b"), "/web")]),
            ]
        )
        targets = probe.container_targets(daemon.containers)
        places = probe.mounted_by(daemon.containers, targets)
        self.assertEqual(places[random_name("b")], ["registry.example/app:1@/web@web"])
        self.assertIn("@container:unnamed_image=", " ".join(places[random_name("a")]))
        self.assertNotIn("quirky_turing", " ".join(places[random_name("a")]))

    def test_two_generated_names_of_one_thing_still_read_clean(self) -> None:
        def host(name: str) -> Daemon:
            daemon = Daemon(containers=[container(name, mounts=[mount_of(random_name("a"))])])
            daemon.volume(random_name("a"), {"data": "x"})
            return daemon

        self.assertEqual(names(host("quirky_turing"), host("sleepy_hopper")), [])

    def test_sabotage_a_place_that_is_the_image_and_destination_only_is_red(self) -> None:
        real = probe.mounted_by

        def without_container(
            containers: Sequence[object], targets: Mapping[str, str] | None = None
        ) -> dict[str, list[str]]:
            return {
                name: sorted(place.rsplit("@", 1)[0] for place in places)
                for name, places in real(containers, targets).items()
            }

        with (
            mock.patch.object(probe, "mounted_by", without_container),
            self.assertRaisesRegex(FailOpenError, "swapped between two like containers"),
        ):
            check_swapped_volumes_of_like_containers_are_seen()


def named_with_compose_labels(letter: str) -> Daemon:
    """A host with a volume a compose project made, named with 64 hexadecimal digits."""
    daemon = Daemon()
    daemon.volume(random_name(letter), {"f": "1"}, project="shop")
    return daemon


def check_a_compose_volume_with_a_made_up_looking_name_is_named() -> None:
    """A volume with a compose label and a name of 64 hexadecimal digits is a named volume: its
    rename is seen, and it is not one of the anonymous."""
    state = layer(named_with_compose_labels("a"))
    if f"volume:{random_name('a')}" not in state:
        raise FailOpenError(f"fail-open: a compose volume read as {sorted(state)}")
    found = names(named_with_compose_labels("a"), named_with_compose_labels("b"))
    if not found:
        raise FailOpenError("fail-open: a compose volume that was renamed read as clean")


class AnonymousLabelTest(unittest.TestCase):
    def test_a_compose_volume_with_a_made_up_looking_name_is_named(self) -> None:
        check_a_compose_volume_with_a_made_up_looking_name_is_named()

    def test_the_label_decides_whatever_the_name_is(self) -> None:
        daemon = Daemon()
        daemon.volume("tmp-volume", {"f": "1"})
        record = daemon.volumes[0]
        record["Labels"] = {probe.ANONYMOUS_LABEL: ""}
        state = layer(daemon)
        self.assertIn("volume:anonymous#1", state)
        self.assertNotIn("volume:tmp-volume", state)

    def test_a_long_name_with_other_labels_and_no_anonymous_label_is_named(self) -> None:
        daemon = Daemon()
        daemon.volume(random_name("a"), {"f": "1"})
        daemon.volumes[0]["Labels"] = {"owner": "someone"}
        self.assertIn(f"volume:{random_name('a')}", layer(daemon))

    def test_a_record_with_no_labels_is_told_by_the_shape_of_its_name(self) -> None:
        def host(letter: str) -> Daemon:
            daemon = Daemon()
            daemon.volume(random_name(letter), {"f": "1"}, label_provided=False)
            return daemon

        self.assertIsNone(host("a").volumes[0]["Labels"])
        self.assertEqual(names(host("a"), host("b")), [])
        self.assertIn("volume:anonymous#1", layer(host("a")))
        named = Daemon()
        named.volume("data", {"f": "1"}, label_provided=False)
        self.assertIn("volume:data", layer(named))

    def test_a_mount_or_a_bind_of_a_labelled_volume_follows_the_record(self) -> None:
        kinds = {random_name("a"): False, "tmp-volume": True}
        self.assertEqual(probe.mount_form(mount_of(random_name("a")), kinds)[3], random_name("a"))
        self.assertEqual(probe.mount_form(mount_of("tmp-volume"), kinds)[3], "anonymous")
        self.assertEqual(probe.bind_form(f"{random_name('a')}:/d", kinds), f"{random_name('a')}:/d")
        self.assertEqual(probe.bind_form("tmp-volume:/d", kinds), "anonymous:/d")
        self.assertEqual(probe.mount_form(mount_of(random_name("b")), kinds)[3], "anonymous")

    def test_sabotage_a_volume_told_by_its_name_alone_is_red(self) -> None:
        def by_name(record: object) -> bool:
            return (
                probe.ANONYMOUS_VOLUME.fullmatch(probe.token(probe.dig(record, "Name"), ""))
                is not None
            )

        with (
            mock.patch.object(probe, "is_anonymous", by_name),
            self.assertRaisesRegex(FailOpenError, "a compose volume read as"),
        ):
            check_a_compose_volume_with_a_made_up_looking_name_is_named()


FIRST = "ab" * 32
SECOND = "ab" * 6 + "cd" * 26


def joining(target_id: str, other_id: str | None = None, mode: str | None = None) -> Daemon:
    """A proxy (and maybe another container whose id shares its first digits) and a web that
    joins its network as `container:<mode>`."""
    proxy = container("proxy")
    proxy["Id"] = FIRST
    members = [proxy, joined("web", "proxy", target_id)]
    if other_id is not None:
        other = container("other")
        other["Id"] = other_id
        members.append(other)
    daemon = Daemon(containers=members, networks=networks())
    if mode is not None:
        host_config_of(members[1])["NetworkMode"] = mode
    return daemon


REFUSED: tuple[tuple[str, Callable[[], Daemon]], ...] = (
    ("a prefix of two ids", lambda: joining(FIRST, SECOND, "container:" + "ab" * 6)),
    ("a prefix of eleven digits", lambda: joining(FIRST, None, "container:" + "ab" * 5 + "a")),
    ("a hexadecimal prefix of a name", lambda: hex_named_target()),
    ("a name that is a prefix of a name", lambda: joining(FIRST, None, "container:pro")),
    ("an id that is not listed", lambda: joining(FIRST, None, "container:" + "ef" * 32)),
)


def hex_named_target() -> Daemon:
    """A container whose name is made of hexadecimal digits, joined by the start of that name."""
    target = container("deadbeefcafe01")
    target["Id"] = "12" * 32
    return Daemon(
        containers=[target, container("web", network_mode="container:deadbeefcafe")],
        networks=networks(),
    )


def check_only_an_id_or_an_exact_name_resolves() -> None:
    """Fail unless each looser way of naming the target is refused."""
    for what, make in REFUSED:
        try:
            state = layer(make())
        except probe.CaptureError:
            continue
        raise FailOpenError(f"fail-open: {what} read as {sorted(state)[:3]}")


class JoinedNetworkTest(unittest.TestCase):
    def test_only_an_id_or_an_exact_name_resolves(self) -> None:
        check_only_an_id_or_an_exact_name_resolves()

    def test_a_full_id_an_exact_name_and_a_unique_prefix_of_twelve_resolve(self) -> None:
        for mode in (FIRST, "proxy", "ab" * 6):
            state = layer(joining(FIRST, None, f"container:{mode}"))
            self.assertIn("container:web", state, mode)
        same = [
            layer(joining(FIRST, None, f"container:{mode}"))["container:web"]
            for mode in (FIRST, "proxy", "ab" * 6)
        ]
        self.assertEqual(len(set(same)), 1)

    def test_a_prefix_of_one_id_when_another_id_starts_otherwise_resolves(self) -> None:
        other = "cd" * 32
        self.assertIn("container:web", layer(joining(FIRST, other, "container:" + "ab" * 6)))

    def test_sabotage_a_lookup_that_takes_the_first_match_of_any_key_is_red(self) -> None:
        def lenient(record: object, targets: Mapping[str, str]) -> str:
            mode = probe.dig(record, "HostConfig", "NetworkMode")
            if not isinstance(mode, str) or not mode.startswith("container:"):
                return str(mode)
            wanted = mode[len("container:") :]
            for ref, what in targets.items():
                if ref.removeprefix(probe.NAME_KEY).startswith(wanted):
                    return f"container:{what}"
            raise probe.CaptureError("not listed")

        with (
            mock.patch.object(probe, "network_mode", lenient),
            self.assertRaisesRegex(FailOpenError, "a prefix of two ids read as"),
        ):
            check_only_an_id_or_an_exact_name_resolves()


if __name__ == "__main__":
    unittest.main()
