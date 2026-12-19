"""Tests of the package-world reading: a repository that moves between the two containers.

What must hold: when every difference is a package the repository moved between the two containers
(the returned container holds it as its first apply left it, the control holds another version) and
that package's own files, the result is `not proven` with the class `world moved`, red, never clean;
in every other case, a package the newer release upgraded and the return left upgraded, one
difference unexplained, a control that cannot be asked, the result stays a leftover.
"""

from __future__ import annotations

import json
import unittest
from collections.abc import Mapping, Sequence

import host_roundtrip as rt
import host_roundtrip_guard as guard
import host_roundtrip_world as world
from test_host_roundtrip import FakeEngine, FakeRunner, complete_state, make_runner

PACKAGE = "package:containerd.io:amd64"
BINARY = "file:/usr/bin/containerd"
DOC = "file:/usr/share/doc/containerd.io/changelog.Debian.gz"
MD5 = "file:/var/lib/dpkg/info/containerd.io.md5sums"
STATUS = "file:/var/lib/dpkg/status"
STATUS_OLD = "file:/var/lib/dpkg/status-old"
OWNED = frozenset({"/usr/bin/containerd", "/usr/share/doc/containerd.io/changelog.Debian.gz"})
SHAPED = (BINARY, DOC, MD5, STATUS, STATUS_OLD)


def hold(version: str, mark: str) -> dict[str, str]:
    """The package at a version and the files whose content that version decides."""
    files = {name: f"file 0644 0:0 9 sha256={mark}{name[-6:]}" for name in SHAPED}
    return {PACKAGE: version, **files}


def run(
    states: Sequence[Mapping[str, str]],
    owned: frozenset[str] | None = OWNED,
    runner: type[FakeRunner] = FakeRunner,
) -> tuple[rt.Result, FakeEngine]:
    """Run the round trip over scripted captures: first, second, third, then the control."""
    engine = FakeEngine([complete_state(state) for state in states])
    engine.owned = owned
    return make_runner(engine, runner).run(), engine


class MovedTest(unittest.TestCase):
    OLD, NEW = "2.4.2-4", "2.4.3-1"

    def incident(self) -> tuple[rt.Result, FakeEngine]:
        """The returned container holds what its first apply installed; the control got a release
        the repository published after."""
        held = hold(self.OLD, "a")
        return run([held, held, held, hold(self.NEW, "b")])

    def test_a_repository_that_moved_between_the_containers_is_not_proven_and_not_a_leftover(
        self,
    ) -> None:
        result, engine = self.incident()
        self.assertEqual(rt.NOT_PROVEN, result.verdict)
        self.assertEqual(rt.EXIT_NOT_PROVEN, result.exit_code)
        self.assertEqual(guard.CLASS_WORLD_MOVED, result.failure_class)
        self.assertEqual(
            "package world moved: containerd.io:amd64 2.4.2-4 (returned) / 2.4.3-1 (control)",
            result.reason,
        )
        self.assertEqual(
            len(SHAPED) + 1, len(result.differences), "the differences stay in the result"
        )
        self.assertEqual(["dpkg -L containerd.io:amd64"], [e for e in engine.events if "dpkg" in e])

    def test_the_file_and_the_text_say_the_package_and_its_versions_only(self) -> None:
        result, _ = self.incident()
        document = json.loads(rt.result_json(result))
        self.assertEqual(
            [{"package": "containerd.io:amd64", "returned": self.OLD, "control": self.NEW}],
            document["world_moved"],
        )
        self.assertEqual("world moved", document["failure_class"])
        self.assertIn("failure class: world moved", rt.runner_lines(result))
        self.assertIn(f"not proven: {result.reason}", rt.render(result))

    def test_a_result_with_no_move_says_so_in_the_file(self) -> None:
        held = hold(self.OLD, "a")
        result, _ = run([held, held, held, held])
        self.assertEqual([], json.loads(rt.result_json(result))["world_moved"])
        self.assertEqual(rt.CLEAN, result.verdict)

    def test_the_reading_is_made_before_the_canary_pass_begins(self) -> None:
        seen: list[str] = []

        class Watching(FakeRunner):
            def canary_pass(self, name: str, states: list[rt.State]) -> None:
                seen.append(self.result.not_proven)

        held = hold(self.OLD, "a")
        run([held, held, held, hold(self.NEW, "b")], runner=Watching)
        self.assertEqual(["package world moved: "], [text[:21] for text in seen])


class StaysLeftoverTest(unittest.TestCase):
    """Each of these must read `leftover`: the fix may only ever add a not-proven reading."""

    def leftover(self, states: Sequence[Mapping[str, str]], **kwargs: object) -> rt.Result:
        owned = kwargs.get("owned", OWNED)
        result, _ = run(states, owned=owned if isinstance(owned, frozenset) else None)
        self.assertEqual(rt.LEFTOVER, result.verdict, result.reason)
        self.assertEqual(guard.CLASS_LEFTOVER, result.failure_class)
        self.assertEqual(rt.EXIT_LEFTOVER, result.exit_code)
        self.assertEqual([], result.world_moved)
        return result

    def test_a_package_the_newer_release_upgraded_and_the_return_left_upgraded(self) -> None:
        old, new = hold("1", "a"), hold("2", "b")
        self.leftover([old, new, new, old])

    def test_the_same_with_the_control_at_a_third_version(self) -> None:
        old, new = hold("1", "a"), hold("2", "b")
        self.leftover([old, new, new, hold("3", "c")])

    def test_a_moved_package_with_one_difference_nothing_explains(self) -> None:
        held = hold("1", "a")
        extra = {"unit:odd.service": "enabled-state=enabled"}
        self.leftover([held, held, {**held, **extra}, hold("2", "b")])

    def test_a_file_of_the_package_that_the_round_trip_itself_changed(self) -> None:
        first, control = hold("1", "a"), hold("2", "b")
        third = {**first, BINARY: "file 0755 0:0 9 sha256=left-by-the-return"}
        self.leftover([first, first, third, control])

    def test_the_same_when_the_package_alone_differs_and_no_file_does(self) -> None:
        # A package with no file of its own that moved: only its version differs. The newer
        # release upgraded it and the return left it there, so it is a leftover.
        held = {PACKAGE: "1"}
        self.leftover([held, {PACKAGE: "2"}, {PACKAGE: "2"}, held])

    def test_a_file_the_package_does_not_own(self) -> None:
        # The returned container holds the file as its first apply left it; the control holds
        # another, and nothing of the moved package accounts for that.
        held = hold("1", "a")
        before = {"file:/etc/other": "file 0644 0:0 1 sha256=x"}
        after = {"file:/etc/other": "file 0644 0:0 1 sha256=y"}
        self.leftover(
            [
                {**held, **before},
                {**held, **before},
                {**held, **before},
                {**hold("2", "b"), **after},
            ]
        )

    def test_a_control_that_cannot_say_what_the_package_owns(self) -> None:
        held = hold("1", "a")
        self.leftover([held, held, held, hold("2", "b")], owned=None)

    def test_a_package_the_return_left_behind_beside_a_moved_one(self) -> None:
        held = hold("1", "a")
        left = {"package:tool:amd64": "1", "file:/usr/bin/tool": "file 0755 0:0 1 sha256=t"}
        self.leftover([held, {**held, **left}, {**held, **left}, hold("2", "b")])

    def test_a_package_on_one_side_only(self) -> None:
        held = hold("1", "a")
        control = {name: value for name, value in hold("2", "b").items() if name != PACKAGE}
        self.leftover([held, held, held, control])

    def test_dpkg_status_that_the_return_changed(self) -> None:
        first, control = hold("1", "a"), hold("2", "b")
        third = {**first, STATUS: "file 0644 0:0 9 sha256=changed-by-the-return"}
        self.leftover([first, first, third, control])


class DecisionTest(unittest.TestCase):
    """The pure decision, without a run."""

    def files(self, *paths: str) -> object:
        return lambda packages: frozenset(paths)

    def test_a_package_the_round_trip_changed_is_not_a_move(self) -> None:
        first = {PACKAGE: "1"}
        found = world.moved_packages(first, [(PACKAGE, "2", "3")])
        self.assertEqual([], found)

    def test_a_package_held_at_its_first_version_is_a_move(self) -> None:
        found = world.moved_packages({PACKAGE: "1"}, [(PACKAGE, "1", "2")])
        self.assertEqual([world.Moved("containerd.io:amd64", "1", "2")], found)

    def test_bookkeeping_is_the_packages_own_files_and_dpkg_status_only(self) -> None:
        moved = [world.Moved("python3", "1", "2"), world.Moved("libx:amd64", "1", "2")]
        for path in (
            "/var/lib/dpkg/status",
            "/var/lib/dpkg/status-old",
            "/var/lib/dpkg/info/python3.md5sums",
            "/var/lib/dpkg/info/libx:amd64.list",
            "/var/lib/dpkg/info/libx.shlibs",
        ):
            with self.subTest(path=path):
                self.assertTrue(world.bookkeeping(path, moved))
        for path in (
            "/var/lib/dpkg/info/python3.11.list",
            "/var/lib/dpkg/info/python3.11.md5sums",
            "/var/lib/dpkg/info/python3-minimal.list",
            "/var/lib/dpkg/info/other.list",
            "/var/lib/dpkg/available",
            "/etc/dpkg/status",
        ):
            with self.subTest(path=path):
                self.assertFalse(world.bookkeeping(path, moved))

    def test_a_difference_missing_on_one_side_is_never_explained(self) -> None:
        packages = [world.Moved("containerd.io:amd64", "1", "2")]
        for pair in (
            ("file:/usr/bin/containerd", "x", None),
            ("file:/usr/bin/containerd", None, "x"),
        ):
            with self.subTest(pair=pair):
                differences = [(PACKAGE, "1", "2"), pair]
                first = {PACKAGE: "1", "file:/usr/bin/containerd": "x"}
                self.assertFalse(world.explained(first, differences, packages, OWNED))


if __name__ == "__main__":
    unittest.main()
