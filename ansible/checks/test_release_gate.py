"""Tests for release_gate.py: which hosts a release reaches, which wait, and the proof of each rule.

Each scenario is a Scenario: it builds a world (a throwaway repository standing for main, with host
tags, and the answers GitHub would give), runs the gate, and says whether the gate did the right
thing. The sabotage tests break one mechanism at a time and require the scenarios that rest on it to
turn red, then require every scenario green again on the real code. See release_gate.md.
"""

from __future__ import annotations

import contextlib
import io
import re
import shutil
import tempfile
import unittest
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass, field, replace
from pathlib import Path
from unittest import mock

import release_cut as rc
import release_gate as rg
from test_release_select import Repository
from test_risk_class import LIST_TEXT, NEVER_TEXT
from test_risk_class_host import BASE_FILES, LOCKED_ALPHA

T1, T2, T3, T4, T5 = (f"2026-12-0{n}T10:00:00+00:00" for n in (1, 2, 3, 4, 5))
STRANGER = rg.Identity("someone-else", 999001, "User")
ACTIONS_BOT = rg.Identity("github-actions[bot]", 41898282, "Bot")
OWNER = rg.OWNER_ACCOUNTS[0]
OTHER_OWNER = rg.OWNER_ACCOUNTS[1]
DELIVERED = rc.Delivered(
    routes={"edge1": "pull", "db1": "pull", "demo1": "push", "app1": "pull"},
    excluded={"mx1": "excluded by rule"},
    not_enrolled={"micros1": "not enrolled"},
)
CLASSES = {"edge1": "proof", "db1": "unprovable", "demo1": "proof", "app1": "proof"}
IPV4 = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
Raw = Mapping[str, object]


class World:
    """A repository standing for main: c1 <- c2 <- c3 <- c4, origin/main at c4.

    edge1 is tagged on c1 and db1 on c2; app1's only tag is on a commit main does not contain; demo1
    has no tag. So edge1's range is c2..c4 and db1's is c3..c4: c3 is in both.
    """

    def __init__(self, root: Path) -> None:
        root.mkdir(parents=True, exist_ok=True)
        self.root = root
        repo = Repository(root)
        self.repo = repo
        self.c1 = repo.commit({"f.txt": "1\n"}, T1)
        self.c2 = repo.commit({"f.txt": "2\n"}, T2)
        self.c3 = repo.commit({"f.txt": "3\n"}, T3)
        self.c4 = repo.commit({"f.txt": "4\n"}, T4)
        repo.git("checkout", "-q", "-b", "side", self.c1)
        self.side = repo.commit({"side.txt": "s\n"}, T5)
        repo.git("checkout", "-q", "main")
        repo.tag("edge1/2026.12.01.1", self.c1, annotated=True)
        repo.tag("db1/2026.12.01.1", self.c2, annotated=True)
        repo.tag("app1/2026.12.01.1", self.side, annotated=True)
        repo.git("update-ref", rc.MAIN_TIP_REF, self.c4)

    def copy_to(self, root: Path) -> World:
        shutil.copytree(self.root, root, symlinks=True, dirs_exist_ok=True)
        copy = World.__new__(World)
        copy.root = root
        copy.repo = Repository.__new__(Repository)
        copy.repo.root = root
        copy.c1, copy.c2, copy.c3, copy.c4, copy.side = (
            self.c1,
            self.c2,
            self.c3,
            self.c4,
            self.side,
        )
        return copy


def person(who: rg.Identity) -> dict[str, object]:
    return {"login": who.login, "id": who.id, "type": who.type}


@dataclass(frozen=True)
class Review:
    who: rg.Identity
    state: str = "APPROVED"
    commit: str | None = None


@dataclass(frozen=True)
class Spec:
    """What GitHub says of one commit's pull request. The default is a good merge."""

    number: int
    listed: bool = True
    merged: bool = True
    base: str = "main"
    merge_commit: str | None = None
    merged_by: object = field(default_factory=lambda: person(OWNER))
    reviews: object = ()
    unreadable: tuple[str, ...] = ()

    @property
    def head(self) -> str:
        return f"head-{self.number}"

    def payloads(self, repo: str, sha: str) -> dict[str, object]:
        pull: dict[str, object] = {
            "number": self.number,
            "merged_at": "2026-12-02T10:00:00Z" if self.merged else None,
            "base": {"ref": self.base},
            "merge_commit_sha": self.merge_commit or sha,
            "merged_by": self.merged_by,
            "head": {"sha": self.head},
        }
        listing: object = [pull] if self.listed else []
        reviews: object = self.reviews
        if isinstance(reviews, tuple):
            reviews = [
                {"user": person(r.who), "state": r.state, "commit_id": r.commit or self.head}
                for r in reviews
            ]
        return {
            rg.commit_pulls_path(repo, sha): listing,
            rg.pull_path(repo, self.number): pull,
            rg.reviews_path(repo, self.number): reviews,
        }


GOOD_REVIEWS = (Review(rg.REVIEWER_APP),)
Edit = Callable[[Spec], Spec]


class FakeAnswers:
    """The answers GitHub would give, by path. A path that is not there is unreadable."""

    def __init__(self, payloads: Mapping[str, object], broken: Sequence[str] = ()) -> None:
        self.payloads = dict(payloads)
        self.broken = set(broken)
        self.asked: list[str] = []

    def _read(self, path: str) -> object:
        self.asked.append(path)
        if path in self.broken or path not in self.payloads:
            message = f"{path} cannot be read"
            raise rg.Unreadable(message)
        return self.payloads[path]

    def get_object(self, path: str) -> object:
        return self._read(path)

    def get_list(self, path: str) -> object:
        return self._read(path)


def answers_for(world: World, edits: Mapping[str, Edit] | None = None) -> FakeAnswers:
    """Good answers for c2, c3 and c4, with ``edits`` (by commit name) applied on top."""
    payloads: dict[str, object] = {}
    broken: list[str] = []
    for number, name in ((2, "c2"), (3, "c3"), (4, "c4")):
        spec = Spec(number, reviews=GOOD_REVIEWS)
        if name == "c4":
            spec = replace(spec, merged_by=person(rg.AGENT_APP), reviews=(Review(OTHER_OWNER),))
        if edits and name in edits:
            spec = edits[name](spec)
        sha = getattr(world, name)
        payloads.update(spec.payloads(rg.REPOSITORY, sha))
        broken += [rg.pull_path(rg.REPOSITORY, number)] * ("pull" in spec.unreadable)
        broken += [rg.reviews_path(rg.REPOSITORY, number)] * ("reviews" in spec.unreadable)
        broken += [rg.commit_pulls_path(rg.REPOSITORY, sha)] * ("list" in spec.unreadable)
    return FakeAnswers(payloads, broken)


def fixed_classes(
    classes: Mapping[str, str] = CLASSES,
) -> Callable[[Path, Sequence[str], str, str], Mapping[str, str]]:
    def classify(root: Path, hosts: Sequence[str], base: str, target: str) -> Mapping[str, str]:
        return {host: classes[host] for host in hosts}

    return classify


def run_split(
    world: World,
    answers: FakeAnswers | None = None,
    *,
    window: str = rg.DAY,
    target: str | None = None,
    ref: str = rc.MAIN_REF,
    delivered: rc.Delivered = DELIVERED,
    classes: Mapping[str, str] = CLASSES,
) -> rg.Split:
    return rg.split(
        world.root,
        delivered,
        target or world.c4,
        ref,
        window,
        answers or answers_for(world),
        fixed_classes(classes),
    )


@dataclass(frozen=True)
class Scenario:
    """One behaviour the gate must have. ``run`` returns None when the gate did right."""

    label: str
    run: Callable[[World], str | None]


def expect_held(label: str, edit: Edit, commit: str = "c3", host: str = "edge1") -> Scenario:
    def run(world: World) -> str | None:
        done = run_split(world, answers_for(world, {commit: edit}))
        if host in done.held_hosts and host not in done.routine_hosts:
            return None
        return f"{label}: {host} was not held ({done.render_hosts()})"

    return Scenario(label, run)


def expect_later(label: str) -> Scenario:
    def run(world: World) -> str | None:
        done = run_split(world, window=rg.NIGHT)
        return None if "db1" in done.later_hosts else f"{label}: db1 was not left for the day run"

    return Scenario(label, run)


def expect_routine(label: str, host: str, window: str = rg.DAY) -> Scenario:
    def run(world: World) -> str | None:
        done = run_split(world, window=window)
        return None if host in done.routine_hosts else f"{label}: {host} was not routine"

    return Scenario(label, run)


def expect_refused(label: str, **changes: object) -> Scenario:
    def run(world: World) -> str | None:
        try:
            done = run_split(world, **changes)  # type: ignore[arg-type]
        except rg.GateRefused:
            return None
        return f"{label}: not refused, and it listed {done.render_hosts()}"

    return Scenario(label, run)


def expect_no_empty_value(label: str) -> Scenario:
    def run(world: World) -> str | None:
        done = run_split(world, window=rg.DAY, classes=CLASSES)
        every_host_held = replace(done, decisions=tuple(held(d) for d in done.decisions))
        for line in every_host_held.render().splitlines():
            key, _, value = line.partition("=")
            if value == "":
                return f"{label}: {key} printed an empty value"
        if "routine_hosts=none" not in every_host_held.render().splitlines():
            return f"{label}: the empty routine list was not the word none"
        return None

    return Scenario(label, run)


def held(decision: rg.HostDecision) -> rg.HostDecision:
    return replace(decision, place=rg.HELD, reason="forced for the test")


def tag_cut_after_wait(world: World, tmp: Path) -> str | None:
    copy = world.copy_to(Path(tempfile.mkdtemp(dir=tmp)) / "after")
    first = run_split(copy)
    held_tags = first.held_tags()
    copy.repo.tag("app1/2026.12.02.1", copy.c3, annotated=True)
    try:
        rg.recheck(copy.root, DELIVERED, copy.c4, rc.MAIN_REF, held_tags)
    except rg.GateRefused:
        return None
    return "recheck: a held host's tag changed and the recheck did not refuse"


def merger_cases() -> list[Scenario]:
    stranger = person(STRANGER)
    return [
        expect_held("merger is a stranger", lambda s: replace(s, merged_by=stranger)),
        expect_held(
            "merger is github-actions[bot]", lambda s: replace(s, merged_by=person(ACTIONS_BOT))
        ),
        expect_held(
            "merger has the owner's login and another id",
            lambda s: replace(s, merged_by={**person(OWNER), "id": 5}),
        ),
        expect_held(
            "merger has the agent App's login and type User",
            lambda s: replace(s, merged_by={**person(rg.AGENT_APP), "type": "User"}),
        ),
    ]


def approver_cases() -> list[Scenario]:
    return [
        expect_held("no review at all", lambda s: replace(s, reviews=())),
        expect_held(
            "approved only by github-actions[bot]",
            lambda s: replace(s, reviews=(Review(ACTIONS_BOT),)),
        ),
        expect_held(
            "approved only by a stranger", lambda s: replace(s, reviews=(Review(STRANGER),))
        ),
        expect_held(
            "reviewer App's login with another id",
            lambda s: replace(s, reviews=(Review(replace(rg.REVIEWER_APP, id=7)),)),
        ),
        expect_held(
            "reviewer App approved an older head",
            lambda s: replace(s, reviews=(Review(rg.REVIEWER_APP, commit="older"),)),
        ),
        expect_held(
            "approval dismissed afterwards",
            lambda s: replace(
                s,
                reviews=(Review(rg.REVIEWER_APP), Review(rg.REVIEWER_APP, state="DISMISSED")),
            ),
        ),
        expect_held(
            "approval withdrawn by a later change request",
            lambda s: replace(
                s,
                reviews=(
                    Review(rg.REVIEWER_APP),
                    Review(rg.REVIEWER_APP, state="CHANGES_REQUESTED"),
                ),
            ),
        ),
    ]


def pull_request_cases() -> list[Scenario]:
    return [
        expect_held(
            "a direct push: no pull request lists the commit", lambda s: replace(s, listed=False)
        ),
        expect_held("the pull request was never merged", lambda s: replace(s, merged=False)),
        expect_held(
            "the pull request merged into another branch", lambda s: replace(s, base="dev")
        ),
        expect_held(
            "the pull request's merge commit is another commit",
            lambda s: replace(s, merge_commit="f" * 40),
        ),
    ]


def unreadable_cases() -> list[Scenario]:
    return [
        expect_held(
            "the list of pull requests cannot be read", lambda s: replace(s, unreadable=("list",))
        ),
        expect_held("the pull request cannot be read", lambda s: replace(s, unreadable=("pull",))),
        expect_held("the reviews cannot be read", lambda s: replace(s, unreadable=("reviews",))),
        expect_held("merged_by is a string", lambda s: replace(s, merged_by="the owner")),
        expect_held("no merger recorded", lambda s: replace(s, merged_by=None)),
        expect_held(
            "the reviews are not a list", lambda s: replace(s, reviews={"state": "APPROVED"})
        ),
        expect_held("a review has no user", lambda s: replace(s, reviews=[{"state": "APPROVED"}])),
        expect_held(
            "the merger's id is a boolean",
            lambda s: replace(s, merged_by={**person(OWNER), "id": True}),
        ),
    ]


def untagged_cases() -> list[Scenario]:
    def untagged(world: World) -> str | None:
        done = run_split(world)
        ok = "demo1" in done.held_hosts and "app1" in done.held_hosts
        return None if ok else f"untagged or forged-tag host not held ({done.render_hosts()})"

    return [
        Scenario("a host with no tag, and one whose only tag is not on main, are held", untagged)
    ]


def window_cases() -> list[Scenario]:
    return [
        expect_later("night: a range that is not proven returnable is left for the day"),
        expect_routine("day: any class is routine", "db1", rg.DAY),
        expect_routine("night: a proof range is routine", "edge1", rg.NIGHT),
    ]


def target_cases() -> list[Scenario]:
    def at(attr: str) -> Callable[[World], str | None]:
        def run(world: World) -> str | None:
            try:
                run_split(world, target=getattr(world, attr))
            except rg.GateRefused:
                return None
            return f"target {attr} was accepted, and is not main's tip"

        return run

    return [
        Scenario("a target older than main's tip is refused", at("c3")),
        Scenario("a target on another branch is refused", at("side")),
        expect_refused("a ref other than main is refused", ref="refs/heads/other"),
        expect_refused("a tag ref is refused", ref="refs/tags/edge1/2026.12.01.1"),
    ]


def forbidden_host_cases() -> list[Scenario]:
    with_mx1 = rc.Delivered({**DELIVERED.routes, "mx1": "pull"}, {}, DELIVERED.not_enrolled)
    with_micros1 = rc.Delivered({**DELIVERED.routes, "micros1": "pull"}, DELIVERED.excluded, {})
    return [
        expect_refused(
            "mx1 among the delivered hosts", delivered=with_mx1, classes={**CLASSES, "mx1": "proof"}
        ),
        expect_refused(
            "micros1 among the delivered hosts",
            delivered=with_micros1,
            classes={**CLASSES, "micros1": "proof"},
        ),
    ]


def mechanism_table(
    world_tmp: Path,
) -> dict[str, tuple[list[Scenario], Callable[[], AbstractContextManager[None]]]]:
    def tag_scenario(world: World) -> str | None:
        return tag_cut_after_wait(world, world_tmp)

    return {
        "the empty list is the word none": (
            [expect_no_empty_value("an empty list")],
            break_empty_list,
        ),
        "github-actions[bot] never approves": (
            [
                expect_held(
                    "approved only by github-actions[bot]",
                    lambda s: replace(s, reviews=(Review(ACTIONS_BOT),)),
                )
            ],
            break_actions_bot,
        ),
        "only the owner and the agent App merge": (merger_cases(), break_merger),
        "only the reviewer App and the owner approve": (
            [
                c
                for c in approver_cases()
                if "stranger" in c.label or "login with another id" in c.label
            ],
            break_approver,
        ),
        "a pull request needs a standing approval": (
            [c for c in approver_cases() if c.label == "no review at all"],
            break_no_approval,
        ),
        "an approval must be of the head that merged": (
            [c for c in approver_cases() if "older head" in c.label],
            break_head,
        ),
        "a later dismissal ends an approval": (
            [c for c in approver_cases() if "dismissed" in c.label or "withdrawn" in c.label],
            break_latest,
        ),
        "a commit needs a merged pull request into main": (pull_request_cases(), break_direct_push),
        "an untagged host is held": (untagged_cases(), break_untagged),
        "an answer that cannot be read holds the host": (unreadable_cases(), break_unreadable),
        "night carries only proven returnable ranges": (
            [expect_later("night: a range that is not proven returnable is left for the day")],
            break_night,
        ),
        "mx1 and micros1 never appear": (forbidden_host_cases(), break_forbidden),
        "the target must be main's tip": (target_cases(), break_target),
        "a held host's tag change refuses the recheck": (
            [Scenario("tag cut after the wait", tag_scenario)],
            break_recheck,
        ),
    }


@contextlib.contextmanager
def break_empty_list() -> Iterator[None]:
    with mock.patch.object(rg, "render_list", lambda names: ",".join(names)):
        yield


@contextlib.contextmanager
def break_actions_bot() -> Iterator[None]:
    with mock.patch.object(rg, "APPROVERS", rg.APPROVERS | {ACTIONS_BOT}):
        yield


@contextlib.contextmanager
def break_merger() -> Iterator[None]:
    with mock.patch.object(rg, "trusted_merger", lambda who: True):
        yield


@contextlib.contextmanager
def break_approver() -> Iterator[None]:
    with mock.patch.object(rg, "trusted_approver", lambda who: True):
        yield


@contextlib.contextmanager
def break_no_approval() -> Iterator[None]:
    with mock.patch.object(
        rg.MergeReader, "_approved", staticmethod(lambda reviews, head, what: True)
    ):
        yield


@contextlib.contextmanager
def break_head() -> Iterator[None]:
    with mock.patch.object(rg, "approval_is_current", lambda commit, head: True):
        yield


@contextlib.contextmanager
def break_latest() -> Iterator[None]:
    with mock.patch.object(rg, "DECIDING_STATES", frozenset({"APPROVED"})):
        yield


def _lenient(*kinds: type[rg.Held]) -> Callable[[rg.MergeReader, str], None]:
    original = rg.MergeReader.check_commit

    def check(self: rg.MergeReader, sha: str) -> None:
        try:
            original(self, sha)
        except kinds:
            return

    return check


@contextlib.contextmanager
def break_direct_push() -> Iterator[None]:
    with mock.patch.object(rg.MergeReader, "check_commit", _lenient(rg.DirectPush)):
        yield


@contextlib.contextmanager
def break_unreadable() -> Iterator[None]:
    with mock.patch.object(rg.MergeReader, "check_commit", _lenient(rg.Unreadable)):
        yield


@contextlib.contextmanager
def break_untagged() -> Iterator[None]:
    with mock.patch.object(rg, "tag_base", lambda root, host, history: (history[0], "")):
        yield


@contextlib.contextmanager
def break_night() -> Iterator[None]:
    with mock.patch.object(rg, "RETURNABLE", rg.RETURNABLE | {"unprovable"}):
        yield


@contextlib.contextmanager
def break_forbidden() -> Iterator[None]:
    with mock.patch.object(rg, "refuse_forbidden_hosts", lambda names, delivered: None):
        yield


@contextlib.contextmanager
def break_target() -> Iterator[None]:
    with mock.patch.object(rg, "check_target", lambda root, target, ref: None):
        yield


@contextlib.contextmanager
def break_recheck() -> Iterator[None]:
    with mock.patch.object(rg, "stale_hosts", lambda recorded, current: []):
        yield


class WorldCase(unittest.TestCase):
    base: World
    _tmp: tempfile.TemporaryDirectory[str]

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.base = World(Path(cls._tmp.name) / "base")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def scratch(self) -> Path:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return Path(directory.name)


class WhatIsRoutine(WorldCase):
    def test_a_good_range_is_routine_by_day_for_every_tagged_host(self) -> None:
        done = run_split(self.base)
        self.assertEqual(done.routine_hosts, ("db1", "edge1"))
        self.assertEqual(done.later_hosts, ())
        self.assertEqual(done.held_hosts, ("app1", "demo1"))

    def test_night_leaves_the_unproven_host_for_the_day_and_asks_nobody(self) -> None:
        done = run_split(self.base, window=rg.NIGHT)
        self.assertEqual(done.routine_hosts, ("edge1",))
        self.assertEqual(done.later_hosts, ("db1",))
        self.assertEqual(done.held_hosts, ("app1", "demo1"))

    def test_a_host_already_at_the_target_is_routine_with_no_pull_request_read(self) -> None:
        directory = self.scratch()
        world = self.base.copy_to(directory / "w")
        world.repo.tag("edge1/2026.12.04.1", world.c4, annotated=True)
        answers = answers_for(world)
        done = run_split(world, answers)
        self.assertIn("edge1", done.routine_hosts)

    def test_every_delivered_host_is_in_exactly_one_list_with_one_reason(self) -> None:
        for window in (rg.DAY, rg.NIGHT):
            done = run_split(self.base, window=window)
            listed = [*done.routine_hosts, *done.later_hosts, *done.held_hosts]
            self.assertEqual(sorted(listed), sorted(DELIVERED.routes))
            self.assertEqual(sorted(d.host for d in done.decisions), sorted(DELIVERED.routes))
            self.assertTrue(all(d.reason for d in done.decisions))

    def test_the_excluded_and_unenrolled_hosts_never_appear(self) -> None:
        for window in (rg.DAY, rg.NIGHT):
            text = run_split(self.base, window=window).render()
            self.assertNotIn("mx1", text)
            self.assertNotIn("micros1", text)


class Scenarios(WorldCase):
    def test_every_scenario_is_right_on_the_real_code(self) -> None:
        tmp = self.scratch()
        for mechanism, (scenarios, _) in mechanism_table(tmp).items():
            for scenario in scenarios:
                with self.subTest(mechanism=mechanism, scenario=scenario.label):
                    self.assertIsNone(scenario.run(self.base))

    def test_every_scenario_group_is_under_a_mechanism(self) -> None:
        covered = {
            s.label for scenarios, _ in mechanism_table(self.scratch()).values() for s in scenarios
        }
        every = [
            *merger_cases(),
            *approver_cases(),
            *pull_request_cases(),
            *unreadable_cases(),
            *untagged_cases(),
            *window_cases()[:1],
            *target_cases(),
            *forbidden_host_cases(),
        ]
        self.assertEqual(sorted({s.label for s in every} - covered), [])


class Sabotage(WorldCase):
    """Break one mechanism: each scenario that rests on it is then wrong, and the test names it."""

    def test_each_broken_mechanism_turns_its_scenarios_red(self) -> None:
        tmp = self.scratch()
        for mechanism, (scenarios, break_it) in mechanism_table(tmp).items():
            for scenario in scenarios:
                with self.subTest(mechanism=mechanism, scenario=scenario.label):
                    self.assertIsNone(scenario.run(self.base), f"already red: {scenario.label}")
                    with break_it():
                        red = scenario.run(self.base)
                    self.assertIsNotNone(
                        red, f"breaking '{mechanism}' left it green: {scenario.label}"
                    )

    def test_the_gate_names_the_seven_mechanisms_the_owner_asked_for(self) -> None:
        names = set(mechanism_table(self.scratch()))
        required = {
            "the empty list is the word none",
            "github-actions[bot] never approves",
            "only the owner and the agent App merge",
            "an untagged host is held",
            "an answer that cannot be read holds the host",
            "night carries only proven returnable ranges",
            "mx1 and micros1 never appear",
        }
        self.assertEqual(sorted(required - names), [])


class Output(WorldCase):
    def lines(self, window: str = rg.DAY) -> dict[str, str]:
        found: dict[str, str] = {}
        for line in run_split(self.base, window=window).render().splitlines():
            key, separator, value = line.partition("=")
            self.assertEqual(separator, "=", line)
            found[key] = value
        return found

    def test_every_line_is_key_value_and_no_list_is_empty(self) -> None:
        for window in (rg.DAY, rg.NIGHT):
            found = self.lines(window)
            self.assertTrue(all(value for value in found.values()))
            for key in ("routine_hosts", "later_hosts", "held_hosts", "held_tags"):
                self.assertIn(key, found)

    def test_the_empty_list_is_the_reserved_word(self) -> None:
        self.assertEqual(self.lines(rg.DAY)["later_hosts"], rg.NONE)
        self.assertEqual(rg.NONE, "none")
        self.assertEqual(rg.render_list([]), "none")
        self.assertEqual(rg.render_list(["a", "b"]), "a,b")

    def test_one_reason_per_host_on_one_line(self) -> None:
        found = self.lines(rg.NIGHT)
        for host in DELIVERED.routes:
            self.assertEqual(len([k for k in found if k == f"reason_{host}"]), 1)
            self.assertNotIn("\n", found[f"reason_{host}"])

    def test_no_address_is_printed(self) -> None:
        text = run_split(self.base).render()
        self.assertIsNone(IPV4.search(text.replace("2026.12.01.1", "")))

    def test_a_reason_is_one_clean_line_even_for_an_odd_answer(self) -> None:
        stranger = {"login": "bad\nreason_edge1=routine", "id": 5, "type": "User"}
        done = run_split(
            self.base, answers_for(self.base, {"c3": lambda s: replace(s, merged_by=stranger)})
        )
        self.assertEqual(len(done.render().splitlines()), 4 + len(DELIVERED.routes))


class Target(WorldCase):
    def test_the_tip_of_main_on_main_is_accepted(self) -> None:
        rg.check_target(self.base.root, self.base.c4, rc.MAIN_REF)

    def test_a_short_or_unknown_commit_is_refused(self) -> None:
        for target in ("abc", "g" * 40, "0" * 40, "1" * 40):
            with self.assertRaises(rg.GateRefused, msg=target):
                rg.check_target(self.base.root, target, rc.MAIN_REF)

    def test_a_refusal_prints_no_host_list(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rg.main(
                [
                    "--root",
                    str(self.base.root),
                    "split",
                    "--target",
                    self.base.c3,
                    "--ref",
                    rc.MAIN_REF,
                    "--window",
                    "day",
                ],
                answers=answers_for(self.base),
                classify=fixed_classes(),
            )
        self.assertNotEqual(code, 0)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("refused", err.getvalue())


class Recheck(WorldCase):
    def recorded(self, world: World) -> dict[str, str]:
        return rg.parse_held_tags(run_split(world).held_tags())

    def test_unchanged_tags_and_the_same_tip_pass(self) -> None:
        held_tags = run_split(self.base).held_tags()
        rg.recheck(self.base.root, DELIVERED, self.base.c4, rc.MAIN_REF, held_tags)

    def test_a_new_tag_on_a_held_host_refuses(self) -> None:
        self.assertIsNone(tag_cut_after_wait(self.base, self.scratch()))

    def test_a_tag_that_appears_on_an_untagged_held_host_refuses(self) -> None:
        world = self.base.copy_to(self.scratch() / "w")
        held_tags = run_split(world).held_tags()
        world.repo.tag("demo1/2026.12.04.1", world.c4, annotated=True)
        with self.assertRaises(rg.GateRefused):
            rg.recheck(world.root, DELIVERED, world.c4, rc.MAIN_REF, held_tags)

    def test_a_target_that_is_no_longer_main_s_tip_refuses(self) -> None:
        world = self.base.copy_to(self.scratch() / "w")
        held_tags = run_split(world).held_tags()
        newer = world.repo.commit({"f.txt": "5\n"}, T5)
        world.repo.git("update-ref", rc.MAIN_TIP_REF, newer)
        with self.assertRaises(rg.GateRefused):
            rg.recheck(world.root, DELIVERED, world.c4, rc.MAIN_REF, held_tags)

    def test_a_held_tag_list_that_is_not_read_whole_refuses(self) -> None:
        for text in ("", "edge1", "edge1=", "mx1=none", "edge1=none,edge1=none", "nope=none"):
            with self.subTest(text=text), self.assertRaises(rg.GateRefused):
                rg.recheck(self.base.root, DELIVERED, self.base.c4, rc.MAIN_REF, text)

    def test_no_held_host_still_checks_the_target(self) -> None:
        rg.recheck(self.base.root, DELIVERED, self.base.c4, rc.MAIN_REF, rg.NONE)
        with self.assertRaises(rg.GateRefused):
            rg.recheck(self.base.root, DELIVERED, self.base.c3, rc.MAIN_REF, rg.NONE)


class Identities(unittest.TestCase):
    def test_who_may_merge_and_who_may_approve(self) -> None:
        for who in (*rg.OWNER_ACCOUNTS, rg.AGENT_APP):
            self.assertTrue(rg.trusted_merger(who))
        for who in (*rg.OWNER_ACCOUNTS, rg.REVIEWER_APP):
            self.assertTrue(rg.trusted_approver(who))
        self.assertFalse(rg.trusted_merger(rg.REVIEWER_APP))
        self.assertFalse(rg.trusted_approver(rg.AGENT_APP))
        for who in (ACTIONS_BOT, STRANGER):
            self.assertFalse(rg.trusted_merger(who))
            self.assertFalse(rg.trusted_approver(who))

    def test_github_actions_and_the_merge_queue_are_in_neither_set(self) -> None:
        queue = rg.Identity("github-merge-queue[bot]", 118344674, "Bot")
        for who in (ACTIONS_BOT, queue):
            self.assertNotIn(who, rg.MERGERS)
            self.assertNotIn(who, rg.APPROVERS)

    def test_the_bot_identities_are_bots_and_the_owners_are_users(self) -> None:
        self.assertEqual({a.type for a in rg.OWNER_ACCOUNTS}, {"User"})
        self.assertEqual({rg.AGENT_APP.type, rg.REVIEWER_APP.type}, {"Bot"})


class GitHubReader(unittest.TestCase):
    def test_only_reads_are_asked_for(self) -> None:
        asked: list[Sequence[str]] = []

        def runner(arguments: Sequence[str]) -> str:
            asked.append(arguments)
            return '[[{"a": 1}], [{"a": 2}]]' if "--slurp" in arguments else '{"a": 1}'

        api = rg.GhApi(runner)
        self.assertEqual(
            api.get_list("repos/x/y/pulls/1/reviews?per_page=100"), [{"a": 1}, {"a": 2}]
        )
        self.assertEqual(api.get_object("repos/x/y/pulls/1"), {"a": 1})
        for arguments in asked:
            self.assertEqual(arguments[:2], ["gh", "api"])
            self.assertFalse(
                {"-X", "--method", "-f", "-F", "--field", "--raw-field", "--input"} & set(arguments)
            )

    def test_a_failure_or_bad_json_is_unreadable(self) -> None:
        def fails(arguments: Sequence[str]) -> str:
            raise OSError

        def junk(arguments: Sequence[str]) -> str:
            return "not json"

        for runner in (fails, junk):
            with self.assertRaises(rg.Unreadable):
                rg.GhApi(runner).get_object("repos/x/y/pulls/1")
            with self.assertRaises(rg.Unreadable):
                rg.GhApi(runner).get_list("repos/x/y/pulls/1/reviews")

    def test_a_list_endpoint_that_answers_with_an_object_is_unreadable(self) -> None:
        with self.assertRaises(rg.Unreadable):
            rg.GhApi(lambda arguments: '[{"a": 1}]').get_list("repos/x/y/commits/z/pulls")

    def test_each_commit_and_pull_request_is_read_once_for_all_hosts(self) -> None:
        world = self.world()
        answers = answers_for(world)
        run_split(world, answers)
        self.assertEqual(len(answers.asked), len(set(answers.asked)))

    def world(self) -> World:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return World(Path(directory.name) / "w")


class RealClassifier(unittest.TestCase):
    """The classifier is risk_class's own: a locked role's change is not proven for the host."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Repository(Path(directory.name))
        files = {
            **BASE_FILES,
            "ansible/checks/risk_class.json": LIST_TEXT,
            "ansible/checks/return_never.json": NEVER_TEXT,
        }
        self.c1 = self.repo.commit(files, T1)
        self.c2 = self.repo.commit({"ansible/roles/plain/templates/a.j2": "b\n"}, T2)
        self.c3 = self.repo.commit(
            {LOCKED_ALPHA: "- ansible.builtin.debug:\n    msg: changed\n"}, T3
        )
        for host in ("alpha", "delta"):
            self.repo.tag(f"{host}/2026.12.01.1", self.c1, annotated=True)
        self.repo.git("update-ref", rc.MAIN_TIP_REF, self.c3)
        self.delivered = rc.Delivered({"alpha": "pull", "delta": "pull"}, {"mx1": "x"}, {})
        payloads: dict[str, object] = {}
        for number, sha in ((2, self.c2), (3, self.c3)):
            payloads.update(Spec(number, reviews=GOOD_REVIEWS).payloads(rg.REPOSITORY, sha))
        self.answers = FakeAnswers(payloads)

    def split(self, window: str) -> rg.Split:
        return rg.split(
            self.repo.root,
            self.delivered,
            self.c3,
            rc.MAIN_REF,
            window,
            self.answers,
            rg.risk_classes,
        )

    def test_night_leaves_the_host_with_a_locked_role_change_for_the_day(self) -> None:
        done = self.split(rg.NIGHT)
        self.assertEqual(done.routine_hosts, ("delta",))
        self.assertEqual(done.later_hosts, ("alpha",))

    def test_day_carries_both(self) -> None:
        done = self.split(rg.DAY)
        self.assertEqual(done.routine_hosts, ("alpha", "delta"))

    def test_a_classifier_that_cannot_be_read_holds_the_host(self) -> None:
        def broken(root: Path, hosts: Sequence[str], base: str, target: str) -> Mapping[str, str]:
            message = "no answer"
            raise rg.Unreadable(message)

        for window in (rg.DAY, rg.NIGHT):
            done = rg.split(
                self.repo.root, self.delivered, self.c3, rc.MAIN_REF, window, self.answers, broken
            )
            self.assertEqual(done.held_hosts, ("alpha", "delta"))

    def test_a_class_that_is_not_one_of_the_three_holds_the_host(self) -> None:
        for window in (rg.DAY, rg.NIGHT):
            done = rg.split(
                self.repo.root,
                self.delivered,
                self.c3,
                rc.MAIN_REF,
                window,
                self.answers,
                fixed_classes({"alpha": "fine", "delta": "proof"}),
            )
            self.assertEqual(done.held_hosts, ("alpha",))


class CommandLine(WorldCase):
    def run_main(self, *arguments: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rg.main(
                ["--root", str(self.base.root), *arguments],
                answers=answers_for(self.base),
                classify=fixed_classes(),
                delivered=DELIVERED,
            )
        return code, out.getvalue(), err.getvalue()

    def test_split_prints_the_lists_and_exits_zero(self) -> None:
        code, out, _ = self.run_main(
            "split", "--target", self.base.c4, "--ref", rc.MAIN_REF, "--window", "night"
        )
        self.assertEqual(code, 0)
        self.assertIn("routine_hosts=edge1", out.splitlines())
        self.assertIn("later_hosts=db1", out.splitlines())
        self.assertIn("held_hosts=app1,demo1", out.splitlines())

    def test_a_window_that_is_not_day_or_night_is_a_usage_error(self) -> None:
        with self.assertRaises(SystemExit):
            self.run_main(
                "split", "--target", self.base.c4, "--ref", rc.MAIN_REF, "--window", "noon"
            )

    def test_recheck_passes_and_refuses(self) -> None:
        held_tags = run_split(self.base).held_tags()
        code, out, _ = self.run_main(
            "recheck", "--target", self.base.c4, "--ref", rc.MAIN_REF, "--held-tags", held_tags
        )
        self.assertEqual(code, 0)
        self.assertIn("recheck=ok", out)
        code, out, err = self.run_main(
            "recheck", "--target", self.base.c3, "--ref", rc.MAIN_REF, "--held-tags", held_tags
        )
        self.assertNotEqual(code, 0)
        self.assertEqual(out, "")
        self.assertIn("refused", err)

    def test_the_default_delivered_list_is_the_repository_s_own(self) -> None:
        delivered = rc.read_delivered()
        self.assertNotIn("mx1", delivered.routes)
        self.assertNotIn("micros1", delivered.routes)
        self.assertTrue(rg.NEVER_HOSTS <= {*delivered.excluded, *delivered.not_enrolled})


if __name__ == "__main__":
    unittest.main()
