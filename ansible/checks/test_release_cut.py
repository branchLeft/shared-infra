"""Tests for release_cut.py: what may be tagged, and the proof that each refusal is load-bearing.

Each refused case is a Case: a repository, a request, and the words of the refusal. The sabotage
tests break one rule at a time and read that its cases are then accepted. See release_cut.md.
"""

from __future__ import annotations

import contextlib
import functools
import io
import json
import os
import re
import shutil
import tempfile
import time
import unittest
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field, replace
from datetime import date
from pathlib import Path
from unittest import mock

import delivery_select
import release_cut as rc
import release_select
import yaml  # type: ignore[import-untyped]
from test_release_select import Repository

ROOT = Path(__file__).resolve().parents[2]
TODAY = date(2026, 12, 8)
NEVER = re.compile(r"(?!x)x")
T1, T2, T3, T4 = (f"2026-12-0{n}T10:00:00+00:00" for n in (1, 2, 3, 4))
HOSTS = ("app1", "appt1", "db1", "dbt1", "demo1", "edge1", "edget", "ops1")
READ_ONLY_GIT = frozenset({"rev-parse", "rev-list", "for-each-ref", "tag", "cat-file"})


def real_delivered() -> rc.Delivered:
    return rc.read_delivered()


def active_rulesets() -> list[object]:
    """The list endpoint's view of the repository: the tag ruleset, active, and another."""
    return [
        {"id": 1, "name": "Protect default branch", "target": "branch", "enforcement": "active"},
        {"id": 2, "name": rc.RULESET_NAME, "target": "tag", "enforcement": "active"},
    ]


class World(Repository):
    """A repository that stands for main: c1 <- c2 <- c3, the host tag edge1/2026.12.07.1 on c1.

    ``origin/main`` is c3. A copy of the one built for the class is made for each case.
    """

    c1: str
    c2: str
    c3: str

    @classmethod
    def build(cls, root: Path) -> World:
        root.mkdir(parents=True, exist_ok=True)
        world = cls(root)
        world.c1 = world.commit({"f.txt": "1\n"}, T1)
        world.c2 = world.commit({"f.txt": "2\n"}, T2)
        world.c3 = world.commit({"f.txt": "3\n"}, T3)
        world.tag("edge1/2026.12.07.1", world.c1, annotated=True)
        world.git("update-ref", rc.MAIN_TIP_REF, world.c3)
        return world

    def copy_to(self, root: Path) -> World:
        shutil.copytree(self.root, root, dirs_exist_ok=True, symlinks=True)
        copy = World.__new__(World)
        copy.root = root
        copy.c1, copy.c2, copy.c3 = self.c1, self.c2, self.c3
        return copy

    def off_main(self, parent: str) -> str:
        """Commit on a branch that main does not contain, on top of ``parent``."""
        self.git("checkout", "-q", "-b", "side", parent)
        side = self.commit({"side.txt": "side\n"}, T4)
        self.git("checkout", "-q", "main")
        return side


@dataclass(frozen=True)
class Attempt:
    """Everything check_cut is given."""

    request: rc.CutRequest
    rulesets: object = field(default_factory=active_rulesets)
    today: date = TODAY
    hold: rc.HoldReader | None = None
    delivered: rc.Delivered = field(default_factory=real_delivered)

    def asking(self, **changes: str) -> Attempt:
        return replace(self, request=replace(self.request, **changes))


def good(world: World) -> Attempt:
    """The cut that is right: edge1's next tag on c3, run on main, the ruleset active."""
    request = rc.CutRequest("edge1", "edge1/2026.12.08.1", world.c3, rc.MAIN_REF)
    return Attempt(request)


@dataclass(frozen=True)
class Case:
    label: str
    expect: str
    prepare: Callable[[World], Attempt]


def named(tag: str, host: str = "edge1") -> Callable[[World], Attempt]:
    return lambda world: good(world).asking(tag=tag, host=host)


def held(hosts: frozenset[str]) -> Callable[[World], Attempt]:
    return lambda world: replace(good(world), hold=lambda: hosts)


def unreadable_hold() -> frozenset[str]:
    message = "the marker is not there"
    raise OSError(message)


def with_rulesets(value: object) -> Callable[[World], Attempt]:
    return lambda world: replace(good(world), rulesets=value)


def with_tags(*tags: tuple[str, str], tag: str, commit: str = "c3") -> Callable[[World], Attempt]:
    """The cut of ``tag`` on ``commit`` ("c1", "c2" or "c3") with host tags already made."""

    def prepare(world: World) -> Attempt:
        for name, where in tags:
            world.tag(name, getattr(world, where), annotated=True)
        return good(world).asking(tag=tag, commit=getattr(world, commit))

    return prepare


def off_main_commit(world: World) -> Attempt:
    """A commit made on top of the host's last tag, on a branch main does not contain."""
    return good(world).asking(commit=world.off_main(world.c1))


def only_local_main(world: World) -> Attempt:
    """The local main branch moved onto a commit that origin/main does not hold."""
    side = world.off_main(world.c1)
    world.git("update-ref", "refs/heads/main", side)
    return good(world).asking(commit=side)


def on_another_remote_branch(world: World) -> Attempt:
    """A commit that another remote branch holds, as a review branch or a pull request does."""
    side = world.off_main(world.c1)
    world.git("update-ref", "refs/remotes/origin/review", side)
    return good(world).asking(commit=side)


def a_tag_object_id(world: World) -> Attempt:
    """The id of the annotated tag object on c1, which is no commit."""
    return good(world).asking(commit=world.git("rev-parse", "refs/tags/edge1/2026.12.07.1"))


def tag_off_the_history(world: World) -> Attempt:
    """A host tag on a commit that the new commit does not contain."""
    world.tag("edge1/2026.12.07.2", world.off_main(world.c1), annotated=True)
    return good(world)


def tag_of_no_commit(world: World) -> Attempt:
    tree = world.git("rev-parse", "HEAD^{tree}")
    world.git("update-ref", "refs/tags/edge1/2026.12.07.2", tree)
    return good(world)


NAMES: list[Case] = [
    Case("a tag two segments deep", "not exactly", named("edge1/x/y")),
    Case("a tag below the right name", "not exactly", named("edge1/2026.12.08.1/extra")),
    Case("a suffix after the number", "not exactly", named("edge1/2026.12.08.1-rc1")),
    Case("a newline after the number", "not exactly", named("edge1/2026.12.08.1\n")),
    Case("a day that does not exist", "not exactly", named("edge1/2026.13.40.1")),
    Case("a number with a leading zero", "not exactly", named("edge1/2026.12.08.01")),
    Case("a number of zero", "not exactly", named("edge1/2026.12.08.0")),
    Case("a version that is a word", "not exactly", named("edge1/latest")),
    Case("a release tag of the owner's old form", "not exactly", named("release/20261208.1")),
    Case("a name that is another host's", "names db1, not edge1", named("db1/2026.12.08.1")),
]
HOST_RULES: list[Case] = [
    Case(
        "a host not enrolled", "micros1 is not enrolled", named("micros1/2026.12.08.1", "micros1")
    ),
    Case("a host that is no host", "not a delivered host", named("ghost/2026.12.08.1", "ghost")),
    Case("a prefix of two hosts", "not a delivered host", named("edge/2026.12.08.1", "edge")),
    Case(
        "a host with a number after one",
        "not a delivered host",
        named("edge2/2026.12.08.1", "edge2"),
    ),
]
REFS: list[Case] = [
    Case("a branch", "not refs/heads/main", lambda w: good(w).asking(ref="refs/heads/feature")),
    Case(
        "a tag of that name", "not refs/heads/main", lambda w: good(w).asking(ref="refs/tags/main")
    ),
    Case("a short name", "not refs/heads/main", lambda w: good(w).asking(ref="main")),
    Case("a longer name", "not refs/heads/main", lambda w: good(w).asking(ref="refs/heads/main2")),
    Case(
        "a pull request merge ref",
        "not refs/heads/main",
        lambda w: good(w).asking(ref="refs/pull/9/merge"),
    ),
]
RULESETS: list[Case] = [
    Case("a ruleset list not read", "was not read", with_rulesets(None)),
    Case("a list that is a mapping", "was not read", with_rulesets({"name": rc.RULESET_NAME})),
    Case("no ruleset of the name", "not one", with_rulesets(active_rulesets()[:1])),
    Case(
        "two rulesets of the name",
        "not one",
        with_rulesets([*active_rulesets(), *active_rulesets()[1:]]),
    ),
    Case(
        "the ruleset disabled",
        "not an active ruleset",
        with_rulesets([{"name": rc.RULESET_NAME, "target": "tag", "enforcement": "disabled"}]),
    ),
    Case(
        "the ruleset only evaluating",
        "not an active ruleset",
        with_rulesets([{"name": rc.RULESET_NAME, "target": "tag", "enforcement": "evaluate"}]),
    ),
    Case(
        "the ruleset on branches",
        "not an active ruleset",
        with_rulesets([{"name": rc.RULESET_NAME, "target": "branch", "enforcement": "active"}]),
    ),
    Case(
        "a bypass list that is null",
        "bypass list",
        with_rulesets(
            [
                {
                    "name": rc.RULESET_NAME,
                    "target": "tag",
                    "enforcement": "active",
                    "bypass_actors": None,
                }
            ]
        ),
    ),
    Case(
        "a bypass list that is text",
        "bypass list",
        with_rulesets(
            [
                {
                    "name": rc.RULESET_NAME,
                    "target": "tag",
                    "enforcement": "active",
                    "bypass_actors": "x",
                }
            ]
        ),
    ),
]
DATES: list[Case] = [
    Case(
        "a tag dated tomorrow", "dated after", lambda w: replace(good(w), today=date(2026, 12, 7))
    ),
]
HOLDS: list[Case] = [
    Case("the host is held", "is held", held(frozenset({"edge1"}))),
    Case("the host is held with another", "is held", held(frozenset({"db1", "edge1"}))),
    Case(
        "the hold cannot be read",
        "cannot be read",
        lambda w: replace(good(w), hold=unreadable_hold),
    ),
]
NOT_ON_MAIN: list[Case] = [
    Case("a commit off main, after the last tag", "not an ancestor of main", off_main_commit),
    Case("a commit that only the local main branch holds", "not an ancestor", only_local_main),
    Case("a commit on another branch of the remote", "not an ancestor", on_another_remote_branch),
]
# Each of these two is refused only because the tip is fixed at origin/main.
LOCAL_MAIN: list[Case] = NOT_ON_MAIN[1:2]
OTHER_REMOTE_BRANCH: list[Case] = NOT_ON_MAIN[2:]
NOT_A_COMMIT: list[Case] = [
    Case("an abbreviated id", "not a full commit id", lambda w: good(w).asking(commit=w.c3[:12])),
    Case("a branch name", "not a full commit id", lambda w: good(w).asking(commit="main")),
    Case("the id of a tag object", "is not a commit", a_tag_object_id),
]
OLDER_COMMIT: list[Case] = [
    Case(
        "a commit older than the latest tag",
        "is not after the commit",
        with_tags(("edge1/2026.12.07.2", "c2"), tag="edge1/2026.12.08.1", commit="c1"),
    ),
    Case(
        "the very commit the latest tag names",
        "is not after the commit",
        with_tags(tag="edge1/2026.12.08.1", commit="c1"),
    ),
    Case("a tag on a commit the new one lacks", "is not after the commit", tag_off_the_history),
    Case(
        "a stale run: main has a later tag, the run has the earlier commit",
        "is not after the commit",
        with_tags(("edge1/2026.12.08.1", "c3"), tag="edge1/2026.12.08.2", commit="c2"),
    ),
]
OLDER_NAME: list[Case] = [
    Case(
        "a name older than the latest tag",
        "is not newer than",
        with_tags(tag="edge1/2026.12.06.1"),
    ),
    Case(
        "the name of the latest tag, on a later commit",
        "is not newer than",
        with_tags(tag="edge1/2026.12.07.1"),
    ),
    Case(
        "a lower number the same day",
        "is not newer than",
        with_tags(("edge1/2026.12.08.9", "c2"), tag="edge1/2026.12.08.3"),
    ),
]
RE_RUN: list[Case] = [
    Case(
        "a re-run of a cut that was made",
        "is not",
        with_tags(("edge1/2026.12.08.1", "c3"), tag="edge1/2026.12.08.1"),
    ),
    Case(
        "a re-run whose commit and name both lag the tag it made",
        "is not",
        with_tags(("edge1/2026.12.08.2", "c3"), tag="edge1/2026.12.08.1", commit="c2"),
    ),
]
# Refused for more than one reason each, so no single rule is the one to break.
ALSO_REFUSED: list[Case] = [
    Case("the null commit", "not a full commit id", lambda w: good(w).asking(commit="0" * 40)),
    Case(
        "a tag of the form on no real day",
        "not a canonical",
        with_tags(("edge1/2026.13.45.1", "c1"), tag="edge1/2026.12.08.1"),
    ),
    Case("a tag that names no commit", "names no commit", tag_of_no_commit),
]
EVERY_REFUSAL: dict[str, list[Case]] = {
    "name": NAMES,
    "host": HOST_RULES,
    "ref": REFS,
    "ruleset": RULESETS,
    "date": DATES,
    "hold": HOLDS,
    "on main": NOT_ON_MAIN,
    "commit": NOT_A_COMMIT,
    "older commit": OLDER_COMMIT,
    "older name": OLDER_NAME,
    "re-run": RE_RUN,
}
# Each rule of check_cut: the function to break, and the cases that only that rule refuses.
# Breaking it must turn every one of them from a refusal into an acceptance.
MECHANISMS: dict[str, tuple[list[Case], Callable[[], AbstractContextManager[object]]]] = {
    "the tag name is read whole": (
        NAMES,
        lambda: mock.patch.object(
            rc, "_check_name", lambda request: rc.TagName(request.host, TODAY, 1)
        ),
    ),
    "the host must be a delivered one": (
        HOST_RULES,
        lambda: mock.patch.object(rc, "_check_host", lambda delivered, host: None),
    ),
    "the run must be on main": (
        REFS,
        lambda: mock.patch.object(rc, "_check_ref", lambda ref: None),
    ),
    "the tag ruleset must exist and be active": (
        RULESETS,
        lambda: mock.patch.object(rc, "_check_ruleset", lambda rulesets: None),
    ),
    "a tag may not be dated after today": (
        DATES,
        lambda: mock.patch.object(rc, "_check_not_future", lambda named, today: None),
    ),
    "a held host is not tagged": (
        HOLDS,
        lambda: mock.patch.object(rc, "_check_not_held", lambda host, hold: None),
    ),
    "the commit must be an ancestor of main": (
        NOT_ON_MAIN,
        lambda: mock.patch.object(rc, "_check_on_main", lambda root, commit: None),
    ),
    "the tip is origin/main, not the local main branch": (
        LOCAL_MAIN,
        lambda: mock.patch.object(rc, "MAIN_TIP_REF", "refs/heads/main"),
    ),
    "the tip is origin/main, not another ref the caller could name": (
        OTHER_REMOTE_BRANCH,
        lambda: mock.patch.object(rc, "MAIN_TIP_REF", "refs/remotes/origin/review"),
    ),
    "the commit must be a whole commit id of main": (
        NOT_A_COMMIT,
        lambda: mock.patch.multiple(
            rc,
            _check_commit=lambda root, commit: None,
            _check_on_main=lambda root, commit: None,
        ),
    ),
    "the commit must be after the commit of the host's latest tag": (
        OLDER_COMMIT,
        lambda: mock.patch.object(rc, "_commit_after", lambda name, earlier, commit, behind: None),
    ),
    "the name must be newer than every tag of the host": (
        OLDER_NAME,
        lambda: mock.patch.object(rc, "_name_after", lambda name, earlier, named: None),
    ),
    "a cut already made is not made again": (
        RE_RUN,
        lambda: mock.patch.multiple(
            rc,
            _commit_after=lambda name, earlier, commit, behind: None,
            _name_after=lambda name, earlier, named: None,
        ),
    ),
}


def attempt(base: World, case: Case, workdir: Path) -> str | None:
    """Return the refusal the case meets, or None when the cut is allowed."""
    world = base.copy_to(workdir)
    chosen = case.prepare(world)
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            rc.check_cut(
                world.root,
                chosen.request,
                chosen.delivered,
                chosen.rulesets,
                chosen.today,
                chosen.hold,
            )
    except rc.CutRefused as refusal:
        return str(refusal)
    return None


class CutTestCase(unittest.TestCase):
    """Builds the world once and a fresh copy for each attempt."""

    base: World
    _tmp: tempfile.TemporaryDirectory[str]

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.base = World.build(Path(cls._tmp.name) / "base")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def run_case(self, case: Case) -> str | None:
        with tempfile.TemporaryDirectory() as work:
            return attempt(self.base, case, Path(work) / "w")


class WhatMayBeCut(CutTestCase):
    def test_the_next_tag_of_a_host_on_main_may_be_cut(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            world = self.base.copy_to(Path(work) / "w")
            chosen = good(world)
            found = rc.check_cut(
                world.root, chosen.request, chosen.delivered, chosen.rulesets, TODAY
            )
        self.assertEqual("edge1/2026.12.08.1", str(found))

    def test_every_delivered_host_may_be_cut_and_no_other(self) -> None:
        for host in HOSTS:
            with self.subTest(host=host):
                case = Case(host, "", named(f"{host}/2026.12.08.1", host))
                self.assertIsNone(self.run_case(case))

    def test_a_commit_before_the_tip_of_main_may_be_cut_when_it_is_after_the_tags(self) -> None:
        case = Case("c2", "", lambda w: good(w).asking(commit=w.c2))
        self.assertIsNone(self.run_case(case))

    def test_a_bypass_list_that_is_present_is_not_read(self) -> None:
        listed = [{"name": rc.RULESET_NAME, "target": "tag", "enforcement": "active"}]
        extras: list[dict[str, object]] = [
            {},
            {"bypass_actors": []},
            {"bypass_actors": [{"actor_id": 1}]},
        ]
        for extra in extras:
            with self.subTest(extra=extra):
                rulesets = [{**listed[0], **extra}]
                self.assertIsNone(self.run_case(Case("x", "", with_rulesets(rulesets))))

    def test_a_name_forged_below_the_pattern_neither_blocks_nor_counts(self) -> None:
        for name in ("edge1/x/y", "edge1/2026.12.09.1/x", "edge1/2026.12.09.1-rc"):
            with self.subTest(name=name):
                case = Case(name, "", functools.partial(_forge, name=name))
                self.assertIsNone(self.run_case(case))

    def test_another_hosts_tags_are_not_this_hosts(self) -> None:
        case = Case(
            "db1 is ahead",
            "",
            with_tags(
                ("db1/2026.12.09.1", "c3"), ("edge1x/2026.12.09.1", "c3"), tag="edge1/2026.12.08.1"
            ),
        )
        self.assertIsNone(self.run_case(case))


def _forge(world: World, *, name: str) -> Attempt:
    """A tag a writer made below the ruleset's pattern, on the tip, newer than the real one."""
    world.tag(name, world.c3)
    return good(world)


class Refusals(CutTestCase):
    def test_each_refusal_says_why(self) -> None:
        for group, cases in EVERY_REFUSAL.items():
            for case in cases:
                with self.subTest(group=group, case=case.label):
                    found = self.run_case(case)
                    self.assertIsNotNone(found, f"allowed: {case.label}")
                    self.assertIn(case.expect, found or "")

    def test_what_has_more_than_one_reason_is_refused_too(self) -> None:
        for case in ALSO_REFUSED:
            with self.subTest(case=case.label):
                self.assertIn(case.expect, self.run_case(case) or "allowed")

    def test_the_cases_vary_the_host_the_ref_and_the_commit(self) -> None:
        for group in ("name", "host", "ref", "commit", "older commit"):
            self.assertGreater(len(EVERY_REFUSAL[group]), 2, group)

    def test_a_bad_tag_name_is_refused_for_each_delivered_host(self) -> None:
        for host in HOSTS:
            for tail in ("x/y", "2026.12.08.1/x", "2026.12.08.1-rc", "2026.12.08"):
                with self.subTest(host=host, tail=tail):
                    case = Case("", "not exactly", named(f"{host}/{tail}", host))
                    self.assertIn("not exactly", self.run_case(case) or "allowed")

    def test_mx1_is_a_delivered_host_so_its_tag_may_be_cut(self) -> None:
        for tag in ("mx1/2026.12.08.1", "mx1/2026.12.07.1"):
            with self.subTest(tag=tag):
                self.assertIsNone(self.run_case(Case("", "", named(tag, "mx1"))))

    def test_a_host_the_list_excludes_is_refused_with_its_reason(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            world = self.base.copy_to(Path(work) / "w")
            chosen = replace(
                good(world).asking(host="zed1", tag="zed1/2026.12.08.1"),
                delivered=rc.Delivered({"edge1": "pull"}, {"zed1": "by rule"}, {}),
            )
            with self.assertRaisesRegex(rc.CutRefused, "zed1 is excluded from release: by rule"):
                rc.check_cut(world.root, chosen.request, chosen.delivered, chosen.rulesets, TODAY)


class Sabotage(CutTestCase):
    """Break one rule: each case it alone refuses is then allowed, and the test names both."""

    def test_each_broken_rule_lets_through_the_cases_it_alone_refused(self) -> None:
        for mechanism, (cases, break_it) in MECHANISMS.items():
            for case in cases:
                with self.subTest(mechanism=mechanism, case=case.label):
                    self.assertIsNotNone(self.run_case(case), f"already allowed: {case.label}")
                    with break_it():
                        allowed = self.run_case(case) is None
                    self.assertTrue(allowed, f"breaking '{mechanism}' still refused: {case.label}")

    def test_every_refusal_case_is_under_a_broken_rule(self) -> None:
        covered = {case.label for cases, _ in MECHANISMS.values() for case in cases}
        every = {case.label for cases in EVERY_REFUSAL.values() for case in cases}
        self.assertEqual(sorted(every - covered), [])

    def test_a_stale_run_is_refused_only_while_the_tag_rules_hold(self) -> None:
        stale = RE_RUN[1]
        self.assertIn("is not", self.run_case(stale) or "allowed")
        for rule in ("_commit_after", "_name_after"):
            with mock.patch.object(rc, rule, lambda *args: None):
                still = self.run_case(stale)
            self.assertIsNotNone(still, f"breaking {rule} alone let a stale re-run through")
        with mock.patch.multiple(
            rc, _commit_after=lambda *args: None, _name_after=lambda *args: None
        ):
            self.assertIsNone(self.run_case(stale))


class NamesOnly(unittest.TestCase):
    def test_the_whole_form_is_read_and_nothing_else(self) -> None:
        self.assertEqual(
            rc.parse_tag("demo1/2026.01.31.12"), rc.TagName("demo1", date(2026, 1, 31), 12)
        )
        for name in (
            "edge1/x/y",
            "edge1/2026.12.08.1/x",
            "edge1/２０２６.12.08.1",
            "edge1/2026.12.08.1\n",
            "edge1/2026.02.30.1",
            "edge1/2026.12.08.007",
            "edge1/2026.12.08." + "9" * 5000,
            "EDGE1/2026.12.08.1",
            "edge1/2026.12.08.1 ",
            "2026.12.08.1",
        ):
            self.assertIsNone(rc.parse_tag(name), name)

    def test_a_tag_is_ordered_by_day_then_number(self) -> None:
        names = ("edge1/2026.12.08.9", "edge1/2026.12.08.10", "edge1/2026.12.09.1")
        versions = [tag.version for tag in map(rc.parse_tag, names) if tag is not None]
        self.assertEqual(len(versions), 3)
        self.assertEqual(versions, sorted(versions))
        self.assertEqual(len(set(versions)), 3)

    def test_the_name_prints_as_it_was_read(self) -> None:
        self.assertEqual("edge1/2026.12.08.1", str(rc.parse_tag("edge1/2026.12.08.1")))


class Rulesets(unittest.TestCase):
    def test_an_active_tag_ruleset_is_enough(self) -> None:
        self.assertIsNone(rc.ruleset_refusal(active_rulesets()))

    def test_a_null_or_unreadable_bypass_list_is_never_none_of_them(self) -> None:
        for bypass in (None, "x", 7, {"a": 1}):
            found = rc.ruleset_refusal(
                [
                    {
                        "name": rc.RULESET_NAME,
                        "target": "tag",
                        "enforcement": "active",
                        "bypass_actors": bypass,
                    }
                ]
            )
            self.assertIn("bypass list", found or "accepted", repr(bypass))

    def test_anything_that_is_not_a_list_of_mappings_is_not_read(self) -> None:
        documents: list[object] = [None, "x", 3, {}, [None], ["x"], [[]], []]
        for document in documents:
            self.assertIsNotNone(rc.ruleset_refusal(document), repr(document))


class DeliveredList(unittest.TestCase):
    def test_the_real_list_holds_the_nine_hosts_and_one_reason(self) -> None:
        found = rc.read_delivered()
        self.assertEqual(
            dict(found.routes),
            {
                "app1": "pull",
                "appt1": "pull",
                "db1": "pull",
                "dbt1": "pull",
                "demo1": "push",
                "edge1": "pull",
                "edget": "pull",
                "mx1": "pull",
                "ops1": "pull",
            },
        )
        self.assertEqual(sorted(found.excluded), [])
        self.assertEqual(sorted(found.not_enrolled), ["micros1"])

    def test_every_playbook_is_in_one_section_and_every_host_has_a_playbook(self) -> None:
        self.assertEqual(rc.playbook_problems(ROOT, rc.read_delivered()), [])

    def test_a_playbook_in_no_section_is_named(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            playbooks = root / rc.PLAYBOOKS
            playbooks.mkdir(parents=True)
            for host in (*HOSTS, "mx1", "micros1", "edge9"):
                (playbooks / f"{host}.yml").write_text("[]\n", encoding="utf-8")
            self.assertEqual(
                rc.playbook_problems(root, rc.read_delivered()),
                ["playbook edge9 is in no section of the list"],
            )
            (playbooks / "ops1.yml").unlink()
            self.assertIn(
                "host ops1 is listed but has no playbook",
                rc.playbook_problems(root, rc.read_delivered()),
            )

    def test_the_push_host_is_the_one_the_pull_trigger_role_serves_by_bundle(self) -> None:
        text = (ROOT / "ansible/roles/pull_trigger/vars/main.yml").read_text(encoding="utf-8")
        bundle = yaml.safe_load(text)["pull_trigger_bundle_hosts"]
        pushed = sorted(
            host for host, route in rc.read_delivered().routes.items() if route == "push"
        )
        self.assertEqual(pushed, sorted(bundle))

    def test_mx1_is_a_pull_host_and_micros1_is_still_not_delivered(self) -> None:
        self.assertEqual("pull", rc.read_delivered().routes["mx1"])
        self.assertNotIn("micros1", rc.read_delivered().routes)

    def test_a_list_that_is_wrong_is_refused(self) -> None:
        good_text = (ROOT / "ansible/checks/delivered_hosts.json").read_text(encoding="utf-8")
        bad = {
            "not JSON": "{",
            "a list": "[]",
            "another schema": good_text.replace('"schema": 1', '"schema": 2'),
            "a key given twice": good_text.replace(
                '"app1": "pull"', '"app1": "pull", "app1": "push"'
            ),
            "a route that is neither": good_text.replace('"demo1": "push"', '"demo1": "ssh"'),
            "a host in two sections": good_text.replace('"mx1":', '"edge1":'),
            "a host named in capitals": good_text.replace('"app1"', '"App1"'),
            "no delivered host": (
                '{"schema": 1, "delivered": {}, "excluded": {}, "not_enrolled": {}}'
            ),
            "a section missing": '{"schema": 1, "delivered": {"a": "pull"}, "excluded": {}}',
            "a reason that is empty": good_text.replace(
                '"not enrolled for delivery yet; enrolling it adds one line to delivered"', '""'
            ),
        }
        for label, text in bad.items():
            with self.subTest(label), self.assertRaises(rc.DeliveredError):
                rc.load_delivered(text)

    def test_a_file_that_cannot_be_read_is_refused(self) -> None:
        with self.assertRaises(rc.DeliveredError):
            rc.read_delivered(ROOT / "ansible/checks/no_such_list.json")

    def test_an_unreadable_list_refuses_the_cut_on_the_command_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "list.json"
            empty.write_text("{}", encoding="utf-8")
            self.assertEqual(
                1, run_main(ROOT, "check", *check_args(), "--delivered", str(empty))[0]
            )


def rows(*lines: str) -> str:
    """Join the lines of a planted file."""
    return "\n".join(lines) + "\n"


class ReturnSwitch(unittest.TestCase):
    """Returns may be switched on only once the hold marker is read for real."""

    def test_returns_are_off_or_the_hold_is_real_in_this_tree(self) -> None:
        self.assertEqual(rc.return_switch_problems(ROOT), [])

    def plant(self, root: Path, relative: str, text: str) -> None:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def scan(self, relative: str, text: str) -> list[str]:
        """Plant one file in an empty tree and return what the scan names."""
        with tempfile.TemporaryDirectory() as tmp:
            self.plant(Path(tmp), relative, text)
            return rc.return_switch_problems(Path(tmp))

    def spec(self, option: str) -> str:
        """An argument spec whose entry for the variable has the given lines."""
        return (
            "argument_specs:\n  main:\n    options:\n"
            f"      {rc.RETURN_VARIABLE}:\n{option}"
            "      other_option:\n        type: int\n        default: 1\n"
        )

    SPEC = "ansible/roles/pull_trigger/meta/argument_specs.yml"
    NAME = rc.RETURN_VARIABLE

    def test_switching_returns_on_with_the_stand_in_hold_is_a_problem(self) -> None:
        on = (
            "true", "True", "TRUE", "yes", "Yes", "on", "ON", "1", "'true'", '"True"', "'yes'",
            '"{{ pull_trigger_wanted }}"', "{{ some_var }}", "'{{ lookup(\"env\", \"X\") }}'",
            "", "~", "[1]", "{a: b}", "|\n  true\n", ">-\n  yes\n", "|\n  {{ wanted }}\n",
        )  # fmt: skip
        for value in on:
            with self.subTest(value=value):
                found = self.scan(
                    "ansible/roles/pull_trigger/defaults/main.yml",
                    f"{rc.RETURN_VARIABLE}: {value}\n",
                )
                self.assertEqual(1, len(found), found)
                self.assertIn("defaults/main.yml:1", found[0])
                self.assertIn("empty stand-in", found[0])

    def test_every_yaml_home_of_a_key_counts(self) -> None:
        name = rc.RETURN_VARIABLE
        homes = {
            "ansible/roles/r/vars/main.yml": f"{name}: true\n",
            "ansible/roles/r/defaults/main.yaml": f"{name}: true\n",
            "ansible/owner_vars/app1.yml": f"{name}: true\n",
            "ansible/playbooks/app1.yml": f"- hosts: all\n  vars:\n    {name}: true\n",
            "ansible/playbooks/b.yml": rows(
                "- hosts: all", "  roles:", "    - role: r", "      vars:", f"        {name}: yes"
            ),
            "ansible/playbooks/c.yml": rows(
                "- hosts: all", "  tasks:", "    - ansible.builtin.set_fact:",
                f"        {name}: true",
            ),
            "ansible/playbooks/d.yml": rows(
                "- hosts: all", "  tasks:", f"    - ansible.builtin.set_fact: {name}=true"
            ),
            "ansible/playbooks/e.yml": rows(
                "- hosts: all", "  tasks:", "    - ansible.builtin.include_role:",
                "        name: r", "      vars:", f"        {name}: '{{{{ x }}}}'",
            ),
            "ansible/inventories/group_vars/all.yaml": f"  {name}: yes  # now\n",
            "ansible/checks/settings.json": f'{{"{name}": true}}\n',
            "ansible/inventories/production/host_vars/edge1": f"{name}: true\n",
            "ansible/inventories/production/group_vars/all/main": f"{name}: true\n",
            "ansible/inventories/production/host_vars/edge1/vars.txt": f"{name}: true\n",
            "ansible/inventories/hosts.yml": f"all:\n  hosts:\n    edge1:\n      {name}: true\n",
            "ansible/x.yml": f"- name: x\n  ansible.builtin.debug:\n    msg: ok\n  {name}: true\n",
            "ansible/y.yml": f'{{"{name}": true}}\n',
            "ansible/z.yml": f"? {name}\n: true\n",
        }  # fmt: skip
        for relative, text in homes.items():
            with self.subTest(relative):
                found = self.scan(relative, text)
                self.assertEqual(1, len(found), found)
                self.assertIn(relative, found[0])

    def test_an_extra_var_in_any_workflow_or_script_counts(self) -> None:
        name = rc.RETURN_VARIABLE
        homes = {
            ".github/workflows/x.yml": rows(
                "jobs:", "  a:", "    steps:", f"      - run: ansible-playbook -e {name}=true x"
            ),
            ".github/workflows/y.yml": rows(
                "jobs:", "  a:", "    steps:", "      - run: |", "          ansible-playbook \\",
                f"            -e '{name}=yes' x",
            ),
            ".github/workflows/z.yml": rows("env:", f"  EXTRA: '{{\"{name}\": true}}'"),
            ".github/workflows/w.yml": rows(
                "jobs:", "  a:", "    steps:",
                f"      - run: ansible-playbook --extra-vars {name}={{{{ inputs.on }}}}",
            ),
            ".github/actions/a/action.yml": rows(
                "runs:", "  steps:", f'    - run: ansible-playbook -e "{name}=1"'
            ),
            "ansible/tools/run.sh": f"ansible-playbook -e {name}=true site.yml\n",
            "ansible/tools/run.py": f'ARGS = ["-e", "{name}=true"]\n',
            "ansible/tools/run2.py": f'ARGS = ["-e", \'{{"{name}": true}}\']\n',
            "scripts/deploy.sh": f"ansible-playbook -e '{name}=True' x\n",
            "ansible/templates/vars.j2": f"{name}: {{{{ want }}}}\n",
            "ansible/extra.env": f"{name}=true\n",
        }  # fmt: skip
        for relative, text in homes.items():
            with self.subTest(relative):
                found = self.scan(relative, text)
                self.assertGreaterEqual(len(found), 1, found)
                self.assertIn(relative, found[0])

    def test_an_unparseable_mention_is_on_and_a_shape_not_understood_is_on(self) -> None:
        broken = {
            "ansible/a.yml": f"a: [unclosed\n{rc.RETURN_VARIABLE}: false\n",
            "ansible/b.yml": f"a: 1\na: 2\n{rc.RETURN_VARIABLE}: false\n",
            "ansible/c.yml": f"\tbad: tab\n{rc.RETURN_VARIABLE}: false\n",
            "ansible/inventories/host_vars/edge1": f"{{{rc.RETURN_VARIABLE}: false\n",
        }
        for relative, text in broken.items():
            with self.subTest(relative):
                found = self.scan(relative, text)
                self.assertEqual(1, len(found), found)
                self.assertIn("cannot be parsed", found[0])
        for value in ("[false]", "{enabled: false}", "~", "null", ""):
            with self.subTest(value=value):
                found = self.scan("ansible/d.yml", f"{rc.RETURN_VARIABLE}: {value}\n")
                self.assertEqual(1, len(found), found)

    def test_an_unparseable_file_that_does_not_mention_the_variable_is_not_read(self) -> None:
        self.assertEqual(self.scan("ansible/a.yml", "a: [unclosed\n"), [])

    def test_an_argument_spec_entry_with_default_false_is_clean(self) -> None:
        for default in ("false", "False", "'no'", "off", "0", "'false'"):
            with self.subTest(default=default):
                entry = rows(
                    "        type: bool",
                    "        description: >-",
                    "          Whether returns are on.",
                    f"        default: {default}",
                )
                self.assertEqual(self.scan(self.SPEC, self.spec(entry)), [])
        bare = "        type: bool\n        description: Returns.\n"
        self.assertEqual(self.scan(self.SPEC, self.spec(bare)), [], "no default sets nothing")

    def test_an_argument_spec_prose_that_names_a_switch_is_not_one(self) -> None:
        entry = (
            "        type: bool\n        default: false\n        description: >-\n"
            f"          Never pass -e {rc.RETURN_VARIABLE}=true by hand.\n"
        )
        self.assertEqual(self.scan(self.SPEC, self.spec(entry)), [])

    def test_an_argument_spec_entry_with_a_default_that_is_on_is_a_problem(self) -> None:
        for default in ("true", "True", "yes", "on", "1", "'true'", "'{{ x }}'", "~", "[true]"):
            with self.subTest(default=default):
                entry = f"        type: bool\n        default: {default}\n"
                found = self.scan(self.SPEC, self.spec(entry))
                self.assertEqual(1, len(found), found)
                self.assertIn("meta/argument_specs.yml:4", found[0])
                self.assertIn("argument spec's default", found[0])

    def test_an_argument_spec_entry_of_an_unexpected_shape_is_on(self) -> None:
        shapes = (
            f"argument_specs:\n  main:\n    options:\n      {rc.RETURN_VARIABLE}: true\n",
            f"argument_specs:\n  main:\n    options:\n      {rc.RETURN_VARIABLE}:\n",
            f"argument_specs:\n  main:\n    options:\n      {rc.RETURN_VARIABLE}: [1]\n",
            rows("argument_specs:", "  main:", "    other:", f"      {rc.RETURN_VARIABLE}:",
                 "        default: false"),
            f"{rc.RETURN_VARIABLE}:\n  type: bool\n  default: false\n",
        )  # fmt: skip
        for text in shapes:
            with self.subTest(text=text):
                self.assertEqual(1, len(self.scan(self.SPEC, text)))

    def test_the_spec_exemption_is_only_for_a_spec_file_in_a_meta_directory(self) -> None:
        entry = "        type: bool\n        default: false\n"
        text = self.spec(entry)
        for relative in (
            "ansible/roles/r/defaults/main.yml",
            "ansible/roles/r/vars/argument_specs.yml",
        ):
            with self.subTest(relative):
                self.assertEqual(1, len(self.scan(relative, text)))

    def test_a_vars_file_with_no_extension_counts_and_so_does_a_directory_of_them(self) -> None:
        homes = (
            "ansible/inventories/production/host_vars/edge1",
            "ansible/inventories/production/group_vars/all",
            "ansible/inventories/production/group_vars/all/main",
            "ansible/inventories/production/host_vars/edge1/vars.txt",
        )
        for relative in homes:
            with self.subTest(relative), tempfile.TemporaryDirectory() as tmp:
                self.plant(Path(tmp), relative, f"{rc.RETURN_VARIABLE}: true\n")
                found = rc.return_switch_problems(Path(tmp))
                self.assertEqual(1, len(found), found)
                self.assertIn(relative, found[0])

    def test_off_a_comment_a_use_and_a_document_are_not_a_switch(self) -> None:
        name = rc.RETURN_VARIABLE
        quiet = {
            "ansible/a.yml": f"{name}: false\n",
            "ansible/b.yml": f"{name}: False  # off\n",
            "ansible/c.yml": f"{name}: 'no'\n",
            "ansible/d.yml": f"{name}: off\n",
            "ansible/e.yml": f"{name}: 0\n",
            "ansible/f.yml": f"# {name}: true\n",
            "ansible/g.yml": f"- when: {name} | bool\n  ansible.builtin.debug:\n    msg: x\n",
            "ansible/h.yml": f"- when: {name} == 'x'\n  ansible.builtin.debug:\n    msg: x\n",
            "ansible/README.md": f"{name}: true\n",
            "ansible/roles/r/README.md": f"ansible-playbook -e {name}=true\n",
            "ansible/tools/run.sh": f"# ansible-playbook -e {name}=true\n",
            "ansible/tools/note.py": f'RETURN_ENABLED = "{name}"\n',
            "ansible/inventories/host_vars/edge1": f"{name}: false\n",
            "ansible/notes": f"{name}: false\n",
            "docs/index.md": f"{name}: true\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            for relative, text in quiet.items():
                self.plant(Path(tmp), relative, text)
            self.assertEqual(rc.return_switch_problems(Path(tmp)), [])

    def test_the_excluded_paths_are_exactly_the_ones_no_host_applies(self) -> None:
        name = rc.RETURN_VARIABLE
        unread = (
            "ansible/roles/r/tests/unit/test_x.py",
            "ansible/roles/r/tests/playbook.yml",
            "ansible/roles/r/molecule/default/converge.yml",
            "ansible/patterns/p/molecule/default/vars.yml",
            "ansible/patterns/p/tests/vars.yml",
            "ansible/tests/fixture.yml",
            "ansible/tools/test_run.py",
            "ansible/checks/test_x.py",
            "README.md",
        )
        for relative in unread:
            with self.subTest(relative):
                self.assertEqual(self.scan(relative, f"{name}: true\n"), [])
        read = (
            "ansible/roles/r/tasks/tests.yml",
            "ansible/roles/r/files/tests/vars.yml",
            "ansible/roles/r/defaults/molecule.yml",
            "ansible/tools/tests/vars.yml",
            "ansible/checks/run.py",
            "ansible/roles/tests/vars.yml",
            "tests/vars.yml",
            "hetzner/tests/vars.yml",
        )
        for relative in read:
            with self.subTest(relative):
                self.assertEqual(1, len(self.scan(relative, f"{name}: true\n")))

    def test_a_pruned_directory_is_not_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.plant(Path(tmp), "node_modules/x/a.yml", f"{self.NAME}: true\n")
            self.plant(Path(tmp), ".git/a.yml", f"{self.NAME}: true\n")
            self.assertEqual(rc.return_switch_problems(Path(tmp)), [])

    def link(self, root: Path, relative: str, target: str) -> None:
        """Make a symbolic link at one path to another path of the tree."""
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(os.path.relpath(root / target, path.parent))

    def test_a_symlink_is_read_at_its_own_path_whatever_its_target(self) -> None:
        name = self.NAME
        molecule = "ansible/roles/pull_trigger/molecule/default/ret.yml"
        targets = {
            molecule: f"{name}: true\n",
            "ansible/roles/r/tests/ret.yml": f"{name}: true\n",
            "ansible/tests/ret.yml": f"{name}: true\n",
            "docs/ret.md": f"{name}: true\n",
            "ansible/tools/test_ret.py": f"{name}: true\n",
        }
        for target, text in targets.items():
            with self.subTest(target), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.plant(root, target, text)
                self.link(root, "ansible/inventories/group_vars/all.yml", target)
                found = rc.return_switch_problems(root)
                self.assertEqual(1, len(found), found)
                self.assertIn("ansible/inventories/group_vars/all.yml:1", found[0])

    def test_a_symlink_to_a_directory_is_walked_at_the_link_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.plant(root, "ansible/roles/r/molecule/default/all", f"{self.NAME}: true\n")
            self.plant(root, "ansible/roles/r/molecule/default/off", f"{self.NAME}: false\n")
            self.link(root, "ansible/inventories/group_vars", "ansible/roles/r/molecule/default")
            found = rc.return_switch_problems(root)
            self.assertEqual(1, len(found), found)
            self.assertIn("ansible/inventories/group_vars/all:1", found[0])

    def test_a_link_that_is_itself_excluded_or_leads_to_off_or_nowhere_is_clean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.plant(root, "ansible/roles/r/tests/real.yml", f"{self.NAME}: true\n")
            self.link(root, "ansible/roles/r/tests/link.yml", "ansible/roles/r/tests/real.yml")
            self.plant(root, "ansible/off.yml", f"{self.NAME}: false\n")
            self.link(root, "ansible/off_link.yml", "ansible/off.yml")
            (root / "ansible/dangling.yml").symlink_to(root / "ansible/nowhere.yml")
            self.assertEqual(rc.return_switch_problems(root), [])

    def test_a_symlink_loop_ends(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.plant(root, "ansible/a/x.yml", f"{self.NAME}: true\n")
            self.link(root, "ansible/a/loop", "ansible/a")
            self.link(root, "ansible/back", "ansible")
            found = rc.return_switch_problems(root)
            self.assertTrue(found and all("x.yml:1" in line for line in found), found)

    def test_a_file_loaded_from_an_excluded_place_counts(self) -> None:
        name = self.NAME
        on = f"{name}: true\n"
        role = "ansible/roles/r"
        cases = {
            "include_vars file": (
                f"{role}/tasks/main.yml",
                rows("- ansible.builtin.include_vars:", "    file: tests/ret.yml"),
                f"{role}/tests/ret.yml",
            ),
            "include_vars one line": (
                f"{role}/tasks/main.yml",
                rows("- ansible.builtin.include_vars: ../molecule/default/ret.yml"),
                f"{role}/molecule/default/ret.yml",
            ),
            "include_vars short name": (
                f"{role}/tasks/main.yml",
                rows("- include_vars: tests/ret.yml"),
                f"{role}/tests/ret.yml",
            ),
            "include_vars dir": (
                f"{role}/tasks/main.yml",
                rows("- ansible.builtin.include_vars:", "    dir: tests/vars"),
                f"{role}/tests/vars/ret.yml",
            ),
            "vars_files": (
                "ansible/playbooks/app1.yml",
                rows("- hosts: all", "  vars_files:", "    - ../roles/r/tests/ret.yml"),
                f"{role}/tests/ret.yml",
            ),
            "lookup file": (
                f"{role}/tasks/main.yml",
                rows(
                    "- ansible.builtin.set_fact:",
                    "    x: \"{{ lookup('file', 'tests/ret.yml') }}\"",
                ),
                f"{role}/tests/ret.yml",
            ),
            "extra vars file in a workflow": (
                ".github/workflows/x.yml",
                rows(
                    "jobs:", "  a:", "    steps:",
                    f"      - run: ansible-playbook -e @{role}/tests/ret.yml x",
                ),
                f"{role}/tests/ret.yml",
            ),
            "extra vars file in a script": (
                "ansible/tools/run.sh",
                f"ansible-playbook --extra-vars=@{role}/molecule/default/ret.yml x\n",
                f"{role}/molecule/default/ret.yml",
            ),
            "a document": (
                f"{role}/tasks/main.yml",
                rows("- ansible.builtin.include_vars:", "    file: README.md"),
                f"{role}/README.md",
            ),
            "test file": (
                "ansible/playbooks/app1.yml",
                rows("- hosts: all", "  vars_files:", "    - ../tools/test_ret.py"),
                "ansible/tools/test_ret.py",
            ),
        }  # fmt: skip
        for label, (referrer, text, loaded) in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.plant(root, referrer, text)
                self.plant(root, loaded, on)
                self.assertEqual(1, len(rc.return_switch_problems(root)), label)
                found = rc.return_switch_problems(root)
                self.assertIn(f"{loaded}:1", found[0])
                self.assertIn(f"loaded by {referrer}:", found[0])

    def test_a_file_loaded_through_a_loaded_file_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.plant(
                root,
                "ansible/playbooks/a.yml",
                rows("- hosts: all", "  vars_files:", "    - ../roles/r/tests/one.yml"),
            )
            self.plant(root, "ansible/roles/r/tests/one.yml", rows("vars_files:", "  - two.yml"))
            self.plant(root, "ansible/roles/r/tests/two.yml", f"{self.NAME}: true\n")
            found = rc.return_switch_problems(root)
            self.assertEqual(1, len(found), found)
            self.assertIn("tests/two.yml:1", found[0])

    def test_a_templated_reference_into_an_excluded_place_loads_every_such_file_of_the_role(
        self,
    ) -> None:
        templates = (
            "{{ role_path }}/tests/ret.yml",
            "{{ role_path }}/molecule/{{ scenario }}/ret.yml",
            "{{ playbook_dir }}/{{ x }}/README.md",
        )
        for reference in templates:
            with self.subTest(reference), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.plant(
                    root,
                    "ansible/roles/r/tasks/main.yml",
                    rows("- ansible.builtin.include_vars:", f'    file: "{reference}"'),
                )
                on = f"{self.NAME}: true\n"
                self.plant(root, "ansible/roles/r/tests/a.yml", on)
                self.plant(root, "ansible/roles/r/molecule/default/b.yml", on)
                self.plant(root, "ansible/roles/r/README.md", on)
                self.plant(root, "ansible/roles/r/tests/off.yml", f"{self.NAME}: false\n")
                self.plant(root, "ansible/roles/other/tests/c.yml", on)
                found = rc.return_switch_problems(root)
                self.assertEqual(3, len(found), found)
                self.assertFalse([line for line in found if "other/" in line], found)

    def test_a_templated_lookup_into_an_excluded_place_loads_them_too(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.plant(
                root,
                "ansible/roles/r/tasks/main.yml",
                rows(
                    "- ansible.builtin.set_fact:",
                    "    x: \"{{ lookup('file', role_path + '/tests/' + f) }}\"",
                ),
            )
            self.plant(root, "ansible/roles/r/tests/a.yml", f"{self.NAME}: true\n")
            self.assertEqual(1, len(rc.return_switch_problems(root)))

    def test_what_nothing_loads_stays_excluded_and_a_loaded_off_file_is_clean(self) -> None:
        on = f"{self.NAME}: true\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.plant(root, "ansible/roles/r/tests/a.yml", on)
            self.plant(root, "ansible/roles/r/tests/b.yml", f"{self.NAME}: false\n")
            self.plant(root, "ansible/roles/r/tests/c.yml", "x: 1\n")
            self.plant(root, "ansible/roles/s/tests/d.yml", on)
            self.plant(
                root,
                "ansible/roles/r/tasks/main.yml",
                rows(
                    "- ansible.builtin.include_vars: tests/b.yml",
                    "- ansible.builtin.include_vars: tests/c.yml",
                    '- ansible.builtin.include_vars: "{{ some_file }}"',
                    '- ansible.builtin.include_vars: "{{ role_path }}/vars/main.yml"',
                ),
            )
            self.assertEqual(rc.return_switch_problems(root), [])

    def test_an_escaped_spelling_of_the_name_is_read_as_the_name(self) -> None:
        spelled = {
            "ansible/b.yml": '"pull_trigger_return_\\x65nabled": true\n',
            "ansible/c.yml": '"pull_trigger_return_\\u0065nabled": yes\n',
            "ansible/d.yml": '"pull_trigger_return_\\U00000065nabled": "{{ x }}"\n',
            "ansible/e.json": '{"pull_trigger_return_\\u0065nabled": true}\n',
            "ansible/f.yml": '"pull_trigger_return_\\\n   enabled": true\n',
            "ansible/g.yml": '"\\x70ull_trigger_return_enabled": true\n',
            "ansible/inventories/host_vars/edge1": '"pull_trigger_return_\\x65nabled": true\n',
            "ansible/h.yml": 'a:\n  - "pull_trigger_return_\\x65nabled": true\n',
            "ansible/i.yml": '"x": "-e pull_trigger_return_\\x65nabled=true"\n',
        }
        for relative, text in spelled.items():
            with self.subTest(relative):
                found = self.scan(relative, text)
                self.assertEqual(1, len(found), found)
                self.assertIn(relative, found[0])

    def test_an_escaped_spelling_that_is_off_or_unparseable_is_read_the_same_way(self) -> None:
        self.assertEqual(
            self.scan("ansible/a.yml", '"pull_trigger_return_\\x65nabled": false\n'), []
        )
        plain = "pull_trigger_return_\\x65nabled: true\n"
        self.assertEqual(self.scan("ansible/p.yml", plain), [], "a plain scalar has no escapes")
        broken = '"pull_trigger_return_\\x65nabled": [unclosed\n'
        found = self.scan("ansible/b.yml", broken)
        self.assertEqual(1, len(found), found)
        self.assertIn("cannot be parsed", found[0])
        self.assertEqual(self.scan("ansible/c.yml", "a: [unclosed\\x41\n"), [])

    def test_a_file_in_another_encoding_is_read_by_its_byte_order_mark(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ansible/a.yml"
            path.parent.mkdir(parents=True)
            path.write_bytes(f"{self.NAME}: true\n".encode("utf-16"))
            self.assertEqual(1, len(rc.return_switch_problems(Path(tmp))))

    def test_a_file_that_cannot_spell_the_name_is_not_parsed(self) -> None:
        with mock.patch.object(rc, "_yaml_reading", side_effect=AssertionError("parsed")):
            self.assertEqual(self.scan("ansible/a.yml", "a: 1\nb: [x\\y]\n"), [])
        self.assertFalse(rc._needs_parse("a: 1\n"))  # noqa: SLF001 - the pre-filter itself
        self.assertTrue(rc._needs_parse('"pull_trigger_return_\\x65nabled": 1'))  # noqa: SLF001

    def test_the_real_tree_is_scanned_quickly(self) -> None:
        started = time.perf_counter()
        rc.return_switch_problems(ROOT)
        self.assertLess(time.perf_counter() - started, 20.0)

    def test_a_real_hold_reader_lets_returns_be_switched_on(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.plant(Path(tmp), "ansible/a.yml", f"{rc.RETURN_VARIABLE}: true\n")
            self.assertEqual(rc.return_switch_problems(Path(tmp), lambda: frozenset()), [])
            self.assertEqual(1, len(rc.return_switch_problems(Path(tmp), rc.empty_hold)))

    def test_the_default_reader_is_the_stand_in_until_one_replaces_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.plant(Path(tmp), "ansible/a.yml", f"{rc.RETURN_VARIABLE}: true\n")
            self.assertIs(rc.hold_reader, rc.empty_hold)
            self.assertEqual(1, len(rc.return_switch_problems(Path(tmp))))
            with mock.patch.object(rc, "hold_reader", lambda: frozenset({"edge1"})):
                self.assertEqual(rc.return_switch_problems(Path(tmp)), [])

    def test_the_stand_in_holds_no_host_and_a_real_one_stops_a_cut(self) -> None:
        self.assertEqual(rc.empty_hold(), frozenset())
        with mock.patch.object(rc, "hold_reader", lambda: frozenset({"edge1"})):
            self.assertIn("is held", _refusal_of_default_hold())

    def test_sabotage_the_scan_and_a_switched_on_return_goes_unseen(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.plant(Path(tmp), "ansible/a.yml", f"{rc.RETURN_VARIABLE}: 'true'\n")
            self.plant(Path(tmp), ".github/w.yml", f"run: x -e {rc.RETURN_VARIABLE}=true\n")
            self.assertEqual(2, len(rc.return_switch_problems(Path(tmp))))
            with mock.patch.object(rc, "RETURN_SETTING", NEVER):
                self.assertEqual(1, len(rc.return_switch_problems(Path(tmp))), "text was a check")
            with mock.patch.object(rc, "RETURN_OFF", frozenset({"true"})):
                self.assertEqual(rc.return_switch_problems(Path(tmp)), [], "off was the check")

    def test_sabotage_the_new_reads_and_the_unreadable_goes_unseen(self) -> None:
        escaped = '"pull_trigger_return_\\x65nabled": true\n'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.plant(root, "ansible/roles/r/tests/ret.yml", f"{self.NAME}: true\n")
            self.plant(root, "ansible/roles/r/tasks/main.yml", "- include_vars: tests/ret.yml\n")
            self.plant(root, "ansible/e.yml", escaped)
            self.assertEqual(2, len(rc.return_switch_problems(root)))
            with mock.patch.object(rc, "_loaded_files", lambda *_: []):
                self.assertEqual(1, len(rc.return_switch_problems(root)), "loads were followed")
            literal = lambda text: rc.RETURN_VARIABLE in text or "include_vars" in text  # noqa: E731
            with mock.patch.object(rc, "_needs_parse", literal):
                self.assertEqual(1, len(rc.return_switch_problems(root)), "escapes were decoded")
            with mock.patch.object(rc, "_unescaped", lambda text: text):
                self.assertEqual(1, len(rc.return_switch_problems(root)), "escapes were decoded")

    def test_sabotage_ignoring_the_argument_specs_lets_a_default_that_is_on_through(self) -> None:
        on = self.spec("        type: bool\n        default: true\n")
        with tempfile.TemporaryDirectory() as tmp:
            self.plant(Path(tmp), self.SPEC, on)
            self.assertEqual(1, len(rc.return_switch_problems(Path(tmp))))
            with mock.patch.object(rc, "SPEC_NAMES", ()):
                self.assertEqual(1, len(rc.return_switch_problems(Path(tmp))), "read as plain yaml")
            with mock.patch.object(rc, "_spec_option_problem", lambda option: None):
                self.assertEqual(rc.return_switch_problems(Path(tmp)), [], "the spec was the check")


def _refusal_of_default_hold() -> str:
    """Run a cut with no hold passed, so check_cut uses the module's reader."""
    with tempfile.TemporaryDirectory() as tmp:
        world = World.build(Path(tmp) / "w")
        chosen = good(world)
        try:
            rc.check_cut(world.root, chosen.request, chosen.delivered, chosen.rulesets, TODAY)
        except rc.CutRefused as refusal:
            return str(refusal)
    return "allowed"


class NextTag(CutTestCase):
    def next(self, *tags: tuple[str, str], today: date = TODAY) -> str:
        with tempfile.TemporaryDirectory() as work:
            world = self.base.copy_to(Path(work) / "w")
            for name, where in tags:
                world.tag(name, getattr(world, where))
            return rc.next_tag(world.root, "edge1", today)

    def test_the_first_of_the_day_is_one(self) -> None:
        self.assertEqual("edge1/2026.12.08.1", self.next())
        self.assertEqual("db1/2026.12.08.1", self._for("db1"))

    def _for(self, host: str) -> str:
        with tempfile.TemporaryDirectory() as work:
            world = self.base.copy_to(Path(work) / "w")
            return rc.next_tag(world.root, host, TODAY)

    def test_the_next_follows_the_highest_of_the_day_by_number_not_by_name(self) -> None:
        self.assertEqual(
            "edge1/2026.12.08.11",
            self.next(("edge1/2026.12.08.9", "c2"), ("edge1/2026.12.08.10", "c3")),
        )

    def test_another_day_or_another_host_does_not_count(self) -> None:
        self.assertEqual("edge1/2026.12.08.1", self.next(("db1/2026.12.08.5", "c2")))
        self.assertEqual("edge1/2026.12.09.1", self.next(today=date(2026, 12, 9)))

    def test_a_forged_name_is_not_counted(self) -> None:
        self.assertEqual("edge1/2026.12.08.1", self.next(("edge1/2026.12.08.5/x", "c2")))

    def test_a_tag_dated_after_today_or_not_canonical_is_refused(self) -> None:
        for name in ("edge1/2026.12.09.1", "edge1/2026.13.40.1"):
            with self.subTest(name=name), self.assertRaises(rc.CutRefused):
                self.next((name, "c2"))

    def test_a_host_that_is_not_a_name_is_refused(self) -> None:
        for host in ("", "Edge1", "edge1/x", "edge1*", "--all"):
            with self.subTest(host=host), self.assertRaises(rc.CutRefused):
                rc.next_tag(ROOT, host, TODAY)


def check_args(
    host: str = "edge1", tag: str = "edge1/2026.12.08.1", commit: str = "", ref: str = rc.MAIN_REF
) -> list[str]:
    return ["--host", host, "--tag", tag, "--commit", commit, "--ref", ref, "--rulesets", "-"]


def run_main(root: Path, *args: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = rc.main(["--root", str(root), "--today", TODAY.isoformat(), *args])
    return code, out.getvalue(), err.getvalue()


class CommandLine(CutTestCase):
    """The command answers by its exit status, and it only reads."""

    def command(self, world: World, rulesets: object, **changes: str) -> tuple[int, str, str]:
        listing = world.root.parent / "rulesets.json"
        listing.write_text(json.dumps(rulesets), encoding="utf-8")
        args = check_args(commit=world.c3, **changes)
        args[args.index("-")] = str(listing)
        return run_main(world.root, "check", *args)

    def test_yes_exits_zero_and_creates_no_tag(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            world = self.base.copy_to(Path(work) / "w")
            before = world.git("for-each-ref", "refs/tags")
            code, out, _ = self.command(world, active_rulesets())
            self.assertEqual(code, 0)
            self.assertIn("edge1/2026.12.08.1 may be cut", out)
            self.assertEqual(before, world.git("for-each-ref", "refs/tags"))

    def test_no_exits_one_and_says_why(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            world = self.base.copy_to(Path(work) / "w")
            code, out, err = self.command(world, active_rulesets(), ref="refs/heads/topic")
            self.assertEqual((code, out), (1, ""))
            self.assertIn("release_cut: refused:", err)
            self.assertIn("refs/heads/main", err)

    def test_a_ruleset_file_that_is_not_json_exits_one(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            world = self.base.copy_to(Path(work) / "w")
            listing = world.root.parent / "bad.json"
            listing.write_text("not json", encoding="utf-8")
            args = check_args(commit=world.c3)
            args[args.index("-")] = str(listing)
            self.assertEqual(1, run_main(world.root, "check", *args)[0])
            args[args.index(str(listing))] = str(listing.with_name("missing.json"))
            self.assertEqual(1, run_main(world.root, "check", *args)[0])

    def test_the_caller_cannot_choose_the_tip_of_main(self) -> None:
        with self.assertRaises(TypeError):
            rc.CutRequest("edge1", "edge1/2026.12.08.1", "a" * 40, rc.MAIN_REF, tip_ref="x")  # type: ignore[call-arg]
        with tempfile.TemporaryDirectory() as work:
            world = self.base.copy_to(Path(work) / "w")
            world.git("update-ref", "refs/heads/review", world.c3)
            args = [*check_args(commit=world.c3), "--tip-ref", "refs/heads/review"]
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                run_main(world.root, "check", *args)
            self.assertEqual(error.exception.code, 2)

    def test_next_tag_prints_the_name(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            world = self.base.copy_to(Path(work) / "w")
            code, out, _ = run_main(world.root, "next-tag", "--host", "edge1")
            self.assertEqual((code, out), (0, "edge1/2026.12.08.1\n"))
            code, _, err = run_main(world.root, "next-tag", "--host", "Edge1")
            self.assertEqual(code, 1)
            self.assertIn("refused", err)

    def test_only_reading_git_commands_are_run(self) -> None:
        original = delivery_select.git
        seen: list[str] = []

        def recording(root: Path, *args: str) -> bytes:
            seen.append(args[0])
            return original(root, *args)

        with tempfile.TemporaryDirectory() as work:
            world = self.base.copy_to(Path(work) / "w")
            chosen = good(world)
            with mock.patch.object(delivery_select, "git", recording):
                rc.check_cut(world.root, chosen.request, chosen.delivered, chosen.rulesets, TODAY)
                rc.next_tag(world.root, "edge1", TODAY)
        self.assertTrue(seen)
        self.assertEqual(set(seen) - READ_ONLY_GIT, set())

    def test_the_program_holds_no_write_to_a_tag_or_an_api(self) -> None:
        source = (Path(rc.__file__)).read_text(encoding="utf-8")
        for forbidden in (
            "subprocess",
            "urllib",
            "requests",
            "http",
            "git push",
            '"tag", "-a"',
            "POST",
        ):
            self.assertNotIn(forbidden, source, forbidden)


class SelectReaderAgrees(unittest.TestCase):
    """The reader of host tags in release_select holds the same whole form."""

    def test_both_read_one_pattern(self) -> None:
        names = (
            "edge1/2026.12.08.1",
            "edge1/x/y",
            "edge1/2026.12.08.1/x",
            "a/2026.01.01.1",
            "edge1/2026.13.45.1",
            "edge1/2026.02.30.1",
            "edge1/2026.12.08.01",
            "edge1/2026.12.08.0",
            "edge1/2026.12.08.1\n",
            "edge/2026.12.08.10",
        )
        for name in names:
            parts = release_select.host_tag_parts(name)
            tag = rc.parse_tag(name)
            self.assertEqual(parts is not None, tag is not None, name)
            if parts is not None and tag is not None:
                self.assertEqual(parts, (tag.host, tag.day, tag.number), name)

    def test_the_cutter_has_no_reading_of_its_own(self) -> None:
        with mock.patch.object(release_select, "host_tag_parts", return_value=None):
            self.assertIsNone(rc.parse_tag("edge1/2026.12.08.1"))


if __name__ == "__main__":
    unittest.main()
