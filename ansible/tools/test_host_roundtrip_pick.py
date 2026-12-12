"""Tests for host_roundtrip_pick.py: which pair a host's nightly round trip runs.

The history is a small throwaway git repository whose commits each change one thing, so the pair
that changes an applied role, the pair that changes nothing the host applies, the pair that
changes a role the scenario skips and the pair an earlier night proved are all in one line of
commits. Every rule has a sabotage test: the mechanism is broken and the same check must go red,
naming what read wrong.
"""

from __future__ import annotations

import functools
import http.client
import io
import json
import os
import tempfile
import unittest
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import host_roundtrip as rt
import host_roundtrip_choice as choice
import host_roundtrip_pick as pick
import host_roundtrip_summary as summary
import skipped_reach as sr

HOST = "edget"
SKIP = ["egress_nat"]
SCENARIO = f"ansible/tools/host_roundtrip_scenarios/{HOST}.yml"
PLAYBOOK = (
    "---\n- name: A host\n  hosts: all\n  roles:\n"
    "    - role: ../roles/alpha\n    - role: ../roles/egress_nat\n"
)
BASE = {
    f"ansible/playbooks/{HOST}.yml": PLAYBOOK,
    "ansible/roles/alpha/tasks/main.yml": "- debug: msg=one\n",
    "ansible/roles/egress_nat/tasks/main.yml": "- debug: msg=one\n",
    SCENARIO: "host: edget\n",
    "hetzner/x": "a\n",
}


class History:
    """A throwaway repository; `commit` records one change and returns its id."""

    def __init__(self) -> None:
        self.path = Path(tempfile.mkdtemp())
        self.git("init", "-q")

    def git(self, *argv: str) -> str:
        done = sr.git(
            self.path,
            *("-c", "user.name=t", "-c", "user.email=t@example.invalid"),
            *("-c", "commit.gpgsign=false", *argv),
        )
        return done.decode("utf-8").strip()

    def commit(self, edits: Mapping[str, str]) -> str:
        for name, text in edits.items():
            target = self.path / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "change")
        return self.git("rev-parse", "HEAD")


def standard() -> tuple[History, list[str]]:
    """Six commits: base, an applied role changes, an ansible file no role reads changes, the
    skipped role changes, an applied role changes again, and a file outside ansible/ changes."""
    repo = History()
    ids = [
        repo.commit(BASE),
        repo.commit({"ansible/roles/alpha/tasks/main.yml": "- debug: msg=two\n"}),
        repo.commit({"ansible/tools/note.txt": "a\n"}),
        repo.commit({"ansible/roles/egress_nat/tasks/main.yml": "- debug: msg=two\n"}),
        repo.commit({"ansible/roles/alpha/defaults/main.yml": "alpha_x: 1\n"}),
        repo.commit({"hetzner/x": "b\n"}),
    ]
    return repo, ids


def pair(ids: list[str], newer: int) -> pick.Pair:
    """The adjacent pair whose newer commit is `ids[newer]`."""
    return pick.Pair(older=ids[newer - 1], newer=ids[newer])


def select(
    repo: History,
    tested: set[pick.Pair] | None = None,
    tries: dict[pick.Pair, int] | None = None,
    horizon: str | None = None,
    last_head: str | None = None,
) -> choice.Choice:
    """The night's pick, given the pairs with a verdict, the tries of those with none, the head of
    the oldest night read and the head of the newest."""
    seen = pick.Seen(frozenset(tested or ()), dict(tries or {}), (), horizon, last_head)
    return pick.select(repo.path, HOST, SKIP, "HEAD", seen, choice.HISTORY_READ)


class SelectionTest(unittest.TestCase):
    def test_a_pair_that_changes_a_role_the_host_applies_is_chosen(self) -> None:
        repo, ids = standard()
        found = select(repo)
        self.assertEqual(found.outcome, choice.OUTCOME_PAIR)
        self.assertEqual((found.older, found.newer), (ids[3], ids[4]))
        self.assertEqual(dict(found.passed_over), {choice.EMPTY: 1})

    def test_an_empty_pair_is_skipped(self) -> None:
        repo, ids = standard()
        found = select(repo, {pair(ids, 4)})
        # The tip's pair changed only hetzner/, the next is tested, the one after it is refused,
        # the one after that changed an ansible file no role reads, then the first change.
        self.assertEqual((found.older, found.newer), (ids[0], ids[1]))
        self.assertEqual(found.passed_over[choice.EMPTY], 2)

    def test_a_pair_the_reach_reader_refuses_is_skipped(self) -> None:
        repo, ids = standard()
        status = pick.pair_status(repo.path, HOST, SKIP, pair(ids, 3))
        self.assertEqual(status, choice.REFUSED)
        found = select(repo, {pair(ids, 4)})
        self.assertEqual(found.passed_over[choice.REFUSED], 1)
        self.assertNotEqual(found.newer, ids[3])

    def test_a_pair_an_earlier_night_proved_is_skipped(self) -> None:
        repo, ids = standard()
        found = select(repo, {pair(ids, 4)})
        self.assertEqual(found.passed_over[choice.TESTED], 1)
        self.assertNotEqual(found.newer, ids[4])

    def test_no_candidate_reads_nothing_proven(self) -> None:
        repo, ids = standard()
        found = select(repo, {pair(ids, 4), pair(ids, 1)})
        self.assertEqual(found.outcome, choice.OUTCOME_NONE)
        self.assertFalse(found.has_pair)
        self.assertEqual((found.older, found.newer), ("", ""))
        self.assertEqual(found.passed_over[choice.TESTED], 2)
        self.assertIn("no pair to run", choice.describe(found))

    def test_only_the_newest_few_pairs_that_would_run_are_weighed(self) -> None:
        repo, ids = standard()
        with mock.patch.object(pick, "CANDIDATE_LIMIT", 1):
            found = select(repo, {pair(ids, 4)})
        self.assertEqual(found.outcome, choice.OUTCOME_NONE)

    def test_a_pair_older_than_the_scenario_file_is_too_old(self) -> None:
        repo = History()
        first = repo.commit({k: v for k, v in BASE.items() if k != SCENARIO})
        second = repo.commit({"ansible/roles/alpha/tasks/main.yml": "- debug: msg=two\n"})
        third = repo.commit({SCENARIO: "host: edget\n"})
        fourth = repo.commit({"ansible/roles/alpha/tasks/main.yml": "- debug: msg=three\n"})
        found = select(repo, {pick.Pair(third, fourth)})
        self.assertEqual(found.outcome, choice.OUTCOME_NONE)
        # (third, fourth) is the one pair whose older commit is not before the scenario file;
        # it is tested, so nothing is left, and the two pairs before it are too old.
        self.assertEqual(found.passed_over[choice.TOO_OLD], 2)
        self.assertNotIn(first, (found.older, found.newer))
        self.assertNotEqual(second, found.older)

    def test_a_host_playbook_missing_at_the_older_commit_is_too_old(self) -> None:
        repo = History()
        first = repo.commit({"ansible/roles/alpha/tasks/main.yml": "- debug: msg=one\n"})
        second = repo.commit({k: v for k, v in BASE.items() if k != SCENARIO})
        self.assertEqual(
            pick.pair_status(repo.path, HOST, SKIP, pick.Pair(first, second)), choice.TOO_OLD
        )

    def test_a_skipped_role_in_neither_playbook_is_too_old(self) -> None:
        repo = History()
        bare = PLAYBOOK.replace("    - role: ../roles/egress_nat\n", "")
        first = repo.commit({**BASE, f"ansible/playbooks/{HOST}.yml": bare})
        second = repo.commit({"ansible/roles/alpha/tasks/main.yml": "- debug: msg=two\n"})
        self.assertEqual(
            pick.pair_status(repo.path, HOST, SKIP, pick.Pair(first, second)), choice.TOO_OLD
        )

    def test_a_history_with_no_pair_at_all_reads_nothing_proven(self) -> None:
        repo = History()
        repo.commit(BASE)
        found = select(repo)
        self.assertEqual((found.outcome, found.scanned), (choice.OUTCOME_NONE, 0))

    def test_sabotage_an_empty_pair_chosen_is_red(self) -> None:
        def check() -> None:
            repo, ids = standard()
            found = select(repo)
            if found.newer != ids[4]:
                self.fail(f"fail-open: a pair that changes nothing was chosen: {found.newer}")

        check()
        with (
            mock.patch.object(pick, "pair_status", return_value=choice.CHANGES),
            self.assertRaisesRegex(AssertionError, "fail-open: a pair that changes nothing"),
        ):
            check()

    def test_sabotage_a_pair_already_proven_chosen_again_is_red(self) -> None:
        def check() -> None:
            repo, ids = standard()
            found = select(repo, {pair(ids, 4)})
            if found.newer == ids[4]:
                self.fail("fail-open: a pair an earlier night proved was chosen again")

        check()
        original = pick.walk

        def forgetful(
            host: str,
            pairs: list[pick.Pair],
            status_of: Callable[[int, pick.Pair], str],
            seen: object,
            history: str,
        ) -> choice.Choice:
            return original(host, pairs, status_of, pick.Seen(), history)

        with (
            mock.patch.object(pick, "walk", forgetful),
            self.assertRaisesRegex(AssertionError, "fail-open: a pair an earlier night proved"),
        ):
            check()

    def test_sabotage_a_refused_pair_chosen_is_red(self) -> None:
        def check() -> None:
            repo, ids = standard()
            if pick.pair_status(repo.path, HOST, SKIP, pair(ids, 3)) != choice.REFUSED:
                self.fail("fail-open: a pair that changes a skipped role was not refused")

        check()
        with (
            mock.patch.object(sr, "skipped_reach", return_value=[]),
            self.assertRaisesRegex(AssertionError, "fail-open: a pair that changes a skipped"),
        ):
            check()


class TestedOnceTest(unittest.TestCase):
    """What the night after a red or a failed leg does. A pair that finished with any verdict about
    the host (clean, changed nothing, left something behind) is tested and the schedule never picks
    it again; a pair that gave no verdict is tried again once, then passed over."""

    def test_a_pair_that_left_something_behind_is_not_picked_again(self) -> None:
        repo, ids = standard()
        found = select(repo, {pair(ids, 4)})
        self.assertEqual(found.newer, ids[1])
        self.assertEqual(found.passed_over[choice.TESTED], 1)

    def test_a_pair_that_gave_no_verdict_is_picked_again_once(self) -> None:
        repo, ids = standard()
        found = select(repo, tries={pair(ids, 4): 1})
        self.assertEqual(found.newer, ids[4])
        self.assertNotIn(choice.TRIED, found.passed_over)

    def test_after_two_tries_without_a_verdict_the_pair_is_passed_over(self) -> None:
        repo, ids = standard()
        found = select(repo, tries={pair(ids, 4): 2})
        self.assertEqual(found.newer, ids[1])
        self.assertEqual(found.passed_over[choice.TRIED], 1)
        self.assertIn("tried twice", choice.describe(found))

    def test_a_pair_with_a_verdict_is_tested_whatever_the_tries_before_it(self) -> None:
        repo, ids = standard()
        found = select(repo, {pair(ids, 4)}, tries={pair(ids, 4): 1})
        self.assertEqual(found.passed_over[choice.TESTED], 1)
        self.assertNotIn(choice.TRIED, found.passed_over)

    def test_a_pair_that_landed_before_the_nights_read_is_not_weighed(self) -> None:
        repo, ids = standard()
        found = select(repo, horizon=ids[4])
        # Only pairs whose newer commit is after ids[4] could not have been tested before the
        # oldest night read: that is the tip's own pair, which changes nothing.
        self.assertEqual(found.outcome, choice.OUTCOME_NONE)
        self.assertEqual(found.passed_over[choice.BEYOND], 4)

    def test_a_horizon_outside_the_scanned_pairs_limits_nothing(self) -> None:
        repo, ids = standard()
        self.assertEqual(select(repo, horizon=A).newer, ids[4])

    def test_a_leftover_and_a_failed_leg_over_seven_nights(self) -> None:
        """The newest pair leaves something behind on night one, the other changing pair fails with
        no verdict every time: each is run, the failing one twice, and then no night is spent
        on either."""
        repo, ids = standard()
        leftover, failing = pair(ids, 4), pair(ids, 1)
        tested: set[pick.Pair] = set()
        tries: dict[pick.Pair, int] = {}
        ran: list[pick.Pair | None] = []
        for _ in range(7):
            found = select(repo, tested, tries)
            if not found.has_pair:
                ran.append(None)
                continue
            chosen = pick.Pair(found.older, found.newer)
            ran.append(chosen)
            if chosen == leftover:
                tested.add(chosen)
            else:
                tries[chosen] = tries.get(chosen, 0) + 1
        self.assertEqual(ran, [leftover, failing, failing, None, None, None, None])
        self.assertEqual(ran.count(leftover), 1)

    def test_sabotage_a_leftover_pair_picked_again_is_red(self) -> None:
        def check() -> None:
            repo, ids = standard()
            found = select(repo, {pair(ids, 4)})
            if found.newer == ids[4]:
                self.fail("fail-open: a pair that left something behind was run again")

        check()
        original = pick.walk

        def forgetful(
            host: str,
            pairs: list[pick.Pair],
            status_of: Callable[[int, pick.Pair], str],
            seen: pick.Seen,
            history: str,
        ) -> choice.Choice:
            return original(host, pairs, status_of, pick.Seen(), history)

        with (
            mock.patch.object(pick, "walk", forgetful),
            self.assertRaisesRegex(AssertionError, "fail-open: a pair that left something"),
        ):
            check()

    def test_sabotage_a_pair_with_no_verdict_tried_for_ever_is_red(self) -> None:
        def check() -> None:
            repo, ids = standard()
            found = select(repo, tries={pair(ids, 4): 2})
            if found.newer == ids[4]:
                self.fail("fail-open: a pair with no verdict blocked the host a third time")

        check()
        original = pick.walk

        def uncounted(
            host: str,
            pairs: list[pick.Pair],
            status_of: Callable[[int, pick.Pair], str],
            seen: pick.Seen,
            history: str,
        ) -> choice.Choice:
            return original(host, pairs, status_of, pick.Seen(seen.tested, {}), history)

        with (
            mock.patch.object(pick, "walk", uncounted),
            self.assertRaisesRegex(AssertionError, "fail-open: a pair with no verdict blocked"),
        ):
            check()


class CoverageTest(unittest.TestCase):
    """Each host's leg says how many pairs that change it were seen and how many were not tested,
    because one test a night cannot test them all."""

    def test_the_pairs_that_change_the_host_are_counted_with_the_one_picked_tonight(self) -> None:
        repo, ids = standard()
        found = select(repo)
        assert found.coverage is not None  # noqa: S101 - narrows the type
        # Two pairs change the host; tonight tests one, so one is left untested.
        self.assertEqual((found.coverage.changing, found.coverage.untested), (2, 1))
        self.assertFalse(found.coverage.since_last_night)
        self.assertEqual(found.coverage.pairs, 5)
        self.assertEqual(found.newer, ids[4])

    def test_pairs_tested_on_earlier_nights_are_not_untested(self) -> None:
        repo, ids = standard()
        found = select(repo, {pair(ids, 4)})
        assert found.coverage is not None  # noqa: S101 - narrows the type
        self.assertEqual((found.coverage.changing, found.coverage.untested), (2, 0))

    def test_no_pair_tonight_counts_what_is_left_untested(self) -> None:
        repo, ids = standard()
        found = select(repo, {pair(ids, 4)}, tries={pair(ids, 1): 2})
        assert found.coverage is not None  # noqa: S101 - narrows the type
        self.assertEqual(found.outcome, choice.OUTCOME_NONE)
        self.assertEqual((found.coverage.changing, found.coverage.untested), (2, 1))

    def test_since_last_nights_tip_only_the_pairs_after_it_are_counted(self) -> None:
        repo, ids = standard()
        found = select(repo, last_head=ids[3])
        assert found.coverage is not None  # noqa: S101 - narrows the type
        self.assertTrue(found.coverage.since_last_night)
        self.assertEqual(found.coverage.pairs, 2)
        self.assertEqual((found.coverage.changing, found.coverage.untested), (1, 0))

    def test_a_last_tip_outside_the_scanned_pairs_counts_the_newest_pairs(self) -> None:
        repo, _ = standard()
        found = select(repo, last_head=A)
        assert found.coverage is not None  # noqa: S101 - narrows the type
        self.assertFalse(found.coverage.since_last_night)

    def test_the_words_state_it_per_host(self) -> None:
        repo, _ = standard()
        words = choice.describe(select(repo))
        self.assertIn("2 pairs that change this host", words)
        self.assertIn("1 not tested", words)

    def test_a_named_pair_has_no_coverage(self) -> None:
        repo, ids = standard()
        named = pick.named_pair(repo.path, HOST, ids[0], ids[2], "HEAD")
        self.assertIsNone(named.coverage)

    def test_sabotage_a_count_that_ignores_the_picked_pair_is_red(self) -> None:
        def check() -> None:
            repo, _ = standard()
            found = select(repo)
            if found.coverage is None or found.coverage.untested != 1:
                self.fail("fail-open: the pair run tonight was counted as untested")

        check()
        original = pick.coverage_of

        def careless(*args: object, **kwargs: object) -> choice.Coverage:
            found = original(*args, **kwargs)  # type: ignore[arg-type]
            return choice.Coverage(
                found.changing, found.changing, found.since_last_night, found.pairs
            )

        with (
            mock.patch.object(pick, "coverage_of", careless),
            self.assertRaisesRegex(AssertionError, "fail-open: the pair run tonight"),
        ):
            check()


class Night:
    """One night of the simulation: the tip then, the pair run, and what it showed."""

    def __init__(self, head: str, ran: pick.Pair | None, verdict: bool) -> None:
        self.head, self.ran, self.verdict = head, ran, verdict


def seen_after(nights: list[Night], window: int) -> pick.Seen:
    """What a leg reads: the last `window` nights, as `read_history` would return them."""
    read = nights[-window:]
    tested = frozenset(n.ran for n in read if n.ran is not None and n.verdict)
    tries: dict[pick.Pair, int] = {}
    for night in read:
        if night.ran is not None and night.ran not in tested:
            tries[night.ran] = tries.get(night.ran, 0) + 1
    return pick.Seen(tested, tries, (), read[0].head if len(read) == window else None)


class WindowTest(unittest.TestCase):
    """A pair tested more than `window` nights ago is forgotten. It must not be picked again while
    it can still be among the candidates, so only pairs newer than the oldest night read count."""

    WINDOW = 4

    @staticmethod
    @functools.cache
    def simulate(nights: int = 20, drop_horizon: bool = False) -> tuple[pick.Pair | None, ...]:
        repo = History()
        repo.commit(BASE)
        for step in range(12):
            repo.commit({"ansible/roles/alpha/defaults/main.yml": f"alpha_x: {step}\n"})
        log: list[Night] = []
        ran: list[pick.Pair | None] = []
        for number in range(nights):
            if number in (9, 10, 17):
                repo.commit({"ansible/roles/alpha/defaults/main.yml": f"alpha_y: {number}\n"})
            head = repo.git("rev-parse", "HEAD")
            seen = seen_after(log, WindowTest.WINDOW) if log else pick.Seen()
            if drop_horizon:
                seen = pick.Seen(seen.tested, seen.tries, seen.leftovers, None)
            found = pick.select(
                repo.path, HOST, SKIP, "HEAD", seen, choice.HISTORY_READ, lambda *_: choice.CHANGES
            )
            chosen = pick.Pair(found.older, found.newer) if found.has_pair else None
            ran.append(chosen)
            log.append(Night(head, chosen, True))
        return tuple(ran)

    def test_no_pair_is_run_twice_however_quiet_or_busy_the_nights(self) -> None:
        ran = [each for each in self.simulate(20, False) if each is not None]
        self.assertEqual(len(ran), len(set(ran)))
        self.assertGreaterEqual(len(ran), 7)

    def test_a_quiet_stretch_proves_nothing_rather_than_repeating(self) -> None:
        ran = self.simulate(20, False)
        self.assertEqual(ran[self.WINDOW + 1], None)
        self.assertEqual(ran[self.WINDOW + 2], None)

    def test_sabotage_forgetting_with_no_horizon_runs_a_pair_twice_and_is_red(self) -> None:
        def check(drop: bool) -> None:
            ran = [each for each in self.simulate(20, drop) if each is not None]
            if len(ran) != len(set(ran)):
                self.fail("fail-open: a pair was run again after the window forgot it")

        check(False)
        with self.assertRaisesRegex(AssertionError, "fail-open: a pair was run again"):
            check(True)


def run_ok(url: str) -> object:
    raise AssertionError(url)


def notice(standing: str, older: str, newer: str) -> dict[str, str]:
    return {
        "title": summary.TESTED_TITLE,
        "message": f"standing={standing} older={older} newer={newer}",
    }


def picked(older: str, newer: str) -> dict[str, str]:
    return {"title": pick.PICKED_TITLE, "message": f"older={older} newer={newer}"}


A, B, C, D = ("a" * 40, "b" * 40, "c" * 40, "d" * 40)
REPOSITORY = "o/r"
RUNS = f"/repos/{REPOSITORY}/actions/workflows/host-roundtrip.yml/runs"


def api(
    jobs: Mapping[int, list[dict[str, object]]],
    notes: Mapping[int, list[dict[str, str]]],
    fail_on: str = "",
    heads: Mapping[int, str] | None = None,
    fields: Mapping[int, dict[str, object]] | None = None,
    error: Exception | None = None,
) -> Callable[[str], object]:
    """A GitHub API stand-in: runs 1.., their jobs, and each job's annotations. `fields` edits a
    run's own fields; `error` is raised by every call."""

    def fetch(path: str) -> object:
        if error is not None:
            raise error
        if fail_on and fail_on in path:
            raise urllib.error.URLError("down")
        if path.startswith(RUNS):
            return {
                "workflow_runs": [
                    {
                        "id": run,
                        "head_sha": (heads or {}).get(run, A),
                        "event": "schedule",
                        "status": "completed",
                        "head_branch": "main",
                        "path": ".github/workflows/host-roundtrip.yml",
                        **(fields or {}).get(run, {}),
                    }
                    for run in sorted(jobs, reverse=True)
                ]
            }
        for run, listed in jobs.items():
            if path.startswith(f"/repos/{REPOSITORY}/actions/runs/{run}/jobs"):
                return {"jobs": listed}
        for job, annotated in notes.items():
            if path.startswith(f"/repos/{REPOSITORY}/check-runs/{job}/annotations"):
                return annotated
        raise AssertionError(path)

    return fetch


def leg(job: int, host: str = HOST, conclusion: str = "success") -> dict[str, object]:
    return {"id": job, "name": f"Round trip of {host} in containers", "conclusion": conclusion}


class HistoryTest(unittest.TestCase):
    def test_every_pair_a_hosts_own_leg_gave_a_verdict_on_is_tested(self) -> None:
        fetch = api(
            {2: [leg(21), leg(22, "app1")], 1: [leg(11)]},
            {
                21: [notice("clean", A, B)],
                22: [notice("clean", C, D)],
                11: [notice("nothing changed", B, C)],
            },
        )
        found, history = pick.read_history(HOST, REPOSITORY, fetch)
        self.assertEqual(found.tested, {pick.Pair(A, B), pick.Pair(B, C)})
        self.assertEqual(found.tries, {})
        self.assertEqual(found.leftovers, ())
        self.assertEqual(history, choice.HISTORY_READ)

    def test_a_leftover_is_tested_and_named_with_the_run_it_was_found_in(self) -> None:
        fetch = api(
            {2: [leg(21, conclusion="failure")], 1: [leg(11, conclusion="failure")]},
            {21: [notice("leftover", A, B)], 11: [notice("leftover", B, C)]},
        )
        found, _ = pick.read_history(HOST, REPOSITORY, fetch)
        self.assertEqual(found.tested, {pick.Pair(A, B), pick.Pair(B, C)})
        self.assertEqual(
            found.leftovers,
            (
                choice.Leftover(A, B, f"https://github.com/{REPOSITORY}/actions/runs/2"),
                choice.Leftover(B, C, f"https://github.com/{REPOSITORY}/actions/runs/1"),
            ),
        )

    def test_other_notices_other_conclusions_and_other_hosts_name_nothing(self) -> None:
        fetch = api(
            {1: [leg(11), leg(13), leg(14, conclusion="cancelled"), leg(15, "app1")]},
            {
                11: [{"title": "Other", "message": "standing=clean"}],
                13: [{"title": summary.TESTED_TITLE, "message": "standing=clean older=a newer=b"}],
                14: [notice("clean", C, D), picked(C, D)],
                15: [notice("clean", A, B)],
            },
        )
        found, history = pick.read_history(HOST, REPOSITORY, fetch)
        # The cancelled leg's verdict is never read, but that it picked a pair is a try.
        self.assertEqual(found.tested, frozenset())
        self.assertEqual((found.tries, found.leftovers), ({pick.Pair(C, D): 1}, ()))
        self.assertEqual(history, choice.HISTORY_READ)

    def test_a_leg_that_picked_a_pair_and_gave_no_verdict_is_a_try(self) -> None:
        fetch = api(
            {2: [leg(21, conclusion="failure")], 1: [leg(11, conclusion="failure")]},
            {21: [picked(A, B)], 11: [picked(A, B), picked(B, C)]},
        )
        found, _ = pick.read_history(HOST, REPOSITORY, fetch)
        self.assertEqual(found.tested, frozenset())
        self.assertEqual(found.tries, {pick.Pair(A, B): 2, pick.Pair(B, C): 1})

    def test_a_cancelled_leg_that_picked_a_pair_is_a_try_whatever_its_conclusion(self) -> None:
        # A pair that hangs until timeout-minutes may end `cancelled`: it must not be re-picked
        # every night.
        fetch = api(
            {2: [leg(21, conclusion="cancelled")], 1: [leg(11, conclusion="cancelled")]},
            {21: [picked(A, B)], 11: [picked(A, B)]},
        )
        found, _ = pick.read_history(HOST, REPOSITORY, fetch)
        self.assertEqual(found.tries, {pick.Pair(A, B): 2})

    def test_a_cancelled_leg_is_never_read_as_tested(self) -> None:
        fetch = api(
            {1: [leg(11, conclusion="cancelled")]},
            {11: [picked(A, B), notice("clean", A, B), notice("leftover", B, C)]},
        )
        found, _ = pick.read_history(HOST, REPOSITORY, fetch)
        self.assertEqual((found.tested, found.leftovers), (frozenset(), ()))
        self.assertEqual(found.tries, {pick.Pair(A, B): 1})

    def test_a_skipped_leg_is_not_a_try(self) -> None:
        fetch = api({1: [leg(11, conclusion="skipped")]}, {11: [picked(A, B)]})
        found, _ = pick.read_history(HOST, REPOSITORY, fetch)
        self.assertEqual(found.tries, {})

    def test_the_query_asks_only_for_completed_scheduled_runs_of_main(self) -> None:
        paths: list[str] = []
        inner = api({1: [leg(11)]}, {11: []})

        def spy(path: str) -> object:
            paths.append(path)
            return inner(path)

        pick.read_history(HOST, REPOSITORY, spy)
        for part in ("event=schedule", "status=completed", "branch=main"):
            self.assertIn(part, paths[0])

    def test_a_run_that_is_not_a_scheduled_run_of_this_workflow_on_main_is_not_read(self) -> None:
        wrong: list[dict[str, object]] = [
            {"event": "workflow_dispatch"},
            {"event": "pull_request"},
            {"head_branch": "rt-probe"},
            {"path": ".github/workflows/other.yml"},
            {"status": "in_progress"},
        ]
        for edit in wrong:
            with self.subTest(edit):
                fetch = api(
                    {1: [leg(11, conclusion="failure")]},
                    {11: [picked(A, B), notice("clean", A, B)]},
                    fields={1: edit},
                )
                found, history = pick.read_history(HOST, REPOSITORY, fetch)
                self.assertEqual((found.tested, found.tries), (frozenset(), {}))
                self.assertEqual(history, choice.HISTORY_READ)

    def test_sabotage_a_history_query_without_the_filter_is_red(self) -> None:
        def check() -> None:
            paths: list[str] = []
            inner = api({1: [leg(11)]}, {11: []})

            def spy(path: str) -> object:
                paths.append(path)
                return inner(path)

            pick.read_history(HOST, REPOSITORY, spy)
            if "event=schedule&status=completed" not in paths[0]:
                self.fail("fail-open: the history query reads runs that are not scheduled ones")

        check()
        with (
            mock.patch.object(pick, "RUNS_QUERY", "per_page={runs}"),
            self.assertRaisesRegex(AssertionError, "fail-open: the history query reads"),
        ):
            check()

    def test_sabotage_a_run_of_another_event_read_as_history_is_red(self) -> None:
        def check() -> None:
            fetch = api(
                {1: [leg(11)]}, {11: [notice("clean", A, B)]}, fields={1: {"event": "push"}}
            )
            found, _ = pick.read_history(HOST, REPOSITORY, fetch)
            if found.tested:
                self.fail("fail-open: a run that was not a scheduled one was read")

        check()
        with (
            mock.patch.object(pick, "is_scheduled_run", return_value=True),
            self.assertRaisesRegex(AssertionError, "fail-open: a run that was not"),
        ):
            check()

    def test_a_truncated_or_broken_reply_is_unreadable_not_a_crash(self) -> None:
        errors: list[Exception] = [
            http.client.IncompleteRead(b"x", 10),
            http.client.RemoteDisconnected("gone"),
            http.client.BadStatusLine("x"),
            TimeoutError("slow"),
            ConnectionResetError("reset"),
            json.JSONDecodeError("bad", "x", 0),
        ]
        for error in errors:
            with self.subTest(type(error).__name__), redirect_stderr(io.StringIO()):
                found, history = pick.read_history(HOST, REPOSITORY, api({}, {}, error=error))
                self.assertEqual((found, history), (pick.Seen(), choice.HISTORY_UNREAD))

    def test_sabotage_an_incomplete_read_that_escapes_is_red(self) -> None:
        def check() -> None:
            try:
                with redirect_stderr(io.StringIO()):
                    pick.read_history(
                        HOST, REPOSITORY, api({}, {}, error=http.client.IncompleteRead(b"x", 9))
                    )
            except http.client.HTTPException:
                self.fail("fail-open: a truncated reply crashed the pick")

        check()
        with (
            mock.patch.object(pick, "READ_ERRORS", (OSError, ValueError, TypeError)),
            self.assertRaisesRegex(AssertionError, "fail-open: a truncated reply crashed"),
        ):
            check()

    def test_a_pair_that_later_gave_a_verdict_is_tested_and_no_longer_a_try(self) -> None:
        fetch = api(
            {2: [leg(21)], 1: [leg(11, conclusion="failure")]},
            {21: [picked(A, B), notice("clean", A, B)], 11: [picked(A, B)]},
        )
        found, _ = pick.read_history(HOST, REPOSITORY, fetch)
        self.assertEqual((found.tested, found.tries), ({pick.Pair(A, B)}, {}))

    def test_the_horizon_is_the_head_of_the_oldest_run_when_the_window_is_full(self) -> None:
        jobs = {2: [leg(21)], 1: [leg(11)]}
        notes: dict[int, list[dict[str, str]]] = {21: [], 11: []}
        fetch = api(jobs, notes, heads={2: C, 1: D})
        found, _ = pick.read_history(HOST, REPOSITORY, fetch, runs=2)
        self.assertEqual(found.horizon, D)
        found, _ = pick.read_history(HOST, REPOSITORY, fetch, runs=3)
        self.assertIsNone(found.horizon)

    def test_a_run_with_no_readable_head_leaves_no_horizon(self) -> None:
        fetch = api({1: [leg(11)]}, {11: []}, heads={1: "not a commit"})
        found, _ = pick.read_history(HOST, REPOSITORY, fetch, runs=1)
        self.assertIsNone(found.horizon)

    def test_an_api_failure_is_said_and_keeps_what_was_read_but_sets_no_horizon(self) -> None:
        jobs = {2: [leg(21)], 1: [leg(11)]}
        notes = {21: [notice("clean", A, B)], 11: [notice("clean", B, C)]}
        with redirect_stderr(io.StringIO()):
            found, history = pick.read_history(
                HOST, REPOSITORY, api(jobs, notes, "/runs/1/"), runs=2
            )
            self.assertEqual((found.tested, history), ({pick.Pair(A, B)}, choice.HISTORY_PARTLY))
            self.assertIsNone(found.horizon)
            found, history = pick.read_history(HOST, REPOSITORY, api(jobs, notes, "/workflows/"))
        self.assertEqual((found, history), (pick.Seen(), choice.HISTORY_UNREAD))

    def test_a_reply_of_the_wrong_shape_is_unreadable_not_a_crash(self) -> None:
        with redirect_stderr(io.StringIO()):
            found, history = pick.read_history(HOST, REPOSITORY, lambda _path: ["x"])
        self.assertEqual((found, history), (pick.Seen(), choice.HISTORY_UNREAD))

    def test_the_token_is_tried_then_an_anonymous_read(self) -> None:
        seen: list[str | None] = []

        class Reply(io.BytesIO):
            def __enter__(self) -> Reply:
                return self

            def __exit__(self, *_: object) -> None:
                return None

        def opener(request: object, timeout: int) -> Reply:
            headers = dict(request.header_items())  # type: ignore[attr-defined]
            seen.append(headers.get("Authorization"))
            if headers.get("Authorization"):
                raise urllib.error.HTTPError("u", 403, "no", {}, None)  # type: ignore[arg-type]
            return Reply(json.dumps({"ok": True}).encode())

        with mock.patch.object(urllib.request, "urlopen", opener):
            self.assertEqual(pick.github_fetch("tok")("/x"), {"ok": True})
        self.assertEqual(seen, ["Bearer tok", None])


class MainTest(unittest.TestCase):
    def run_main(
        self, repo: History, argv: list[str], fetch: Callable[[str], object] | None = None
    ) -> tuple[int, str, Mapping[str, str], str]:
        out = Path(tempfile.mkdtemp())
        env = {
            "GITHUB_OUTPUT": str(out / "output"),
            "GITHUB_STEP_SUMMARY": str(out / "summary"),
            "GITHUB_REPOSITORY": REPOSITORY,
        }
        shown = io.StringIO()
        with redirect_stdout(shown), redirect_stderr(io.StringIO()):
            code = pick.main(
                ["--host", HOST, "--repo", str(repo.path), "--record", str(out / "pick.json"),
                 "--proof", str(out / "proof.json"), *argv],
                env,
                fetch or api({}, {}),
            )  # fmt: skip
        outputs = {}
        if (out / "output").exists():
            lines = (out / "output").read_text().splitlines()
            outputs = dict(line.split("=", 1) for line in lines)
        text = (out / "summary").read_text() if (out / "summary").exists() else ""
        self.record = out
        return code, shown.getvalue(), outputs, text

    def test_a_night_chooses_records_and_outputs_the_pair(self) -> None:
        repo, ids = standard()
        code, shown, outputs, text = self.run_main(repo, [])
        self.assertEqual(code, 0)
        self.assertEqual(
            shown, f"::notice title={pick.PICKED_TITLE}::older={ids[3]} newer={ids[4]}\n"
        )
        self.assertEqual(outputs, {"older": ids[3], "newer": ids[4], "outcome": "pair"})
        self.assertIn("Which pair this leg ran", text)
        found = choice.read(self.record / "pick.json", REPOSITORY)
        self.assertIsNotNone(found)
        self.assertFalse((self.record / "proof.json").exists())

    def test_a_pair_a_clean_leg_named_last_night_is_not_run_again(self) -> None:
        repo, ids = standard()
        fetch = api({1: [leg(11)]}, {11: [notice("clean", ids[3], ids[4])]})
        _, _, outputs, _ = self.run_main(repo, [], fetch)
        self.assertEqual(outputs["newer"], ids[1])

    def test_a_leftover_is_not_run_again_and_is_carried_to_the_tally_with_its_run(self) -> None:
        repo, ids = standard()
        fetch = api(
            {7: [leg(71, conclusion="failure")]}, {71: [notice("leftover", ids[3], ids[4])]}
        )
        _, _, outputs, _ = self.run_main(repo, [], fetch)
        self.assertEqual(outputs["newer"], ids[1])
        found = choice.read(self.record / "pick.json", REPOSITORY)
        assert found is not None  # noqa: S101 - narrows the type for the checks below
        self.assertEqual(
            found.leftovers,
            (choice.Leftover(ids[3], ids[4], f"https://github.com/{REPOSITORY}/actions/runs/7"),),
        )

    def test_a_pair_that_failed_twice_without_a_verdict_is_passed_over(self) -> None:
        repo, ids = standard()
        fetch = api(
            {2: [leg(21, conclusion="failure")], 1: [leg(11, conclusion="failure")]},
            {21: [picked(ids[3], ids[4])], 11: [picked(ids[3], ids[4])]},
        )
        _, _, outputs, _ = self.run_main(repo, [], fetch)
        self.assertEqual(outputs["newer"], ids[1])

    def test_a_truncated_reply_runs_the_newest_pair_and_says_not_read(self) -> None:
        repo, ids = standard()
        fetch = api({}, {}, error=http.client.IncompleteRead(b"x", 5))
        code, _, outputs, _ = self.run_main(repo, [], fetch)
        self.assertEqual((code, outputs["newer"]), (0, ids[4]))
        found = choice.read(self.record / "pick.json", REPOSITORY)
        assert found is not None  # noqa: S101 - narrows the type
        self.assertEqual(found.history, choice.HISTORY_UNREAD)

    def test_a_pair_that_failed_once_without_a_verdict_is_picked_again(self) -> None:
        repo, ids = standard()
        fetch = api({1: [leg(11, conclusion="failure")]}, {11: [picked(ids[3], ids[4])]})
        _, _, outputs, _ = self.run_main(repo, [], fetch)
        self.assertEqual(outputs["newer"], ids[4])

    def test_no_pair_and_a_named_pair_print_no_picked_notice(self) -> None:
        repo, ids = standard()
        _, shown, _, _ = self.run_main(repo, [f"--older={ids[0]}", f"--newer={ids[2]}"])
        self.assertNotIn(pick.PICKED_TITLE, shown)

    def test_no_pair_says_so_plainly_proves_nothing_and_writes_the_proof(self) -> None:
        repo, ids = standard()
        fetch = api(
            {1: [leg(11)]}, {11: [notice("clean", ids[3], ids[4]), notice("clean", ids[0], ids[1])]}
        )
        code, shown, outputs, text = self.run_main(repo, [], fetch)
        self.assertEqual(code, 0)
        self.assertEqual(outputs["outcome"], "none")
        self.assertIn("::notice title=Nothing proven tonight::", shown)
        self.assertIn("no pair", text)
        proof = json.loads((self.record / "proof.json").read_text())
        self.assertEqual(proof, {"standing": summary.STAND_NO_PAIR, "proved": False})

    def test_a_dispatch_that_names_a_pair_runs_it_as_named(self) -> None:
        repo, ids = standard()
        code, _, outputs, _ = self.run_main(repo, ["--older", ids[0][:10], "--newer", ids[2]])
        self.assertEqual(code, 0)
        self.assertEqual(outputs, {"older": ids[0], "newer": ids[2], "outcome": "explicit"})

    def test_a_dispatch_with_only_the_newer_commit_returns_to_before_the_latest_ansible_change(
        self,
    ) -> None:
        repo, ids = standard()
        _, _, outputs, _ = self.run_main(repo, ["--newer", ids[5]])
        self.assertEqual((outputs["older"], outputs["newer"]), (ids[3], ids[5]))

    def test_a_commit_that_is_not_a_commit_id_is_refused(self) -> None:
        repo, ids = standard()
        for bad in ("main", "--oops", ids[0] + "z", "0" * 40):
            with self.subTest(bad):
                code, _, outputs, _ = self.run_main(repo, [f"--older={bad}", f"--newer={ids[1]}"])
                self.assertEqual((code, outputs), (2, {}))

    def test_a_host_that_is_not_a_name_is_refused(self) -> None:
        repo, _ = standard()
        out = io.StringIO()
        with redirect_stderr(out):
            code = pick.main(["--host", "../x", "--repo", str(repo.path)], {}, api({}, {}))
        self.assertEqual(code, 2)

    def test_the_run_without_a_repository_name_still_chooses_and_says_it_could_not_read(
        self,
    ) -> None:
        repo, ids = standard()
        env = {"GITHUB_OUTPUT": str(Path(tempfile.mkdtemp()) / "o")}
        with redirect_stdout(io.StringIO()):
            code = pick.main(["--host", HOST, "--repo", str(repo.path)], env)
        self.assertEqual(code, 0)
        self.assertIn(f"newer={ids[4]}", Path(env["GITHUB_OUTPUT"]).read_text())

    def test_the_real_scenario_for_the_host_is_the_one_whose_skips_are_read(self) -> None:
        self.assertTrue(rt.load_scenario(HOST).skip_roles)
        self.assertTrue(os.path.isfile(rt.SCENARIO_DIR / f"{HOST}.yml"))


class RecordTest(unittest.TestCase):
    def test_a_record_reads_back_and_a_forged_one_does_not(self) -> None:
        found = choice.Choice(
            HOST, choice.OUTCOME_PAIR, A, B, {choice.EMPTY: 2}, 3, choice.HISTORY_READ
        )
        self.assertEqual(choice.parse(json.loads(json.dumps(found.record())), "o/r"), found)
        for edit in (
            {"host": "Bad Host"},
            {"older": "abc"},
            {"outcome": "pair", "older": "", "newer": ""},
            {"outcome": "none"},
            {"history": "maybe"},
            {"passed_over": {"made up": 1}},
            {"passed_over": {"empty": -1}},
            {"scanned": True},
            {"schema": 2},
        ):
            with self.subTest(edit):
                self.assertIsNone(choice.parse({**found.record(), **edit}, "o/r"))
        self.assertIsNone(choice.parse(["x"], "o/r"))

    def test_leftovers_are_kept_in_the_record_and_a_forged_one_is_refused(self) -> None:
        run = "https://github.com/o/r/actions/runs/5"
        found = choice.Choice(
            HOST,
            choice.OUTCOME_NONE,
            "",
            "",
            {},
            1,
            choice.HISTORY_READ,
            leftovers=(choice.Leftover(A, B, run),),
        )
        self.assertEqual(choice.parse(json.loads(json.dumps(found.record())), "o/r"), found)
        good = {"older": A, "newer": B, "run": run}
        for edit in (
            "yes",
            [{**good, "run": "https://example.invalid/actions/runs/5"}],
            [{**good, "run": "https://github.com/other/r/actions/runs/5"}],
            [{**good, "run": "https://github.com/o/r2/actions/runs/5"}],
            [{**good, "run": "https://github.com/x/o/r/actions/runs/5"}],
            [{**good, "run": run + "x"}],
            [{**good, "older": "abc"}],
            [{**good, "extra": 1}],
            [good] * 101,
            ["x"],
        ):
            with self.subTest(edit):
                self.assertIsNone(choice.parse({**found.record(), "leftovers": edit}, "o/r"))

    def test_a_leftover_link_is_only_read_for_the_repository_it_names(self) -> None:
        run = "https://github.com/o/r/actions/runs/5"
        found = choice.Choice(
            HOST,
            choice.OUTCOME_NONE,
            "",
            "",
            {},
            1,
            choice.HISTORY_READ,
            leftovers=(choice.Leftover(A, B, run),),
        )
        self.assertIsNotNone(choice.parse(found.record(), "o/r"))
        for other in ("other/r", "o/other", "", "o/r/x", "../r"):
            with self.subTest(other):
                self.assertIsNone(choice.parse(found.record(), other))

    def test_sabotage_a_leftover_link_to_another_repository_is_red(self) -> None:
        run = "https://github.com/someone/else/actions/runs/5"
        found = choice.Choice(
            HOST,
            choice.OUTCOME_NONE,
            "",
            "",
            {},
            1,
            choice.HISTORY_READ,
            leftovers=(choice.Leftover(A, B, run),),
        )

        def check() -> None:
            if choice.parse(found.record(), "o/r") is not None:
                self.fail("fail-open: a link to another repository was printed")

        check()
        with (
            mock.patch.object(choice, "run_link_ok", return_value=True),
            self.assertRaisesRegex(AssertionError, "fail-open: a link to another"),
        ):
            check()

    def test_the_record_carries_how_many_changing_pairs_were_not_tested(self) -> None:
        found = choice.Choice(
            HOST,
            choice.OUTCOME_PAIR,
            A,
            B,
            {},
            3,
            choice.HISTORY_READ,
            coverage=choice.Coverage(changing=6, untested=5, since_last_night=True, pairs=9),
        )
        self.assertEqual(choice.parse(json.loads(json.dumps(found.record())), "o/r"), found)
        for edit in (
            {"changing": 2, "untested": 3},
            {"changing": -1},
            {"changing": True},
            {"since_last_night": "yes"},
            {"pairs": 100_001},
            {"extra": 1},
        ):
            base = {"changing": 6, "untested": 5, "since_last_night": True, "pairs": 9}
            with self.subTest(edit):
                record = {**found.record(), "coverage": {**base, **edit}}
                self.assertIsNone(choice.parse(record, "o/r"))

    def test_the_words_carry_no_value_and_name_what_was_passed_over(self) -> None:
        found = choice.Choice(
            HOST,
            choice.OUTCOME_PAIR,
            A,
            B,
            {choice.EMPTY: 2, choice.TESTED: 1},
            4,
            choice.HISTORY_UNREAD,
        )
        words = choice.describe(found)
        self.assertIn("passed over 3 newer", words)
        self.assertIn("2 changed nothing the host applies", words)
        self.assertIn("1 already tested on an earlier night", words)
        self.assertIn("could not be read", words)
        self.assertEqual(choice.pair_text(found), "aaaaaaaa -> bbbbbbbb")


if __name__ == "__main__":
    unittest.main()
