"""Tests for host_roundtrip_pick.py: which pair a host's nightly round trip runs.

The history is a small throwaway git repository whose commits each change one thing, so the pair
that changes an applied role, the pair that changes nothing the host applies, the pair that
changes a role the scenario skips and the pair an earlier night proved are all in one line of
commits. Every rule has a sabotage test: the mechanism is broken and the same check must go red,
naming what read wrong.
"""

from __future__ import annotations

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
    left: set[pick.Pair] | None = None,
    last: tuple[pick.Pair, str] | None = None,
) -> choice.Choice:
    """The night's pick, given the pairs proven earlier, those that left something behind, and
    the pair and standing of last night's leg."""
    seen = pick.Seen(frozenset(tested or ()), frozenset(left or ()), last)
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


class RepeatTest(unittest.TestCase):
    """What the night after a red leg does: a pair that left something behind is not proven, is
    run again on every second night, and never stops the host testing other pairs."""

    def test_a_pair_that_left_something_is_run_again_when_last_night_ran_another(self) -> None:
        repo, ids = standard()
        leftover = pair(ids, 4)
        found = select(repo, left={leftover}, last=(pair(ids, 1), "clean"))
        self.assertEqual((found.older, found.newer), (leftover.older, leftover.newer))
        self.assertTrue(found.repeat)
        self.assertIn("it left something behind", choice.describe(found))

    def test_a_repeat_comes_before_a_newer_pair_not_yet_run(self) -> None:
        repo, ids = standard()
        older_pair = pair(ids, 1)
        found = select(repo, left={older_pair}, last=(pair(ids, 4), "clean"))
        self.assertEqual(found.newer, ids[1])
        self.assertTrue(found.repeat)

    def test_the_night_after_a_leftover_the_pair_rests_and_another_pair_runs(self) -> None:
        repo, ids = standard()
        leftover = pair(ids, 4)
        found = select(repo, left={leftover}, last=(leftover, "leftover"))
        self.assertFalse(found.repeat)
        self.assertEqual(found.newer, ids[1])
        self.assertEqual(found.passed_over[choice.REST], 1)

    def test_a_leftover_pair_is_never_counted_as_proven(self) -> None:
        repo, ids = standard()
        leftover = pair(ids, 4)
        found = select(repo, left={leftover}, last=None)
        self.assertEqual(found.newer, ids[4])
        self.assertNotIn(choice.TESTED, found.passed_over)

    def test_a_pair_cannot_be_both_resting_and_the_only_one_a_host_ever_tests(self) -> None:
        """Seven nights with the newest pair always leaving something: it runs on every second
        night, and the other nights run each other pair once."""
        repo, ids = standard()
        leftover, other = pair(ids, 4), pair(ids, 1)
        proven: set[pick.Pair] = set()
        last: tuple[pick.Pair, str] | None = None
        ran: list[pick.Pair | None] = []
        for _ in range(7):
            found = select(repo, proven, {leftover}, last)
            if not found.has_pair:
                ran.append(None)
                last = None
                continue
            ran.append(pick.Pair(found.older, found.newer))
            if ran[-1] == leftover:
                last = (leftover, "leftover")
            else:
                proven.add(pick.Pair(found.older, found.newer))
                last = (pick.Pair(found.older, found.newer), "clean")
        self.assertEqual(ran[:3], [leftover, other, leftover])
        self.assertEqual(ran, [leftover, other, leftover, None, leftover, None, leftover])
        self.assertIn(other, ran)
        self.assertGreaterEqual(ran.count(leftover), 3)
        # No night ran the leftover pair twice running.
        for first, second in zip(ran, ran[1:], strict=False):
            self.assertFalse(first == second == leftover)

    def test_sabotage_a_leftover_pair_that_never_rests_starves_the_host_and_is_red(self) -> None:
        def check() -> None:
            repo, ids = standard()
            leftover = pair(ids, 4)
            found = select(repo, left={leftover}, last=(leftover, "leftover"))
            if found.newer == ids[4]:
                self.fail("fail-open: a pair that left something ran two nights running")

        check()
        original = pick.walk

        def never_rests(
            host: str,
            pairs: list[pick.Pair],
            status_of: Callable[[int, pick.Pair], str],
            seen: pick.Seen,
            history: str,
        ) -> choice.Choice:
            return original(
                host, pairs, status_of, pick.Seen(seen.proven, seen.left, None), history
            )

        with (
            mock.patch.object(pick, "walk", never_rests),
            self.assertRaisesRegex(AssertionError, "fail-open: a pair that left something ran"),
        ):
            check()

    def test_sabotage_a_leftover_pair_treated_as_proven_vanishes_and_is_red(self) -> None:
        def check() -> None:
            repo, ids = standard()
            leftover = pair(ids, 4)
            found = select(repo, left={leftover}, last=(pair(ids, 1), "clean"))
            if found.newer != ids[4]:
                self.fail("fail-open: a pair that left something was never run again")

        check()
        original = pick.walk

        def as_proven(
            host: str,
            pairs: list[pick.Pair],
            status_of: Callable[[int, pick.Pair], str],
            seen: pick.Seen,
            history: str,
        ) -> choice.Choice:
            return original(host, pairs, status_of, pick.Seen(seen.proven | seen.left), history)

        with (
            mock.patch.object(pick, "walk", as_proven),
            self.assertRaisesRegex(AssertionError, "fail-open: a pair that left something was"),
        ):
            check()


def run_ok(url: str) -> object:
    raise AssertionError(url)


def notice(standing: str, older: str, newer: str) -> dict[str, str]:
    return {
        "title": summary.TESTED_TITLE,
        "message": f"standing={standing} older={older} newer={newer}",
    }


A, B, C, D = ("a" * 40, "b" * 40, "c" * 40, "d" * 40)
REPOSITORY = "o/r"
RUNS = f"/repos/{REPOSITORY}/actions/workflows/host-roundtrip.yml/runs"


def api(
    jobs: Mapping[int, list[dict[str, object]]],
    notes: Mapping[int, list[dict[str, str]]],
    fail_on: str = "",
) -> Callable[[str], object]:
    """A GitHub API stand-in: runs 1.., their jobs, and each job's annotations."""

    def fetch(path: str) -> object:
        if fail_on and fail_on in path:
            raise urllib.error.URLError("down")
        if path.startswith(RUNS):
            return {"workflow_runs": [{"id": run} for run in sorted(jobs, reverse=True)]}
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
    def test_the_pairs_the_hosts_own_clean_legs_named_are_read(self) -> None:
        fetch = api(
            {2: [leg(21), leg(22, "app1")], 1: [leg(11)]},
            {
                21: [notice("clean", A, B)],
                22: [notice("clean", C, D)],
                11: [notice("nothing changed", B, C)],
            },
        )
        found, history = pick.read_history(HOST, REPOSITORY, fetch)
        self.assertEqual(found.proven, {pick.Pair(A, B), pick.Pair(B, C)})
        self.assertEqual(found.last, (pick.Pair(A, B), "clean"))
        self.assertEqual(history, choice.HISTORY_READ)

    def test_a_leftover_is_read_as_left_not_as_proven_and_other_notices_as_nothing(self) -> None:
        fetch = api(
            {1: [leg(11), leg(12, conclusion="failure"), leg(13), leg(14, conclusion="cancelled")]},
            {
                11: [notice("leftover", A, B), {"title": "Other", "message": "standing=clean"}],
                12: [notice("leftover", B, C)],
                13: [{"title": summary.TESTED_TITLE, "message": "standing=clean older=a newer=b"}],
                14: [notice("clean", C, D)],
            },
        )
        found, history = pick.read_history(HOST, REPOSITORY, fetch)
        self.assertEqual(found.proven, frozenset())
        self.assertEqual(found.left, {pick.Pair(A, B), pick.Pair(B, C)})
        self.assertEqual(history, choice.HISTORY_READ)

    def test_a_pair_that_later_ran_clean_is_proven_and_no_longer_left(self) -> None:
        fetch = api(
            {2: [leg(21)], 1: [leg(11, conclusion="failure")]},
            {21: [notice("clean", A, B)], 11: [notice("leftover", A, B)]},
        )
        found, _ = pick.read_history(HOST, REPOSITORY, fetch)
        self.assertEqual((found.proven, found.left), ({pick.Pair(A, B)}, frozenset()))

    def test_last_night_is_the_newest_runs_leg_only(self) -> None:
        fetch = api(
            {2: [leg(21, conclusion="failure")], 1: [leg(11)]},
            {21: [], 11: [notice("clean", A, B)]},
        )
        found, _ = pick.read_history(HOST, REPOSITORY, fetch)
        self.assertIsNone(found.last)
        self.assertEqual(found.proven, {pick.Pair(A, B)})

    def test_an_api_failure_is_said_and_keeps_what_was_read(self) -> None:
        jobs = {2: [leg(21)], 1: [leg(11)]}
        notes = {21: [notice("clean", A, B)], 11: [notice("clean", B, C)]}
        with redirect_stderr(io.StringIO()):
            found, history = pick.read_history(HOST, REPOSITORY, api(jobs, notes, "/runs/1/"))
            self.assertEqual((found.proven, history), ({pick.Pair(A, B)}, choice.HISTORY_PARTLY))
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
        self.assertEqual((code, shown), (0, ""))
        self.assertEqual(outputs, {"older": ids[3], "newer": ids[4], "outcome": "pair"})
        self.assertIn("Which pair this leg ran", text)
        found = choice.read(self.record / "pick.json")
        self.assertIsNotNone(found)
        self.assertFalse((self.record / "proof.json").exists())

    def test_a_pair_a_clean_leg_named_last_night_is_not_run_again(self) -> None:
        repo, ids = standard()
        fetch = api({1: [leg(11)]}, {11: [notice("clean", ids[3], ids[4])]})
        _, _, outputs, _ = self.run_main(repo, [], fetch)
        self.assertEqual(outputs["newer"], ids[1])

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
        self.assertEqual(choice.parse(json.loads(json.dumps(found.record()))), found)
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
                self.assertIsNone(choice.parse({**found.record(), **edit}))
        self.assertIsNone(choice.parse(["x"]))

    def test_a_repeat_is_kept_in_the_record_and_a_forged_flag_is_refused(self) -> None:
        found = choice.Choice(
            HOST, choice.OUTCOME_PAIR, A, B, {}, 1, choice.HISTORY_READ, repeat=True
        )
        self.assertEqual(choice.parse(json.loads(json.dumps(found.record()))), found)
        self.assertIsNone(choice.parse({**found.record(), "repeat": "yes"}))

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
        self.assertIn("1 already proven on an earlier night", words)
        self.assertIn("could not be read", words)
        self.assertEqual(choice.pair_text(found), "aaaaaaaa -> bbbbbbbb")


if __name__ == "__main__":
    unittest.main()
