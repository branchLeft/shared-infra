# ruff: noqa: TRY003, DOC501
"""Choose the commit pair a host's nightly round trip runs.

For one host the newest adjacent pairs of the first-parent history are read in turn and the first
that changes a role the host applies, that the round trip can run and that no earlier night tested
is chosen. A pair that gave any verdict is tested and never chosen again; one that gave none is
tried twice. A host with no such pair says so and proves nothing. A dispatch that names a pair
runs it as named. The rules, how an earlier night's pair is known and why are in
host_roundtrip_pick.comments.md.

Usage: host_roundtrip_pick.py --host H [--older ID] [--newer ID] [--repo DIR] [--tip REV]
[--record PATH] [--proof PATH]. Reads GITHUB_REPOSITORY and GITHUB_TOKEN; writes GITHUB_OUTPUT and
GITHUB_STEP_SUMMARY when set.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sys
import urllib.error
import urllib.request
from collections import Counter
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Final

import host_roundtrip as rt
import host_roundtrip_choice as choice
import host_roundtrip_summary as summary
import skipped_reach as sr
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

SCAN_LIMIT: Final = 60
CANDIDATE_LIMIT: Final = 5
HISTORY_RUNS: Final = 10
MAX_TRIES: Final = 2
PICKED_TITLE: Final = "Round trip pair picked"
WORKFLOW_FILE: Final = "host-roundtrip.yml"
API: Final = "https://api.github.com"
API_SECONDS: Final = 30
REPO_NAME: Final = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
REVISION: Final = re.compile(r"[0-9a-f]{7,40}\Z")
LEG_NAME: Final = "Round trip of {host} in containers"
SCENARIOS_PATH: Final = "ansible/tools/host_roundtrip_scenarios"
TESTED_NOTICE: Final = re.compile(
    r"standing=(?P<standing>[a-z ]+) older=(?P<older>[0-9a-f]{40}) newer=(?P<newer>[0-9a-f]{40})\Z"
)
PICKED_NOTICE: Final = re.compile(r"older=(?P<older>[0-9a-f]{40}) newer=(?P<newer>[0-9a-f]{40})\Z")
NAMED_STANDINGS: Final = summary.TESTED_STANDINGS
COMMIT_ID: Final = re.compile(r"[0-9a-f]{40}\Z")
# A leg that ended green or red may have given a verdict; one that ended `cancelled` (a hang that
# reached timeout-minutes ends so) is never read as a verdict, but it did pick its pair.
READ_CONCLUSIONS: Final = ("success", "failure")
TRY_CONCLUSIONS: Final = (*READ_CONCLUSIONS, "cancelled")
RUNS_QUERY: Final = "event=schedule&status=completed&branch=main&per_page={runs}"
THIS_WORKFLOW: Final = f".github/workflows/{WORKFLOW_FILE}"
# A reply that is cut short or malformed is unreadable history, not a crash.
READ_ERRORS: Final = (OSError, ValueError, TypeError, http.client.HTTPException)
EXIT_REFUSED: Final = 2

Fetch = Callable[[str], object]


@dataclass(frozen=True)
class Pair:
    """Two adjacent commits: the host is returned to `older` after `newer` is applied."""

    older: str
    newer: str


def git_lines(repo: Path, *argv: str) -> list[str]:
    """The lines of a git command's output."""
    return sr.git(repo, *argv).decode("utf-8").split()


def first_parent_ids(repo: Path, tip: str, limit: int = SCAN_LIMIT) -> list[str]:
    """The newest `limit` + 1 commits of the first-parent history of `tip`, newest first."""
    return git_lines(repo, "rev-list", "--first-parent", f"--max-count={limit + 1}", tip)


def scenario_floor(repo: Path, host: str, tip: str) -> str | None:
    """The commit that first added the host's scenario file, or None when history has none."""
    added = git_lines(
        repo,
        "log",
        "--first-parent",
        "--diff-filter=A",
        "--format=%H",
        tip,
        "--",
        f"{SCENARIOS_PATH}/{host}.yml",
    )
    return added[-1] if added else None


def playbook_roles(repo: Path, commit: str, host: str) -> list[str] | None:
    """The roles of the host playbook at a commit; None when it has none there.

    Raises:
        sr.ReachError: the playbook is there and is not one play with a roles list.
    """
    path = f"ansible/playbooks/{host}.yml"
    if not git_lines(repo, "ls-tree", "--name-only", commit, "--", path):
        return None
    try:
        play = YAML(typ="safe").load(sr.git(repo, "show", f"{commit}:{path}").decode("utf-8"))
        if not isinstance(play, list) or len(play) != 1 or not isinstance(play[0], dict):
            raise sr.ReachError(f"{path}: a host playbook is exactly one play")
        return [rt.entry_name(entry) for entry in rt.role_entries(play[0])]
    except (YAMLError, UnicodeDecodeError, rt.RoundTripError) as error:
        raise sr.ReachError(f"{path}: cannot be read: {error}") from error


def pair_status(repo: Path, host: str, skip: Collection[str], pair: Pair) -> str:
    """What the pair is for the host: CHANGES, EMPTY, REFUSED or TOO_OLD (never TESTED)."""
    names = git_lines(
        repo, "diff", "--no-renames", "--name-only", pair.older, pair.newer, "--", "ansible"
    )
    if not names:
        return choice.EMPTY
    try:
        older, newer = (playbook_roles(repo, c, host) for c in (pair.older, pair.newer))
    except sr.ReachError:
        return choice.REFUSED
    if older is None or newer is None or set(skip) - set(older) - set(newer):
        return choice.TOO_OLD
    applied = (set(older) | set(newer)) - set(skip)
    try:
        reached = sr.skipped_reach(repo, host, sorted(set(skip) | applied), pair.older, pair.newer)
    except sr.ReachError:
        return choice.REFUSED
    roles = {r.role for r in reached}
    if roles & set(skip):
        return choice.REFUSED
    return choice.CHANGES if roles & applied else choice.EMPTY


@dataclass(frozen=True)
class Seen:
    """What the earlier nights' legs of one host showed.

    `tested` are the pairs a leg gave a verdict on (clean, changed nothing or left something
    behind); the schedule never picks them again. `tries` counts, for each other pair, the legs
    that picked it and gave no verdict. `leftovers` are the pairs found to have left something
    behind, each with its run. `horizon` is the tip commit of the oldest run read, when the whole
    window was read: a pair whose newer commit is not after it may have been tested before then.
    """

    tested: frozenset[Pair] = frozenset()
    tries: Mapping[Pair, int] = field(default_factory=dict)
    leftovers: tuple[choice.Leftover, ...] = ()
    horizon: str | None = None
    # The tip of the newest run read, for the coverage count.
    last_head: str | None = None


def walk(
    host: str,
    pairs: Sequence[Pair],
    status_of: Callable[[int, Pair], str],
    seen: Seen,
    history: str,
) -> choice.Choice:
    """Read the pairs newest first and return the first one worth running, or none.

    A pair with a verdict is passed over for good. A pair that gave none is run again until it
    has been tried MAX_TRIES times, then passed over, so it cannot block the host.
    """
    passed: Counter[str] = Counter()
    examined = 0
    for index, pair in enumerate(pairs):
        status = status_of(index, pair)
        if status != choice.CHANGES:
            passed[status] += 1
            continue
        examined += 1
        if pair in seen.tested:
            passed[choice.TESTED] += 1
        elif seen.tries.get(pair, 0) >= MAX_TRIES:
            passed[choice.TRIED] += 1
        else:
            return choice.Choice(
                host, choice.OUTCOME_PAIR, pair.older, pair.newer, dict(passed), index + 1, history
            )
        if examined == CANDIDATE_LIMIT:
            return choice.Choice(
                host, choice.OUTCOME_NONE, "", "", dict(passed), index + 1, history
            )
    return choice.Choice(host, choice.OUTCOME_NONE, "", "", dict(passed), len(pairs), history)


def coverage_of(
    ids: Sequence[str],
    pairs: Sequence[Pair],
    status_of: Callable[[int, Pair], str],
    seen: Seen,
    found: choice.Choice,
) -> choice.Coverage:
    """How many pairs that change the host were seen since last night's run (or, when its tip is
    not among the pairs, in the newest ones) and how many of them are not tested, counting the
    pair run tonight as tested."""
    since = seen.last_head in ids
    span = ids.index(seen.last_head) if since and seen.last_head else len(pairs)
    span = min(span, len(pairs))
    chosen = Pair(found.older, found.newer) if found.has_pair else None
    changing = [p for i, p in enumerate(pairs[:span]) if status_of(i, p) == choice.CHANGES]
    untested = [p for p in changing if p not in seen.tested and p != chosen]
    return choice.Coverage(len(changing), len(untested), since, span)


def select(
    repo: Path,
    host: str,
    skip: Collection[str],
    tip: str,
    seen: Seen,
    history: str,
    status: Callable[[Path, str, Collection[str], Pair], str] | None = None,
) -> choice.Choice:
    """The pair the host runs tonight from the newest pairs of `tip`, or none. `skip` is the
    roles the host's scenario skips."""
    ids = first_parent_ids(repo, tip)
    pairs = [Pair(older=ids[i + 1], newer=ids[i]) for i in range(len(ids) - 1)]
    floor = scenario_floor(repo, host, tip)
    floor_at = ids.index(floor) if floor in ids else None
    # Pair i has newer commit ids[i]. A pair is weighed only when that commit is after the oldest
    # run read: an older one may have been tested before the nights read, and be forgotten.
    horizon_at = ids.index(seen.horizon) if seen.horizon in ids else None

    known: dict[int, str] = {}

    def status_of(index: int, pair: Pair) -> str:
        if index not in known:
            known[index] = status_at(index, pair)
        return known[index]

    def status_at(index: int, pair: Pair) -> str:
        # Pair i is (ids[i + 1], ids[i]); a pair whose older commit precedes the scenario file
        # was never one the scenario was written for.
        if floor_at is not None and index + 1 > floor_at:
            return choice.TOO_OLD
        if horizon_at is not None and index >= horizon_at:
            return choice.BEYOND
        return (status or pair_status)(repo, host, skip, pair)

    found = walk(host, pairs, status_of, seen, history)
    return replace(
        found,
        leftovers=seen.leftovers,
        coverage=coverage_of(ids, pairs, status_of, seen, found),
    )


def parse_tested(text: str) -> tuple[str, Pair] | None:
    """The standing and pair a leg's notice names, or None for any other message."""
    found = TESTED_NOTICE.fullmatch(text)
    if found is None or found["standing"] not in NAMED_STANDINGS:
        return None
    return found["standing"], Pair(found["older"], found["newer"])


def parse_picked(text: str) -> Pair | None:
    """The pair a leg's pick notice names, or None for any other message."""
    found = PICKED_NOTICE.fullmatch(text)
    return None if found is None else Pair(found["older"], found["newer"])


def read_history(
    host: str, repository: str, fetch: Fetch, runs: int = HISTORY_RUNS
) -> tuple[Seen, str]:
    """What the host's legs of earlier scheduled runs showed, and whether they were readable.

    A leg is read when it ended green or red (a leftover is red); a cancelled or skipped one
    printed nothing to rely on. A failure ends the reading; what was read before it still counts,
    and the history is then `partly read` (or `not read` when nothing was) with no horizon.
    """
    tested: set[Pair] = set()
    picked: Counter[Pair] = Counter()
    leftovers: list[choice.Leftover] = []
    horizon: str | None = None
    last_head: str | None = None
    name = LEG_NAME.format(host=host)
    try:
        listed = fetch(
            f"/repos/{repository}/actions/workflows/{WORKFLOW_FILE}/runs"
            f"?{RUNS_QUERY.format(runs=runs)}"
        )
        returned = [as_map(run) for run in as_list(as_map(listed).get("workflow_runs"))[:runs]]
        read = [run for run in returned if is_scheduled_run(run)]
        for run in read:
            run_id = as_number(run.get("id"))
            link = f"https://github.com/{repository}/actions/runs/{run_id}"
            jobs = as_map(fetch(f"/repos/{repository}/actions/runs/{run_id}/jobs?per_page=100"))
            for job in as_list(jobs.get("jobs")):
                job = as_map(job)  # noqa: PLW2901 - narrowed in place
                conclusion = job.get("conclusion")
                if job.get("name") != name or conclusion not in TRY_CONCLUSIONS:
                    continue
                notes = fetch(
                    f"/repos/{repository}/check-runs/{job.get('id')}/annotations?per_page=50"
                )
                picks: set[Pair] = set()
                for note in as_list(notes):
                    note = as_map(note)  # noqa: PLW2901 - narrowed in place
                    message = str(note.get("message", ""))
                    if note.get("title") == PICKED_TITLE:
                        if (chose := parse_picked(message)) is not None:
                            picks.add(chose)
                    elif (
                        note.get("title") == summary.TESTED_TITLE and conclusion in READ_CONCLUSIONS
                    ):
                        named = parse_tested(message)
                        if named is None:
                            continue
                        standing, pair = named
                        tested.add(pair)
                        if standing == summary.STAND_LEFTOVER:
                            leftovers.append(choice.Leftover(pair.older, pair.newer, link))
                picked.update(picks)
        if read:
            last_head = head_of(read[0])
        if len(returned) >= runs and read:
            horizon = head_of(read[-1])
    except READ_ERRORS as error:
        sys.stderr.write(f"the earlier nights' results could not be read: {type(error).__name__}\n")
        seen = Seen(frozenset(tested), tries_of(picked, tested), tuple(leftovers))
        return seen, choice.HISTORY_PARTLY if (tested or picked) else choice.HISTORY_UNREAD
    seen = Seen(frozenset(tested), tries_of(picked, tested), tuple(leftovers), horizon, last_head)
    return seen, choice.HISTORY_READ


def is_scheduled_run(run: Mapping[str, object]) -> bool:
    """Whether a listed run is a completed scheduled run of this workflow on main."""
    return (
        run.get("event") == "schedule"
        and run.get("status") == "completed"
        and run.get("head_branch") == "main"
        and run.get("path") == THIS_WORKFLOW
    )


def head_of(run: Mapping[str, object]) -> str | None:
    """The commit a run ran on, or None when the listing does not name one."""
    head = run.get("head_sha")
    return head if isinstance(head, str) and COMMIT_ID.fullmatch(head) else None


def tries_of(picked: Counter[Pair], tested: set[Pair]) -> dict[Pair, int]:
    """For each pair no leg gave a verdict on, how many legs picked it."""
    return {pair: count for pair, count in picked.items() if pair not in tested}


def as_map(value: object) -> Mapping[str, object]:
    """A JSON object, or a ValueError."""
    if not isinstance(value, dict):
        raise ValueError("not an object")  # noqa: TRY004
    return value


def as_number(value: object) -> int:
    """A JSON whole number, or a ValueError."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("not a number")  # noqa: TRY004
    return value


def as_list(value: object) -> list[object]:
    """A JSON list, or a ValueError."""
    if not isinstance(value, list):
        raise ValueError("not a list")  # noqa: TRY004
    return value


def github_fetch(token: str) -> Fetch:
    """A reader of the public GitHub API: with the job's read-only token, else anonymously."""

    def fetch(path: str) -> object:
        for bearer in (token, "") if token else ("",):
            request = urllib.request.Request(  # noqa: S310 - the host is the constant API
                f"{API}{path}",
                headers={
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                    **({"Authorization": f"Bearer {bearer}"} if bearer else {}),
                },
            )
            try:
                with urllib.request.urlopen(request, timeout=API_SECONDS) as reply:  # noqa: S310
                    return json.loads(reply.read().decode("utf-8"))
            except urllib.error.HTTPError as error:
                if error.code not in (401, 403) or not bearer:
                    raise
        raise OSError("the API refused both the token and an anonymous read")

    return fetch


def resolve(repo: Path, revision: str) -> str:
    """A revision named by a dispatch, as a full commit id.

    Raises:
        ValueError: it is not a commit id of this repository.
    """
    if REVISION.fullmatch(revision) is None:
        raise ValueError(f"{revision!r} is not a commit id")
    try:
        return git_lines(repo, "rev-parse", "--verify", f"{revision}^{{commit}}")[0]
    except (sr.ReachError, IndexError) as error:
        raise ValueError(f"{revision} is not a commit of this repository") from error


def named_pair(repo: Path, host: str, older: str, newer: str, tip: str) -> choice.Choice:
    """The pair a dispatch named; an empty side is the tip, or the commit before the latest
    change under ansible/, as the workflow has always read it.

    Raises:
        ValueError: a commit is not a commit id.
    """
    newer_id = resolve(repo, newer or tip)
    if older:
        older_id = resolve(repo, older)
    else:
        latest = git_lines(repo, "log", "-n", "1", "--format=%H", newer_id, "--", "ansible")
        if not latest:
            raise ValueError("no commit changes ansible/, so there is no older commit to name")
        older_id = resolve(repo, git_lines(repo, "rev-parse", "--verify", f"{latest[0]}^")[0])
    return choice.Choice(host, choice.OUTCOME_EXPLICIT, older_id, newer_id)


def markdown(found: choice.Choice) -> str:
    """The leg's job summary block for its pair."""
    if found.has_pair:
        return (
            "## Which pair this leg ran\n\n"
            f"`{found.older[:8]} -> {found.newer[:8]}`: {choice.describe(found)}.\n\n"
        )
    return (
        f"{summary.HEADING_NOTHING}\n\n"
        "Result: **no pair**. Proved that night: nothing.\n\n"
        f"{choice.describe(found)}.\n\n"
        "No container was started. The leg is green and proved nothing.\n"
    )


def emit(found: choice.Choice, env: Mapping[str, str]) -> None:
    """Write the leg's outputs and summary where GitHub names them."""
    target = env.get("GITHUB_OUTPUT")
    lines = f"older={found.older}\nnewer={found.newer}\noutcome={found.outcome}\n"
    if target:
        with Path(target).open("a", encoding="utf-8") as handle:
            handle.write(lines)
    else:
        sys.stdout.write(lines)
    where = env.get("GITHUB_STEP_SUMMARY")
    if where:
        with Path(where).open("a", encoding="utf-8") as handle:
            handle.write(markdown(found))
    if found.outcome == choice.OUTCOME_PAIR:
        sys.stdout.write(
            f"::notice title={PICKED_TITLE}::older={found.older} newer={found.newer}\n"
        )
    if not found.has_pair:
        sys.stdout.write(
            "::notice title=Nothing proven tonight::No pair for this host changes what it "
            "applies and has not been tested already, so this leg proved nothing. The leg "
            "stays green.\n"
        )


def parser() -> argparse.ArgumentParser:
    """The command line."""
    found = argparse.ArgumentParser(prog="host_roundtrip_pick.py")
    found.add_argument("--host", required=True)
    found.add_argument("--older", default="")
    found.add_argument("--newer", default="")
    found.add_argument("--repo", type=Path, default=rt.REPO_ROOT)
    found.add_argument("--tip", default="HEAD")
    found.add_argument("--record", type=Path)
    found.add_argument("--proof", type=Path)
    return found


def main(
    argv: Sequence[str], env: Mapping[str, str] | None = None, fetch: Fetch | None = None
) -> int:
    """Choose the pair and say so; return 0, or 2 for a pair or host that cannot be used."""
    options = parser().parse_args(list(argv))
    env = os.environ if env is None else env
    host = str(options.host)
    if choice.HOST_NAME.fullmatch(host) is None:
        sys.stderr.write("::error::the host is not a host name\n")
        return EXIT_REFUSED
    repo = Path(options.repo)
    try:
        if options.older or options.newer:
            found = named_pair(repo, host, options.older, options.newer, options.tip)
        else:
            repository = env.get("GITHUB_REPOSITORY", "")
            if REPO_NAME.fullmatch(repository):
                reader = fetch or github_fetch(env.get("GITHUB_TOKEN", ""))
                seen, history = read_history(host, repository, reader)
            else:
                seen, history = Seen(), choice.HISTORY_UNREAD
            skip = sorted(rt.load_scenario(host).skip_roles)
            found = select(repo, host, skip, options.tip, seen, history)
    except (ValueError, rt.RoundTripError) as error:
        sys.stderr.write(f"::error::{error}\n")
        return EXIT_REFUSED
    if options.record is not None:
        choice.write(options.record, found)
    if options.proof is not None and not found.has_pair:
        summary.write_proof(options.proof, summary.STAND_NO_PAIR)
    emit(found, env)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
