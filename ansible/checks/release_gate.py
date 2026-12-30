"""Decide which hosts a release may reach with nobody asked, and which wait. It applies nothing.

``split`` names, for a target commit on main (its tip, or an ancestor of it), the hosts to release
now (``routine``), those left for the day run (``later``, night only) and those that wait for the
owner (``held``), with one reason per host. ``recheck`` runs after a wait. Every answer that cannot
be read holds the host. The rules, and what each one protects, are in
ansible/checks/release_gate.md. Nothing here writes to GitHub or a host, and nothing is wired into
a workflow.
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol

import delivery_select
import go_live
import release_cut
import release_select
import risk_class

REPO_ROOT = Path(__file__).resolve().parents[2]
DELIVERED_PATH = REPO_ROOT / "ansible" / "checks" / "delivered_hosts.json"
REPOSITORY = "branchLeft/shared-infra"
MAIN_BRANCH = "main"
DAY = "day"
NIGHT = "night"
WINDOWS = (DAY, NIGHT)
ROUTINE = "routine"
LATER = "later"
HELD = "held"
# The word printed for an empty list. An empty ``only-hosts`` means every host downstream, so a
# list with no host is never printed as nothing.
NONE = "none"
# The detail a routine host's reason carries when its tag already points at the target: nothing to
# read. release_steps.py reads it back, so that a run finds every host at its target and delivers
# nothing. A host with commits since its tag never carries this detail.
AT_TARGET_DETAIL = "already at the target, nothing to read"
# Hosts that can never be named, whatever a list says: a host that is not enrolled. This is the
# second lock, so one wrong line in delivered_hosts.json cannot put one into a list.
NEVER_HOSTS: frozenset[str] = frozenset()
# Hosts whose every release decision is HELD, whatever the answers say: a change to one of them
# is the owner's to approve, so it is never routine or later. A host here is in the delivered
# section, and the gate rewrites its decision to held and refuses any run that leaves it otherwise.
ALWAYS_HELD_HOSTS = frozenset({"mx1"})
# The end of every reason of an always-held host: the owner's approval is what releases it.
OWNER_WAIT_DETAIL = "every change to this host waits for the owner"
# What a night release may carry: the classes risk_class proves can be put back. `unprovable` is
# left for the day run. This is the one place the choice is made.
RETURNABLE = frozenset({risk_class.EMPTY, risk_class.PROOF})
# Until this instant a night release is placed exactly as a day one (the owner's decision: before
# go-live an unstable release is useful to learn from), so RETURNABLE and the night expedite's
# hold have no effect until then. It ends by itself; from this instant the night rule applies.
NIGHT_AS_DAY_UNTIL = datetime.datetime(2027, 3, 1, tzinfo=datetime.UTC)
# The only hosts an attended night expedite may release. At night, with the expedite, a change to
# one of them is held for the owner's approval instead of left for the day run. release_steps offers
# the click for these hosts only; every other held host stays held for the day window. Unattended
# push and schedule runs are unchanged by this rule.
EXPEDITE_NIGHT_HOSTS = frozenset({"ops1", "edge1"})
# A runaway guard, not a limit anyone meets: ci_deploy_approve reads the same length of range. A
# host further behind than this is held and the owner looks.
MAX_RANGE_COMMITS = 1000
# The review states that decide a reviewer's position; COMMENTED and PENDING decide nothing.
DECIDING_STATES = frozenset({"APPROVED", "CHANGES_REQUESTED", "DISMISSED"})
# Every review state GitHub documents. A state not here is one this gate has never read, so the
# pull request is held rather than guessed at.
KNOWN_STATES = frozenset({"APPROVED", "CHANGES_REQUESTED", "DISMISSED", "COMMENTED", "PENDING"})
# What GitHub's compare calls a base that is, or is behind, the head. Only these two leave the
# target on main: a target that is behind main is still a commit a host accepts (see the recheck).
ON_MAIN_STATUSES = frozenset({"identical", "ahead"})
HOST_NAME = re.compile(r"[a-z0-9]+", re.ASCII)
GH_TIMEOUT_SECONDS = 60
# How many tag objects a remote tag may be wrapped in before it is read as unreadable.
MAX_TAG_DEPTH = 5


@dataclass(frozen=True)
class Identity:
    """A GitHub actor as the API names it. All three fields must agree to be a match."""

    login: str
    id: int
    type: str


# The owner's two GitHub accounts. The owner's merge of a pull request is the approval of the
# release that carries it (the owner's ruling), so for a pull request one of them merged nothing
# more is read, and an approval by either of them counts beside the reviewer App's. Matched by
# numeric id and type, never by login: a login can be changed or taken over, an id cannot.
OWNER_ACCOUNTS = (
    Identity("Rob-branchLeft", 311375434, "User"),
    Identity("RobMurray98", 20224212, "User"),
)
# The agent App. Every pull request that is not the owner's is merged by it, after the reviewer
# App has approved it and CI is green (the golden route); main's ruleset has a merge queue, but the
# API records the person or App that enqueued, not the queue's own bot (read on the last sixty
# merged pull requests), so the queue needs no entry. REST gives the login with the [bot] suffix.
AGENT_APP = Identity("branchleft-agent[bot]", 326212494, "Bot")
# The reviewer App. It approves each agent pull request once its checks and review are done, and
# main requires an approving review on the last push. github-actions[bot] is deliberately absent:
# a workflow on a branch can approve a pull request, so its approval proves no one looked.
REVIEWER_APP = Identity("branchleft-reviewer[bot]", 334340710, "Bot")
MERGERS = frozenset({*OWNER_ACCOUNTS, AGENT_APP})
APPROVERS = frozenset({*OWNER_ACCOUNTS, REVIEWER_APP})

Classifier = Callable[[Path, Sequence[str], str, str], Mapping[str, str]]
Runner = Callable[[Sequence[str]], str]


class GateRefused(Exception):  # noqa: N818 - a refusal, named for what the caller reads
    """The gate will not answer: no host list is printed."""


class Held(Exception):  # noqa: N818 - a reason a host waits for the owner
    """A host must wait for the owner, and the text says why."""


class Unreadable(Held):
    """An answer the gate needs could not be read, or is not shaped as expected."""


class DirectPush(Held):
    """A commit on the way to a host has no merged pull request into main."""


class Answers(Protocol):
    """Read-only access to the GitHub API: an object endpoint and a (paged) list endpoint."""

    def get_object(self, path: str) -> object: ...

    def get_list(self, path: str) -> object: ...


@dataclass(frozen=True)
class HostDecision:
    """Where one host goes, why, and its newest tag when the decision was made."""

    host: str
    place: str
    reason: str
    tag_state: str


@dataclass(frozen=True)
class Split:
    """The decision for every delivered host."""

    decisions: tuple[HostDecision, ...]

    def _of(self, place: str) -> tuple[str, ...]:
        return tuple(sorted(d.host for d in self.decisions if d.place == place))

    @property
    def routine_hosts(self) -> tuple[str, ...]:
        return self._of(ROUTINE)

    @property
    def later_hosts(self) -> tuple[str, ...]:
        return self._of(LATER)

    @property
    def held_hosts(self) -> tuple[str, ...]:
        return self._of(HELD)

    def held_tags(self) -> str:
        """The newest tag of each held host, as recheck reads it back."""
        pairs = [
            f"{d.host}={d.tag_state}" for d in sorted(self.decisions, key=_host) if d.place == HELD
        ]
        return render_list(pairs)

    def render_hosts(self) -> str:
        return f"routine={self.routine_hosts} later={self.later_hosts} held={self.held_hosts}"

    def render(self) -> str:
        """Return the output: one ``key=value`` line each, the lists never empty."""
        lines = [
            f"routine_hosts={render_list(self.routine_hosts)}",
            f"later_hosts={render_list(self.later_hosts)}",
            f"held_hosts={render_list(self.held_hosts)}",
            f"held_tags={self.held_tags()}",
        ]
        lines += [
            f"reason_{d.host}={d.place}: {clean(d.reason)}"
            for d in sorted(self.decisions, key=_host)
        ]
        return "\n".join(lines)


def _host(decision: HostDecision) -> str:
    return decision.host


def render_list(names: Sequence[str]) -> str:
    """Return the names joined by commas, or the word ``none`` for no name."""
    return ",".join(names) if names else NONE


def clean(text: str) -> str:
    """Return the text as one printable line, so a reason can never start another output line."""
    return re.sub(r"[^\x20-\x7e]+", " ", text).strip()


# ---- the answers of GitHub ------------------------------------------------------------------


def commit_pulls_path(repo: str, sha: str) -> str:
    return f"repos/{repo}/commits/{sha}/pulls?per_page=100"


def pull_path(repo: str, number: int) -> str:
    return f"repos/{repo}/pulls/{number}"


def reviews_path(repo: str, number: int) -> str:
    return f"repos/{repo}/pulls/{number}/reviews?per_page=100"


def run_gh(arguments: Sequence[str]) -> str:
    """Run the GitHub CLI with the caller's own token and return its output.

    Raises:
        Unreadable: it cannot run, is too slow, or exits with an error.
    """
    try:
        done = subprocess.run(  # noqa: S603 - a fixed program, read-only arguments
            list(arguments),
            capture_output=True,
            check=False,
            stdin=subprocess.DEVNULL,
            timeout=GH_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        message = f"the GitHub CLI did not run ({type(error).__name__})"
        raise Unreadable(message) from error
    if done.returncode != 0:
        message = f"the GitHub CLI exited {done.returncode}"
        raise Unreadable(message)
    return done.stdout.decode("utf-8", errors="replace")


class GhApi:
    """Read GitHub through ``gh api``. It only reads: no method, field or input is ever given."""

    def __init__(self, runner: Runner = run_gh) -> None:
        self._runner = runner

    def _json(self, arguments: Sequence[str]) -> object:
        try:
            text = self._runner(["gh", "api", *arguments])
        except OSError as error:
            message = f"the GitHub CLI did not run ({type(error).__name__})"
            raise Unreadable(message) from error
        try:
            loaded: object = json.loads(text)
        except ValueError as error:
            message = "the GitHub answer is not JSON"
            raise Unreadable(message) from error
        return loaded

    def get_object(self, path: str) -> object:
        """Return the JSON of one endpoint."""
        return self._json([path])

    def get_list(self, path: str) -> object:
        """Return every page of a list endpoint as one list.

        Raises:
            Unreadable: a page is not a list.
        """
        pages = self._json(["--paginate", "--slurp", path])
        if not isinstance(pages, list) or not all(isinstance(page, list) for page in pages):
            message = f"{path.split('?')[0]} did not answer with pages of lists"
            raise Unreadable(message)
        return [item for page in pages for item in page]


def _object(value: object, what: str) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        message = f"{what} is not an object"
        raise Unreadable(message)
    return {key: item for key, item in value.items() if isinstance(key, str)}


def _items(value: object, what: str) -> list[object]:
    if not isinstance(value, list):
        message = f"{what} is not a list"
        raise Unreadable(message)
    return list(value)


def _text(entry: Mapping[str, object], key: str, what: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value:
        message = f"{what} has no text {key}"
        raise Unreadable(message)
    return value


def _number(entry: Mapping[str, object], key: str, what: str) -> int:
    value = entry.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        message = f"{what} has no integer {key}"
        raise Unreadable(message)
    return value


def read_identity(value: object, what: str) -> Identity:
    """Return the actor an answer names.

    Raises:
        Unreadable: the answer is not an object with a login, an integer id and a type.
    """
    entry = _object(value, what)
    return Identity(
        _text(entry, "login", what), _number(entry, "id", what), _text(entry, "type", what)
    )


def same_actor(one: Identity, other: Identity) -> bool:
    """Whether two actors are the same account: the same numeric id and type, whatever the login."""
    return one.id == other.id and one.type == other.type


def _among(who: Identity, accounts: Sequence[Identity] | frozenset[Identity]) -> bool:
    return any(same_actor(who, account) for account in accounts)


def trusted_merger(who: Identity) -> bool:
    """Whether this actor may merge a pull request that rides a release unasked."""
    return _among(who, MERGERS)


def trusted_approver(who: Identity) -> bool:
    """Whether an approval by this actor counts."""
    return _among(who, APPROVERS)


def is_owner(who: Identity) -> bool:
    """Whether this actor is one of the owner's two accounts."""
    return _among(who, OWNER_ACCOUNTS)


def merge_is_approval(who: Identity) -> bool:
    """Whether a merge by this actor is itself the approval: the owner's is, the App's is not."""
    return is_owner(who)


def standing_objection(latest: Mapping[tuple[int, str], tuple[Identity, str, str]]) -> bool:
    """Whether an owner's latest deciding review is a request for changes.

    ``latest`` holds each reviewer's last deciding review, by (id, type), as (who, state, commit).
    """
    return any(state == "CHANGES_REQUESTED" and is_owner(who) for who, state, _ in latest.values())


def read_state(entry: Mapping[str, object], what: str) -> str:
    """Return the state of a review.

    Raises:
        Unreadable: it has none, or one that is not in KNOWN_STATES.
    """
    state = _text(entry, "state", what)
    if state not in KNOWN_STATES:
        message = f"{what} is in the state {state!r}, which this gate does not know"
        raise Unreadable(message)
    return state


def approval_is_current(commit_id: str, head_sha: str) -> bool:
    """Whether a review was of the head that merged, not of an earlier push."""
    return commit_id == head_sha


class MergeReader:
    """Read, once per commit and per pull request, whether a change reached main by approval."""

    def __init__(self, answers: Answers, repo: str = REPOSITORY) -> None:
        self._answers = answers
        self._repo = repo
        self._commits: dict[str, Held | None] = {}
        self._pulls: dict[int, Held | None] = {}

    def commit_problem(self, sha: str) -> str | None:
        """Return why this commit may not ride a release unasked, or None when it may."""
        if sha not in self._commits:
            try:
                self.check_commit(sha)
            except Held as stop:
                self._commits[sha] = stop
            else:
                self._commits[sha] = None
        stopped = self._commits[sha]
        return None if stopped is None else str(stopped)

    def check_commit(self, sha: str) -> None:
        """Raise Held unless the commit is the merge of a pull request into main by a trusted
        merger that a trusted reviewer approved.

        Raises:
            DirectPush: no merged pull request into main has this commit as its merge.
        """
        listed = _items(
            self._answers.get_list(commit_pulls_path(self._repo, sha)), "the pull requests"
        )
        numbers: list[int] = []
        for item in listed:
            entry = _object(item, "a pull request of the commit")
            if self._is_merge_of(entry, sha):
                numbers.append(_number(entry, "number", "a pull request of the commit"))
        if not numbers:
            message = f"commit {sha[:12]} has no merged pull request into main (a direct push?)"
            raise DirectPush(message)
        for number in numbers:
            self._pull_check(number, sha)

    @staticmethod
    def _is_merge_of(entry: Mapping[str, object], sha: str) -> bool:
        base = entry.get("base")
        ref = base.get("ref") if isinstance(base, dict) else None
        return (
            isinstance(entry.get("merged_at"), str)
            and ref == MAIN_BRANCH
            and entry.get("merge_commit_sha") == sha
        )

    def _pull_check(self, number: int, sha: str) -> None:
        """Run the pull request's checks once; a stored refusal is raised again as it was."""
        if number not in self._pulls:
            try:
                self._check_pull(number, sha)
            except Held as stop:
                self._pulls[number] = stop
            else:
                self._pulls[number] = None
        stopped = self._pulls[number]
        if stopped is not None:
            raise stopped

    def _check_pull(self, number: int, sha: str) -> None:
        what = f"pull request #{number}"
        entry = _object(self._answers.get_object(pull_path(self._repo, number)), what)
        if not self._is_merge_of(entry, sha):
            message = f"{what} does not read as merged into main as commit {sha[:12]}"
            raise Held(message)
        merger = read_identity(entry.get("merged_by"), f"the merger of {what}")
        if not trusted_merger(merger):
            message = f"{what} was merged by {merger.login}, not the owner or the agent App"
            raise Held(message)
        if merge_is_approval(merger):
            return
        head = _text(
            _object(entry.get("head"), f"the head of {what}"), "sha", f"the head of {what}"
        )
        reviews = _items(
            self._answers.get_list(reviews_path(self._repo, number)), f"the reviews of {what}"
        )
        if not self._approved(reviews, head, what):
            message = (
                f"{what} has no standing approval of its last push by the reviewer App or the owner"
            )
            raise Held(message)

    @staticmethod
    def _approved(reviews: Sequence[object], head: str, what: str) -> bool:
        """Whether a trusted reviewer's latest deciding review is an approval of ``head``.

        The API lists reviews in the order they were made, so the last one of a reviewer decides.
        A reviewer is one account, by id and type. An owner whose latest deciding review asks for
        changes holds the pull request whatever else approved it.
        """
        latest: dict[tuple[int, str], tuple[Identity, str, str]] = {}
        for item in reviews:
            entry = _object(item, f"a review of {what}")
            state = read_state(entry, f"a review of {what}")
            if state not in DECIDING_STATES:
                continue
            who = read_identity(entry.get("user"), f"the reviewer of {what}")
            commit = _text(entry, "commit_id", f"a review of {what}")
            latest[(who.id, who.type)] = (who, state, commit)
        if standing_objection(latest):
            return False
        return any(
            state == "APPROVED" and trusted_approver(who) and approval_is_current(commit, head)
            for who, state, commit in latest.values()
        )


# ---- tags, the target and the classes -------------------------------------------------------


def check_target(root: Path, target: str, ref: str) -> None:
    """Refuse unless the ref is main and the target is a commit on main (the tip or an ancestor).

    Raises:
        GateRefused: the ref is not main, the target is not a commit, or it is not on main.
    """
    check_ref(ref)
    try:
        release_cut._check_commit(root, target)  # noqa: SLF001 - the one reading of "a commit"
        release_cut._check_on_main(root, target)  # noqa: SLF001 - the one reading of "on main"
    except release_cut.CutRefused as error:
        raise GateRefused(str(error)) from error


def check_ref(ref: str) -> None:
    """Refuse unless the ref is main.

    Raises:
        GateRefused: it is any other ref.
    """
    try:
        release_cut._check_ref(ref)  # noqa: SLF001 - the one reading of "the ref is main"
    except release_cut.CutRefused as error:
        raise GateRefused(str(error)) from error


def refuse_forbidden_hosts(names: Sequence[str], delivered: release_cut.Delivered) -> None:
    """Refuse when a name is one that can never be released, or is not a delivered host.

    Raises:
        GateRefused: mx1, micros1, a host the list excludes or has not enrolled, or an unknown name.
    """
    barred = NEVER_HOSTS | set(delivered.excluded) | set(delivered.not_enrolled)
    for name in names:
        if name in barred or name not in delivered.routes or HOST_NAME.fullmatch(name) is None:
            message = f"{name!r} may not be named in a release"
            raise GateRefused(message)


def tag_base(root: Path, host: str, history: Sequence[str]) -> tuple[str | None, str]:
    """Return the commit of the host's newest usable tag, or None and why there is none."""
    return release_select.newest_tag(root, host, history)


def tag_state(root: Path, host: str) -> str:
    """Return the host's newest tag as ``name@commit``, or ``none``.

    Every canonical tag of the host counts, whether or not its commit is on main.

    Raises:
        Unreadable: the tags cannot be read.
    """
    try:
        commits = release_select.tag_commits(root, host)
    except release_select.SelectionError as error:
        message = f"the tags of {host} cannot be read"
        raise Unreadable(message) from error
    return newest_state(commits)


def newest_state(commits: Mapping[str, str]) -> str:
    """Return the newest canonical tag of ``commits`` as ``name@commit``, or ``none``."""
    named = [(parsed, name) for name in commits if (parsed := release_cut.parse_tag(name))]
    if not named:
        return NONE
    newest = max(named, key=lambda pair: pair[0].version)[1]
    return f"{newest}@{commits[newest]}"


def stale_hosts(recorded: Mapping[str, str], current: Mapping[str, str]) -> list[str]:
    """Return the hosts whose newest tag is not what was recorded."""
    return sorted(host for host, state in recorded.items() if current.get(host) != state)


def risk_classes(root: Path, hosts: Sequence[str], base: str, target: str) -> Mapping[str, str]:
    """Return risk_class's per-host class of ``base..target`` for each host.

    Raises:
        Unreadable: the classifier fails or leaves a host without a class.
    """
    try:
        found = risk_class.decide_hosts(root, list(hosts), base, target)
    except Exception as error:  # noqa: BLE001 - whatever stops the reading leaves the class unread
        message = f"the class of the range cannot be read ({type(error).__name__})"
        raise Unreadable(message) from error
    return {host: found[host].cls for host in hosts if host in found}


def _range_commits(root: Path, base: str, target: str) -> list[str]:
    try:
        listed = delivery_select.git(root, "rev-list", f"{base}..{target}").decode("ascii").split()
    except (delivery_select.SelectionError, UnicodeDecodeError) as error:
        message = f"the commits from {base[:12]} to {target[:12]} cannot be listed"
        raise Unreadable(message) from error
    return listed


def _history(root: Path, target: str) -> list[str]:
    try:
        return release_select.history_of(root, target)
    except release_select.SelectionError as error:
        message = f"the history below {target[:12]} cannot be read"
        raise GateRefused(message) from error


# ---- the split ------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Pending:
    """A host whose tag and merges were read, waiting for its class."""

    host: str
    base: str
    commits: int
    state: str


def _read_host(
    root: Path, host: str, target: str, history: Sequence[str], reader: MergeReader
) -> _Pending | HostDecision:
    """Read one host's tag and the merges of its range: it is held, or pending its class."""
    try:
        state = tag_state(root, host)
        base, why = tag_base(root, host, history)
        if base is None:
            return HostDecision(host, HELD, f"no usable release tag: {why}", state)
        commits = _range_commits(root, base, target)
        if len(commits) > MAX_RANGE_COMMITS:
            return HostDecision(
                host, HELD, f"{len(commits)} commits since its tag is too many to read", state
            )
        # An always-held host is held whatever its merges say, and its tag moves only on approval,
        # so its range may grow with every merge: none of them is read (each read costs a call).
        for sha in commits if host not in ALWAYS_HELD_HOSTS else ():
            problem = reader.commit_problem(sha)
            if problem is not None:
                return HostDecision(host, HELD, problem, state)
    except release_select.SelectionError as error:
        return HostDecision(host, HELD, f"cannot be read: {error}", NONE)
    except Held as stop:
        return HostDecision(host, HELD, f"cannot be read: {stop}", NONE)
    return _Pending(host, base, len(commits), state)


def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


def placing_window(window: str) -> str:
    """Return the window whose rule places the hosts: day for a night before the cut-off."""
    if window == NIGHT and utc_now() < NIGHT_AS_DAY_UNTIL:
        return DAY
    return window


def place_by_window(window: str, cls: str) -> str:
    """Return HELD while GO_LIVE is True, else ROUTINE, or LATER at night when not returnable."""
    if go_live.GO_LIVE:
        return HELD
    if window == NIGHT and cls not in RETURNABLE:
        return LATER
    return ROUTINE


def _classify(  # noqa: PLR0913 - the window and the expedite are each read from their own place
    root: Path,
    pending: Sequence[_Pending],
    target: str,
    window: str,
    classify: Classifier,
    expedite: bool = False,
) -> list[HostDecision]:
    by_base: dict[str, list[_Pending]] = {}
    for item in pending:
        by_base.setdefault(item.base, []).append(item)
    decisions: list[HostDecision] = []
    for base, group in by_base.items():
        try:
            classes = classify(root, [item.host for item in group], base, target)
        except Held as stop:
            decisions += [
                HostDecision(i.host, HELD, f"cannot be read: {stop}", i.state) for i in group
            ]
            continue
        for item in group:
            cls = classes.get(item.host)
            if cls not in risk_class.SEVERITY:
                reason = f"its class is not one of empty, proof or unprovable ({cls!r})"
                decisions.append(
                    HostDecision(item.host, HELD, f"cannot be read: {reason}", item.state)
                )
                continue
            # An always-held host's place is set by hold_always, and its reason names no merge.
            always = item.host in ALWAYS_HELD_HOSTS
            place = place_by_window(window, cls)
            expedited = (
                expedite
                and window == NIGHT
                and item.host in EXPEDITE_NIGHT_HOSTS
                and item.commits > 0
            )
            if expedited:
                place = HELD
            if item.commits and always:
                since = f"{item.commits} commit(s) since its tag; who merged them was not read"
            elif item.commits:
                since = f"{item.commits} commit(s) since its tag, each merged and approved"
            else:
                since = AT_TARGET_DETAIL
            detail = f"{since}; class {cls}"
            if place == LATER and not always:
                detail += "; not proven returnable, so it goes with the day run"
            if place == HELD and go_live.GO_LIVE and not always:
                detail += "; held for the owner's approval from go-live"
            if expedited:
                detail += "; held for the owner's approval: attended night expedite"
            decisions.append(HostDecision(item.host, place, detail, item.state))
    return decisions


def _owner_reason(reason: str) -> str:
    if reason.endswith(f"; {OWNER_WAIT_DETAIL}"):
        return reason
    return f"{reason}; {OWNER_WAIT_DETAIL}"


def hold_always(decisions: Sequence[HostDecision]) -> list[HostDecision]:
    """Return the decisions with every always-held host's one held, keeping its state and reason.

    An at-target reason keeps AT_TARGET_DETAIL whole: release_steps reads that sentence back.
    """
    return [
        replace(d, place=HELD, reason=_owner_reason(d.reason)) if d.host in ALWAYS_HELD_HOSTS else d
        for d in decisions
    ]


def refuse_unheld_always(decisions: Sequence[HostDecision]) -> None:
    """Refuse when an always-held host is anywhere but held: the lock behind hold_always.

    Raises:
        GateRefused: such a host is routine or later.
    """
    for d in decisions:
        if d.host in ALWAYS_HELD_HOSTS and d.place != HELD:
            message = f"{d.host} is always held, and this answer has it {d.place}"
            raise GateRefused(message)


def split(  # noqa: PLR0913 - the whole request, each part read from its own place
    root: Path,
    delivered: release_cut.Delivered,
    target: str,
    ref: str,
    window: str,
    answers: Answers,
    classify: Classifier,
    repo: str = REPOSITORY,
    expedite: bool = False,
) -> Split:
    """Return where each delivered host goes for a release of ``target``.

    Raises:
        GateRefused: the window is unknown, the ref is not main, the target is not on main, a
            host that can never be named is in the list, or the history cannot be read.
    """
    if window not in WINDOWS:
        message = f"the window {window!r} is not day or night"
        raise GateRefused(message)
    check_target(root, target, ref)
    hosts = sorted(delivered.routes)
    refuse_forbidden_hosts(hosts, delivered)
    history = _history(root, target)
    reader = MergeReader(answers, repo)
    held: list[HostDecision] = []
    pending: list[_Pending] = []
    for host in hosts:
        outcome = _read_host(root, host, target, history, reader)
        (pending if isinstance(outcome, _Pending) else held).append(outcome)  # type: ignore[arg-type]
    placed = _classify(root, pending, target, placing_window(window), classify, expedite)
    decisions = hold_always([*held, *placed])
    refuse_forbidden_hosts([d.host for d in decisions], delivered)
    refuse_unheld_always(decisions)
    if Counter(d.host for d in decisions) != Counter(hosts):
        message = "the decisions do not cover each delivered host exactly once"
        raise GateRefused(message)
    return Split(tuple(sorted(decisions, key=_host)))


def parse_held_tags(text: str) -> dict[str, str]:
    """Read the ``held_tags`` value split printed.

    Raises:
        GateRefused: it is empty, or a pair is not ``host=state``, or a host is named twice.
    """
    if text == NONE:
        return {}
    found: dict[str, str] = {}
    for pair in text.split(","):
        host, separator, state = pair.partition("=")
        if separator != "=" or not state or HOST_NAME.fullmatch(host) is None or host in found:
            message = f"the held tags {text!r} are not read whole"
            raise GateRefused(message)
        found[host] = state
    return found


def parse_host_list(text: str) -> list[str]:
    """Read a ``held_hosts`` value.

    Raises:
        GateRefused: it is empty, or holds a name that is not a host name, or a name twice.
    """
    if text == NONE:
        return []
    names = text.split(",")
    if any(HOST_NAME.fullmatch(name) is None for name in names) or len(set(names)) != len(names):
        message = f"the held hosts {text!r} are not read whole"
        raise GateRefused(message)
    return names


def cross_check(hosts: Sequence[str], recorded: Mapping[str, str]) -> None:
    """Refuse unless the held hosts and the held tags name the very same hosts.

    A ``none`` for the tags while hosts are held would let a recheck pass with nothing compared.

    Raises:
        GateRefused: the two do not name the same hosts.
    """
    if sorted(hosts) != sorted(recorded):
        message = "the held hosts and the held tags do not name the same hosts"
        raise GateRefused(message)


def main_ref_path(repo: str) -> str:
    return f"repos/{repo}/git/ref/heads/{MAIN_BRANCH}"


def compare_path(repo: str, target: str, tip: str) -> str:
    return f"repos/{repo}/compare/{target}...{tip}?per_page=1"


def matching_tags_path(repo: str, host: str) -> str:
    return f"repos/{repo}/git/matching-refs/tags/{host}/?per_page=100"


def tag_object_path(repo: str, sha: str) -> str:
    return f"repos/{repo}/git/tags/{sha}"


@dataclass(frozen=True)
class RemoteView:
    """What GitHub says now: how the target stands to main, and each host's newest tag."""

    status: str
    tags: Mapping[str, str]


def target_still_valid(status: str) -> bool:
    """Whether the target is still on main, as the compare of target and main's tip says.

    Behind main (``ahead``) is still on main: every host judges a commit by its own floor and by
    ancestry of main, not by whether it is the tip (see release_gate.md, "The recheck").
    """
    return status in ON_MAIN_STATUSES


def _commit_of(answers: Answers, repo: str, entry: Mapping[str, object], name: str) -> str | None:
    """Return the commit a remote tag names, following tag objects; None when it names no commit.

    Raises:
        Unreadable: the tag is not shaped as expected, or is wrapped in too many tag objects.
    """
    target = _object(entry.get("object"), f"the tag {name}")
    for _ in range(MAX_TAG_DEPTH):
        kind = _text(target, "type", f"the tag {name}")
        sha = _text(target, "sha", f"the tag {name}")
        if kind == "commit":
            return sha
        if kind != "tag":
            return None
        target = _object(
            _object(
                answers.get_object(tag_object_path(repo, sha)), f"the tag object {sha[:12]}"
            ).get("object"),
            f"the tag {name}",
        )
    message = f"the tag {name} is a chain of tags that is too long to follow"
    raise Unreadable(message)


def remote_tag_state(answers: Answers, repo: str, host: str) -> str:
    """Return the host's newest canonical tag on GitHub as ``name@commit``, or ``none``.

    Raises:
        Unreadable: the tags cannot be read or are not shaped as expected.
    """
    listed = _items(answers.get_list(matching_tags_path(repo, host)), f"the tags of {host}")
    commits: dict[str, str] = {}
    for item in listed:
        entry = _object(item, f"a tag of {host}")
        name = _text(entry, "ref", f"a tag of {host}").removeprefix("refs/tags/")
        if not name.startswith(f"{host}/") or release_cut.parse_tag(name) is None:
            continue
        commit = _commit_of(answers, repo, entry, name)
        if commit is not None:
            commits[name] = commit
    return newest_state(commits)


def remote_view(answers: Answers, repo: str, target: str, hosts: Sequence[str]) -> RemoteView:
    """Read main's tip, how the target stands to it, and the held hosts' tags, all from GitHub.

    Raises:
        Unreadable: any of them cannot be read or is not shaped as expected.
    """
    ref = _object(answers.get_object(main_ref_path(repo)), "main's ref")
    tip = _text(_object(ref.get("object"), "main's ref"), "sha", "main's ref")
    compared = _object(answers.get_object(compare_path(repo, target, tip)), "the compare of main")
    status = _text(compared, "status", "the compare of main")
    return RemoteView(status, {host: remote_tag_state(answers, repo, host) for host in hosts})


def recheck(  # noqa: PLR0913 - the whole request, each part read from its own place
    delivered: release_cut.Delivered,
    target: str,
    ref: str,
    held_tags: str,
    held_hosts: str,
    answers: Answers,
    repo: str = REPOSITORY,
) -> None:
    """Refuse unless the target is still on main and no held host's newest tag has changed.

    It reads main and the tags from GitHub, never from the checkout, so a checkout that was not
    fetched cannot pass it. Main having moved on does not refuse: only a target that is no longer
    on main does.

    Raises:
        GateRefused: the ref is not main; the held lists are not read whole or do not agree; a host
            is not a delivered one; GitHub cannot be read; the target is off main; or a held
            host's newest tag changed.
    """
    check_ref(ref)
    if not delivery_select.is_commit(target):
        message = f"{target!r} is not a full commit id"
        raise GateRefused(message)
    recorded = parse_held_tags(held_tags)
    cross_check(parse_host_list(held_hosts), recorded)
    refuse_forbidden_hosts(sorted(recorded), delivered)
    try:
        view = remote_view(answers, repo, target, sorted(recorded))
    except Held as stop:
        message = f"GitHub could not be read again: {stop}"
        raise GateRefused(message) from stop
    if not target_still_valid(view.status):
        message = f"the target {target[:12]} is no longer on main (compare: {view.status})"
        raise GateRefused(message)
    changed = stale_hosts(recorded, view.tags)
    if changed:
        message = f"the newest tag of {', '.join(changed)} changed while the release waited"
        raise GateRefused(message)


# ---- the command line -----------------------------------------------------------------------


def main(
    argv: Sequence[str] | None = None,
    *,
    answers: Answers | None = None,
    classify: Classifier | None = None,
    delivered: release_cut.Delivered | None = None,
) -> int:
    """Print the split, or check a recheck. Exit 0 only with an answer; a refusal prints no list."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", maxsplit=1)[0])
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument("--repo", default=REPOSITORY)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("split", "recheck"):
        command = commands.add_parser(name)
        command.add_argument("--target", required=True)
        command.add_argument("--ref", required=True)
        if name == "split":
            command.add_argument("--window", choices=WINDOWS, required=True)
            command.add_argument("--expedite", action="store_true")
        else:
            command.add_argument("--held-tags", required=True)
            command.add_argument("--held-hosts", required=True)
    args = parser.parse_args(argv)
    try:
        listed = delivered or release_cut.read_delivered(
            args.root / "ansible/checks/delivered_hosts.json"
        )
        if args.command == "recheck":
            recheck(
                listed,
                args.target,
                args.ref,
                args.held_tags,
                args.held_hosts,
                answers or GhApi(),
                args.repo,
            )
            sys.stdout.write("recheck=ok\n")
            return 0
        result = split(
            args.root,
            listed,
            args.target,
            args.ref,
            args.window,
            answers or GhApi(),
            classify or risk_classes,
            args.repo,
            expedite=args.expedite,
        )
    except (GateRefused, release_cut.DeliveredError) as error:
        print(f"release_gate: refused: {error}", file=sys.stderr)
        return 1
    sys.stdout.write(result.render() + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
