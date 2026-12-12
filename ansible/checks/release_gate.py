"""Decide which hosts a release may reach with nobody asked, and which wait. It applies nothing.

``split`` names, for a target commit that is main's tip, the hosts to release now (``routine``),
those left for the day run (``later``, night only) and those that wait for the owner (``held``),
with one reason per host. ``recheck`` runs after a wait. Every answer that cannot be read holds
the host. The rules, and what each one protects, are in ansible/checks/release_gate.md. Nothing
here writes to GitHub or a host, and nothing is wired into a workflow.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import delivery_select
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
# Hosts that can never be named, whatever a list says: mx1's delivery is approved by the owner
# alone, and micros1 is not enrolled. delivered_hosts.json already leaves both out; this is the
# second lock, so one wrong line in that file cannot put either into a list.
NEVER_HOSTS = frozenset({"mx1", "micros1"})
# What a night release may carry: the classes risk_class proves can be put back. `unprovable` is
# left for the day run. This is the one place the choice is made.
RETURNABLE = frozenset({risk_class.EMPTY, risk_class.PROOF})
# A runaway guard, not a limit anyone meets: ci_deploy_approve reads the same length of range. A
# host further behind than this is held and the owner looks.
MAX_RANGE_COMMITS = 1000
# The review states that decide a reviewer's position; COMMENTED and PENDING decide nothing.
DECIDING_STATES = frozenset({"APPROVED", "CHANGES_REQUESTED", "DISMISSED"})
HOST_NAME = re.compile(r"[a-z0-9]+", re.ASCII)
GH_TIMEOUT_SECONDS = 60


@dataclass(frozen=True)
class Identity:
    """A GitHub actor as the API names it. All three fields must agree to be a match."""

    login: str
    id: int
    type: str


# The owner's two GitHub accounts. The owner's merge of a pull request is the approval of the
# release that carries it, and the rulesets on main require code-owner review for any change the
# owner owns, so a merge by either account stands for that approval. Matched by id and type, never
# by login alone: a login can be taken over, a numeric id cannot.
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


def trusted_merger(who: Identity) -> bool:
    """Whether a merge by this actor counts as the owner's approval of the release."""
    return who in MERGERS


def trusted_approver(who: Identity) -> bool:
    """Whether an approval by this actor counts."""
    return who in APPROVERS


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
        """
        latest: dict[Identity, tuple[str, str]] = {}
        for item in reviews:
            entry = _object(item, f"a review of {what}")
            state = _text(entry, "state", f"a review of {what}")
            if state not in DECIDING_STATES:
                continue
            who = read_identity(entry.get("user"), f"the reviewer of {what}")
            latest[who] = (state, _text(entry, "commit_id", f"a review of {what}"))
        return any(
            state == "APPROVED" and trusted_approver(who) and approval_is_current(commit, head)
            for who, (state, commit) in latest.items()
        )


# ---- tags, the target and the classes -------------------------------------------------------


def check_target(root: Path, target: str, ref: str) -> None:
    """Refuse unless the ref is main and the target is main's tip.

    Raises:
        GateRefused: the ref is not main, the target is not a commit, or it is not the tip.
    """
    try:
        release_cut._check_ref(ref)  # noqa: SLF001 - the one reading of "the ref is main"
        release_cut._check_commit(root, target)  # noqa: SLF001
        tip = release_cut._rev_parse(root, f"{release_cut.MAIN_TIP_REF}^{{commit}}")  # noqa: SLF001
    except release_cut.CutRefused as error:
        raise GateRefused(str(error)) from error
    if target != tip:
        message = f"{target[:12]} is not the tip of main ({tip[:12]})"
        raise GateRefused(message)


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
        for sha in commits:
            problem = reader.commit_problem(sha)
            if problem is not None:
                return HostDecision(host, HELD, problem, state)
    except release_select.SelectionError as error:
        return HostDecision(host, HELD, f"cannot be read: {error}", NONE)
    except Held as stop:
        return HostDecision(host, HELD, f"cannot be read: {stop}", NONE)
    return _Pending(host, base, len(commits), state)


def place_by_window(window: str, cls: str) -> str:
    """Return ROUTINE, or LATER when it is night and the class is not proven returnable."""
    if window == NIGHT and cls not in RETURNABLE:
        return LATER
    return ROUTINE


def _classify(
    root: Path, pending: Sequence[_Pending], target: str, window: str, classify: Classifier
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
            place = place_by_window(window, cls)
            since = (
                f"{item.commits} commit(s) since its tag, each merged and approved"
                if item.commits
                else "already at the target, nothing to read"
            )
            detail = f"{since}; class {cls}"
            if place == LATER:
                detail += "; not proven returnable, so it goes with the day run"
            decisions.append(HostDecision(item.host, place, detail, item.state))
    return decisions


def split(  # noqa: PLR0913 - the whole request, each part read from its own place
    root: Path,
    delivered: release_cut.Delivered,
    target: str,
    ref: str,
    window: str,
    answers: Answers,
    classify: Classifier,
    repo: str = REPOSITORY,
) -> Split:
    """Return where each delivered host goes for a release of ``target``.

    Raises:
        GateRefused: the window is unknown, the ref is not main, the target is not main's tip, a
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
    decisions = [*held, *_classify(root, pending, target, window, classify)]
    refuse_forbidden_hosts([d.host for d in decisions], delivered)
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


def recheck(
    root: Path, delivered: release_cut.Delivered, target: str, ref: str, held_tags: str
) -> None:
    """Refuse unless the target is still main's tip and no held host's newest tag has changed.

    Raises:
        GateRefused: either of those, or a held host is not a delivered host.
    """
    check_target(root, target, ref)
    recorded = parse_held_tags(held_tags)
    refuse_forbidden_hosts(sorted(recorded), delivered)
    current: dict[str, str] = {}
    for host in recorded:
        try:
            current[host] = tag_state(root, host)
        except Held as stop:
            message = f"the tags of {host} cannot be read again: {stop}"
            raise GateRefused(message) from stop
    changed = stale_hosts(recorded, current)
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
        else:
            command.add_argument("--held-tags", required=True)
    args = parser.parse_args(argv)
    try:
        listed = delivered or release_cut.read_delivered(
            args.root / "ansible/checks/delivered_hosts.json"
        )
        if args.command == "recheck":
            recheck(args.root, listed, args.target, args.ref, args.held_tags)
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
        )
    except (GateRefused, release_cut.DeliveredError) as error:
        print(f"release_gate: refused: {error}", file=sys.stderr)
        return 1
    sys.stdout.write(result.render() + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
