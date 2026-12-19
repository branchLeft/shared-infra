#!/usr/bin/env python3
"""One-off: copy this repository's Actions secrets into main-only environments.

Run by `copy-secrets-to-environments.yml`; both are deleted together once the owner has checked
the result. Rules, inputs and the exit codes are in .github/workflows/copy-secrets-to-environments.md.
"""

from __future__ import annotations

import base64
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Protocol

# --- Per-repository data: the only part that differs from the ghost-platform copy -----------

EXPECTED_REPOSITORY = "branchLeft/shared-infra"
TOKEN_NAME = "COPY_SECRETS_TOKEN"


@dataclass(frozen=True)
class Placement:
    """One repository secret and where it goes: `source` is read, `target` is written."""

    source: str
    target: str
    environments: tuple[str, ...]


def _same(name: str, *environments: str) -> Placement:
    return Placement(name, name, environments)


# The names are those the reusable workflows of branchLeft/github-workflows (v1.4.0) read as
# their `ssh_*` secrets, which the callers now leave to the environments: six repository secrets
# are renamed, four keep their names. The apply job reads all but the two check keys.
_PLAN_AND_APPLY = ("ansible-plan", "ansible-hosts")
_PLAN_ONLY = ("ansible-plan",)
# The owner's gated control-plane step (the ansible-step caller) reads these three by their
# environment names, ssh_known_hosts, ssh_jump_host and ssh_jump_key.
_CONTROL_PLANE_STEP = ("control-plane-step",)

PLACEMENTS: tuple[Placement, ...] = (
    Placement("ANSIBLE_HOSTS", "SSH_HOSTS", _PLAN_AND_APPLY),
    Placement("ANSIBLE_KNOWN_HOSTS", "SSH_KNOWN_HOSTS", _PLAN_AND_APPLY),
    Placement("ANSIBLE_PUSH_HOSTS", "SSH_PUSH_HOSTS", _PLAN_AND_APPLY),
    _same("SSH_JUMP_HOST", *_PLAN_AND_APPLY),
    _same("SSH_JUMP_KEY", *_PLAN_AND_APPLY),
    _same("SSH_JUMP2_HOST", *_PLAN_AND_APPLY),
    _same("SSH_JUMP2_KEY", *_PLAN_AND_APPLY),
    Placement("ANSIBLE_JUMP2_HOSTS", "SSH_JUMP2_HOSTS", _PLAN_AND_APPLY),
    Placement("ANSIBLE_CHECK_KEY", "SSH_CHECK_KEY", _PLAN_ONLY),
    Placement("ANSIBLE_HOST_CHECK_KEYS", "SSH_HOST_CHECK_KEYS", _PLAN_ONLY),
    Placement("ANSIBLE_KNOWN_HOSTS", "SSH_KNOWN_HOSTS", _CONTROL_PLANE_STEP),
    _same("SSH_JUMP_HOST", *_CONTROL_PLANE_STEP),
    _same("SSH_JUMP_KEY", *_CONTROL_PLANE_STEP),
)

# --- Everything below follows the ghost-platform copy of this script, bar the empty check -----

API_BASE = "https://api.github.com"
API_VERSION = "2022-11-28"
MAIN_REF = "refs/heads/main"
BRANCH = "main"
# Shorter values are not guarded: a three-letter value would match innocent words, and the
# runner masks every secret value in the log in any case.
MIN_GUARDED_LENGTH = 8
PAGE_SIZE = 100


class Refusal(Exception):
    """The run must not proceed; the message names why and never holds a value."""


class LeakError(Exception):
    """A line about to be printed held a secret value; the run stops."""


@dataclass(frozen=True)
class Response:
    status: int
    data: object


def as_object(value: object) -> dict[str, object]:
    """`value` as a JSON object, or an empty one."""
    return {str(k): v for k, v in value.items()} if isinstance(value, dict) else {}


def as_objects(value: object) -> list[dict[str, object]]:
    """`value` as a list of JSON objects; anything else is dropped."""
    return [as_object(v) for v in value if isinstance(v, dict)] if isinstance(value, list) else []


class Api(Protocol):
    def request(self, method: str, path: str, body: Mapping[str, object] | None = None) -> Response: ...


class ApiError(Exception):
    """An unexpected answer; carries the method, path and status, never a body."""


class UrllibApi:
    """The GitHub REST API over urllib. A status of 400 or more is returned, not raised."""

    def __init__(self, token: str, base_url: str = API_BASE) -> None:
        self._token = token
        self._base_url = base_url

    def request(self, method: str, path: str, body: Mapping[str, object] | None = None) -> Response:
        payload = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(  # noqa: S310 - the base URL is a constant or a test server
            self._base_url + path,
            data=payload,
            method=method,
            headers={
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": API_VERSION,
                "Content-Type": "application/json",
                "User-Agent": "copy-secrets-to-environments",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as reply:  # noqa: S310
                raw = reply.read()
                status = int(reply.status)
        except urllib.error.HTTPError as error:
            raw = error.read()
            status = int(error.code)
        except urllib.error.URLError as error:
            raise ApiError(f"{method} {path}: no answer ({type(error.reason).__name__})") from None
        try:
            data: object = json.loads(raw) if raw else None
        except ValueError:
            data = None
        return Response(status, data)


def _fragments(value: str) -> list[str]:
    """The whole value and each long line of it: a multi-line key may be printed by the line."""
    found = [value] if len(value) >= MIN_GUARDED_LENGTH else []
    for line in value.splitlines():
        stripped = line.strip()
        if len(stripped) >= MIN_GUARDED_LENGTH:
            found.append(stripped)
    return found


@dataclass
class Reporter:
    """Every line the run prints goes through here, and none holding a secret value is printed."""

    guarded: tuple[str, ...] = ()
    write: Callable[[str], None] = field(default=print)

    def line(self, text: str) -> None:
        for fragment in self.guarded:
            if fragment in text:
                raise LeakError("a line holding a secret value was refused")
        self.write(text)


def guarded_fragments(values: Sequence[str]) -> tuple[str, ...]:
    out: list[str] = []
    for value in values:
        out.extend(_fragments(value))
    return tuple(out)


def seal_secret(public_key_b64: str, value: str) -> str:
    """Encrypt `value` as a libsodium sealed box to the environment's public key (base64 out)."""
    from nacl import public  # imported here so the tests that do not seal need no PyNaCl

    box = public.SealedBox(public.PublicKey(base64.b64decode(public_key_b64)))
    return base64.b64encode(box.encrypt(value.encode())).decode()


# --- The guard on where the run may happen ---------------------------------------------------


def require_main_dispatch(environ: Mapping[str, str]) -> str:
    """Return the repository, or refuse: only a dispatch on main of the expected repository runs."""
    repository = environ.get("GITHUB_REPOSITORY", "")
    if repository != EXPECTED_REPOSITORY:
        raise Refusal(f"refusing to run: the repository is not {EXPECTED_REPOSITORY}")
    if environ.get("GITHUB_REF", "") != MAIN_REF:
        raise Refusal(f"refusing to run: the ref is not {MAIN_REF}")
    if environ.get("GITHUB_EVENT_NAME", "") != "workflow_dispatch":
        raise Refusal("refusing to run: the event is not workflow_dispatch")
    return repository


def environments_of(placements: Sequence[Placement]) -> list[str]:
    seen: dict[str, None] = {}
    for placement in placements:
        for environment in placement.environments:
            seen.setdefault(environment, None)
    return list(seen)


def targets_in(placements: Sequence[Placement], environment: str) -> list[Placement]:
    return [p for p in placements if environment in p.environments]


def empty_sources(placements: Sequence[Placement], values: Mapping[str, str]) -> list[str]:
    """The names of the mapped source secrets that are empty in this run, each once, sorted."""
    return sorted({p.source for p in placements if not values.get(p.source)})


# --- Reading and creating environments -------------------------------------------------------


@dataclass(frozen=True)
class Protection:
    """What an environment's protection rules hold, as the PUT that must re-send them needs it.

    `readable` is False when a rule is present that this script cannot read back into a PUT
    (a reviewer without a type or id): it is then never rewritten.
    """

    reviewers: tuple[tuple[str, int], ...] = ()
    wait_timer: int = 0
    prevent_self_review: bool | None = None
    can_admins_bypass: bool | None = None
    readable: bool = True


@dataclass(frozen=True)
class EnvironmentState:
    exists: bool
    main_only: bool = False
    reason: str = ""
    rules: tuple[str, ...] = ()
    # True when the environment has no deployment branch policy at all (any branch may deploy).
    unrestricted: bool = False
    protection: Protection = Protection()


def _env_path(repository: str, environment: str) -> str:
    return f"/repos/{repository}/environments/{urllib.parse.quote(environment, safe='')}"


def read_protection(body: Mapping[str, object]) -> Protection:
    """The reviewers, wait timer and flags of an environment's GET answer."""
    reviewers: list[tuple[str, int]] = []
    wait_timer = 0
    prevent_self_review: bool | None = None
    readable = True
    for rule in as_objects(body.get("protection_rules")):
        kind = rule.get("type")
        if kind == "wait_timer":
            value = rule.get("wait_timer")
            if isinstance(value, int) and not isinstance(value, bool):
                wait_timer = value
        elif kind == "required_reviewers":
            flag = rule.get("prevent_self_review")
            if isinstance(flag, bool):
                prevent_self_review = flag
            listed = as_objects(rule.get("reviewers"))
            for entry in listed:
                who = as_object(entry.get("reviewer"))
                ident, owner_type = who.get("id"), entry.get("type")
                if isinstance(ident, int) and not isinstance(ident, bool) and isinstance(owner_type, str):
                    reviewers.append((owner_type, ident))
                else:
                    readable = False
            if not listed:
                readable = False
    bypass = body.get("can_admins_bypass")
    return Protection(
        tuple(sorted(reviewers)),
        wait_timer,
        prevent_self_review,
        bypass if isinstance(bypass, bool) else None,
        readable,
    )


def inspect_environment(api: Api, repository: str, environment: str) -> EnvironmentState:
    """Read an environment: whether it exists and whether it already allows `main` alone."""
    path = _env_path(repository, environment)
    reply = api.request("GET", path)
    if reply.status == 404:
        return EnvironmentState(exists=False)
    if reply.status != 200 or not isinstance(reply.data, dict):
        raise ApiError(f"GET {path}: status {reply.status}")
    body = as_object(reply.data)
    rules = tuple(sorted(str(rule.get("type", "?")) for rule in as_objects(body.get("protection_rules"))))
    protection = read_protection(body)
    raw_policy = body.get("deployment_branch_policy")
    if raw_policy is None:
        return EnvironmentState(
            True, False, "no deployment branch policy", rules, unrestricted=True, protection=protection
        )
    policy = as_object(raw_policy)
    if not policy.get("custom_branch_policies"):
        return EnvironmentState(True, False, "no custom deployment branch policy", rules, False, protection)
    listing = api.request("GET", f"{path}/deployment-branch-policies?per_page={PAGE_SIZE}")
    if listing.status != 200 or not isinstance(listing.data, dict):
        raise ApiError(f"GET {path}/deployment-branch-policies: status {listing.status}")
    policies = as_objects(as_object(listing.data).get("branch_policies"))
    if not policies:
        return EnvironmentState(True, False, "custom policy with no branch listed", rules, False, protection)
    for entry in policies:
        if entry.get("name") != BRANCH or entry.get("type", "branch") != "branch":
            return EnvironmentState(
                True, False, "branch policy allows more than main", rules, False, protection
            )
    return EnvironmentState(True, True, "", rules, False, protection)


def create_environment(api: Api, repository: str, environment: str) -> None:
    """Create a new environment limited to a custom branch policy, then allow `main` alone."""
    path = _env_path(repository, environment)
    made = api.request(
        "PUT",
        path,
        {"deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}},
    )
    if made.status not in (200, 201):
        raise ApiError(f"PUT {path}: status {made.status}")
    policy = api.request(
        "POST", f"{path}/deployment-branch-policies", {"name": BRANCH, "type": "branch"}
    )
    if policy.status not in (200, 201):
        raise ApiError(f"POST {path}/deployment-branch-policies: status {policy.status}")


def restrict_environment(api: Api, repository: str, environment: str, before: Protection) -> str:
    """Tighten an environment with no branch policy to custom policies allowing `main` alone.

    A PUT replaces the environment's protection rules, so the reviewers and wait timer read
    beforehand are sent again unchanged. The environment is read back afterwards. Returns an
    empty string on success, else why it is not as intended; never a secret value.
    """
    path = _env_path(repository, environment)
    body: dict[str, object] = {
        "wait_timer": before.wait_timer,
        "reviewers": [{"type": kind, "id": ident} for kind, ident in before.reviewers],
        "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
    }
    if before.prevent_self_review is not None:
        body["prevent_self_review"] = before.prevent_self_review
    if before.can_admins_bypass is not None:
        body["can_admins_bypass"] = before.can_admins_bypass
    made = api.request("PUT", path, body)
    if made.status not in (200, 201):
        raise ApiError(f"PUT {path}: status {made.status}")
    after = inspect_environment(api, repository, environment)
    if after.reason == "custom policy with no branch listed":
        added = api.request("POST", f"{path}/deployment-branch-policies", {"name": BRANCH, "type": "branch"})
        if added.status not in (200, 201):
            raise ApiError(f"POST {path}/deployment-branch-policies: status {added.status}")
        after = inspect_environment(api, repository, environment)
    lost = [item for item in before.reviewers if item not in after.protection.reviewers]
    if lost or after.protection.wait_timer != before.wait_timer:
        return (
            f"restricted, but protection was lost: {len(lost)} of {len(before.reviewers)} "
            f"reviewers missing, wait timer {before.wait_timer} before and "
            f"{after.protection.wait_timer} after; set them again by hand"
        )
    if before.prevent_self_review is not None and after.protection.prevent_self_review != before.prevent_self_review:
        return "restricted, but prevent self review was changed; set it again by hand"
    if not after.main_only:
        return f"restricted, but not main only ({after.reason})"
    return ""


# --- The copy --------------------------------------------------------------------------------


def run_copy(
    api: Api,
    repository: str,
    placements: Sequence[Placement],
    values: Mapping[str, str],
    dry_run: bool,
    reporter: Reporter,
    seal: Callable[[str, str], str] = seal_secret,
) -> int:
    """Create what is missing, restrict what has no branch policy, write each secret; return the exit code."""
    problems = 0
    mode = "DRY RUN (nothing is written)" if dry_run else "LIVE"
    reporter.line(f"{mode}: {repository}")
    # Before any environment is read, created or restricted, so a run that cannot copy every
    # secret copies none and changes nothing. An empty secret is unset in this repository, or
    # was not passed to the run; either way its environment copy would be empty.
    empty = empty_sources(placements, values)
    if empty:
        reporter.line(f"REFUSED: source secret empty in this run: {', '.join(empty)}; nothing written")
        return 1
    for environment in environments_of(placements):
        wanted = targets_in(placements, environment)
        state = inspect_environment(api, repository, environment)
        if not state.exists:
            if dry_run:
                reporter.line(f"environment {environment}: missing; would create, main only")
            else:
                create_environment(api, repository, environment)
                state = inspect_environment(api, repository, environment)
                if not (state.exists and state.main_only):
                    reporter.line(f"environment {environment}: REFUSED, created but not main only")
                    problems += 1
                    continue
                reporter.line(f"environment {environment}: created, main only")
        elif state.unrestricted and not state.protection.readable:
            reporter.line(
                f"environment {environment}: REFUSED (no deployment branch policy, and its "
                "protection rules cannot be read back to keep them); left unchanged, no secret written"
            )
            problems += 1
            continue
        elif state.unrestricted:
            held = ", ".join(state.rules) or "none"
            if dry_run:
                reporter.line(
                    f"environment {environment}: no deployment branch policy; "
                    f"would restrict {environment} to main (protection rules kept: {held})"
                )
            else:
                failure = restrict_environment(api, repository, environment, state.protection)
                if failure:
                    reporter.line(f"environment {environment}: REFUSED ({failure}); no secret written")
                    problems += 1
                    continue
                reporter.line(
                    f"environment {environment}: restricted to main (protection rules kept: {held})"
                )
        elif not state.main_only:
            reporter.line(
                f"environment {environment}: REFUSED ({state.reason}); left unchanged, "
                "no secret written"
            )
            problems += 1
            continue
        else:
            held = ", ".join(state.rules) or "none"
            reporter.line(
                f"environment {environment}: exists, main only; protection rules: {held}; "
                "left unchanged"
            )

        key_id = ""
        public_key = ""
        if not dry_run:
            path = f"{_env_path(repository, environment)}/secrets/public-key"
            key = api.request("GET", path)
            if key.status != 200 or not isinstance(key.data, dict):
                raise ApiError(f"GET {path}: status {key.status}")
            found = as_object(key.data)
            key_id, public_key = str(found.get("key_id", "")), str(found.get("key", ""))
            if not key_id or not public_key:
                raise ApiError(f"GET {path}: no key in the answer")
        for placement in wanted:
            label = (
                placement.target
                if placement.target == placement.source
                else f"{placement.target} (from {placement.source})"
            )
            if dry_run:
                reporter.line(f"  would set {label}")
            else:
                path = f"{_env_path(repository, environment)}/secrets/{placement.target}"
                put = api.request(
                    "PUT",
                    path,
                    {"encrypted_value": seal(public_key, values[placement.source]), "key_id": key_id},
                )
                if put.status not in (201, 204):
                    raise ApiError(f"PUT {path}: status {put.status}")
                reporter.line(f"  set {label}")
    return 1 if problems else 0


# --- The check that follows -----------------------------------------------------------------


def secret_names(api: Api, repository: str, environment: str) -> list[str] | None:
    """The names of an environment's secrets, or None if the environment does not exist."""
    path = f"{_env_path(repository, environment)}/secrets"
    names: list[str] = []
    page = 1
    while True:
        reply = api.request("GET", f"{path}?per_page={PAGE_SIZE}&page={page}")
        if reply.status == 404:
            return None
        if reply.status != 200 or not isinstance(reply.data, dict):
            raise ApiError(f"GET {path}: status {reply.status}")
        body = as_object(reply.data)
        batch = [str(item.get("name", "")) for item in as_objects(body.get("secrets"))]
        names.extend(batch)
        total = body.get("total_count")
        if len(batch) < PAGE_SIZE or (isinstance(total, int) and len(names) >= total):
            return sorted(names)
        page += 1


def run_verify(
    api: Api,
    repository: str,
    placements: Sequence[Placement],
    dry_run: bool,
    reporter: Reporter,
) -> int:
    """List each environment's secret names; fail if a mapped name is missing (not in a dry run)."""
    missing_total = 0
    for environment in environments_of(placements):
        present = secret_names(api, repository, environment)
        if present is None:
            reporter.line(f"environment {environment}: does not exist")
            present = []
        else:
            reporter.line(f"environment {environment}: {', '.join(present) or '(no secrets)'}")
        missing = sorted(p.target for p in targets_in(placements, environment) if p.target not in present)
        if missing:
            missing_total += len(missing)
            reporter.line(f"  missing: {', '.join(missing)}")
    if missing_total and dry_run:
        reporter.line(f"dry run: {missing_total} mapped names absent, as expected before a live run")
        return 0
    if missing_total:
        reporter.line(f"FAILED: {missing_total} mapped names are missing")
        return 1
    reporter.line("every mapped name is present in its environment")
    return 0


# --- Entry point ----------------------------------------------------------------------------


def main(
    argv: Sequence[str],
    environ: Mapping[str, str],
    api: Api | None = None,
    write: Callable[[str], None] = print,
    seal: Callable[[str, str], str] = seal_secret,
) -> int:
    verify = "--verify" in argv
    token = environ.get(TOKEN_NAME, "")
    values = {p.source: environ.get(p.source, "") for p in PLACEMENTS}
    reporter = Reporter(guarded_fragments([token, *values.values()]), write)
    try:
        repository = require_main_dispatch(environ)
        if not token:
            raise Refusal(f"refusing to run: {TOKEN_NAME} is empty")
        client = api if api is not None else UrllibApi(token)
        dry_run = environ.get("DRY_RUN", "true") != "false"
        if verify:
            return run_verify(client, repository, PLACEMENTS, dry_run, reporter)
        return run_copy(client, repository, PLACEMENTS, values, dry_run, reporter, seal)
    except Refusal as error:
        write(str(error))
        return 2
    except LeakError as error:
        write(str(error))
        return 3
    except ApiError as error:
        write(f"stopped: {error}")
        return 1
    except Exception as error:  # the type only: a message could echo a value
        write(f"stopped: unexpected {type(error).__name__}")
        return 1


if __name__ == "__main__":
    import os

    sys.exit(main(sys.argv[1:], os.environ))
