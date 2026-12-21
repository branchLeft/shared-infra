"""Structure tests for the nightly drift-check caller (.github/workflows/ansible-drift-check.yml).

See test_drift_caller.comments.md, block 1.
"""

from __future__ import annotations

import copy
import re
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import cast

from check_delivery import MIN_RELEASE, PLAN_ENVIRONMENT, PLAN_ENVIRONMENT_RELEASE, PUSH_PLAYBOOK
from check_pins import load_yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CALLER = ".github/workflows/ansible-drift-check.yml"
JOB = "drift-check"
HOST_LABEL = "ansible-estate"
TRIGGERS = frozenset({"schedule", "workflow_dispatch"})
PERMISSIONS = {"actions": "read", "contents": "read"}
# The ten secrets the check reads. They are secrets of the ansible-plan environment, which the
# reusable workflow's drift job runs in. GitHub reads an environment secret for a name the caller
# passes (an unpassed name resolves empty in the job), so the caller passes each as the same-named
# repository secret and the environment's value replaces it. No name is fed from a differently
# named repository secret, which a job on any branch can read.
PLAN_SECRETS = (
    "ssh_hosts",
    "ssh_known_hosts",
    "ssh_check_key",
    "ssh_host_check_keys",
    "ssh_push_hosts",
    "ssh_jump_host",
    "ssh_jump_key",
    "ssh_jump2_host",
    "ssh_jump2_key",
    "ssh_jump2_hosts",
)
# An exact tag (CI-5, and check_delivery.py), never a branch, a commit id or a major version.
CALLER_PREFIX = "branchLeft/github-workflows/.github/workflows/ansible-drift-check.yml@"
# CI-5 (standards): an exact tag vX.Y.Z, or a full 40-character commit with '# vX.Y.Z' beside it.
# A branch, a short commit, a major tag or a commit with no version comment is refused.
TAG_PIN = re.compile(r"v(\d+)\.(\d+)\.(\d+)", re.ASCII)
SHA_PIN = re.compile(r"[0-9a-f]{40}", re.ASCII)
VERSION_COMMENT = re.compile(r"\s+#\s*v(\d+)\.(\d+)\.(\d+)\s*", re.ASCII)


def accepted_pin(line: str) -> tuple[int, int, int] | None:
    """The release a `uses:` line pins the drift caller to, or None when CI-5 refuses the pin."""
    prefix = "uses: " + CALLER_PREFIX
    if not line.startswith(prefix):
        return None
    ref, _, rest = line[len(prefix) :].partition(" ")
    tag = TAG_PIN.fullmatch(ref)
    if tag is not None:
        return (int(tag.group(1)), int(tag.group(2)), int(tag.group(3)))
    if SHA_PIN.fullmatch(ref) is not None:
        comment = VERSION_COMMENT.fullmatch(" " + rest)
        if comment is not None:
            return (int(comment.group(1)), int(comment.group(2)), int(comment.group(3)))
    return None


def committed_pin() -> tuple[str, str]:
    """The committed caller's ref and the rest of its `uses:` line after the ref (its comment).

    Raises:
        AssertionError: the committed caller has no `uses:` line for the drift check.
    """
    for line in (REPO_ROOT / CALLER).read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("uses: " + CALLER_PREFIX):
            ref, _, rest = line.split(CALLER_PREFIX, 1)[1].partition(" ")
            return ref, (" " + rest if rest else "")
    message = f"{CALLER} has no uses: line for the drift check"
    raise AssertionError(message)


TOP_KEYS = frozenset({"name", "on", "permissions", "jobs"})
JOB_KEYS = frozenset({"uses", "with", "secrets"})
FLOOR = max(MIN_RELEASE, PLAN_ENVIRONMENT_RELEASE)


def as_mapping(value: object) -> dict[str, object] | None:
    """Return ``value`` as a mapping with string keys, or None when it is not one."""
    if not isinstance(value, dict):
        return None
    return {str(key): item for key, item in value.items()}


def caller_findings(workflow: object) -> list[str]:
    """Return every way ``workflow`` departs from the designed caller; none means it passes."""
    top = as_mapping(workflow)
    if top is None:
        return ["the caller is not a YAML mapping"]
    findings = [
        f"the workflow has {key}, which is not allowed"
        for key in sorted(top)
        if key not in TOP_KEYS
    ]
    events = as_mapping(top.get("on"))
    if events is None or frozenset(events) != TRIGGERS:
        findings.append(f"on must name exactly {sorted(TRIGGERS)}, got {top.get('on')!r}")
    if top.get("permissions") != PERMISSIONS:
        findings.append(
            "permissions must be exactly actions: read and contents: read "
            "(the drift job reads the run record; nothing opens an issue, so no issues grant), "
            f"got {top.get('permissions')!r}"
        )
    jobs = as_mapping(top.get("jobs"))
    if jobs is None or sorted(jobs) != [JOB]:
        return [*findings, f"jobs must hold exactly one job, {JOB}, got {top.get('jobs')!r}"]
    job = as_mapping(jobs[JOB])
    if job is None:
        return [*findings, f"job {JOB} must be a mapping, got {jobs[JOB]!r}"]
    findings += [
        f"job {JOB} has {key}, which is not allowed"
        + (
            " (a job that calls a reusable workflow cannot carry an environment: name it in with)"
            if key == "environment"
            else ""
        )
        for key in sorted(job)
        if key not in JOB_KEYS
    ]
    uses = job.get("uses")
    pinned = None
    if isinstance(uses, str) and uses.startswith(CALLER_PREFIX):
        ref, comment = committed_pin()
        # The version comment is only the committed one when the ref is the committed ref.
        suffix = comment if uses == CALLER_PREFIX + ref else ""
        pinned = accepted_pin(f"uses: {uses}{suffix}")
    if pinned is None:
        findings.append(
            f"job {JOB} must call ansible-drift-check.yml at an exact tag vX.Y.Z, or a full "
            f"commit with '# vX.Y.Z' beside it, got {uses!r}"
        )
    elif pinned < FLOOR:
        findings.append(
            f"job {JOB} calls {uses!r}, older than the first release that declares the "
            "environment input of the drift check, so the call would fail"
        )
    expected = {
        "environment": PLAN_ENVIRONMENT,
        "host-label": HOST_LABEL,
        "push-playbook": PUSH_PLAYBOOK,
    }
    if job.get("with") != expected:
        findings.append(
            f"with must be exactly environment: {PLAN_ENVIRONMENT}, host-label: {HOST_LABEL} and "
            f"push-playbook: {PUSH_PLAYBOOK}, got {job.get('with')!r}"
        )
    expected_secrets = {name: "${{ secrets." + name.upper() + " }}" for name in PLAN_SECRETS}
    if job.get("secrets") != expected_secrets:
        findings.append(
            f"secrets must pass each of the ten {PLAN_ENVIRONMENT} secrets by the expression of "
            f"its own name (an unpassed name is empty in the job), got {job.get('secrets')!r}"
        )
    return findings


def committed() -> dict[str, object]:
    """Return a fresh copy of the committed caller.
    Raises:
        AssertionError: the caller cannot be read as YAML, or it is not a mapping.
    """
    document, problem = load_yaml(REPO_ROOT / CALLER)
    mapping = as_mapping(document)
    if problem is None and mapping is None:
        problem = f"{CALLER} is not a mapping"
    if problem is not None or mapping is None:
        raise AssertionError(problem)
    return copy.deepcopy(mapping)


class DriftCallerTests(unittest.TestCase):
    """The committed caller passes, and each weakening of it is named."""

    def weakened(self, change: Callable[[dict[str, object]], None]) -> list[str]:
        document = committed()
        change(document)
        return caller_findings(document)

    def job(self, document: dict[str, object]) -> dict[str, object]:
        # The live mapping, not a copy: a change to it must reach ``document``.
        # The fixture is built by the test itself, so the shape is known here.
        jobs = cast("dict[str, object]", document["jobs"])
        return cast("dict[str, object]", jobs[JOB])

    def test_committed_caller_passes(self) -> None:
        self.assertEqual([], caller_findings(committed()))

    def test_permissions_are_exactly_the_two_grants_and_no_issues(self) -> None:
        def add_grant(doc: dict[str, object]) -> None:
            doc["permissions"] = {**PERMISSIONS, "pull-requests": "write"}

        def add_issues(doc: dict[str, object]) -> None:
            doc["permissions"] = {**PERMISSIONS, "issues": "write"}

        def drop_actions(doc: dict[str, object]) -> None:
            doc["permissions"] = {"contents": "read"}

        def widen_contents(doc: dict[str, object]) -> None:
            doc["permissions"] = {**PERMISSIONS, "contents": "write"}

        for change in (add_grant, add_issues, drop_actions, widen_contents):
            with self.subTest(change=change.__name__):
                findings = self.weakened(change)
                self.assertTrue(any("permissions must be exactly" in f for f in findings), findings)

    def test_the_environment_is_an_input_of_the_call_never_a_job_key(self) -> None:
        findings = self.weakened(lambda doc: self.job(doc).update(environment=PLAN_ENVIRONMENT))
        self.assertTrue(any("cannot carry an environment" in f for f in findings), findings)

    def test_the_environment_input_is_the_plan_environment_alone(self) -> None:
        # Never the apply's environment, never a Pulumi one: the check key must not sit behind an
        # approval, and a production environment is not main-only with no reviewer.
        for value in ("ansible-hosts", "production", "production-free", "", None, "Ansible-Plan"):
            with self.subTest(environment=value):

                def set_environment(doc: dict[str, object], value: object = value) -> None:
                    cast("dict[str, object]", self.job(doc)["with"])["environment"] = value

                findings = self.weakened(set_environment)
                self.assertTrue(any("with must be exactly" in f for f in findings), findings)

        def drop_environment(doc: dict[str, object]) -> None:
            del cast("dict[str, object]", self.job(doc)["with"])["environment"]

        findings = self.weakened(drop_environment)
        self.assertTrue(any("with must be exactly" in f for f in findings), findings)

    def test_every_secret_is_passed_by_its_own_name_and_none_is_inherited(self) -> None:
        # Left out, a name is empty in the drift job whatever the environment holds (the plan job
        # of the delivery found no host this way). Fed from another name, it is a repository
        # secret, which a job on any branch can read.
        self.assertEqual(10, len(PLAN_SECRETS))

        def inherit(doc: dict[str, object]) -> None:
            self.job(doc)["secrets"] = "inherit"

        def drop_all(doc: dict[str, object]) -> None:
            del self.job(doc)["secrets"]

        def extra(doc: dict[str, object]) -> None:
            cast("dict[str, object]", self.job(doc)["secrets"])["ssh_apply_key"] = (
                "${{ secrets.SSH_APPLY_KEY }}"
            )

        changes = [inherit, drop_all, extra]
        for name in PLAN_SECRETS:

            def drop_secret(doc: dict[str, object], name: str = name) -> None:
                del cast("dict[str, object]", self.job(doc)["secrets"])[name]

            def other_name(doc: dict[str, object], name: str = name) -> None:
                cast("dict[str, object]", self.job(doc)["secrets"])[name] = "${{ secrets.OTHER }}"

            drop_secret.__name__ = f"drop_{name}"
            other_name.__name__ = f"feed_{name}_from_another_name"
            changes += [drop_secret, other_name]
        for change in changes:
            with self.subTest(change=change.__name__):
                findings = self.weakened(change)
                self.assertTrue(
                    any("secrets must pass each of the ten" in f for f in findings), findings
                )

    def test_reference_is_an_exact_tag_not_a_sha_branch_or_major(self) -> None:
        base = "branchLeft/github-workflows/.github/workflows/ansible-drift-check.yml@"
        sha = "0123456789abcdef0123456789abcdef01234567"
        floor = "v" + ".".join(str(part) for part in FLOOR)
        self.assertEqual([], self.weakened(lambda doc: self.job(doc).update(uses=base + floor)))
        for ref in (sha, "main", "v1", "v1.0"):
            with self.subTest(ref=ref):

                def point_at(doc: dict[str, object], uses: str = base + ref) -> None:
                    self.job(doc).update(uses=uses)

                findings = self.weakened(point_at)
                self.assertTrue(any("exact tag" in f for f in findings), findings)

    def test_a_pin_is_an_exact_tag_or_a_commit_with_its_version_beside_it(self) -> None:
        sha = "0454f27d2b6b1a30f11890487d3e518afdcb95bc"
        base = "uses: " + CALLER_PREFIX
        green = {
            base + "v2.3.1": (2, 3, 1),
            base + sha + " # v2.3.1": (2, 3, 1),
        }
        for line, release in green.items():
            with self.subTest(line=line):
                self.assertEqual(release, accepted_pin(line))
        red = (
            base + "main",
            base + "v2",
            base + "v2.3",
            base + sha[:7],
            base + sha[:7] + " # v2.3.1",
            base + sha,
            base + sha + " # main",
        )
        for line in red:
            with self.subTest(line=line):
                self.assertIsNone(accepted_pin(line))

    def test_the_committed_caller_pin_is_accepted_at_or_above_the_floor(self) -> None:
        ref, rest = committed_pin()
        release = accepted_pin("uses: " + CALLER_PREFIX + ref + rest)
        self.assertIsNotNone(release, (ref, rest))
        self.assertGreaterEqual(cast("tuple[int, int, int]", release), FLOOR)

    def test_a_pin_below_the_environment_release_is_named(self) -> None:
        # v1.3.3 and v1.2.2 declare no environment input: a call that passes one fails on GitHub,
        # and so does a call that passes no secret to a release whose three are required.
        base = "branchLeft/github-workflows/.github/workflows/ansible-drift-check.yml@"
        for ref in ("v1.3.4", "v1.3.3", "v1.2.2", "v1.0.23", "v0.9.99"):
            with self.subTest(ref=ref):

                def point_at(doc: dict[str, object], uses: str = base + ref) -> None:
                    self.job(doc).update(uses=uses)

                findings = self.weakened(point_at)
                self.assertTrue(any("first release that declares" in f for f in findings), findings)

    def test_the_push_playbook_is_fixed(self) -> None:
        def drop_playbook(doc: dict[str, object]) -> None:
            inputs = cast("dict[str, object]", self.job(doc)["with"])
            del inputs["push-playbook"]

        findings = self.weakened(drop_playbook)
        self.assertTrue(any("with must be exactly" in f for f in findings), findings)
        for path in ("ansible/playbooks/edge1.yml", "../ansible/playbooks/demo1.yml", "", None):
            with self.subTest(playbook=path):

                def set_playbook(doc: dict[str, object], path: object = path) -> None:
                    cast("dict[str, object]", self.job(doc)["with"])["push-playbook"] = path

                findings = self.weakened(set_playbook)
                self.assertTrue(any("push-playbook" in f for f in findings), findings)

    def test_triggers_are_schedule_and_manual_only(self) -> None:
        def add_pull_request(doc: dict[str, object]) -> None:
            doc["on"] = {**committed_triggers(doc), "pull_request": None}

        def drop_manual(doc: dict[str, object]) -> None:
            doc["on"] = {"schedule": committed_triggers(doc)["schedule"]}

        for change in (add_pull_request, drop_manual):
            with self.subTest(change=change.__name__):
                findings = self.weakened(change)
                self.assertTrue(any("on must name exactly" in f for f in findings), findings)

    def test_host_label_is_an_input(self) -> None:
        findings = self.weakened(
            lambda doc: self.job(doc).update(
                {
                    "with": {
                        "environment": PLAN_ENVIRONMENT,
                        "host-label": "other",
                        "push-playbook": PUSH_PLAYBOOK,
                    }
                }
            )
        )
        self.assertTrue(any("host-label" in f for f in findings), findings)


def committed_triggers(doc: dict[str, object]) -> dict[str, object]:
    """Return the trigger mapping of ``doc`` as a new dict, so a test can edit one key of it."""
    return dict(as_mapping(doc["on"]) or {})


if __name__ == "__main__":
    unittest.main()
