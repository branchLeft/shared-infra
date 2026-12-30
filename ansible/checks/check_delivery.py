"""Check the caller of the gated apply, and the environment that gates it (ANS-17).

See check_delivery.comments.md, block 1.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Collection, Iterator, Mapping, Sequence
from pathlib import Path

import release_steps
from check_pins import load_yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CALLER = ".github/workflows/ansible-delivery.yml"
RELEASE = ".github/workflows/release.yml"
# The two workflows that call the gated apply at ansible-hosts. Each may share that environment
# with the other and with no other workflow.
CALLERS = frozenset({Path(CALLER).name, Path(RELEASE).name})

JOB = "delivery"
ENVIRONMENT = "ansible-hosts"
# Used with fullmatch and in ASCII mode: only an exact tag (CI-5), never a branch, a
# commit id or a major version that a later tag could move under the caller.
REUSABLE = re.compile(
    r"branchLeft/github-workflows/\.github/workflows/ansible-gated-apply\.yml@v(\d+)\.(\d+)\.(\d+)",
    re.ASCII,
)
# The other accepted pin: a full commit id (40 lowercase hex digits), with the release it is named
# after in a comment on the same line, as ansible-drift-check.yml pins its call. The comment is not
# in the parsed document, so it is read from the text by PIN_LINE (see pins_of). A signed tag is not
# required: the owner's merge of the pinned line is the trust.
COMMIT_REUSABLE = re.compile(
    r"branchLeft/github-workflows/\.github/workflows/ansible-gated-apply\.yml@([0-9a-f]{40})",
    re.ASCII,
)
PIN_LINE = re.compile(
    r"^\s*(?:-\s+)?uses:\s*(\S+)\s+#\s*v(\d+)\.(\d+)\.(\d+)\s*$", re.ASCII | re.MULTILINE
)


def pins_of(text: str) -> dict[str, tuple[int, int, int] | None]:
    """Map each ``uses:`` value of ``text`` that carries a ``# vX.Y.Z`` comment to that release.

    A value named twice with two different releases maps to None, which is refused.
    """
    pins: dict[str, tuple[int, int, int] | None] = {}
    for match in PIN_LINE.finditer(text):
        uses = match.group(1)
        major, minor, patch = (int(part) for part in match.group(2, 3, 4))
        release = (major, minor, patch)
        pins[uses] = release if pins.get(uses, release) == release else None
    return pins


def read_pins(path: Path) -> dict[str, tuple[int, int, int] | None]:
    """The pins of ``path``; none when it cannot be read, so a commit pin is then refused."""
    try:
        return pins_of(path.read_text(encoding="utf-8"))
    except OSError:
        return {}


def reusable_version(
    uses: object, pins: Mapping[str, tuple[int, int, int] | None] | None
) -> tuple[int, int, int] | None:
    """The release a call of the gated apply is pinned to; None when the pin is neither form.

    An exact tag names its release itself. A full commit names it only through ``pins``, the
    comment on its own line; with no ``pins`` given, a commit is refused.
    """
    if not isinstance(uses, str):
        return None
    tagged = REUSABLE.fullmatch(uses)
    if tagged is not None:
        major, minor, patch = (int(part) for part in tagged.groups())
        return (major, minor, patch)
    if pins is not None and COMMIT_REUSABLE.fullmatch(uses) is not None:
        return pins.get(uses)
    return None


# See check_delivery.comments.md, block 2.
MIN_RELEASE = (1, 0, 23)
# The first release whose plan job runs in the plan-environment input and whose drift check runs in
# the environment input (and declares no secret required). The delivery call is held to it, and the
# drift caller's test imports it. A call that passes an input the called workflow does not declare
# fails on GitHub, and a call that omits a required one does too.
PLAN_ENVIRONMENT_RELEASE = (1, 4, 0)
# The plan job's environment: its own, main-only, no reviewer. It holds the plan's secrets, and the
# drift check runs in it too, so one set of check keys serves both. Never the environment of the
# apply, whose approval would then hold the plan. The drift caller's test imports it.
PLAN_ENVIRONMENT = "ansible-plan"
# The playbook the receiver of a pushed host runs, a path from the repository root. One value for
# every pushed host (the workflow takes one path), held here once: both callers pass it and the
# drift caller's test imports it.
PUSH_PLAYBOOK = "ansible/playbooks/demo1.yml"
# The one name the delivery's value may go to a pushed host under: the receiver files it by name.
# Both release calls pass it with the secret below.
PUSH_DELIVERY_NAME = "demo1-dns-token"
# The role-directories input both release calls pass: every role and pattern. Each call sets
# run-shards-on-delivery to false, so no shard runs with these globs; they state the full set.
ROLE_DIRECTORIES = ["roles/*", "patterns/*"]
# See check_delivery.comments.md, block 3.
ENVIRONMENT_LITERAL = r"[A-Za-z0-9][A-Za-z0-9._-]*"
CHOSEN_ENVIRONMENT = re.compile(
    r"\$\{\{[ \t]+needs\.[A-Za-z_][A-Za-z0-9_-]*\.outputs\.[A-Za-z_][A-Za-z0-9_-]*"
    r"[ \t]+==[ \t]+'(?P<first>" + ENVIRONMENT_LITERAL + r")'"
    r"[ \t]+&&[ \t]+'(?P=first)'"
    r"[ \t]+\|\|[ \t]+'(?P<second>" + ENVIRONMENT_LITERAL + r")'"
    r"[ \t]+\}\}",
    re.ASCII,
)
PYTHON_PATHS = "harness checks tools"
# The script, relative to the Ansible directory, that tests one role: the entry point the pull
# request gate runs (ansible.yml), so a delivery and the gate run one sequence.
ROLE_TEST_COMMAND = "harness/run_harness.py"
PERMISSIONS = {"contents": "read", "actions": "read"}
# The secrets the call passes, each named by the expression of the same-named secret of this
# repository. GitHub reads a job's environment secret in a reusable workflow only for a name the
# caller passes, and then the environment's value replaces the passed one, so each name is passed
# and its value comes from an environment: the plan's ten from ansible-plan, the apply's eight from
# ansible-hosts beside the apply key and the per-host apply keys. A name left out of the call
# resolves empty in the job whatever the environment holds. See check_delivery.comments.md, block 5.
SECRETS = {
    "ssh_hosts": "${{ secrets.SSH_HOSTS }}",
    "ssh_known_hosts": "${{ secrets.SSH_KNOWN_HOSTS }}",
    "ssh_check_key": "${{ secrets.SSH_CHECK_KEY }}",
    "ssh_host_check_keys": "${{ secrets.SSH_HOST_CHECK_KEYS }}",
    "ssh_push_hosts": "${{ secrets.SSH_PUSH_HOSTS }}",
    "ssh_jump_host": "${{ secrets.SSH_JUMP_HOST }}",
    "ssh_jump_key": "${{ secrets.SSH_JUMP_KEY }}",
    "ssh_jump2_host": "${{ secrets.SSH_JUMP2_HOST }}",
    "ssh_jump2_key": "${{ secrets.SSH_JUMP2_KEY }}",
    "ssh_jump2_hosts": "${{ secrets.SSH_JUMP2_HOSTS }}",
    "ssh_apply_key": "${{ secrets.SSH_APPLY_KEY }}",
    "ssh_host_apply_keys": "${{ secrets.SSH_HOST_APPLY_KEYS }}",
    # demo1's DNS-01 token, sent to the pushed host by the apply job alone.
    "ssh_push_delivery": "${{ secrets.SSH_PUSH_DELIVERY }}",
}
APPLY_KEY = "ssh_apply_key"
# The environment must hold the per-host apply map too. The reusable workflow treats it as
# optional, but a repository or organisation secret of that name is readable by every workflow on
# main without the approval, so the value must be held by the environment alone.
HOST_APPLY_KEYS = "ssh_host_apply_keys"
# The environment secrets the probe looks for, each reported when missing.
ENVIRONMENT_SECRETS = (APPLY_KEY, HOST_APPLY_KEYS)

WORKFLOW_KEYS = frozenset({"name", "on", "permissions", "jobs"})
JOB_KEYS = frozenset({"uses", "with", "secrets"})
PLAN_ENVIRONMENT_INPUT = "plan-environment"
SKIP_INPUT = "skip-rerun-after-merge-group"
CHECK_NAME_INPUT = "merge-group-check-name"
PUSH_PLAYBOOK_INPUT = "push-playbook"
# The one value this input may carry is the boolean true (owner's per-host apply, Desk answer
# ws2857-per-host-apply). A host that fails its plan is then left out, and the others are delivered.
SKIP_FAILED_INPUT = "skip-failed-hosts"
# continue-past-failed-apply (github-workflows v1.2.7): the boolean true, so a host whose apply
# fails does not hold the other hosts back. True applies the servers in waves, the jump servers
# last, every failure named and the run red. The call was made on the owner's delegation, 18 Dec.
# release_call_findings holds it.
CONTINUE_INPUT = "continue-past-failed-apply"
TRUE_ONLY_INPUTS = (SKIP_FAILED_INPUT,)
INPUT_KEYS = frozenset(
    {
        "environment",
        PLAN_ENVIRONMENT_INPUT,
        "role-directories",
        "python-paths",
        "role-test-command",
        SKIP_INPUT,
        CHECK_NAME_INPUT,
        "shard-timeout-minutes",
        PUSH_PLAYBOOK_INPUT,
        SKIP_FAILED_INPUT,
        CONTINUE_INPUT,
    }
)
# The check run the merge queue publishes for the gate: the name of the gate job of ansible.yml
# (test_check_delivery.py reads it from there). The reusable workflow looks for it by this name.
GATE_CHECK_NAME = "Lint and test the Ansible roles"
# What a key that must not be there would do, for the finding's text.
WHY = {
    "dry-run": "a dry run replaces the host call, so a green run would reach no host",
    "dry-run-stub": "a stand-in for the host",
    "if": "a condition can skip the delivery without a red run",
    "needs": "a dependency can skip the delivery without a red run, and adds a wait for a runner",
    "continue-on-error": "a failed proof would read as a pass",
    "environment": "the environment is an input of the call, not a job key",
    "permissions": "the token is set once, for the whole workflow",
    "concurrency": "a workflow-level group would queue or cancel a newer run's plan",
}

# Who may approve the apply: the branchleft-admin team alone. No other user, team or app is an
# approver of this environment. The probe does not read a team's members, so membership of the
# team is not checked here.
OWNER_REVIEWERS = frozenset({("Team", "branchleft-admin")})
# The other way the apply waits: the custom deployment protection rule of the reviewer App
# (owner rulings of 14 and 17 Nov 2026). The environment's own answer does not list a custom
# rule among its protection_rules, so it is read from the /deployment_protection_rules call.
PROTECTION_RULE_APP = "branchleft-reviewer"
BRANCH = "main"


def as_mapping(value: object) -> dict[str, object] | None:
    """Return ``value`` with string keys when it is a mapping, else None."""
    if not isinstance(value, dict):
        return None
    return {str(key): item for key, item in value.items()}


def unexpected(mapping: dict[str, object], allowed: frozenset[str], where: str) -> list[str]:
    """Return one finding for each key of ``mapping`` that ``allowed`` does not name."""
    return [
        f"{where} has {key}, which is not allowed" + (f": {WHY[key]}" if key in WHY else "")
        for key in sorted(mapping)
        if key not in allowed
    ]


def trigger_findings(on: object) -> list[str]:
    """Check the workflow starts on a push to main and on nothing else."""
    events = as_mapping(on)
    if events is None:
        return [f"on must be a mapping with the push event alone, got {on!r}"]
    findings = [
        f"on has {event}: only a push to {BRANCH} may start a delivery, "
        "so a pull request, a schedule or a manual run must not"
        for event in sorted(events)
        if event != "push"
    ]
    if events.get("push") != {"branches": [BRANCH]}:
        findings.append(
            f"on.push must be exactly branches: [{BRANCH}] with no paths filter, tag or other "
            f"branch, a filter skips a delivery without a red run, got {events.get('push')!r}"
        )
    return findings


def input_findings(inputs: object, other_environments: frozenset[str]) -> list[str]:
    """Check the inputs of the call are the three set here, with the values set here."""
    given = as_mapping(inputs)
    if given is None:
        return [f"with must be a mapping of the call's inputs, got {inputs!r}"]
    findings = unexpected(given, INPUT_KEYS, "with")
    environment = given.get("environment")
    if environment != ENVIRONMENT:
        findings.append(f"with.environment must be {ENVIRONMENT}, got {environment!r}")
    # GitHub reads an environment name without regard to case, so Ansible-Hosts and
    # ansible-hosts are one environment and one approval.
    folded = {name.casefold() for name in other_environments}
    if isinstance(environment, str) and environment.casefold() in folded:
        findings.append(
            f"with.environment {environment} is also an environment of another workflow here, "
            "so one approval could release both an Ansible apply and a Pulumi apply"
        )
    plan_environment = given.get(PLAN_ENVIRONMENT_INPUT)
    if plan_environment != PLAN_ENVIRONMENT:
        findings.append(
            f"with.{PLAN_ENVIRONMENT_INPUT} must be {PLAN_ENVIRONMENT}, the main-only "
            f"environment with no reviewer that holds the plan's secrets, got {plan_environment!r}"
        )
    if isinstance(plan_environment, str) and isinstance(environment, str):
        if plan_environment.casefold() == environment.casefold():
            findings.append(
                f"with.{PLAN_ENVIRONMENT_INPUT} {plan_environment} is the environment of the "
                "apply, so its approval would hold the plan and the plan's secrets would sit "
                "behind it"
            )
    directories = given.get("role-directories")
    if not isinstance(directories, str) or directories.split() != ROLE_DIRECTORIES:
        findings.append(
            f"with.role-directories must name every role and pattern, {ROLE_DIRECTORIES!r}, one "
            "per line: it is what the delivery tests whenever the preparation names no fewer, "
            f"got {directories!r}"
        )
    if given.get("python-paths") != PYTHON_PATHS:
        findings.append(
            f"with.python-paths must be {PYTHON_PATHS!r}, got {given.get('python-paths')!r}"
        )
    if given.get("role-test-command") != ROLE_TEST_COMMAND:
        findings.append(
            f"with.role-test-command must be {ROLE_TEST_COMMAND!r}, the entry point the pull "
            "request gate runs, so a delivery tests a role as the gate does, got "
            f"{given.get('role-test-command')!r}"
        )
    # `is not True` also refuses 1 and "true": the reusable workflow skips the re-test only when its
    # preparation says no shard is called for and the merge queue passed this commit. An
    # expression here would let a job's answer stand in for that rule.
    if given.get(SKIP_INPUT) is not True:
        findings.append(
            f"with.{SKIP_INPUT} must be the boolean true, so the re-test is skipped only when "
            f"the preparation said no shard is called for and the merge queue passed this commit, "
            f"got {given.get(SKIP_INPUT)!r}"
        )
    if given.get(CHECK_NAME_INPUT) != GATE_CHECK_NAME:
        findings.append(
            f"with.{CHECK_NAME_INPUT} must be {GATE_CHECK_NAME!r}, the gate job of ansible.yml, "
            f"got {given.get(CHECK_NAME_INPUT)!r}"
        )
    if given.get(PUSH_PLAYBOOK_INPUT) != PUSH_PLAYBOOK:
        findings.append(
            f"with.{PUSH_PLAYBOOK_INPUT} must be {PUSH_PLAYBOOK!r}, the playbook the receiver of "
            f"a pushed host runs, got {given.get(PUSH_PLAYBOOK_INPUT)!r}"
        )
    # `is not True` also refuses 1 and "true": only the boolean true passes. Absent means false.
    for name in TRUE_ONLY_INPUTS:
        if name in given and given[name] is not True:
            findings.append(f"with.{name} may only be the boolean true, got {given[name]!r}")
    return findings


def secret_findings(secrets: object) -> list[str]:
    """Check the call passes each of its named secrets, by the expression of that name, and no more.

    See check_delivery.comments.md, block 5.
    """
    if secrets == "inherit":
        return [
            "secrets: inherit passes every secret of the repository to the call: name the "
            f"{len(SECRETS)} secrets the workflow declares"
        ]
    given = as_mapping(secrets)
    if given is None:
        return [f"secrets must be a mapping of the {len(SECRETS)} named secrets, got {secrets!r}"]
    findings = [
        f"secrets passes {key}, which the reusable workflow does not declare: the call would fail"
        for key in sorted(given)
        if key not in SECRETS
    ]
    findings.extend(
        f"secrets.{key} must be {expected}, got {given.get(key)!r}"
        for key, expected in SECRETS.items()
        if given.get(key) != expected
    )
    return findings


def job_findings(
    jobs: object,
    other_environments: frozenset[str],
    pins: Mapping[str, tuple[int, int, int] | None] | None = None,
) -> list[str]:
    """Check the one job is the call of the reusable workflow at an exact tag."""
    declared = as_mapping(jobs)
    if declared is None or sorted(declared) != [JOB]:
        return [
            f"jobs must hold exactly the one job {JOB}, the call of the reusable workflow: every "
            f"other job is one more wait for a runner before the checks, got {jobs!r}"
        ]
    job = as_mapping(declared[JOB])
    if job is None:
        return [f"job {JOB} must be a mapping, got {declared[JOB]!r}"]
    findings = unexpected(job, JOB_KEYS, f"job {JOB}")
    uses = job.get("uses")
    version = reusable_version(uses, pins)
    if version is None:
        findings.append(
            f"job {JOB} must call ansible-gated-apply.yml of branchLeft/github-workflows at an "
            f"exact tag vMAJOR.MINOR.PATCH, or at a full commit with its release in a "
            f"# vMAJOR.MINOR.PATCH comment on the same line (CI-5), got {uses!r}"
        )
    elif version < max(MIN_RELEASE, PLAN_ENVIRONMENT_RELEASE):
        floor = ".".join(str(part) for part in max(MIN_RELEASE, PLAN_ENVIRONMENT_RELEASE))
        findings.append(
            f"job {JOB} calls {uses!r}, older than v{floor}, the first release that declares the "
            f"{PLAN_ENVIRONMENT_INPUT} input and runs the plan in it: a call that passes an input "
            "the workflow does not declare, or omits one it requires, fails"
        )
    findings.extend(input_findings(job.get("with"), other_environments))
    findings.extend(secret_findings(job.get("secrets")))
    return findings


def caller_findings(
    workflow: object,
    other_environments: frozenset[str],
    pins: Mapping[str, tuple[int, int, int] | None] | None = None,
) -> list[str]:
    """Return every way ``workflow`` weakens the delivery; none means it is as designed."""
    top = as_mapping(workflow)
    if top is None:
        return [f"{CALLER} is not a YAML mapping"]
    findings = unexpected(top, WORKFLOW_KEYS, "the workflow")
    findings.extend(trigger_findings(top.get("on")))
    if top.get("permissions") != PERMISSIONS:
        findings.append(
            "permissions must be exactly contents: read and actions: read (the plan job "
            f"reads the run record), got {top.get('permissions')!r}"
        )
    findings.extend(job_findings(top.get("jobs"), other_environments, pins))
    return findings


def chosen_environments(expression: str) -> tuple[str, str] | None:
    """Return the two environments the one accepted expression names, else None.

    See check_delivery.comments.md, block 6.
    """
    found = CHOSEN_ENVIRONMENT.fullmatch(expression)
    if found is None:
        return None
    return found["first"], found["second"]


QUOTED = re.compile(r"'([^']*)'|\"([^\"]*)\"")


def guarded_names(document: object) -> set[str]:
    """Return each guarded environment name that any value of ``document`` names.

    A value counts when, trimmed and in any case, it is the name, or when the name is a quoted
    literal inside an expression (``${{ 'ansible-hosts' }}``). Keys are not values and are not read,
    so a run script that mentions a URL with the name in it is not a use of the environment.
    """
    folded = {name.casefold() for name in CLAIMED_ENVIRONMENTS}
    found: set[str] = set()
    for text in walk_strings(document):
        trimmed = text.strip()
        if trimmed.casefold() in folded:
            found.add(trimmed)
        if "${{" in text:
            for single, double in QUOTED.findall(text):
                literal = (single or double).strip()
                if literal.casefold() in folded:
                    found.add(literal)
    return found


def environments_used(
    workflows: Path, skip: str | Collection[str]
) -> tuple[frozenset[str], list[str]]:
    """Return the environments every other workflow's jobs run in, and what could not be read.

    The skipped workflows are the callers of the gated apply: they name ansible-hosts on purpose,
    and they are the only ones that may. Every other workflow is read in every value (see
    guarded_names), not only in its job environments and with.environment.

    See check_delivery.comments.md, block 7.
    """
    names: set[str] = set()
    findings: list[str] = []
    skipped = {skip} if isinstance(skip, str) else set(skip)
    for path in sorted(workflows.glob("*.y*ml")):
        if path.name in skipped:
            continue
        document, problem = load_yaml(path)
        if problem is not None:
            findings.append(problem)
            continue
        names.update(guarded_names(document))
        top = as_mapping(document)
        jobs = as_mapping(top.get("jobs")) if top is not None else None
        for job in (jobs or {}).values():
            declared = as_mapping(job)
            if declared is None:
                continue
            spelled = [declared.get("environment")]
            if isinstance(declared.get("uses"), str):
                spelled.append((as_mapping(declared.get("with")) or {}).get("environment"))
            for environment in spelled:
                named = as_mapping(environment)
                if named is not None:
                    environment = named.get("name")
                if isinstance(environment, str) and "${{" in environment:
                    chosen = chosen_environments(environment)
                    if chosen is None:
                        findings.append(
                            f"{path.name} names an environment by expression {environment!r}: "
                            "C4 cannot read which environment it releases, so it is a finding"
                        )
                    else:
                        names.update(chosen)
                elif isinstance(environment, str):
                    names.add(environment)
    return frozenset(names), findings


def check_caller(root: Path) -> list[str]:
    """Read the caller under ``root`` and return its findings."""
    workflows = root / ".github" / "workflows"
    others, findings = environments_used(workflows, CALLERS)
    if release_steps.DELIVERY_ENABLED and not (root / CALLER).exists():
        # The switch is on and the push delivery is gone: the one change this file is held to.
        return findings
    document, problem = load_yaml(root / CALLER)
    if problem is not None:
        return [*findings, problem]
    return [*findings, *caller_findings(document, others, read_pins(root / CALLER))]


# ---- the release workflow (.github/workflows/release.yml) -------------------------------------
# See check_delivery.comments.md, block 10.

RELEASE_MIN = (1, 7, 0)
APPROVAL_ENVIRONMENT = release_steps.APPROVAL_ENVIRONMENT
CUT_ENVIRONMENT = "release-cut"
# Each environment a job of the release workflow may run in, and the jobs that may.
RELEASE_ENVIRONMENTS = {
    "approve": APPROVAL_ENVIRONMENT,
    "cut": CUT_ENVIRONMENT,
    "cut-held": CUT_ENVIRONMENT,
}
# Environments no workflow but the callers of the gated apply may name.
CLAIMED_ENVIRONMENTS = frozenset({ENVIRONMENT, APPROVAL_ENVIRONMENT, CUT_ENVIRONMENT})
RELEASE_CALL_ENVIRONMENTS = frozenset({ENVIRONMENT, PLAN_ENVIRONMENT})
RELEASE_WORKFLOW_KEYS = frozenset({"name", "on", "permissions", "jobs"})
RELEASE_JOBS = (
    "decide",
    "deliver",
    "approve",
    "deliver-held",
    "cut",
    "cut-held",
    "follow-on",
    "follow-on-held",
)
RELEASE_NEEDS = {
    "decide": set(),
    "deliver": {"decide"},
    "approve": {"decide", "deliver"},
    "deliver-held": {"decide", "deliver", "approve"},
    # The routine cut never waits for the owner; the held cut needs the approval of this run.
    "cut": {"decide", "deliver"},
    "cut-held": {"decide", "approve", "deliver-held"},
    # A follow-on waits for the deliveries and the cuts, never for the owner.
    "follow-on": {"decide", "deliver", "cut"},
    "follow-on-held": {"decide", "approve", "deliver-held", "cut-held"},
}
CALL_JOBS = ("deliver", "deliver-held")
CUT_JOBS = ("cut", "cut-held")
# What decide hands on, each output exactly its own value of the step that sets it. A list that is
# dropped or wired to another one is an empty or the wrong only-hosts downstream.
DECIDE_OUTPUTS = {
    name: "${{ steps.decide.outputs." + name + " }}"
    for name in (
        "switch",
        "changes",
        "window",
        "approvable",
        "expedite",
        "routine_only",
        "held_only",
        "held_hosts",
        "held_tags",
    )
}
CALL_JOB_KEYS = frozenset({"name", "needs", "if", "permissions", "uses", "with", "secrets"})
RUNNER_JOB_KEYS = frozenset(
    {
        "name",
        "needs",
        "if",
        "runs-on",
        "timeout-minutes",
        "environment",
        "concurrency",
        "permissions",
        "outputs",
        "steps",
    }
)
STEP_KEYS = frozenset({"name", "id", "uses", "with", "env", "run"})
RELEASE_PERMISSIONS = {
    "decide": {"contents": "read", "actions": "read", "pull-requests": "read"},
    "deliver": {"contents": "read", "actions": "read"},
    "deliver-held": {"contents": "read", "actions": "read"},
    "approve": {"contents": "read", "actions": "read"},
    "cut": {"contents": "read"},
    "cut-held": {"contents": "read"},
    # The only two jobs that may start a run: each holds actions: write and nothing else.
    "follow-on": {"contents": "read", "actions": "write"},
    "follow-on-held": {"contents": "read", "actions": "write"},
}
SWITCH_ON = "needs.decide.outputs.switch == 'on'"
# A run whose every host is already at its target starts no job that reaches a host: the only job
# after decide is then the follow-on.
CHANGED_YES = "needs.decide.outputs.changes == 'yes'"
FIRST_ATTEMPT = "github.run_attempt == 1"
# What each job's `if` must say, as plain fragments of the condition with its spaces folded.
RELEASE_CONDITIONS = {
    "deliver": [
        SWITCH_ON,
        CHANGED_YES,
        FIRST_ATTEMPT,
        "needs.decide.outputs.routine_only != ''",
    ],
    "approve": [
        SWITCH_ON,
        CHANGED_YES,
        FIRST_ATTEMPT,
        "needs.decide.outputs.approvable == 'yes'",
        "needs.decide.outputs.held_hosts != 'none'",
        "needs.deliver.result == 'success'",
        "needs.deliver.outputs.unnamed_changing_hosts != ''",
    ],
    "deliver-held": [
        SWITCH_ON,
        CHANGED_YES,
        FIRST_ATTEMPT,
        "needs.approve.result == 'success'",
        "needs.decide.outputs.held_only != ''",
    ],
    "cut": [SWITCH_ON, CHANGED_YES, "!cancelled()", "needs.decide.result == 'success'"],
    "cut-held": [
        SWITCH_ON,
        CHANGED_YES,
        "!cancelled()",
        "needs.decide.result == 'success'",
        "needs.approve.result == 'success'",
    ],
}
# And each `if` exactly, the spaces folded: a fragment that is present can still be negated, ORed
# away or wrapped, so the whole condition is held equal too. The call jobs never see an empty list;
# a held host is tagged only when approve passed in this run; a later attempt starts only the two
# cut jobs, which then refuse it in words.
RELEASE_IF = {
    "deliver": (
        f"{SWITCH_ON} && {FIRST_ATTEMPT} && {CHANGED_YES}"
        " && needs.decide.outputs.routine_only != ''"
    ),
    "approve": (
        f"{SWITCH_ON} && {FIRST_ATTEMPT} && {CHANGED_YES}"
        " && needs.decide.outputs.approvable == 'yes'"
        " && needs.decide.outputs.held_hosts != 'none'"
        " && needs.deliver.result == 'success'"
        " && needs.deliver.outputs.unnamed_changing_hosts != ''"
    ),
    "deliver-held": (
        f"{SWITCH_ON} && {FIRST_ATTEMPT} && {CHANGED_YES} && needs.approve.result == 'success'"
        " && needs.decide.outputs.held_only != ''"
    ),
    "cut": (
        f"!cancelled() && {SWITCH_ON} && {CHANGED_YES} && needs.decide.result == 'success'"
        " && (github.run_attempt != 1 || needs.deliver.outputs.settled_hosts != '')"
    ),
    "cut-held": (
        f"!cancelled() && {SWITCH_ON} && {CHANGED_YES} && needs.decide.result == 'success'"
        " && needs.approve.result == 'success'"
        " && (github.run_attempt != 1 || needs.deliver-held.outputs.settled_hosts != '')"
    ),
    "follow-on": f"always() && {SWITCH_ON}",
    # Not when approve was skipped or cancelled: a cancelled approve was replaced by a newer
    # release, whose own follow-on jobs carry any merge; a second start here would only cancel
    # that release's approval.
    "follow-on-held": (
        f"always() && {SWITCH_ON} && (needs.approve.result == 'success'"
        " || needs.approve.result == 'failure')"
    ),
}
# A status function or an OR in these conditions could let the job run when an earlier one did not
# pass or was skipped. `cut` is the one job that runs after a red call, and says so.
NO_STATUS_FUNCTION = ("deliver", "approve", "deliver-held")
STATUS_FUNCTIONS = ("always()", "failure()", "cancelled()", "success()")
# The values the two calls must pass: every input but only-hosts is the delivery call's own.
RELEASE_ONLY_HOSTS = {
    "deliver": "${{ needs.decide.outputs.routine_only }}",
    "deliver-held": "${{ needs.decide.outputs.held_only }}",
}
RELEASE_INPUT_KEYS = frozenset(
    {
        "environment",
        PLAN_ENVIRONMENT_INPUT,
        "push-playbook",
        "push-delivery-name",
        "role-directories",
        "python-paths",
        "role-test-command",
        "run-shards-on-delivery",
        SKIP_FAILED_INPUT,
        CONTINUE_INPUT,
        "only-hosts",
    }
)
# The commands a step may run, each exactly. Nothing else runs in this workflow.
FETCH_RUN = "git fetch --force --tags origin '+refs/heads/main:refs/remotes/origin/main'"
STEP_RUNS = {
    "decide": "python3 ansible/checks/release_steps.py decide",
    "approve": "python3 ansible/checks/release_steps.py recheck",
    "cut": "python3 ansible/checks/release_steps.py cut",
    "cut-held": "python3 ansible/checks/release_steps.py cut-held",
    "follow-on": "python3 ansible/checks/release_steps.py follow-on",
    "follow-on-held": "python3 ansible/checks/release_steps.py follow-on",
}
ATTEMPT_RUN = "python3 ansible/checks/release_steps.py attempt"
KEY_RUN = "python3 ansible/checks/release_steps.py check-key"
KEY_SET_EXPRESSION = "${{ secrets.RELEASE_APP_PRIVATE_KEY != '' }}"
ALLOWED_RUNS = frozenset({FETCH_RUN, ATTEMPT_RUN, KEY_RUN, *STEP_RUNS.values()})
TARGET_EXPRESSION = "${{ github.sha }}"
TOKEN_EXPRESSION = "${{ github.token }}"  # noqa: S105 - the expression, not a token
ATTEMPT_EXPRESSION = "${{ github.run_attempt }}"
HELD_HOSTS_EXPRESSION = "${{ needs.decide.outputs.held_hosts }}"
APPROVED_HOSTS_EXPRESSION = "${{ needs.decide.outputs.held_only }}"
# What each command is given, exactly: no more, no fewer, and each value the one named here, so a
# list wired to another list or a value dropped is red and not an unnoticed change of what a step
# reads. The two keys of a job are looked up by the job's name and the command it runs.
CUT_ENV = {
    "GH_TOKEN": TOKEN_EXPRESSION,
    "TAG_TOKEN": "${{ steps.app-token.outputs.token }}",
    "TARGET": TARGET_EXPRESSION,
    "REPOSITORY": "${{ github.repository }}",
    "SETTLED_ROUTINE": "${{ needs.deliver.outputs.settled_hosts }}",
    "HELD_HOSTS": HELD_HOSTS_EXPRESSION,
}
STEP_ENVS: dict[tuple[str, str], dict[str, str]] = {
    ("decide", STEP_RUNS["decide"]): {
        "GH_TOKEN": TOKEN_EXPRESSION,
        "EVENT_NAME": "${{ github.event_name }}",
        "REF": "${{ github.ref }}",
        "TARGET": TARGET_EXPRESSION,
        "REPOSITORY": "${{ github.repository }}",
        "EXPEDITE": "${{ inputs.expedite }}",
        "ACTOR": "${{ github.actor }}",
        "TRIGGERING_ACTOR": "${{ github.triggering_actor }}",
        "RUN_ATTEMPT": ATTEMPT_EXPRESSION,
    },
    ("approve", STEP_RUNS["approve"]): {
        "GH_TOKEN": TOKEN_EXPRESSION,
        "TARGET": TARGET_EXPRESSION,
        "REPOSITORY": "${{ github.repository }}",
        "HELD_HOSTS": HELD_HOSTS_EXPRESSION,
        "HELD_TAGS": "${{ needs.decide.outputs.held_tags }}",
        "NIGHT_EXPEDITE": "${{ needs.decide.outputs.expedite }}",
    },
    ("cut", STEP_RUNS["cut"]): CUT_ENV,
    # The held cut reads the second call's list alone, never the first call's.
    # The held cut is given only the hosts this run's click approved, so a clean held host outside
    # that list (its plan settled in deliver-held) is never tagged.
    ("cut-held", STEP_RUNS["cut-held"]): {
        **{key: value for key, value in CUT_ENV.items() if key != "SETTLED_ROUTINE"},
        "SETTLED_HELD": "${{ needs.deliver-held.outputs.settled_hosts }}",
        "HELD_HOSTS": APPROVED_HOSTS_EXPRESSION,
    },
    # A follow-on reads main's tip and starts a run: it needs only the commit it started on and the
    # repository, never a secret.
    **{
        (name, STEP_RUNS["follow-on"]): {
            "GH_TOKEN": TOKEN_EXPRESSION,
            "TARGET": TARGET_EXPRESSION,
            "REPOSITORY": "${{ github.repository }}",
        }
        for name in ("follow-on", "follow-on-held")
    },
    **{(name, ATTEMPT_RUN): {"RUN_ATTEMPT": ATTEMPT_EXPRESSION} for name in CUT_JOBS},
    **{(name, KEY_RUN): {"KEY_SET": KEY_SET_EXPRESSION} for name in CUT_JOBS},
}
# The inputs of each checkout: the cut jobs and decide read every tag; approve reads nothing.
FULL_CHECKOUT = {"persist-credentials": False, "fetch-depth": 0, "fetch-tags": True}
CHECKOUT_WITH = {
    "decide": FULL_CHECKOUT,
    "approve": {"persist-credentials": False},
    "cut": FULL_CHECKOUT,
    "cut-held": FULL_CHECKOUT,
    "follow-on": {"persist-credentials": False},
    "follow-on-held": {"persist-credentials": False},
}
# The one concurrency block each job of release.yml may hold, and no other job may hold one. decide
# queues one run at a time and never cancels a running one (GitHub drops an older waiting one).
# approve lets a newer release that needs the owner replace one still waiting for the owner: it
# reaches no host. The cut jobs never cancel, and each has its own queue, so a waiting job is never
# dropped for the other cut.
CONCURRENCY: dict[str, dict[str, object]] = {
    "decide": {"group": "release-decide", "cancel-in-progress": False},
    "approve": {"group": "release-approve", "cancel-in-progress": True},
    "cut": {"group": "release-cut", "cancel-in-progress": False},
    "cut-held": {"group": "release-cut-held", "cancel-in-progress": False},
}
# The jobs that change a host or write a tag: a newer run must never cancel one that has begun, and
# the workflow itself may not hold a cancelling block either.
NEVER_CANCELLED = ("deliver", "deliver-held", "cut", "cut-held")
# The actions the release workflow may use, each pinned to a full commit.
ACTION_PIN = re.compile(r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@[0-9a-f]{40}", re.ASCII)
RELEASE_ACTIONS = frozenset({"actions/checkout", "actions/create-github-app-token"})
# The App's id is a plain constant (release_steps.TAG_APP_ID), never a secret; the one secret the
# cut job names is the key.
CUT_APP_ID = release_steps.TAG_APP_ID
CUT_KEY = "${{ secrets.RELEASE_APP_PRIVATE_KEY }}"
# The token is for this repository alone, under this owner.
CUT_TOKEN_SCOPE = {
    "owner": "${{ github.repository_owner }}",
    "repositories": "${{ github.event.repository.name }}",
}
CUT_TOKEN_KEYS = frozenset(
    {"app-id", "private-key", "owner", "repositories", "permission-contents"}
)
EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
# A secret's name is not case sensitive in an expression: SECRETS.X and secrets.x are the same.
SECRET_WORD = re.compile(r"\bsecrets\b(?:\.[A-Za-z0-9_-]+)?", re.IGNORECASE)


def walk_strings(node: object) -> Iterator[str]:
    """Yield every string value below ``node`` (keys are not values and are not read)."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for item in node.values():
            yield from walk_strings(item)
    elif isinstance(node, list):
        for item in node:
            yield from walk_strings(item)


def steps_of(job: dict[str, object]) -> list[dict[str, object]]:
    """Return the steps of ``job`` that are mappings."""
    listed = job.get("steps")
    found = [as_mapping(step) for step in (listed if isinstance(listed, list) else [])]
    return [step for step in found if step is not None]


def release_trigger_findings(on: object) -> list[str]:
    """Check the workflow starts on a push to main, the backstop schedules, and a manual run.

    Nothing else may start it: a pull request or any other event is a finding, and so is any cron
    but the release_steps.SCHEDULE_CRONS, which are the backstop a night merge waits for.
    """
    events = as_mapping(on)
    if events is None or sorted(events) != ["push", "schedule", "workflow_dispatch"]:
        return [
            "on must be the push, the schedule and workflow_dispatch alone: a pull request or any "
            f"other event must not start a release, got {on!r}"
        ]
    findings: list[str] = []
    push = events.get("push")
    if push != {"branches": ["main"]}:
        findings.append(
            "on.push must name the branch main alone and no path filter (a path filter would skip "
            f"a merge the release must carry), got {push!r}"
        )
    schedule = [{"cron": cron} for cron in release_steps.SCHEDULE_CRONS]
    if events.get("schedule") != schedule:
        findings.append(
            "on.schedule must be exactly the backstop crons "
            f"{list(release_steps.SCHEDULE_CRONS)!r},"
            f" got {events.get('schedule')!r}"
        )
    dispatch = as_mapping(events.get("workflow_dispatch"))
    inputs = as_mapping(dispatch.get("inputs")) if dispatch is not None else None
    expedite = as_mapping(inputs.get("expedite")) if inputs is not None else None
    if dispatch is None or inputs is None or sorted(inputs) != ["expedite"] or expedite is None:
        findings.append("on.workflow_dispatch must take the one input expedite and no other")
    elif expedite.get("required") is not True or expedite.get("type") != "string":
        findings.append(
            "the expedite input must be a required string: it is the written justification"
        )
    return findings


def release_secret_findings(name: str, job: dict[str, object]) -> list[str]:
    """Check which secrets a job names: the calls their twelve, cut its key, the rest none."""
    permitted = {f"secrets.{release_steps.KEY_SECRET}".casefold()}
    findings: list[str] = []
    searched = {key: value for key, value in job.items() if key != "secrets"}
    why = (
        "only the App key of release-cut may be named, by the cut jobs"
        if name in CUT_JOBS
        else "this job holds no secret, use github.token for a read"
    )
    for text in walk_strings(searched):
        for expression in EXPRESSION.finditer(text):
            for found in SECRET_WORD.finditer(expression.group(1)):
                if name in CUT_JOBS and found.group(0).casefold() in permitted:
                    continue
                findings.append(f"job {name} names {found.group(0)!r}: {why}")
    return findings


def step_pin_findings(name: str, step: dict[str, object]) -> list[str]:
    """Check one step is given exactly the env and inputs the design names for it."""
    findings: list[str] = []
    run = step.get("run")
    if isinstance(run, str):
        env = as_mapping(step.get("env"))
        wanted = STEP_ENVS.get((name, run))
        if wanted is not None and env != wanted:
            findings.append(
                f"the step running {run!r} of job {name} must have exactly the env {wanted!r}, "
                f"got {env!r}"
            )
        if run == FETCH_RUN and "env" in step:
            findings.append(f"the fetch step of job {name} takes no env")
    uses = step.get("uses")
    if isinstance(uses, str) and uses.startswith("actions/checkout@"):
        options = as_mapping(step.get("with"))
        if name in CHECKOUT_WITH and options != CHECKOUT_WITH[name]:
            findings.append(
                f"the checkout of job {name} must take exactly {CHECKOUT_WITH[name]!r}, "
                f"got {options!r}"
            )
    return findings


def release_step_findings(name: str, job: dict[str, object]) -> list[str]:
    """Check the steps of one runner job: allowed keys, pinned actions, fixed commands, TARGET."""
    findings: list[str] = []
    steps = steps_of(job)
    if not steps:
        return [f"job {name} has no steps"]
    for step in steps:
        findings.extend(unexpected(step, STEP_KEYS, f"a step of job {name}"))
        run = step.get("run")
        if isinstance(run, str):
            if "${{" in run:
                findings.append(f"a step of job {name} expands an expression inside a script")
            if run not in ALLOWED_RUNS:
                findings.append(
                    f"a step of job {name} runs {run!r}, which is not one of the commands "
                    "release.yml may run"
                )
        uses = step.get("uses")
        if isinstance(uses, str):
            pinned = ACTION_PIN.fullmatch(uses)
            if pinned is None or pinned.group(1) not in RELEASE_ACTIONS:
                findings.append(
                    f"a step of job {name} uses {uses!r}: only {sorted(RELEASE_ACTIONS)} "
                    "at a full commit"
                )
            options = as_mapping(step.get("with")) or {}
            if (
                uses.startswith("actions/checkout@")
                and options.get("persist-credentials") is not False
            ):
                findings.append(f"the checkout of job {name} must set persist-credentials: false")
        findings.extend(step_pin_findings(name, step))
        env = as_mapping(step.get("env"))
        if env is not None and "TARGET" in env and env["TARGET"] != TARGET_EXPRESSION:
            findings.append(
                f"a step of job {name} sets TARGET to {env['TARGET']!r}: the target of a "
                f"release is {TARGET_EXPRESSION}, the commit the run started on, never a "
                "branch or a fresh read of main"
            )
    if name in STEP_RUNS:
        wanted = STEP_RUNS[name]
        running = next((item for item in steps if item.get("run") == wanted), None)
        env = as_mapping(running.get("env")) if running is not None else None
        if running is None:
            findings.append(f"job {name} must run {wanted!r}")
        elif env is None or env.get("TARGET") != TARGET_EXPRESSION:
            findings.append(
                f"the {name} step must pass TARGET: {TARGET_EXPRESSION} to the gate: the "
                "gate cannot "
                "tell whether the target is the commit the apply uses"
            )
    if name in ("decide", *CUT_JOBS) and not any(step.get("run") == FETCH_RUN for step in steps):
        findings.append(f"job {name} must fetch main and every host tag first: {FETCH_RUN!r}")
    return findings


def release_environment_findings(name: str, job: dict[str, object]) -> list[str]:
    """Check the environment a job runs in: the one named for it, or none."""
    wanted = RELEASE_ENVIRONMENTS.get(name)
    environment = job.get("environment")
    if wanted is None:
        if "environment" in job:
            return [f"job {name} names the environment {environment!r}: it runs in none"]
        return []
    if environment != wanted:
        return [f"job {name} must run in the environment {wanted}, got {environment!r}"]
    return []


def call_pin_findings(jobs: dict[str, object]) -> list[str]:
    """The two calls of the gated apply must carry one pin: one release and one commit for both."""
    pinned = {
        str(job.get("uses"))
        for name in CALL_JOBS
        if (job := as_mapping(jobs.get(name))) is not None
    }
    if len(pinned) > 1:
        return [
            f"the two calls of the gated apply ({', '.join(CALL_JOBS)}) must be pinned to the same "
            f"value, got {sorted(pinned)!r}: a host of one run must not be on another release"
        ]
    return []


def release_call_findings(
    name: str,
    job: dict[str, object],
    pins: Mapping[str, tuple[int, int, int] | None] | None = None,
) -> list[str]:
    """Check one call of the gated apply: the pin, the inputs, the secrets and only-hosts."""
    findings = unexpected(job, CALL_JOB_KEYS, f"job {name}")
    uses = job.get("uses")
    version = reusable_version(uses, pins)
    if version is None or version < RELEASE_MIN:
        findings.append(
            f"job {name} must call ansible-gated-apply.yml at an exact tag of v1.7.0 or later "
            f"(the first with only-hosts and settled_hosts), or at a full commit with its release "
            f"in a # comment on the same line, got {uses!r}"
        )
    given = as_mapping(job.get("with"))
    if given is None:
        return [*findings, f"job {name} passes no inputs"]
    findings.extend(unexpected(given, RELEASE_INPUT_KEYS, f"with of job {name}"))
    only = given.get("only-hosts")
    if only != RELEASE_ONLY_HOSTS[name]:
        findings.append(
            f"job {name} must pass only-hosts: {RELEASE_ONLY_HOSTS[name]}, got {only!r}: an empty "
            "value means every host"
        )
    fixed = {
        "environment": ENVIRONMENT,
        PLAN_ENVIRONMENT_INPUT: PLAN_ENVIRONMENT,
        "push-playbook": PUSH_PLAYBOOK,
        "push-delivery-name": PUSH_DELIVERY_NAME,
        "python-paths": PYTHON_PATHS,
        "role-test-command": ROLE_TEST_COMMAND,
    }
    findings.extend(
        f"with.{key} of job {name} must be {value!r}, got {given.get(key)!r}"
        for key, value in fixed.items()
        if given.get(key) != value
    )
    directories = given.get("role-directories")
    if not isinstance(directories, str) or directories.split() != ROLE_DIRECTORIES:
        findings.append(f"with.role-directories of job {name} must be {ROLE_DIRECTORIES!r}")
    # false, because the container shards ran on the pull request and the push delivery tests the
    # merged tree; a release that ran every shard four times a day would hold the whole runner pool.
    if given.get("run-shards-on-delivery") is not False:
        findings.append(f"with.run-shards-on-delivery of job {name} must be the boolean false")
    # A host whose plan or apply fails is left out (skip-failed-hosts), and the other hosts carry
    # on (continue-past-failed-apply): one bad host does not hold every other host back. Both are
    # the boolean true, and the page on any failure is the mitigation that stays.
    if given.get(SKIP_FAILED_INPUT) is not True:
        findings.append(f"with.{SKIP_FAILED_INPUT} of job {name} must be the boolean true")
    if given.get(CONTINUE_INPUT) is not True:
        findings.append(
            f"with.{CONTINUE_INPUT} of job {name} must be the boolean true: a failed host must not "
            "hold the other hosts back"
        )
    findings.extend(secret_findings(job.get("secrets")))
    return findings


def release_job_findings(
    name: str,
    job: dict[str, object],
    pins: Mapping[str, tuple[int, int, int] | None] | None = None,
) -> list[str]:
    """Check one job of the release workflow against its own rules."""
    findings: list[str] = []
    if name in CALL_JOBS:
        findings.extend(release_call_findings(name, job, pins))
    else:
        allowed = RUNNER_JOB_KEYS if name == "decide" else RUNNER_JOB_KEYS - {"outputs"}
        findings.extend(unexpected(job, allowed, f"job {name}"))
        if name == "decide" and job.get("outputs") != DECIDE_OUTPUTS:
            findings.append(
                f"job decide must hand on exactly these outputs, each its own: {DECIDE_OUTPUTS!r}, "
                f"got {job.get('outputs')!r}"
            )
        findings.extend(release_step_findings(name, job))
        if not isinstance(job.get("timeout-minutes"), int):
            findings.append(f"job {name} must set timeout-minutes")
    if job.get("name") != release_steps.JOB_NAMES[name]:
        findings.append(
            f"job {name} must be named {release_steps.JOB_NAMES[name]!r}, got {job.get('name')!r}: "
            "decide reads an older run's jobs by these names"
        )
    findings.extend(release_environment_findings(name, job))
    findings.extend(release_secret_findings(name, job))
    if job.get("permissions") != RELEASE_PERMISSIONS[name]:
        findings.append(
            f"job {name} must have exactly the permissions {RELEASE_PERMISSIONS[name]!r}, "
            f"got {job.get('permissions')!r}"
        )
    needs = job.get("needs")
    given = set(needs) if isinstance(needs, list) else {needs} if isinstance(needs, str) else set()
    if given != RELEASE_NEEDS[name] or (isinstance(needs, list) and len(needs) != len(given)):
        findings.append(
            f"job {name} must need exactly {sorted(RELEASE_NEEDS[name])}, got {needs!r}"
        )
    condition = job.get("if")
    folded = " ".join(condition.split()) if isinstance(condition, str) else ""
    findings.extend(
        f"the condition of job {name} must say {fragment!r}, got {folded!r}"
        for fragment in RELEASE_CONDITIONS.get(name, [])
        if fragment not in folded
    )
    if name in RELEASE_IF and folded != RELEASE_IF[name]:
        findings.append(
            f"the condition of job {name} must be exactly {RELEASE_IF[name]!r}, got {folded!r}"
        )
    if name in NO_STATUS_FUNCTION:
        findings.extend(
            f"the condition of job {name} has {word}: it could run when an earlier job did not pass"
            for word in STATUS_FUNCTIONS
            if word in folded
        )
        if "||" in folded:
            findings.append(f"the condition of job {name} has ||, which could let it run unasked")
    if name not in CONCURRENCY and "concurrency" in job:
        findings.append(
            f"job {name} has a concurrency group: only {', '.join(CONCURRENCY)} may have one"
        )
    if name in CONCURRENCY and job.get("concurrency") != CONCURRENCY[name]:
        wanted = CONCURRENCY[name]
        findings.append(
            f"job {name} must hold the group {wanted['group']} with cancel-in-progress: "
            f"{str(wanted['cancel-in-progress']).lower()}, got {job.get('concurrency')!r}"
        )
    return findings


def may_cancel(concurrency: object) -> bool:
    """Return True when a concurrency block lets a newer run cancel what it sets.

    An absent block, or one with no cancel-in-progress, cancels nothing; any value but false does.
    """
    mapping = as_mapping(concurrency)
    return mapping is not None and mapping.get("cancel-in-progress", False) is not False


def cancel_findings(top: dict[str, object], jobs: dict[str, object]) -> list[str]:
    """Return a finding for the workflow, or a host-changing job, that a newer run may cancel."""
    findings: list[str] = []
    workflow_concurrency = as_mapping(top.get("concurrency")) or {}
    if may_cancel(workflow_concurrency):
        value = workflow_concurrency.get("cancel-in-progress")
        findings.append(
            f"the workflow has cancel-in-progress: {'true' if value is True else repr(value)}: a "
            "newer run must never cancel a run that has begun changing a host"
        )
    for name in NEVER_CANCELLED:
        job_mapping = as_mapping(jobs.get(name))
        if job_mapping is not None and may_cancel(job_mapping.get("concurrency")):
            concurrency = as_mapping(job_mapping["concurrency"]) or {}
            value = concurrency.get("cancel-in-progress")
            findings.append(
                f"job {name} has cancel-in-progress: {'true' if value is True else repr(value)}: "
                "a newer run must never cancel a job that changes a host or writes a tag"
            )
    return findings


def key_check_findings(name: str, job: dict[str, object]) -> list[str]:
    """Check a cut job refuses a later attempt and an unset key before it mints a token or cuts."""
    steps = steps_of(job)
    attempt = next((i for i, s in enumerate(steps) if s.get("run") == ATTEMPT_RUN), None)
    position = {
        "key": next((i for i, s in enumerate(steps) if s.get("run") == KEY_RUN), None),
        "mint": next(
            (
                i
                for i, s in enumerate(steps)
                if str(s.get("uses", "")).startswith("actions/create-github-app-token@")
            ),
            None,
        ),
        "cut": next((i for i, s in enumerate(steps) if s.get("run") == STEP_RUNS[name]), None),
    }
    key, mint, cut = position["key"], position["mint"], position["cut"]
    if (
        attempt is None
        or key is None
        or mint is None
        or cut is None
        or not attempt < key < mint < cut
    ):
        return [
            f"job {name} must run {ATTEMPT_RUN!r}, then {KEY_RUN!r}, before it mints its token and "
            "before it cuts: a later attempt and an unset key must each be refused in plain words "
            "before any tag is touched"
        ]
    env = as_mapping(steps[key].get("env")) or {}
    if env.get("KEY_SET") != KEY_SET_EXPRESSION:
        return [f"the key check of job {name} must pass KEY_SET: {KEY_SET_EXPRESSION}"]
    return []


def cut_token_findings(name: str, job: dict[str, object]) -> list[str]:
    """Check a cut job mints its token from the key and the constant id, contents write only."""
    minting = [
        step
        for step in steps_of(job)
        if isinstance(step.get("uses"), str)
        and str(step["uses"]).startswith("actions/create-github-app-token@")
    ]
    if len(minting) != 1:
        return [f"job {name} must mint its token with the one actions/create-github-app-token step"]
    given = as_mapping(minting[0].get("with")) or {}
    where = f"the token step of job {name}"
    findings = unexpected(given, CUT_TOKEN_KEYS, where)
    if given.get("app-id") != CUT_APP_ID:
        findings.append(
            f"{where} must pass app-id: {CUT_APP_ID!r}, the plain constant "
            f"of release_steps.py, never a secret, got {given.get('app-id')!r}"
        )
    if given.get("private-key") != CUT_KEY:
        findings.append(f"{where} must pass private-key: {CUT_KEY}")
    for key, value in CUT_TOKEN_SCOPE.items():
        if given.get(key) != value:
            findings.append(f"{where} must pass {key}: {value}, got {given.get(key)!r}")
    findings.extend(key_check_findings(name, job))
    if given.get("permission-contents") != "write":
        findings.append(f"{where} must ask for permission-contents: write alone")
    return findings


def release_findings(
    workflow: object,
    others: frozenset[str],
    pins: Mapping[str, tuple[int, int, int] | None] | None = None,
) -> list[str]:
    """Return every way ``workflow`` is not the release workflow as designed; none means it is."""
    top = as_mapping(workflow)
    if top is None:
        return [f"{RELEASE} is not a YAML mapping"]
    findings = unexpected(top, RELEASE_WORKFLOW_KEYS, "the workflow")
    findings.extend(release_trigger_findings(top.get("on")))
    if top.get("permissions") != {"contents": "read"}:
        findings.append(
            f"permissions must be exactly contents: read, got {top.get('permissions')!r}"
        )
    jobs = as_mapping(top.get("jobs"))
    if jobs is None or sorted(jobs) != sorted(RELEASE_JOBS):
        return [*findings, f"jobs must be exactly {list(RELEASE_JOBS)}, got {sorted(jobs or {})!r}"]
    shared = {name.casefold() for name in others} & {
        name.casefold() for name in CLAIMED_ENVIRONMENTS
    }
    findings.extend(
        f"another workflow also runs in the environment {name}: only the callers of the gated "
        "apply may, so one approval could release both"
        for name in sorted(shared)
    )
    findings.extend(call_pin_findings(jobs))
    for name in RELEASE_JOBS:
        job = as_mapping(jobs[name])
        if job is None:
            findings.append(f"job {name} must be a mapping")
            continue
        findings.extend(release_job_findings(name, job, pins))
    for name in CUT_JOBS:
        cutting = as_mapping(jobs[name])
        if cutting is not None:
            findings.extend(cut_token_findings(name, cutting))
    findings.extend(cancel_findings(top, jobs))
    findings.extend(named_environment_findings(jobs))
    return findings


def named_environment_findings(jobs: dict[str, object]) -> list[str]:
    """Name every environment the workflow names that is not one of the four it may."""
    allowed = {
        name.casefold() for name in (*RELEASE_CALL_ENVIRONMENTS, *RELEASE_ENVIRONMENTS.values())
    }
    findings: list[str] = []
    for name, item in jobs.items():
        job = as_mapping(item)
        if job is None:
            continue
        spelled = [job.get("environment")]
        spelled.extend(
            (as_mapping(job.get("with")) or {}).get(key)
            for key in ("environment", PLAN_ENVIRONMENT_INPUT)
        )
        for environment in spelled:
            named = as_mapping(environment)
            label = named.get("name") if named is not None else environment
            if isinstance(label, str) and label.casefold() not in allowed:
                findings.append(
                    f"job {name} names the environment {label!r}, which this workflow may not use"
                )
    return findings


def switch_findings(*, enabled: bool, caller: object, where: str = CALLER) -> list[str]:
    """Refuse a push trigger on any other workflow that delivers, while the switch is on.

    A release and a push delivery that can both tag would let the push apply a commit a release had
    already tagged (push W waits; a release of X reverts W, plans clean and tags X without applying;
    then W applies and the host runs W under X's tag). So only the release workflow may deliver on a
    push: its own push trigger is the one allowed. A workflow that is absent (None) has no trigger.
    """
    top = as_mapping(caller) or {}
    events = as_mapping(top.get("on"))
    if enabled and events is not None and "push" in events:
        return [
            f"the delivery switch is on while {where} still has a push trigger and delivers: only "
            f"{RELEASE} may deliver on a push, because a push delivery and a release that can both "
            "tag can leave a host running one commit under another's tag"
        ]
    return []


def other_delivering_callers(root: Path) -> list[tuple[str, object]]:
    """Return each workflow under ``root`` other than the release, that calls the gated apply.

    The text is read first, so a workflow that does not call the gated apply is never parsed here.
    """
    listed: list[tuple[str, object]] = []
    for path in sorted((root / ".github" / "workflows").glob("*.yml")):
        if path.name == Path(RELEASE).name:
            continue
        if "ansible-gated-apply.yml@" not in path.read_text(encoding="utf-8"):
            continue
        document, _ = load_yaml(path)
        listed.append((f".github/workflows/{path.name}", document))
    return listed


def check_release(root: Path) -> list[str]:
    """Read the release workflow under ``root`` and return its findings."""
    workflows = root / ".github" / "workflows"
    others, findings = environments_used(workflows, CALLERS)
    document, problem = load_yaml(root / RELEASE)
    if problem is not None:
        return [*findings, problem]
    switch: list[str] = []
    for where, other in other_delivering_callers(root):
        switch.extend(
            switch_findings(enabled=release_steps.DELIVERY_ENABLED, caller=other, where=where)
        )
    return [*findings, *release_findings(document, others, read_pins(root / RELEASE)), *switch]


def app_rule_present(protection_rules: object | None) -> bool:
    """Return True when the answer lists an enabled protection rule of the reviewer App.

    See check_delivery.comments.md, block 8.
    """
    listed = as_mapping(protection_rules)
    entries = listed.get("custom_deployment_protection_rules") if listed is not None else None
    for item in entries if isinstance(entries, list) else []:
        rule = as_mapping(item)
        app = as_mapping(rule.get("app")) if rule is not None else None
        if (
            rule is not None
            and app is not None
            and rule.get("enabled") is True
            and app.get("slug") == PROTECTION_RULE_APP
        ):
            return True
    return False


def no_wait_findings(name: str, rules: object, protection_rules: object | None) -> list[str]:
    """Return the findings of an environment that must not make a routine release wait.

    With delivery switched on, the wait for the owner is in release-approval alone, so the
    environment holds no required reviewers rule and no enabled custom protection rule. Any
    answer that cannot be read is a finding, never a pass.
    """
    findings: list[str] = []
    if not isinstance(rules, list):
        findings.append(
            f"environment {name} has no readable protection rules list: the probe cannot prove "
            "the apply does not wait"
        )
    else:
        for item in rules:
            rule = as_mapping(item)
            if rule is None:
                findings.append(f"environment {name} lists a protection rule that cannot be read")
            elif rule.get("type") == "required_reviewers":
                findings.append(
                    f"environment {name} still has a required reviewers rule: routine releases "
                    "would wait for nobody"
                )
            elif rule.get("type") == "wait_timer":
                # A timer holds a release as a reviewer would, whatever its length.
                findings.append(
                    f"environment {name} still has a wait timer: routine releases would wait "
                    "for nobody"
                )
    listed = as_mapping(protection_rules)
    entries = listed.get("custom_deployment_protection_rules") if listed is not None else None
    if not isinstance(entries, list):
        findings.append(
            f"environment {name} has no readable custom protection rules answer: the probe "
            "cannot prove the apply does not wait"
        )
        return findings
    for item in entries:
        rule = as_mapping(item)
        if rule is None or not isinstance(rule.get("enabled"), bool):
            findings.append(
                f"environment {name} lists a custom protection rule whose enabled flag "
                "cannot be read"
            )
        elif rule["enabled"]:
            app = as_mapping(rule.get("app"))
            slug = app.get("slug") if app is not None else None
            label = slug if isinstance(slug, str) else "an unreadable app"
            findings.append(
                f"environment {name} still has an enabled custom protection rule of the {label} "
                "app: routine releases would wait for nobody"
            )
    return findings


def reviewer_wait_findings(
    name: str, reviewer_rules: list[dict[str, object]], protection_rules: object | None
) -> list[str]:
    """Return the findings of an environment that must make the apply wait for the owner.

    Delivery switched off: a required reviewers rule or the App's rule makes the apply wait.
    """
    findings: list[str] = []
    if not reviewer_rules and not app_rule_present(protection_rules):
        findings.append(
            f"environment {name} has no required reviewers rule and no enabled protection rule "
            f"of the {PROTECTION_RULE_APP} app: the apply would not wait"
        )
    for rule in reviewer_rules:
        # The owner keeps Prevent self-review on for this environment, so a person who merged a
        # change cannot approve the deploy their merge started. Anything but exactly True, a
        # missing key included, is a finding, so the probe proves the set value and not an
        # absence of the field.
        if rule.get("prevent_self_review") is not True:
            findings.append(
                f"environment {name} does not have Prevent self-review ticked: without it, a "
                "person who merged a change could approve the deploy that merge started"
            )
        listed = rule.get("reviewers")
        reviewers = [as_mapping(entry) for entry in (listed if isinstance(listed, list) else [])]
        if not reviewers:
            findings.append(f"environment {name} lists no reviewer")
        for entry in reviewers:
            who = reviewer_identity(entry)
            if who not in OWNER_REVIEWERS:
                findings.append(
                    f"environment {name} lets {who[0]} {who[1]} approve: only the branchleft-admin "
                    "team may"
                )
    return findings


def environment_findings(
    name: str,
    environment: object,
    policies: object,
    secrets: object | None,
    protection_rules: object | None = None,
    *,
    delivery_enabled: bool | None = None,
) -> list[str]:
    """Judge the answers of the environment, branch-policy, secret-list and protection-rule calls.

    ``delivery_enabled`` defaults to release_steps.DELIVERY_ENABLED, read at call time. Switched on,
    the environment must not make a routine release wait (see no_wait_findings); switched off, it
    must make the apply wait (see reviewer_wait_findings). See check_delivery.comments.md, block 9.
    """
    switched_on = release_steps.DELIVERY_ENABLED if delivery_enabled is None else delivery_enabled
    described = as_mapping(environment)
    if described is None or described.get("name") != name:
        return [
            f"environment {name} was not returned (a missing one answers 404), and the first "
            "run that names a missing environment creates it with no protection"
        ]
    findings: list[str] = []
    # The administrator bypass must be ticked, so the owner is never blocked from taking an apply.
    # Ruling: the owner's, on record.
    # Only exactly True passes; a missing key or any other value is a finding.
    if described.get("can_admins_bypass") is not True:
        findings.append(
            f"environment {name} does not let administrators bypass its protection rules: 'Allow "
            "administrators to bypass configured protection rules' must be on, so the owner is "
            "never blocked from an administrator bypass to take an apply"
        )
    rules = described.get("protection_rules")
    reviewer_rules = [
        rule
        for rule in (as_mapping(item) for item in (rules if isinstance(rules, list) else []))
        if rule is not None and rule.get("type") == "required_reviewers"
    ]
    findings.extend(
        page_findings(
            name, protection_rules, "custom_deployment_protection_rules", "protection rules"
        )
    )
    if switched_on:
        findings.extend(no_wait_findings(name, rules, protection_rules))
    else:
        findings.extend(reviewer_wait_findings(name, reviewer_rules, protection_rules))
    policy = as_mapping(described.get("deployment_branch_policy"))
    if policy is None or policy.get("custom_branch_policies") is not True:
        findings.append(f"environment {name} has no custom branch policy: any branch could deploy")
    findings.extend(branch_policy_findings(name, policies))
    if secrets is not None:
        findings.extend(page_findings(name, secrets, "secrets", "secrets"))
        listed_secrets = as_mapping(secrets)
        entries = listed_secrets.get("secrets") if listed_secrets is not None else None
        held = {
            str(entry.get("name", "")).casefold()
            for entry in (
                as_mapping(item) for item in (entries if isinstance(entries, list) else [])
            )
            if entry is not None
        }
        findings.extend(
            f"environment {name} holds no secret {wanted}"
            for wanted in ENVIRONMENT_SECRETS
            if wanted not in held
        )
    return findings


def reviewer_identity(entry: dict[str, object] | None) -> tuple[str, str]:
    """Return (type, login or slug) of one reviewer entry, or ('unreadable', '') when unreadable."""
    if entry is None:
        return ("unreadable", "")
    person = as_mapping(entry.get("reviewer"))
    kind = entry.get("type")
    if person is None or not isinstance(kind, str):
        return ("unreadable", "")
    label = person.get("login") if kind == "User" else person.get("slug")
    return (kind, label) if isinstance(label, str) else ("unreadable", "")


def page_findings(name: str, answer: object, key: str, what: str) -> list[str]:
    """Return a finding when an answer's total_count is not the length of the list it names.

    A list that GitHub pages holds fewer items than its total: the rest are on a second page this
    probe does not read, so the answer is not whole. An answer with no total_count is not judged.
    """
    listed = as_mapping(answer)
    entries = listed.get(key) if listed is not None else None
    total = listed.get("total_count") if listed is not None else None
    if not isinstance(entries, list) or not isinstance(total, int) or isinstance(total, bool):
        return []
    if total != len(entries):
        return [
            f"environment {name} answers a total of {total} {what} but lists {len(entries)}: "
            "the rest are on a second page, which this check did not read"
        ]
    return []


def branch_policy_findings(name: str, policies: object) -> list[str]:
    """Check the environment deploys from the default branch only."""
    listed = as_mapping(policies)
    entries = listed.get("branch_policies") if listed is not None else None
    if not isinstance(entries, list):
        return [f"environment {name} has no branch policy list (a missing policy answers 404)"]
    paged = page_findings(name, policies, "branch_policies", "branch policies")
    if paged:
        return paged
    pairs = [
        (entry.get("name"), entry.get("type"))
        for entry in (as_mapping(item) for item in entries)
        if entry is not None
    ]
    if pairs != [(BRANCH, "branch")]:
        return [f"environment {name} must deploy from the branch {BRANCH} alone, got {pairs!r}"]
    return []


def read_json(path: Path) -> tuple[object, str | None]:
    """Return the JSON in ``path``, or a finding saying why it could not be read."""
    try:
        document: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return None, f"{path.name} cannot be read as JSON: {type(error).__name__}"
    return document, None


def main(argv: Sequence[str]) -> int:
    """Print every finding and return 1 if there is one."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", maxsplit=1)[0])
    commands = parser.add_subparsers(dest="command", required=True)
    caller = commands.add_parser(
        "caller", help="check the delivery caller and the release workflow"
    )
    caller.add_argument("--root", type=Path, default=REPO_ROOT, help="repository root to check")
    release = commands.add_parser("release", help="check the release workflow alone")
    release.add_argument("--root", type=Path, default=REPO_ROOT, help="repository root to check")
    approval = commands.add_parser("approval", help="check the release-approval environment")
    approval.add_argument("--environment", type=Path, required=True, dest="described")
    approval.add_argument("--policies", type=Path, required=True)
    main_only = commands.add_parser(
        "main-only", help="check an environment deploys from the branch main alone"
    )
    main_only.add_argument("--name", required=True)
    main_only.add_argument("--policies", type=Path, required=True)
    environment = commands.add_parser("environment", help="check the environment's protection")
    environment.add_argument("--name", default=ENVIRONMENT)
    environment.add_argument("--environment", type=Path, required=True, dest="described")
    environment.add_argument("--policies", type=Path, required=True)
    environment.add_argument("--secrets", type=Path, default=None)
    environment.add_argument("--protection-rules", type=Path, default=None)
    args = parser.parse_args(argv)
    notes: list[str] = []
    if args.command == "caller":
        findings = [*check_caller(args.root), *check_release(args.root)]
    elif args.command == "release":
        findings = check_release(args.root)
    elif args.command == "approval":
        findings = []
        approval_answers: list[object] = []
        for path in (args.described, args.policies):
            document, problem = read_json(path)
            approval_answers.append(document)
            if problem is not None:
                findings.append(problem)
        findings.extend(release_steps.approval_findings(approval_answers[0], approval_answers[1]))
    elif args.command == "main-only":
        policy_answer, problem = read_json(args.policies)
        findings = (
            [problem] if problem is not None else branch_policy_findings(args.name, policy_answer)
        )
    else:
        findings = []
        answers: list[object] = []
        for path in (args.described, args.policies, args.secrets, args.protection_rules):
            if path is None:
                answers.append(None)
                continue
            document, problem = read_json(path)
            answers.append(document)
            if problem is not None:
                findings.append(problem)
        if args.secrets is None:
            notes.append(
                f"the secrets were not listed, so {APPLY_KEY} and {HOST_APPLY_KEYS} were "
                "not checked"
            )
        if args.protection_rules is None:
            notes.append(
                "the protection rules were not listed, so only a required reviewers rule "
                f"counts, not a rule of the {PROTECTION_RULE_APP} app"
            )
        findings.extend(
            environment_findings(args.name, answers[0], answers[1], answers[2], answers[3])
        )
    for finding in findings:
        print(f"FAIL {finding}")
    for note in notes:
        print(f"note {note}")
    print(f"check_delivery {args.command}: {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
