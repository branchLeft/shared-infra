"""Tests for the check of the Ansible delivery caller and of its environment.

Weakens the committed caller one line at a time; environment answers are live-shaped.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import re
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

import check_delivery
import release_steps
from check_pins import load_yaml
from test_ci_watched_paths import parse_watched

ROOT = check_delivery.REPO_ROOT
COMMITTED_PINS = check_delivery.read_pins(ROOT / check_delivery.RELEASE)
WORKFLOWS = ROOT / ".github" / "workflows"


def mutable(value: object) -> dict[str, object]:
    """Return ``value`` itself, not a copy, when it is a mapping; raises TypeError otherwise.

    Raises:
        TypeError: ``value`` is not a mapping.
    """
    if not isinstance(value, dict):
        raise TypeError(type(value).__name__)
    return value


def section(job: dict[str, object], key: str) -> dict[str, object]:
    """Return the ``with`` or ``secrets`` mapping of ``job``."""
    return mutable(job[key])


CHOSEN = (
    "${{ needs.plan.outputs.apply_environment == 'production-free' "
    "&& 'production-free' || 'production' }}"
)

# Each of these is an expression C4 must not read, and each is one change away from CHOSEN.
UNREADABLE_EXPRESSIONS = {
    "a different operator in the test": (
        "${{ needs.plan.outputs.e != 'production-free' && 'production-free' || 'production' }}"
    ),
    "the operators swapped": (
        "${{ needs.plan.outputs.e == 'production-free' || 'production-free' && 'production' }}"
    ),
    "a non-literal second branch": (
        "${{ needs.plan.outputs.e == 'production-free' && 'production-free' "
        "|| needs.plan.outputs.f }}"
    ),
    "a non-literal first branch": (
        "${{ needs.plan.outputs.e == 'production-free' && github.ref_name || 'production' }}"
    ),
    "a third branch": (
        "${{ needs.plan.outputs.e == 'production-free' && 'production-free' || 'production' "
        "|| 'staging' }}"
    ),
    "a result that differs from the literal tested": (
        "${{ needs.plan.outputs.e == 'production-free' && 'production' || 'production-free' }}"
    ),
    "the github context in the test": (
        "${{ github.ref_name == 'production-free' && 'production-free' || 'production' }}"
    ),
    "the inputs context in the test": (
        "${{ inputs.target == 'production-free' && 'production-free' || 'production' }}"
    ),
    "the vars context in the test": (
        "${{ vars.TARGET == 'production-free' && 'production-free' || 'production' }}"
    ),
    "a need that is not an output": (
        "${{ needs.plan.result == 'production-free' && 'production-free' || 'production' }}"
    ),
    "an output compared with another output": (
        "${{ needs.plan.outputs.e == needs.plan.outputs.f && 'production-free' || 'production' }}"
    ),
    "string concatenation": "${{ needs.plan.outputs.e }}-free",
    "a prefix before the expression": (
        "prod-${{ needs.plan.outputs.e == 'production-free' && 'production-free' || 'production' }}"
    ),
    "a second expression after it": (
        "${{ needs.plan.outputs.e == 'production-free' && 'production-free' || 'production' }}"
        "${{ matrix.target }}"
    ),
    "format()": "${{ format('{0}-free', needs.plan.outputs.e) }}",
    "contains()": (
        "${{ contains(needs.plan.outputs.e, 'free') && 'production-free' || 'production' }}"
    ),
    "a nested expression": (
        "${{ needs.plan.outputs.e == '${{ inputs.t }}' && '${{ inputs.t }}' || 'production' }}"
    ),
    "an empty literal": "${{ needs.plan.outputs.e == '' && '' || 'production' }}",
    "a literal with a space": (
        "${{ needs.plan.outputs.e == 'production free' && 'production free' || 'production' }}"
    ),
    "a double-quoted literal": (
        '${{ needs.plan.outputs.e == "production-free" && "production-free" || "production" }}'
    ),
    "a bare output": "${{ needs.plan.outputs.e }}",
    "a newline inside the expression": (
        "${{ needs.plan.outputs.e ==\n'production-free' && 'production-free' || 'production' }}"
    ),
    "a newline before the closing braces": (
        "${{ needs.plan.outputs.e == 'production-free' && 'production-free' || 'production'\n}}"
    ),
}


def reviewer(kind: str, label: str) -> dict[str, object]:
    """Return one reviewer entry shaped like the environment call answers."""
    key = "login" if kind == "User" else "slug"
    return {"type": kind, "reviewer": {key: label, "id": 1, "type": kind}}


def environment(
    *,
    name: str = "ansible-hosts",
    reviewers: list[dict[str, object]] | None = None,
    prevent_self_review: bool = True,
    can_admins_bypass: bool = True,
    custom_branch_policies: bool = True,
) -> dict[str, object]:
    """Return an environment answer set up as the owner step says.

    Prevent self-review is ticked, as the gated apply requires; administrators may bypass rules.
    """
    rules: list[dict[str, object]] = [
        {
            "id": 1,
            "type": "required_reviewers",
            "prevent_self_review": prevent_self_review,
            "reviewers": [reviewer("Team", "branchleft-admin")] if reviewers is None else reviewers,
        }
    ]
    policy: dict[str, object] | None = None
    if custom_branch_policies:
        rules.append({"id": 2, "type": "branch_policy"})
        policy = {"custom_branch_policies": True, "protected_branches": False}
    return {
        "name": name,
        "can_admins_bypass": can_admins_bypass,
        "protection_rules": rules,
        "deployment_branch_policy": policy,
    }


MAIN_ONLY: dict[str, object] = {
    "total_count": 1,
    "branch_policies": [{"id": 1, "name": "main", "type": "branch"}],
}
NOT_FOUND: dict[str, object] = {"message": "Not Found", "status": "404"}


def protection_rules(
    *, slug: str = "branchleft-reviewer", enabled: bool = True
) -> dict[str, object]:
    """Return a /deployment_protection_rules answer shaped like the live one (one custom rule)."""
    return {
        "total_count": 1,
        "custom_deployment_protection_rules": [
            {
                "id": 72770380,
                "node_id": "GA_kwDOT7mg5M4EVmNM",
                "app": {"id": 5090756, "slug": slug, "node_id": "A_x"},
                "enabled": enabled,
            }
        ],
    }


NO_PROTECTION_RULES: dict[str, object] = {
    "total_count": 0,
    "custom_deployment_protection_rules": [],
}
WITH_KEY: dict[str, object] = {
    "total_count": 2,
    "secrets": [{"name": "SSH_APPLY_KEY"}, {"name": "SSH_HOST_APPLY_KEYS"}],
}


def release_document() -> dict[str, object]:
    """Return a fresh copy of release.yml as committed; raises OSError if it is not readable YAML.

    Raises:
        OSError: release.yml cannot be read as YAML.
    """
    document, problem = load_yaml(ROOT / check_delivery.RELEASE)
    if problem is not None:
        raise OSError(problem)
    return copy.deepcopy(mutable(document))


def set_call_uses(document: dict[str, object], name: str, ref: str) -> None:
    """Pin the gated-apply call of job ``name`` to the ``ref`` given (``@tag`` or ``@main``)."""
    job = mutable(mutable(document["jobs"])[name])
    job["uses"] = str(job["uses"]).split("@")[0] + ref


CALL_JOBS = ("deliver", "deliver-held")


class ReleaseCallerTests(unittest.TestCase):
    """The rules the removed push caller held, ported to the two calls of release.yml.

    Each rule is held by check_delivery.release_findings (and the helpers it calls); every port
    below asserts it through that check. The push caller's own pins, queue inputs and single-job
    shape have no release counterpart and are not ported (see the PR body for the list).
    """

    def setUp(self) -> None:
        self.others, problems = check_delivery.environments_used(WORKFLOWS, check_delivery.CALLERS)
        self.assertEqual([], problems)

    def weakened(self, change: Callable[[dict[str, object]], None]) -> list[str]:
        document = release_document()
        change(document)
        return check_delivery.release_findings(document, self.others, COMMITTED_PINS)

    def assert_names(self, findings: list[str], mechanism: str) -> None:
        self.assertTrue(
            any(mechanism in finding for finding in findings),
            f"no finding names {mechanism!r}: {findings}",
        )

    def test_the_release_as_committed_has_no_finding(self) -> None:
        self.assertEqual([], self.weakened(lambda document: None))

    def test_each_call_must_pin_an_exact_tag_at_or_after_the_floor(self) -> None:
        for name in CALL_JOBS:
            for ref in ("@v1.6.9", "@v1.0.11", "@main", "@v1.7.0\n", "@v1.7.0-rc1", "@" + "a" * 40):

                def pin(document: dict[str, object], name: str = name, ref: str = ref) -> None:
                    set_call_uses(document, name, ref)

                with self.subTest(name=name, ref=ref):
                    self.assert_names(self.weakened(pin), "exact tag of v1.7.0 or later")
            for ref in ("@v1.7.0", "@v1.8.2"):

                def pin_ok(document: dict[str, object], ref: str = ref) -> None:
                    # Both calls move together: the two must carry the same pin.
                    for call in CALL_JOBS:
                        set_call_uses(document, call, ref)

                with self.subTest(name=name, ref=ref):
                    self.assertEqual([], self.weakened(pin_ok))

    def test_another_workflow_or_repository_is_named(self) -> None:
        for uses in (
            "branchLeft/github-workflows/.github/workflows/docs-lint.yml@v1.7.0",
            "someone/github-workflows/.github/workflows/ansible-gated-apply.yml@v1.7.0",
            "./.github/workflows/ansible.yml",
        ):

            def set_uses(document: dict[str, object], uses: str = uses) -> None:
                mutable(mutable(document["jobs"])["deliver"])["uses"] = uses

            self.assert_names(self.weakened(set_uses), "exact tag of v1.7.0 or later")

    def test_inherited_and_extra_secrets_are_named(self) -> None:
        def inherit(document: dict[str, object]) -> None:
            mutable(mutable(document["jobs"])["deliver"])["secrets"] = "inherit"

        def extra(document: dict[str, object]) -> None:
            section(mutable(mutable(document["jobs"])["deliver"]), "secrets")["extra"] = "x"

        self.assert_names(self.weakened(inherit), "secrets: inherit")
        self.assert_names(self.weakened(extra), "secrets passes extra")

    def test_every_declared_secret_is_passed_by_its_own_name(self) -> None:
        # GitHub reads a job's environment secret in a reusable workflow only for a name the
        # caller passes. Fed from another name, the value would come from a repository secret.
        self.assertEqual(
            {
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
                "ssh_apply_key",
                "ssh_host_apply_keys",
                "ssh_push_delivery",
            },
            set(check_delivery.SECRETS),
        )
        for name in CALL_JOBS:
            for name_of_secret in check_delivery.SECRETS:

                def drop(
                    document: dict[str, object], job: str = name, key: str = name_of_secret
                ) -> None:
                    del section(mutable(mutable(document["jobs"])[job]), "secrets")[key]

                def feed(
                    document: dict[str, object], job: str = name, key: str = name_of_secret
                ) -> None:
                    section(mutable(mutable(document["jobs"])[job]), "secrets")[key] = (
                        "${{ secrets.ANSIBLE_HOSTS }}"
                    )

                for change in (drop, feed):
                    with self.subTest(job=name, secret=name_of_secret, change=change.__name__):
                        self.assert_names(
                            self.weakened(change), f"secrets.{name_of_secret} must be"
                        )

    def test_the_fixed_inputs_of_each_call_are_named(self) -> None:
        for name in CALL_JOBS:

            def set_environment(document: dict[str, object], job: str = name) -> None:
                section(mutable(mutable(document["jobs"])[job]), "with")["environment"] = "ansible"

            def set_plan_environment(document: dict[str, object], job: str = name) -> None:
                section(mutable(mutable(document["jobs"])[job]), "with")[
                    check_delivery.PLAN_ENVIRONMENT_INPUT
                ] = "production"

            def narrow(document: dict[str, object], job: str = name) -> None:
                section(mutable(mutable(document["jobs"])[job]), "with")["role-directories"] = (
                    "roles/*\n"
                )

            def drop_role_test(document: dict[str, object], job: str = name) -> None:
                del section(mutable(mutable(document["jobs"])[job]), "with")["role-test-command"]

            def dry_run(document: dict[str, object], job: str = name) -> None:
                section(mutable(mutable(document["jobs"])[job]), "with")["dry-run"] = True

            def change_python_paths(document: dict[str, object], job: str = name) -> None:
                section(mutable(mutable(document["jobs"])[job]), "with")["python-paths"] = "harness"

            self.assert_names(self.weakened(set_environment), f"with.environment of job {name}")
            self.assert_names(
                self.weakened(set_plan_environment), f"with.plan-environment of job {name}"
            )
            self.assert_names(self.weakened(narrow), f"role-directories of job {name}")
            self.assert_names(self.weakened(drop_role_test), f"role-test-command of job {name}")
            self.assert_names(
                self.weakened(change_python_paths), f"with.python-paths of job {name}"
            )
            self.assert_names(self.weakened(dry_run), "dry-run")

    def test_continue_past_a_failed_apply_is_not_a_true_only_input(self) -> None:
        # The release calls hold it to the boolean false in release_call_findings; the general
        # rule for a call names only the inputs that must be the boolean true.
        self.assertNotIn(check_delivery.CONTINUE_INPUT, check_delivery.TRUE_ONLY_INPUTS)
        self.assertIn(check_delivery.SKIP_FAILED_INPUT, check_delivery.TRUE_ONLY_INPUTS)

    def test_the_true_only_inputs_and_the_shards_flag_are_named(self) -> None:
        for name in CALL_JOBS:
            # skip-failed-hosts and continue-past-failed-apply are both the boolean true (carry on
            # past a failed host); each has its own test that it is held when it is not true.
            key = check_delivery.SKIP_FAILED_INPUT

            def set_false(document: dict[str, object], job: str = name, key: str = key) -> None:
                section(mutable(mutable(document["jobs"])[job]), "with")[key] = False

            self.assert_names(self.weakened(set_false), f"with.{key} of job {name}")

            def shards_on(document: dict[str, object], job: str = name) -> None:
                section(mutable(mutable(document["jobs"])[job]), "with")[
                    "run-shards-on-delivery"
                ] = True

            self.assert_names(self.weakened(shards_on), f"run-shards-on-delivery of job {name}")

    def test_the_push_playbook_is_a_playbook_of_this_repository(self) -> None:
        playbook = ROOT / check_delivery.PUSH_PLAYBOOK
        self.assertTrue(playbook.is_file(), check_delivery.PUSH_PLAYBOOK)
        self.assertEqual((ROOT / "ansible" / "playbooks").resolve(), playbook.resolve().parent)

    def test_a_write_permission_or_a_missing_block_is_named(self) -> None:
        def widen(document: dict[str, object]) -> None:
            mutable(document["permissions"])["contents"] = "write"

        def drop(document: dict[str, object]) -> None:
            del document["permissions"]

        self.assert_names(self.weakened(widen), "permissions must be exactly contents: read")
        self.assert_names(self.weakened(drop), "permissions must be exactly contents: read")

    def test_a_trigger_that_is_not_the_two_schedules_and_a_dispatch_is_named(self) -> None:
        def push(document: dict[str, object]) -> None:
            document["on"] = {"push": {"branches": ["main"]}}

        def pull_request(document: dict[str, object]) -> None:
            mutable(document["on"])["pull_request"] = None

        for change in (push, pull_request):
            self.assert_names(self.weakened(change), "must not start a release")

    def test_a_job_that_is_added_or_a_need_that_changes_is_named(self) -> None:
        def add_job(document: dict[str, object]) -> None:
            mutable(document["jobs"])["extra"] = {"runs-on": "ubuntu-24.04"}

        def need(document: dict[str, object]) -> None:
            mutable(mutable(document["jobs"])["deliver-held"])["needs"] = ["decide"]

        def top_key(document: dict[str, object]) -> None:
            document["env"] = {"A": "b"}

        self.assert_names(self.weakened(add_job), "jobs must be exactly")
        self.assert_names(self.weakened(need), "job deliver-held must need exactly")
        self.assert_names(self.weakened(top_key), "the workflow has env")

    def test_a_pull_request_gate_runs_when_the_release_alone_changes(self) -> None:
        text = (WORKFLOWS / "ansible.yml").read_text(encoding="utf-8")
        self.assertIn(check_delivery.RELEASE, parse_watched(text))


class OtherEnvironmentNamesTests(unittest.TestCase):
    """Every workflow's environment names are read the same way, whichever caller reads them."""

    def test_the_other_environments_are_read_from_the_other_workflows(self) -> None:
        others, problems = check_delivery.environments_used(WORKFLOWS, check_delivery.CALLERS)
        self.assertEqual([], problems)
        self.assertIn("production", others)
        self.assertNotIn(check_delivery.ENVIRONMENT, others)

    def test_an_environment_that_releases_another_apply_is_named(self) -> None:
        for claimed in sorted(check_delivery.CLAIMED_ENVIRONMENTS):
            with self.subTest(environment=claimed):
                found = check_delivery.release_findings(
                    release_document(), frozenset({claimed}), COMMITTED_PINS
                )
                self.assertTrue(
                    any("so one approval could release both" in item for item in found), found
                )

    def test_an_environment_passed_through_a_called_workflow_is_read(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workflows = Path(directory)
            (workflows / "other.yml").write_text(
                "jobs:\n  plan:\n    uses: org/repo/.github/workflows/x.yml@v1.0.0\n"
                "    with:\n      environment: mail-plan\n",
                encoding="utf-8",
            )
            names, findings = check_delivery.environments_used(workflows, "caller.yml")
        self.assertEqual([], findings)
        self.assertIn("mail-plan", names)

    def test_an_environment_given_as_an_expression_is_a_finding(self) -> None:
        # An expression cannot be read, so C4 refuses to pass it silently.
        with tempfile.TemporaryDirectory() as directory:
            workflows = Path(directory)
            (workflows / "other.yml").write_text(
                "jobs:\n  plan:\n    uses: org/repo/.github/workflows/x.yml@v1.0.0\n"
                "    with:\n      environment: ${{ inputs.env }}\n",
                encoding="utf-8",
            )
            _, findings = check_delivery.environments_used(workflows, "caller.yml")
        self.assertTrue(any("by expression" in finding for finding in findings), findings)

    def test_a_job_level_or_mapping_environment_expression_is_a_finding(self) -> None:
        for text in (
            "jobs:\n  apply:\n    runs-on: ubuntu-latest\n    environment: ${{ matrix.target }}\n",
            "jobs:\n  apply:\n    runs-on: ubuntu-latest\n    environment:\n"
            "      name: ${{ matrix.target }}\n      url: https://example.org\n",
        ):
            with tempfile.TemporaryDirectory() as directory:
                workflows = Path(directory)
                (workflows / "other.yml").write_text(text, encoding="utf-8")
                _, findings = check_delivery.environments_used(workflows, "caller.yml")
            self.assertTrue(any("by expression" in finding for finding in findings), findings)

    def test_a_mapping_environment_name_is_read(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workflows = Path(directory)
            (workflows / "other.yml").write_text(
                "jobs:\n  apply:\n    runs-on: ubuntu-latest\n    environment:\n"
                "      name: staging\n      url: https://example.org\n",
                encoding="utf-8",
            )
            names, findings = check_delivery.environments_used(workflows, "caller.yml")
        self.assertEqual([], findings)
        self.assertIn("staging", names)

    def test_environment_names_are_compared_without_regard_to_case(self) -> None:
        # GitHub answers /environments/Production with the environment named production, so a
        # workflow that spells the apply environment another way still shares its approval.
        with tempfile.TemporaryDirectory() as directory:
            workflows = Path(directory)
            (workflows / "other.yml").write_text(
                "jobs:\n  apply:\n    runs-on: ubuntu-latest\n    environment: Ansible-Hosts\n",
                encoding="utf-8",
            )
            names, findings = check_delivery.environments_used(workflows, "caller.yml")
        self.assertEqual([], findings)
        found = check_delivery.release_findings(release_document(), names, COMMITTED_PINS)
        self.assertTrue(any("so one approval could release both" in item for item in found), found)

    def test_the_name_in_any_value_of_another_workflow_is_read(self) -> None:
        # Each spelling names the apply environment somewhere other than with.environment.
        spellings = {
            "plan-environment input": (
                "jobs:\n  plan:\n    uses: a/b/.github/workflows/c.yml@v1.2.3\n"
                "    with:\n      plan-environment: ' Ansible-Hosts '\n"
            ),
            "workflow env": "env:\n  TARGET: ansible-hosts\njobs:\n  x:\n    runs-on: u\n",
            "matrix value": (
                "jobs:\n  x:\n    runs-on: u\n    strategy:\n      matrix:\n"
                "        target: [ansible-hosts]\n    steps:\n      - run: echo hi\n"
            ),
            "job environment mapping": (
                "jobs:\n  x:\n    runs-on: u\n    environment:\n      name: ansible-hosts\n"
            ),
            "quoted inside an expression": (
                "jobs:\n  x:\n    runs-on: u\n    steps:\n      - with:\n"
                "          environment: ${{ 'ansible-hosts' }}\n"
            ),
        }
        for label, text in spellings.items():
            with self.subTest(spelling=label), tempfile.TemporaryDirectory() as directory:
                workflows = Path(directory)
                (workflows / "other.yml").write_text(text, encoding="utf-8")
                names, _ = check_delivery.environments_used(workflows, "caller.yml")
                self.assertIn(
                    check_delivery.ENVIRONMENT, {name.strip().casefold() for name in names}
                )

    def test_a_run_script_that_mentions_the_environment_is_not_a_use(self) -> None:
        # The probe reads the environment's URL in a run script: that is not a deployment.
        with tempfile.TemporaryDirectory() as directory:
            workflows = Path(directory)
            (workflows / "probe.yml").write_text(
                "jobs:\n  x:\n    runs-on: u\n    steps:\n"
                "      - run: gh api repos/o/r/environments/ansible-hosts\n",
                encoding="utf-8",
            )
            names, findings = check_delivery.environments_used(workflows, "caller.yml")
        self.assertEqual([], findings)
        self.assertNotIn(check_delivery.ENVIRONMENT, names)


class ChosenEnvironmentTests(unittest.TestCase):
    """C4 reads the one closed expression for an environment name, and refuses every other."""

    def test_the_closed_shape_names_both_environments_and_is_no_finding(self) -> None:
        # A job output that picks between two literals is read, and C4 judges both literals.
        with tempfile.TemporaryDirectory() as directory:
            workflows = Path(directory)
            (workflows / "other.yml").write_text(
                "jobs:\n  apply:\n    runs-on: ubuntu-latest\n"
                f"    environment: {json.dumps(CHOSEN)}\n",
                encoding="utf-8",
            )
            names, findings = check_delivery.environments_used(workflows, "caller.yml")
        self.assertEqual([], findings)
        self.assertEqual(frozenset({"production-free", "production"}), names)

    def test_the_closed_shape_is_read_in_a_mapping_and_in_a_called_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workflows = Path(directory)
            (workflows / "mapping.yml").write_text(
                "jobs:\n  apply:\n    runs-on: ubuntu-latest\n    environment:\n"
                f"      name: {json.dumps(CHOSEN)}\n      url: https://example.org\n",
                encoding="utf-8",
            )
            (workflows / "called.yml").write_text(
                "jobs:\n  plan:\n    uses: org/repo/.github/workflows/x.yml@v1.0.0\n"
                f"    with:\n      environment: {json.dumps(CHOSEN)}\n",
                encoding="utf-8",
            )
            names, findings = check_delivery.environments_used(workflows, "caller.yml")
        self.assertEqual([], findings)
        self.assertEqual(frozenset({"production-free", "production"}), names)

    def test_the_closed_shape_may_be_spaced_differently(self) -> None:
        spaced = "${{  needs.a-b.outputs.c_d   ==  'x.y'  &&  'x.y'  ||  'Z-1'  }}"
        self.assertEqual(("x.y", "Z-1"), check_delivery.chosen_environments(spaced))

    def test_both_literals_of_the_closed_shape_are_judged_as_named(self) -> None:
        # A job that may release into the apply environment shares its approval, whichever
        # branch it takes, so naming ansible-hosts in either branch is the same finding as
        # naming it outright.
        expression = (
            "${{ needs.plan.outputs.e == 'production' && 'production' || 'ansible-hosts' }}"
        )
        with tempfile.TemporaryDirectory() as directory:
            workflows = Path(directory)
            (workflows / "other.yml").write_text(
                "jobs:\n  apply:\n    runs-on: ubuntu-latest\n"
                f"    environment: {json.dumps(expression)}\n",
                encoding="utf-8",
            )
            names, findings = check_delivery.environments_used(workflows, "caller.yml")
        self.assertEqual([], findings)
        self.assertIn("ansible-hosts", names)
        findings = check_delivery.release_findings(release_document(), names, COMMITTED_PINS)
        self.assertTrue(
            any("so one approval could release both" in finding for finding in findings), findings
        )

    def test_every_other_expression_stays_a_finding_naming_the_expression(self) -> None:
        for why, expression in UNREADABLE_EXPRESSIONS.items():
            with self.subTest(why):
                with tempfile.TemporaryDirectory() as directory:
                    workflows = Path(directory)
                    (workflows / "other.yml").write_text(
                        "jobs:\n  apply:\n    runs-on: ubuntu-latest\n"
                        f"    environment: {json.dumps(expression)}\n",
                        encoding="utf-8",
                    )
                    names, findings = check_delivery.environments_used(workflows, "caller.yml")
                self.assertEqual(frozenset(), names)
                self.assertEqual(1, len(findings), findings)
                self.assertIn("by expression", findings[0])
                self.assertIn(repr(expression), findings[0])

    def test_the_refused_expressions_stay_refused_in_a_mapping_and_a_called_workflow(self) -> None:
        expression = UNREADABLE_EXPRESSIONS["a non-literal second branch"]
        with tempfile.TemporaryDirectory() as directory:
            workflows = Path(directory)
            (workflows / "mapping.yml").write_text(
                "jobs:\n  apply:\n    runs-on: ubuntu-latest\n    environment:\n"
                f"      name: {json.dumps(expression)}\n",
                encoding="utf-8",
            )
            (workflows / "called.yml").write_text(
                "jobs:\n  plan:\n    uses: org/repo/.github/workflows/x.yml@v1.0.0\n"
                f"    with:\n      environment: {json.dumps(expression)}\n",
                encoding="utf-8",
            )
            names, findings = check_delivery.environments_used(workflows, "caller.yml")
        self.assertEqual(frozenset(), names)
        self.assertEqual(2, len(findings), findings)


class EnvironmentTests(unittest.TestCase):
    """The environment is ready only when it is protected as the reusable workflow assumes."""

    def judge(
        self,
        described: object,
        policies: object = MAIN_ONLY,
        secrets: object | None = WITH_KEY,
        rules: object | None = None,
    ) -> list[str]:
        # Switched off: the environment makes the apply wait for the owner, as it did before.
        return check_delivery.environment_findings(
            "ansible-hosts", described, policies, secrets, rules, delivery_enabled=False
        )

    def app_only(self) -> dict[str, object]:
        """Return the environment as it is ruled now: the reviewers rule off, the branch rule on."""
        described = environment()
        described["protection_rules"] = [{"id": 2, "type": "branch_policy"}]
        return described

    def assert_names(self, findings: list[str], mechanism: str) -> None:
        self.assertTrue(
            any(mechanism in finding for finding in findings),
            f"no finding names {mechanism!r}: {findings}",
        )

    def test_a_protected_environment_is_ready(self) -> None:
        self.assertEqual([], self.judge(environment()))

    def test_the_branchleft_admin_team_is_the_expected_reviewer(self) -> None:
        # The environment's reviewer is the branchleft-admin team.
        described = environment(reviewers=[reviewer("Team", "branchleft-admin")])
        self.assertEqual([], self.judge(described))

    def test_the_owner_user_alone_is_not_the_expected_reviewer(self) -> None:
        described = environment(reviewers=[reviewer("User", "Rob-branchLeft")])
        self.assert_names(self.judge(described), "User Rob-branchLeft approve")

    def test_a_missing_environment_is_not_ready(self) -> None:
        self.assert_names(self.judge(NOT_FOUND, NOT_FOUND, None), "was not returned")

    def test_an_environment_with_another_name_is_not_ready(self) -> None:
        self.assert_names(self.judge(environment(name="production")), "was not returned")

    def test_production_as_it_is_live_is_not_ready(self) -> None:
        live = {
            "name": "production",
            "can_admins_bypass": True,
            "deployment_branch_policy": None,
            "protection_rules": [
                {
                    "id": 3,
                    "type": "required_reviewers",
                    "prevent_self_review": False,
                    "reviewers": [reviewer("User", "Rob-branchLeft")],
                }
            ],
        }
        findings = check_delivery.environment_findings(
            "production", live, NOT_FOUND, None, delivery_enabled=False
        )
        self.assert_names(findings, "no custom branch policy")
        self.assert_names(findings, "no branch policy list")

    def test_administrators_who_may_bypass_are_ready(self) -> None:
        # The owner must never be blocked from an administrator bypass to take an apply.
        self.assertEqual([], self.judge(environment(can_admins_bypass=True)))

    def test_a_missing_bypass_setting_is_not_ready(self) -> None:
        # A missing key fails closed: the probe must prove the ruled value, not its absence.
        described = environment()
        del described["can_admins_bypass"]
        self.assert_names(self.judge(described), "does not let administrators bypass")

    def test_a_bypass_setting_that_is_not_a_boolean_is_not_ready(self) -> None:
        for value in (None, "true", "false", 0, 1):
            described = environment()
            described["can_admins_bypass"] = value
            self.assert_names(self.judge(described), "does not let administrators bypass")

    def test_administrators_who_may_not_bypass_are_not_ready(self) -> None:
        self.assert_names(
            self.judge(environment(can_admins_bypass=False)), "does not let administrators bypass"
        )

    def test_prevent_self_review_ticked_is_ready(self) -> None:
        # The gated apply keeps Prevent self-review on.
        self.assertEqual([], self.judge(environment(prevent_self_review=True)))

    def test_prevent_self_review_unticked_is_not_ready(self) -> None:
        # Unticked lets the merging person approve their own deploy, so the probe names it.
        self.assert_names(
            self.judge(environment(prevent_self_review=False)),
            "does not have Prevent self-review ticked",
        )
        self.assert_names(
            self.judge(environment(prevent_self_review=False)),
            "could approve the deploy that merge started",
        )

    def test_a_missing_self_review_setting_is_not_ready(self) -> None:
        # A missing key fails closed: the probe must prove the ruled value, not its absence.
        described = environment()
        described["protection_rules"] = [
            {
                "id": 1,
                "type": "required_reviewers",
                "reviewers": [reviewer("User", "Rob-branchLeft")],
            },
            {"id": 2, "type": "branch_policy"},
        ]
        self.assert_names(self.judge(described), "does not have Prevent self-review ticked")

    def test_no_reviewer_rule_is_not_ready(self) -> None:
        described = environment()
        described["protection_rules"] = [{"id": 2, "type": "branch_policy"}]
        self.assert_names(self.judge(described), "no required reviewers rule")

    def test_neither_rule_is_not_ready_even_with_the_rules_listed(self) -> None:
        # Both absent: the apply would not wait, so the probe stays red.
        findings = self.judge(self.app_only(), rules=NO_PROTECTION_RULES)
        self.assert_names(findings, "the apply would not wait")

    def test_the_app_rule_alone_is_ready(self) -> None:
        # The ruled state of 14 and 17 Nov: Required reviewers off, the App's rule on.
        self.assertEqual([], self.judge(self.app_only(), rules=protection_rules()))

    def test_the_app_rule_is_not_read_when_the_call_was_not_made(self) -> None:
        # Fails closed: an unlisted answer is not the rule.
        self.assert_names(self.judge(self.app_only(), rules=None), "the apply would not wait")

    def test_a_disabled_or_foreign_app_rule_is_not_ready(self) -> None:
        odd_answers: list[object] = [
            protection_rules(enabled=False),
            protection_rules(slug="another-app"),
            {"custom_deployment_protection_rules": [{"app": {"slug": "branchleft-reviewer"}}]},
            {"custom_deployment_protection_rules": [{"enabled": "true", "app": {}}]},
            {"custom_deployment_protection_rules": "branchleft-reviewer"},
            NOT_FOUND,
            [],
            "ok",
        ]
        for rules in odd_answers:
            with self.subTest(rules=rules):
                self.assert_names(
                    self.judge(self.app_only(), rules=rules), "the apply would not wait"
                )

    def test_the_app_rule_does_not_excuse_the_other_protections(self) -> None:
        # The App's rule answers only whether the apply waits; the branch rules still judge.
        described = self.app_only()
        described["can_admins_bypass"] = False
        self.assert_names(
            self.judge(described, rules=protection_rules()), "does not let administrators bypass"
        )
        self.assert_names(
            self.judge(self.app_only(), policies=NOT_FOUND, rules=protection_rules()),
            "no branch policy list",
        )

    def test_a_reviewers_rule_still_judged_beside_the_app_rule(self) -> None:
        described = environment(reviewers=[reviewer("User", "x")])
        self.assert_names(
            self.judge(described, rules=protection_rules()), "only the branchleft-admin team may"
        )

    def test_an_empty_reviewer_list_is_not_ready(self) -> None:
        self.assert_names(self.judge(environment(reviewers=[])), "lists no reviewer")

    def test_a_reviewer_who_is_not_the_owner_is_not_ready(self) -> None:
        for who in (reviewer("User", "someone-else"), reviewer("Team", "other-team")):
            self.assert_names(
                self.judge(environment(reviewers=[who])), "only the branchleft-admin team may"
            )
        both = environment(reviewers=[reviewer("User", "Rob-branchLeft"), reviewer("User", "x")])
        self.assert_names(self.judge(both), "User x approve")

    def test_an_unreadable_reviewer_is_not_ready(self) -> None:
        described = environment(reviewers=[{"type": "User"}])
        self.assert_names(self.judge(described), "unreadable")

    def test_no_custom_branch_policy_is_not_ready(self) -> None:
        self.assert_names(
            self.judge(environment(custom_branch_policies=False)), "no custom branch policy"
        )

    def test_a_branch_other_than_main_is_not_ready(self) -> None:
        for names in (["release"], ["main", "release"], []):
            policies = {
                "total_count": len(names),
                "branch_policies": [{"name": n, "type": "branch"} for n in names],
            }
            self.assert_names(
                self.judge(environment(), policies), "must deploy from the branch main"
            )
        tag_policy = {"branch_policies": [{"name": "main", "type": "tag"}]}
        self.assert_names(self.judge(environment(), tag_policy), "must deploy from the branch main")

    def test_a_missing_apply_key_is_not_ready(self) -> None:
        for secrets in (
            {"total_count": 0, "secrets": []},
            {"secrets": [{"name": "OTHER"}]},
            NOT_FOUND,
        ):
            self.assert_names(self.judge(environment(), MAIN_ONLY, secrets), "holds no secret")

    def test_a_missing_host_apply_keys_secret_is_reported(self) -> None:
        # The apply key alone is not enough: the per-host map must be held by the environment too,
        # so that no repository secret of that name is what the apply job reads.
        for secrets in (
            {"secrets": [{"name": "SSH_APPLY_KEY"}]},
            {"secrets": [{"name": "SSH_APPLY_KEY"}, {"name": "ANSIBLE_HOST_CHECK_KEYS"}]},
        ):
            findings = self.judge(environment(), MAIN_ONLY, secrets)
            self.assert_names(findings, "holds no secret ssh_host_apply_keys")
            self.assertFalse(any("holds no secret ssh_apply_key" in f for f in findings), findings)

    def test_the_apply_keys_are_found_whatever_their_case(self) -> None:
        for apply_key, host_keys in (
            ("ssh_apply_key", "ssh_host_apply_keys"),
            ("SSH_APPLY_KEY", "SSH_HOST_APPLY_KEYS"),
            ("Ssh_Apply_Key", "Ssh_Host_Apply_Keys"),
        ):
            secrets = {"secrets": [{"name": apply_key}, {"name": host_keys}]}
            self.assertEqual([], self.judge(environment(), MAIN_ONLY, secrets))

    def test_unlisted_secrets_are_not_judged(self) -> None:
        self.assertEqual([], self.judge(environment(), MAIN_ONLY, None))

    def test_an_answer_of_the_wrong_shape_is_not_ready(self) -> None:
        odd_answers: list[object] = [None, "ok", [], 3]
        for odd in odd_answers:
            self.assertNotEqual([], self.judge(odd, odd, odd))


class SwitchedOnEnvironmentTests(unittest.TestCase):
    """Switched on, ansible-hosts must not make a routine release wait.

    The wait for the owner is release-approval's alone.

    The owner removes the App's rule (and any reviewer rule) from ansible-hosts in the hour of the
    merge; until then the probe is red, and a rule left there is a finding.
    """

    def judge(
        self,
        described: object,
        policies: object = MAIN_ONLY,
        secrets: object | None = WITH_KEY,
        rules: object | None = None,
    ) -> list[str]:
        return check_delivery.environment_findings(
            "ansible-hosts", described, policies, secrets, rules, delivery_enabled=True
        )

    def no_wait(self) -> dict[str, object]:
        """Return the environment as it must be switched on: no reviewer rule, branch rule on."""
        described = environment()
        described["protection_rules"] = [{"id": 2, "type": "branch_policy"}]
        return described

    def assert_names(self, findings: list[str], mechanism: str) -> None:
        self.assertTrue(
            any(mechanism in finding for finding in findings),
            f"no finding names {mechanism!r}: {findings}",
        )

    def test_the_no_wait_environment_is_ready(self) -> None:
        self.assertEqual([], self.judge(self.no_wait(), rules=NO_PROTECTION_RULES))

    def test_a_reviewer_rule_left_on_is_a_finding(self) -> None:
        # A routine release would wait for an approval nobody gives.
        self.assert_names(
            self.judge(environment(), rules=NO_PROTECTION_RULES),
            "still has a required reviewers rule: routine releases would wait for nobody",
        )

    def test_the_app_rule_left_on_is_a_finding(self) -> None:
        self.assert_names(
            self.judge(self.no_wait(), rules=protection_rules()),
            "enabled custom protection rule of the branchleft-reviewer app",
        )

    def test_any_other_enabled_custom_rule_is_a_finding(self) -> None:
        self.assert_names(
            self.judge(self.no_wait(), rules=protection_rules(slug="another-app")),
            "enabled custom protection rule of the another-app app",
        )

    def test_a_disabled_custom_rule_is_ready(self) -> None:
        self.assertEqual([], self.judge(self.no_wait(), rules=protection_rules(enabled=False)))

    def test_a_wait_timer_is_a_finding_whatever_its_length(self) -> None:
        # A timer holds a routine release as a reviewer would, so a zero timer is no exception.
        for minutes in (0, 5):
            with self.subTest(minutes=minutes):
                described = self.no_wait()
                described["protection_rules"] = [
                    {"id": 2, "type": "branch_policy"},
                    {"id": 3, "type": "wait_timer", "wait_timer": minutes},
                ]
                self.assert_names(
                    self.judge(described, rules=NO_PROTECTION_RULES),
                    "still has a wait timer: routine releases would wait for nobody",
                )

    def test_a_second_page_of_any_answer_is_a_finding(self) -> None:
        # total_count says more than the list holds: an entry on page two is unread.
        more = {"total_count": 2, "branch_policies": MAIN_ONLY["branch_policies"]}
        rules = protection_rules()
        rules["total_count"] = 2
        secrets = {"total_count": 3, "secrets": WITH_KEY["secrets"]}
        self.assert_names(
            self.judge(self.no_wait(), policies=more, rules=NO_PROTECTION_RULES), "a second page"
        )
        self.assert_names(self.judge(self.no_wait(), rules=rules), "a second page")
        self.assert_names(
            self.judge(self.no_wait(), secrets=secrets, rules=NO_PROTECTION_RULES), "a second page"
        )

    def test_unreadable_protection_answers_are_findings_never_passes(self) -> None:
        odd_answers: list[object] = [
            None,
            NOT_FOUND,
            [],
            "ok",
            {"custom_deployment_protection_rules": "branchleft-reviewer"},
            {"custom_deployment_protection_rules": [{"enabled": "true", "app": {}}]},
            {"custom_deployment_protection_rules": [{"app": {"slug": "x"}}]},
            {"custom_deployment_protection_rules": [3]},
        ]
        for rules in odd_answers:
            with self.subTest(rules=rules):
                self.assertNotEqual([], self.judge(self.no_wait(), rules=rules))

    def test_an_unreadable_environment_rules_list_is_a_finding(self) -> None:
        described = self.no_wait()
        described["protection_rules"] = "branch_policy"
        self.assert_names(
            self.judge(described, rules=NO_PROTECTION_RULES), "has no readable protection rules"
        )

    def test_the_bypass_and_main_only_still_judged(self) -> None:
        described = self.no_wait()
        described["can_admins_bypass"] = False
        self.assert_names(
            self.judge(described, rules=NO_PROTECTION_RULES), "does not let administrators bypass"
        )
        self.assert_names(
            self.judge(self.no_wait(), NOT_FOUND, rules=NO_PROTECTION_RULES),
            "no branch policy list",
        )

    def test_the_same_answer_as_ruled_before_is_not_ready_now(self) -> None:
        # Judged with the switch off, the reviewer rule passes; switched on, it is a finding.
        off = check_delivery.environment_findings(
            "ansible-hosts",
            environment(),
            MAIN_ONLY,
            WITH_KEY,
            NO_PROTECTION_RULES,
            delivery_enabled=False,
        )
        self.assertEqual([], off)
        self.assertNotEqual([], self.judge(environment(), rules=NO_PROTECTION_RULES))


class CommandLineTests(unittest.TestCase):
    """The command exits 1 on a finding and 0 on none, and prints what it found."""

    def run_main(self, argv: list[str], *, switched_on: bool | None = False) -> tuple[int, str]:
        """Run the command; ``switched_on`` sets the switch, or None reads the real one."""
        output = io.StringIO()
        patch = (
            contextlib.nullcontext()
            if switched_on is None
            else mock.patch.object(release_steps, "DELIVERY_ENABLED", switched_on)
        )
        with patch, contextlib.redirect_stdout(output):
            status = check_delivery.main(argv)
        return status, output.getvalue()

    def write(self, directory: Path, name: str, document: object) -> Path:
        path = directory / name
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def test_the_committed_caller_passes(self) -> None:
        status, output = self.run_main(["caller"], switched_on=None)
        self.assertEqual(0, status)
        self.assertIn("0 finding(s)", output)

    def test_a_protected_environment_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            where = Path(directory)
            args = [
                "environment",
                "--environment",
                str(self.write(where, "e.json", environment())),
                "--policies",
                str(self.write(where, "p.json", MAIN_ONLY)),
                "--secrets",
                str(self.write(where, "s.json", WITH_KEY)),
            ]
            status, output = self.run_main(args)
        self.assertEqual(0, status)
        self.assertIn("0 finding(s)", output)

    def environment_args(self, where: Path, rules: object | None) -> list[str]:
        """Return the arguments for the environment as ruled now: reviewers rule off."""
        described = environment()
        described["protection_rules"] = [{"id": 2, "type": "branch_policy"}]
        args = [
            "environment",
            "--environment",
            str(self.write(where, "e.json", described)),
            "--policies",
            str(self.write(where, "p.json", MAIN_ONLY)),
            "--secrets",
            str(self.write(where, "s.json", WITH_KEY)),
        ]
        if rules is not None:
            args += ["--protection-rules", str(self.write(where, "r.json", rules))]
        return args

    def test_the_app_rule_alone_passes_from_the_command_line(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            status, output = self.run_main(
                self.environment_args(Path(directory), protection_rules())
            )
        self.assertEqual(0, status, output)
        self.assertIn("0 finding(s)", output)

    def test_no_rule_at_all_fails_from_the_command_line(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            status, output = self.run_main(
                self.environment_args(Path(directory), NO_PROTECTION_RULES)
            )
        self.assertEqual(1, status)
        self.assertIn("the apply would not wait", output)

    def test_unlisted_protection_rules_fail_and_say_so(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            status, output = self.run_main(self.environment_args(Path(directory), None))
        self.assertEqual(1, status)
        self.assertIn("the apply would not wait", output)
        self.assertIn("the protection rules were not listed", output)

    def test_a_missing_environment_fails_and_says_so(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            where = Path(directory)
            args = [
                "environment",
                "--environment",
                str(self.write(where, "e.json", NOT_FOUND)),
                "--policies",
                str(self.write(where, "p.json", NOT_FOUND)),
            ]
            status, output = self.run_main(args)
        self.assertEqual(1, status)
        self.assertIn("FAIL environment ansible-hosts was not returned", output)
        self.assertIn("the secrets were not listed", output)

    def test_an_unreadable_answer_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            where = Path(directory)
            broken = where / "e.json"
            broken.write_text("not json", encoding="utf-8")
            args = [
                "environment",
                "--environment",
                str(broken),
                "--policies",
                str(self.write(where, "p.json", MAIN_ONLY)),
            ]
            status, output = self.run_main(args)
        self.assertEqual(1, status)
        self.assertIn("e.json cannot be read as JSON", output)

    def test_switched_on_with_no_wait_passes_from_the_command_line(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            status, output = self.run_main(
                self.environment_args(Path(directory), NO_PROTECTION_RULES), switched_on=True
            )
        self.assertEqual(0, status, output)
        self.assertIn("0 finding(s)", output)

    def test_switched_on_with_the_app_rule_left_fails_from_the_command_line(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            status, output = self.run_main(
                self.environment_args(Path(directory), protection_rules()), switched_on=True
            )
        self.assertEqual(1, status)
        self.assertIn("routine releases would wait for nobody", output)


LINT_COMMANDS = {
    "mypy": r'bin/mypy" (.*)$',
    "ruff check": r'bin/ruff" check (.*)$',
    "ruff format --check": r'bin/ruff" format --check (.*)$',
}


class LintPathsTests(unittest.TestCase):
    def test_the_pull_request_lint_checks_the_delivery_paths(self) -> None:
        document, problem = load_yaml(WORKFLOWS / "ansible.yml")
        self.assertIsNone(problem)
        steps = mutable(mutable(mutable(document)["jobs"])["lint"])["steps"]
        if not isinstance(steps, list):
            self.fail("the lint job has no list of steps")
        for label, pattern in LINT_COMMANDS.items():
            found: list[str] = []
            for step in steps:
                run = step.get("run") if isinstance(step, dict) else None
                match = re.search(pattern, run) if isinstance(run, str) else None
                if match is not None:
                    found.append(match.group(1))
            self.assertEqual(
                [check_delivery.PYTHON_PATHS],
                found,
                f"the lint job's {label} step must check exactly {check_delivery.PYTHON_PATHS!r}",
            )


if __name__ == "__main__":
    unittest.main()
