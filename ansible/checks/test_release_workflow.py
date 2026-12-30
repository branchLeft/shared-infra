"""Tests for the rules check_delivery.py holds .github/workflows/release.yml to.

The committed workflow has no finding. Each sabotage test breaks one mechanism of it in a copy,
requires the check to go red naming that mechanism, and requires the unbroken copy to be green:
red, then green. The suite runs in the checks leg of ansible.yml.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import re
import shutil
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import cast
from unittest import mock

import check_delivery
import release_steps
from check_pins import load_yaml

ROOT = check_delivery.REPO_ROOT
WORKFLOWS = ROOT / ".github" / "workflows"
COMMITTED_PINS = check_delivery.read_pins(ROOT / check_delivery.RELEASE)
Change = Callable[[dict[str, object]], None]


def mapping(value: object) -> dict[str, object]:
    """Return ``value`` itself when it is a mapping; raises TypeError otherwise.

    Raises:
        TypeError: ``value`` is not a mapping.
    """
    if not isinstance(value, dict):
        raise TypeError(type(value).__name__)
    return value


def listing(value: object) -> list[object]:
    """Return ``value`` itself when it is a list; raises TypeError otherwise.

    Raises:
        TypeError: ``value`` is not a list.
    """
    if not isinstance(value, list):
        raise TypeError(type(value).__name__)
    return value


def folded(value: object) -> str:
    """Return the condition ``value`` with its spaces folded; raises TypeError if not a string.

    Raises:
        TypeError: ``value`` is not a string.
    """
    if not isinstance(value, str):
        raise TypeError(type(value).__name__)
    return " ".join(value.split())


def set_key(name: str, key: str, value: object) -> Change:
    """Return a change that sets ``key`` of job ``name`` to ``value``."""

    def change(document: dict[str, object]) -> None:
        job(document, name)[key] = value

    return change


def remove_key(name: str, key: str) -> Change:
    """Return a change that removes ``key`` from job ``name``."""

    def change(document: dict[str, object]) -> None:
        job(document, name).pop(key)

    return change


def committed() -> dict[str, object]:
    """Return a fresh copy of the release workflow as committed.

    Raises:
        OSError: it cannot be read as YAML.
    """
    document, problem = load_yaml(ROOT / check_delivery.RELEASE)
    if problem is not None:
        raise OSError(problem)
    return copy.deepcopy(mapping(document))


def job(document: dict[str, object], name: str) -> dict[str, object]:
    """Return the job ``name`` of ``document``."""
    return mapping(mapping(document["jobs"])[name])


def step_running(document: dict[str, object], name: str, run: str) -> dict[str, object]:
    """Return the step of job ``name`` that runs ``run``.

    Raises:
        LookupError: no step runs it.
    """
    for step in listing(job(document, name)["steps"]):
        if mapping(step).get("run") == run:
            return mapping(step)
    message = f"{name} runs no {run}"
    raise LookupError(message)


class ReleaseWorkflowTests(unittest.TestCase):
    """The release workflow as committed is green; each break of it is named."""

    def setUp(self) -> None:
        self.others, problems = check_delivery.environments_used(WORKFLOWS, check_delivery.CALLERS)
        self.assertEqual([], problems)

    def findings(self, change: Change | None = None) -> list[str]:
        document = committed()
        if change is not None:
            change(document)
        return check_delivery.release_findings(document, self.others, COMMITTED_PINS)

    def assert_red(self, change: Change, mechanism: str) -> None:
        found = self.findings(change)
        self.assertTrue(
            any(mechanism in finding for finding in found),
            f"no finding names {mechanism!r}: {found}",
        )

    def test_the_workflow_as_committed_has_no_finding(self) -> None:
        self.assertEqual([], check_delivery.check_release(ROOT))
        self.assertEqual([], self.findings())

    def test_the_caller_command_reads_both_workflows(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = check_delivery.main(["caller"])
        self.assertEqual(0, status)
        self.assertIn("0 finding(s)", output.getvalue())

    def test_the_calls_carry_on_past_a_failed_host(self) -> None:
        # Owner ruling, 18 Dec: a failed host does not hold the others back. The
        # setting is the boolean true in both calls, with skip-failed-hosts.
        document = committed()
        for name in ("deliver", "deliver-held"):
            given = mapping(job(document, name)["with"])
            self.assertIs(True, given["continue-past-failed-apply"], name)
            self.assertIs(True, given["skip-failed-hosts"], name)

    def test_sabotage_a_call_that_stops_at_a_failed_host_is_red(self) -> None:
        for name in ("deliver", "deliver-held"):

            def false(document: dict[str, object], name: str = name) -> None:
                mapping(job(document, name)["with"])["continue-past-failed-apply"] = False

            def missing(document: dict[str, object], name: str = name) -> None:
                mapping(job(document, name)["with"]).pop("continue-past-failed-apply")

            self.assert_red(false, "with.continue-past-failed-apply of job")
            self.assert_red(missing, "with.continue-past-failed-apply of job")
        self.assertEqual([], self.findings())

    # ---- sabotage: the order of the jobs ---------------------------------------------------

    def test_sabotage_needs_dropped_on_approve(self) -> None:
        for dropped in ("deliver", "decide"):

            def change(document: dict[str, object], dropped: str = dropped) -> None:
                needs = job(document, "approve")["needs"]
                needs = listing(needs)
                needs.remove(dropped)

            self.assert_red(change, "job approve must need exactly")
        self.assert_red(remove_key("approve", "needs"), "job approve must need exactly")
        self.assertEqual([], self.findings())

    def test_sabotage_a_job_that_does_not_wait_for_its_gate(self) -> None:
        self.assert_red(
            set_key("deliver-held", "needs", ["decide", "deliver"]),
            "job deliver-held must need exactly",
        )
        self.assert_red(
            set_key("cut", "needs", ["decide"]),
            "job cut must need exactly",
        )
        self.assertEqual([], self.findings())

    def test_sabotage_deliver_held_runs_when_approve_was_skipped(self) -> None:
        skipped = "always() && " + check_delivery.SWITCH_ON
        for condition in (
            skipped,
            "needs.decide.outputs.switch == 'on'",
            "!cancelled() && needs.decide.outputs.switch == 'on'",
            "needs.decide.outputs.switch == 'on' && needs.approve.result != 'failure'",
            "needs.decide.outputs.switch == 'on' && (needs.approve.result == 'success' || true)",
        ):
            self.assert_red(
                set_key("deliver-held", "if", condition),
                "the condition of job deliver-held",
            )
        self.assert_red(remove_key("deliver-held", "if"), "the condition of job")
        self.assertEqual([], self.findings())

    def test_sabotage_approve_asks_when_it_should_not(self) -> None:
        # Each fragment of its condition is one reason it may not run: by night, with no held host,
        # after a red routine call, or when nothing waiting would change.
        wanted = check_delivery.RELEASE_CONDITIONS["approve"]
        for fragment in wanted:

            def change(document: dict[str, object], fragment: str = fragment) -> None:
                condition = job(document, "approve")["if"]
                condition = folded(condition)
                job(document, "approve")["if"] = condition.replace(fragment, "true")

            self.assert_red(change, "the condition of job approve must say")
        self.assertEqual([], self.findings())

    # ---- sabotage: an empty only-hosts means every host ------------------------------------

    def test_sabotage_an_empty_only_hosts(self) -> None:
        for name in check_delivery.CALL_JOBS:
            for value in ("", None, "${{ needs.decide.outputs.nothing }}", "all"):

                def change(
                    document: dict[str, object], name: str = name, value: object = value
                ) -> None:
                    mapping(job(document, name)["with"])["only-hosts"] = value

                self.assert_red(change, f"job {name} must pass only-hosts")

            def remove(document: dict[str, object], name: str = name) -> None:
                mapping(job(document, name)["with"]).pop("only-hosts")

            self.assert_red(remove, f"job {name} must pass only-hosts")
        self.assertEqual([], self.findings())

    def test_sabotage_the_two_calls_swapped_lists(self) -> None:
        def swap(document: dict[str, object]) -> None:
            mapping(job(document, "deliver")["with"])["only-hosts"] = (
                "${{ needs.decide.outputs.held_only }}"
            )

        self.assert_red(swap, "job deliver must pass only-hosts")
        self.assertEqual([], self.findings())

    # ---- sabotage: the approve job names no secret -----------------------------------------

    def test_sabotage_the_approve_job_names_a_secret(self) -> None:
        def in_env(document: dict[str, object]) -> None:
            step = step_running(document, "approve", release_steps_run("approve"))
            mapping(step["env"])["EXTRA"] = "${{ secrets.SSH_APPLY_KEY }}"

        def inherited(document: dict[str, object]) -> None:
            job(document, "approve")["secrets"] = "inherit"

        def whole_context(document: dict[str, object]) -> None:
            step = step_running(document, "approve", release_steps_run("approve"))
            mapping(step["env"])["EXTRA"] = "${{ toJSON(secrets) }}"

        def the_token_as_a_secret(document: dict[str, object]) -> None:
            step = step_running(document, "approve", release_steps_run("approve"))
            mapping(step["env"])["GH_TOKEN"] = "${{ " + "secrets.GITHUB_TOKEN }}"

        self.assert_red(in_env, "job approve names 'secrets.SSH_APPLY_KEY'")
        self.assert_red(inherited, "job approve has secrets")
        self.assert_red(whole_context, "job approve names 'secrets'")
        self.assert_red(the_token_as_a_secret, "job approve names 'secrets.GITHUB_TOKEN'")
        self.assertEqual([], self.findings())

    def test_sabotage_decide_holds_a_secret(self) -> None:
        def add(document: dict[str, object]) -> None:
            step = step_running(document, "decide", release_steps_run("decide"))
            mapping(step["env"])["EXTRA"] = "${{ secrets.SSH_CHECK_KEY }}"

        self.assert_red(add, "job decide names 'secrets.SSH_CHECK_KEY'")
        self.assertEqual([], self.findings())

    def test_sabotage_cut_names_a_secret_that_is_not_its_own(self) -> None:
        def add(document: dict[str, object]) -> None:
            step = step_running(document, "cut", release_steps_run("cut"))
            mapping(step["env"])["EXTRA"] = "${{ secrets.SSH_APPLY_KEY }}"

        def another_key(document: dict[str, object]) -> None:
            for step in listing(job(document, "cut")["steps"]):
                if str(mapping(step).get("uses", "")).startswith(
                    "actions/create-github-app-token@"
                ):
                    mapping(mapping(step)["with"])["private-key"] = (
                        "${{ secrets.PAGER_APP_PRIVATE_KEY }}"
                    )

        self.assert_red(add, "job cut names 'secrets.SSH_APPLY_KEY'")
        self.assert_red(another_key, "the token step of job cut must pass private-key")
        self.assertEqual([], self.findings())

    def test_sabotage_the_app_id_is_a_secret_or_another_number(self) -> None:
        for value in (
            "${{ secrets.RELEASE_APP_ID }}",
            "${{ vars.RELEASE_APP_ID }}",
            "6125342",
            "",
        ):

            def change(document: dict[str, object], value: str = value) -> None:
                for step in listing(job(document, "cut")["steps"]):
                    if str(mapping(step).get("uses", "")).startswith(
                        "actions/create-github-app-token@"
                    ):
                        mapping(mapping(step)["with"])["app-id"] = value

            self.assert_red(change, "the token step of job cut must pass app-id")
        self.assertEqual([], self.findings())

    def test_sabotage_no_plain_refusal_when_the_key_is_not_set(self) -> None:
        def remove_check(document: dict[str, object]) -> None:
            steps = listing(job(document, "cut")["steps"])
            steps[:] = [s for s in steps if mapping(s).get("run") != check_delivery.KEY_RUN]

        def check_after_mint(document: dict[str, object]) -> None:
            steps = listing(job(document, "cut")["steps"])
            index = next(
                i for i, s in enumerate(steps) if mapping(s).get("run") == check_delivery.KEY_RUN
            )
            steps.append(steps.pop(index))

        def key_value_passed(document: dict[str, object]) -> None:
            step = step_running(document, "cut", check_delivery.KEY_RUN)
            mapping(step["env"])["KEY_SET"] = "${{ secrets.RELEASE_APP_PRIVATE_KEY }}"

        self.assert_red(remove_check, "job cut must run")
        self.assert_red(check_after_mint, "job cut must run")
        self.assert_red(key_value_passed, "the key check of job cut must pass KEY_SET")
        self.assertEqual([], self.findings())

    def test_sabotage_a_call_passes_a_secret_it_should_not(self) -> None:
        def inherit(document: dict[str, object]) -> None:
            job(document, "deliver")["secrets"] = "inherit"

        def extra(document: dict[str, object]) -> None:
            mapping(job(document, "deliver-held")["secrets"])["ssh_extra"] = "${{ secrets.X }}"

        self.assert_red(inherit, "secrets: inherit")
        self.assert_red(extra, "secrets passes ssh_extra")
        self.assertEqual([], self.findings())

    # ---- sabotage: another environment named -----------------------------------------------

    def test_sabotage_another_environment_named(self) -> None:
        def approve_in_hosts(document: dict[str, object]) -> None:
            job(document, "approve")["environment"] = "ansible-hosts"

        def approve_in_production(document: dict[str, object]) -> None:
            job(document, "approve")["environment"] = "production"

        def approve_in_mapping(document: dict[str, object]) -> None:
            job(document, "approve")["environment"] = {"name": "production-mail"}

        def decide_in_an_environment(document: dict[str, object]) -> None:
            job(document, "decide")["environment"] = "ansible-plan"

        def cut_in_approval(document: dict[str, object]) -> None:
            job(document, "cut")["environment"] = "release-approval"

        def call_in_pulumi(document: dict[str, object]) -> None:
            mapping(job(document, "deliver")["with"])["environment"] = "production"

        def plan_in_apply(document: dict[str, object]) -> None:
            mapping(job(document, "deliver-held")["with"])["plan-environment"] = "ansible-hosts"

        self.assert_red(
            approve_in_hosts, "job approve must run in the environment release-approval"
        )
        self.assert_red(approve_in_production, "job approve must run in the environment")
        self.assert_red(approve_in_mapping, "job approve must run in the environment")
        self.assert_red(approve_in_mapping, "names the environment 'production-mail'")
        self.assert_red(decide_in_an_environment, "job decide names the environment")
        self.assert_red(cut_in_approval, "job cut must run in the environment release-cut")
        self.assert_red(call_in_pulumi, "with.environment of job deliver must be")
        self.assert_red(call_in_pulumi, "names the environment 'production'")
        self.assert_red(plan_in_apply, "with.plan-environment of job deliver-held must be")
        self.assertEqual([], self.findings())

    def test_sabotage_another_workflow_names_a_release_environment(self) -> None:
        for name in ("release-approval", "release-cut", "ansible-hosts", "Release-Cut"):
            others = self.others | {name}
            found = check_delivery.release_findings(committed(), others, COMMITTED_PINS)
            self.assertTrue(
                any("another workflow also runs in the environment" in item for item in found),
                f"{name}: {found}",
            )
        self.assertEqual([], self.findings())

    def test_the_other_workflows_do_not_name_the_release_environments(self) -> None:
        claimed = {name.casefold() for name in check_delivery.CLAIMED_ENVIRONMENTS}
        self.assertEqual(set(), {name.casefold() for name in self.others} & claimed)

    # ---- sabotage: the switch and the target -----------------------------------------------

    def test_sabotage_a_job_that_runs_with_the_switch_off(self) -> None:
        for name in ("deliver", "approve", "deliver-held", "cut", "cut-held"):

            def change(document: dict[str, object], name: str = name) -> None:
                condition = job(document, name)["if"]
                condition = folded(condition)
                job(document, name)["if"] = condition.replace(check_delivery.SWITCH_ON, "true")

            self.assert_red(change, f"the condition of job {name} must say")
        self.assertEqual([], self.findings())

    def test_sabotage_the_target_is_not_the_commit_of_the_run(self) -> None:
        for name, run in (
            ("decide", "decide"),
            ("approve", "approve"),
            ("cut", "cut"),
            ("cut-held", "cut-held"),
        ):
            for target in (
                "main",
                "${{ github.ref }}",
                "${{ github.event.repository.default_branch }}",
            ):

                def change(
                    document: dict[str, object],
                    name: str = name,
                    run: str = run,
                    target: str = target,
                ) -> None:
                    step = step_running(document, name, release_steps_run(run))
                    mapping(step["env"])["TARGET"] = target

                self.assert_red(change, f"a step of job {name} sets TARGET to {target!r}")

            def missing(document: dict[str, object], name: str = name, run: str = run) -> None:
                step = step_running(document, name, release_steps_run(run))
                mapping(step["env"]).pop("TARGET")

            self.assert_red(missing, f"the {name} step must pass TARGET")
        self.assertEqual([], self.findings())

    def test_sabotage_no_fetch_of_main_and_the_tags(self) -> None:
        for name in ("decide", "cut", "cut-held"):

            def change(document: dict[str, object], name: str = name) -> None:
                steps = mapping(job(document, name))["steps"]
                steps = listing(steps)
                steps[:] = [s for s in steps if mapping(s).get("run") != check_delivery.FETCH_RUN]

            self.assert_red(change, f"job {name} must fetch main and every host tag")
        self.assertEqual([], self.findings())

    # ---- sabotage: what may start it and what it may run -----------------------------------

    def test_sabotage_a_trigger_that_is_not_a_push_to_main_and_a_dispatch(self) -> None:
        def pull_request(document: dict[str, object]) -> None:
            mapping(document["on"])["pull_request"] = {}

        def schedule(document: dict[str, object]) -> None:
            mapping(document["on"])["schedule"] = [{"cron": "30 8 * * *"}]

        def push_with_a_path(document: dict[str, object]) -> None:
            mapping(document["on"])["push"] = {"branches": ["main"], "paths": ["ansible/**"]}

        def push_to_another_branch(document: dict[str, object]) -> None:
            mapping(document["on"])["push"] = {"branches": ["dev"]}

        def optional_expedite(document: dict[str, object]) -> None:
            dispatch = mapping(mapping(document["on"])["workflow_dispatch"])
            mapping(mapping(dispatch["inputs"])["expedite"])["required"] = False

        def no_expedite(document: dict[str, object]) -> None:
            mapping(document["on"])["workflow_dispatch"] = {}

        def extra_input(document: dict[str, object]) -> None:
            dispatch = mapping(mapping(document["on"])["workflow_dispatch"])
            mapping(dispatch["inputs"])["hosts"] = {"type": "string"}

        self.assert_red(
            pull_request, "on must be the push, the schedule and workflow_dispatch alone"
        )
        self.assert_red(schedule, "on.schedule must be exactly the backstop crons")
        self.assert_red(push_with_a_path, "on.push must name the branch main alone")
        self.assert_red(push_to_another_branch, "on.push must name the branch main alone")
        self.assert_red(optional_expedite, "the expedite input must be a required string")
        self.assert_red(no_expedite, "on.workflow_dispatch must take the one input expedite")
        self.assert_red(extra_input, "on.workflow_dispatch must take the one input expedite")
        self.assertEqual([], self.findings())

    def test_sabotage_a_workflow_level_concurrency_group(self) -> None:
        def add(document: dict[str, object]) -> None:
            document["concurrency"] = {"group": "release", "cancel-in-progress": True}

        def on_a_call(document: dict[str, object]) -> None:
            job(document, "deliver")["concurrency"] = {"group": "release"}

        self.assert_red(add, "the workflow has concurrency, which is not allowed")
        self.assert_red(on_a_call, "job deliver has a concurrency group")
        self.assertEqual([], self.findings())

    def test_sabotage_decide_must_hold_its_group_and_never_cancel(self) -> None:
        decide = "job decide must hold the group release-decide with cancel-in-progress: false"
        self.assert_red(remove_key("decide", "concurrency"), decide)
        self.assert_red(
            set_key("decide", "concurrency", {"group": "release-decide"}),
            decide,
        )
        self.assert_red(
            set_key(
                "decide", "concurrency", {"group": "release-decide", "cancel-in-progress": True}
            ),
            decide,
        )
        self.assert_red(
            set_key("decide", "concurrency", {"group": "release-cut", "cancel-in-progress": False}),
            "job decide must hold the group release-decide",
        )
        self.assertEqual([], self.findings())

    def test_sabotage_approve_must_hold_its_group_and_cancel_an_older_waiting_one(self) -> None:
        approve = "job approve must hold the group release-approve with cancel-in-progress: true"
        self.assert_red(remove_key("approve", "concurrency"), approve)
        self.assert_red(
            set_key("approve", "concurrency", {"group": "release-approve"}),
            approve,
        )
        self.assert_red(
            set_key(
                "approve", "concurrency", {"group": "release-approve", "cancel-in-progress": False}
            ),
            approve,
        )
        self.assert_red(
            set_key(
                "approve", "concurrency", {"group": "release-decide", "cancel-in-progress": True}
            ),
            "job approve must hold the group release-approve",
        )
        self.assertEqual([], self.findings())

    def test_sabotage_no_job_that_changes_a_host_may_be_cancelled(self) -> None:
        cancelling = {"group": "release-x", "cancel-in-progress": True}

        def top(document: dict[str, object]) -> None:
            document["concurrency"] = {"group": "release", "cancel-in-progress": True}

        self.assert_red(top, "the workflow has cancel-in-progress: true")
        for name in ("deliver", "deliver-held", "cut", "cut-held"):
            self.assert_red(
                set_key(name, "concurrency", cancelling),
                f"job {name} has cancel-in-progress: true",
            )
        self.assertEqual([], self.findings())

    def test_sabotage_an_expression_inside_a_script(self) -> None:
        def change(document: dict[str, object]) -> None:
            step_running(document, "decide", release_steps_run("decide"))["run"] = (
                "python3 ansible/checks/release_steps.py decide ${{ github.sha }}"
            )

        self.assert_red(change, "expands an expression inside a script")
        self.assertEqual([], self.findings())

    def test_sabotage_a_command_that_is_not_one_of_the_three(self) -> None:
        def change(document: dict[str, object]) -> None:
            steps = mapping(job(document, "approve"))["steps"]
            steps = listing(steps)
            steps.append({"name": "More", "run": "echo hello"})

        self.assert_red(change, "which is not one of the commands release.yml may run")
        self.assertEqual([], self.findings())

    def test_sabotage_a_step_that_may_skip_or_fail_quietly(self) -> None:
        for key, value in (("if", "false"), ("continue-on-error", True)):

            def change(document: dict[str, object], key: str = key, value: object = value) -> None:
                step_running(document, "cut", release_steps_run("cut"))[key] = value

            self.assert_red(change, f"a step of job cut has {key}")
        self.assertEqual([], self.findings())

    def test_sabotage_an_action_that_is_not_pinned_to_a_commit(self) -> None:
        for uses in (
            "actions/checkout@v7",
            "actions/checkout@main",
            "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
            "someone/else@3d3c42e5aac5ba805825da76410c181273ba90b1",
        ):

            def change(document: dict[str, object], uses: str = uses) -> None:
                first = listing(job(document, "decide")["steps"])[0]
                mapping(first)["uses"] = uses

            self.assert_red(change, "a step of job decide uses")
        self.assertEqual([], self.findings())

    def test_sabotage_a_checkout_that_keeps_the_token(self) -> None:
        def change(document: dict[str, object]) -> None:
            first = listing(job(document, "approve")["steps"])[0]
            mapping(mapping(first)["with"])["persist-credentials"] = True

        self.assert_red(change, "the checkout of job approve must set persist-credentials: false")
        self.assertEqual([], self.findings())

    def test_sabotage_a_wider_token(self) -> None:
        def top(document: dict[str, object]) -> None:
            document["permissions"] = {"contents": "write"}

        def decide(document: dict[str, object]) -> None:
            mapping(job(document, "decide")["permissions"])["issues"] = "write"

        def approve(document: dict[str, object]) -> None:
            mapping(job(document, "approve")["permissions"])["actions"] = "write"

        def missing(document: dict[str, object]) -> None:
            job(document, "cut").pop("permissions")

        self.assert_red(top, "permissions must be exactly contents: read")
        self.assert_red(decide, "job decide must have exactly the permissions")
        self.assert_red(approve, "job approve must have exactly the permissions")
        self.assert_red(missing, "job cut must have exactly the permissions")
        self.assertEqual([], self.findings())

    # ---- sabotage: the two calls -----------------------------------------------------------

    def test_sabotage_a_pin_that_is_not_an_exact_released_tag_of_v1_7_0_or_later(self) -> None:
        base = "branchLeft/github-workflows/.github/workflows/ansible-gated-apply.yml@"
        for tag in ("v1.6.0", "main", "v1", "0d8ff34"):
            self.assert_red(
                set_key("deliver", "uses", base + tag),
                "job deliver must call ansible-gated-apply.yml at an exact tag",
            )
        self.assertEqual([], self.findings())

    def test_sabotage_a_call_that_does_not_keep_its_inputs(self) -> None:
        for key, value in (
            ("run-shards-on-delivery", True),
            ("skip-failed-hosts", False),
            ("continue-past-failed-apply", "true"),
            ("continue-past-failed-apply", False),
            ("push-playbook", "ansible/playbooks/other.yml"),
            ("role-directories", "roles/*"),
            ("dry-run", True),
        ):

            def change(document: dict[str, object], key: str = key, value: object = value) -> None:
                mapping(job(document, "deliver-held")["with"])[key] = value

            found = self.findings(change)
            self.assertTrue(
                any(key in finding for finding in found),
                f"no finding names {key}: {found}",
            )
        self.assertEqual([], self.findings())

    def test_the_demo1_calls_send_the_dns_token_under_its_one_name(self) -> None:
        # The demo1 DNS-01 token reaches the gated apply only if both calls pass the secret and the
        # name the receiver files it by.
        for name in check_delivery.CALL_JOBS:
            with self.subTest(job=name):
                call = job(committed(), name)
                self.assertEqual(
                    "demo1-dns-token",
                    mapping(call["with"]).get("push-delivery-name"),
                )
                self.assertEqual(
                    "${{ secrets.SSH_PUSH_DELIVERY }}",
                    mapping(call["secrets"]).get("ssh_push_delivery"),
                )

    def test_sabotage_a_job_or_a_key_that_is_not_in_the_design(self) -> None:
        def extra_job(document: dict[str, object]) -> None:
            mapping(document["jobs"])["notify"] = {"runs-on": "ubuntu-24.04"}

        def missing_job(document: dict[str, object]) -> None:
            mapping(document["jobs"]).pop("cut")

        def top_key(document: dict[str, object]) -> None:
            document["env"] = {"SWITCH": "on"}

        self.assert_red(extra_job, "jobs must be exactly")
        self.assert_red(missing_job, "jobs must be exactly")
        self.assert_red(top_key, "the workflow has env")
        self.assertEqual([], self.findings())

    def test_sabotage_cut_that_may_be_cancelled_mid_tag(self) -> None:
        def change(document: dict[str, object]) -> None:
            mapping(job(document, "cut")["concurrency"])["cancel-in-progress"] = True

        self.assert_red(change, "job cut must hold the group release-cut")
        self.assertEqual([], self.findings())

    def test_sabotage_a_token_that_can_write_more_than_contents(self) -> None:
        def change(document: dict[str, object]) -> None:
            for step in listing(job(document, "cut")["steps"]):
                if str(mapping(step).get("uses", "")).startswith(
                    "actions/create-github-app-token@"
                ):
                    mapping(mapping(step)["with"])["permission-workflows"] = "write"

        self.assert_red(change, "the token step of job cut has permission-workflows")
        self.assertEqual([], self.findings())

    # ---- sabotage: what decide hands on and what each step is given ------------------------

    def test_sabotage_the_outputs_of_decide_are_the_seven_and_each_its_own(self) -> None:
        def output(name: str) -> str:
            return "${{ steps.decide.outputs." + name + " }}"

        wrong: dict[str, dict[str, str] | None] = {
            "a dropped routine_only": {
                key: output(key)
                for key in ("switch", "changes", "window", "held_only", "held_hosts", "held_tags")
            },
            "changes mapped to switch": {
                key: output("switch" if key == "changes" else key)
                for key in check_delivery.DECIDE_OUTPUTS
            },
            "a mistyped routine_only": {
                key: output("routine_onyl" if key == "routine_only" else key)
                for key in check_delivery.DECIDE_OUTPUTS
            },
            "routine_only mapped to held_only": {
                key: output("held_only" if key == "routine_only" else key)
                for key in check_delivery.DECIDE_OUTPUTS
            },
            "held_only mapped to routine_only": {
                key: output("routine_only" if key == "held_only" else key)
                for key in check_delivery.DECIDE_OUTPUTS
            },
            "held_hosts rewired to held_only": {
                key: output("held_only" if key == "held_hosts" else key)
                for key in check_delivery.DECIDE_OUTPUTS
            },
            "the switch mapped to the window": {
                key: output("window" if key == "switch" else key)
                for key in check_delivery.DECIDE_OUTPUTS
            },
            "an extra output": {
                **{key: output(key) for key in check_delivery.DECIDE_OUTPUTS},
                "extra": output("extra"),
            },
            "no outputs": None,
        }
        for label, outputs in wrong.items():

            def change(document: dict[str, object], outputs: object = outputs) -> None:
                if outputs is None:
                    job(document, "decide").pop("outputs")
                else:
                    job(document, "decide")["outputs"] = outputs

            with self.subTest(label):
                self.assert_red(change, "job decide must hand on exactly these outputs")
        self.assertEqual([], self.findings())

    def test_sabotage_another_job_has_outputs(self) -> None:
        def change(document: dict[str, object]) -> None:
            job(document, "approve")["outputs"] = {"held": "${{ steps.x.outputs.y }}"}

        self.assert_red(change, "job approve has outputs, which is not allowed")
        self.assertEqual([], self.findings())

    def test_sabotage_a_step_is_given_a_value_that_is_not_its_own(self) -> None:
        held = "${{ needs.decide.outputs.held_hosts }}"
        settled = "${{ needs.deliver-held.outputs.settled_hosts }}"
        rewired: list[tuple[str, str, object]] = [
            ("approve", "HELD_HOSTS", "${{ needs.decide.outputs.held_only }}"),
            ("approve", "HELD_TAGS", held),
            ("approve", "HELD_HOSTS", "none"),
            ("cut", "SETTLED_ROUTINE", settled),
            ("cut", "SETTLED_ROUTINE", "${{ needs.deliver.outputs.unnamed_changing_hosts }}"),
            ("cut", "HELD_HOSTS", "${{ needs.decide.outputs.routine_only }}"),
            ("cut", "HELD_HOSTS", "none"),
            ("cut", "TAG_TOKEN", "${{ github.token }}"),
            ("cut", "GH_TOKEN", "${{ steps.app-token.outputs.token }}"),
            ("cut-held", "SETTLED_HELD", "${{ needs.deliver.outputs.settled_hosts }}"),
            ("cut-held", "HELD_HOSTS", "${{ needs.decide.outputs.held_hosts }}"),
            ("decide", "EVENT_NAME", "workflow_dispatch"),
            ("decide", "EXPEDITE", "scheduled"),
            ("decide", "RUN_ATTEMPT", "1"),
            ("decide", "GH_TOKEN", "${{ secrets.SSH_CHECK_KEY }}"),
        ]
        for name, key, value in rewired:

            def change(
                document: dict[str, object], name: str = name, key: str = key, value: object = value
            ) -> None:
                mapping(step_running(document, name, release_steps_run(name))["env"])[key] = value

            with self.subTest(f"{name} {key} -> {value}"):
                self.assert_red(change, f"the step running {release_steps_run(name)!r}")
        self.assertEqual([], self.findings())

    def test_sabotage_a_step_loses_or_gains_a_value(self) -> None:
        for name, key in (
            ("approve", "HELD_TAGS"),
            ("cut", "HELD_HOSTS"),
            ("cut-held", "HELD_HOSTS"),
            ("decide", "RUN_ATTEMPT"),
        ):

            def drop(document: dict[str, object], name: str = name, key: str = key) -> None:
                mapping(step_running(document, name, release_steps_run(name))["env"]).pop(key)

            def add(document: dict[str, object], name: str = name) -> None:
                mapping(step_running(document, name, release_steps_run(name))["env"])["EXTRA"] = "x"

            self.assert_red(drop, f"the step running {release_steps_run(name)!r}")
            self.assert_red(add, f"the step running {release_steps_run(name)!r}")
        self.assertEqual([], self.findings())

    def test_sabotage_the_token_step_is_given_another_owner_or_repository(self) -> None:
        for key, value in (
            ("owner", "someone-else"),
            ("repositories", "other-repo"),
            ("repositories", "${{ github.repository }}"),
        ):

            def change(document: dict[str, object], key: str = key, value: str = value) -> None:
                for name in ("cut", "cut-held"):
                    for step in listing(job(document, name)["steps"]):
                        if str(mapping(step).get("uses", "")).startswith(
                            "actions/create-github-app-token@"
                        ):
                            mapping(mapping(step)["with"])[key] = value

            self.assert_red(change, f"the token step of job cut must pass {key}")
        self.assertEqual([], self.findings())

    # ---- sabotage: the conditions are exact ------------------------------------------------

    def test_sabotage_a_condition_is_negated_or_rewritten(self) -> None:
        for name in ("deliver", "approve", "deliver-held", "cut", "cut-held"):
            wanted = check_delivery.RELEASE_IF[name]
            for label, rewritten in (
                ("negated", f"!({wanted})"),
                ("or true", f"({wanted}) || true"),
                ("switch only", check_delivery.SWITCH_ON),
                ("true", "true"),
                ("extra clause", f"{wanted} && needs.decide.outputs.window == 'night'"),
            ):
                with self.subTest(f"{name} {label}"):
                    self.assert_red(
                        set_key(name, "if", rewritten),
                        f"the condition of job {name} must be exactly",
                    )
        self.assertEqual([], self.findings())

    def test_sabotage_a_list_that_may_be_empty_reaches_a_call(self) -> None:
        for name, empty in (
            ("deliver", "needs.decide.outputs.routine_only != ''"),
            ("deliver-held", "needs.decide.outputs.held_only != ''"),
        ):

            def change(document: dict[str, object], name: str = name, empty: str = empty) -> None:
                condition = folded(job(document, name)["if"])
                job(document, name)["if"] = condition.replace(f"&& {empty}", "")

            self.assert_red(change, f"the condition of job {name} must say {empty!r}")
        self.assertEqual([], self.findings())

    def test_sabotage_a_rerun_is_not_stopped(self) -> None:
        attempt = "github.run_attempt == 1"
        for name in ("deliver", "approve", "deliver-held"):

            def change(document: dict[str, object], name: str = name) -> None:
                condition = folded(job(document, name)["if"])
                job(document, name)["if"] = condition.replace(f"&& {attempt}", "")

            self.assert_red(change, f"the condition of job {name} must say {attempt!r}")
        for name in ("cut", "cut-held"):

            def drop_attempt_step(document: dict[str, object], name: str = name) -> None:
                steps = listing(job(document, name)["steps"])
                steps[:] = [s for s in steps if mapping(s).get("run") != check_delivery.ATTEMPT_RUN]

            def attempt_last(document: dict[str, object], name: str = name) -> None:
                steps = listing(job(document, name)["steps"])
                index = next(
                    i
                    for i, s in enumerate(steps)
                    if mapping(s).get("run") == check_delivery.ATTEMPT_RUN
                )
                steps.append(steps.pop(index))

            def start_only_if_settled(document: dict[str, object], name: str = name) -> None:
                condition = folded(job(document, name)["if"])
                job(document, name)["if"] = condition.replace("github.run_attempt != 1 || ", "")

            self.assert_red(drop_attempt_step, f"job {name} must run")
            self.assert_red(attempt_last, f"job {name} must run")
            self.assert_red(start_only_if_settled, f"the condition of job {name} must")
        self.assertEqual([], self.findings())

    # ---- sabotage: a held host is tagged only after the owner approved it ------------------

    def test_sabotage_the_held_cut_runs_without_the_approval_of_this_run(self) -> None:
        def no_approval_in_if(document: dict[str, object]) -> None:
            condition = folded(job(document, "cut-held")["if"])
            job(document, "cut-held")["if"] = condition.replace(
                "&& needs.approve.result == 'success'", ""
            )

        def no_approval_need(document: dict[str, object]) -> None:
            set_key("cut-held", "needs", ["decide", "deliver", "deliver-held"])(document)

        self.assert_red(no_approval_in_if, "the condition of job cut-held must say")
        self.assert_red(no_approval_need, "job cut-held must need exactly")
        self.assertEqual([], self.findings())

    def test_sabotage_the_routine_cut_is_given_what_the_held_call_settled(self) -> None:
        def change(document: dict[str, object]) -> None:
            env = mapping(step_running(document, "cut", release_steps_run("cut"))["env"])
            env["SETTLED_HELD"] = "${{ needs.deliver-held.outputs.settled_hosts }}"

        def waits_for_the_held_call(document: dict[str, object]) -> None:
            set_key("cut", "needs", ["decide", "deliver", "approve", "deliver-held"])(document)

        self.assert_red(change, "the step running")
        self.assert_red(waits_for_the_held_call, "job cut must need exactly")
        self.assertEqual([], self.findings())

    def test_the_held_cut_is_given_only_the_hosts_the_click_approved(self) -> None:
        # deliver-held plans every held host, so a clean held host outside the click's list is
        # settled too. HELD_HOSTS must be the click's list, or that host gets tagged unapproved.
        step = step_running(committed(), "cut-held", release_steps_run("cut-held"))
        self.assertEqual(
            "${{ needs.decide.outputs.held_only }}", mapping(step["env"])["HELD_HOSTS"]
        )

    def test_sabotage_the_held_cut_is_given_the_first_calls_list(self) -> None:
        # The second call plans every held host again, so its list alone says which are done. A host
        # clean in the first call whose apply then failed must not be tagged.
        def env_gets_the_first_list(document: dict[str, object]) -> None:
            step = step_running(document, "cut-held", release_steps_run("cut-held"))
            mapping(step["env"])["SETTLED_ROUTINE"] = "${{ needs.deliver.outputs.settled_hosts }}"

        def needs_the_first_call(document: dict[str, object]) -> None:
            set_key("cut-held", "needs", ["decide", "deliver", "approve", "deliver-held"])(document)

        def condition_reads_the_first_list(document: dict[str, object]) -> None:
            condition = folded(job(document, "cut-held")["if"])
            job(document, "cut-held")["if"] = condition.replace(
                "needs.deliver-held.outputs.settled_hosts != ''",
                "needs.deliver.outputs.settled_hosts != ''",
            )

        self.assert_red(env_gets_the_first_list, "the step running")
        self.assert_red(needs_the_first_call, "job cut-held must need exactly")
        self.assert_red(condition_reads_the_first_list, "the condition of job cut-held must be")
        self.assertEqual([], self.findings())

    def test_sabotage_a_job_is_renamed_so_an_older_run_is_read_by_the_wrong_name(self) -> None:
        for name in check_delivery.RELEASE_JOBS:
            for renamed in ("Something else", ""):
                with self.subTest(f"{name} -> {renamed!r}"):
                    self.assert_red(set_key(name, "name", renamed), f"job {name} must be named")
            self.assert_red(remove_key(name, "name"), f"job {name} must be named")
        self.assertEqual([], self.findings())

    def test_decide_may_read_the_runs_of_this_workflow(self) -> None:
        # The overlap check reads other runs and their jobs: decide needs actions: read, no more.
        self.assertEqual(
            {"contents": "read", "actions": "read", "pull-requests": "read"},
            mapping(job(committed(), "decide")["permissions"]),
        )

    def test_sabotage_the_two_cuts_share_a_queue_that_may_drop_one(self) -> None:
        def same_group(document: dict[str, object]) -> None:
            mapping(job(document, "cut-held")["concurrency"])["group"] = "release-cut"

        def held_cancels(document: dict[str, object]) -> None:
            mapping(job(document, "cut-held")["concurrency"])["cancel-in-progress"] = True

        self.assert_red(same_group, "job cut-held must hold the group")
        self.assert_red(held_cancels, "job cut-held must hold the group")
        self.assertEqual([], self.findings())

    # ---- sabotage: a secret named in another case ------------------------------------------

    def test_sabotage_a_secret_named_in_another_case_is_still_a_secret(self) -> None:
        def upper(document: dict[str, object]) -> None:
            step = step_running(document, "approve", release_steps_run("approve"))
            mapping(step["env"])["EXTRA"] = "${{ SECRETS.SSH_APPLY_KEY }}"

        def lower(document: dict[str, object]) -> None:
            step = step_running(document, "decide", release_steps_run("decide"))
            mapping(step["env"])["EXTRA"] = "${{ secrets.ssh_check_key }}"

        def mixed_in_cut(document: dict[str, object]) -> None:
            step = step_running(document, "cut", release_steps_run("cut"))
            mapping(step["env"])["EXTRA"] = "${{ SeCrEtS.SSH_APPLY_KEY }}"

        self.assert_red(upper, "job approve names 'SECRETS.SSH_APPLY_KEY'")
        self.assert_red(lower, "job decide names 'secrets.ssh_check_key'")
        self.assert_red(mixed_in_cut, "job cut names 'SeCrEtS.SSH_APPLY_KEY'")
        self.assertEqual([], self.findings())

    def test_the_key_of_the_cut_jobs_is_the_same_secret_in_any_case(self) -> None:
        def lower(document: dict[str, object]) -> None:
            for step in listing(job(document, "cut")["steps"]):
                if mapping(step).get("run") == check_delivery.KEY_RUN:
                    mapping(step)["env"] = {
                        "KEY_SET": "${{ secrets.release_app_private_key != '' }}"
                    }

        found = self.findings(lower)
        self.assertEqual([], [item for item in found if "names" in item], found)


def release_steps_run(name: str) -> str:
    """Return the command the job ``name`` must run, as check_delivery.py holds it."""
    return check_delivery.STEP_RUNS[name]


class ReleaseApprovalEnvironmentTests(unittest.TestCase):
    """The approval command judges the answers of the release-approval environment."""

    GOOD_ENVIRONMENT: dict[str, object] = {
        "name": "release-approval",
        "protection_rules": [
            {
                "type": "required_reviewers",
                "reviewers": [
                    {"type": "Team", "reviewer": {"slug": "branchleft-admin", "id": 1}},
                ],
            }
        ],
        "deployment_branch_policy": {"custom_branch_policies": True, "protected_branches": False},
    }
    GOOD_POLICIES: dict[str, object] = {"branch_policies": [{"name": "main", "type": "branch"}]}

    def run_main(self, environment: object, policies: object) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as directory:
            where = Path(directory)
            (where / "e.json").write_text(json.dumps(environment), encoding="utf-8")
            (where / "p.json").write_text(json.dumps(policies), encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = check_delivery.main(
                    [
                        "approval",
                        "--environment",
                        str(where / "e.json"),
                        "--policies",
                        str(where / "p.json"),
                    ]
                )
        return status, output.getvalue()

    def test_the_environment_as_the_owner_makes_it_passes(self) -> None:
        status, output = self.run_main(self.GOOD_ENVIRONMENT, self.GOOD_POLICIES)
        self.assertEqual(0, status)
        self.assertIn("0 finding(s)", output)

    def test_a_missing_environment_fails(self) -> None:
        status, output = self.run_main({"message": "Not Found"}, {"message": "Not Found"})
        self.assertEqual(1, status)
        self.assertIn("was not returned", output)

    def test_an_environment_with_no_reviewer_fails(self) -> None:
        bare = {**self.GOOD_ENVIRONMENT, "protection_rules": []}
        status, output = self.run_main(bare, self.GOOD_POLICIES)
        self.assertEqual(1, status)
        self.assertIn("has no reviewer", output)

    def test_a_reviewer_who_is_not_the_owners_team_fails(self) -> None:
        other = copy.deepcopy(self.GOOD_ENVIRONMENT)
        rules = other["protection_rules"]
        rules = listing(rules)
        mapping(rules[0])["reviewers"] = [
            {"type": "User", "reviewer": {"login": "someone", "id": 2}}
        ]
        status, output = self.run_main(other, self.GOOD_POLICIES)
        self.assertEqual(1, status)
        self.assertIn("lets User someone approve", output)

    def test_a_branch_other_than_main_fails(self) -> None:
        for names in (["main", "dev"], ["dev"], []):
            policies = {"branch_policies": [{"name": name, "type": "branch"} for name in names]}
            status, output = self.run_main(self.GOOD_ENVIRONMENT, policies)
            self.assertEqual(1, status, names)
            self.assertIn("must deploy from the branch main alone", output)

    def test_an_environment_with_no_branch_policy_fails(self) -> None:
        loose = {**self.GOOD_ENVIRONMENT, "deployment_branch_policy": None}
        status, output = self.run_main(loose, self.GOOD_POLICIES)
        self.assertEqual(1, status)
        self.assertIn("has no custom branch policy", output)


class SwitchBesidePushDeliveryTests(unittest.TestCase):
    """The switch and the removal of the push delivery are one change."""

    def caller(self) -> object:
        """Return the push delivery as committed, or None once it is removed.

        Raises:
            OSError: the push delivery is present but cannot be read as YAML.
        """
        if not (ROOT / check_delivery.CALLER).exists():
            return None
        document, problem = load_yaml(ROOT / check_delivery.CALLER)
        if problem is not None:
            raise OSError(problem)
        return document

    def test_the_committed_tree_is_green_with_the_switch_on(self) -> None:
        self.assertTrue(release_steps.DELIVERY_ENABLED)
        self.assertEqual([], check_delivery.switch_findings(enabled=True, caller=self.caller()))

    def test_sabotage_a_switch_that_is_on_beside_another_push_delivery_is_red(self) -> None:
        push = {"on": {"push": {"branches": ["main"]}}, "jobs": {}}
        found = check_delivery.switch_findings(enabled=True, caller=push, where="ci-other.yml")
        self.assertEqual(1, len(found), found)
        self.assertIn("ci-other.yml", found[0])
        self.assertIn("still has a push trigger and delivers", found[0])
        self.assertIn("only .github/workflows/release.yml may deliver on a push", found[0])

    def test_a_switch_that_is_on_with_the_push_delivery_removed_is_green(self) -> None:
        self.assertEqual([], check_delivery.switch_findings(enabled=True, caller=None))
        scheduled = {"on": {"schedule": [{"cron": "0 0 * * *"}]}, "jobs": {}}
        self.assertEqual([], check_delivery.switch_findings(enabled=True, caller=scheduled))

    def test_the_committed_check_reads_the_switch_and_every_other_delivering_caller(self) -> None:
        # A second workflow that calls the gated apply on a push, beside the committed release.yml,
        # is red with the switch on. The same push trigger in a workflow that delivers is not.
        delivering = (
            "on:\n  push:\n    branches: [main]\njobs:\n  deliver:\n    uses: "
            "branchLeft/github-workflows/.github/workflows/ansible-gated-apply.yml@v1.7.0\n"
        )
        quiet = "on:\n  push:\n    branches: [main]\njobs:\n  lint:\n    runs-on: x\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            shutil.copy(
                ROOT / check_delivery.RELEASE, workflows / Path(check_delivery.RELEASE).name
            )
            (workflows / "ci-other.yml").write_text(delivering, encoding="utf-8")
            (workflows / "ci-quiet.yml").write_text(quiet, encoding="utf-8")
            with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
                found = check_delivery.check_release(root)
        self.assertTrue(any("ci-other.yml" in item for item in found), found)
        self.assertFalse(any("ci-quiet.yml" in item for item in found), found)
        self.assertEqual([], check_delivery.check_release(ROOT))

    def test_the_delivery_caller_may_be_absent_once_the_switch_is_on(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".github" / "workflows").mkdir(parents=True)
            with mock.patch.object(release_steps, "DELIVERY_ENABLED", False):
                self.assertNotEqual([], check_delivery.check_caller(root))
            with mock.patch.object(release_steps, "DELIVERY_ENABLED", True):
                self.assertEqual([], check_delivery.check_caller(root))


COMMIT = "6c83d2b3714d217c3a124966c919c204aabc310c"
OTHER_COMMIT = "0d8ff34a1b2c3d4e5f60718293a4b5c6d7e8f901"


class CommitPinTests(unittest.TestCase):
    """The gated apply's pin in release.yml: an exact tag, or a full commit with its release in a
    comment on the same line. Each form is read through check_release on a copy of the workflows."""

    def pinned(self, *refs: str) -> str:
        """The committed release with its two gated-apply calls given ``refs``, in file order."""
        text = (ROOT / check_delivery.RELEASE).read_text(encoding="utf-8")
        found = iter(refs)
        return re.sub(
            r"ansible-gated-apply\.yml@[^\n]*",
            lambda _: "ansible-gated-apply.yml@" + next(found),
            text,
        )

    def findings(self, text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(WORKFLOWS, root / ".github" / "workflows")
            (root / check_delivery.RELEASE).write_text(text, encoding="utf-8")
            return check_delivery.check_release(root)

    def test_the_full_commit_with_its_release_in_a_comment_is_accepted(self) -> None:
        self.assertEqual([], self.findings(self.pinned(f"{COMMIT} # v2.4.0", f"{COMMIT} # v2.4.0")))

    def test_the_old_exact_tag_is_still_accepted(self) -> None:
        self.assertEqual([], self.findings(self.pinned("v2.4.0", "v2.4.0")))

    def test_each_refused_form_is_named_in_one_call(self) -> None:
        refused = (
            COMMIT,  # a bare commit, no release named
            f"{COMMIT[:7]} # v2.4.0",  # a short commit
            f"{COMMIT.upper()} # v2.4.0",  # upper-case hex
            f"{COMMIT} # v2.4",  # a comment short of a full release
            f"{COMMIT} # 2.4.0",  # a comment without the v
            f"{COMMIT} # v2.4.0 extra",  # anything after the release
            f"{COMMIT} # v1.6.0",  # a comment below the floor
            "main # v2.4.0",  # a branch name
            "main",  # a branch name, bare
        )
        for ref in refused:
            for slot in (0, 1):
                refs = ["v2.4.0", "v2.4.0"]
                refs[slot] = ref
                with self.subTest(ref=ref, call=slot):
                    found = self.findings(self.pinned(*refs))
                    self.assertTrue(
                        any("exact tag of v1.7.0 or later" in item for item in found), found
                    )

    def test_two_calls_pinned_differently_are_refused(self) -> None:
        for refs in (
            (f"{COMMIT} # v2.4.0", "v2.4.0"),
            (f"{COMMIT} # v2.4.0", f"{OTHER_COMMIT} # v2.4.0"),
            ("v2.4.0", "v2.2.1"),
        ):
            with self.subTest(refs=refs):
                found = self.findings(self.pinned(*refs))
                self.assertTrue(any("the two calls" in item for item in found), found)


class FollowOnCheckTests(unittest.TestCase):
    """Only the two follow-on jobs may start a run: they alone hold actions write, and no secret."""

    def checker(self) -> ReleaseWorkflowTests:
        checker = ReleaseWorkflowTests("test_the_workflow_as_committed_has_no_finding")
        checker.setUp()
        return checker

    def test_sabotage_actions_write_on_any_other_job_is_red(self) -> None:
        checker = self.checker()
        for name in ("deliver", "cut", "decide"):

            def grant(document: dict[str, object], name: str = name) -> None:
                job = mapping(mapping(document["jobs"])[name])
                job["permissions"] = {**mapping(job["permissions"]), "actions": "write"}

            with self.subTest(name):
                checker.assert_red(grant, f"job {name} must have exactly the permissions")
        self.assertEqual([], checker.findings())

    def test_sabotage_a_follow_on_that_names_a_secret_or_an_environment_is_red(self) -> None:
        checker = self.checker()

        def secret(document: dict[str, object]) -> None:
            job = mapping(mapping(document["jobs"])["follow-on"])
            job["env"] = {"TOKEN": "${{ secrets.SSH_HOSTS }}"}

        def environment(document: dict[str, object]) -> None:
            mapping(mapping(document["jobs"])["follow-on"])["environment"] = "ansible-hosts"

        checker.assert_red(secret, "this job holds no secret")
        checker.assert_red(environment, "it runs in none")
        self.assertEqual([], checker.findings())

    def test_sabotage_a_follow_on_that_cancels_a_run_is_red(self) -> None:
        checker = self.checker()

        def cancelling(document: dict[str, object]) -> None:
            mapping(mapping(document["jobs"])["follow-on-held"])["concurrency"] = {
                "group": "release-follow-on",
                "cancel-in-progress": True,
            }

        checker.assert_red(cancelling, "job follow-on-held has a concurrency group")
        self.assertEqual([], checker.findings())

    def test_sabotage_follow_on_held_runs_when_approve_was_cancelled_is_red(self) -> None:
        # A cancelled approve was replaced by a newer release; a start here would duplicate its
        # release at the same tip and cancel its approval. Only success or failure may start it.
        checker = self.checker()
        switch = check_delivery.SWITCH_ON
        for condition in (
            f"always() && {switch} && needs.approve.result != 'skipped'",
            f"always() && {switch}",
            f"always() && {switch} && (needs.approve.result == 'success'"
            " || needs.approve.result == 'failure' || needs.approve.result == 'cancelled')",
            f"always() && {switch} && (needs.approve.result != 'skipped' || true)",
        ):

            def change(document: dict[str, object], condition: str = condition) -> None:
                mapping(mapping(document["jobs"])["follow-on-held"])["if"] = condition

            checker.assert_red(change, "the condition of job follow-on-held must be exactly")
        self.assertEqual([], checker.findings())


class PushStartTests(unittest.TestCase):
    """The release starts on a push to main, on the backstop schedules, and by hand."""

    def test_the_committed_push_names_main_alone(self) -> None:
        self.assertEqual({"branches": ["main"]}, mapping(committed()["on"])["push"])

    def test_the_committed_schedule_is_exactly_the_backstop_crons(self) -> None:
        entries = cast("list[dict[str, str]]", mapping(committed()["on"])["schedule"])
        crons = [entry["cron"] for entry in entries]
        self.assertEqual(list(release_steps.SCHEDULE_CRONS), crons)

    def test_sabotage_a_schedule_of_one_cron_beside_the_push_is_red(self) -> None:
        checker = ReleaseWorkflowTests("test_the_workflow_as_committed_has_no_finding")
        checker.setUp()

        def one_cron(document: dict[str, object]) -> None:
            mapping(document["on"])["schedule"] = [{"cron": "30 8 * * *"}]

        checker.assert_red(one_cron, "on.schedule must be exactly the backstop crons")
        self.assertEqual([], checker.findings())

    def test_sabotage_a_third_cron_is_red(self) -> None:
        checker = ReleaseWorkflowTests("test_the_workflow_as_committed_has_no_finding")
        checker.setUp()

        def third(document: dict[str, object]) -> None:
            mapping(document["on"])["schedule"] = [
                {"cron": cron} for cron in (*release_steps.SCHEDULE_CRONS, "0 12 * * *")
            ]

        checker.assert_red(third, "on.schedule must be exactly the backstop crons")
        self.assertEqual([], checker.findings())


class ReleaseCutBranchTests(unittest.TestCase):
    """The probe reads the release-cut environment and judges that it deploys from main alone."""

    def run_main(self, policies: object) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "p.json"
            path.write_text(json.dumps(policies), encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = check_delivery.main(
                    ["main-only", "--name", "release-cut", "--policies", str(path)]
                )
        return status, output.getvalue()

    def test_main_alone_passes(self) -> None:
        status, output = self.run_main({"branch_policies": [{"name": "main", "type": "branch"}]})
        self.assertEqual(0, status)
        self.assertIn("0 finding(s)", output)

    def test_sabotage_an_environment_that_deploys_from_another_branch_fails(self) -> None:
        for names in (["main", "dev"], ["dev"], []):
            policies = {"branch_policies": [{"name": name, "type": "branch"} for name in names]}
            status, output = self.run_main(policies)
            self.assertEqual(1, status, names)
            self.assertIn("must deploy from the branch main alone", output)
        status, _ = self.run_main({"message": "Not Found"})
        self.assertEqual(1, status)

    def test_the_probe_reads_and_judges_the_release_cut_environment(self) -> None:
        text = (WORKFLOWS / "ansible-environment-probe.yml").read_text(encoding="utf-8")
        self.assertIn("environments/release-cut/deployment-branch-policies", text)
        self.assertIn("check_delivery.py main-only", text)
        self.assertIn("--name release-cut", text)
        self.assertIn("cut-policies.json", text)


if __name__ == "__main__":
    unittest.main()
