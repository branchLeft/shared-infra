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
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path

import check_delivery
from check_pins import load_yaml

ROOT = check_delivery.REPO_ROOT
WORKFLOWS = ROOT / ".github" / "workflows"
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
        return check_delivery.release_findings(document, self.others)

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
            set_key("cut", "needs", ["decide", "deliver"]),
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
            found = check_delivery.release_findings(committed(), others)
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
        for name in ("deliver", "approve", "deliver-held", "cut"):

            def change(document: dict[str, object], name: str = name) -> None:
                condition = job(document, name)["if"]
                condition = folded(condition)
                job(document, name)["if"] = condition.replace(check_delivery.SWITCH_ON, "true")

            self.assert_red(change, f"the condition of job {name} must say")
        self.assertEqual([], self.findings())

    def test_sabotage_the_target_is_not_the_commit_of_the_run(self) -> None:
        for name, run in (("decide", "decide"), ("approve", "approve"), ("cut", "cut")):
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
        for name in ("decide", "cut"):

            def change(document: dict[str, object], name: str = name) -> None:
                steps = mapping(job(document, name))["steps"]
                steps = listing(steps)
                steps[:] = [s for s in steps if mapping(s).get("run") != check_delivery.FETCH_RUN]

            self.assert_red(change, f"job {name} must fetch main and every host tag")
        self.assertEqual([], self.findings())

    # ---- sabotage: what may start it and what it may run -----------------------------------

    def test_sabotage_a_trigger_that_is_not_the_two_schedules_and_a_dispatch(self) -> None:
        def push(document: dict[str, object]) -> None:
            mapping(document["on"])["push"] = {"branches": ["main"]}

        def pull_request(document: dict[str, object]) -> None:
            mapping(document["on"])["pull_request"] = {}

        def third_cron(document: dict[str, object]) -> None:
            schedule = mapping(document["on"])["schedule"]
            schedule = listing(schedule)
            schedule.append({"cron": "5 5 * * *"})

        def other_cron(document: dict[str, object]) -> None:
            schedule = mapping(document["on"])["schedule"]
            schedule = listing(schedule)
            schedule[0] = {"cron": "0 0 * * *"}

        def optional_expedite(document: dict[str, object]) -> None:
            dispatch = mapping(mapping(document["on"])["workflow_dispatch"])
            mapping(mapping(dispatch["inputs"])["expedite"])["required"] = False

        def no_expedite(document: dict[str, object]) -> None:
            mapping(document["on"])["workflow_dispatch"] = {}

        def extra_input(document: dict[str, object]) -> None:
            dispatch = mapping(mapping(document["on"])["workflow_dispatch"])
            mapping(dispatch["inputs"])["hosts"] = {"type": "string"}

        self.assert_red(push, "on must be the schedule and workflow_dispatch alone")
        self.assert_red(pull_request, "on must be the schedule and workflow_dispatch alone")
        self.assert_red(third_cron, "on.schedule must be the night and the day cron")
        self.assert_red(other_cron, "on.schedule must be the night and the day cron")
        self.assert_red(optional_expedite, "the expedite input must be a required string")
        self.assert_red(no_expedite, "on.workflow_dispatch must take the one input expedite")
        self.assert_red(extra_input, "on.workflow_dispatch must take the one input expedite")
        self.assertEqual([], self.findings())

    def test_sabotage_a_workflow_level_concurrency_group(self) -> None:
        def add(document: dict[str, object]) -> None:
            document["concurrency"] = {"group": "release", "cancel-in-progress": True}

        def on_a_call(document: dict[str, object]) -> None:
            job(document, "approve")["concurrency"] = {"group": "release"}

        self.assert_red(add, "the workflow has concurrency, which is not allowed")
        self.assert_red(on_a_call, "job approve has a concurrency group")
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


if __name__ == "__main__":
    unittest.main()
