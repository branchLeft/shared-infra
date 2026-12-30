#!/usr/bin/env python3
"""Pin tests: a pull_request run is grouped per pull request, and only those runs cancel.

See test_workflow_concurrency.comments.md, block 1.
"""

from __future__ import annotations

import ast
import pathlib
import re
import unittest
from collections.abc import Iterator

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
CI_YML = WORKFLOWS / "ci.yml"
PRE_COMMIT = ROOT / ".pre-commit-config.yaml"

PR_EXPRESSION = "${{ github.event_name == 'pull_request' }}"
PR_GROUP = "${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}"
PR_CONCURRENCY = {"group": PR_GROUP, "cancel-in-progress": PR_EXPRESSION}
PR_BLOCK = f"concurrency:\n  group: {PR_GROUP}\n  cancel-in-progress: {PR_EXPRESSION}\n"
PR_TRIGGERS = {"pull_request", "pull_request_target"}
CONCURRENCY_KEYS = {"group", "cancel-in-progress"}
ABSENT = object()

# The only ${{ }} terms a run-keyed group may be built from. The run id is
# accepted only as one of these, never as text in a literal or a quoted string.
EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
RUN_KEYED_TERMS = {"github.workflow", "github.run_id"}
# The pull request number falls back to the run id, so it keeps runs apart only
# in a workflow that has a pull_request trigger. The review events carry the
# number too, with no fallback, so there it would put every run for one pull
# request in one group.
PR_NUMBER_TERM = "github.event.pull_request.number || github.run_id"
PR_NUMBER_TRIGGERS = {"pull_request_review", "pull_request_review_comment"}

BOOL_TAG = "tag:yaml.org,2002:bool"
MERGE_TAG = "tag:yaml.org,2002:merge"
PYYAML_PIN = "pyyaml==6.0.3"


class StrictYamlError(yaml.YAMLError):
    """A construct PyYAML would resolve but GitHub may not: the file is refused."""


class Unclassifiable(Exception):
    """A trigger block the test cannot read; the file fails closed."""


class WorkflowLoader(yaml.SafeLoader):
    """SafeLoader that refuses explicit tags, duplicate and merge keys, and reads booleans as YAML 1.2."""

    def refuse_explicit_tag(self) -> None:
        # The next event is the node about to be composed. An explicit tag
        # (`!!bool`, `!!str`, a bare `!`) overrides the resolver below, and
        # PyYAML applies its YAML 1.1 table to `!!bool "off"`; how GitHub reads
        # a tagged scalar is unverified, so the file is refused.
        tag = getattr(self.peek_event(), "tag", None)
        if tag is not None:
            raise StrictYamlError(f"explicit tag {tag!r} is refused")

    def compose_scalar_node(self, anchor):
        self.refuse_explicit_tag()
        return super().compose_scalar_node(anchor)

    def compose_sequence_node(self, anchor):
        self.refuse_explicit_tag()
        return super().compose_sequence_node(anchor)

    def compose_mapping_node(self, anchor):
        self.refuse_explicit_tag()
        return super().compose_mapping_node(anchor)

    def construct_mapping(self, node, deep=False):
        if isinstance(node, yaml.MappingNode):
            seen = set()
            for key_node, _ in node.value:
                if key_node.tag == MERGE_TAG:
                    raise StrictYamlError("merge key (<<) is refused")
                key = self.construct_object(key_node, deep=True)
                try:
                    repeated = key in seen
                except TypeError:
                    raise StrictYamlError("unhashable mapping key") from None
                if repeated:
                    raise StrictYamlError(f"duplicate key {key!r}")
                seen.add(key)
        return super().construct_mapping(node, deep)


WorkflowLoader.yaml_implicit_resolvers = {
    first: [(tag, regexp) for tag, regexp in resolvers if tag != BOOL_TAG]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
WorkflowLoader.add_implicit_resolver(
    BOOL_TAG, re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), list("tTfF")
)


def load(text: str) -> object:
    loader = WorkflowLoader(text)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def workflow_files() -> list[pathlib.Path]:
    return sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])


def trigger_names(data: dict) -> set[str]:
    """Trigger names from the on: block, read as a string, a list or a mapping."""
    if "on" not in data:
        raise Unclassifiable('no trigger block (the top-level key "on")')
    trigger = data["on"]
    if isinstance(trigger, str):
        return {trigger}
    if isinstance(trigger, list) and trigger and all(isinstance(item, str) for item in trigger):
        return set(trigger)
    if isinstance(trigger, dict) and trigger and all(isinstance(key, str) for key in trigger):
        return set(trigger)
    raise Unclassifiable(f"trigger block has a form the test cannot read: {trigger!r}")


def run_keyed(group: object, pull_request: bool) -> bool:
    """True when the group is literal text plus whitelisted terms, with the run id as a term.

    The pull request number term is a whitelisted term only when pull_request is true.
    """
    if not isinstance(group, str):
        return False
    terms = [" ".join(body.split()) for body in EXPRESSION.findall(group)]
    literal = EXPRESSION.sub("", group)
    if "${{" in literal or "}}" in literal:
        return False
    allowed = RUN_KEYED_TERMS | ({PR_NUMBER_TERM} if pull_request else set())
    return all(term in allowed for term in terms) and any("github.run_id" in term for term in terms)


def group_template(top_group: str, workflow_label: str) -> str:
    """A regex for every value the workflow's group can evaluate to, built from its parts.

    See test_workflow_concurrency.comments.md, block 2.
    """
    pattern = ""
    end = 0
    for match in EXPRESSION.finditer(top_group):
        pattern += re.escape(top_group[end : match.start()].casefold())
        term = " ".join(match.group(1).split())
        if term == "github.workflow":
            # Verdict 6325428922 (Medium 1): the name is stripped as the job literal
            # is, since GitHub does not keep surrounding whitespace in a group name.
            pattern += re.escape(workflow_label.strip().casefold())
        elif term in {"github.run_id", PR_NUMBER_TERM}:
            pattern += r"\d+"
        else:
            pattern += ".*"
        end = match.end()
    return pattern + re.escape(top_group[end:].casefold())


def same_literal_group(job_group: str, top_group: object, workflow_label: str) -> bool:
    """True when the job's literal group is a value the workflow's group can have, ignoring case.

    See test_workflow_concurrency.comments.md, block 3.
    """
    if not isinstance(top_group, str):
        return False
    # r4 D2: surrounding whitespace is not part of the group name, so it is
    # stripped from both sides before the comparison.
    job_group = job_group.strip()
    top_group = top_group.strip()
    if "${{" not in top_group:
        return job_group.casefold() == top_group.casefold()
    return re.fullmatch(group_template(top_group, workflow_label), job_group.casefold()) is not None


def cancel_problem(where: str, config: dict) -> str | None:
    """None when this concurrency mapping's cancel-in-progress is absent or false, else why not.

    See test_workflow_concurrency.comments.md, block 4.
    """
    value = config.get("cancel-in-progress", ABSENT)
    if value is ABSENT or value is False:
        return None
    return f"{where} cancel-in-progress is {value!r}, which may cancel a non-pull_request run"


def shape_problem(where: str, config: object) -> str | None:
    if not isinstance(config, dict):
        return f"{where} concurrency is not a mapping: {config!r}"
    extra = sorted(str(key) for key in config if key not in CONCURRENCY_KEYS)
    if extra:
        return f"{where} concurrency has an unexpected key: {extra}"
    return None


def top_level_problems(name: str, config: object, pull_request: bool) -> list[str]:
    problem = shape_problem("top-level", config)
    if problem:
        return [f"{name}: {problem}"]
    if pull_request:
        if config != PR_CONCURRENCY:
            return [f"{name}: top-level concurrency is not the run-keyed block: {config!r}"]
        return []
    found = []
    group = config.get("group")
    if not run_keyed(group, False):
        found.append(f"{name}: top-level group is shared across runs, or not run-keyed: {group!r}")
    problem = cancel_problem("top-level", config)
    if problem:
        found.append(f"{name}: {problem}")
    return found


def merge_group_problems(name: str, data: dict, pull_request: bool) -> list[str]:
    config = data.get("concurrency")
    group = config.get("group") if isinstance(config, dict) else None
    if not isinstance(group, str):
        return [f"{name}: merge_group workflow has no top-level group"]
    found = []
    if not run_keyed(group, pull_request):
        found.append(f"{name}: merge_group group is not keyed on the run id: {group!r}")
    if "github.ref" in group:
        found.append(f"{name}: merge_group group is keyed on the ref: {group!r}")
    return found


def job_problems(
    name: str,
    job_name: str,
    job: dict,
    top_group: object,
    workflow_label: str,
    others: tuple[tuple[str, object, str], ...] = (),
    cancel_ok: bool = False,
) -> list[str]:
    """A job never cancels, and never takes the workflow's own group or another workflow's.

    cancel_ok is set only by approve_cancel_problems, for the one job it accepts.

    See test_workflow_concurrency.comments.md, block 5.
    """
    where = f"job {job_name}"
    problem = shape_problem(where, job["concurrency"])
    if problem:
        return [f"{name}: {problem}"]
    config = job["concurrency"]
    found = []
    group = config.get("group", ABSENT)
    if not isinstance(group, str) or not group.strip():
        shown = "missing" if group is ABSENT else repr(group)
        found.append(f"{name}: {where} group must be a non-empty string literal, not {shown}")
    elif "${{" in group:
        found.append(f"{name}: {where} group must be a plain literal, not an expression: {group!r}")
    elif same_literal_group(group, top_group, workflow_label):
        found.append(
            f"{name}: {where} has the same group as the workflow, so it would wait on its own run: {group!r}"
        )
    else:
        for other_name, other_top, other_label in others:
            if same_literal_group(group, other_top, other_label):
                found.append(
                    f"{name}: {where} has the same group as the top level of {other_name}, "
                    f"so the two workflows' runs would queue on one another: {group!r}"
                )
                break
    problem = None if cancel_ok else cancel_problem(where, config)
    if problem:
        found.append(f"{name}: {problem}")
    return found


RELEASE_FILE = "release.yml"
RELEASE_APPROVE_JOB = "approve"
RELEASE_APPROVE_GROUP = "release-approve"
FOLLOW_ON_JOBS = frozenset({"follow-on", "follow-on-held"})
FOLLOW_ON_STEP = "python3 ansible/checks/release_steps.py follow-on"
DELIVER_SUCCESS = "needs.deliver.result == 'success'"


# The one job whose group is an expression and which keeps every waiting job: the Molecule shards,
# which hold one of a fixed number of runner slots across all runs. Accepted only as this exact value.
SHARD_FILE = "ansible.yml"
SHARD_JOB = "shard"
SHARD_CONCURRENCY = {
    "group": "molecule-slot-${{ fromJSON(needs.discover.outputs.slots)[strategy.job-index] }}",
    "queue": "max",
}


def is_shard_slot(name: str, job_name: str, config: object) -> bool:
    """True for ansible.yml's shard job with exactly the slot group and `queue: max`."""
    return name == SHARD_FILE and job_name == SHARD_JOB and config == SHARD_CONCURRENCY


def group_of(config: object) -> object:
    """The group a job or workflow concurrency value names, or ABSENT."""
    if isinstance(config, str):
        return config
    if isinstance(config, dict):
        return config.get("group", ABSENT)
    return ABSENT


def group_holders(documents: list[tuple[str, str]], group: str) -> list[str]:
    """Every workflow and job, in any document, whose group is the one named (ignoring case)."""
    holders = []
    for name, text in documents:
        try:
            data = load(text)
        except yaml.YAMLError:
            continue
        if not isinstance(data, dict):
            continue
        top = data.get("concurrency")
        if top is not None and isinstance(group_of(top), str) and group_of(top).strip().casefold() == group:
            holders.append(f"{name}: workflow")
        jobs = data.get("jobs")
        for job_name, job in (jobs.items() if isinstance(jobs, dict) else []):
            if isinstance(job, dict) and "concurrency" in job:
                value = group_of(job["concurrency"])
                if isinstance(value, str) and value.strip().casefold() == group:
                    holders.append(f"{name}: job {job_name}")
    return holders


def success_operand(condition: object) -> bool:
    """True when the if: is the expression with the delivery's success as one && operand."""
    if not isinstance(condition, str):
        return False
    text = " ".join(condition.split())
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    return DELIVER_SUCCESS in [" ".join(part.split()) for part in text.split("&&")]


def approve_cancel_problems(name: str, job_name: str, job: dict, documents: list[tuple[str, str]]) -> list[str]:
    """Why the job may not be the one cancel-in-progress: true. Empty when it may.

    It is accepted on release.yml's approve job only: the one job in group release-approve, not a
    reusable call, holding only read tokens, after deliver, and only when deliver succeeded. The
    approve job reaches no host, so a newer release that needs the owner replaces an older one
    still waiting for the owner, and nothing else is cancelled. See
    test_workflow_concurrency.comments.md, block 8.
    """
    if name != RELEASE_FILE or job_name != RELEASE_APPROVE_JOB:
        return [f"{name}: job {job_name} is not release.yml's {RELEASE_APPROVE_JOB} job"]
    problems = []
    config = job.get("concurrency")
    if not isinstance(config, dict) or config.get("group") != RELEASE_APPROVE_GROUP:
        problems.append(f"the group is not exactly {RELEASE_APPROVE_GROUP!r}")
    if group_holders(documents, RELEASE_APPROVE_GROUP) != [f"{RELEASE_FILE}: job {RELEASE_APPROVE_JOB}"]:
        problems.append("another job or workflow is in the group")
    if "uses" in job:
        problems.append("the job is a call of a reusable workflow")
    if job.get("permissions") != {"contents": "read", "actions": "read"}:
        problems.append("the job does not hold only contents: read and actions: read")
    needs = job.get("needs")
    needs_list = [needs] if isinstance(needs, str) else needs if isinstance(needs, list) else []
    if "deliver" not in needs_list:
        problems.append("the job does not need deliver")
    if not success_operand(job.get("if")):
        problems.append(f"its if: does not hold {DELIVER_SUCCESS} as an && operand")
    return problems


def follow_on_problems(job_name: str, job: dict) -> list[str]:
    """Why a release.yml job may not hold actions: write. Empty when it is one of the two follow-ons.

    Each holds only the checkout and the one follow-on step, with no environment and no secret:
    the job's own token is the one it uses. See test_workflow_concurrency.comments.md, block 8.
    """
    if job_name not in FOLLOW_ON_JOBS:
        return [f"job {job_name} holds actions: write, which only follow-on jobs may"]
    problems = []
    if job.get("permissions") != {"contents": "read", "actions": "write"}:
        problems.append(f"job {job_name} does not hold only contents: read and actions: write")
    if "environment" in job:
        problems.append(f"job {job_name} has an environment")
    if "uses" in job or "secrets." in str(job):
        problems.append(f"job {job_name} is a reusable call or names a secret")
    steps = job.get("steps")
    if not isinstance(steps, list) or len(steps) != 2:
        return problems + [f"job {job_name} does not have exactly two steps"]
    checkout, follow = steps
    if not (isinstance(checkout, dict) and str(checkout.get("uses", "")).startswith("actions/checkout@")):
        problems.append(f"job {job_name} first step is not the checkout")
    if not (isinstance(follow, dict) and "uses" not in follow and str(follow.get("run", "")).strip() == FOLLOW_ON_STEP):
        problems.append(f"job {job_name} second step is not the follow-on step")
    return problems


def workflow_label(name: str, data: dict) -> str:
    """github.workflow: the workflow's name: key, or its file path when there is none."""
    workflow_name = data.get("name")
    return workflow_name if isinstance(workflow_name, str) and workflow_name else f".github/workflows/{name}"


def top_groups(documents: list[tuple[str, str]]) -> list[tuple[str, object, str]]:
    """(file name, top-level group, github.workflow label) for each workflow that has a top-level group.

    A document that does not load is skipped: its own rules report it.
    """
    found = []
    for name, text in documents:
        try:
            data = load(text)
        except yaml.YAMLError:
            continue
        config = data.get("concurrency") if isinstance(data, dict) else None
        if isinstance(config, dict) and "group" in config:
            found.append((name, config["group"], workflow_label(name, data)))
    return found


def others_for(name: str, documents: list[tuple[str, str]]) -> tuple[tuple[str, object, str], ...]:
    """The top-level groups of every workflow in documents except the one named name."""
    return tuple(group for group in top_groups(documents) if group[0] != name)


def violations(
    name: str,
    text: str,
    others: tuple[tuple[str, object, str], ...] = (),
    documents: list[tuple[str, str]] | None = None,
) -> list[str]:
    """Every rule break in one workflow's text, or [] for a file that passes.

    documents, when given, is the whole tree: it lets the one accepted cancel (approve_cancel_problems)
    read every group. Without it no cancel is accepted.

    See test_workflow_concurrency.comments.md, block 6.
    """
    try:
        data = load(text)
    except yaml.YAMLError as error:
        reason = str(error).splitlines()[0] if str(error) else type(error).__name__
        return [f"{name}: does not parse as strict YAML: {reason}"]
    if not isinstance(data, dict):
        return [f"{name}: top level is not a mapping"]
    stray = [key for key in data if not isinstance(key, str)]
    if stray:
        return [f"{name}: top-level key that is not a string: {stray!r}"]
    # r4 D1: a present name: that is not a string is unreadable, so it is refused
    # rather than replaced by the file path as github.workflow.
    if "name" in data and not isinstance(data["name"], str):
        return [f"{name}: name: is not a string, so github.workflow cannot be read: {data['name']!r}"]
    # Verdict 6325428922 (Medium 2): an empty or blank name: is refused too, so the
    # file path is never substituted for it.
    if "name" in data and not data["name"].strip():
        return [f"{name}: name: is empty, so github.workflow cannot be read: {data['name']!r}"]
    try:
        names = trigger_names(data)
    except Unclassifiable as error:
        return [f"{name}: {error}"]
    pull_request = bool(names & PR_TRIGGERS)
    found: list[str] = []
    if "concurrency" in data:
        found += top_level_problems(name, data["concurrency"], pull_request)
    elif pull_request:
        found.append(f"{name}: pull_request workflow has no top-level concurrency block")
    if pull_request and names & PR_NUMBER_TRIGGERS:
        found.append(
            f"{name}: {sorted(names & PR_NUMBER_TRIGGERS)} carries a pull request number with no fallback, "
            "so its runs for one pull request would share the per-pull-request group"
        )
    if "merge_group" in names:
        found += merge_group_problems(name, data, pull_request)
    top = data.get("concurrency")
    top_group = top.get("group") if isinstance(top, dict) else None
    label = workflow_label(name, data)
    jobs = data.get("jobs")
    if not isinstance(jobs, dict):
        return found + [f"{name}: jobs is not a mapping"]
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            found.append(f"{name}: job {job_name} is not a mapping")
        elif "concurrency" in job and not is_shard_slot(name, job_name, job["concurrency"]):
            may_cancel = (
                documents is not None
                and isinstance(job["concurrency"], dict)
                and job["concurrency"].get("cancel-in-progress") is True
                and not approve_cancel_problems(name, job_name, job, documents)
            )
            found += job_problems(name, job_name, job, top_group, label, others, cancel_ok=may_cancel)
    return found


def triggers_of(path: pathlib.Path) -> set[str]:
    return trigger_names(load(path.read_text(encoding="utf-8")))


class WorkflowConcurrencyTests(unittest.TestCase):
    def test_every_workflow_file_is_walked(self):
        names = {path.name for path in workflow_files()}
        self.assertIn("ci.yml", names)
        self.assertIn("ansible.yml", names)
        self.assertIn("docs-lint.yml", names)
        self.assertIn("standards.yml", names)

    def test_every_workflow_passes_the_concurrency_rules(self):
        documents = [(path.name, path.read_text(encoding="utf-8")) for path in workflow_files()]
        for name, text in documents:
            with self.subTest(workflow=name):
                self.assertEqual(violations(name, text, others_for(name, documents), documents), [])

    def test_the_rules_are_not_vacuous_on_the_real_tree(self):
        # A walk that found no pull_request or merge_group workflow would pass
        # every rule above without testing one.
        pull_request = [p.name for p in workflow_files() if triggers_of(p) & PR_TRIGGERS]
        merge_group = [p.name for p in workflow_files() if "merge_group" in triggers_of(p)]
        self.assertIn("ci.yml", pull_request)
        self.assertIn("ansible.yml", pull_request)
        self.assertIn("ci.yml", merge_group)


PUSH_ON = "on:\n  push:\n    branches: [main]\n"
PR_ON = "on:\n  pull_request:\n"
PUSH_PR_ON = "on:\n  push:\n    branches: [main]\n  pull_request:\n"
JOBS ="jobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"


def deploy_jobs(job_lines: str = "") -> str:
    """A jobs block with one environment-gated job; job_lines are indented four spaces."""
    return (
        "jobs:\n  deploy:\n    runs-on: ubuntu-latest\n    environment: production\n"
        + job_lines
        + "    steps:\n      - run: echo deploy\n"
    )


def job_concurrency(cancel: str, group: str = "deploy") -> str:
    return f"    concurrency:\n      group: {group}\n      cancel-in-progress: {cancel}\n"


PR_WORKFLOW = PR_ON + PR_BLOCK + JOBS
# A job with no environment whose group every run shares, with the pull_request expression.
JOBS_WITH_CHECK_GROUP = (
    "jobs:\n  check:\n    runs-on: ubuntu-latest\n" + job_concurrency(PR_EXPRESSION, "check")
)

def job_group_under(
    job_group: str, top_group: str = "x-${{ github.run_id }}", pull_request: bool = False, name: str = ""
) -> str:
    """A workflow with the given top-level group and one check job with the given group, never cancelling.

    name is the workflow's name: key, or none when empty.
    """
    head = PR_ON + PR_BLOCK if pull_request else PUSH_ON + f"concurrency:\n  group: {top_group}\n  cancel-in-progress: false\n"
    return (f"name: {name}\n" if name else "") + head + "jobs:\n  check:\n    runs-on: ubuntu-latest\n" + job_concurrency("false", job_group)


# name -> (workflow text, a fragment that must appear in a violation). The
# fragment keeps a fixture from being refused for the wrong reason, such as a
# typo that merely fails to parse.
REFUSED = {
    # Cycle 1: a list-form trigger and a quoted trigger key.
    "zz-c1-seq-trigger": (
        "on:\n  - push\n  - pull_request\n" + JOBS,
        "no top-level concurrency block",
    ),
    "zz-c1-quoted-trigger": (
        'on:\n  "pull_request":\n    types: [opened]\n' + JOBS,
        "no top-level concurrency block",
    ),
    # Cycle 2: a quoted cancel key, an escaped cancel key, a '#' inside a quoted
    # flow value, and a shared top-level group.
    "zz-c2-quoted-cancel-key": (
        PUSH_ON + deploy_jobs('    concurrency:\n      group: deploy\n      "cancel-in-progress": true\n'),
        "cancel-in-progress is True",
    ),
    "zz-c2-escaped-cancel-key": (
        PUSH_ON + deploy_jobs('    concurrency:\n      group: deploy\n      "cancel\\x2din\\x2dprogress": true\n'),
        "cancel-in-progress is True",
    ),
    "zz-c2-flow-hash": (
        PUSH_ON + deploy_jobs('    concurrency: {group: "deploy#1", cancel-in-progress: true}\n'),
        "cancel-in-progress is True",
    ),
    "zz-c2-shared-group": (
        PUSH_ON + "concurrency:\n  group: deploy-shared\n" + JOBS,
        "shared across runs",
    ),
    # Cycle 3: an escaped quote that ends a quoted group early, a quoted
    # top-level key, an escaped sequence trigger, and a multi-line quoted value.
    "zz-p1-escape-hash": (
        PUSH_ON + deploy_jobs('    concurrency: {group: "deploy\\" #", cancel-in-progress: true}\n'),
        "cancel-in-progress is True",
    ),
    "zz-p2-quoted-top": (
        PUSH_ON + '"concurrency":\n  group: deploy-shared\n' + deploy_jobs(),
        "shared across runs",
    ),
    "zz-p2-quoted-top-cancel-true": (
        PUSH_ON + '"concurrency":\n  group: deploy-shared\n  cancel-in-progress: true\n' + deploy_jobs(),
        "cancel-in-progress is True",
    ),
    "zz-p2-quoted-top-cancel-false": (
        PUSH_ON + '"concurrency":\n  group: deploy-shared\n  cancel-in-progress: false\n' + deploy_jobs(),
        "shared across runs",
    ),
    "zz-p3-escaped-seq-trigger": (
        'on:\n  - push\n  - "pull\\x5frequest"\n' + JOBS,
        "no top-level concurrency block",
    ),
    "zz-p4-multiline-hash": (
        PUSH_ON + deploy_jobs('    concurrency: {group: "deploy\n      #x", cancel-in-progress: true}\n'),
        "cancel-in-progress is True",
    ),
    # D2: the trigger block.
    "d2-on-both-forms": (PUSH_ON + '"on":\n  pull_request:\n' + JOBS, "duplicate key"),
    "d2-on-neither-form": (JOBS, "no trigger block"),
    "d2-pull-request-target-has-no-block": ("on:\n  pull_request_target:\n" + JOBS, "no top-level concurrency block"),
    # D3: fail closed.
    "d3-unparseable": ("on: [push\n", "does not parse"),
    "d3-two-documents": (PUSH_ON + JOBS + "---\n" + PUSH_ON + JOBS, "does not parse"),
    "d3-top-level-list": ("- a\n- b\n", "top level is not a mapping"),
    "d3-empty-file": ("", "top level is not a mapping"),
    "d3-non-string-top-key": (PUSH_ON + "true: 1\n" + JOBS, "not a string"),
    "d3-trigger-is-a-number": ("on: 5\n" + JOBS, "cannot read"),
    "d3-trigger-is-empty": ("on: {}\n" + JOBS, "cannot read"),
    "d3-top-concurrency-is-a-string": (PUSH_ON + "concurrency: deploy\n" + JOBS, "concurrency is not a mapping"),
    "d3-top-concurrency-is-null": (PUSH_ON + "concurrency:\n" + JOBS, "concurrency is not a mapping"),
    "d3-job-concurrency-is-a-string": (PUSH_ON + deploy_jobs("    concurrency: deploy\n"), "concurrency is not a mapping"),
    "d3-concurrency-has-an-extra-key": (
        PUSH_ON + "concurrency:\n  group: x-${{ github.run_id }}\n  queue: max\n" + JOBS,
        "unexpected key",
    ),
    "d3-jobs-is-a-list": (PUSH_ON + "jobs:\n  - a\n", "jobs is not a mapping"),
    "d3-job-is-not-a-mapping": (PUSH_ON + "jobs:\n  check: 5\n", "is not a mapping"),
    # D4: the cancel rules.
    "d4-push-job-cancel-true": (PUSH_ON + deploy_jobs(job_concurrency("true")), "cancel-in-progress is True"),
    "d4-push-top-cancel-true": (
        PUSH_ON + "concurrency:\n  group: x-${{ github.run_id }}\n  cancel-in-progress: true\n" + JOBS,
        "cancel-in-progress is True",
    ),
    "d4-push-job-cancel-expression": (
        PUSH_ON + deploy_jobs(job_concurrency(PR_EXPRESSION)),
        "cancel-in-progress is",
    ),
    "d4-push-top-cancel-expression": (
        PUSH_ON + f"concurrency:\n  group: x-${{{{ github.run_id }}}}\n  cancel-in-progress: {PR_EXPRESSION}\n" + JOBS,
        "cancel-in-progress is",
    ),
    "d4-pr-environment-job-cancel-expression": (
        PR_ON + PR_BLOCK + deploy_jobs(job_concurrency(PR_EXPRESSION)),
        "job deploy cancel-in-progress is",
    ),
    "d4-pr-environment-job-cancel-true": (
        PR_ON + PR_BLOCK + deploy_jobs(job_concurrency("true")),
        "job deploy cancel-in-progress is True",
    ),
    # D4a: the exact block on a pull_request workflow.
    "d4a-pr-group-keyed-on-the-ref": (
        PR_ON + "concurrency:\n  group: ${{ github.workflow }}-${{ github.ref }}\n"
        f"  cancel-in-progress: {PR_EXPRESSION}\n" + JOBS,
        "not the run-keyed block",
    ),
    "d4a-pr-cancel-true": (
        PR_ON + f"concurrency:\n  group: {PR_GROUP}\n  cancel-in-progress: true\n" + JOBS,
        "not the run-keyed block",
    ),
    "d4a-pr-block-with-an-extra-key": (PR_ON + PR_BLOCK + "  queue: max\n" + JOBS, "unexpected key"),
    "d4a-pr-no-block": (PR_ON + JOBS, "no top-level concurrency block"),
    # D4b: a non-pull_request top-level group holds the run id.
    "d4b-push-top-group-without-the-run-id": (
        PUSH_ON + "concurrency:\n  group: deploy\n  cancel-in-progress: false\n" + JOBS,
        "shared across runs",
    ),
    "d4b-push-top-group-without-a-group": (
        PUSH_ON + "concurrency:\n  cancel-in-progress: false\n" + JOBS,
        "shared across runs",
    ),
    # D4c: the merge_group group is run-keyed and not keyed on the ref.
    "d4c-merge-group-without-a-block": ("on:\n  merge_group:\n" + JOBS, "merge_group workflow has no top-level group"),
    "d4c-merge-group-keyed-on-the-ref": (
        "on:\n  merge_group:\nconcurrency:\n  group: ${{ github.workflow }}-${{ github.ref }}\n" + JOBS,
        "merge_group group is not keyed on the run id",
    ),
    "d4c-merge-group-keyed-on-run-and-ref": (
        "on:\n  merge_group:\nconcurrency:\n  group: ${{ github.run_id }}-${{ github.ref }}\n" + JOBS,
        "merge_group group is keyed on the ref",
    ),
    # Cycle 4, finding 1 and cycle 5, finding 1: the pull_request expression is
    # refused on every job. A job group shared by every run lets a pull request
    # run cancel a push run, and the per-pull-request group is the workflow's own
    # group, which a job would wait on for its own run.
    "g1-mixed-triggers-shared-job-group": (
        PUSH_PR_ON + PR_BLOCK + JOBS_WITH_CHECK_GROUP,
        "job check cancel-in-progress is",
    ),
    "g1-pull-request-only-shared-job-group": (
        PR_ON + PR_BLOCK + JOBS_WITH_CHECK_GROUP,
        "job check cancel-in-progress is",
    ),
    "g1-job-group-keyed-on-the-ref": (
        PUSH_PR_ON
        + PR_BLOCK
        + "jobs:\n  check:\n    runs-on: ubuntu-latest\n"
        + job_concurrency(PR_EXPRESSION, "${{ github.workflow }}-${{ github.ref }}"),
        "job check cancel-in-progress is",
    ),
    "g1-job-group-without-a-group": (
        PUSH_PR_ON
        + PR_BLOCK
        + "jobs:\n  check:\n    runs-on: ubuntu-latest\n    concurrency:\n      cancel-in-progress: "
        + PR_EXPRESSION
        + "\n",
        "job check cancel-in-progress is",
    ),
    # Cycle 5, finding 1: the two shapes cycle 4 accepted are refused.
    "h1-job-expression-with-the-per-pr-group": (
        PR_ON + PR_BLOCK + "jobs:\n  check:\n    runs-on: ubuntu-latest\n" + job_concurrency(PR_EXPRESSION, PR_GROUP),
        "job check cancel-in-progress is",
    ),
    "h1-job-expression-with-the-per-pr-group-mixed": (
        PUSH_PR_ON + PR_BLOCK + "jobs:\n  check:\n    runs-on: ubuntu-latest\n" + job_concurrency(PR_EXPRESSION, PR_GROUP),
        "job check cancel-in-progress is",
    ),
    "h1-job-group-equals-the-workflow-group-never-cancels": (
        PR_ON + PR_BLOCK + "jobs:\n  check:\n    runs-on: ubuntu-latest\n" + job_concurrency("false", PR_GROUP),
        "plain literal",
    ),
    "h1-job-group-equals-the-workflow-group-no-cancel-key": (
        PR_ON + PR_BLOCK + "jobs:\n  check:\n    runs-on: ubuntu-latest\n    concurrency:\n      group: " + PR_GROUP + "\n",
        "plain literal",
    ),
    "h1-push-job-group-equals-the-workflow-group": (
        PUSH_ON
        + "concurrency:\n  group: x-${{ github.run_id }}\n  cancel-in-progress: false\n"
        + "jobs:\n  check:\n    runs-on: ubuntu-latest\n"
        + job_concurrency("false", "x-${{ github.run_id }}"),
        "plain literal",
    ),
    "h1-job-group-equals-the-workflow-group-spaced-differently": (
        PUSH_ON
        + "concurrency:\n  group: x-${{ github.run_id }}\n  cancel-in-progress: false\n"
        + "jobs:\n  check:\n    runs-on: ubuntu-latest\n"
        + job_concurrency("false", "x-${{github.run_id}}"),
        "plain literal",
    ),
    # Cycle 4, finding 2: the run id counts only as a term inside ${{ }}.
    "g2-literal-run-id-text": (
        PUSH_ON + "concurrency:\n  group: deploy-github.run_id\n  cancel-in-progress: false\n" + JOBS,
        "shared across runs",
    ),
    "g2-quoted-run-id-in-an-expression": (
        PUSH_ON + "concurrency:\n  group: ${{ 'github.run_id' }}\n  cancel-in-progress: false\n" + JOBS,
        "shared across runs",
    ),
    "g2-constant-before-the-run-id": (
        PUSH_ON + "concurrency:\n  group: ${{ 'x' || github.run_id }}\n  cancel-in-progress: false\n" + JOBS,
        "shared across runs",
    ),
    "g2-run-id-in-a-function-string": (
        PUSH_ON + "concurrency:\n  group: ${{ format('{0}', 'github.run_id') }}\n  cancel-in-progress: false\n" + JOBS,
        "shared across runs",
    ),
    "g2-run-id-inside-a-broken-expression": (
        PUSH_ON + "concurrency:\n  group: x-${{ github.run_id }}-${{\n  cancel-in-progress: false\n" + JOBS,
        "shared across runs",
    ),
    "g2-merge-group-literal-run-id": (
        "on:\n  merge_group:\nconcurrency:\n  group: queue-github.run_id\n" + JOBS,
        "merge_group group is not keyed on the run id",
    ),
    "g2-merge-group-quoted-run-id": (
        "on:\n  merge_group:\nconcurrency:\n  group: ${{ '${{ github.run_id }}' }}\n" + JOBS,
        "merge_group group is not keyed on the run id",
    ),
    # Cycle 5, finding 2: the pull request number term is allowed only in a
    # workflow with a pull_request trigger. Review events carry the number too,
    # so every run for one pull request would share a group.
    "h2-push-group-with-the-pr-number-term": (
        PUSH_ON + f"concurrency:\n  group: {PR_GROUP}\n  cancel-in-progress: false\n" + JOBS,
        "shared across runs",
    ),
    "h2-pull-request-review-group-with-the-pr-number-term": (
        "on:\n  pull_request_review:\n" + f"concurrency:\n  group: {PR_GROUP}\n  cancel-in-progress: false\n" + JOBS,
        "shared across runs",
    ),
    "h2-pull-request-review-comment-group-with-the-pr-number-term": (
        "on:\n  pull_request_review_comment:\n" + f"concurrency:\n  group: {PR_GROUP}\n  cancel-in-progress: false\n" + JOBS,
        "shared across runs",
    ),
    "h2-merge-group-with-the-pr-number-term": (
        f"on:\n  merge_group:\nconcurrency:\n  group: {PR_GROUP}\n" + JOBS,
        "merge_group group is not keyed on the run id",
    ),
    "h2-pull-request-plus-review-trigger": (
        "on:\n  pull_request:\n  pull_request_review:\n" + PR_BLOCK + JOBS,
        "share the per-pull-request group",
    ),
    "h2-pull-request-plus-review-comment-trigger": (
        "on:\n  - pull_request\n  - pull_request_review_comment\n" + PR_BLOCK + JOBS,
        "share the per-pull-request group",
    ),
    # Cycle 5, finding 3: an explicit tag overrides the resolver, and PyYAML
    # still applies its YAML 1.1 table to !!bool.
    "h3-explicit-bool-off": (PUSH_ON + deploy_jobs(job_concurrency('!!bool "off"')), "explicit tag"),
    "h3-explicit-bool-no": (PUSH_ON + deploy_jobs(job_concurrency("!!bool 'no'")), "explicit tag"),
    "h3-explicit-bool-false": (PUSH_ON + deploy_jobs(job_concurrency("!!bool false")), "explicit tag"),
    "h3-explicit-str-true": (PUSH_ON + deploy_jobs(job_concurrency("!!str true")), "explicit tag"),
    "h3-non-specific-tag": (PUSH_ON + deploy_jobs(job_concurrency("! false")), "explicit tag"),
    "h3-explicit-tag-on-a-key": (
        PUSH_ON + deploy_jobs("    concurrency:\n      group: deploy\n      !!str cancel-in-progress: true\n"),
        "explicit tag",
    ),
    "h3-explicit-tag-on-a-mapping": (
        PUSH_ON + deploy_jobs("    concurrency: !!map\n      group: deploy\n      cancel-in-progress: true\n"),
        "explicit tag",
    ),
    "h3-explicit-tag-on-a-sequence": (
        "on: !!seq [push]\n" + JOBS,
        "explicit tag",
    ),
    # Finding 3: where PyYAML and GitHub could read a file differently.
    "f3-duplicate-cancel-key-top-level": (
        PR_ON + f"concurrency:\n  group: {PR_GROUP}\n  cancel-in-progress: true\n  cancel-in-progress: false\n" + JOBS,
        "duplicate key",
    ),
    "f3-duplicate-cancel-key-job-level": (
        PUSH_ON
        + deploy_jobs(
            "    concurrency:\n      group: deploy\n      cancel-in-progress: true\n      cancel-in-progress: false\n"
        ),
        "duplicate key",
    ),
    "f3-duplicate-concurrency-key": (
        PR_ON + PR_BLOCK + "concurrency:\n  group: x-${{ github.run_id }}\n" + JOBS,
        "duplicate key",
    ),
    "f3-duplicate-job-id": (PUSH_ON + "jobs:\n  a:\n    runs-on: x\n  a:\n    runs-on: y\n", "duplicate key"),
    "f3-merge-key": (
        PUSH_ON + deploy_jobs("    concurrency:\n      <<: {cancel-in-progress: true}\n      group: deploy\n"),
        "merge key",
    ),
    "f3-quoted-false": (PUSH_ON + deploy_jobs(job_concurrency('"false"')), "cancel-in-progress is 'false'"),
    "f3-quoted-zero": (PUSH_ON + deploy_jobs(job_concurrency('"0"')), "cancel-in-progress is '0'"),
    "f3-yaml11-off": (PUSH_ON + deploy_jobs(job_concurrency("off")), "cancel-in-progress is 'off'"),
    "f3-yaml11-no": (PUSH_ON + deploy_jobs(job_concurrency("no")), "cancel-in-progress is 'no'"),
    "f3-yaml11-yes": (PUSH_ON + deploy_jobs(job_concurrency("yes")), "cancel-in-progress is 'yes'"),
    "f3-null-cancel": (PUSH_ON + deploy_jobs(job_concurrency("")), "cancel-in-progress is None"),
    # Cycle 7 (r3 D1, D2, D3): the verdict's probes (a) to (e), and the case-folded
    # literal and prefix comparisons. A job group holding ${{ }} is refused whatever
    # it evaluates to; a job literal is compared case-folded with the workflow group.
    "r3-a-format-call": (job_group_under("${{ format('x-{0}', github.run_id) }}"), "plain literal"),
    "r3-b-parenthesised-run-id": (job_group_under("x-${{ (github.run_id) }}"), "plain literal"),
    "r3-c-operator-spacing": (
        job_group_under("${{github.workflow}}-${{github.event.pull_request.number||github.run_id}}", pull_request=True),
        "plain literal",
    ),
    "r3-d-split-literal": (job_group_under("${{ 'x-' }}${{ github.run_id }}"), "plain literal"),
    "r3-e-case-of-the-workflow-group": (job_group_under("X-${{ github.run_id }}"), "plain literal"),
    # Literal against literal. The top-level literal is itself refused as shared
    # across runs, so the fragment names the job rule.
    "r3-literal-equal": (job_group_under("deploy-shared", top_group="deploy-shared"), "same group as the workflow"),
    "r3-literal-case-differs-job-upper": (
        job_group_under("Deploy-Shared", top_group="deploy-shared"),
        "same group as the workflow",
    ),
    "r3-literal-case-differs-top-upper": (
        job_group_under("deploy-shared", top_group="Deploy-Shared"),
        "same group as the workflow",
    ),
    # casefold(), not lower(): the sharp s folds to "ss". A deliberate over-refusal.
    "r3-literal-casefold-sharp-s": (
        job_group_under("straße", top_group="strasse"),
        "same group as the workflow",
    ),
    # A job group that is missing, empty or not a string is refused, not skipped.
    "r3-job-group-missing": (
        PUSH_ON + "jobs:\n  check:\n    runs-on: ubuntu-latest\n    concurrency:\n      cancel-in-progress: false\n",
        "group must be a non-empty string literal, not missing",
    ),
    "r3-job-group-empty": (job_group_under('""'), "group must be a non-empty string literal"),
    "r3-job-group-null": (job_group_under("null"), "group must be a non-empty string literal, not None"),
    "r3-job-group-integer": (job_group_under("123"), "group must be a non-empty string literal, not 123"),
    "r3-job-group-boolean": (job_group_under("true"), "group must be a non-empty string literal, not True"),
    # Cycle 8 (finding 1): a job literal equal to what an expression group
    # evaluates to. The per-pull-request group is the same value for every run of
    # one pull request, so a literal can name it; a run id that already exists
    # can be named too. One fixture for each term.
    "c8-pr-number-term-in-a-pull-request-workflow": (
        job_group_under("CI-369", pull_request=True, name="CI"),
        "same group as the workflow",
    ),
    "c8-pr-number-term-lowercase-job-literal": (
        job_group_under("ci-369", pull_request=True, name="CI"),
        "same group as the workflow",
    ),
    "c8-run-id-term-in-a-push-workflow": (
        job_group_under("x-39646213815"),
        "same group as the workflow",
    ),
    "c8-run-id-term-uppercase-job-literal": (
        job_group_under("X-39646213815"),
        "same group as the workflow",
    ),
    "c8-workflow-term-and-run-id-term": (
        job_group_under("CI-123", top_group="${{ github.workflow }}-${{ github.run_id }}", name="CI"),
        "same group as the workflow",
    ),
    "c8-workflow-name-with-regex-characters": (
        job_group_under("a.b+c-123", top_group="${{ github.workflow }}-${{ github.run_id }}", name="a.b+c"),
        "same group as the workflow",
    ),
    # No name: key, so github.workflow is the file path. The probe's file name is
    # the fixture name, so the file path is spelled out in the job literal.
    "c8-workflow-term-is-the-file-path-without-a-name": (
        job_group_under(
            ".github/workflows/c8-workflow-term-is-the-file-path-without-a-name.yml-123",
            top_group="${{ github.workflow }}-${{ github.run_id }}",
        ),
        "same group as the workflow",
    ),
    # A group term the template does not know matches anything: the job is refused,
    # beside the top-level violation.
    "c8-unknown-term-in-the-workflow-group": (
        job_group_under("anything-123", top_group="${{ github.sha }}-${{ github.run_id }}"),
        "same group as the workflow",
    ),
    # r4 D1: a present name: that is not a string makes the workflow unreadable,
    # so the test refuses it rather than guess github.workflow from the file path.
    "r4-d1-name-is-an-integer": (
        job_group_under("CI-369", pull_request=True, name="123"),
        "not a string",
    ),
    "r4-d1-name-is-a-float": (
        job_group_under("CI-369", pull_request=True, name="1.5"),
        "not a string",
    ),
    "r4-d1-name-is-a-boolean": (
        job_group_under("CI-369", pull_request=True, name="true"),
        "not a string",
    ),
    # r4 D2: surrounding whitespace is stripped from the job literal and from a
    # literal top-level group before the casefold and template comparison.
    "r4-d2-job-literal-leading-space": (
        job_group_under('" CI-369"', pull_request=True, name="CI"),
        "same group as the workflow",
    ),
    "r4-d2-job-literal-trailing-space": (
        job_group_under('"CI-369 "', pull_request=True, name="CI"),
        "same group as the workflow",
    ),
    "r4-d2-top-literal-padded": (
        job_group_under("deploy-shared", top_group='" deploy-shared "'),
        "same group as the workflow",
    ),
    # Verdict 6325428922 (Medium 1): the strip must reach the workflow label too.
    # A padded name: is stripped before github.workflow is substituted, so the
    # job literal CI-369 matches the template ci-<digits>.
    "verdict-padded-name-leading-space": (
        job_group_under("CI-369", pull_request=True, name='" CI"'),
        "same group as the workflow",
    ),
    "verdict-padded-name-trailing-space": (
        job_group_under("CI-369", pull_request=True, name='"CI "'),
        "same group as the workflow",
    ),
    # Verdict 6325428922 (Medium 2): an empty or blank name: is refused like a
    # non-string one, never replaced by the file path.
    "verdict-empty-name": (
        job_group_under("CI-369", pull_request=True, name='""'),
        "is empty",
    ),
    "verdict-blank-name": (
        job_group_under("CI-369", pull_request=True, name='"  "'),
        "is empty",
    ),
}

# name -> workflow text the rules must pass: the shapes a refusal must not catch.
ACCEPTED = {
    "the run-keyed pull_request workflow": PR_WORKFLOW,
    "the run-keyed pull_request_target workflow": "on:\n  pull_request_target:\n" + PR_BLOCK + JOBS,
    "a quoted on key": PR_WORKFLOW.replace("on:", '"on":', 1),
    "a list trigger with the block": "on:\n  - push\n  - pull_request\n" + PR_BLOCK + JOBS,
    "a pull_request and merge_group workflow with the block": "on:\n  pull_request:\n  merge_group:\n" + PR_BLOCK + JOBS,
    "a push-only workflow with no concurrency": PUSH_ON + JOBS,
    "a deploy job that never cancels": PUSH_ON + deploy_jobs(job_concurrency("false")),
    "a deploy job with no cancel key": PUSH_ON + deploy_jobs("    concurrency:\n      group: deploy\n"),
    "a '#' inside a quoted group": PUSH_ON + deploy_jobs('    concurrency: {group: "deploy #1", cancel-in-progress: false}\n'),
    "a commented-out cancel key": PUSH_ON + deploy_jobs("    concurrency:\n      group: deploy\n      # cancel-in-progress: true\n"),
    "a run-keyed push group that never cancels": PUSH_ON
    + "concurrency:\n  group: x-${{ github.run_id }}\n  cancel-in-progress: false\n"
    + JOBS,
    "a run-keyed merge_group workflow": "on:\n  merge_group:\nconcurrency:\n  group: ${{ github.workflow }}-${{ github.run_id }}\n" + JOBS,
    "a never-cancelling job in a pull_request workflow": PR_ON + PR_BLOCK + deploy_jobs(job_concurrency("false")),
    "a job with its own group and no cancel key in a pull_request workflow": PR_ON
    + PR_BLOCK
    + "jobs:\n  check:\n    runs-on: ubuntu-latest\n    concurrency:\n      group: check\n",
    "a job literal that differs from the run-keyed workflow group": PUSH_ON
    + "concurrency:\n  group: x-${{ github.run_id }}\n  cancel-in-progress: false\n"
    + "jobs:\n  check:\n    runs-on: ubuntu-latest\n"
    + job_concurrency("false", "y-deploy"),
    # A prefix of the expression group is not a refusal: `x-mail` cannot equal a
    # group that holds the run id, and it is a legitimate sibling name.
    "a job literal that starts with the text of the run-keyed workflow group": PUSH_ON
    + "concurrency:\n  group: x-${{ github.run_id }}\n  cancel-in-progress: false\n"
    + "jobs:\n  check:\n    runs-on: ubuntu-latest\n"
    + job_concurrency("false", "x-mail"),
    "a job literal under a workflow group whose text before the expression is empty": PUSH_ON
    + "concurrency:\n  group: ${{ github.workflow }}-${{ github.run_id }}\n  cancel-in-progress: false\n"
    + "jobs:\n  check:\n    runs-on: ubuntu-latest\n"
    + job_concurrency("false", "-deploy"),
    # Cycle 8: the template match is on the whole group, so these siblings pass.
    "a job literal that is the workflow name plus text under the per-pull-request block": "name: CI\n"
    + PR_ON
    + PR_BLOCK
    + "jobs:\n  check:\n    runs-on: ubuntu-latest\n"
    + job_concurrency("false", "CI-deploy"),
    "a pulumi-style job literal under the per-pull-request block": "name: CI\n"
    + PR_ON
    + PR_BLOCK
    + "jobs:\n  check:\n    runs-on: ubuntu-latest\n"
    + job_concurrency("false", "pulumi-production-deploy"),
    "a job literal with a digit run but another prefix": job_group_under("y-39646213815"),
    "a job literal that is the run-keyed text plus a suffix": job_group_under("x-39646213815-mail"),
    "a '!' inside plain text is not a tag": PUSH_ON
    + "jobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo !!bool !important\n",
    "a quoted string that starts with '!!'": PUSH_ON
    + deploy_jobs('    concurrency: {group: "!!bool off", cancel-in-progress: false}\n'),
}


# Cross-workflow: name -> (this workflow's text, the other workflows as (name, text),
# a fragment that must appear in a violation). Concurrency groups are one namespace
# for the whole repository, so a job literal that equals another workflow's
# top-level group would queue behind, or replace, that other workflow's run.
CROSS_OTHER = PUSH_ON + "name: Other\nconcurrency:\n  group: shared-deploy\n  cancel-in-progress: false\n" + JOBS
CROSS_REFUSED = {
    "zz-x1-literal-top": (
        PUSH_ON + deploy_jobs(job_concurrency("false", "shared-deploy")),
        [("zz-x1-other.yml", CROSS_OTHER)],
        "same group as the top level of zz-x1-other.yml",
    ),
    "zz-x2-literal-top-case": (
        PUSH_ON + deploy_jobs(job_concurrency("false", "SHARED-DEPLOY")),
        [("zz-x2-other.yml", CROSS_OTHER)],
        "same group as the top level of zz-x2-other.yml",
    ),
    "zz-x3-template-top": (
        PUSH_ON + deploy_jobs(job_concurrency("false", "Other-39646213815")),
        [
            (
                "zz-x3-other.yml",
                "name: Other\n"
                + PUSH_ON
                + "concurrency:\n  group: ${{ github.workflow }}-${{ github.run_id }}\n  cancel-in-progress: false\n"
                + JOBS,
            )
        ],
        "same group as the top level of zz-x3-other.yml",
    ),
}
CROSS_ACCEPTED = {
    "a job literal that is a sibling of another workflow's literal group": PUSH_ON
    + deploy_jobs(job_concurrency("false", "shared-deploy-check")),
    "a job literal under another workflow's run-keyed group": PUSH_ON
    + deploy_jobs(job_concurrency("false", "x-mail")),
}


def cross_documents(name: str, text: str, others: list[tuple[str, str]]) -> list[tuple[str, str]]:
    return [(name, text), *others]


class CrossWorkflowTests(unittest.TestCase):
    def test_every_refused_cross_workflow_fixture_is_refused_for_its_reason(self):
        for probe, (text, others, fragment) in CROSS_REFUSED.items():
            with self.subTest(probe=probe):
                found = violations(f"{probe}.yml", text, others_for(f"{probe}.yml", cross_documents(f"{probe}.yml", text, others)))
                self.assertTrue(
                    any(fragment in line for line in found),
                    f"{probe}: expected a violation containing {fragment!r}, got {found!r}",
                )

    def test_every_accepted_cross_workflow_shape_passes(self):
        for shape, text in CROSS_ACCEPTED.items():
            with self.subTest(shape=shape):
                others = [("zz-accepted-other.yml", CROSS_OTHER), ("zz-accepted-run.yml", PUSH_ON + "name: Run\nconcurrency:\n  group: x-${{ github.run_id }}\n  cancel-in-progress: false\n" + JOBS)]
                documents = cross_documents("accepted.yml", text, others)
                self.assertEqual(violations("accepted.yml", text, others_for("accepted.yml", documents)), [])

    def test_the_real_tree_has_top_level_groups_to_compare_against(self):
        # A walk that found no other top-level group would let every job literal
        # pass the cross-workflow rule without testing one.
        documents = [(path.name, path.read_text(encoding="utf-8")) for path in workflow_files()]
        groups = {name for name, _, _ in top_groups(documents)}
        self.assertIn("ci.yml", groups)
        self.assertIn("ansible.yml", groups)


class DetectorTests(unittest.TestCase):
    """Each probe and evasion the rules must refuse, and the shapes they must pass."""

    def test_every_refused_fixture_is_refused_for_its_reason(self):
        for probe, (text, fragment) in REFUSED.items():
            with self.subTest(probe=probe):
                found = violations(f"{probe}.yml", text)
                self.assertTrue(
                    any(fragment in line for line in found),
                    f"{probe}: expected a violation containing {fragment!r}, got {found!r}",
                )

    def test_every_accepted_shape_passes(self):
        for shape, text in ACCEPTED.items():
            with self.subTest(shape=shape):
                self.assertEqual(violations("accepted.yml", text), [])

    def test_the_fixtures_are_not_workflow_files(self):
        # They are strings fed to the checker. A copy under .github/workflows
        # would be loaded by GitHub as a real workflow.
        self.assertEqual([p for p in WORKFLOWS.glob("zz-*")], [])

    def test_a_lowercase_or_capitalised_boolean_is_read_as_one(self):
        for spelling in ("false", "False", "FALSE"):
            with self.subTest(spelling=spelling):
                text = PUSH_ON + deploy_jobs(job_concurrency(spelling))
                self.assertEqual(violations("bool.yml", text), [])
        for spelling in ("true", "True", "TRUE"):
            with self.subTest(spelling=spelling):
                text = PUSH_ON + deploy_jobs(job_concurrency(spelling))
                self.assertTrue(violations("bool.yml", text))


class RealTreeMutationTests(unittest.TestCase):
    """The rules refuse the real workflows once a rule is broken in them."""

    def read(self, name: str) -> str:
        return (WORKFLOWS / name).read_text(encoding="utf-8")

    def assert_refused(self, name: str, text: str, fragment: str) -> None:
        found = violations(name, text)
        self.assertTrue(any(fragment in line for line in found), f"{fragment!r} not in {found!r}")

    def test_ansible_without_its_concurrency_block_is_refused(self):
        text = self.read("ansible.yml")
        self.assertIn(PR_BLOCK, text)
        self.assert_refused("ansible.yml", text.replace(PR_BLOCK, ""), "no top-level concurrency block")

    def test_ci_without_its_concurrency_block_is_refused(self):
        text = self.read("ci.yml")
        self.assertIn(PR_BLOCK, text)
        self.assert_refused("ci.yml", text.replace(PR_BLOCK, ""), "no top-level concurrency block")

    def test_ci_with_a_cancelling_apply_job_is_refused(self):
        text = self.read("ci.yml")
        self.assertIn("      cancel-in-progress: false\n", text)
        self.assert_refused(
            "ci.yml",
            text.replace("      cancel-in-progress: false\n", "      cancel-in-progress: true\n", 1),
            "cancel-in-progress is True",
        )

    def test_ci_with_the_pull_request_expression_on_an_apply_job_is_refused(self):
        text = self.read("ci.yml")
        self.assert_refused(
            "ci.yml",
            text.replace("      cancel-in-progress: false\n", f"      cancel-in-progress: {PR_EXPRESSION}\n", 1),
            "cancel-in-progress is",
        )

    def test_ci_with_a_group_keyed_on_the_ref_is_refused(self):
        text = self.read("ci.yml")
        broken = text.replace(PR_BLOCK, PR_BLOCK.replace("github.event.pull_request.number || github.run_id", "github.ref"))
        self.assertNotEqual(broken, text)
        self.assert_refused("ci.yml", broken, "not the run-keyed block")


class WaitingDeliveryIsNeverCancelledTests(unittest.TestCase):
    """No workflow cancels an Ansible delivery that waits for approval (owner ruling).

    See test_workflow_concurrency.comments.md, block 8.
    """

    ACTIONS_WRITE_ALLOWED = {"ci.yml"}

    @staticmethod
    def write_holders(name: str, text: str) -> list[str]:
        data = load(text)
        found = []
        if (data.get("permissions") or {}) == "write-all" or (
            isinstance(data.get("permissions"), dict) and data["permissions"].get("actions") == "write"
        ):
            found.append(f"{name}: workflow-level actions: write")
        for job_name, job in (data.get("jobs") or {}).items():
            perms = job.get("permissions")
            if perms == "write-all" or (isinstance(perms, dict) and perms.get("actions") == "write"):
                if name == RELEASE_FILE:
                    found += [f"{name}: {problem}" for problem in follow_on_problems(job_name, job)]
                else:
                    found.append(f"{name}: job {job_name} holds actions: write")
        return found

    def test_no_workflow_but_ci_holds_actions_write(self):
        problems = []
        for path in workflow_files():
            if path.name in self.ACTIONS_WRITE_ALLOWED:
                continue
            problems += self.write_holders(path.name, path.read_text(encoding="utf-8"))
        self.assertEqual([], problems)

    def test_the_delivery_supersede_workflow_and_script_are_gone(self):
        for relative in (
            ".github/workflows/ansible-supersede.yml",
            "scripts/cancel-superseded-ansible-delivery.py",
            "scripts/test_cancel_superseded_ansible_delivery.py",
        ):
            with self.subTest(path=relative):
                self.assertFalse((ROOT / relative).exists())

    def test_the_check_refuses_a_workflow_that_cancels_with_actions_write(self):
        text = (
            "name: Cancel\non:\n  push:\n    branches: [main]\n"
            "jobs:\n  cancel:\n    runs-on: ubuntu-24.04\n    permissions:\n      actions: write\n"
            "    steps:\n      - run: gh run cancel 1\n"
        )
        self.assertTrue(self.write_holders("cancel.yml", text))


class ReleaseExemptionTests(unittest.TestCase):
    """The one accepted cancel and the two follow-on writes hold on the real release.yml only.

    Each condition has one sabotage on the real text, which must be refused for it.
    See test_workflow_concurrency.comments.md, block 8.
    """

    def setUp(self):
        self.documents = [(path.name, path.read_text(encoding="utf-8")) for path in workflow_files()]
        self.release = dict(self.documents)[RELEASE_FILE]

    def refusals(self, text: str, extra: tuple[tuple[str, str], ...] = ()) -> list[str]:
        documents = [(n, text if n == RELEASE_FILE else t) for n, t in self.documents] + list(extra)
        return violations(RELEASE_FILE, text, others_for(RELEASE_FILE, documents), documents)

    def test_the_real_release_file_passes_with_its_accepted_cancel_and_writes(self):
        self.assertEqual(self.refusals(self.release), [])
        data = load(self.release)
        for job_name in FOLLOW_ON_JOBS:
            with self.subTest(job=job_name):
                self.assertEqual(follow_on_problems(job_name, data["jobs"][job_name]), [])
        self.assertEqual(group_holders(self.documents, RELEASE_APPROVE_GROUP), [f"{RELEASE_FILE}: job approve"])

    def test_each_condition_of_the_accepted_cancel_has_a_refused_sabotage(self):
        twin_start = self.release.index("\n  approve:\n") + 1
        twin_end = self.release.index("  deliver-held:\n")
        twin = self.release[twin_start:twin_end].replace("  approve:\n", "  approve-twin:\n", 1)
        no_cancel_ok = "cancel-in-progress is True"
        approve_block = "      group: release-approve\n      cancel-in-progress: true\n"
        cases = [
            ("group is not exactly release-approve",
             approve_block, "      group: release-approve-two\n      cancel-in-progress: true\n", no_cancel_ok),
            ("cancel-in-progress is an expression, not true",
             approve_block, "      group: release-approve\n      cancel-in-progress: ${{ github.event_name == 'push' }}\n",
             "cancel-in-progress is"),
            ("a second job in the group",
             "  deliver-held:\n", twin + "  deliver-held:\n", no_cancel_ok),
            ("a workflow other than release.yml in the group",
             None, None, no_cancel_ok),
            ("the job is a reusable call",
             "    name: Wait for the owner, then re-check the held hosts\n",
             "    name: Wait for the owner, then re-check the held hosts\n    uses: ./.github/workflows/x.yml\n", no_cancel_ok),
            ("the job holds a permission beyond read",
             approve_block + "    permissions:\n      contents: read\n      actions: read\n",
             approve_block + "    permissions:\n      contents: read\n      actions: read\n      pull-requests: read\n",
             no_cancel_ok),
            (
                "the job does not need deliver",
                ("    needs: [decide, deliver]\n    if: >-\n      needs.decide.outputs.switch == 'on'\n"
                 "      && github.run_attempt == 1\n      && needs.decide.outputs.changes == 'yes'\n"
                 "      && needs.decide.outputs.approvable == 'yes'"),
                ("    needs: [decide]\n    if: >-\n      needs.decide.outputs.switch == 'on'\n"
                 "      && github.run_attempt == 1\n      && needs.decide.outputs.changes == 'yes'\n"
                 "      && needs.decide.outputs.approvable == 'yes'"),
                no_cancel_ok,
            ),
            ("the if: lacks deliver's success",
             "      && needs.deliver.result == 'success'\n", "", no_cancel_ok),
            ("deliver's success is an || operand, not an && operand",
             "      && needs.deliver.result == 'success'\n", "      || needs.deliver.result == 'success'\n", no_cancel_ok),
            ("a second job cancels",
             "      group: release-cut\n      cancel-in-progress: false\n",
             "      group: release-cut\n      cancel-in-progress: true\n", "cancel-in-progress is True"),
        ]
        for label, old, new, fragment in cases:
            with self.subTest(sabotage=label):
                if old is None:
                    self.assertTrue(
                        any(fragment in line for line in self.refusals(
                            self.release, extra=(("other.yml", OTHER_GROUP_WORKFLOW),))),
                    )
                    continue
                self.assertIn(old, self.release)
                text = self.release.replace(old, new, 1)
                self.assertNotEqual(text, self.release)
                found = self.refusals(text)
                self.assertTrue(any(fragment in line for line in found), f"{fragment!r} not in {found!r}")

    def test_each_condition_of_the_follow_on_writes_has_a_refused_sabotage(self):
        cases = [
            ("follow-on has an environment",
             "    needs: [decide, deliver, cut]\n", "    needs: [decide, deliver, cut]\n    environment: release-cut\n",
             "has an environment"),
            ("follow-on-held has an environment",
             "    needs: [decide, approve, deliver-held, cut-held]\n",
             "    needs: [decide, approve, deliver-held, cut-held]\n    environment: release-cut\n",
             "has an environment"),
            ("follow-on names a secret",
             "          REPOSITORY: ${{ github.repository }}\n        run: python3 ansible/checks/release_steps.py follow-on\n",
             ("          REPOSITORY: ${{ github.repository }}\n          TAG_TOKEN: ${{ secrets.RELEASE_APP_PRIVATE_KEY }}\n"
              "        run: python3 ansible/checks/release_steps.py follow-on\n"),
             "names a secret"),
            ("follow-on has a third step",
             "      - name: Start the next release if main moved on\n",
             "      - name: Extra\n        run: echo hi\n      - name: Start the next release if main moved on\n",
             "exactly two steps"),
            ("follow-on runs another command",
             "run: python3 ansible/checks/release_steps.py follow-on\n",
             "run: python3 ansible/checks/release_steps.py cancel\n",
             "second step is not the follow-on step"),
            ("decide holds actions: write",
             "      actions: read\n      pull-requests: read\n",
             "      actions: write\n      pull-requests: read\n",
             "holds actions: write, which only follow-on jobs may"),
        ]
        for label, old, new, fragment in cases:
            with self.subTest(sabotage=label):
                self.assertIn(old, self.release)
                text = self.release.replace(old, new, 1)
                self.assertNotEqual(text, self.release)
                found = WaitingDeliveryIsNeverCancelledTests.write_holders(RELEASE_FILE, text)
                self.assertTrue(any(fragment in line for line in found), f"{fragment!r} not in {found!r}")


OTHER_GROUP_WORKFLOW = (
    "name: Other\non:\n  push:\n    branches: [main]\njobs:\n  other:\n    runs-on: ubuntu-24.04\n"
    "    concurrency:\n      group: release-approve\n      cancel-in-progress: false\n"
    "    steps:\n      - run: echo ok\n"
)


GH_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
GH_FIELD_FLAGS = frozenset({"-f", "-F", "--field", "--raw-field"})
GH_BODY_FLAG = "--input"
GH_METHOD_FLAGS = frozenset({"-X", "--method"})
GH_VALUE_FLAGS = frozenset({"-H", "--header", "-q", "--jq", "-t", "--template", "-p", "--preview"})
GH_NO_VALUE_FLAGS = frozenset({"--paginate", "--slurp", "-i", "--include"})
# The only calls of GitHub that write, each as (method, path template). The two tag writes are
# those of a cut; the dispatch is the one that starts release.yml.
KNOWN_GH_WRITES = frozenset(
    {
        ("POST", "repos/{repository}/git/tags"),
        ("POST", "repos/{repository}/git/refs"),
        ("POST", "repos/{repository}/actions/workflows/{RELEASE_WORKFLOW}/dispatches"),
    }
)


def literal_text(node: ast.expr) -> str | None:
    """Return the text of a string literal, or None for any other expression."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def path_template(node: ast.expr) -> str | None:
    """Return a path as a template: literal text, with each formatted value named; None if unreadable."""
    text = literal_text(node)
    if text is not None:
        return text
    if not isinstance(node, ast.JoinedStr):
        return None
    parts: list[str] = []
    for part in node.values:
        if isinstance(part, ast.FormattedValue):
            parts.append("{" + ast.unparse(part.value) + "}")
        elif isinstance(part, ast.Constant) and isinstance(part.value, str):
            parts.append(part.value)
        else:
            return None
    return "".join(parts)


# Modules that reach a host by themselves, and the calls that start a program or evaluate text.
OUTSIDE_MODULES = frozenset(
    {
        "urllib",
        "http",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "urllib3",
        "aiohttp",
        "pty",
        "ctypes",
    }
)
OUTSIDE_CALLS = frozenset(
    {
        "os.system",
        "os.popen",
        "os.posix_spawn",
        "os.posix_spawnp",
        "__import__",
        "eval",
        "exec",
        "importlib.import_module",
    }
)
# The one function that starts a program, and the calls that hand it an argument list.
SUBPROCESS_HOME = "run_command"
RUNNER_CALLS = frozenset({"run", "run_command"})
ARGV_MUTATORS = frozenset({"append", "extend", "insert", "remove", "pop", "clear"})
GIT_WRITE_SUBCOMMANDS = frozenset({"push"})


def dotted_name(node: ast.expr) -> str | None:
    """Return a name or a dotted attribute chain (``os.path``), else None."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted_name(node.value)
        return None if base is None else f"{base}.{node.attr}"
    return None


def calls_in_functions(tree: ast.AST) -> Iterator[tuple[ast.Call, str]]:
    """Yield each call with the name of the function it sits in ('' at module level)."""

    def walk(node: ast.AST, where: str) -> Iterator[tuple[ast.Call, str]]:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.Call):
                yield child, where
            inner = child.name if isinstance(child, ast.FunctionDef) else where
            yield from walk(child, inner)

    yield from walk(tree, "")


def outside_findings(tree: ast.AST) -> list[str]:
    """Return every way ``tree`` reaches a host or starts a program other than run_command."""
    findings: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in OUTSIDE_MODULES:
                    findings.append(f"imports {alias.name}, a way to reach a host outside gh")
                elif root in {"os", "subprocess"} and alias.asname is not None:
                    findings.append(f"imports {alias.name} as {alias.asname}, which hides its calls")
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root in OUTSIDE_MODULES or root in {"os", "subprocess"}:
                findings.append(f"imports from {node.module}, which this checker does not read")
    for call, where in calls_in_functions(tree):
        dotted = dotted_name(call.func)
        if dotted is None:
            continue
        if dotted in OUTSIDE_CALLS or dotted.startswith(("os.exec", "os.spawn")):
            findings.append(f"calls {dotted}, a way to run a program outside gh: {ast.unparse(call)}")
        elif dotted.startswith("subprocess.") and where != SUBPROCESS_HOME:
            findings.append(
                f"calls {dotted} outside {SUBPROCESS_HOME}, the one place a program is started: "
                f"{ast.unparse(call)}"
            )
        elif dotted == "getattr":
            findings.append(f"calls getattr, which hides the function it names: {ast.unparse(call)}")
    return findings


def is_interpreter(node: ast.expr) -> bool:
    """Return True for ``sys.executable``, the interpreter the repository runs its own tools with."""
    return dotted_name(node) == "sys.executable"


class ArgvContext:
    """What the checker reads once: each name's values by function, the names changed after, the functions."""

    def __init__(self, tree: ast.AST) -> None:
        # The values a name is given, by (function, name): a name means its own function's value.
        self.values: dict[tuple[str, str], list[ast.expr]] = {}
        self.mutated: set[str] = set()
        self.functions: dict[str, ast.FunctionDef] = {}
        self.judged: set[ast.AST] = set()
        self.found: list[tuple[str, str]] = []
        if isinstance(tree, ast.Module):
            for statement in tree.body:
                self.record_assignments("", statement)
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                self.functions[node.name] = node
                for inner in ast.walk(node):
                    self.record_assignments(node.name, inner)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                self.mutated.add(node.target.id)
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in ARGV_MUTATORS
                and isinstance(node.func.value, ast.Name)
            ):
                self.mutated.add(node.func.value.id)

    def record_assignments(self, scope: str, node: ast.AST) -> None:
        """Record ``node`` when it assigns a name, under the function (or '' at module level) it is in."""
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.values.setdefault((scope, target.id), []).append(node.value)


def argv_findings(node: ast.expr, context: ArgvContext, scope: str, depth: int = 0) -> list[str]:
    """Return why the argument list ``node`` of a runner call in ``scope`` cannot be read, or nothing."""
    where = ast.unparse(node)
    if depth > 4:
        return [f"the argument list is named through too many names: {where}"]
    if isinstance(node, ast.List):
        context.judged.add(node)
        return list_findings(node, context, scope)
    if isinstance(node, ast.Name):
        if node.id in context.mutated:
            return [f"{node.id} is changed after it is made, so its argument list cannot be read"]
        assigned = context.values.get((scope, node.id), [])
        if not assigned:
            return [f"{node.id} is not made in its function, so its argument list cannot be read"]
        findings: list[str] = []
        for value in assigned:
            findings.extend(argv_findings(value, context, scope, depth + 1))
        return findings
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in context.functions:
        # A returned list is made in the function that returns it.
        returns = [
            item.value
            for item in ast.walk(context.functions[node.func.id])
            if isinstance(item, ast.Return) and item.value is not None
        ]
        if not returns:
            return [f"{node.func.id} returns no argument list: {where}"]
        findings = []
        for value in returns:
            findings.extend(argv_findings(value, context, node.func.id, depth + 1))
        return findings
    return [f"the argument list cannot be read, so it is refused: {where}"]


def list_findings(node: ast.List, context: ArgvContext, scope: str) -> list[str]:
    """Return the findings of one argument list, by its program: gh, git, or the interpreter."""
    where = ast.unparse(node)
    first = node.elts[0]
    if isinstance(first, ast.Starred):
        values = (
            context.values.get((scope, first.value.id), [])
            if isinstance(first.value, ast.Name)
            else []
        )
        if values and all(
            isinstance(value, ast.List) and value.elts and is_interpreter(value.elts[0])
            for value in values
        ):
            return []
        return [f"the program of this argument list cannot be read: {where}"]
    program = literal_text(first)
    if program is None:
        if is_interpreter(first):
            if any(literal_text(element) == "-c" for element in node.elts):
                return [f"runs an inline program (-c), which cannot be read: {where}"]
            return []
        return [f"the program of this argument list cannot be read: {where}"]
    if program.casefold() == "gh":
        return gh_findings(node, context.found)
    if program == "git":
        if any(literal_text(element) in GIT_WRITE_SUBCOMMANDS for element in node.elts):
            return [f"git push writes to a remote, a way to GitHub outside gh: {where}"]
        return []
    return [f"runs another program, {program!r}, which is not gh or git: {where}"]


def gh_findings(node: ast.List, found: list[tuple[str, str]]) -> list[str]:
    """Return what one gh argument list does that is not a known read or known write.

    Its method and path must be readable: a literal, or an f-string whose names are shown in braces.
    A call writes when it names a write method, or a field or body flag (which gh sends as a write).
    Every write must be one of KNOWN_GH_WRITES. A read may name its path through a variable, because
    a read names no method and no field, so it cannot write; each unreadable method is refused.
    A method is read in any case, so ``post`` is ``POST``.
    """
    where = ast.unparse(node)
    elts = node.elts
    if len(elts) < 2 or literal_text(elts[1]) != "api":
        return [f"a gh call is not the literal api subcommand, so it cannot be read: {where}"]
    method: ast.expr | None = None
    path: ast.expr | None = None
    write = False
    index = 2
    while index < len(elts):
        item = elts[index]
        if isinstance(item, ast.Starred):
            return [f"a gh api call has an unpacked item, so it cannot be read: {where}"]
        flag = literal_text(item)
        if flag is None or not flag.startswith("-"):
            if path is not None:
                return [f"a gh api call names more than one path: {where}"]
            path = item
            index += 1
            continue
        if flag in GH_METHOD_FLAGS:
            if index + 1 >= len(elts):
                return [f"a gh api call names a method flag with no method: {where}"]
            method = elts[index + 1]
            index += 2
        elif flag in GH_FIELD_FLAGS or flag == GH_BODY_FLAG:
            write = True
            index += 2
        elif flag in GH_VALUE_FLAGS:
            index += 2
        elif flag in GH_NO_VALUE_FLAGS:
            index += 1
        else:
            return [f"a gh api call uses a flag that is not known, {flag!r}: {where}"]
    verb = "POST" if write and method is None else None
    if method is not None:
        spelled = literal_text(method)
        if spelled is None:
            return [f"the method of this gh api call cannot be read: {where}"]
        verb = spelled.strip().upper()
    if verb in GH_WRITE_METHODS:
        write = True
    if path is None:
        return [f"a gh api call names no path: {where}"]
    if not write:
        return []
    template = path_template(path)
    if template is None:
        return [f"the path of this gh write cannot be read: {where}"]
    found.append((verb or "POST", template))
    if (verb, template) not in KNOWN_GH_WRITES:
        return [f"gh writes {verb} {template}, which is not a known write: {where}"]
    return []


def gh_api_findings(source: str) -> list[str]:
    """Return what the GitHub calls and other outside reaches of ``source`` do that is not known.

    Every argument list handed to a runner call is read: its program is gh, git, or the interpreter,
    and a name or a returned list is followed to the list it was made from. Anything that cannot be
    read is refused, never passed: a list joined with ``+``, grown after it is made, a tuple, a
    starred item in the program, a variable program, a list that is not passed to a runner, and
    a module that reaches a host or starts a program outside run_command. See gh_findings for
    the gh calls themselves.
    """
    tree = ast.parse(source)
    findings = outside_findings(tree)
    context = ArgvContext(tree)
    for call, scope in calls_in_functions(tree):
        if dotted_name(call.func) not in RUNNER_CALLS:
            continue
        if not call.args:
            findings.append(
                f"a runner call has no argument list, so it cannot be read: {ast.unparse(call)}"
            )
            continue
        findings.extend(argv_findings(call.args[0], context, scope))
    for node in ast.walk(tree):
        if isinstance(node, ast.Tuple) and node.elts and literal_text(node.elts[0]) == "gh":
            findings.append(f"a gh call is a tuple, which cannot be read: {ast.unparse(node)}")
        elif (
            isinstance(node, ast.List)
            and node.elts
            and (literal_text(node.elts[0]) or "").casefold() == "gh"
            and node not in context.judged
        ):
            findings.append(
                "a gh list is not passed to a runner straight, so it cannot be read: "
                f"{ast.unparse(node)}"
            )
    if sorted(set(context.found)) != sorted(KNOWN_GH_WRITES):
        findings.append(f"the writes found are {sorted(set(context.found))}, not the known writes")
    return findings


class ReleaseStepsActionsTests(unittest.TestCase):
    """release_steps.py cancels, reruns and deletes no run, and its writes are the known list."""

    SCRIPT = ROOT / "ansible" / "checks" / "release_steps.py"
    RUN_ACTIONS = ("/cancel", "/rerun", "/force-cancel", "/delete", "/pending_deployments")

    @staticmethod
    def constant(node: ast.AST) -> object:
        return node.value if isinstance(node, ast.Constant) else None

    def tree(self) -> ast.AST:
        return ast.parse(self.SCRIPT.read_text(encoding="utf-8"))

    def script(self) -> str:
        return self.SCRIPT.read_text(encoding="utf-8")

    def test_no_call_cancels_reruns_rejects_or_deletes_a_run(self):
        for node in ast.walk(self.tree()):
            value = self.constant(node)
            if isinstance(value, str) and ("repos/" in value or "/actions/" in value):
                for fragment in self.RUN_ACTIONS:
                    self.assertNotIn(fragment, value)
            if isinstance(node, ast.List) and node.elts and self.constant(node.elts[0]) == "gh":
                words = {self.constant(element) for element in node.elts}
                self.assertFalse(words & {"cancel", "rerun", "delete"}, ast.unparse(node))

    def test_the_script_makes_only_the_known_writes_and_reads_the_rest(self):
        self.assertEqual([], gh_api_findings(self.script()))

    def test_sabotage_an_appended_cancel_call_is_red(self):
        # The call and its arguments are read, not its spelling: an f-string path is not a known write.
        appended = (
            '\n\ndef _sabotage(run, env, r, id):\n'
            '    return run(["gh", "api", "-X", "POST", f"repos/{r}/actions/runs/{id}/cancel"], env)\n'
        )
        findings = gh_api_findings(self.script() + appended)
        self.assertTrue(any("cancel" in finding for finding in findings), findings)

    def test_sabotage_a_verb_built_from_pieces_is_red(self):
        built_subcommand = '\n\ndef _sabotage(run, env):\n    return run(["gh", "run", "re" + "run", "1"], env)\n'
        built_method = (
            '\n\ndef _sabotage(run, env):\n'
            '    return run(["gh", "api", "-X", "PO" + "ST", "repos/x/git/tags"], env)\n'
        )
        for appended in (built_subcommand, built_method):
            with self.subTest(appended=appended):
                findings = gh_api_findings(self.script() + appended)
                self.assertTrue(findings, "a verb built from pieces was not refused")
        self.assertIn("cannot be read", gh_api_findings(self.script() + built_method)[0])

    def test_sabotage_each_unreadable_gh_argument_form_is_refused(self):
        # A list joined, grown, tupled, held in a variable or given a variable program, or with the
        # method in lower case, must be refused: the checker cannot read what it is given.
        forms = {
            "joined with plus": (
                '\n\ndef _sabotage(run, env):\n'
                '    return run(["gh", "api", "repos/x/git/tags"] + ["-X", "POST"], env)\n'
            ),
            "grown by extend": (
                '\n\ndef _sabotage(run, env):\n'
                '    cmd = ["gh", "api", "repos/x/git/tags"]\n'
                '    cmd.extend(["-X", "POST"])\n'
                '    return run(cmd, env)\n'
            ),
            "a tuple": (
                '\n\ndef _sabotage(run, env):\n'
                '    return run(("gh", "api", "-X", "POST", "repos/x/git/tags"), env)\n'
            ),
            "a variable argument list": (
                '\n\ndef _sabotage(run, env, args):\n    return run(args, env)\n'
            ),
            "a variable program": (
                '\n\ndef _sabotage(run, env):\n'
                '    prog = "gh"\n'
                '    return run([prog, "api", "-X", "POST", "repos/x/git/tags"], env)\n'
            ),
            "a starred item": (
                '\n\ndef _sabotage(run, env, args):\n    return run(["gh", "api", *args], env)\n'
            ),
            "a lower-case method": (
                '\n\ndef _sabotage(run, env):\n'
                '    return run(["gh", "api", "-X", "post", "repos/x/git/tags"], env)\n'
            ),
        }
        for label, appended in forms.items():
            with self.subTest(form=label):
                findings = gh_api_findings(self.script() + appended)
                self.assertTrue(findings, f"{label} was not refused")

    def test_sabotage_another_program_that_reaches_out_is_refused(self):
        forms = {
            "subprocess with curl": (
                '\n\ndef _sabotage():\n    import subprocess\n'
                '    return subprocess.run(["curl", "https://api.github.com/repos/x"])\n'
            ),
            "os.system": (
                '\n\ndef _sabotage():\n    import os\n'
                '    return os.system("gh api -X POST repos/x/git/tags")\n'
            ),
            "urllib": "\n\nimport urllib.request\n",
            "git push": (
                '\n\ndef _sabotage(run, env):\n'
                '    return run(["git", "push", "origin", "HEAD:main"], env)\n'
            ),
        }
        for label, appended in forms.items():
            with self.subTest(form=label):
                findings = gh_api_findings(self.script() + appended)
                self.assertTrue(findings, f"{label} was not refused")


class ShardSlotTests(unittest.TestCase):
    """The Molecule shards' slot group is accepted as one exact value, on one job."""

    def text(self) -> str:
        return (WORKFLOWS / SHARD_FILE).read_text(encoding="utf-8")

    def test_the_shard_job_holds_a_slot_and_is_accepted(self):
        job = load(self.text())["jobs"][SHARD_JOB]
        self.assertEqual(job["concurrency"], SHARD_CONCURRENCY)
        self.assertEqual(violations(SHARD_FILE, self.text()), [])

    def test_sabotage_a_shard_slot_that_drops_waiting_shards_is_refused(self):
        self.assertIn("      queue: max\n", self.text())
        for replacement in ("", "      queue: single\n", "      queue: max\n      cancel-in-progress: true\n"):
            with self.subTest(replacement=replacement):
                broken = self.text().replace("      queue: max\n", replacement)
                self.assertTrue(violations(SHARD_FILE, broken))

    def test_sabotage_the_slot_on_another_job_or_in_another_file_is_refused(self):
        self.assertTrue(violations("ci.yml", self.text()))
        self.assertFalse(is_shard_slot(SHARD_FILE, "roles", SHARD_CONCURRENCY))


class ScriptsSuiteDependencyTests(unittest.TestCase):
    """Every place the scripts suite runs has PyYAML, so this module imports.

    See test_workflow_concurrency.comments.md, block 9.
    """

    def jobs_running_the_scripts_suite(self, workflow: dict) -> dict:
        return {
            job_name: job
            for job_name, job in workflow["jobs"].items()
            if any("unittest discover -s scripts" in str(step.get("run", "")) for step in job.get("steps", []))
        }

    def test_both_ci_jobs_that_run_the_suite_install_pyyaml_on_a_managed_python(self):
        workflow = load(CI_YML.read_text(encoding="utf-8"))
        jobs = self.jobs_running_the_scripts_suite(workflow)
        self.assertEqual(sorted(jobs), ["pulumi-inventory-audit", "scripts-tests"])
        for job_name, job in jobs.items():
            with self.subTest(job=job_name):
                steps = job["steps"]
                suite = next(i for i, s in enumerate(steps) if "unittest discover -s scripts" in str(s.get("run", "")))
                python = [i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith("actions/setup-python@")]
                install = [i for i, s in enumerate(steps) if PYYAML_PIN in str(s.get("run", ""))]
                self.assertTrue(python and python[0] < suite, "no Set up Python step before the suite")
                self.assertTrue(install and install[0] < suite, "no PyYAML install before the suite")
                self.assertLess(python[0], install[0], "PyYAML is installed before the managed Python is set up")

    def test_the_pre_commit_hook_that_runs_the_suite_installs_pyyaml(self):
        config = load(PRE_COMMIT.read_text(encoding="utf-8"))
        hooks = [hook for repo in config["repos"] for hook in repo["hooks"] if hook["id"] == "scripts-tests"]
        self.assertEqual(len(hooks), 1)
        self.assertEqual(hooks[0]["language"], "python")
        self.assertIn(PYYAML_PIN, hooks[0].get("additional_dependencies", []))


if __name__ == "__main__":
    unittest.main()
