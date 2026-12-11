"""Tests for the per-host class: only what a host applies counts toward its class.

Each case is built on a throwaway git repository with the real path list committed in it, four
small hosts and a few roles that carry the names the list guards, and is read twice: by the
host-less ``decide`` and by ``decide_hosts``. A host-less answer never changes, and a per-host
answer is never above it. The assertion helpers are shared with sabotage_risk_class.py, which
breaks each mechanism and requires the matching helper to turn red.
"""

from __future__ import annotations

import contextlib
import io
import re
import subprocess
import unittest
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from unittest import mock

import risk_class
from risk_class import (
    EMPTY,
    LIST_PATH,
    PROOF,
    SEVERITY,
    UNPROVABLE,
    Rules,
    decide,
    decide_host,
    decide_hosts,
    load_rules,
    main,
)
from test_risk_class import LIST_TEXT, NEVER_TEXT, Repository

RULES = load_rules(LIST_TEXT, NEVER_TEXT)
GUARDED_WHY = "file of guarded role host_baseline that is not listed provable"
HOSTS = ("alpha", "beta", "gamma", "delta", "epsilon")
DEPENDENT = "ansible/roles/edge_stack/tasks/main.yml"
INCLUDED = "ansible/roles/deploy_tooling/tasks/main.yml"
LOCKED_ALPHA = "ansible/roles/host_baseline/tasks/main.yml"
DATA_BETA = "ansible/roles/control_plane/tasks/main.yml"
LINKED = "hetzner/cp/stack/compose.yml"
READ = "hetzner/read/file"
DEPENDENT_READ = "hetzner/dep/file"
INCLUDED_READ = "hetzner/inc/file"
TOP_TOOLING = "ansible/roles/host_baseline/pyproject.toml"
UNAPPLIED_TOOLING = "ansible/roles/ci_jump/pyproject.toml"
GLOBAL_PATHS = (
    "ansible/trust/alpha.yml",
    "ansible/playbooks/includes/require_signers.yml",
    "ansible/roles/pull_trigger/files/pull_trigger.py",
    "ansible/checks/risk_class.py",
    "ansible/checks/return_never.py",
    ".github/workflows/ci.yml",
)


def playbook(host: str, roles: tuple[str, ...], include: str | None = None) -> str:
    """Return a host playbook in the shape the repository's own playbooks have."""
    lines = ["- name: A host", "  hosts: all", "  vars:", f"    enrolled_host: {host}"]
    if include is not None:
        lines += ["  pre_tasks:", f"    - ansible.builtin.include_tasks: {include}"]
    lines.append("  roles:")
    lines += [f"    - role: ../roles/{role}" for role in roles]
    return "\n".join(lines) + "\n"


BASE_FILES: dict[str, str] = {
    "ansible/playbooks/alpha.yml": playbook("alpha", ("plain", "host_baseline")),
    "ansible/playbooks/beta.yml": playbook(
        "beta",
        ("plain", "control_plane", "wrapper", "includer"),
        include="includes/refuse_other_hosts.yml",
    ),
    "ansible/playbooks/gamma.yml": playbook("gamma", ("plain", "dynamic")),
    "ansible/playbooks/delta.yml": playbook("delta", ("plain",)),
    "ansible/playbooks/epsilon.yml": playbook("epsilon", ("plain", "broken")),
    "ansible/playbooks/includes/refuse_other_hosts.yml": "- ansible.builtin.debug:\n    msg: x\n",
    "ansible/playbooks/includes/require_signers.yml": "- ansible.builtin.debug:\n    msg: x\n",
    "ansible/roles/plain/tasks/main.yml": "- ansible.builtin.debug:\n    msg: x\n",
    "ansible/roles/plain/templates/a.j2": "a\n",
    LOCKED_ALPHA: "- ansible.builtin.debug:\n    msg: x\n",
    TOP_TOOLING: "[tool.x]\n",
    UNAPPLIED_TOOLING: "[tool.x]\n",
    "ansible/roles/ci_jump/tasks/main.yml": f"- ansible.builtin.debug:\n    msg: {READ}\n",
    DATA_BETA: "- ansible.builtin.debug:\n    msg: x\n",
    LINKED: "a: 1\n",
    "ansible/roles/wrapper/meta/main.yml": "dependencies:\n  - role: edge_stack\n",
    "ansible/roles/wrapper/tasks/main.yml": "- ansible.builtin.debug:\n    msg: x\n",
    DEPENDENT: "- ansible.builtin.debug:\n    msg: x\n",
    "ansible/roles/includer/tasks/main.yml": (
        "- ansible.builtin.include_role:\n    name: deploy_tooling\n"
    ),
    INCLUDED: "- ansible.builtin.debug:\n    msg: x\n",
    "ansible/roles/dynamic/tasks/main.yml": (
        "- ansible.builtin.include_role:\n    name: '{{ which_role }}'\n"
    ),
    "ansible/roles/broken/tasks/main.yml": "- ansible.builtin.include_role: [name: x\n",
    READ: "x\n",
    DEPENDENT_READ: "x\n",
    INCLUDED_READ: "x\n",
    "ansible/roles/edge_stack/templates/names.j2": f"{DEPENDENT_READ}\n",
    "ansible/roles/deploy_tooling/templates/names.j2": f"{INCLUDED_READ}\n",
    "ansible/trust/alpha.yml": "pull_trigger_signers: []\n",
    "ansible/roles/pull_trigger/files/pull_trigger.py": "x = 1\n",
    "ansible/checks/risk_class.py": "x = 1\n",
    ".github/workflows/ci.yml": "name: x\n",
}
LINKS = {"ansible/roles/control_plane/files/stack": "../../../../hetzner/cp/stack"}


class Fixture(unittest.TestCase):
    """A repository with the base layout committed, and a way to commit one change on top."""

    def setUp(self) -> None:
        self.repo = Repository()
        self.addCleanup(self.repo.temp.cleanup)
        self.base = self.repo.commit(dict(BASE_FILES), LINKS)

    def change(
        self, files: Mapping[str, str | None], links: Mapping[str, str] | None = None
    ) -> str:
        """Commit ``files`` on top of the base and return the new commit."""
        return self.repo.commit(dict(files), None if links is None else dict(links))

    def classes(self, newer: str, hosts: tuple[str, ...] = HOSTS) -> dict[str, str]:
        """Return the class of the range for each host."""
        found = decide_hosts(self.repo.root, hosts, self.base, newer)
        return {host: verdict.cls for host, verdict in found.items()}


def head(repo: Repository) -> str:
    """Return the commit the repository is at."""
    return repo._git("rev-parse", "HEAD")  # noqa: SLF001 - the helper of the same tests


def assert_unapplied_role_does_not_block(repo: Repository) -> None:
    """Assert a lock-out role only alpha applies blocks alpha and no other host.

    Raises:
        AssertionError: another host is blocked, or alpha is not.
    """
    base = head(repo)
    changed = f"- ansible.builtin.debug:\n    msg: {base}\n"
    newer = repo.commit({LOCKED_ALPHA: changed})
    found = decide_hosts(repo.root, ["alpha", "beta", "delta"], base, newer)
    wrong = [h for h in ("beta", "delta") if found[h].cls != EMPTY]
    if found["alpha"].cls != UNPROVABLE or wrong:
        message = f"host_baseline: alpha {found['alpha'].cls}, and {wrong} are not empty"
        raise AssertionError(message)


def assert_reached_role_still_blocks(repo: Repository) -> None:
    """Assert a role beta reaches only through a dependency or an include still blocks beta.

    Both the role's own files and what the role reads outside ansible/ are changed in turn.

    Raises:
        AssertionError: beta is not unprovable for a change, or delta is not empty.
    """
    cases = (
        (DEPENDENT, "edge_stack"),
        (INCLUDED, "deploy_tooling"),
        (DEPENDENT_READ, "edge_stack, by what it reads"),
        (INCLUDED_READ, "deploy_tooling, by what it reads"),
    )
    for path, role in cases:
        base = head(repo)
        newer = repo.commit({path: f"- ansible.builtin.debug:\n    msg: {base}\n"})
        found = decide_hosts(repo.root, ["beta", "delta"], base, newer)
        if found["beta"].cls != UNPROVABLE or found["delta"].cls != EMPTY:
            message = f"{role}: beta {found['beta'].cls}, delta {found['delta'].cls}"
            raise AssertionError(message)


def assert_global_paths_block_every_host(repo: Repository) -> None:
    """Assert each path the list keeps global is unprovable for every host.

    Raises:
        AssertionError: a host is not unprovable for one of them.
    """
    for path in GLOBAL_PATHS:
        base = head(repo)
        newer = repo.commit({path: f"changed {base}\n"})
        found = decide_hosts(repo.root, list(HOSTS), base, newer)
        open_hosts = sorted(h for h, v in found.items() if v.cls != UNPROVABLE)
        if open_hosts:
            message = f"{path}: not unprovable for {open_hosts}"
            raise AssertionError(message)


def assert_unknown_host_is_unprovable(repo: Repository) -> None:
    """Assert a host with no playbook, and a name that is no host name, are unprovable.

    Raises:
        AssertionError: either is anything else.
    """
    base = head(repo)
    newer = repo.commit({"ansible/roles/plain/templates/a.j2": f"b {base}\n"})
    found = decide_hosts(repo.root, ["nohost", "Bad Name", "alpha"], base, newer)
    if found["nohost"].cls != UNPROVABLE or found["Bad Name"].cls != UNPROVABLE:
        message = f"nohost {found['nohost'].cls}, 'Bad Name' {found['Bad Name'].cls}"
        raise AssertionError(message)
    if found["alpha"].cls != PROOF:
        message = f"alpha, a real host, is {found['alpha'].cls} for a template change"
        raise AssertionError(message)


ZETA = "ansible/playbooks/zeta.yml"
ZETA_VALUES = "ansible/owner_vars/zeta.yml"
SETTING = "shared_setting"


def values_playbook(
    play_vars: Mapping[str, str], roles: tuple[str, ...] = ("plain", "host_baseline")
) -> str:
    """Return a host playbook that loads the owner's values file, with ``play_vars`` in its vars."""
    lines = ["- name: A host", "  hosts: all", "  vars:", "    enrolled_host: zeta"]
    lines += [f"    {name}: {value}" for name, value in play_vars.items()]
    lines += ["  vars_files:", "    - '{{ playbook_dir }}/../owner_vars/zeta.yml'", "  roles:"]
    lines += [f"    - role: ../roles/{role}" for role in roles]
    return "\n".join(lines) + "\n"


def reading_base(repo: Repository) -> str:
    """Commit a host that loads the owner's values and applies host_baseline, which reads one."""
    return repo.commit(
        {
            ZETA: values_playbook({}),
            ZETA_VALUES: f"unrelated: 1\n{SETTING}: a\n",
            LOCKED_ALPHA: f"- ansible.builtin.debug:\n    msg: '{{{{ {SETTING} }}}}'\n",
        }
    )


def assert_a_changed_value_a_listed_role_reads_blocks(repo: Repository) -> None:
    """Assert a value in the owner's file or in the play's vars that a listed role reads blocks.

    A value no applied role of the never-list reads leaves the class as it was (proof).

    Raises:
        AssertionError: a read value does not block the host, or an unread one does.
    """
    base = reading_base(repo)
    cases: tuple[tuple[str, dict[str, str | None], str], ...] = (
        ("owner value read", {ZETA_VALUES: f"unrelated: 1\n{SETTING}: b\n"}, UNPROVABLE),
        ("owner value not read", {ZETA_VALUES: f"unrelated: 2\n{SETTING}: a\n"}, PROOF),
        ("play var read", {ZETA: values_playbook({SETTING: "x"})}, UNPROVABLE),
        ("play var not read", {ZETA: values_playbook({"other_name": "x"})}, PROOF),
    )
    for name, files, expected in cases:
        newer = repo.commit(files)
        found = decide_hosts(repo.root, ["zeta"], base, newer)["zeta"]
        if found.cls != expected:
            message = f"{name}: zeta is {found.cls}, not {expected}"
            raise AssertionError(message)
        repo.commit({ZETA: values_playbook({}), ZETA_VALUES: f"unrelated: 1\n{SETTING}: a\n"})
        base = head(repo)


PLAIN_TASKS = "ansible/roles/plain/tasks/main.yml"
PLAIN_TASK_TEXT = "- ansible.builtin.debug:\n    msg: x\n"
UNAPPLIED_TEMPLATE = "ansible/roles/ci_jump/templates/a.j2"
UNFOLLOWABLE = {
    "a base put through a filter": (
        '- ansible.builtin.copy:\n    src: "{{ role_path | dirname }}/ci_jump/templates/a.j2"\n'
    ),
    "a base kept in a variable": (
        '- ansible.builtin.set_fact:\n    other: "{{ role_path | dirname }}"\n'
        '- ansible.builtin.copy:\n    src: "{{ other }}/ci_jump/templates/a.j2"\n'
    ),
    "a role name from a loop": (
        '- ansible.builtin.copy:\n    src: "{{ role_path }}/../{{ item }}/templates/a.j2"\n'
        "  loop: [ci_jump]\n"
    ),
    "a lookup of a variable nothing sets to a literal": (
        "- ansible.builtin.debug:\n    msg: \"{{ lookup('file', where) }}\"\n"
    ),
    "a lookup of a filtered value": (
        "- ansible.builtin.debug:\n"
        "    msg: \"{{ lookup('ansible.builtin.file', (where | default('x'))) }}\"\n"
    ),
    "a lookup of a template of a variable": (
        "- ansible.builtin.debug:\n    msg: \"{{ query('template', other) }}\"\n"
    ),
    "a lookup written with escaped double quotes": (
        '- ansible.builtin.debug:\n    msg: "{{ lookup(\\"ansible.builtin.file\\", where) }}"\n'
    ),
    "a lookup of a file tree": (
        "- ansible.builtin.debug:\n    msg: \"{{ lookup('community.general.filetree', where) }}\"\n"
    ),
    "a lookup of a name that only a module parameter sets": (
        "- ansible.builtin.copy:\n    src: files/a\n    dest: /x\n"
        "- ansible.builtin.debug:\n    msg: \"{{ lookup('file', src) }}\"\n"
    ),
    "a role path kept whole in a variable": (
        '- ansible.builtin.set_fact:\n    base: "{{ role_path }}"\n'
    ),
    "a role path put through an index": (
        '- ansible.builtin.copy:\n    src: "{{ role_path[0] }}/files/a"\n'
    ),
    "a role path with a split": (
        "- ansible.builtin.copy:\n    src: \"{{ role_path.split('/')[0] }}/ci_jump/a.j2\"\n"
    ),
    "a templated include": (
        '- ansible.builtin.include_tasks: "{{ item }}/tasks/main.yml"\n  loop: [x]\n'
    ),
    "a templated include with the file on its own line": (
        '- ansible.builtin.include_tasks:\n    file: "{{ item }}/tasks/main.yml"\n  loop: [x]\n'
    ),
}
FOLLOWED = {
    "a file under the role": (
        "- ansible.builtin.debug:\n"
        "    msg: \"{{ lookup('ansible.builtin.file', role_path ~ '/files/a') }}\"\n"
    ),
    "a braced base and a subdirectory": (
        '- ansible.builtin.copy:\n    src: "{{ role_path }}/files/a"\n'
    ),
    "a variable that holds a path": '- ansible.builtin.copy:\n    src: "{{ some_source }}"\n',
    "a lookup of a variable that is set to a literal path": (
        "- ansible.builtin.set_fact:\n    where: files/a\n"
        "- ansible.builtin.debug:\n    msg: \"{{ lookup('file', where) }}\"\n"
    ),
    "a lookup of a variable set to a base and a literal path": (
        "- ansible.builtin.set_fact:\n    where: '{{ role_path }}/files/a'\n"
        "- ansible.builtin.debug:\n    msg: \"{{ lookup('ansible.builtin.template', where) }}\"\n"
    ),
    "a lookup of a quoted path below the role": (
        "- ansible.builtin.debug:\n    msg: \"{{ lookup('file', 'files/' ~ item) }}\"\n"
    ),
    "a relative path that names its role": (
        '- ansible.builtin.copy:\n    src: "{{ role_path }}/../ci_jump/templates/a.j2"\n'
    ),
}
WHOLE_DIRECTORY = {
    "its own path": '- ansible.builtin.copy:\n    src: "{{ role_path }}"\n',
    "its own path through a filter": (
        '- ansible.builtin.copy:\n    src: "{{ role_path | realpath }}"\n'
    ),
    "a directory sync": "- ansible.posix.synchronize:\n    src: files/\n",
    "a pip install": "- ansible.builtin.pip:\n    name: .\n",
    "a copy of the parent": "- ansible.builtin.copy:\n    src: ../\n",
}


def assert_a_listed_role_switched_in_the_playbook_blocks(repo: Repository) -> None:
    """Assert a listed role added to or removed from what a host applies is unprovable for it.

    Raises:
        AssertionError: the host is not unprovable for one of these ways.
    """
    wrapper_meta = "ansible/roles/plain/meta/main.yml"
    cases = (
        (
            "added to the playbook",
            "delta",
            {"ansible/playbooks/delta.yml": playbook("delta", ("plain", "ci_jump"))},
        ),
        (
            "removed from the playbook",
            "alpha",
            {"ansible/playbooks/alpha.yml": playbook("alpha", ("plain",))},
        ),
        (
            "a data role added to the playbook",
            "delta",
            {
                "ansible/playbooks/delta.yml": playbook(
                    "delta", ("plain", "ci_jump", "control_plane")
                )
            },
        ),
        (
            "a container-unexercisable role added to the playbook",
            "delta",
            {
                "ansible/playbooks/delta.yml": playbook(
                    "delta", ("plain", "ci_jump", "control_plane", "edge_firewall")
                ),
                "ansible/roles/edge_firewall/tasks/main.yml": PLAIN_TASK_TEXT,
            },
        ),
        (
            "pulled in by a dependency",
            "delta",
            {wrapper_meta: "dependencies:\n  - role: edge_stack\n"},
        ),
    )
    for what, host, files in cases:
        base = head(repo)
        newer = repo.commit(dict(files))
        found = decide_hosts(repo.root, [host], base, newer)[host]
        if found.cls != UNPROVABLE:
            message = f"a listed role {what}: {host} is {found.cls}"
            raise AssertionError(message)


def assert_an_unfollowable_path_blocks_a_change_in_an_unapplied_role(repo: Repository) -> None:
    """Assert each form of a path the reader cannot follow makes an unapplied role's change block.

    Raises:
        AssertionError: the host reads empty for the change, or the host-less form does.
    """
    repo.commit({UNAPPLIED_TEMPLATE: "a\n"})
    for form, text in UNFOLLOWABLE.items():
        repo.commit({PLAIN_TASKS: text})
        base = head(repo)
        newer = repo.commit({UNAPPLIED_TEMPLATE: f"changed {base}\n"})
        found = decide_hosts(repo.root, ["delta"], base, newer)["delta"]
        if found.cls != UNPROVABLE:
            message = f"{form}: delta is {found.cls} for a change to an unapplied role"
            raise AssertionError(message)
        repo.commit({PLAIN_TASKS: "- ansible.builtin.debug:\n    msg: x\n"})


def assert_other_top_files_keep_the_host_less_class(repo: Repository) -> None:
    """Assert a file at the top of an unapplied role, other than README.md, is not empty.

    Raises:
        AssertionError: the file reads empty for a host that does not apply the role.
    """
    base = head(repo)
    newer = repo.commit({"ansible/roles/ci_jump/Makefile": "x\n"})
    found = decide_hosts(repo.root, ["delta"], base, newer)["delta"]
    if found.cls != UNPROVABLE:
        message = f"a Makefile at the top of an unapplied role: delta is {found.cls}"
        raise AssertionError(message)


def assert_a_whole_directory_read_keeps_a_pyproject_unprovable(repo: Repository) -> None:
    """Assert a task that could take a role directory whole stops a pyproject.toml reading empty.

    Raises:
        AssertionError: a pyproject.toml at the top of an unapplied role reads empty anyway.
    """
    for number, (form, text) in enumerate(WHOLE_DIRECTORY.items()):
        base = repo.commit({PLAIN_TASKS: text})
        newer = repo.commit({UNAPPLIED_TOOLING: f"[tool.w{number}]\n"})
        found = decide_hosts(repo.root, ["delta"], base, newer)["delta"]
        if found.cls != UNPROVABLE:
            message = f"{form}: a pyproject.toml reads {found.cls} for delta"
            raise AssertionError(message)


class PerHost(Fixture):
    def test_a_role_the_host_does_not_apply_does_not_block_it_but_blocks_a_host_that_does(
        self,
    ) -> None:
        assert_unapplied_role_does_not_block(self.repo)

    def test_the_host_less_class_of_that_change_is_still_unprovable(self) -> None:
        newer = self.change({LOCKED_ALPHA: "- ansible.builtin.debug:\n    msg: y\n"})
        self.assertEqual(UNPROVABLE, decide(self.repo.root, self.base, newer).cls)

    def test_a_dropped_path_is_a_finding_naming_the_host_and_the_role(self) -> None:
        newer = self.change({LOCKED_ALPHA: "- ansible.builtin.debug:\n    msg: y\n"})
        found = decide_host(self.repo.root, "delta", self.base, newer)
        self.assertEqual(EMPTY, found.cls)
        self.assertEqual(
            (LOCKED_ALPHA, "not applied by delta: role host_baseline is not applied by it", EMPTY),
            (found.findings[0].path, found.findings[0].rule, found.findings[0].cls),
        )

    def test_a_role_reached_through_a_dependency_or_an_include_still_blocks(self) -> None:
        assert_reached_role_still_blocks(self.repo)

    def test_a_data_role_blocks_only_the_host_that_applies_it(self) -> None:
        newer = self.change({DATA_BETA: "- ansible.builtin.debug:\n    msg: y\n"})
        found = self.classes(newer)
        self.assertEqual(UNPROVABLE, found["beta"])
        self.assertEqual({EMPTY}, {found[h] for h in ("alpha", "delta")})
        # A host with an include that cannot be resolved may apply any role.
        self.assertEqual({UNPROVABLE}, {found[h] for h in ("gamma", "epsilon")})

    def test_a_template_of_a_role_every_host_applies_is_proof_for_each(self) -> None:
        newer = self.change({"ansible/roles/plain/templates/a.j2": "b\n"})
        self.assertEqual({PROOF}, set(self.classes(newer).values()))

    def test_a_file_a_role_delivers_through_a_link_blocks_only_its_holder(self) -> None:
        newer = self.change({LINKED: "a: 2\n"})
        found = self.classes(newer)
        self.assertEqual(UNPROVABLE, found["beta"])
        self.assertEqual(EMPTY, found["alpha"])
        self.assertEqual(EMPTY, found["delta"])
        self.assertEqual(UNPROVABLE, decide(self.repo.root, self.base, newer).cls)

    def test_a_file_a_locked_role_the_host_does_not_apply_names_does_not_block_it(self) -> None:
        newer = self.change({READ: "changed\n"})
        found = self.classes(newer)
        self.assertEqual({EMPTY}, {found[h] for h in ("alpha", "beta", "delta")})
        self.assertEqual({UNPROVABLE}, {found[h] for h in ("gamma", "epsilon")})
        self.assertEqual(UNPROVABLE, decide(self.repo.root, self.base, newer).cls)

    def test_a_file_a_locked_role_the_host_applies_names_blocks_it(self) -> None:
        playbooks = {"ansible/playbooks/delta.yml": playbook("delta", ("plain", "ci_jump"))}
        base = self.change(playbooks)
        newer = self.change({READ: "changed\n"})
        found = decide_hosts(self.repo.root, ["alpha", "delta"], base, newer)
        self.assertEqual(UNPROVABLE, found["delta"].cls)
        self.assertEqual(EMPTY, found["alpha"].cls)

    def test_a_role_added_to_the_host_in_the_range_counts_for_it(self) -> None:
        playbooks = {"ansible/playbooks/delta.yml": playbook("delta", ("plain", "host_baseline"))}
        newer = self.change({**playbooks, LOCKED_ALPHA: "- ansible.builtin.debug:\n    msg: y\n"})
        self.assertEqual(UNPROVABLE, self.classes(newer, ("delta",))["delta"])

    def test_a_role_dropped_from_the_host_in_the_range_still_counts_for_it(self) -> None:
        playbooks = {"ansible/playbooks/alpha.yml": playbook("alpha", ("plain",))}
        newer = self.change({**playbooks, LOCKED_ALPHA: "- ansible.builtin.debug:\n    msg: y\n"})
        self.assertEqual(UNPROVABLE, self.classes(newer, ("alpha",))["alpha"])

    def test_the_per_host_class_is_never_above_the_host_less_class(self) -> None:
        newer = self.change(
            {
                LOCKED_ALPHA: "- ansible.builtin.debug:\n    msg: y\n",
                DATA_BETA: "- ansible.builtin.debug:\n    msg: y\n",
                "ansible/roles/plain/templates/a.j2": "c\n",
                "docs/x.md": "x\n",
                LINKED: "a: 3\n",
            }
        )
        host_less = decide(self.repo.root, self.base, newer).cls
        for host, per_host in self.classes(newer).items():
            with self.subTest(host=host):
                self.assertLessEqual(SEVERITY[per_host], SEVERITY[host_less])


class Tooling(Fixture):
    """A pyproject.toml at the top of a role is not delivered to a host."""

    def test_one_in_a_role_the_host_applies_is_empty_when_no_file_names_it(self) -> None:
        newer = self.change({TOP_TOOLING: "[tool.y]\n"})
        self.assertEqual(UNPROVABLE, decide(self.repo.root, self.base, newer).cls)
        self.assertEqual(EMPTY, self.classes(newer)["alpha"])

    def test_one_a_file_the_host_applies_names_stays_unprovable(self) -> None:
        # Once as a path, which the reach reader follows, and once as a bare name, which only
        # the read of the host's own text finds.
        for name, text in (("path", "../pyproject.toml"), ("bare name", "pyproject.toml")):
            with self.subTest(named_as=name):
                base = self.change({LOCKED_ALPHA: f"- ansible.builtin.debug:\n    msg: {text}\n"})
                newer = self.change({TOP_TOOLING: f"[tool.{name.split()[0]}]\n"})
                found = decide_hosts(self.repo.root, ["alpha"], base, newer)
                self.assertEqual(UNPROVABLE, found["alpha"].cls)

    def test_one_in_a_role_no_host_applies_is_empty_for_every_host(self) -> None:
        newer = self.change({UNAPPLIED_TOOLING: "[tool.y]\n"})
        self.assertEqual({EMPTY}, set(self.classes(newer).values()))

    def test_any_other_file_at_the_top_of_a_role_stays_unprovable_where_applied(self) -> None:
        newer = self.change({"ansible/roles/host_baseline/Makefile": "x\n"})
        self.assertEqual(UNPROVABLE, self.classes(newer)["alpha"])


class FailClosed(Fixture):
    def test_global_prefixes_block_every_host(self) -> None:
        assert_global_paths_block_every_host(self.repo)

    def test_each_global_prefix_of_the_real_list_is_covered_by_a_path_written_out_here(
        self,
    ) -> None:
        uncovered = [
            prefix.prefix
            for prefix in RULES.never.paths
            if not any(path.startswith(prefix.prefix) for path in GLOBAL_PATHS)
        ]
        self.assertEqual([], uncovered)

    def test_an_unknown_host_is_unprovable(self) -> None:
        assert_unknown_host_is_unprovable(self.repo)

    def test_a_host_that_is_new_in_the_range_is_unprovable(self) -> None:
        newer = self.change({"ansible/playbooks/zeta.yml": playbook("zeta", ("plain",))})
        self.assertEqual(UNPROVABLE, self.classes(newer, ("zeta",))["zeta"])

    def test_a_dynamic_include_that_cannot_be_resolved_reaches_every_role(self) -> None:
        newer = self.change({LOCKED_ALPHA: "- ansible.builtin.debug:\n    msg: y\n"})
        found = self.classes(newer)
        self.assertEqual(UNPROVABLE, found["gamma"])
        self.assertEqual(EMPTY, found["delta"])

    def test_a_task_file_that_does_not_parse_and_names_an_include_reaches_every_role(self) -> None:
        newer = self.change({LOCKED_ALPHA: "- ansible.builtin.debug:\n    msg: y\n"})
        self.assertEqual(UNPROVABLE, self.classes(newer)["epsilon"])

    def test_a_role_entry_that_is_a_template_reaches_every_role(self) -> None:
        playbooks = {"ansible/playbooks/delta.yml": playbook("delta", ("plain", "{{ x }}"))}
        base = self.change(playbooks)
        newer = self.change({LOCKED_ALPHA: "- ansible.builtin.debug:\n    msg: y\n"})
        self.assertEqual(
            UNPROVABLE, decide_hosts(self.repo.root, ["delta"], base, newer)["delta"].cls
        )

    def test_a_playbook_that_does_not_parse_is_unprovable(self) -> None:
        newer = self.change({"ansible/playbooks/delta.yml": "- name: [x\n"})
        self.assertEqual(UNPROVABLE, self.classes(newer, ("delta",))["delta"])

    def test_a_play_that_includes_a_file_outside_the_shared_includes_is_unprovable(self) -> None:
        outside = playbook("delta", ("plain",), include="../roles/host_baseline/tasks/main.yml")
        newer = self.change({"ansible/playbooks/delta.yml": outside})
        self.assertEqual(UNPROVABLE, self.classes(newer, ("delta",))["delta"])

    def test_a_play_that_includes_a_templated_file_is_unprovable(self) -> None:
        templated = playbook("delta", ("plain",), include="'{{ which }}'")
        newer = self.change({"ansible/playbooks/delta.yml": templated})
        self.assertEqual(UNPROVABLE, self.classes(newer, ("delta",))["delta"])

    def test_a_shared_include_that_includes_a_role_file_is_unprovable_for_every_host(self) -> None:
        include = "- ansible.builtin.include_tasks: ../../roles/host_baseline/tasks/main.yml\n"
        newer = self.change({"ansible/playbooks/includes/refuse_other_hosts.yml": include})
        self.assertEqual({UNPROVABLE}, set(self.classes(newer).values()))

    def test_a_shared_include_that_does_not_parse_is_unprovable_for_every_host(self) -> None:
        newer = self.change({"ansible/playbooks/includes/refuse_other_hosts.yml": "- name: [x\n"})
        self.assertEqual({UNPROVABLE}, set(self.classes(newer).values()))

    def test_a_symlink_that_leads_nowhere_blocks_every_host(self) -> None:
        links = {"ansible/roles/ci_jump/files/gone": "../../../../hetzner/gone"}
        newer = self.change({"ansible/roles/plain/templates/a.j2": "b\n"}, links)
        self.assertEqual({UNPROVABLE}, set(self.classes(newer).values()))

    def test_a_reach_reader_that_cannot_decide_makes_every_host_unprovable(self) -> None:
        risk_class._reach_module()  # noqa: SLF001 - the tools path, as the program sets it
        import skipped_reach  # noqa: PLC0415 - found only once the tools path is set

        newer = self.change({"ansible/roles/plain/templates/a.j2": "b\n"})
        failure = skipped_reach.ReachError("cannot read")
        for name in ("reference_graph", "role_prefixes", "snapshot", "load_play"):
            with (
                self.subTest(reader=name),
                mock.patch.object(skipped_reach, name, side_effect=failure),
            ):
                found = self.classes(newer)
                self.assertEqual({UNPROVABLE}, set(found.values()))

    def test_a_reach_reader_that_fails_for_any_reason_makes_the_host_unprovable(self) -> None:
        risk_class._reach_module()  # noqa: SLF001 - the tools path, as the program sets it
        import skipped_reach  # noqa: PLC0415 - found only once the tools path is set

        newer = self.change({"ansible/roles/plain/templates/a.j2": "b\n"})
        with mock.patch.object(skipped_reach, "reference_graph", side_effect=RuntimeError("boom")):
            self.assertEqual({UNPROVABLE}, set(self.classes(newer).values()))

    def test_a_list_that_cannot_be_read_makes_every_host_unprovable(self) -> None:
        newer = self.change({"ansible/roles/plain/templates/a.j2": "b\n"})
        (self.repo.root / LIST_PATH).write_text("", encoding="utf-8")
        self.assertEqual({UNPROVABLE}, set(self.classes(newer).values()))

    def test_a_bad_revision_is_a_git_error(self) -> None:
        with self.assertRaises(risk_class.GitError):
            decide_hosts(self.repo.root, ["alpha"], "0" * 40, self.base)


class RoleSetChange(Fixture):
    """A listed role switched on or off in what a host applies is unprovable for that host."""

    def test_a_listed_role_added_removed_or_pulled_in_blocks_the_host(self) -> None:
        assert_a_listed_role_switched_in_the_playbook_blocks(self.repo)

    def test_the_finding_names_the_playbook_the_role_and_the_direction(self) -> None:
        playbooks = {"ansible/playbooks/delta.yml": playbook("delta", ("plain", "ci_jump"))}
        newer = self.change(playbooks)
        found = decide_host(self.repo.root, "delta", self.base, newer)
        self.assertEqual(
            ("ansible/playbooks/delta.yml", "role ci_jump is added to what delta applies"),
            (found.findings[-1].path, found.findings[-1].rule),
        )
        self.assertEqual(PROOF, decide(self.repo.root, self.base, newer).cls)

    def test_a_role_removed_is_named_as_removed(self) -> None:
        newer = self.change({"ansible/playbooks/alpha.yml": playbook("alpha", ("plain",))})
        found = decide_host(self.repo.root, "alpha", self.base, newer)
        self.assertIn(
            "role host_baseline is removed from what alpha applies", found.findings[-1].rule
        )

    def test_the_other_hosts_are_not_blocked_by_it(self) -> None:
        newer = self.change(
            {"ansible/playbooks/delta.yml": playbook("delta", ("plain", "ci_jump"))}
        )
        found = self.classes(newer, ("alpha", "delta"))
        self.assertEqual(PROOF, found["alpha"])
        self.assertEqual(UNPROVABLE, found["delta"])

    def test_a_role_the_list_does_not_name_added_to_a_host_is_not_blocked(self) -> None:
        files = {
            "ansible/playbooks/delta.yml": playbook("delta", ("plain", "ordinary")),
            "ansible/roles/ordinary/templates/a.j2": "a\n",
        }
        self.assertEqual(PROOF, self.classes(self.change(files), ("delta",))["delta"])

    def test_a_role_the_scan_finds_unexercisable_counts_though_the_list_does_not_name_it(
        self,
    ) -> None:
        base = self.change(
            {"ansible/roles/tuner/tasks/main.yml": "- ansible.posix.sysctl:\n    name: x\n"}
        )
        newer = self.change({"ansible/playbooks/delta.yml": playbook("delta", ("plain", "tuner"))})
        self.assertNotIn("tuner", RULES.never_roles)
        self.assertEqual(
            UNPROVABLE, decide_hosts(self.repo.root, ["delta"], base, newer)["delta"].cls
        )

    def test_a_changed_meta_with_dependencies_is_never_host_less_and_per_host(self) -> None:
        meta = "ansible/roles/plain/meta/main.yml"
        base = self.change({meta: "galaxy_info:\n  author: x\n"})
        plain = self.change({meta: "galaxy_info:\n  author: y\n"})
        self.assertEqual(PROOF, self.classes(plain, ("alpha",))["alpha"])
        self.assertEqual(PROOF, decide(self.repo.root, base, plain).cls)
        deps = self.change({meta: "galaxy_info:\n  author: y\ndependencies:\n  - role: ordinary\n"})
        self.assertEqual(UNPROVABLE, self.classes(deps, ("alpha",))["alpha"])
        self.assertEqual(UNPROVABLE, decide(self.repo.root, plain, deps).cls)
        self.assertEqual(UNPROVABLE, decide(self.repo.root, deps, plain).cls)

    def test_a_role_applied_at_both_commits_is_not_a_change(self) -> None:
        newer = self.change(
            {"ansible/playbooks/alpha.yml": playbook("alpha", ("host_baseline", "plain"))}
        )
        self.assertEqual(PROOF, self.classes(newer, ("alpha",))["alpha"])


class ValuesRead(Fixture):
    """A value that an applied role of the never-list reads reaches that role."""

    def test_the_assertion_holds_on_the_real_code(self) -> None:
        assert_a_changed_value_a_listed_role_reads_blocks(self.repo)

    def test_the_finding_names_the_value_the_file_and_the_role(self) -> None:
        base = reading_base(self.repo)
        newer = self.change({ZETA_VALUES: f"unrelated: 1\n{SETTING}: b\n"})
        found = decide_host(self.repo.root, "zeta", base, newer)
        rule = found.findings[-1].rule
        self.assertIn(SETTING, rule)
        self.assertIn(ZETA_VALUES, rule)
        self.assertIn("host_baseline", rule)

    def test_a_value_a_role_reads_by_its_own_prefix_counts(self) -> None:
        base = reading_base(self.repo)
        newer = self.change({ZETA_VALUES: f"unrelated: 1\n{SETTING}: a\nhost_baseline_x: 1\n"})
        self.assertEqual(UNPROVABLE, decide_host(self.repo.root, "zeta", base, newer).cls)

    def test_a_value_that_cannot_be_compared_by_name_reaches_every_role(self) -> None:
        base = reading_base(self.repo)
        newer = self.change({ZETA_VALUES: "- a list, not a mapping\n"})
        self.assertEqual(UNPROVABLE, decide_host(self.repo.root, "zeta", base, newer).cls)

    def test_any_other_key_of_the_play_reaches_every_role_and_its_name_does_not(self) -> None:
        base = reading_base(self.repo)
        renamed = values_playbook({}).replace("A host", "Another name")
        self.assertEqual(
            PROOF, decide_host(self.repo.root, "zeta", base, self.change({ZETA: renamed})).cls
        )
        become = values_playbook({}).replace("  roles:", "  become: true\n  roles:")
        self.assertEqual(
            UNPROVABLE, decide_host(self.repo.root, "zeta", base, self.change({ZETA: become})).cls
        )

    def test_a_host_that_applies_no_listed_role_is_not_blocked_by_a_value(self) -> None:
        base = self.change(
            {
                ZETA: values_playbook({}, ("plain",)),
                ZETA_VALUES: f"{SETTING}: a\n",
                PLAIN_TASKS: f"- ansible.builtin.debug:\n    msg: '{{{{ {SETTING} }}}}'\n",
            }
        )
        newer = self.change({ZETA_VALUES: f"{SETTING}: b\n"})
        self.assertEqual(PROOF, decide_host(self.repo.root, "zeta", base, newer).cls)

    def test_a_bare_name_the_owners_values_also_set_is_not_followed(self) -> None:
        looked = "- ansible.builtin.debug:\n    msg: \"{{ lookup('file', where) }}\"\n"
        files = {
            ZETA: values_playbook({}, ("plain",)),
            PLAIN_TASKS: looked,
            "ansible/roles/plain/defaults/main.yml": "where: files/a\n",
            UNAPPLIED_TEMPLATE: "a\n",
        }
        base = self.change({**files, ZETA_VALUES: "unrelated: 1\n"})
        newer = self.change({UNAPPLIED_TEMPLATE: "b\n"})
        self.assertEqual(EMPTY, decide_host(self.repo.root, "zeta", base, newer).cls)
        base = self.change({ZETA_VALUES: "where: elsewhere/b\n"})
        newer = self.change({UNAPPLIED_TEMPLATE: "c\n"})
        self.assertEqual(UNPROVABLE, decide_host(self.repo.root, "zeta", base, newer).cls)


class UnfollowablePaths(Fixture):
    """A path the reader cannot follow makes a host read as the host-less form does."""

    def test_each_form_blocks_a_change_in_a_role_the_host_does_not_apply(self) -> None:
        assert_an_unfollowable_path_blocks_a_change_in_an_unapplied_role(self.repo)

    def test_the_host_less_class_of_that_change_is_unprovable(self) -> None:
        base = self.change({UNAPPLIED_TEMPLATE: "a\n"})
        newer = self.change({UNAPPLIED_TEMPLATE: "b\n"})
        self.assertEqual(UNPROVABLE, decide(self.repo.root, base, newer).cls)

    def test_a_path_that_can_be_followed_leaves_the_role_unapplied(self) -> None:
        self.change({UNAPPLIED_TEMPLATE: "a\n"})
        for form, text in FOLLOWED.items():
            with self.subTest(form=form):
                base = self.change({PLAIN_TASKS: text})
                newer = self.change({UNAPPLIED_TEMPLATE: f"changed {base}\n"})
                found = decide_hosts(self.repo.root, ["delta"], base, newer)["delta"]
                # The relative form is followed, so the role is reached and blocks.
                expected = UNPROVABLE if "../ci_jump" in text else EMPTY
                self.assertEqual(expected, found.cls)

    def test_the_finding_names_the_file_that_cannot_be_followed(self) -> None:
        self.change({UNAPPLIED_TEMPLATE: "a\n"})
        base = self.change({PLAIN_TASKS: UNFOLLOWABLE["a base put through a filter"]})
        newer = self.change({UNAPPLIED_TEMPLATE: "b\n"})
        found = decide_host(self.repo.root, "delta", base, newer)
        self.assertIn(
            f"{PLAIN_TASKS} holds a path that cannot be followed", found.findings[-1].rule
        )

    def test_a_host_with_one_reads_every_role_for_what_the_range_changes_outside_ansible(
        self,
    ) -> None:
        # Only ci_jump, which delta does not apply, names this file; with a path the reader
        # cannot follow, delta may reach it, as the host-less form says.
        newer = self.change({READ: "changed\n"})
        self.assertEqual(EMPTY, self.classes(newer, ("delta",))["delta"])
        base = self.change({PLAIN_TASKS: UNFOLLOWABLE["a base put through a filter"]})
        newer = self.change({READ: "changed again\n"})
        self.assertEqual(
            UNPROVABLE, decide_hosts(self.repo.root, ["delta"], base, newer)["delta"].cls
        )
        self.assertEqual(UNPROVABLE, decide(self.repo.root, base, newer).cls)

    def test_an_unfollowable_path_in_a_role_no_host_applies_is_not_read(self) -> None:
        self.change({UNAPPLIED_TEMPLATE: "a\n"})
        base = self.change(
            {"ansible/roles/ci_jump/tasks/main.yml": UNFOLLOWABLE["a templated include"]}
        )
        newer = self.change({"ansible/roles/host_baseline/templates/a.j2": "b\n"})
        self.assertEqual(EMPTY, decide_hosts(self.repo.root, ["delta"], base, newer)["delta"].cls)


def alpha_playbook(baseline_entry: str, plain_entry: str = "    - role: ../roles/plain") -> str:
    """Return alpha's playbook with the given lines as the entries of host_baseline and plain."""
    return (
        "- name: A host\n  hosts: all\n  vars:\n    enrolled_host: alpha\n  roles:\n"
        f"{plain_entry}\n{baseline_entry}\n"
    )


BASELINE = "    - role: ../roles/host_baseline"
ALPHA_PATH = "ansible/playbooks/alpha.yml"


def assert_a_changed_entry_of_a_listed_role_blocks(repo: Repository) -> None:
    """Assert a change to how the playbook calls a listed role is unprovable for that host.

    Raises:
        AssertionError: the host reads another class for one of the changes.
    """
    for what, entry in (
        ("vars", f"{BASELINE}\n      vars:\n        x: 1"),
        ("when", f"{BASELINE}\n      when: x is defined"),
        ("tags", f"{BASELINE}\n      tags: [a]"),
    ):
        base = repo.commit({ALPHA_PATH: alpha_playbook(BASELINE)})
        newer = repo.commit({ALPHA_PATH: alpha_playbook(entry)})
        found = decide_hosts(repo.root, ["alpha"], base, newer)["alpha"]
        if found.cls != UNPROVABLE:
            message = f"a changed {what} on the entry of a listed role: alpha is {found.cls}"
            raise AssertionError(message)


class PlaybookEntry(Fixture):
    """A change to how a playbook calls a listed role is unprovable for that host."""

    def test_a_changed_entry_of_a_listed_role_is_unprovable_naming_the_role(self) -> None:
        assert_a_changed_entry_of_a_listed_role_blocks(self.repo)
        base = head(self.repo)
        newer = self.change({ALPHA_PATH: alpha_playbook(f"{BASELINE}\n      tags: [b]")})
        found = decide_host(self.repo.root, "alpha", base, newer)
        self.assertIn("host_baseline", " ".join(f.rule for f in found.findings))

    def test_the_same_entry_is_not_a_change(self) -> None:
        base = self.change({ALPHA_PATH: alpha_playbook(f"{BASELINE}\n      tags: [a]")})
        newer = self.change({ALPHA_PATH: alpha_playbook(f"{BASELINE}\n      tags: [a]")})
        self.assertEqual(EMPTY, decide_hosts(self.repo.root, ["alpha"], base, newer)["alpha"].cls)

    def test_a_changed_entry_of_a_role_not_listed_is_only_a_playbook_change(self) -> None:
        base = self.change({ALPHA_PATH: alpha_playbook(BASELINE)})
        plain = "    - role: ../roles/plain\n      vars:\n        x: 1"
        newer = self.change({ALPHA_PATH: alpha_playbook(BASELINE, plain)})
        self.assertEqual(PROOF, decide_hosts(self.repo.root, ["alpha"], base, newer)["alpha"].cls)

    def test_another_host_is_not_blocked_by_alphas_entry(self) -> None:
        base = head(self.repo)
        newer = self.change({ALPHA_PATH: alpha_playbook(f"{BASELINE}\n      tags: [c]")})
        found = decide_hosts(self.repo.root, ["alpha", "delta"], base, newer)
        self.assertEqual(UNPROVABLE, found["alpha"].cls)
        self.assertEqual(PROOF, found["delta"].cls)

    def test_ignoring_a_changed_entry_turns_the_entry_assertion_red_naming_the_vars(self) -> None:
        risk_class._reach_module()
        import skipped_reach

        with mock.patch.object(skipped_reach, "entries_of", return_value=""):
            with self.assertRaises(AssertionError) as caught:
                assert_a_changed_entry_of_a_listed_role_blocks(self.repo)
        self.assertIn("vars", str(caught.exception))


class LookupRule(unittest.TestCase):
    """The closed rule for `lookup` of a file, a template or a glob (unresolved_paths)."""

    FOLLOWED_TEXT = frozenset({"where"})

    def flagged(self, text: str) -> bool:
        return risk_class.unresolved_paths(text, self.FOLLOWED_TEXT)

    def test_a_quoted_path_or_one_that_starts_with_one_is_followed(self) -> None:
        for text in (
            "{{ lookup('file', 'a.txt') }}",
            "{{ lookup('ansible.builtin.template', 'a.j2') }}",
            "{{ lookup('file', 'files/' ~ item, rstrip=false) }}",
            "{{ lookup('file', role_path ~ '/files/a') }}",
        ):
            with self.subTest(text=text):
                self.assertFalse(self.flagged(text))

    def test_a_name_that_some_text_sets_to_a_literal_is_followed_and_others_are_not(self) -> None:
        self.assertFalse(self.flagged("{{ lookup('file', where) }}"))
        self.assertFalse(self.flagged("{{ lookup('file', where ~ '/x') }}"))
        self.assertTrue(self.flagged("{{ lookup('file', other) }}"))
        self.assertTrue(risk_class.unresolved_paths("{{ lookup('file', where) }}"))

    def test_a_call_a_filter_or_an_index_is_not_followed(self) -> None:
        for text in (
            "{{ lookup('file', (where | default('x'))) }}",
            "{{ lookup('file', where | default('x')) }}",
            "{{ lookup('file', get_path(where)) }}",
            "{{ query('template', paths[0]) }}",
            "{{ lookup('ansible.builtin.fileglob', '{{ x }}/*') }}",
            "{{ lookup('first_found', files) }}",
        ):
            with self.subTest(text=text):
                self.assertTrue(self.flagged(text))

    def test_other_lookups_are_not_read(self) -> None:
        self.assertFalse(self.flagged("{{ lookup('env', name) }}"))
        self.assertFalse(self.flagged("{{ lookup('pipe', cmd) }}"))

    def test_a_role_path_is_followed_only_as_the_start_of_a_literal_path(self) -> None:
        for text in (
            "src: '{{ role_path }}/files/a'",
            "src: '{{ role_path }}/../../tools/x.py'",
            "src: '{{ role_path }}/{{ item.source }}'",
            "x: \"{{ role_path ~ '/files/a' }}\"",
        ):
            with self.subTest(text=text):
                self.assertFalse(self.flagged(text))
        for text in (
            "x: '{{ role_path }}'",
            "x: '{{ role_path | dirname }}/a'",
            "x: '{{ role_path.rsplit(\"/\", 1)[0] }}/a'",
            "x: '{{ role_path + item }}'",
            "x: '{{ role_path ~ item }}'",
            "x: '{{ role_path[1:] }}/a'",
        ):
            with self.subTest(text=text):
                self.assertTrue(self.flagged(text))

    def test_the_real_tree_applied_by_each_real_host_flags_nothing(self) -> None:
        tip = subprocess.run(  # noqa: S603 - fixed git arguments
            ["git", "-C", str(risk_class.REPO_ROOT), "rev-parse", "HEAD"],  # noqa: S607
            capture_output=True,
            check=True,
            text=True,
        ).stdout.strip()
        for host in ("app1", "appt1", "db1", "dbt1", "demo1", "edge1", "edget", "ops1"):
            with self.subTest(host=host):
                applies = risk_class.host_applies(risk_class.REPO_ROOT, host, tip, tip)
                self.assertEqual((), applies.unresolved)


class TopOfRole(Fixture):
    """Only README.md and pyproject.toml at the top of a role may read as not delivered."""

    def test_any_other_file_at_the_top_of_an_unapplied_role_keeps_the_host_less_class(self) -> None:
        newer = self.change({"ansible/roles/ci_jump/Makefile": "x\n"})
        host_less = decide(self.repo.root, self.base, newer).cls
        self.assertEqual(UNPROVABLE, host_less)
        self.assertEqual(UNPROVABLE, self.classes(newer)["delta"])

    def test_a_readme_at_the_top_of_an_unapplied_role_is_empty(self) -> None:
        newer = self.change({"ansible/roles/ci_jump/README.md": "x\n"})
        self.assertEqual(EMPTY, self.classes(newer)["delta"])

    def test_a_task_that_could_take_a_role_directory_whole_keeps_a_pyproject_unprovable(
        self,
    ) -> None:
        for number, (form, text) in enumerate(WHOLE_DIRECTORY.items()):
            with self.subTest(form=form):
                base = self.change({PLAIN_TASKS: text})
                newer = self.change({UNAPPLIED_TOOLING: f"[tool.n{number}]\n"})
                found = decide_hosts(self.repo.root, ["delta"], base, newer)["delta"]
                self.assertEqual(UNPROVABLE, found.cls)

    def test_a_task_that_reads_only_inside_its_own_subdirectories_does_not(self) -> None:
        for number, (form, text) in enumerate(FOLLOWED.items()):
            if "../" in text:
                continue
            with self.subTest(form=form):
                base = self.change({PLAIN_TASKS: text})
                newer = self.change({UNAPPLIED_TOOLING: f"[tool.n{number}]\n"})
                found = decide_hosts(self.repo.root, ["delta"], base, newer)["delta"]
                self.assertEqual(EMPTY, found.cls)


class Boundary(Fixture):
    """Whatever fails after the host is read is unprovable, never a crash and never proof."""

    def _every_host(self, patched: str) -> dict[str, str]:
        newer = self.change({"ansible/roles/plain/templates/a.j2": "b\n"})
        with mock.patch.object(risk_class, patched, side_effect=RuntimeError("boom")):
            found = decide_hosts(self.repo.root, ["alpha", "delta"], self.base, newer)
        for verdict in found.values():
            self.assertIn("boom", verdict.findings[0].rule)
        return {host: verdict.cls for host, verdict in found.items()}

    def test_a_failure_in_each_step_after_the_host_is_read_is_unprovable_with_its_reason(
        self,
    ) -> None:
        for name in (
            "build_outside",
            "_links_of_applied_roles",
            "host_verdict",
            "role_set_findings",
        ):
            with self.subTest(step=name):
                self.assertEqual({UNPROVABLE}, set(self._every_host(name).values()))

    def test_the_program_prints_a_class_when_the_host_form_fails_for_any_reason(self) -> None:
        newer = self.change({"ansible/roles/plain/templates/a.j2": "b\n"})
        out = io.StringIO()
        with (
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(io.StringIO()),
            mock.patch.object(risk_class, "_changed", side_effect=ValueError("boom")),
        ):
            code = main(["--host", "alpha", self.base, newer], repo=self.repo.root)
        self.assertEqual(0, code)
        self.assertEqual([UNPROVABLE], out.getvalue().splitlines()[:1])
        self.assertIn("ValueError: boom", out.getvalue())

    def test_the_host_less_form_still_raises_what_it_always_raised(self) -> None:
        newer = self.change({"ansible/roles/plain/templates/a.j2": "b\n"})
        with (
            mock.patch.object(risk_class, "_changed", side_effect=ValueError("boom")),
            self.assertRaises(ValueError),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            main([self.base, newer], repo=self.repo.root)


class Program(Fixture):
    def _run(self, *arguments: str) -> list[str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(0, main(list(arguments), repo=self.repo.root))
        return out.getvalue().splitlines()

    def test_the_host_option_prints_that_hosts_class_and_findings(self) -> None:
        newer = self.change({LOCKED_ALPHA: "- ansible.builtin.debug:\n    msg: y\n"})
        lines = self._run("--host", "alpha", self.base, newer)
        self.assertEqual(UNPROVABLE, lines[0])
        self.assertIn(
            f"  unprovable  {LOCKED_ALPHA}  {GUARDED_WHY}",
            lines,
        )
        self.assertEqual(EMPTY, self._run("--host", "delta", self.base, newer)[0])

    def test_without_the_option_the_program_answers_as_it_always_did(self) -> None:
        newer = self.change({LOCKED_ALPHA: "- ansible.builtin.debug:\n    msg: y\n"})
        self.assertEqual(
            [
                UNPROVABLE,
                f"  unprovable  {LOCKED_ALPHA}  {GUARDED_WHY}",
            ],
            self._run(self.base, newer),
        )

    def test_a_malformed_host_option_is_a_usage_error(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = main(["--host", "../x", self.base, self.base], repo=self.repo.root)
        self.assertEqual(2, code)
        self.assertEqual(UNPROVABLE, out.getvalue().splitlines()[0])


class SabotagePerHost(unittest.TestCase):
    """The per-host class: each mechanism broken in turn turns its assertion red."""

    def setUp(self) -> None:
        self.repo = Repository()
        self.addCleanup(self.repo.temp.cleanup)
        self.repo.commit(dict(BASE_FILES), dict(LINKS))

    def assertions(self) -> tuple[tuple[str, Callable[[Repository], None]], ...]:
        return (
            ("unapplied", assert_unapplied_role_does_not_block),
            ("reached", assert_reached_role_still_blocks),
            ("global", assert_global_paths_block_every_host),
            ("unknown", assert_unknown_host_is_unprovable),
            ("role set", assert_a_listed_role_switched_in_the_playbook_blocks),
            ("unfollowable", assert_an_unfollowable_path_blocks_a_change_in_an_unapplied_role),
            ("top files", assert_other_top_files_keep_the_host_less_class),
            ("whole directory", assert_a_whole_directory_read_keeps_a_pyproject_unprovable),
        )

    def test_the_real_code_passes_every_assertion(self) -> None:
        for name, assertion in self.assertions():
            with self.subTest(assertion=name):
                assertion(self.repo)

    def test_scoping_switched_off_turns_the_unapplied_role_assertion_red(self) -> None:
        with mock.patch.object(risk_class, "unapplied_reason", return_value=None):
            with self.assertRaises(AssertionError) as caught:
                assert_unapplied_role_does_not_block(self.repo)
        self.assertIn("host_baseline", str(caught.exception))

    def test_dependency_following_switched_off_turns_the_reached_role_assertion_red(self) -> None:
        risk_class._reach_module()
        import skipped_reach

        with mock.patch.object(skipped_reach, "pulled_in", return_value=set()):
            with self.assertRaises(AssertionError) as caught:
                assert_reached_role_still_blocks(self.repo)
        self.assertIn("beta", str(caught.exception))

    def test_the_global_guard_switched_off_turns_the_global_path_assertion_red(self) -> None:
        real = risk_class.unapplied_reason

        def without_guard(path: str, rules: Rules, applies: risk_class.HostApplies) -> str | None:
            return real(path, replace(rules, never=replace(rules.never, paths=())), applies)

        with mock.patch.object(risk_class, "unapplied_reason", without_guard):
            with self.assertRaises(AssertionError) as caught:
                assert_global_paths_block_every_host(self.repo)
        self.assertIn("pull_trigger", str(caught.exception))
        self.assertIn("pull_trigger.py", " ".join(GLOBAL_PATHS))

    def test_ignoring_a_changed_role_set_turns_the_role_set_assertion_red(self) -> None:
        with mock.patch.object(risk_class, "role_set_findings", return_value=[]):
            with self.assertRaises(AssertionError) as caught:
                assert_a_listed_role_switched_in_the_playbook_blocks(self.repo)
        self.assertIn("added to the playbook", str(caught.exception))

    def test_not_seeing_an_unfollowable_path_turns_its_assertion_red(self) -> None:
        with mock.patch.object(risk_class, "unresolved_paths", return_value=False):
            with self.assertRaises(AssertionError) as caught:
                assert_an_unfollowable_path_blocks_a_change_in_an_unapplied_role(self.repo)
        self.assertIn("a base put through a filter", str(caught.exception))

    def test_every_top_file_read_as_not_delivered_turns_the_top_files_assertion_red(self) -> None:
        with mock.patch.object(risk_class, "DOCUMENT_FILES", frozenset({"README.md", "Makefile"})):
            with self.assertRaises(AssertionError) as caught:
                assert_other_top_files_keep_the_host_less_class(self.repo)
        self.assertIn("Makefile", str(caught.exception))

    def test_not_reading_a_changed_value_turns_the_value_assertion_red(self) -> None:
        assert_a_changed_value_a_listed_role_reads_blocks(self.repo)
        with mock.patch.object(risk_class, "_value_reads", return_value=()):
            with self.assertRaises(AssertionError) as caught:
                assert_a_changed_value_a_listed_role_reads_blocks(self.repo)
        self.assertIn("owner value read", str(caught.exception))

    def test_the_old_lookup_spellings_turn_the_unfollowable_assertion_red(self) -> None:
        old = re.compile(
            r"\b(?:lookup|query|q)\s*\(\s*(['\"])(?:ansible\.builtin\.)?"
            r"(?:file|template|fileglob|first_found)\1\s*,"
        )
        with mock.patch.object(risk_class, "LOOKUP_CALL", old):
            with self.assertRaises(AssertionError) as caught:
                assert_an_unfollowable_path_blocks_a_change_in_an_unapplied_role(self.repo)
        self.assertIn("a lookup written with escaped double quotes", str(caught.exception))

    def test_a_filetree_lookup_not_read_turns_the_unfollowable_assertion_red(self) -> None:
        without = re.compile(
            risk_class.LOOKUP_CALL.pattern.replace("|filetree", ""), risk_class.LOOKUP_CALL.flags
        )
        with mock.patch.object(risk_class, "LOOKUP_CALL", without):
            with self.assertRaises(AssertionError) as caught:
                assert_an_unfollowable_path_blocks_a_change_in_an_unapplied_role(self.repo)
        self.assertIn("a lookup of a file tree", str(caught.exception))

    def test_counting_a_module_parameter_as_a_name_set_turns_the_assertion_red(self) -> None:
        with mock.patch.object(risk_class, "_value_text", lambda _path, text: text):
            with self.assertRaises(AssertionError) as caught:
                assert_an_unfollowable_path_blocks_a_change_in_an_unapplied_role(self.repo)
        self.assertIn("a name that only a module parameter sets", str(caught.exception))

    def test_never_seeing_a_whole_directory_read_turns_its_assertion_red(self) -> None:
        with mock.patch.object(risk_class, "whole_role_read", return_value=False):
            with self.assertRaises(AssertionError) as caught:
                assert_a_whole_directory_read_keeps_a_pyproject_unprovable(self.repo)
        self.assertIn("a directory sync", str(caught.exception))

    def test_a_reader_that_reads_nothing_on_failure_turns_the_unknown_host_assertion_red(
        self,
    ) -> None:
        real = risk_class.host_applies

        def reads_nothing(repo: Path, host: str, older: str, newer: str) -> risk_class.HostApplies:
            try:
                return real(repo, host, older, newer)
            except risk_class.HostUndecidableError:
                return risk_class.HostApplies(host, frozenset(), {}, "")

        with mock.patch.object(risk_class, "host_applies", reads_nothing):
            with self.assertRaises(AssertionError) as caught:
                assert_unknown_host_is_unprovable(self.repo)
        self.assertIn("nohost", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
