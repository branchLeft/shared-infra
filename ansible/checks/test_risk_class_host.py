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
from test_risk_class import LIST_TEXT, Repository

RULES = load_rules(LIST_TEXT)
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
            prefix.text
            for prefix in RULES.unprovable_prefixes
            if not any(path.startswith(prefix.text) for path in GLOBAL_PATHS)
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
        self.assertIn(f"  unprovable  {LOCKED_ALPHA}  lock-out role host_baseline", lines)
        self.assertEqual(EMPTY, self._run("--host", "delta", self.base, newer)[0])

    def test_without_the_option_the_program_answers_as_it_always_did(self) -> None:
        newer = self.change({LOCKED_ALPHA: "- ansible.builtin.debug:\n    msg: y\n"})
        self.assertEqual(
            [UNPROVABLE, f"  unprovable  {LOCKED_ALPHA}  lock-out role host_baseline"],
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
            return real(path, replace(rules, unprovable_prefixes=()), applies)

        with mock.patch.object(risk_class, "unapplied_reason", without_guard):
            with self.assertRaises(AssertionError) as caught:
                assert_global_paths_block_every_host(self.repo)
        self.assertIn("pull_trigger", str(caught.exception))
        self.assertIn("pull_trigger.py", " ".join(GLOBAL_PATHS))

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
