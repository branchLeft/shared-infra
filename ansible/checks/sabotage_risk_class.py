"""Red-then-green proof that risk_class guards what the list names (run by ansible-offline.yml).

A role, an installed tool, a kept path or a trust prefix dropped from the reviewed list, a
planted reference the list does not cover, and the symlink attribution switched off must each
turn the matching assertion red, naming it. The real list must keep every assertion green. The
names below are written out, so shrinking the list is a red here and never a quiet edit. See
risk_class.md.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from unittest import mock

import risk_class
from risk_class import (
    EMPTY,
    LIST_PATH,
    REPO_ROOT,
    UNPROVABLE,
    Link,
    Outside,
    Rules,
    decide,
    host_reaching,
    load_rules,
    read_links,
    tool_reference_problems,
    unlisted_container_users,
    verdict,
)
from test_risk_class import Repository
from test_risk_class_host import (
    BASE_FILES,
    GLOBAL_PATHS,
    LINKS,
    assert_global_paths_block_every_host,
    assert_reached_role_still_blocks,
    assert_unapplied_role_does_not_block,
    assert_unknown_host_is_unprovable,
)

LIST_TEXT = (REPO_ROOT / LIST_PATH).read_text(encoding="utf-8")
ROLE_LISTS = ("lock_out_roles", "data_roles", "container_unexercisable_roles")
# Every role the list names, written out: any one dropped from the list is a red naming it.
LOCK_OUT_ROLES = (
    "ansible_runtime",
    "breakglass_grant_host",
    "breakglass_mint_host",
    "ci_jump",
    "ci_login",
    "ci_step_login",
    "demo1_build",
    "deploy_slot_keys",
    "deploy_tooling",
    "edge_firewall",
    "edge_stack",
    "egress_nat",
    "export_bundler",
    "host_baseline",
    "host_look",
    "pull_trigger",
    "spool_path_account",
    "tenant_scrape_tunnel",
    "tunnel_account",
)
DATA_ROLES = (
    "control_plane_db",
    "db1_grants",
    "backup_restore",
    "backup_worker",
    "binlog_pull",
    "control_plane",
    "control_plane_backup",
    "db1_backup_timers",
    "db1_stack",
    "db_t1",
    "db_t1_tenant_entry",
    "demo1_egress_spool",
    "host_tls_identity",
    "mail_collector",
    "media_backup",
    "monitoring_stack",
    "mx1_stack",
    "nextcloud_stack",
    "provisioning_controller_host",
    "ring_controller_host",
    "safety_channel_key",
    "storage_gateway",
    "tenant_onboarding",
)
# Roles whose tasks run a firewall, kernel or mount tool that a container cannot exercise.
CONTAINER_ROLES = ("edge_firewall", "status_page", "sweego_receiver", "tenant_compose")
# Installed tools that a role or a playbook reads on a host.
INSTALLED_TOOLS = (
    "ansible/tools/host_look.py",
    "ansible/tools/look_known_hosts",
    "ansible/tools/look/facts.json",
    "ansible/tools/seed_host_inputs.py",
)
# The paths kept out of the not-host-reaching kinds, and the prefixes that are unprovable.
KEPT_PATHS = (
    "ansible/checks/risk_class.json",
    "ansible/checks/risk_class.py",
    ".github/workflows/ansible-delivery.yml",
    ".github/workflows/ci.yml",
    ".github/workflows/publish-edge-caddy.yml",
    ".github/workflows/publish-hetzner-host.yml",
)
UNPROVABLE_PREFIXES = (
    "ansible/trust/",
    "ansible/playbooks/includes/require_signers.yml",
    "ansible/roles/pull_trigger/files/pull_trigger.py",
    "ansible/checks/risk_class",
    ".github/",
)
# Real files that a role delivers through a symlink, with the role that holds the link.
LINKED_FILES = (
    ("hetzner/control-plane/stack/compose.yml", "control_plane"),
    ("hetzner/status/stack/config.yaml", "status_page"),
    ("mail/provision/docker-compose.yml", "mx1_stack"),
)


def _document() -> dict[str, object]:
    """Return the real list as a document, for a planted defect to change."""
    document: dict[str, object] = json.loads(LIST_TEXT)
    return document


def _without(document: dict[str, object], key: str, drop: object) -> None:
    """Remove ``drop`` from the list at ``key`` of ``document``."""
    value = document[key]
    if isinstance(value, list):
        document[key] = [item for item in value if item != drop]


def assert_role_is_named(rules: Rules, role: str) -> None:
    """Assert that the list names ``role``.

    Raises:
        AssertionError: the role is on none of the role lists.
    """
    if role not in rules.lock_out_roles | rules.data_roles | rules.container_roles:
        message = f"{role}: the list no longer names this role"
        raise AssertionError(message)


def assert_role_is_unprovable(rules: Rules, role: str) -> None:
    """Assert that a change to a data file of ``role`` is unprovable.

    Raises:
        AssertionError: the change is another class, so the list does not guard the role.
    """
    # A data directory: only the list makes it unprovable, since any other role's is proof.
    path = f"ansible/roles/{role}/templates/guarded.j2"
    cls = verdict([path], rules, frozenset({role})).cls
    if cls != UNPROVABLE:
        message = f"{role}: a change to {path} is {cls}, so the list does not guard it"
        raise AssertionError(message)


def assert_tools_are_listed(rules: Rules, root: Path) -> None:
    """Assert that every reference into ansible/tools/ under ``root`` is on the list.

    Raises:
        AssertionError: a reference is not on the list, or names a directory or nothing.
    """
    problems = tool_reference_problems(root, rules)
    if problems:
        raise AssertionError("; ".join(problems))


def assert_container_roles_are_listed(rules: Rules) -> None:
    """Assert that every role using a container-unexercisable module is on the list.

    Raises:
        AssertionError: a role uses such a module and is not listed.
    """
    problems = unlisted_container_users(REPO_ROOT, rules)
    if problems:
        raise AssertionError("; ".join(problems))


def assert_path_is_kept(rules: Rules, path: str) -> None:
    """Assert that ``path`` is not dropped by name, so it reaches the classifier.

    Raises:
        AssertionError: the path is dropped as not host-reaching.
    """
    if not host_reaching(path, rules):
        message = f"{path}: dropped as not host-reaching, so the list does not keep it"
        raise AssertionError(message)


def assert_prefix_is_listed(rules: Rules, prefix: str) -> None:
    """Assert that ``prefix`` is one of the unprovable prefixes.

    Raises:
        AssertionError: the prefix is not on the list.
    """
    if prefix not in {entry.text for entry in rules.unprovable_prefixes}:
        message = f"{prefix}: the list no longer names this unprovable prefix"
        raise AssertionError(message)


def assert_linked_file_is_not_empty(path: str, role: str, links: tuple[Link, ...]) -> None:
    """Assert that a change to ``path``, which ``role`` delivers through a link, is not empty.

    Raises:
        AssertionError: the change is empty, or the finding does not name the role.
    """
    found = verdict([path], load_rules(LIST_TEXT), frozenset({role}), Outside(links=links))
    if found.cls == EMPTY or role not in found.findings[0].rule:
        message = f"{path}: a change is {found.cls}, though the role {role} delivers it"
        raise AssertionError(message)


def assert_planted_link_is_unprovable(rules: Rules, repo: Repository, base: str, link: str) -> None:
    """Assert that a change to the target of ``link`` is unprovable, and names the link.

    Raises:
        AssertionError: the change is another class, or its findings do not name the link.
    """
    newer = repo.commit({"hetzner/planted/target.yml": "changed"})
    with mock.patch.object(risk_class, "load_rules", return_value=rules):
        found = decide(repo.root, base, newer)
    named = any(link in finding.rule for finding in found.findings)
    if found.cls != UNPROVABLE or not named:
        message = f"{link}: a change to its target is {found.cls}, so the link is not attributed"
        raise AssertionError(message)


class Sabotage(unittest.TestCase):
    def test_the_real_list_names_every_role_written_out_here(self) -> None:
        rules = load_rules(LIST_TEXT)
        self.assertEqual(set(LOCK_OUT_ROLES), set(rules.lock_out_roles))
        self.assertEqual(set(DATA_ROLES), set(rules.data_roles))
        self.assertEqual(set(CONTAINER_ROLES), set(rules.container_roles))

    def test_the_real_list_guards_every_named_role(self) -> None:
        for role in sorted({*LOCK_OUT_ROLES, *DATA_ROLES, *CONTAINER_ROLES}):
            with self.subTest(role=role):
                assert_role_is_named(load_rules(LIST_TEXT), role)
                assert_role_is_unprovable(load_rules(LIST_TEXT), role)

    def test_a_role_dropped_from_the_list_turns_the_assertion_red_naming_it(self) -> None:
        for role in sorted({*LOCK_OUT_ROLES, *DATA_ROLES, *CONTAINER_ROLES}):
            document = _document()
            for key in ROLE_LISTS:
                _without(document, key, role)
            with self.subTest(role=role):
                for assertion in (assert_role_is_named, assert_role_is_unprovable):
                    with self.assertRaises(AssertionError) as caught:
                        assertion(load_rules(json.dumps(document)), role)
                    self.assertIn(role, str(caught.exception))

    def test_the_real_list_keeps_exactly_the_paths_written_out_here(self) -> None:
        self.assertEqual(set(KEPT_PATHS), set(load_rules(LIST_TEXT).keep))

    def test_the_real_list_keeps_every_path_written_out_here(self) -> None:
        for path in KEPT_PATHS:
            with self.subTest(path=path):
                assert_path_is_kept(load_rules(LIST_TEXT), path)

    def test_a_kept_path_dropped_from_the_list_turns_the_assertion_red_naming_it(self) -> None:
        for path in KEPT_PATHS:
            document = _document()
            section = document["not_host_reaching"]
            self.assertIsInstance(section, dict)
            if isinstance(section, dict):
                _without(section, "keep", path)
            with self.subTest(path=path):
                with self.assertRaises(AssertionError) as caught:
                    assert_path_is_kept(load_rules(json.dumps(document)), path)
                self.assertIn(path, str(caught.exception))

    def test_the_real_list_names_every_unprovable_prefix_written_out_here(self) -> None:
        for prefix in UNPROVABLE_PREFIXES:
            with self.subTest(prefix=prefix):
                assert_prefix_is_listed(load_rules(LIST_TEXT), prefix)

    def test_an_unprovable_prefix_dropped_from_the_list_turns_the_assertion_red_naming_it(
        self,
    ) -> None:
        for prefix in UNPROVABLE_PREFIXES:
            document = _document()
            value = document["unprovable_prefixes"]
            if isinstance(value, list):
                document["unprovable_prefixes"] = [e for e in value if e["prefix"] != prefix]
            with self.subTest(prefix=prefix):
                with self.assertRaises(AssertionError) as caught:
                    assert_prefix_is_listed(load_rules(json.dumps(document)), prefix)
                self.assertIn(prefix, str(caught.exception))

    def test_the_real_tree_references_only_listed_tools(self) -> None:
        assert_tools_are_listed(load_rules(LIST_TEXT), REPO_ROOT)

    def test_an_installed_tool_dropped_from_the_list_turns_the_assertion_red_naming_it(
        self,
    ) -> None:
        for tool in INSTALLED_TOOLS:
            document = _document()
            _without(document, "installed_tools", tool)
            with self.subTest(tool=tool):
                with self.assertRaises(AssertionError) as caught:
                    assert_tools_are_listed(load_rules(json.dumps(document)), REPO_ROOT)
                self.assertIn(tool, str(caught.exception))

    def test_the_real_list_names_every_role_that_uses_a_container_unexercisable_module(
        self,
    ) -> None:
        assert_container_roles_are_listed(load_rules(LIST_TEXT))

    def test_a_container_role_dropped_from_the_list_turns_the_assertion_red_naming_it(self) -> None:
        for role in CONTAINER_ROLES:
            document = _document()
            _without(document, "container_unexercisable_roles", role)
            with self.subTest(role=role):
                with self.assertRaises(AssertionError) as caught:
                    assert_container_roles_are_listed(load_rules(json.dumps(document)))
                self.assertIn(role, str(caught.exception))

    def test_a_planted_whole_directory_reference_turns_the_assertion_red(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "ansible" / "tools").mkdir(parents=True)
            role = root / "ansible" / "roles" / "planted" / "tasks"
            role.mkdir(parents=True)
            (role / "main.yml").write_text(
                "src: '{{ role_path }}/../../tools/'\n", encoding="utf-8"
            )
            with self.assertRaises(AssertionError) as caught:
                assert_tools_are_listed(load_rules(LIST_TEXT), root)
            self.assertIn("directory reference", str(caught.exception))


class SabotageSymlinks(unittest.TestCase):
    """A change to a file a role delivers through a symlink takes the class of the holder."""

    def _planted(self, holder: str, kind: str) -> tuple[Repository, str, str]:
        """Return a repository where ``holder`` links ``kind`` of a file outside ansible/."""
        repo = Repository()
        self.addCleanup(repo.temp.cleanup)
        if kind == "directory":
            link, target = f"ansible/roles/{holder}/files/planted_dir", "hetzner/planted"
        else:
            link, target = f"ansible/roles/{holder}/files/planted.yml", "hetzner/planted/target.yml"
        base = repo.commit(
            {"hetzner/planted/target.yml": "original"}, links={link: f"../../../../{target}"}
        )
        return repo, base, link

    def test_a_link_from_a_locked_role_to_an_outside_file_or_directory_is_attributed(self) -> None:
        for holder in ("ci_jump", "deploy_tooling", "db1_grants"):
            for kind in ("file", "directory"):
                with self.subTest(holder=holder, kind=kind):
                    repo, base, link = self._planted(holder, kind)
                    assert_planted_link_is_unprovable(load_rules(LIST_TEXT), repo, base, link)

    def test_the_planted_link_turns_red_naming_it_when_the_holder_is_not_locked(self) -> None:
        # Red: the holder dropped from every role list, so the link takes the class of an
        # ordinary role and the assertion names the link.
        document = _document()
        for key in ROLE_LISTS:
            _without(document, key, "ci_jump")
        repo, base, link = self._planted("ci_jump", "file")
        with self.assertRaises(AssertionError) as caught:
            assert_planted_link_is_unprovable(load_rules(json.dumps(document)), repo, base, link)
        self.assertIn(link, str(caught.exception))

    def test_the_planted_link_turns_red_naming_it_when_the_attribution_is_switched_off(
        self,
    ) -> None:
        repo, base, link = self._planted("ci_jump", "file")
        with (
            mock.patch.object(risk_class, "read_links", return_value=()),
            self.assertRaises(AssertionError) as caught,
        ):
            assert_planted_link_is_unprovable(load_rules(LIST_TEXT), repo, base, link)
        self.assertIn(link, str(caught.exception))

    def test_the_real_tree_files_a_role_delivers_through_a_link_are_not_empty(self) -> None:
        links = read_links(REPO_ROOT, "HEAD")
        for path, role in LINKED_FILES:
            with self.subTest(path=path):
                assert_linked_file_is_not_empty(path, role, links)

    def test_the_real_tree_files_turn_red_naming_them_when_the_links_are_not_read(self) -> None:
        for path, role in LINKED_FILES:
            with self.subTest(path=path):
                with self.assertRaises(AssertionError) as caught:
                    assert_linked_file_is_not_empty(path, role, ())
                self.assertIn(path, str(caught.exception))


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
