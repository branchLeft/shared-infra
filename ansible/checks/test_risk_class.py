"""Tests for risk_class: the list, the three classes, attribution, symlinks, modules, tools, git.

The classifier and the scans are tested on fixture trees without git. The git front end is
tested on throwaway repositories, so a rename, a deletion and a bad revision are seen as git
reports them.
"""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from collections.abc import Iterator
from pathlib import Path
from typing import cast

import return_never
from risk_class import (
    EMPTY,
    LIST_PATH,
    NEVER_PATH,
    PROOF,
    REPO_ROOT,
    SEVERITY,
    UNPROVABLE,
    Link,
    ListError,
    Outside,
    Rules,
    build_outside,
    decide,
    host_reaching,
    load_rules,
    main,
    read_links,
    tool_reference_problems,
    tool_references,
    unlisted_container_users,
    verdict,
)

LIST_TEXT = (REPO_ROOT / LIST_PATH).read_text(encoding="utf-8")
NEVER_TEXT = (REPO_ROOT / NEVER_PATH).read_text(encoding="utf-8")
REAL = load_rules(LIST_TEXT, NEVER_TEXT)
ROLES = REPO_ROOT / "ansible" / "roles"
TEMPLATE = "ansible/roles/{role}/templates/guarded.j2"
ON_DISK = frozenset(path.name for path in ROLES.iterdir() if path.is_dir())


def _rules(**changes: object) -> Rules:
    """Return the real rules with the named list entries replaced, for a fixture."""
    document: dict[str, object] = json.loads(LIST_TEXT)
    document.update(changes)
    return load_rules(json.dumps(document), NEVER_TEXT)


def never_without(*dropped: str) -> str:
    """Return the real never-list text with the named roles removed."""
    document: dict[str, object] = json.loads(NEVER_TEXT)
    roles = cast("dict[str, object]", document["roles"])
    document["roles"] = {name: entry for name, entry in roles.items() if name not in dropped}
    return json.dumps(document)


def _cls(paths: list[str], rules: Rules = REAL, roles: frozenset[str] = ON_DISK) -> str:
    """Return the class of a range of ``paths``; every role on disk is an older role."""
    return verdict(paths, rules, roles).cls


def linked_payloads(links: tuple[Link, ...], rules: Rules) -> dict[str, frozenset[str]]:
    """Map each target that a listed role's host-reaching link leads to, to the roles holding it.

    A link under a role's ``molecule`` or ``tests`` directory delivers nothing to a host and is
    left out. Every role that links to the target, and the role whose directory holds it, is
    named, listed or not.
    """
    holders: dict[str, set[str]] = {}
    for link in links:
        parts = link.path.split("/")
        if link.target is None or len(parts) < 4 or parts[:2] != ["ansible", "roles"]:
            continue
        if host_reaching(link.path, rules):
            roles = holders.setdefault(link.target, set())
            roles.add(parts[2])
            # A target inside another role's directory is also held by that role.
            target_parts = link.target.split("/")
            if target_parts[:2] == ["ansible", "roles"] and len(target_parts) > 2:
                roles.add(target_parts[2])
    listed = rules.never_roles
    return {target: frozenset(roles) for target, roles in holders.items() if roles & listed}


def assert_linked_payload_is_unprovable(rules: Rules, links: tuple[Link, ...], target: str) -> None:
    """Assert that a change to ``target``, which a listed role links to, is unprovable.

    Raises:
        AssertionError: the change is another class, so the list does not guard the payload.
    """
    probe = f"{target}/probe.txt" if (REPO_ROOT / target).is_dir() else target
    found = verdict([probe], rules, ON_DISK, Outside(links=links))
    if found.cls != UNPROVABLE:
        message = (
            f"{target}: a change is {found.cls}, so the list does not guard this linked payload"
        )
        raise AssertionError(message)


class RealList(unittest.TestCase):
    def test_every_role_the_list_names_exists_under_ansible_roles(self) -> None:
        missing = sorted(role for role in REAL.never.roles if not (ROLES / role).is_dir())
        self.assertEqual([], missing)

    def test_a_change_in_each_unprovable_role_is_unprovable_naming_the_role(self) -> None:
        for role in sorted(REAL.never_roles):
            with self.subTest(role=role):
                found = verdict([TEMPLATE.format(role=role)], REAL, ON_DISK).findings
                self.assertEqual(UNPROVABLE, found[0].cls)
                self.assertIn(role, found[0].rule)

    def test_the_list_names_every_installed_tool(self) -> None:
        self.assertEqual(
            {
                "ansible/tools/host_look.py",
                "ansible/tools/look_known_hosts",
                "ansible/tools/look/facts.json",
                "ansible/tools/seed_host_inputs.py",
                "ansible/tools/health_gate.py",
                "ansible/tools/health/app1.json",
                "ansible/tools/health/appt1.json",
                "ansible/tools/health/db1.json",
                "ansible/tools/health/dbt1.json",
                "ansible/tools/health/demo1.json",
                "ansible/tools/health/edge1.json",
                "ansible/tools/health/edget.json",
                "ansible/tools/health/explained.json",
                "ansible/tools/health/ops1.json",
            },
            set(REAL.installed_tools),
        )


# Roles that create or own a store whose loss or rollback loses what the repository cannot
# rebuild (a database, the file store, the mail store, a spool, a volume of user content, a
# key made on the host), and roles whose bad or rolled-back version could stop us or CI reaching
# a host (the edge proxy every site is reached through, the CI and step accounts, a break-glass
# route, an sshd drop-in): a release touching one is never put back automatically.
DATA_HOLDING_ROLES = (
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
    "tenant_mail_spool",
    "tenant_onboarding",
)
LOCK_OUT_HOLDING_ROLES = (
    "ansible_runtime",
    "breakglass_grant_host",
    "ci_login",
    "ci_step_login",
    "demo1_build",
    "deploy_slot_keys",
    "edge_stack",
    "export_bundler",
    "host_look",
    "spool_path_account",
    "tenant_scrape_tunnel",
)
# Roles read and left returnable on purpose: each holds no store and no route in, or only
# removes what another listed role makes (the two departure entries, off by default).
LEFT_RETURNABLE_ROLES = (
    "activitypub_db_t1",
    "db_t1_tenant_depart_entry",
    "ntfy_pager",
    "publicpress_website_app1",
    "tenant_depart_entry",
    "tenant_entry",
    "warmup_controller",
    "website_app1",
    "wedding_website_app1",
)
PAYLOAD_PATHS = (
    "templates/x.j2",
    "files/x.conf",
    "defaults/main.yml",
    "vars/main.yml",
    "tasks/main.yml",
    "handlers/main.yml",
    "meta/main.yml",
    "library/m.py",
)


class DataAndEdgeRoles(unittest.TestCase):
    def test_each_store_role_and_each_route_role_is_a_never_role_of_its_kind(self) -> None:
        for role in DATA_HOLDING_ROLES:
            with self.subTest(role=role):
                self.assertIn(REAL.never.roles[role].cls, ("never", "guarded"))
                self.assertIn(REAL.never.roles[role].kind, ("store", "key"))
        for role in LOCK_OUT_HOLDING_ROLES:
            with self.subTest(role=role):
                # Never, or guarded: every file refused but the ones listed provable.
                self.assertIn(REAL.never.roles[role].cls, ("never", "guarded"))
                self.assertIn(REAL.never.roles[role].kind, ("key", "mechanism", "edge"))

    def test_each_listed_role_resolves_to_its_class_for_every_payload_directory(self) -> None:
        for role in (*DATA_HOLDING_ROLES, *LOCK_OUT_HOLDING_ROLES):
            for payload in PAYLOAD_PATHS:
                path = f"ansible/roles/{role}/{payload}"
                if return_never.file_is_never(REAL.never.roles[role], payload) is None:
                    continue  # a file the list names provable; test_return_never.py reads those
                with self.subTest(path=path):
                    found = verdict([path], REAL, ON_DISK).findings
                    self.assertEqual(1, len(found))
                    self.assertEqual(UNPROVABLE, found[0].cls)
                    self.assertTrue(
                        found[0].rule.startswith(("never", "file of guarded role")), found[0].rule
                    )
                    self.assertIn(role, found[0].rule)

    def test_a_release_touching_any_listed_role_is_not_automatically_returnable(self) -> None:
        for role in (*DATA_HOLDING_ROLES, *LOCK_OUT_HOLDING_ROLES):
            with self.subTest(role=role):
                # Alone, and among harmless proof and empty changes: the most severe decides.
                for paths in (
                    [f"ansible/roles/{role}/tasks/main.yml"],
                    [
                        "docs/index.md",
                        "ansible/roles/website_app1/templates/x.j2",
                        f"ansible/roles/{role}/templates/x.j2",
                    ],
                ):
                    self.assertEqual(UNPROVABLE, _cls(paths))

    def test_a_role_read_and_left_off_the_list_stays_proof_for_the_same_paths(self) -> None:
        for role in LEFT_RETURNABLE_ROLES:
            with self.subTest(role=role):
                self.assertNotIn(role, REAL.never_roles)
                for payload in PAYLOAD_PATHS:
                    self.assertEqual(PROOF, _cls([f"ansible/roles/{role}/{payload}"]))


class EmptyClass(unittest.TestCase):
    def test_a_change_of_only_not_host_reaching_kinds_is_empty(self) -> None:
        paths = [
            "docs/index.md",
            "ansible/roles/website_app1/README.md",
            "ansible/roles/website_app1/molecule/default/converge.yml",
            "ansible/roles/website_app1/tests/unit/test_site.py",
            "ansible/checks/check_enrolment.py",
            "ansible/tools/README.md",
            "ansible/harness/run.py",
            ".github/workflows/standards.yml",
        ]
        self.assertEqual(EMPTY, _cls(paths))

    def test_an_empty_range_is_empty(self) -> None:
        self.assertEqual(EMPTY, _cls([]))

    def test_an_uninstalled_tool_is_empty(self) -> None:
        self.assertEqual(EMPTY, _cls(["ansible/tools/carry_broker_release.py"]))

    def test_a_path_outside_ansible_that_no_role_reads_is_empty(self) -> None:
        self.assertEqual(EMPTY, _cls(["hetzner/edge/render.ts"]))

    def test_a_not_host_reaching_name_inside_a_role_payload_still_reaches_a_host(self) -> None:
        # A directory copied whole to a host carries its notes and test-named files with it.
        cases = {
            "ansible/roles/ci_jump/files/motd.md": UNPROVABLE,
            "ansible/roles/ci_jump/files/test_probe.sh": UNPROVABLE,
            "ansible/roles/ci_jump/files/tests/x.conf": UNPROVABLE,
            "ansible/roles/db1_grants/files/molecule/x.sql": UNPROVABLE,
            "ansible/roles/website_app1/templates/notes.md": PROOF,
            "ansible/roles/website_app1/files/tests/x.conf": PROOF,
            "ansible/roles/website_app1/library/test_module.py": PROOF,
            "ansible/roles/website_app1/README.md": EMPTY,
            "ansible/roles/website_app1/tests/unit/test_site.py": EMPTY,
            "ansible/roles/website_app1/molecule/default/x.md": EMPTY,
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                self.assertEqual(expected, _cls([path]))


class ProofClass(unittest.TestCase):
    def test_every_payload_directory_of_a_role_not_on_the_list_is_proof(self) -> None:
        for kind in (
            "templates/x.j2",
            "files/sudoers",
            "files/authorized_keys",
            "defaults/main.yml",
            "vars/main.yml",
            "tasks/main.yml",
            "handlers/main.yml",
            "meta/main.yml",
            "library/m.py",
        ):
            with self.subTest(kind=kind):
                self.assertEqual(PROOF, _cls([f"ansible/roles/website_app1/{kind}"]))

    def test_the_list_has_no_class_between_empty_and_proof(self) -> None:
        self.assertEqual(
            ["empty", "proof", "unprovable"], sorted(SEVERITY, key=SEVERITY.__getitem__)
        )

    def test_a_new_role_is_proof_even_in_its_templates(self) -> None:
        self.assertEqual(PROOF, _cls(["ansible/roles/brand_new/templates/x.j2"], roles=frozenset()))

    def test_playbooks_inventories_patterns_and_owner_values_are_proof(self) -> None:
        for path in (
            "ansible/playbooks/app1.yml",
            "ansible/inventories/production/hosts.yml",
            "ansible/patterns/x.yml",
            "ansible/owner_vars/ops1.yml",
        ):
            with self.subTest(path=path):
                self.assertEqual(PROOF, _cls([path]))

    def test_an_installed_tool_is_proof(self) -> None:
        self.assertEqual(PROOF, _cls(["ansible/tools/host_look.py"]))


class UnprovableClass(unittest.TestCase):
    def test_a_lock_out_role_is_unprovable_whatever_the_path(self) -> None:
        found = verdict(["ansible/roles/ci_jump/defaults/main.yml"], REAL, ON_DISK).findings
        self.assertEqual(
            ["file of guarded role ci_jump that is not listed provable"], [f.rule for f in found]
        )

    def test_a_data_role_is_unprovable_whatever_the_path(self) -> None:
        self.assertEqual(UNPROVABLE, _cls(["ansible/roles/backup_worker/templates/x.j2"]))

    def test_a_container_unexercisable_role_is_unprovable_whatever_the_path(self) -> None:
        self.assertEqual(UNPROVABLE, _cls(["ansible/roles/tenant_compose/tasks/main.yml"]))

    def test_the_signer_include_and_the_trust_tree_are_unprovable(self) -> None:
        self.assertEqual(UNPROVABLE, _cls(["ansible/playbooks/includes/require_signers.yml"]))
        self.assertEqual(UNPROVABLE, _cls(["ansible/trust/app1.yml"]))

    def test_the_trigger_program_is_unprovable(self) -> None:
        self.assertEqual(UNPROVABLE, _cls(["ansible/roles/pull_trigger/files/pull_trigger.py"]))

    def test_a_delivery_or_release_workflow_is_unprovable(self) -> None:
        self.assertEqual(UNPROVABLE, _cls([".github/workflows/publish-edge-caddy.yml"]))
        self.assertEqual(UNPROVABLE, _cls([".github/workflows/release.yml"]))

    def test_the_list_and_its_check_are_unprovable(self) -> None:
        self.assertEqual(UNPROVABLE, _cls(["ansible/checks/risk_class.json"]))
        self.assertEqual(UNPROVABLE, _cls(["ansible/checks/risk_class.py"]))
        self.assertEqual(UNPROVABLE, _cls(["ansible/checks/return_never.json"]))
        self.assertEqual(UNPROVABLE, _cls(["ansible/checks/return_never.py"]))

    def test_a_path_inside_ansible_of_unknown_kind_is_unprovable(self) -> None:
        self.assertEqual(UNPROVABLE, _cls(["ansible/unknown_dir/x.yml"]))
        self.assertEqual(UNPROVABLE, _cls(["ansible/service_register.yml"]))

    def test_a_malformed_path_is_never_dropped(self) -> None:
        self.assertEqual(UNPROVABLE, _cls(["docs/../ansible/x.md"]))
        for path in ("/etc/passwd", "../x", "a//b", "ansible/roles/a/../x", "", "a\\b"):
            with self.subTest(path=path):
                self.assertEqual(UNPROVABLE, _cls([path]))

    def test_a_role_file_of_no_known_kind_is_unprovable(self) -> None:
        self.assertEqual(UNPROVABLE, _cls(["ansible/roles/website_app1/pyproject.toml"]))
        self.assertEqual(UNPROVABLE, _cls(["ansible/roles/website_app1/x/y.yml"]))


class Severity(unittest.TestCase):
    def test_the_most_severe_class_present_decides_the_range(self) -> None:
        cases = [
            (["docs/x.md"], EMPTY),
            (["docs/x.md", "ansible/roles/website_app1/templates/a.j2"], PROOF),
            (
                [
                    "ansible/roles/website_app1/templates/a.j2",
                    "ansible/roles/website_app1/tasks/t.yml",
                ],
                PROOF,
            ),
            (["ansible/roles/website_app1/tasks/t.yml", "ansible/playbooks/app1.yml"], PROOF),
            (
                [
                    "ansible/roles/website_app1/templates/a.j2",
                    "ansible/playbooks/includes/require_signers.yml",
                ],
                UNPROVABLE,
            ),
            (
                ["ansible/roles/website_app1/tasks/t.yml", "ansible/checks/risk_class.json"],
                UNPROVABLE,
            ),
        ]
        for paths, expected in cases:
            with self.subTest(paths=paths):
                self.assertEqual(expected, _cls(paths))

    def test_each_class_boundary_is_a_distinct_class(self) -> None:
        self.assertEqual(EMPTY, _cls(["docs/a.md"]))
        self.assertEqual(PROOF, _cls(["ansible/roles/website_app1/handlers/a.yml"]))
        self.assertEqual(UNPROVABLE, _cls(["ansible/roles/ci_jump/vars/a.yml"]))


class Attribution(unittest.TestCase):
    """A path outside ansible/ takes the class of the role or playbook that reads it."""

    REPO = frozenset({"hetzner/monitoring/stack/x.yml", "hetzner/other.ts", "mail/y.sh"})

    def _outside(self, files: dict[str, str], repo: frozenset[str] = REPO) -> Outside:
        with _tree(files) as root:
            return build_outside(root, REAL, repo, ON_DISK)

    def test_a_template_that_reads_an_outside_file_makes_it_proof(self) -> None:
        text = "src: '{{ playbook_dir }}/../../../hetzner/monitoring/stack/x.yml'\n"
        outside = self._outside({"ansible/roles/website_app1/templates/t.j2": text})
        self.assertEqual(
            PROOF, verdict(["hetzner/monitoring/stack/x.yml"], REAL, ON_DISK, outside).cls
        )

    def test_a_task_that_copies_an_outside_file_makes_it_proof(self) -> None:
        text = "- name: copy\n  ansible.builtin.copy:\n    src: hetzner/monitoring/stack/x.yml\n"
        outside = self._outside({"ansible/roles/website_app1/tasks/main.yml": text})
        self.assertEqual(
            PROOF, verdict(["hetzner/monitoring/stack/x.yml"], REAL, ON_DISK, outside).cls
        )

    def test_a_task_that_only_reads_an_outside_file_makes_it_proof(self) -> None:
        text = "- name: check\n  ansible.builtin.shell: cat hetzner/other.ts\n"
        outside = self._outside({"ansible/roles/website_app1/tasks/main.yml": text})
        self.assertEqual(PROOF, verdict(["hetzner/other.ts"], REAL, ON_DISK, outside).cls)

    def test_a_locked_role_that_reads_an_outside_file_makes_it_unprovable(self) -> None:
        text = "src: hetzner/other.ts\n"
        outside = self._outside({"ansible/roles/ci_jump/templates/t.j2": text})
        self.assertEqual(UNPROVABLE, verdict(["hetzner/other.ts"], REAL, ON_DISK, outside).cls)

    def test_an_outside_file_nothing_under_ansible_reads_is_empty(self) -> None:
        outside = self._outside({"ansible/roles/website_app1/tasks/main.yml": "name: x\n"})
        self.assertEqual(EMPTY, verdict(["mail/y.sh"], REAL, ON_DISK, outside).cls)


class ContainerModules(unittest.TestCase):
    def test_every_role_that_uses_a_container_unexercisable_module_is_on_the_list(self) -> None:
        self.assertEqual([], unlisted_container_users(REPO_ROOT, REAL))

    def test_a_sysctl_task_in_an_unlisted_role_is_a_problem_naming_the_role(self) -> None:
        text = "- name: x\n  ansible.posix.sysctl:\n    name: net.ipv4.ip_forward\n"
        with _tree({"ansible/roles/website_app1/tasks/main.yml": text}) as root:
            problems = unlisted_container_users(root, REAL)
            self.assertEqual(["website_app1 uses sysctl and is not on the list"], problems)

    def test_an_iptables_argv_and_a_templated_iptables_command_are_found(self) -> None:
        argv = "- name: a\n  ansible.builtin.command:\n    argv: [iptables, -S]\n"
        templated = "- name: b\n  ansible.builtin.command:\n    argv: ['{{ site_iptables }}', -S]\n"
        with _tree({"ansible/roles/website_app1/tasks/a.yml": argv}) as root:
            self.assertEqual(1, len(unlisted_container_users(root, REAL)))
        with _tree({"ansible/roles/website_app1/tasks/b.yml": templated}) as root:
            self.assertEqual(1, len(unlisted_container_users(root, REAL)))

    def test_the_classifier_itself_reads_a_role_the_list_does_not_name_as_unprovable(self) -> None:
        text = "- name: x\n  ansible.posix.sysctl:\n    name: net.ipv4.ip_forward\n"
        files = {"ansible/roles/website_app1/tasks/main.yml": text}
        with _tree(files) as root:
            outside = build_outside(root, REAL, frozenset(), ON_DISK)
        found = verdict(
            ["ansible/roles/website_app1/templates/x.j2"], REAL, ON_DISK, outside
        ).findings
        self.assertEqual(UNPROVABLE, found[0].cls)
        self.assertIn("website_app1 uses sysctl", found[0].rule)

    def test_a_role_the_older_tree_used_a_module_in_is_still_found(self) -> None:
        text = "- name: x\n  ansible.posix.mount:\n    path: /m\n"
        with _tree({}) as now, _tree({"ansible/roles/website_app1/tasks/main.yml": text}) as before:
            outside = build_outside(now, REAL, frozenset(), ON_DISK, scan_roots=(before,))
        self.assertEqual(
            UNPROVABLE, verdict(["ansible/roles/website_app1/x/y"], REAL, ON_DISK, outside).cls
        )

    def test_a_command_line_in_a_comment_is_not_read(self) -> None:
        text = "# - name: x\n#   ansible.posix.sysctl:\n- name: y\n  debug: {msg: ok}\n"
        with _tree({"ansible/roles/website_app1/tasks/main.yml": text}) as root:
            self.assertEqual([], unlisted_container_users(root, REAL))


class ToolReferences(unittest.TestCase):
    def test_every_reference_a_role_or_playbook_makes_into_ansible_tools_is_listed(self) -> None:
        self.assertEqual([], tool_reference_problems(REPO_ROOT, REAL))

    def test_the_scan_finds_the_known_installs(self) -> None:
        names = {ref.target for ref in tool_references(REPO_ROOT, REAL)}
        self.assertLessEqual(
            {"ansible/tools/host_look.py", "ansible/tools/seed_host_inputs.py"}, names
        )

    def test_a_reference_to_an_unlisted_file_is_a_problem_naming_it(self) -> None:
        text = "src: '{{ role_path }}/../../tools/extra.py'\n"
        with _tree({"ansible/roles/a/tasks/main.yml": text}) as root:
            problems = tool_reference_problems(
                root, _rules(installed_tools=["ansible/tools/extra.py"])
            )
            self.assertEqual([], problems)
            problems = tool_reference_problems(
                root, _rules(installed_tools=["ansible/tools/other.py"])
            )
            self.assertEqual(1, len(problems))
            self.assertIn("ansible/tools/extra.py", problems[0])

    def test_a_whole_directory_reference_is_a_problem(self) -> None:
        with _tree(
            {"ansible/roles/a/tasks/main.yml": "src: '{{ role_path }}/../../tools/'\n"}
        ) as root:
            problems = tool_reference_problems(root, REAL)
            self.assertEqual(1, len(problems))
            self.assertIn("directory reference", problems[0])

    def test_an_unresolvable_reference_is_a_problem(self) -> None:
        with _tree({"ansible/roles/a/tasks/main.yml": "src: '{{ x }}/tools/{{ y }}'\n"}) as root:
            problems = tool_reference_problems(root, REAL)
            self.assertEqual(1, len(problems))
            self.assertIn("unresolvable reference", problems[0])

    def test_a_comment_and_a_test_directory_are_not_read(self) -> None:
        text = "# src: '{{ role_path }}/../../tools/'\n"
        files = {
            "ansible/roles/a/tasks/main.yml": text,
            "ansible/roles/a/tests/x.yml": "ansible/tools/\n",
        }
        with _tree(files) as root:
            self.assertEqual([], tool_reference_problems(root, REAL))

    def test_a_word_that_is_not_a_path_is_not_a_reference(self) -> None:
        with _tree({"ansible/roles/a/tasks/main.yml": "name: install tools\n"}) as root:
            self.assertEqual([], tool_reference_problems(root, REAL))


class FailClosedList(unittest.TestCase):
    def _never(self, **changes: object) -> str:
        document: dict[str, object] = json.loads(NEVER_TEXT)
        document.update(changes)
        return json.dumps(document)

    def test_an_empty_file_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules("", NEVER_TEXT)
        with self.assertRaises(ListError):
            load_rules(LIST_TEXT, "")

    def test_a_file_that_is_not_json_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules("{", NEVER_TEXT)
        with self.assertRaises(ListError):
            load_rules(LIST_TEXT, "{")

    def test_a_document_that_is_not_an_object_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules("[]", NEVER_TEXT)
        with self.assertRaises(ListError):
            load_rules(LIST_TEXT, "[]")

    def test_the_wrong_schema_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules(json.dumps({**json.loads(LIST_TEXT), "schema": 5}), NEVER_TEXT)
        with self.assertRaises(ListError):
            load_rules(LIST_TEXT, self._never(version=2))
        with self.assertRaises(ListError):
            load_rules(LIST_TEXT, self._never(schema="other"))

    def test_a_list_that_does_not_point_at_the_never_list_is_refused(self) -> None:
        document = json.loads(LIST_TEXT)
        del document["never_list"]
        with self.assertRaises(ListError):
            load_rules(json.dumps(document), NEVER_TEXT)

    def test_a_missing_or_empty_roles_section_is_refused(self) -> None:
        document = json.loads(NEVER_TEXT)
        del document["roles"]
        with self.assertRaises(ListError):
            load_rules(LIST_TEXT, json.dumps(document))
        with self.assertRaises(ListError):
            load_rules(LIST_TEXT, self._never(roles={}))

    def test_a_name_that_is_not_a_role_name_is_refused(self) -> None:
        entry = {"class": "never", "kind": "store", "why": "x"}
        with self.assertRaises(ListError):
            load_rules(LIST_TEXT, self._never(roles={"../x": entry}))

    def test_an_entry_with_a_bad_class_kind_or_reason_is_refused(self) -> None:
        good = {"class": "never", "kind": "store", "why": "x"}
        for bad in (
            {**good, "class": "sometimes"},
            {**good, "kind": "other"},
            {**good, "why": ""},
            {key: value for key, value in good.items() if key != "why"},
        ):
            with self.subTest(entry=bad), self.assertRaises(ListError):
                load_rules(LIST_TEXT, self._never(roles={"ci_jump": bad}))

    def test_a_provable_glob_on_a_role_that_is_not_guarded_is_refused(self) -> None:
        entry = {
            "class": "never",
            "kind": "store",
            "why": "x",
            "provable": [{"glob": "files/x", "kind": "store", "why": "x"}],
        }
        with self.assertRaises(ListError):
            load_rules(LIST_TEXT, self._never(roles={"ci_jump": entry}))

    def test_a_glob_that_leaves_the_role_is_refused(self) -> None:
        for glob in ("../x", "/etc/x", "files//x", "files\\x"):
            entry = {
                "class": "guarded",
                "kind": "store",
                "why": "x",
                "provable": [{"glob": glob, "kind": "store", "why": "x"}],
            }
            with self.subTest(glob=glob), self.assertRaises(ListError):
                load_rules(LIST_TEXT, self._never(roles={"ci_jump": entry}))

    def test_an_ordinary_entry_with_no_never_file_is_refused(self) -> None:
        entry = {"class": "ordinary", "kind": "store", "why": "x"}
        with self.assertRaises(ListError):
            load_rules(LIST_TEXT, self._never(roles={"ci_jump": entry}))

    def test_a_service_that_is_neither_stateful_nor_stateless_is_refused(self) -> None:
        entry = {
            "class": "guarded",
            "kind": "store",
            "why": "x",
            "services": {"db": "maybe"},
        }
        with self.assertRaises(ListError):
            load_rules(LIST_TEXT, self._never(roles={"ci_jump": entry}))

    def test_an_empty_prefix_list_or_a_prefix_without_a_reason_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules(LIST_TEXT, self._never(paths=[]))
        with self.assertRaises(ListError):
            load_rules(
                LIST_TEXT,
                self._never(paths=[{"prefix": "x/", "class": "never", "kind": "key"}]),
            )

    def test_a_never_list_without_the_trailer_line_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules(LIST_TEXT, self._never(trailer=""))

    def test_an_installed_tool_outside_the_tools_directory_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules(
                json.dumps({**json.loads(LIST_TEXT), "installed_tools": ["ansible/roles/x"]}),
                NEVER_TEXT,
            )

    def test_an_empty_installed_list_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules(json.dumps({**json.loads(LIST_TEXT), "installed_tools": []}), NEVER_TEXT)

    def test_a_missing_not_host_reaching_section_is_refused(self) -> None:
        document = json.loads(LIST_TEXT)
        del document["not_host_reaching"]
        with self.assertRaises(ListError):
            load_rules(json.dumps(document), NEVER_TEXT)


@contextlib.contextmanager
def _tree(files: dict[str, str]) -> Iterator[Path]:
    """Yield a temporary repository root with the files written and the tools dir present."""
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        (root / "ansible" / "tools").mkdir(parents=True)
        for relative in ("ansible/tools/extra.py", "ansible/tools/other.py"):
            (root / relative).write_text("x\n", encoding="utf-8")
        for relative, text in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        yield root


def _run(repo: Path, older: str, newer: str) -> tuple[int, list[str]]:
    """Run the program on a range; return its exit code and its output lines."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = main([older, newer], repo=repo)
    return code, out.getvalue().splitlines()


class Repository:
    """A throwaway git repository with the real path list committed in it."""

    def __init__(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self._git("init", "-q")
        self.commit(
            {
                "ansible/checks/risk_class.json": LIST_TEXT,
                "ansible/checks/return_never.json": NEVER_TEXT,
                "ansible/roles/website_app1/templates/a.j2": "a",
            }
        )

    def _git(self, *args: str) -> str:
        done = subprocess.run(  # noqa: S603 - fixed git subcommands in a throwaway repository
            [  # noqa: S607 - git from PATH, as every check here
                "git",
                "-C",
                str(self.root),
                "-c",
                "user.name=risk-class-test",
                "-c",
                "user.email=risk-class-test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                *args,
            ],
            capture_output=True,
            check=True,
            text=True,
        )
        return done.stdout.strip()

    def commit(self, files: dict[str, str | None], links: dict[str, str] | None = None) -> str:
        """Write each file (None deletes it) and each symlink, commit, and return the commit id."""
        for relative, target in (links or {}).items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.unlink(missing_ok=True)
            path.symlink_to(target)
            self._git("add", "--", relative)
        for relative, text in files.items():
            if text is None:
                self._git("rm", "-q", "--", relative)
                continue
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            self._git("add", "--", relative)
        self._git("commit", "-q", "--allow-empty", "-m", "change")
        return self._git("rev-parse", "HEAD")


class GitFrontEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = Repository()
        self.addCleanup(self.repo.temp.cleanup)
        self.base = self.repo.commit({})

    def test_a_template_range_prints_proof_and_the_path_that_decided_it(self) -> None:
        newer = self.repo.commit({"ansible/roles/website_app1/templates/b.j2": "b"})
        code, lines = _run(self.repo.root, self.base, newer)
        self.assertEqual(0, code)
        self.assertEqual(PROOF, lines[0])
        self.assertIn(
            "  proof  ansible/roles/website_app1/templates/b.j2  "
            "templates changed in role website_app1, not on the list",
            lines,
        )

    def test_a_docs_only_range_prints_empty_and_exits_zero(self) -> None:
        newer = self.repo.commit({"docs/x.md": "x"})
        self.assertEqual((0, [EMPTY]), _run(self.repo.root, self.base, newer))

    def test_a_rename_out_of_a_template_directory_counts_both_paths(self) -> None:
        older = self.repo.commit({"ansible/roles/website_app1/templates/c.j2": "c"})
        newer = self.repo.commit(
            {
                "ansible/roles/website_app1/templates/c.j2": None,
                "ansible/roles/website_app1/tasks/c.yml": "c",
            }
        )
        code, lines = _run(self.repo.root, older, newer)
        self.assertEqual(0, code)
        self.assertEqual(PROOF, lines[0])
        self.assertIn("ansible/roles/website_app1/tasks/c.yml", "\n".join(lines))

    def test_a_deleted_lock_out_file_is_unprovable_naming_the_path(self) -> None:
        older = self.repo.commit({"ansible/roles/ci_jump/defaults/main.yml": "x"})
        newer = self.repo.commit({"ansible/roles/ci_jump/defaults/main.yml": None})
        code, lines = _run(self.repo.root, older, newer)
        self.assertEqual(UNPROVABLE, lines[0])
        self.assertIn(
            "  unprovable  ansible/roles/ci_jump/defaults/main.yml"
            "  file of guarded role ci_jump that is not listed provable",
            lines,
        )
        self.assertEqual(0, code)

    def test_a_bad_revision_is_unprovable_with_a_git_error(self) -> None:
        code, lines = _run(self.repo.root, "0" * 40, self.base)
        self.assertEqual(0, code)
        self.assertEqual(UNPROVABLE, lines[0])
        self.assertIn("git error", "\n".join(lines))

    def test_a_list_missing_from_the_checkout_is_unprovable(self) -> None:
        newer = self.repo.commit({"ansible/roles/website_app1/templates/d.j2": "d"})
        (self.repo.root / LIST_PATH).unlink()
        _code, lines = _run(self.repo.root, self.base, newer)
        self.assertEqual(UNPROVABLE, lines[0])
        self.assertIn("unreadable list", "\n".join(lines))

    def test_a_never_list_missing_from_the_checkout_is_unprovable(self) -> None:
        newer = self.repo.commit({"ansible/roles/website_app1/templates/d.j2": "d"})
        (self.repo.root / NEVER_PATH).unlink()
        _code, lines = _run(self.repo.root, self.base, newer)
        self.assertEqual(UNPROVABLE, lines[0])
        self.assertIn("unreadable list", "\n".join(lines))

    def test_a_malformed_never_list_in_the_checkout_is_unprovable(self) -> None:
        newer = self.repo.commit({"ansible/roles/website_app1/templates/d.j2": "d"})
        (self.repo.root / NEVER_PATH).write_text("{}", encoding="utf-8")
        _code, lines = _run(self.repo.root, self.base, newer)
        self.assertEqual(UNPROVABLE, lines[0])

    def test_a_malformed_list_in_the_checkout_is_unprovable(self) -> None:
        newer = self.repo.commit({"ansible/roles/website_app1/templates/d.j2": "d"})
        (self.repo.root / LIST_PATH).write_text("", encoding="utf-8")
        _code, lines = _run(self.repo.root, self.base, newer)
        self.assertEqual(UNPROVABLE, lines[0])

    def test_the_wrong_number_of_arguments_prints_unprovable_and_exits_two(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = main(["only-one"], repo=self.repo.root)
        self.assertEqual(2, code)
        self.assertEqual(UNPROVABLE, out.getvalue().splitlines()[0])


class Symlinks(unittest.TestCase):
    """A path a role delivers through a symlink takes the class of the role that holds it."""

    def setUp(self) -> None:
        self.repo = Repository()
        self.addCleanup(self.repo.temp.cleanup)
        self.base = self.repo.commit(
            {
                "hetzner/outside/conf.yml": "a",
                "hetzner/outside/tree/one.yml": "a",
                "ansible/roles/ci_jump/tasks/main.yml": "x",
                "ansible/roles/website_app1/tasks/main.yml": "x",
            },
            links={
                "ansible/roles/ci_jump/files/conf.yml": "../../../../hetzner/outside/conf.yml",
                "ansible/roles/website_app1/files/tree": "../../../../hetzner/outside/tree",
            },
        )

    def _range(self, files: dict[str, str | None]) -> tuple[str, str]:
        _code, lines = _run(self.repo.root, self.base, self.repo.commit(files))
        return lines[0], "\n".join(lines)

    def test_a_target_of_a_locked_role_link_is_unprovable_naming_the_link(self) -> None:
        cls, text = self._range({"hetzner/outside/conf.yml": "b"})
        self.assertEqual(UNPROVABLE, cls)
        self.assertIn("ansible/roles/ci_jump/files/conf.yml", text)

    def test_a_target_of_an_ordinary_role_link_is_proof_and_a_directory_link_counts_below(
        self,
    ) -> None:
        cls, text = self._range({"hetzner/outside/tree/two/deep.yml": "b"})
        self.assertEqual(PROOF, cls)
        self.assertIn("ansible/roles/website_app1/files/tree", text)

    def test_a_file_no_link_leads_to_is_still_empty(self) -> None:
        self.assertEqual(EMPTY, self._range({"hetzner/outside/unlinked.yml": "b"})[0])

    def test_the_most_severe_holder_wins_when_several_roles_link_a_file(self) -> None:
        self.base = self.repo.commit(
            {},
            links={
                "ansible/roles/website_app1/files/conf.yml": "../../../../hetzner/outside/conf.yml"
            },
        )
        self.assertEqual(UNPROVABLE, self._range({"hetzner/outside/conf.yml": "c"})[0])

    def test_a_link_inside_ansible_gives_its_target_the_class_of_the_holder(self) -> None:
        self.base = self.repo.commit(
            {"ansible/roles/website_app1/files/y.conf": "x"},
            links={"ansible/roles/ci_jump/files/y.conf": "../../website_app1/files/y.conf"},
        )
        self.assertEqual(
            UNPROVABLE, self._range({"ansible/roles/website_app1/files/y.conf": "y"})[0]
        )

    def test_a_link_to_a_link_is_followed(self) -> None:
        self.base = self.repo.commit(
            {}, links={"ansible/roles/ci_jump/files/again.yml": "conf.yml"}
        )
        links = {link.path: link.target for link in read_links(self.repo.root, self.base)}
        self.assertEqual("hetzner/outside/conf.yml", links["ansible/roles/ci_jump/files/again.yml"])

    def test_a_link_that_resolves_to_nothing_is_unprovable_whatever_the_range(self) -> None:
        for name, target in (
            ("missing", "../../../../hetzner/outside/missing.yml"),
            ("absolute", "/etc/passwd"),
            ("escape", "../../../../../../outside"),
            ("loop", "loop"),
        ):
            with self.subTest(case=name):
                self.base = self.repo.commit(
                    {}, links={f"ansible/roles/website_app1/files/{name}": target}
                )
                cls, text = self._range({"docs/x.md": "x"})
                self.assertEqual(UNPROVABLE, cls)
                self.assertIn(f"ansible/roles/website_app1/files/{name}", text)
                self.repo.commit({f"ansible/roles/website_app1/files/{name}": None})

    def test_a_link_in_a_not_host_reaching_place_delivers_nothing(self) -> None:
        self.base = self.repo.commit(
            {"hetzner/outside/only.yml": "a"},
            links={
                "ansible/roles/ci_jump/molecule/x/only.yml": (
                    "../../../../../hetzner/outside/only.yml"
                )
            },
        )
        self.assertEqual(EMPTY, self._range({"hetzner/outside/only.yml": "d"})[0])

    def test_links_come_from_the_tree_not_the_working_copy(self) -> None:
        (self.repo.root / "ansible/roles/ci_jump/files/conf.yml").unlink()
        links = read_links(self.repo.root, self.base)
        self.assertIn(
            Link("ansible/roles/ci_jump/files/conf.yml", "hetzner/outside/conf.yml"), links
        )

    def test_a_link_of_the_older_tree_still_counts_when_the_range_deletes_it(self) -> None:
        newer = self.repo.commit(
            {"ansible/roles/ci_jump/files/conf.yml": None, "hetzner/outside/conf.yml": "z"}
        )
        self.assertEqual(UNPROVABLE, decide(self.repo.root, self.base, newer).cls)


class RealTree(unittest.TestCase):
    """The links of the real tree are read as they are tracked."""

    LINKS: tuple[Link, ...] = ()

    @classmethod
    def setUpClass(cls) -> None:
        cls.LINKS = read_links(REPO_ROOT, "HEAD")

    def test_the_real_tree_has_symlinks_into_hetzner_and_mail_and_every_one_resolves(self) -> None:
        targets = {link.path: link.target for link in self.LINKS}
        self.assertIn("hetzner/control-plane/stack", targets.values())
        self.assertIn("mail/provision/docker-compose.yml", targets.values())
        self.assertEqual([], sorted(path for path, target in targets.items() if target is None))

    def test_a_change_to_a_file_a_role_delivers_through_a_link_is_not_empty(self) -> None:
        outside = Outside(links=self.LINKS)
        for path, role in (
            ("hetzner/control-plane/stack/compose.yml", "control_plane"),
            ("hetzner/status/stack/config.yaml", "status_page"),
            ("hetzner/nextcloud1/stack/compose.yml", "nextcloud_stack"),
            ("hetzner/monitoring/systemd/edge.override.conf", "edge_stack"),
            ("hetzner/provision/node-exporter.service", "node_exporter"),
            ("mail/provision/docker-compose.yml", "mx1_stack"),
        ):
            with self.subTest(path=path):
                found = verdict([path], REAL, ON_DISK, outside)
                self.assertNotEqual(EMPTY, found.cls)
                self.assertIn(role, found.findings[0].rule)

    def test_a_change_to_a_payload_a_listed_role_links_to_is_unprovable(self) -> None:
        targets = linked_payloads(self.LINKS, REAL)
        for target in sorted(targets):
            with self.subTest(target=target):
                assert_linked_payload_is_unprovable(REAL, self.LINKS, target)

    def test_a_listed_role_dropped_from_the_list_turns_its_linked_payload_red_naming_it(
        self,
    ) -> None:
        named = REAL.never_roles
        targets = linked_payloads(self.LINKS, REAL)
        self.assertTrue(targets)
        for target, holders in sorted(targets.items()):
            # A payload that two listed roles link to stays guarded while either is listed, so
            # every listed holder is dropped; a sole holder is dropped alone.
            dropped = holders & named
            rules = load_rules(LIST_TEXT, never_without(*dropped))
            with self.subTest(target=target, dropped=sorted(dropped)):
                with self.assertRaises(AssertionError) as caught:
                    assert_linked_payload_is_unprovable(rules, self.LINKS, target)
                self.assertIn(target, str(caught.exception))

    def test_the_payloads_of_the_listed_roles_that_link_out_are_all_found(self) -> None:
        targets = linked_payloads(self.LINKS, REAL)
        for target, role in (
            ("hetzner/control-plane/stack", "control_plane"),
            ("hetzner/nextcloud1/stack", "nextcloud_stack"),
            ("hetzner/nextcloud1/systemd/nextcloud1.override.conf", "nextcloud_stack"),
            ("hetzner/edge/stack", "edge_stack"),
            ("hetzner/edge-t/stack", "edge_stack"),
            ("hetzner/monitoring/systemd/edge.override.conf", "edge_stack"),
            ("hetzner/monitoring/stack", "monitoring_stack"),
            ("mail/provision/docker-compose.yml", "mx1_stack"),
            ("mail/provision/shim-compose.yml", "mx1_stack"),
        ):
            with self.subTest(target=target):
                self.assertIn(role, targets.get(target, frozenset()))

    def test_a_target_reached_through_a_locked_role_is_unprovable(self) -> None:
        found = verdict(
            ["hetzner/provision/fixtures/docker-apt-key.asc"],
            REAL,
            ON_DISK,
            Outside(links=self.LINKS),
        )
        self.assertEqual(UNPROVABLE, found.cls)
        self.assertIn("host_baseline", found.findings[0].rule)


if __name__ == "__main__":
    unittest.main()
