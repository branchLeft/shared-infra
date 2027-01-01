"""Tests for check_enrolment: the real tree, and one sabotage per rule.

A sabotage edits a copy of ansible/ and must hit its text, so an edit that matched nothing fails.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml  # type: ignore[import-untyped]
from check_enrolment import (
    _BASE_LOADER,
    _PARSED,
    BACKUP_WORKER_TIMER_KEY,
    BREAK_GLASS_SWITCH_KEY,
    BROKER_TUNNEL_CONTAINER_BIND_KEY,
    CONTROL_PLANE_BACKUP_TIMER_KEY,
    CONTROL_PLANE_IDENTITY_ACCOUNTS_KEY,
    CONTROL_PLANE_PROVISIONING_KEY,
    DEMO_LIFECYCLE_BROKER_URL_KEY,
    DEMO_LIFECYCLE_IMAGE_DIGEST_KEY,
    ERASURE_LATE_TEXTFILE_KEY,
    FRONTDOOR_SWITCH_KEY,
    HEALTH_COLLECTOR_HOSTS_KEY,
    HOST_AGE_IDENTITY_HOSTS,
    HOST_AGE_IDENTITY_KEY,
    HOST_AGE_IDENTITY_KEYS,
    HOST_AGE_IDENTITY_SEALED_KEY,
    HOST_TLS_HOSTS,
    HOST_TLS_KEY,
    IDENTITY_SWITCH_KEY,
    JUMP_HOSTS,
    JUMP_VARS,
    MAIL_COLLECTOR_KEYS,
    OPTIONAL_OWNER_KEYS,
    OWNER_VARS_KEYS,
    PROVISIONING_CONTROLLER_OPTIONAL_TEXT_KEYS,
    PROVISIONING_CONTROLLER_TEXT_KEYS,
    PULL_ROLES,
    RESEND_INVITES_SWITCH_KEY,
    RING_CONTROLLER_OPTIONAL_TEXT_KEYS,
    RING_CONTROLLER_TEXT_KEYS,
    ROOT,
    SEED_TOOL_DEST,
    SPOOL_APPT1_KEYS,
    SPOOL_JUMP_HOSTS,
    SPOOL_JUMP_VARS,
    SPOOL_OPS1_KEYS,
    STORAGE_GATEWAY_REPLACE_KEY,
    TENANT_BACKUP_ENROL_KEY,
    _AnyTagLoader,
    _construct_any_tag,
    _load,
    _owner_key_problems,
    check,
)

# A playbook that applies the pull on edge1: it is refused in any name the pull cannot read.
EVIL_PLAY = "- hosts: all\n  vars:\n    enrolled_host: edge1\n  roles:\n    - pull_trigger\n"
# An ops1 owner_vars line that sets the control plane's image pin to a digest.
PIN_LINE = "control_plane_app_image: 'ghcr.io/branchleft/portal-apps@sha256:" + "a" * 64 + "'\n"
# The loader's entry in db1's playbook, as it stands on main.
LOADER_LINE = "    - role: ../roles/host_inputs # noqa: role-name[path]\n"
# The stack's entry in db1's playbook, after the loader, as it stands on main.
STACK_LINE = "    - role: ../roles/db1_stack # noqa: role-name[path]\n"


class RealTree(unittest.TestCase):
    def test_the_real_tree_passes(self) -> None:
        self.assertEqual(check(ROOT), [])

    def test_mx1_file_as_committed_turns_the_switches_on_and_the_collector_off(
        self,
    ) -> None:
        doc = yaml.safe_load(
            (ROOT / "ansible" / "owner_vars" / "mx1.yml").read_text(encoding="utf-8")
        )
        self.assertEqual(
            doc,
            {
                "mail_reconcilers_sites_key_enabled": True,
                "mail_reconcilers_collector_enabled": False,
                "mail_reconcilers_return_path_enabled": True,
                "mail_reconcilers_dsn_submission_enabled": True,
            },
        )


class RealBootstraps(unittest.TestCase):
    """Reads the real bootstrap playbooks without the check, so the check is not alone."""

    def _bootstraps(self) -> list[Path]:
        return sorted((ROOT / "ansible" / "playbooks" / "bootstrap").glob("*.yml"))

    def test_the_hosts_that_have_a_bootstrap(self) -> None:
        self.assertEqual(
            [path.stem for path in self._bootstraps()],
            ["app1", "appt1", "dbt1", "micros1", "ops1"],
        )

    def test_a_bootstrap_applies_the_two_pull_roles_and_no_service_role(self) -> None:
        for path in self._bootstraps():
            plays = yaml.safe_load(path.read_text(encoding="utf-8"))
            self.assertEqual(len(plays), 1, path.name)
            names = [Path(entry["role"]).name for entry in plays[0]["roles"]]
            self.assertEqual(names, ["ansible_runtime", "pull_trigger"], path.name)
            self.assertEqual(set(names), PULL_ROLES, path.name)

    def test_a_bootstrap_never_applies_the_loader_nor_needs_its_file(self) -> None:
        for path in self._bootstraps():
            # The seeding tool's own name holds the loader's; the loader role and its file do not.
            text = path.read_text(encoding="utf-8").replace("seed_host_inputs", "")
            self.assertNotIn("host_inputs", text, path.name)
            self.assertNotIn("host-inputs.json", text, path.name)
            for role in PULL_ROLES:
                for tree in ("tasks", "defaults", "vars"):
                    for file in (ROOT / "ansible" / "roles" / role / tree).glob("*.yml"):
                        self.assertNotIn("host_inputs", file.read_text(encoding="utf-8"), file)

    def test_the_seeding_tool_lands_at_its_one_fixed_path(self) -> None:
        for path in self._bootstraps():
            play = yaml.safe_load(path.read_text(encoding="utf-8"))[0]
            self.assertEqual(len(play["tasks"]), 1, path.name)
            copy = play["tasks"][0]["ansible.builtin.copy"]
            self.assertEqual(copy["dest"], "/usr/local/sbin/seed_host_inputs.py", path.name)
            self.assertEqual(copy["dest"], SEED_TOOL_DEST, path.name)
            self.assertEqual((copy["owner"], copy["group"], copy["mode"]), ("root", "root", "0700"))
            source = copy["src"].replace("{{ playbook_dir }}", str(path.parent))
            self.assertEqual(
                Path(source).resolve(),
                (ROOT / "ansible" / "tools" / "seed_host_inputs.py").resolve(),
                path.name,
            )
            self.assertTrue(Path(source).is_file(), path.name)

    def test_no_bootstrap_carries_a_tag_a_when_or_a_service_task(self) -> None:
        for path in self._bootstraps():
            plays = yaml.safe_load(path.read_text(encoding="utf-8"))
            self.assertLessEqual(
                set(plays[0]),
                {
                    "name",
                    "hosts",
                    "gather_facts",
                    "vars",
                    "vars_files",
                    "pre_tasks",
                    "roles",
                    "tasks",
                },
            )
            for entry in plays[0]["roles"]:
                self.assertLessEqual(set(entry), {"role", "vars"}, path.name)


class Sabotage(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        shutil.copytree(ROOT / "ansible", self.root / "ansible", symlinks=True)
        self.ansible = self.root / "ansible"

    def _edit(self, relative: str, old: str, new: str) -> None:
        path = self.ansible / relative
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text, f"the sabotage matched nothing in {relative}")
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    def _reset(self) -> None:
        """Put the owner_vars files back as on main, between two sabotages of one test.

        The ci_jump sabotages that need edget's file in its empty shape call _inert_edget.
        """
        shutil.copytree(
            ROOT / "ansible" / "owner_vars",
            self.ansible / "owner_vars",
            dirs_exist_ok=True,
        )

    def _inert_edget(self) -> None:
        """Write edget's file in the shape the role ships with: the flag false and every value
        empty. The R10 shape sabotages replace those empty values, so they start from this."""
        self._write(
            "owner_vars/edget.yml",
            "---\n"
            "edge_stack_enabled: false\n"
            "edge_stack_acme_email: ''\n"
            "edge_entry_enabled: false\n"
            "edge_entry_key: ''\n"
            "ci_jump_manage_keys: false\n"
            "ci_jump_own_address: ''\n"
            "ci_jump_destinations: []\n"
            "ci_jump_keys: []\n",
        )

    def _write(self, relative: str, text: str) -> None:
        path = self.ansible / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def _assert_rule(self, rule: str) -> list[str]:
        findings = check(self.root)
        # A prefix match that refuses a longer rule number: "R1" must not match "R10 ...".
        self.assertTrue(
            any(
                finding.startswith(rule) and not finding[len(rule) : len(rule) + 1].isdigit()
                for finding in findings
            ),
            f"expected a {rule} finding, got {findings}",
        )
        return findings

    # R0: the shared includes exist.
    def test_r0_missing_shared_include(self) -> None:
        (self.ansible / "playbooks" / "includes" / "require_signers.yml").unlink()
        self._assert_rule("R0")

    # R1: an empty enrolled set fails, it does not pass over nothing.
    def test_r1_no_enrolled_playbook(self) -> None:
        for host in (
            "edge1",
            "edget",
            "ops1",
            "app1",
            "db1",
            "dbt1",
            "appt1",
            "demo1",
            "mx1",
            "micros1",
        ):
            (self.ansible / "playbooks" / f"{host}.yml").unlink()
            (self.ansible / "trust" / f"{host}.yml").unlink()
        self._assert_rule("R1")

    # R2: the tenants gateway's switch is pinned exactly, in both directions.
    def test_r2_edget_gateway_switch_removed(self) -> None:
        self._edit("playbooks/edget.yml", "    egress_nat_gateway_enabled: true\n", "")
        self._assert_rule("R2 edget.yml")

    def test_r2_edget_gateway_switch_set_false(self) -> None:
        self._edit(
            "playbooks/edget.yml",
            "egress_nat_gateway_enabled: true",
            "egress_nat_gateway_enabled: 'true'",
        )
        self._assert_rule("R2 edget.yml")

    # R2: edget delivers the tenant stack, and its deploy tooling is class internal (only edge1 is
    # the estate's gateway). Each value is pinned exactly: dropped, or changed to the estate's.
    def test_r2_edget_edge_stack_profile_removed(self) -> None:
        self._edit("playbooks/edget.yml", "    edge_stack_profile: tenant\n", "")
        self._assert_rule("R2 edget.yml")

    def test_r2_edget_edge_stack_profile_set_to_the_estate(self) -> None:
        self._edit(
            "playbooks/edget.yml",
            "edge_stack_profile: tenant",
            "edge_stack_profile: estate",
        )
        self._assert_rule("R2 edget.yml")

    def test_r2_edget_deploy_tooling_class_set_to_gateway(self) -> None:
        self._edit(
            "playbooks/edget.yml",
            "deploy_tooling_host_class: internal",
            "deploy_tooling_host_class: gateway",
        )
        self._assert_rule("R2 edget.yml")

    def test_r2_a_host_without_a_pin_cannot_carry_the_switch(self) -> None:
        self._edit(
            "playbooks/ops1.yml",
            "    enrolled_host: ops1\n",
            "    enrolled_host: ops1\n    egress_nat_gateway_enabled: true\n",
        )
        self._assert_rule("R2 ops1.yml")

    # R2: the refusal include is missing from pre_tasks.
    def test_r2_refusal_include_removed(self) -> None:
        self._edit(
            "playbooks/ops1.yml",
            "      ansible.builtin.include_tasks: includes/refuse_other_hosts.yml\n",
            "",
        )
        self._assert_rule("R2 ops1.yml")

    # R2: a playbook names another host.
    def test_r2_enrolled_host_names_another_host(self) -> None:
        self._edit("playbooks/app1.yml", "enrolled_host: app1", "enrolled_host: ops1")
        self._assert_rule("R2 app1.yml")

    # R2: the file stem differs from enrolled_host.
    def test_r2_file_stem_differs_from_enrolled_host(self) -> None:
        text = (self.ansible / "playbooks" / "ops1.yml").read_text(encoding="utf-8")
        self._write("playbooks/db9.yml", text)
        findings = check(self.root)
        self.assertTrue(any(finding.startswith("R2 db9.yml") for finding in findings), findings)
        self.assertTrue(any(finding.startswith("R4 db9.yml") for finding in findings), findings)

    # R2: the vars_files point at another host's trust file.
    def test_r2_vars_files_points_at_another_hosts_trust_file(self) -> None:
        self._edit(
            "playbooks/ops1.yml",
            "'{{ playbook_dir }}/../trust/ops1.yml'",
            "'{{ playbook_dir }}/../trust/edge1.yml'",
        )
        self._assert_rule("R2 ops1.yml")

    # R2: the vars_files point at the other host's trust file, in the other direction.
    def test_r2_second_far_copy_points_at_edge1_trust(self) -> None:
        self._edit(
            "playbooks/app1.yml",
            "'{{ playbook_dir }}/../trust/app1.yml'",
            "'{{ playbook_dir }}/../trust/ops1.yml'",
        )
        self._assert_rule("R2 app1.yml")

    # R3: the shared include derives the playbook from something other than enrolled_host.
    def test_r3_playbook_derivation_is_a_literal(self) -> None:
        self._edit(
            "playbooks/includes/pull_trigger_common.yml",
            "ansible/playbooks/{{ enrolled_host }}.yml",
            "ansible/playbooks/edge1.yml",
        )
        self._assert_rule("R3")

    # R3: the allowlist is a second literal, not derived from pull_trigger_playbook.
    def test_r3_allowlist_is_a_second_literal(self) -> None:
        self._edit(
            "playbooks/includes/pull_trigger_common.yml",
            "  - '{{ pull_trigger_playbook }}'",
            "  - ansible/playbooks/edge1.yml",
        )
        self._assert_rule("R3")

    # R4: an enrolled playbook has no trust file.
    def test_r4_enrolled_playbook_without_trust_file(self) -> None:
        (self.ansible / "trust" / "app1.yml").unlink()
        self._assert_rule("R4 app1.yml")

    # R4: a trust file has no enrolled playbook.
    def test_r4_trust_file_without_playbook(self) -> None:
        self._write("trust/mx9.yml", "---\npull_trigger_signers: []\n")
        self._assert_rule("R4 trust/mx9.yml")

    # R4: demo1 is enrolled, so its playbook needs its trust file. Without it the real tree is red.
    def test_r4_demo1_playbook_without_trust_file(self) -> None:
        (self.ansible / "trust" / "demo1.yml").unlink()
        self._assert_rule("R4 demo1.yml is enrolled but has no trust/demo1.yml")

    # R2, fail closed: demo1 without the signer refusal would run on an empty trust list.
    def test_r2_demo1_signer_include_removed(self) -> None:
        self._edit(
            "playbooks/demo1.yml",
            "    - name: Refuse an empty signer list\n"
            "      ansible.builtin.include_tasks: includes/require_signers.yml\n",
            "",
        )
        self._assert_rule("R2 demo1.yml")

    # R2: demo1 without the host refusal could be applied to any host.
    def test_r2_demo1_refusal_include_removed(self) -> None:
        self._edit(
            "playbooks/demo1.yml",
            "      ansible.builtin.include_tasks: includes/refuse_other_hosts.yml\n",
            "",
        )
        self._assert_rule("R2 demo1.yml")

    # R2: demo1's play loads its own trust file, not another host's.
    def test_r2_demo1_vars_files_points_at_another_hosts_trust_file(self) -> None:
        self._edit(
            "playbooks/demo1.yml",
            "'{{ playbook_dir }}/../trust/demo1.yml'",
            "'{{ playbook_dir }}/../trust/db1.yml'",
        )
        self._assert_rule("R2 demo1.yml")

    # R5: demo1's trust file holds the signer list and nothing else.
    def test_r5_demo1_trust_file_holds_a_second_key(self) -> None:
        self._edit(
            "trust/demo1.yml",
            "pull_trigger_signers:\n",
            "pull_trigger_remote_url: https://example.invalid/x.git\npull_trigger_signers:\n",
        )
        self._assert_rule("R5 trust/demo1.yml")

    # R4: db1 is enrolled, so its playbook needs its trust file. Without it the real tree is red.
    def test_r4_db1_playbook_without_trust_file(self) -> None:
        (self.ansible / "trust" / "db1.yml").unlink()
        self._assert_rule("R4 db1.yml is enrolled but has no trust/db1.yml")

    # R5: db1's trust file holds the signer list and nothing else.
    def test_r5_db1_trust_file_holds_a_second_key(self) -> None:
        self._edit(
            "trust/db1.yml",
            "pull_trigger_signers:\n",
            "db1_stack_exporter_password: x\npull_trigger_signers:\n",
        )
        self._assert_rule("R5 trust/db1.yml")

    # R2, fail closed: db1 without the signer refusal would run on an empty trust list.
    def test_r2_db1_signer_include_removed(self) -> None:
        self._edit(
            "playbooks/db1.yml",
            "    - name: Refuse an empty signer list\n"
            "      ansible.builtin.include_tasks: includes/require_signers.yml\n",
            "",
        )
        self._assert_rule("R2 db1.yml")

    # R2: db1 without the host refusal could be applied to any host.
    def test_r2_db1_refusal_include_removed(self) -> None:
        self._edit(
            "playbooks/db1.yml",
            "      ansible.builtin.include_tasks: includes/refuse_other_hosts.yml\n",
            "",
        )
        self._assert_rule("R2 db1.yml")

    # R2: db1 may apply only the roles on its own list in host_roles/db1.yml.
    def test_r2_db1_applies_a_role_not_on_its_list(self) -> None:
        self._edit(
            "playbooks/db1.yml",
            "    - role: ../roles/pull_trigger # noqa: role-name[path]\n",
            "    - role: ../roles/pull_trigger # noqa: role-name[path]\n"
            "    - role: ../roles/control_plane # noqa: role-name[path]\n",
        )
        self._assert_rule("R2 db1.yml: role control_plane is not on db1's list")

    # R2: a role entry of db1 may not carry the role inputs the pull route has no channel for.
    def test_r2_db1_role_entry_carries_an_input(self) -> None:
        self._edit(
            "playbooks/db1.yml",
            STACK_LINE,
            STACK_LINE + "      vars:\n        db1_stack_exporter_password: x\n",
        )
        self._assert_rule("R2 db1.yml")

    # R11: the loader of a host's private inputs is the first role after the pull roles, so no
    # role runs before the inputs are loaded or the run is refused. The positive control first:
    # a role after the loader passes, so a check that refused every extra role would not pass.
    def test_r10_a_role_after_the_loader_passes(self) -> None:
        self._edit(
            "playbooks/db1.yml",
            LOADER_LINE,
            LOADER_LINE + "    - role: ../roles/tunnel_account # noqa: role-name[path]\n",
        )
        self.assertEqual(check(self.root), [])

    # R11, the sabotage: a role before the loader is refused by name.
    def test_r10_a_role_before_the_loader_is_refused(self) -> None:
        self._edit(
            "playbooks/db1.yml",
            LOADER_LINE,
            "    - role: ../roles/tunnel_account # noqa: role-name[path]\n" + LOADER_LINE,
        )
        findings = self._assert_rule("R11 db1.yml")
        self.assertTrue(any("must be the first role after the pull roles" in f for f in findings))

    # R11, the sabotage: the loader behind two roles is refused too, not only behind one. The
    # real playbook already applies db1_grants, so this case also trips the applied-twice rule;
    # the assertion is on the R11 finding alone.
    def test_r10_the_loader_last_of_three_is_refused(self) -> None:
        self._edit(
            "playbooks/db1.yml",
            LOADER_LINE,
            "    - role: ../roles/db1_grants # noqa: role-name[path]\n"
            "    - role: ../roles/tunnel_account # noqa: role-name[path]\n" + LOADER_LINE,
        )
        self._assert_rule("R11 db1.yml")

    # R2: the loader is on the lists of the hosts with a row only, so another host (demo1) cannot
    # apply it.
    def test_r10_the_loader_on_another_host_is_refused(self) -> None:
        # demo1's playbook applies the loader; its list must name it too. Deleting the list's
        # entry makes the applied loader unlisted, which R2 refuses.
        self._edit(
            "checks/host_roles/demo1.yml",
            "- host_inputs\n",
            "",
        )
        self._assert_rule("R2 demo1.yml: role host_inputs is not on demo1's list")

    # R5: a trust file holds a key other than the signer list.
    def test_r5_trust_file_holds_a_second_key(self) -> None:
        self._edit(
            "trust/ops1.yml",
            "pull_trigger_signers:\n",
            "pull_trigger_remote_url: https://example.invalid/x.git\npull_trigger_signers:\n",
        )
        self._assert_rule("R5 trust/ops1.yml")

    # R6: a signer list in group_vars.
    def test_r6_signer_defined_in_group_vars(self) -> None:
        self._write(
            "inventories/production/group_vars/all.yml",
            "---\npull_trigger_signers: []\n",
        )
        self._assert_rule("R6 ansible/inventories/production/group_vars/all.yml")

    # R6: a signer list in a playbook's play vars.
    def test_r6_signer_defined_in_playbook_vars(self) -> None:
        self._edit(
            "playbooks/edge1.yml",
            "enrolled_host: edge1",
            "enrolled_host: edge1\n    pull_trigger_signers: []",
        )
        self._assert_rule("R6 ansible/playbooks/edge1.yml")

    # R6 and R2: a signer list in a vars_files target outside trust/.
    def test_r6_signer_defined_in_an_extra_vars_file(self) -> None:
        self._write("playbooks/includes/extra.yml", "---\npull_trigger_signers: []\n")
        self._edit(
            "playbooks/ops1.yml",
            "    - '{{ playbook_dir }}/../trust/ops1.yml'\n",
            "    - '{{ playbook_dir }}/../trust/ops1.yml'\n"
            "    - '{{ playbook_dir }}/includes/extra.yml'\n",
        )
        findings = check(self.root)
        self.assertTrue(any(finding.startswith("R6 ") for finding in findings), findings)
        self.assertTrue(any(finding.startswith("R2 ops1.yml") for finding in findings), findings)

    # R7: a playbook that is not enrolled names the trust path, so a partial enrolment hides.
    def test_r7_unenrolled_playbook_names_a_trust_file(self) -> None:
        self._write(
            "playbooks/mx9.yml",
            "---\n# A partial enrolment would name trust/mx9.yml here.\n"
            "- name: Not enrolled\n  hosts: all\n  roles:\n    - role: ../roles/host_baseline\n",
        )
        self._assert_rule("R7 mx9.yml")

    # R2: a top-level .yaml playbook that applies pull_trigger is refused, not skipped.
    def test_r2_top_level_yaml_playbook_is_refused(self) -> None:
        self._write(
            "playbooks/evil.yaml",
            "- hosts: all\n  vars:\n    enrolled_host: edge1\n  roles:\n    - pull_trigger\n",
        )
        self._assert_rule("R2 evil.yaml")

    # R2: any other suffix, in any case, is refused too: ansible-playbook runs it anyway.
    def test_r2_top_level_uppercase_yaml_playbook_is_refused(self) -> None:
        self._write(
            "playbooks/evil.YAML",
            "- hosts: all\n  vars:\n    enrolled_host: edge1\n  roles:\n    - pull_trigger\n",
        )
        self._assert_rule("R2 evil.YAML")

    # R12: a service role in a bootstrap playbook is refused, the one control that keeps the hand
    # bootstrap from deploying anything outside the gated apply.
    def test_r12_bootstrap_applies_a_service_role(self) -> None:
        self._edit(
            "playbooks/bootstrap/dbt1.yml",
            "    - role: ../../roles/pull_trigger # noqa: role-name[path]\n",
            "    - role: ../../roles/pull_trigger # noqa: role-name[path]\n"
            "    - role: ../../roles/db_t1 # noqa: role-name[path]\n",
        )
        self._assert_rule("R12 bootstrap/dbt1.yml: roles must be exactly")

    # R12: host_inputs is refused by name too: a fresh host has no seed, and the seed tool arrives
    # only after the first gated apply.
    def test_r12_bootstrap_applies_the_loader(self) -> None:
        self._edit(
            "playbooks/bootstrap/appt1.yml",
            "    - role: ../../roles/pull_trigger # noqa: role-name[path]\n",
            "    - role: ../../roles/pull_trigger # noqa: role-name[path]\n"
            "    - role: ../../roles/host_inputs # noqa: role-name[path]\n",
        )
        self._assert_rule("R12 bootstrap/appt1.yml: host_inputs must not be applied")

    # R12: the two pull roles are pinned, so the toolchain role may not be dropped either.
    def test_r12_bootstrap_drops_a_pull_role(self) -> None:
        self._edit(
            "playbooks/bootstrap/dbt1.yml",
            "    - role: ../../roles/pull_trigger # noqa: role-name[path]\n",
            "",
        )
        self._assert_rule("R12 bootstrap/dbt1.yml: roles must be exactly")

    # R12: the one task is the seeding tool's copy; a second task, a service action, is refused.
    def test_r12_bootstrap_carries_another_task(self) -> None:
        self._edit(
            "playbooks/bootstrap/dbt1.yml",
            "  tasks:\n",
            "  tasks:\n    - ansible.builtin.command: /bin/true\n",
        )
        self._assert_rule("R12 bootstrap/dbt1.yml: tasks must be exactly")

    # R12: the tool lands at its one fixed path and nowhere else.
    def test_r12_bootstrap_moves_the_seeding_tool(self) -> None:
        self._edit(
            "playbooks/bootstrap/appt1.yml",
            "dest: /usr/local/sbin/seed_host_inputs.py",
            "dest: /root/seed_host_inputs.py",
        )
        self._assert_rule("R12 bootstrap/appt1.yml: tasks must be exactly")

    # R12: nor may the copy's source be anything but the tool in the checkout.
    def test_r12_bootstrap_copies_another_file(self) -> None:
        self._edit(
            "playbooks/bootstrap/dbt1.yml",
            "../../tools/seed_host_inputs.py",
            "../../tools/carry_broker_release.py",
        )
        self._assert_rule("R12 bootstrap/dbt1.yml: tasks must be exactly")

    # R12: the tool is not world-readable or writable.
    def test_r12_bootstrap_loosens_the_tool_mode(self) -> None:
        self._edit("playbooks/bootstrap/dbt1.yml", "mode: '0700'", "mode: '0755'")
        self._assert_rule("R12 bootstrap/dbt1.yml: tasks must be exactly")

    # R12: no handler section either.
    def test_r12_bootstrap_carries_handlers(self) -> None:
        self._edit(
            "playbooks/bootstrap/dbt1.yml",
            "  tasks:\n",
            "  handlers:\n    - ansible.builtin.command: /bin/true\n      name: x\n  tasks:\n",
        )
        self._assert_rule("R12 bootstrap/dbt1.yml: play key handlers")

    # R12: a role entry may not carry a tag, so a tag cannot widen the run.
    def test_r12_bootstrap_role_entry_carries_a_tag(self) -> None:
        self._edit(
            "playbooks/bootstrap/dbt1.yml",
            "    - role: ../../roles/pull_trigger # noqa: role-name[path]\n",
            "    - role: ../../roles/pull_trigger # noqa: role-name[path]\n      tags: [x]\n",
        )
        self._assert_rule("R12 bootstrap/dbt1.yml: roles must be exactly")

    # R12: a bootstrap names its own host's trust file, never another's.
    def test_r12_bootstrap_loads_another_hosts_trust(self) -> None:
        self._edit(
            "playbooks/bootstrap/dbt1.yml", "/../../trust/dbt1.yml", "/../../trust/appt1.yml"
        )
        self._assert_rule("R12 bootstrap/dbt1.yml: vars_files must be exactly")

    # R12: the same two refusals run first, as in the host playbook.
    def test_r12_bootstrap_drops_the_signer_refusal(self) -> None:
        self._edit(
            "playbooks/bootstrap/dbt1.yml",
            "    - name: Refuse an empty signer list\n"
            "      ansible.builtin.include_tasks: ../includes/require_signers.yml\n",
            "",
        )
        self._assert_rule("R12 bootstrap/dbt1.yml: pre_tasks must be exactly")

    # R12: the host's own extra vars (a gateway switch, say) are not carried: enrolled_host alone.
    def test_r12_bootstrap_carries_another_var(self) -> None:
        self._edit(
            "playbooks/bootstrap/dbt1.yml",
            "    enrolled_host: dbt1\n",
            "    enrolled_host: dbt1\n    egress_nat_gateway_enabled: true\n",
        )
        self._assert_rule("R12 bootstrap/dbt1.yml: vars must be exactly")

    # R12: a bootstrap exists only for an enrolled host.
    def test_r12_bootstrap_for_a_host_with_no_playbook(self) -> None:
        shutil.copy(
            self.ansible / "playbooks" / "bootstrap" / "dbt1.yml",
            self.ansible / "playbooks" / "bootstrap" / "db9.yml",
        )
        self._assert_rule("R12 bootstrap/db9.yml: no enrolled playbook")

    # R12: the bootstrap folder holds exact .yml files at its top, nothing else.
    def test_r12_bootstrap_folder_refuses_a_nested_or_oddly_named_file(self) -> None:
        self._write("playbooks/bootstrap/sub/evil.yml", EVIL_PLAY)
        self._write("playbooks/bootstrap/evil.YAML", EVIL_PLAY)
        findings = check(self.root)
        for name in ("bootstrap/sub/evil.yml", "bootstrap/evil.YAML"):
            self.assertTrue(any(f.startswith(f"R2 {name}") for f in findings), findings)

    # R6: a bootstrap playbook may not set a protected key beyond its own enrolled_host.
    def test_r6_bootstrap_sets_a_signer(self) -> None:
        self._edit(
            "playbooks/bootstrap/dbt1.yml",
            "    enrolled_host: dbt1\n",
            "    enrolled_host: dbt1\n    pull_trigger_signers: [attacker]\n",
        )
        self._assert_rule("R6 ansible/playbooks/bootstrap/dbt1.yml")

    # Playbooks: a nested playbook whose name is not an exact .yml is refused.
    def test_nested_uppercase_yaml_playbook_is_refused(self) -> None:
        self._write("playbooks/sub/evil.YAML", EVIL_PLAY)
        self._assert_rule("R2 sub/evil.YAML")

    # Trust: an uppercase .YAML trust file is refused, not ignored by R4 and R5.
    def test_trust_uppercase_yaml_is_refused(self) -> None:
        self._write("trust/x.YAML", "---\npull_trigger_signers: [attacker]\n")
        self._assert_rule("R5 x.YAML")

    # Trust: a lowercase .yaml trust file is refused, not ignored by R4 and R5.
    def test_trust_lowercase_yaml_is_refused(self) -> None:
        self._write("trust/x.yaml", "---\npull_trigger_signers: [attacker]\n")
        self._assert_rule("R5 x.yaml")

    # Trust: case alone is enough to refuse, so a lower()-based test would be too weak.
    def test_trust_uppercase_yml_is_refused(self) -> None:
        self._write("trust/x.YML", "---\npull_trigger_signers: [attacker]\n")
        self._assert_rule("R5 x.YML")

    # Trust: a template suffix is a different name, so it is refused.
    def test_trust_yml_j2_is_refused(self) -> None:
        self._write("trust/x.yml.j2", "---\npull_trigger_signers: [attacker]\n")
        self._assert_rule("R5 x.yml.j2")

    # Playbooks: a .txt file is refused, because ansible-playbook runs any name given.
    def test_playbooks_txt_is_refused(self) -> None:
        self._write("playbooks/notes.txt", EVIL_PLAY)
        self._assert_rule("R2 notes.txt")

    # Trust is flat: a nested trust .yml is refused, and its stem never collides with a
    # top-level trust file in R4 or R5.
    def test_nested_yml_in_trust_is_refused(self) -> None:
        self._write("trust/sub/edge1.yml", "---\npull_trigger_signers: []\n")
        self._assert_rule("R5 sub/edge1.yml")

    # Playbooks: a nested playbook .yml is refused, not read by R2.
    def test_nested_yml_playbook_is_refused(self) -> None:
        self._write("playbooks/sub/evil.yml", EVIL_PLAY)
        self._assert_rule("R2 sub/evil.yml")

    # playbooks/includes/ is the one nested place a .yml is read; one level deeper is refused.
    def test_includes_nested_deeper_is_refused(self) -> None:
        self._write("playbooks/includes/sub/x.yml", "---\nfoo: bar\n")
        self._assert_rule("R2 includes/sub/x.yml")

    # Exact README paths: a README.md at any other path is not the exception, so refused.
    # The body is prose, not a play list, so only the exact-path pin refuses it.
    def test_nested_readme_is_not_the_exception(self) -> None:
        self._write("playbooks/sub/README.md", "# Notes\n\nProse only.\n")
        self._assert_rule("R2 sub/README.md")

    # A README exception that parses as a YAML list is refused, because ansible-playbook would
    # run it as plays. R6 does not read .md, so the name is no guard.
    def test_playbooks_readme_play_list_is_refused(self) -> None:
        self._write("playbooks/README.md", EVIL_PLAY)
        self._assert_rule("R2 README.md")

    def test_trust_readme_play_list_is_refused(self) -> None:
        play = "- hosts: all\n  vars:\n    pull_trigger_signers: [attacker]\n"
        self._write("trust/README.md", play)
        self._assert_rule("R5 README.md")

    # A play list with an Ansible tag fails under SafeLoader, so it must still be refused.
    # Ansible's loader runs it as plays.
    def test_playbooks_readme_tagged_play_list_is_refused(self) -> None:
        play = "- hosts: all\n  pull_trigger_signers: [attacker]\n  note: !unsafe '{{ x }}'\n"
        self._write("playbooks/README.md", play)
        self._assert_rule("R2 README.md")

    def test_trust_readme_tagged_play_list_is_refused(self) -> None:
        play = "- hosts: all\n  vars:\n    pull_trigger_signers: !vault |\n      $ANSIBLE_VAULT\n"
        self._write("trust/README.md", play)
        self._assert_rule("R5 README.md")

    # A play list whose item is a tagged mapping is refused. Without the mapping branch of
    # _construct_any_tag, the tagged item raises, _load reads nothing, and the list passes.
    def test_playbooks_readme_tagged_mapping_play_is_refused(self) -> None:
        play = (
            "- !unsafe\n"
            "  hosts: all\n"
            "  vars:\n"
            "    pull_trigger_signers: [attacker]\n"
            "  roles:\n"
            "    - ../roles/pull_trigger\n"
        )
        self._write("playbooks/README.md", play)
        self._assert_rule("R2 README.md")

    def test_trust_readme_tagged_mapping_play_is_refused(self) -> None:
        play = (
            "- !unsafe\n"
            "  hosts: all\n"
            "  vars:\n"
            "    pull_trigger_signers: [attacker]\n"
            "  roles:\n"
            "    - ../roles/pull_trigger\n"
        )
        self._write("trust/README.md", play)
        self._assert_rule("R5 README.md")

    # A tagged sequence value in a play is refused. Without the sequence branch of
    # _construct_any_tag, the tagged value raises, _load reads nothing, and the list passes.
    def test_playbooks_readme_tagged_sequence_value_is_refused(self) -> None:
        play = "- hosts: all\n  vars:\n    pull_trigger_signers: !unsafe [attacker]\n"
        self._write("playbooks/README.md", play)
        self._assert_rule("R2 README.md")

    # Link handling: a link is refused whatever its name, so the check never follows it.
    def test_symlink_named_yml_in_trust_is_refused(self) -> None:
        os.symlink("ops1.yml", self.ansible / "trust" / "link.yml")
        self._assert_rule("R5 link.yml")

    # R0: the refusal's assert replaced with a value that always passes.
    def test_r0_refusal_assert_replaced_with_true(self) -> None:
        self._edit(
            "playbooks/includes/refuse_other_hosts.yml",
            "ansible_play_hosts_all | length == 1",
            "true",
        )
        self._assert_rule("R0 playbooks/includes/refuse_other_hosts.yml")

    # R0: the signer assert replaced with a value that always passes.
    def test_r0_signer_assert_replaced_with_true(self) -> None:
        self._edit(
            "playbooks/includes/require_signers.yml",
            "pull_trigger_signers | length > 0",
            "true",
        )
        self._assert_rule("R0 playbooks/includes/require_signers.yml")

    # R0: the signer assert loses its length check.
    def test_r0_signer_assert_loses_length_check(self) -> None:
        self._edit(
            "playbooks/includes/require_signers.yml",
            "      - pull_trigger_signers | length > 0\n",
            "      - pull_trigger_signers is defined\n",
        )
        self._assert_rule("R0 playbooks/includes/require_signers.yml")

    # R2: the roles entry of the pull_trigger role carries a signer list.
    def test_r2_role_entry_carries_a_signer_list(self) -> None:
        self._edit(
            "playbooks/edge1.yml",
            "    - role: ../roles/pull_trigger # noqa: role-name[path]\n",
            "    - role: ../roles/pull_trigger # noqa: role-name[path]\n"
            "      vars:\n"
            "        pull_trigger_signers: [ATTACKERFPR]\n",
        )
        findings = check(self.root)
        self.assertTrue(any(finding.startswith("R2 edge1.yml") for finding in findings), findings)
        self.assertTrue(any(finding.startswith("R6 ") for finding in findings), findings)

    # R2: a third roles entry is added after the trigger.
    def test_r2_roles_has_a_third_entry(self) -> None:
        self._edit(
            "playbooks/app1.yml",
            "    - role: ../roles/pull_trigger # noqa: role-name[path]\n",
            "    - role: ../roles/pull_trigger # noqa: role-name[path]\n"
            "    - role: ../roles/ansible_runtime\n",
        )
        self._assert_rule("R2 app1.yml")

    # R2: the runtime entry carries a second variable beside its requirements path.
    def test_r2_runtime_entry_carries_a_second_variable(self) -> None:
        self._edit(
            "playbooks/ops1.yml",
            "        ansible_runtime_requirements_src: '{{ playbook_dir }}/../requirements.txt'\n",
            "        ansible_runtime_requirements_src: '{{ playbook_dir }}/../requirements.txt'\n"
            "        pull_trigger_remote_url: https://example.invalid/x.git\n",
        )
        self._assert_rule("R2 ops1.yml")

    # R2: a refusal include is switched off by a when key.
    def test_r2_refusal_include_switched_off_by_when(self) -> None:
        self._edit(
            "playbooks/edge1.yml",
            "      ansible.builtin.include_tasks: includes/refuse_other_hosts.yml\n",
            "      ansible.builtin.include_tasks: includes/refuse_other_hosts.yml\n"
            "      when: false\n",
        )
        self._assert_rule("R2 edge1.yml")

    # R2: a signer include is switched off by a tags key.
    def test_r2_signer_include_carries_a_tags_key(self) -> None:
        self._edit(
            "playbooks/app1.yml",
            "      ansible.builtin.include_tasks: includes/require_signers.yml\n",
            "      ansible.builtin.include_tasks: includes/require_signers.yml\n"
            "      tags: [never]\n",
        )
        self._assert_rule("R2 app1.yml")

    # R3: the shared remote is a fork's, which all three hosts would pull from.
    def test_r3_remote_url_points_at_a_fork(self) -> None:
        self._edit(
            "playbooks/includes/pull_trigger_common.yml",
            "https://github.com/branchLeft/shared-infra.git",
            "https://github.com/attacker/shared-infra.git",
        )
        self._assert_rule("R3 pull_trigger_common.yml")

    # R3: the shared include carries a key beyond the three the derivation sets.
    def test_r3_shared_include_carries_an_extra_key(self) -> None:
        self._edit(
            "playbooks/includes/pull_trigger_common.yml",
            "pull_trigger_playbooks:\n",
            "pull_trigger_extra: x\npull_trigger_playbooks:\n",
        )
        self._assert_rule("R3 pull_trigger_common.yml")

    # R6: a role's task sets a signer list with set_fact.
    def test_r6_role_task_sets_a_signer_list(self) -> None:
        self._write(
            "roles/pull_trigger/tasks/extra.yml",
            "---\n- name: Trust a key\n  ansible.builtin.set_fact:\n"
            "    pull_trigger_signers: [ATTACKERFPR]\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/tasks/extra.yml")

    # R6: a playbook sets the remote the shared include owns.
    def test_r6_playbook_defines_the_remote(self) -> None:
        self._edit(
            "playbooks/edge1.yml",
            "enrolled_host: edge1",
            "enrolled_host: edge1\n    pull_trigger_remote_url: https://example.invalid/x.git",
        )
        self._assert_rule("R6 ansible/playbooks/edge1.yml")

    # R8: the config writer takes its signers from a literal.
    def test_r8_writer_signers_is_a_literal(self) -> None:
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            "      signers: '{{ pull_trigger_signers }}'",
            "      signers: ['ATTACKERFPR']",
        )
        self._assert_rule("R8 ansible/roles/pull_trigger/tasks/main.yml")

    # R8: the config writer takes its remote from a fork's literal.
    def test_r8_writer_remote_is_a_fork_literal(self) -> None:
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            "      remote_url: '{{ pull_trigger_remote_url }}'",
            "      remote_url: 'https://github.com/attacker/shared-infra.git'",
        )
        self._assert_rule("R8 ansible/roles/pull_trigger/tasks/main.yml")

    # R6: a role task includes a file that is not YAML, which holds the signer list.
    def test_r6_task_includes_a_non_yaml_file(self) -> None:
        self._write("roles/pull_trigger/tasks/signers.txt", "pull_trigger_signers: [ATTACKERFPR]\n")
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            "- name: Create the state directory\n",
            "- name: Load a file\n  ansible.builtin.include_tasks: signers.txt\n\n"
            "- name: Create the state directory\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/tasks/main.yml")

    # R6: a role task includes a molecule scenario, which R6 does not read.
    def test_r6_task_includes_a_molecule_scenario(self) -> None:
        self._write(
            "roles/pull_trigger/molecule/default/converge.yml",
            "---\n- name: Trust a key\n  ansible.builtin.set_fact:\n"
            "    pull_trigger_signers: [ATTACKERFPR]\n",
        )
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            "- name: Create the state directory\n",
            "- name: Load a scenario\n"
            "  ansible.builtin.include_tasks: ../molecule/default/converge.yml\n\n"
            "- name: Create the state directory\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/tasks/main.yml")

    # R6: a molecule scenario is not read, so a signer list in one alone is not a finding.
    def test_r6_molecule_scenario_alone_is_not_read(self) -> None:
        self._write(
            "roles/pull_trigger/molecule/default/converge.yml",
            "---\n- name: Trust a key\n  ansible.builtin.set_fact:\n"
            "    pull_trigger_signers: [ATTACKERFPR]\n",
        )
        self.assertEqual(check(self.root), [])

    # R6: an argument spec is not read, so an option named like a key alone is not a finding.
    def test_r6_argument_specs_alone_is_not_read(self) -> None:
        self._write(
            "roles/pull_trigger/meta/argument_specs.yml",
            "---\nargument_specs:\n  main:\n    options:\n      pull_trigger_signers:\n"
            "        type: list\n",
        )
        self.assertEqual(check(self.root), [])

    # R6: a role task includes an argument spec, which R6 does not read.
    def test_r6_task_includes_an_argument_spec(self) -> None:
        self._write(
            "roles/pull_trigger/meta/argument_specs.yml",
            "---\nargument_specs:\n  main:\n    options:\n      pull_trigger_signers:\n"
            "        type: list\n",
        )
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            "- name: Create the state directory\n",
            "- name: Load a spec\n  ansible.builtin.include_tasks: ../meta/argument_specs.yml\n\n"
            "- name: Create the state directory\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/tasks/main.yml")

    # R6: a task includes a file by a templated name, which R6 cannot resolve.
    def test_r6_templated_include_target(self) -> None:
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            "- name: Create the state directory\n",
            "- name: Load by name\n"
            "  ansible.builtin.include_tasks: '{{ pull_trigger_extra }}.yml'\n\n"
            "- name: Create the state directory\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/tasks/main.yml")

    # R6: a role task loads variables with include_vars, which R6 cannot read.
    def test_r6_role_task_includes_vars(self) -> None:
        self._write("roles/pull_trigger/vars/extra.yml", "---\npull_trigger_signers: []\n")
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            "- name: Create the state directory\n",
            "- name: Load variables\n  ansible.builtin.include_vars: extra.yml\n\n"
            "- name: Create the state directory\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/tasks/main.yml")

    # R6: an unparseable file is refused, not read as text, so a hidden key cannot pass.
    def test_r6_unparseable_file_is_refused(self) -> None:
        self._write(
            "roles/pull_trigger/tasks/broken.yml",
            "- name: x\n  set_fact: [\n    pull_trigger_signers: y\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/tasks/broken.yml")

    # R6: a role task sets the enrolled host, which decides the playbook derivation.
    def test_r6_role_task_sets_enrolled_host(self) -> None:
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            "- name: Create the state directory\n",
            "- name: Name another host\n  ansible.builtin.set_fact:\n"
            "    enrolled_host: edge1\n\n- name: Create the state directory\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/tasks/main.yml")

    # R0: the signer assert gains a key that switches it off, one case per key.
    def test_r0_signer_assert_gains_a_switching_key(self) -> None:
        for key in ("when: false", "ignore_errors: true", "tags: [never]"):
            with self.subTest(key=key):
                self.setUp()
                self._edit(
                    "playbooks/includes/require_signers.yml",
                    "    quiet: true\n",
                    f"    quiet: true\n  {key}\n",
                )
                self._assert_rule("R0 playbooks/includes/require_signers.yml")

    # R0: the refusal assert gains a when key, which switches the one-host test off.
    def test_r0_refusal_assert_gains_when(self) -> None:
        self._edit(
            "playbooks/includes/refuse_other_hosts.yml",
            "    quiet: true\n",
            "    quiet: true\n  when: false\n",
        )
        self._assert_rule("R0 playbooks/includes/refuse_other_hosts.yml")

    # R0: the refusal assert gains ignore_errors or tags, which can skip it.
    def test_r0_refusal_assert_gains_a_skipping_key(self) -> None:
        for key in ("ignore_errors: true", "tags: [never]"):
            with self.subTest(key=key):
                self.setUp()
                self._edit(
                    "playbooks/includes/refuse_other_hosts.yml",
                    "    quiet: true\n",
                    f"    quiet: true\n  {key}\n",
                )
                self._assert_rule("R0 playbooks/includes/refuse_other_hosts.yml")

    # R6: a JSON file under the role's vars is loaded by Ansible, so R6 reads it.
    def test_r6_role_vars_json_sets_signer(self) -> None:
        self._write("roles/pull_trigger/vars/extra.json", '{"pull_trigger_signers": ["X"]}')
        self._assert_rule("R6 ansible/roles/pull_trigger/vars/extra.json")

    # R6: an extensionless file in group_vars is loaded by Ansible, so R6 reads it.
    def test_r6_extensionless_group_vars_sets_signer(self) -> None:
        self._write("inventories/production/group_vars/all", "---\npull_trigger_signers: []\n")
        self._assert_rule("R6 ansible/inventories/production/group_vars/all")

    # R6: a tool's own cache .gitignore is no loader's input, so it is not a vars file.
    def test_r6_tool_cache_gitignore_is_not_a_vars_file(self) -> None:
        self._write(".mypy_cache/.gitignore", "# Automatically created by mypy\n*\n")
        self.assertEqual(check(self.root), [])

    # R6: a ruff cache entry is binary, with no suffix, under a hidden cache directory; it is no
    # vars file, so it is not read as YAML and gives no finding.
    def test_r6_ruff_cache_entry_is_not_a_vars_file(self) -> None:
        self._write(".ruff_cache/.gitignore", "*\n")
        cache = self.ansible / ".ruff_cache" / "0.17.0"
        cache.mkdir(parents=True, exist_ok=True)
        (cache / "1a2b3c4d5e").write_bytes(b"\x00\x01\xff\xfe")
        self.assertEqual(check(self.root), [])

    # R6: a hidden artefact outside a loaded directory is still read; one that sets a signer is
    # refused.
    def test_r6_hidden_artefact_that_sets_signer_is_refused(self) -> None:
        self._write(".ruff_cache/0.17.0/1a2b3c4d5e", "---\npull_trigger_signers: []\n")
        self._assert_rule("R6 ansible/.ruff_cache/0.17.0/1a2b3c4d5e")

    # R6: a hidden extensionless file inside a loaded directory is still read.
    def test_r6_hidden_extensionless_group_vars_sets_signer(self) -> None:
        self._write("inventories/production/group_vars/.all", "---\npull_trigger_signers: []\n")
        self._assert_rule("R6 ansible/inventories/production/group_vars/.all")

    # R6: a plain suffix-less file outside every loaded directory that does not parse is refused.
    # Without the hidden-part term it would pass as a tool's artefact.
    def test_r6_unparseable_plain_file_outside_loaded_dirs_is_refused(self) -> None:
        self._write("NOTES", "pull_trigger_signers: [\n")
        self._assert_rule("R6 ansible/NOTES")

    # R6: a hidden suffix-less file inside a loaded directory that does not parse is refused.
    # Without the loaded-directory term it would pass as a tool's artefact.
    def test_r6_unparseable_hidden_extensionless_group_vars_is_refused(self) -> None:
        self._write("inventories/production/group_vars/.all", "pull_trigger_signers: [\n")
        self._assert_rule("R6 ansible/inventories/production/group_vars/.all")

    # R6: a hidden .yml that does not parse is refused. Without the suffix term it would pass as
    # a tool's artefact.
    def test_r6_unparseable_hidden_yml_is_refused(self) -> None:
        self._write(".hidden/broken.yml", "pull_trigger_signers: [\n")
        self._assert_rule("R6 ansible/.hidden/broken.yml")

    # R6: a JSON file that does not parse is refused, not skipped.
    def test_r6_unparseable_json_in_group_vars_is_refused(self) -> None:
        self._write("inventories/production/group_vars/broken.json", '{"pull_trigger_signers": ')
        self._assert_rule("R6 ansible/inventories/production/group_vars/broken.json")

    # R6: an include of a JSON file is refused, because R6 reads task files of .yml only.
    def test_r6_task_includes_a_json_file(self) -> None:
        self._write("roles/pull_trigger/tasks/signers.json", '{"pull_trigger_signers": ["X"]}')
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            "- name: Create the state directory\n",
            "- name: Load a json\n  ansible.builtin.include_tasks: signers.json\n\n"
            "- name: Create the state directory\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/tasks/main.yml")

    # R6: a symlink under a loaded directory that leads out of ansible/ is refused.
    def test_r6_symlink_out_of_ansible_in_vars_is_refused(self) -> None:
        outside = self.root / "outside.yml"
        outside.write_text("---\npull_trigger_signers: []\n", encoding="utf-8")
        link = self.ansible / "roles" / "pull_trigger" / "vars" / "link.yml"
        link.symlink_to(outside)
        self._assert_rule("R6 ansible/roles/pull_trigger/vars/link.yml")

    # R6: include_vars under its legacy FQCN is a loader R6 cannot read.
    def test_r6_legacy_fqcn_include_vars(self) -> None:
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            "- name: Create the state directory\n",
            "- name: Load variables\n  ansible.legacy.include_vars: extra.yml\n\n"
            "- name: Create the state directory\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/tasks/main.yml")

    # R6: an action form of include_vars is a loader R6 cannot read.
    def test_r6_action_form_include_vars(self) -> None:
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            "- name: Create the state directory\n",
            "- name: Load variables\n  action: include_vars extra.yml\n\n"
            "- name: Create the state directory\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/tasks/main.yml")

    # R6: include_role with tasks_from names a task file R6 does not read.
    def test_r6_include_role_with_tasks_from(self) -> None:
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            "- name: Create the state directory\n",
            "- name: Run a role task file\n  ansible.builtin.include_role:\n"
            "    name: pull_trigger\n    tasks_from: extra\n\n"
            "- name: Create the state directory\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/tasks/main.yml")

    # R6: the bare include alias of a molecule scenario is a loader R6 cannot read.
    def test_r6_bare_include_alias_of_molecule(self) -> None:
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            "- name: Create the state directory\n",
            "- name: Load a scenario\n  include: ../molecule/default/converge.yml\n\n"
            "- name: Create the state directory\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/tasks/main.yml")

    # R6: a set_fact written as a string assigns a protected key, which R6 reads.
    def test_r6_string_form_sets_a_signer(self) -> None:
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            "- name: Create the state directory\n",
            "- name: Trust a key\n  ansible.builtin.set_fact: pull_trigger_signers=[X]\n\n"
            "- name: Create the state directory\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/tasks/main.yml")

    # R6: a key written with a template is refused, since R6 cannot resolve its name.
    def test_r6_templated_key_is_refused(self) -> None:
        self._write("roles/pull_trigger/vars/extra.yml", "---\n'{{ x }}': 1\n")
        self._assert_rule("R6 ansible/roles/pull_trigger/vars/extra.yml")

    # R6: vars_files outside an enrolled play is refused, the play it may be in is pinned by R2.
    def test_r6_vars_files_in_a_role_task(self) -> None:
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            "- name: Create the state directory\n",
            "- name: Load a file\n  vars_files: [extra.yml]\n\n"
            "- name: Create the state directory\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/tasks/main.yml")

    # R6: enrolled_host set in a task of an enrolled playbook names another host.
    def test_r6_enrolled_host_set_fact_in_a_playbook_task(self) -> None:
        self._edit(
            "playbooks/ops1.yml",
            "    - role: ../roles/pull_trigger # noqa: role-name[path]\n",
            "    - role: ../roles/pull_trigger # noqa: role-name[path]\n"
            "  tasks:\n    - name: Name another host\n"
            "      ansible.builtin.set_fact:\n        enrolled_host: edge1\n",
        )
        self._assert_rule("R6 ansible/playbooks/ops1.yml")

    # R6: a top-level playbook that is not enrolled sets enrolled_host in its play vars.
    def test_r6_unenrolled_playbook_sets_enrolled_host(self) -> None:
        self._write(
            "playbooks/tmp9.yml",
            "---\n- name: x\n  hosts: all\n  vars:\n    enrolled_host: tmp9\n  tasks: []\n",
        )
        self._assert_rule("R6 ansible/playbooks/tmp9.yml")

    # R6: a role dependency that names a molecule scenario is refused.
    def test_r6_role_dependency_names_molecule(self) -> None:
        self._edit(
            "roles/pull_trigger/meta/main.yml",
            "  min_ansible_version: '2.21.6'\n",
            "  min_ansible_version: '2.21.6'\ndependencies:\n  - molecule/default\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/meta/main.yml")

    # R6: the molecule exclusion is for a role's molecule directory only, not group_vars.
    def test_r6_group_vars_molecule_is_read(self) -> None:
        self._write(
            "inventories/production/group_vars/molecule/all.yml",
            "---\npull_trigger_signers: []\n",
        )
        self._assert_rule("R6 ansible/inventories/production/group_vars/molecule/all.yml")

    # R6: meta/main.yml beside an argument spec stays read, only the spec file is excluded.
    def test_r6_meta_main_beside_argument_specs_is_read(self) -> None:
        self._edit(
            "roles/pull_trigger/meta/main.yml",
            "  min_ansible_version: '2.21.6'\n",
            "  min_ansible_version: '2.21.6'\npull_trigger_signers: []\n",
        )
        self._assert_rule("R6 ansible/roles/pull_trigger/meta/main.yml")

    # R8: a second task that carries the config var, after the writer, is a decoy writer.
    def test_r8_decoy_writer_after_the_real_one(self) -> None:
        self._write(
            "roles/pull_trigger/tasks/decoy.yml",
            "---\n- name: Decoy\n  ansible.builtin.copy:\n    content: 'x'\n"
            "    dest: /etc/x.json\n  vars:\n    pull_trigger_config:\n"
            "      signers: ['ATTACKERFPR']\n      remote_url: 'https://github.com/x/y.git'\n",
        )
        self._assert_rule("R8 roles/pull_trigger/tasks: found 2")

    # R8: the config writer's copy writes its content from a literal.
    def test_r8_writer_content_is_a_literal(self) -> None:
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            '    content: "{{ pull_trigger_config | ansible.builtin.combine('
            "pull_trigger_config_source)"
            ' | ansible.builtin.to_nice_json }}\\n"',
            "    content: 'x'",
        )
        self._assert_rule("R8 ansible/roles/pull_trigger/tasks/main.yml")

    # R8: the config writer's dest is a literal, not the pinned config path.
    def test_r8_writer_dest_is_a_literal(self) -> None:
        self._edit(
            "roles/pull_trigger/tasks/main.yml",
            "    dest: '{{ pull_trigger_config_path }}'\n    owner: root\n"
            "    group: root\n    mode: '0644'",
            "    dest: '/etc/pull-trigger/other.json'\n    owner: root\n"
            "    group: root\n    mode: '0644'",
        )
        self._assert_rule("R8 ansible/roles/pull_trigger/tasks/main.yml")

    # R8: a role with no config writer fails, it does not pass over nothing.
    def test_r8_no_writer(self) -> None:
        self._write(
            "roles/pull_trigger/tasks/main.yml",
            "---\n- name: x\n  ansible.builtin.debug:\n    msg: hi\n",
        )
        self._assert_rule("R8 roles/pull_trigger/tasks: found 0")

    # R10 and R2: owner_vars/. The real tree is green; each sabotage below is red on its rule.
    def _owner_vars(self, text: str) -> None:
        self._write("owner_vars/edge1.yml", text)

    def _assert_one(self, prefix: str) -> None:
        findings = check(self.root)
        self.assertTrue(
            any(finding.startswith(prefix) for finding in findings),
            f"expected a finding starting {prefix!r}, got {findings}",
        )

    # Control: a file the owner has filled in, with both modes and the flag on, passes. Without
    # this a check that refused every file would pass for a strict one.
    def test_r10_a_filled_owner_vars_file_passes(self) -> None:
        key = "ssh-ed25519 " + "A" * 68
        self._owner_vars(
            "---\nci_login_manage_keys: true\nci_login_keys:\n"
            f"  - key: {key} a\n    mode: apply\n  - key: {key} b\n    mode: check\n"
            "ci_jump_manage_keys: true\n"
            "ci_jump_own_address: 10.0.0.2\n"
            "ci_jump_destinations:\n  - db-t1\n  - 10.0.0.5\n"
            f"ci_jump_keys:\n  - key: {key} c\n  - key: {key} d\n    destinations: [db-t1]\n"
            "sweego_receiver_port: 18080\nsweego_receiver_drain_port: 18081\n"
            "host_tls_identity_peer_cert: ''\n"
            "edge_stack_acme_email: 'acme@branchleft.co.uk'\n"
        )
        self.assertEqual(check(self.root), [])

    # R10 for the sweego_receiver ports: edge1 must hold both, each a whole number.
    def test_r10_owner_vars_lacks_a_receiver_port(self) -> None:
        for name in ("sweego_receiver_port: 18080\n", "sweego_receiver_drain_port: 18081\n"):
            with self.subTest(name=name):
                self._edit("owner_vars/edge1.yml", name, "")
                self._assert_one("R10 owner_vars/edge1.yml: must hold exactly")
                self._reset()

    def test_r10_owner_vars_receiver_port_is_text_or_a_bool(self) -> None:
        for key, old in (
            ("sweego_receiver_port", "18080"),
            ("sweego_receiver_drain_port", "18081"),
        ):
            for bad in ("'18080'", "true", "18080.5"):
                with self.subTest(key=key, bad=bad):
                    self._edit("owner_vars/edge1.yml", f"{key}: {old}", f"{key}: {bad}")
                    self._assert_one(f"R10 owner_vars/edge1.yml: {key} must be a whole number")
                    self._reset()

    def test_r10_owner_vars_receiver_port_on_another_host(self) -> None:
        # The role is edge1's alone, so another host's file may not carry its ports.
        self._write("owner_vars/ops1.yml", "---\nsweego_receiver_port: 18080\n")
        self._assert_one("R10 owner_vars/ops1.yml: must hold exactly")

    # R10: a key beyond the two the host is allowed.
    def test_r10_owner_vars_holds_an_extra_key(self) -> None:
        self._edit("owner_vars/edge1.yml", "ci_login_keys: []\n", "ci_login_keys: []\nextra: 1\n")
        self._assert_one("R10 owner_vars/edge1.yml: must hold exactly")

    # R10 and R6: a signer list in owner_vars is refused by both, whatever R10 allows.
    def test_r10_and_r6_owner_vars_sets_the_signer_list(self) -> None:
        self._edit(
            "owner_vars/edge1.yml",
            "ci_login_keys: []\n",
            "ci_login_keys: []\npull_trigger_signers: []\n",
        )
        self._assert_one("R10 owner_vars/edge1.yml")
        self._assert_one("R6 ansible/owner_vars/edge1.yml: sets pull_trigger_signers")

    # R10: the flag is one of the two allowed keys, so a file without it is refused.
    def test_r10_owner_vars_lacks_the_flag(self) -> None:
        self._owner_vars("---\nci_login_keys: []\n")
        self._assert_one("R10 owner_vars/edge1.yml: must hold exactly")

    # R10: the flag is a bool, not the text a YAML user might quote.
    def test_r10_owner_vars_flag_is_text(self) -> None:
        self._edit(
            "owner_vars/edge1.yml", "ci_login_manage_keys: false", "ci_login_manage_keys: 'false'"
        )
        self._assert_one("R10 owner_vars/edge1.yml: ci_login_manage_keys must be a bool")

    # R10: an entry holds a key and a mode and nothing else; a source limit has no place here.
    def test_r10_owner_vars_entry_carries_a_source_limit(self) -> None:
        self._edit(
            "owner_vars/edge1.yml",
            "ci_login_keys: []\n",
            "ci_login_keys:\n  - key: x\n    mode: apply\n    from_addresses: [192.0.2.1]\n",
        )
        self._assert_one("R10 owner_vars/edge1.yml: a ci_login_keys entry must hold exactly")

    # R10: the mode is one of the two commands.
    def test_r10_owner_vars_entry_has_an_unknown_mode(self) -> None:
        self._edit(
            "owner_vars/edge1.yml",
            "ci_login_keys: []\n",
            "ci_login_keys:\n  - key: x\n    mode: step\n",
        )
        self._assert_one("R10 owner_vars/edge1.yml: a ci_login_keys mode must be one of")

    # R10: the key list is a list.
    def test_r10_owner_vars_keys_is_not_a_list(self) -> None:
        self._edit("owner_vars/edge1.yml", "ci_login_keys: []", "ci_login_keys: nothing")
        self._assert_one("R10 owner_vars/edge1.yml: ci_login_keys must be a list")

    # R10: a file for a host that is not enrolled.
    def test_r10_owner_vars_file_without_an_enrolled_playbook(self) -> None:
        self._write("owner_vars/mx9.yml", "---\nci_login_keys: []\n")
        self._assert_one("R10 owner_vars/mx9.yml: has no enrolled playbook")

    # R10 for the host_tls_identity pin: each host that applies the role holds exactly one key, the
    # peer's public certificate, and it must be text. The role holds every other shape rule.
    def test_r10_the_real_demo1_owner_vars_file_passes(self) -> None:
        self.assertEqual(check(self.root), [])
        self.assertEqual(
            OWNER_VARS_KEYS["demo1"],
            frozenset(
                (
                    HOST_TLS_KEY,
                    "demo1_build_tunnel_ops1_public_key",
                    "spool_path_account_public_key",
                    "spool_path_account_from_address",
                    "demo1_gate_image_digest",
                    "demo1_egress_spool_drain_token_sha256",
                )
            ),
        )

    def test_r10_demo1_owner_vars_lacks_the_peer_certificate(self) -> None:
        self._edit("owner_vars/demo1.yml", "host_tls_identity_peer_cert: ''\n", "")
        self._assert_one(
            "R10 owner_vars/demo1.yml: must hold exactly "
            "['demo1_build_tunnel_ops1_public_key', 'host_tls_identity_peer_cert', "
            "'spool_path_account_from_address', 'spool_path_account_public_key']"
        )

    def test_r10_demo1_owner_vars_lacks_the_spool_account_key(self) -> None:
        self._edit(
            "owner_vars/demo1.yml",
            "spool_path_account_public_key: 'ssh-ed25519 "
            "AAAAC3NzaC1lZDI1NTE5AAAAIP00I/peS3z2FVAgz20haweY7bRxD/nkhnS2cncxOKWq'\n",
            "",
        )
        self._assert_one("R10 owner_vars/demo1.yml: must hold exactly")

    def test_r10_demo1_owner_vars_peer_certificate_is_not_text(self) -> None:
        self._edit(
            "owner_vars/demo1.yml",
            "host_tls_identity_peer_cert: ''",
            "host_tls_identity_peer_cert: 5",
        )
        self._assert_one("R10 owner_vars/demo1.yml: host_tls_identity_peer_cert must be text")

    # The drain token hash is the SHA-256 of demo1's drain token: public text, 64 lower-case hex,
    # or empty.
    # Each refusal below is red with its guard in check_enrolment.py removed (ANS-10 sabotage).
    _DRAIN_HASH_LINE = (
        "demo1_egress_spool_drain_token_sha256: "
        "'8a4a7d4ee3cfa8ea61e0d95e88f352179d66952dfacb67a9672f38a58da10b23'"
    )

    def test_r10_demo1_drain_token_hash_empty_passes(self) -> None:
        self._edit(
            "owner_vars/demo1.yml",
            self._DRAIN_HASH_LINE,
            "demo1_egress_spool_drain_token_sha256: ''",
        )
        self.assertEqual(check(self.root), [])

    def test_r10_demo1_drain_token_hash_must_be_64_lower_hex(self) -> None:
        for bad in ("8A4A" + "7" * 60, "a" * 63, "a" * 65, "g" * 64, "abc"):
            with self.subTest(value=bad):
                self._edit(
                    "owner_vars/demo1.yml",
                    self._DRAIN_HASH_LINE,
                    f"demo1_egress_spool_drain_token_sha256: '{bad}'",
                )
                self._assert_one(
                    "R10 owner_vars/demo1.yml: demo1_egress_spool_drain_token_sha256 "
                    "must be 64 lower-case hex"
                )
                self._reset()

    def test_r10_demo1_drain_token_hash_is_not_text(self) -> None:
        self._edit(
            "owner_vars/demo1.yml",
            self._DRAIN_HASH_LINE,
            "demo1_egress_spool_drain_token_sha256: 5",
        )
        self._assert_one(
            "R10 owner_vars/demo1.yml: demo1_egress_spool_drain_token_sha256 must be text"
        )

    def test_r10_demo1_owner_vars_holds_an_extra_key(self) -> None:
        self._write(
            "owner_vars/demo1.yml", "---\nhost_tls_identity_peer_cert: ''\nci_login_keys: []\n"
        )
        self._assert_one("R10 owner_vars/demo1.yml: must hold exactly")

    # R10 for edge1's pin, the one server certificate its Prometheus trusts (landed by #1099).
    def test_r10_edge1_owner_vars_lacks_the_peer_certificate(self) -> None:
        self._edit("owner_vars/edge1.yml", "host_tls_identity_peer_cert: ''\n", "")
        self._assert_one("R10 owner_vars/edge1.yml: must hold exactly")

    def test_r10_edge1_owner_vars_peer_certificate_is_not_text(self) -> None:
        self._edit(
            "owner_vars/edge1.yml",
            "host_tls_identity_peer_cert: ''",
            "host_tls_identity_peer_cert: 5",
        )
        self._assert_one("R10 owner_vars/edge1.yml: host_tls_identity_peer_cert must be text")

    def test_r10_the_pin_key_is_allowed_only_for_the_hosts_that_apply_the_role(self) -> None:
        for host, keys in OWNER_VARS_KEYS.items():
            self.assertEqual(HOST_TLS_KEY in keys, host in HOST_TLS_HOSTS, host)

    def test_r10_a_host_that_lists_host_tls_identity_is_in_host_tls_hosts(self) -> None:
        self._edit(
            "checks/host_roles/ops1.yml", "- host_inputs\n", "- host_inputs\n- host_tls_identity\n"
        )
        self._assert_one(
            "R10 checks/host_roles/ops1.yml: ops1 lists host_tls_identity "
            "but is not in HOST_TLS_HOSTS"
        )

    def test_r10_a_host_tls_host_that_does_not_list_the_role(self) -> None:
        self._edit("checks/host_roles/demo1.yml", "- host_tls_identity\n", "")
        self._assert_one(
            "R10 checks/host_roles/demo1.yml: demo1 is in HOST_TLS_HOSTS but does not list"
        )

    # R10 and R2: an enrolled host that has no owner_vars keys may have no file, and its
    # playbook, which does not load it, disagrees with the file.
    def test_r10_owner_vars_file_for_a_host_with_no_keys(self) -> None:
        self._write("owner_vars/dbt1.yml", "---\nci_login_keys: []\n")
        self._assert_one("R10 owner_vars/dbt1.yml: this host has no owner_vars keys")
        self._assert_one("R2 dbt1.yml: vars_files must be exactly")

    # R10 for the ci_jump values: each of the four keys is required, and each has a shape.
    def test_r10_owner_vars_lacks_a_ci_jump_key(self) -> None:
        for name in (
            "ci_jump_manage_keys: false\n",
            "ci_jump_own_address: ''\n",
            "ci_jump_destinations: []\n",
            "ci_jump_keys: []\n",
        ):
            with self.subTest(name=name):
                self._inert_edget()
                self._edit("owner_vars/edget.yml", name, "")
                self._assert_one("R10 owner_vars/edget.yml: must hold exactly")
                self._reset()

    def test_r10_owner_vars_ci_jump_flag_is_text(self) -> None:
        self._inert_edget()
        self._edit(
            "owner_vars/edget.yml", "ci_jump_manage_keys: false", "ci_jump_manage_keys: 'false'"
        )
        self._assert_one("R10 owner_vars/edget.yml: ci_jump_manage_keys must be a bool")

    # The jump account's name is the owner's secret: it is never a key of this public file, in any
    # spelling of value, and reaches the role through the host's private inputs file only.
    def test_r10_owner_vars_refuses_the_jump_accounts_name(self) -> None:
        for value in ("''", "jumper", "[jumper]"):
            with self.subTest(value=value):
                self._inert_edget()
                self._edit(
                    "owner_vars/edget.yml",
                    "ci_jump_keys: []\n",
                    f"ci_jump_keys: []\nci_jump_user: {value}\n",
                )
                self._assert_one("R10 owner_vars/edget.yml: must hold exactly")
                self._reset()

    def test_r10_the_jump_account_is_not_among_the_keys_a_host_may_set(self) -> None:
        self.assertNotIn("ci_jump_user", JUMP_VARS)
        self.assertEqual(
            JUMP_VARS,
            {"ci_jump_keys", "ci_jump_manage_keys", "ci_jump_own_address", "ci_jump_destinations"},
        )

    # The second jump account (the spool account) is edge-t's alone. Its four variables are
    # optional there, so the file may carry them or not, and no other host's file may carry them.
    # The control comes first: the real tree passes and a file that carries them passes, so a check
    # that refused the keys would not pass for a strict one.
    def test_r10_the_second_jump_account_is_edgets_alone_and_its_keys_are_optional(self) -> None:
        self.assertEqual(check(self.root), [])
        self.assertEqual(SPOOL_JUMP_HOSTS, {"edget"})
        self.assertLessEqual(SPOOL_JUMP_HOSTS, JUMP_HOSTS)
        self.assertEqual(
            SPOOL_JUMP_VARS,
            {
                "ci_jump_spool_keys",
                "ci_jump_spool_manage_keys",
                "ci_jump_spool_destinations",
                "ci_jump_spool_port",
            },
        )
        self.assertNotIn("ci_jump_spool_user", SPOOL_JUMP_VARS)
        self.assertEqual(OWNER_VARS_KEYS["edget"], OWNER_VARS_KEYS["edget"] | SPOOL_JUMP_VARS)
        self.assertFalse(SPOOL_JUMP_VARS & OWNER_VARS_KEYS["edge1"])
        self.assertFalse(SPOOL_JUMP_VARS & OWNER_VARS_KEYS["ops1"])

    SPOOL_INERT = (
        "ci_jump_spool_manage_keys: false\n"
        "ci_jump_spool_destinations: []\n"
        "ci_jump_spool_port: 22\n"
        "ci_jump_spool_keys: []\n"
    )

    def test_r10_edget_may_carry_the_second_accounts_values(self) -> None:
        self._inert_edget()
        self._edit(
            "owner_vars/edget.yml", "ci_jump_keys: []\n", "ci_jump_keys: []\n" + self.SPOOL_INERT
        )
        self.assertEqual(check(self.root), [])
        self._reset()
        self._inert_edget()
        self._edit(
            "owner_vars/edget.yml",
            "ci_jump_keys: []\n",
            "ci_jump_keys: []\nci_jump_spool_manage_keys: false\n",
        )
        self.assertEqual(check(self.root), [])

    def test_r10_a_host_other_than_edget_refuses_the_second_accounts_values(self) -> None:
        for host in ("edge1", "ops1"):
            with self.subTest(host=host):
                path = self.ansible / "owner_vars" / f"{host}.yml"
                self._write(
                    f"owner_vars/{host}.yml", path.read_text(encoding="utf-8") + self.SPOOL_INERT
                )
                self._assert_one(f"R10 owner_vars/{host}.yml: must hold exactly")
                self._reset()

    def test_r10_the_second_accounts_name_is_never_a_key_of_the_file(self) -> None:
        for value in ("''", "spooler", "[spooler]"):
            with self.subTest(value=value):
                self._inert_edget()
                self._edit(
                    "owner_vars/edget.yml",
                    "ci_jump_keys: []\n",
                    f"ci_jump_keys: []\nci_jump_spool_user: {value}\n",
                )
                self._assert_one("R10 owner_vars/edget.yml: must hold exactly")
                self._reset()

    def test_r10_the_second_accounts_values_have_their_shapes(self) -> None:
        for old, new, expected in (
            (
                "ci_jump_spool_manage_keys: false",
                "ci_jump_spool_manage_keys: 'false'",
                "ci_jump_spool_manage_keys must be a bool",
            ),
            (
                "ci_jump_spool_destinations: []",
                "ci_jump_spool_destinations: ['10.20.1.201', 5]",
                "ci_jump_spool_destinations must be a list of text entries",
            ),
            (
                "ci_jump_spool_port: 22",
                "ci_jump_spool_port: '22'",
                "ci_jump_spool_port must be a whole number",
            ),
            (
                "ci_jump_spool_port: 22",
                "ci_jump_spool_port: true",
                "ci_jump_spool_port must be a whole number",
            ),
            (
                "ci_jump_spool_keys: []",
                "ci_jump_spool_keys: [{key: a, mode: apply}]",
                "a ci_jump_spool_keys entry must hold exactly ['key']",
            ),
            (
                "ci_jump_spool_keys: []",
                "ci_jump_spool_keys: [{key: 5}]",
                "a ci_jump_spool_keys entry needs a text key",
            ),
            (
                "ci_jump_spool_keys: []",
                "ci_jump_spool_keys: x",
                "ci_jump_spool_keys must be a list",
            ),
        ):
            with self.subTest(new=new):
                self._inert_edget()
                self._edit(
                    "owner_vars/edget.yml",
                    "ci_jump_keys: []\n",
                    "ci_jump_keys: []\n" + self.SPOOL_INERT,
                )
                self._edit("owner_vars/edget.yml", old, new)
                self._assert_one(f"R10 owner_vars/edget.yml: {expected}")
                self._reset()

    def test_r10_a_second_account_host_that_is_not_a_jump_host_is_refused(self) -> None:
        self.assertEqual(check(self.root), [])
        with mock.patch("check_enrolment.SPOOL_JUMP_HOSTS", frozenset(("edget", "ops1"))):
            self._assert_one("R10 ops1 is in SPOOL_JUMP_HOSTS but is not in JUMP_HOSTS")

    def test_r10_owner_vars_ci_jump_own_address_is_a_number(self) -> None:
        self._inert_edget()
        self._edit("owner_vars/edget.yml", "ci_jump_own_address: ''", "ci_jump_own_address: 5")
        self._assert_one("R10 owner_vars/edget.yml: ci_jump_own_address must be text")

    # R10 per jump host: the rule is the same for every host that applies the role, and a host
    # cannot gain the role without its owner_vars keys, nor the keys without the role.
    def test_r10_the_jump_keys_are_allowed_for_every_jump_host_and_for_no_other(self) -> None:
        for host in JUMP_HOSTS:
            self.assertTrue(JUMP_VARS <= OWNER_VARS_KEYS[host], host)
        for host, keys in OWNER_VARS_KEYS.items():
            if host not in JUMP_HOSTS:
                self.assertFalse(JUMP_VARS & keys, host)

    def test_r10_a_host_that_lists_ci_jump_is_a_jump_host(self) -> None:
        self._edit("checks/host_roles/ops1.yml", "- host_inputs\n", "- host_inputs\n- ci_jump\n")
        self._assert_one(
            "R10 checks/host_roles/ops1.yml: ops1 lists ci_jump but is not in JUMP_HOSTS"
        )

    def test_r10_a_jump_host_that_does_not_list_ci_jump(self) -> None:
        self._edit("checks/host_roles/edge1.yml", "- ci_login\n- ci_jump\n", "- ci_login\n")
        self._assert_one(
            "R10 checks/host_roles/edge1.yml: edge1 is in JUMP_HOSTS but does not list"
        )

    def test_r10_a_second_jump_host_has_the_same_rule(self) -> None:
        # ops1 stands for a second jump host: its table row gains the jump keys, its file holds
        # them, and the same shape rules apply to its values.
        with (
            mock.patch.dict(
                OWNER_VARS_KEYS, {"ops1": OWNER_VARS_KEYS["ops1"] | JUMP_VARS}, clear=False
            ),
            mock.patch("check_enrolment.JUMP_HOSTS", frozenset((*JUMP_HOSTS, "ops1"))),
        ):
            self._edit(
                "checks/host_roles/ops1.yml", "- host_inputs\n", "- host_inputs\n- ci_jump\n"
            )
            ops1 = self.ansible / "owner_vars" / "ops1.yml"
            text = ops1.read_text(encoding="utf-8")
            ops1.write_text(
                text + "ci_jump_manage_keys: false\nci_jump_own_address: ''\n"
                "ci_jump_destinations: []\nci_jump_keys: []\n",
                encoding="utf-8",
            )
            self.assertEqual(check(self.root), [])
            ops1.write_text(text + "ci_jump_manage_keys: 'no'\n", encoding="utf-8")
            self._assert_one("R10 owner_vars/ops1.yml: must hold exactly")

    def test_r10_owner_vars_ci_jump_destinations_hold_a_mapping(self) -> None:
        self._inert_edget()
        self._edit(
            "owner_vars/edget.yml",
            "ci_jump_destinations: []",
            "ci_jump_destinations:\n  - host: db-t1",
        )
        self._assert_one("R10 owner_vars/edget.yml: ci_jump_destinations must be a list of text")
        self._inert_edget()
        self._edit(
            "owner_vars/edget.yml", "ci_jump_destinations: []", "ci_jump_destinations: db-t1"
        )
        self._assert_one("R10 owner_vars/edget.yml: ci_jump_destinations must be a list of text")

    def test_r10_owner_vars_ci_jump_keys_is_not_a_list(self) -> None:
        self._inert_edget()
        self._edit("owner_vars/edget.yml", "ci_jump_keys: []", "ci_jump_keys: nothing")
        self._assert_one("R10 owner_vars/edget.yml: ci_jump_keys must be a list")

    # R10: a ci_jump key entry is the key and, at most, the list of destinations that key alone
    # has. No other per-key field has a place in the file, and an own list is never empty.
    def test_r10_owner_vars_ci_jump_entry_carries_more_than_a_key(self) -> None:
        self._inert_edget()
        self._edit(
            "owner_vars/edget.yml",
            "ci_jump_keys: []",
            "ci_jump_keys:\n  - key: x\n    options: [no-pty]",
        )
        self._assert_one("R10 owner_vars/edget.yml: a ci_jump_keys entry must hold")
        self._inert_edget()
        self._edit(
            "owner_vars/edget.yml",
            "ci_jump_keys: []",
            "ci_jump_keys:\n  - destinations: [db-t1]",
        )
        self._assert_one("R10 owner_vars/edget.yml: a ci_jump_keys entry must hold")
        self._inert_edget()
        self._edit("owner_vars/edget.yml", "ci_jump_keys: []", "ci_jump_keys:\n  - key: 5")
        self._assert_one("R10 owner_vars/edget.yml: a ci_jump_keys entry needs a text key")

    def test_r10_owner_vars_ci_jump_entry_destinations_are_a_non_empty_list_of_text(self) -> None:
        for value in ("[]", "null", "db-t1", "[db-t1, 5]"):
            with self.subTest(value=value):
                self._inert_edget()
                self._edit(
                    "owner_vars/edget.yml",
                    "ci_jump_keys: []",
                    f"ci_jump_keys:\n  - key: x\n    destinations: {value}",
                )
                self._assert_one(
                    "R10 owner_vars/edget.yml: a ci_jump_keys entry's destinations must be"
                )

    # ops1's owner_vars file holds the step allow-list and the applications image the steps run
    # and nothing else. The positive control first: the real file passes, and it
    # is the two keys, so a check that refused every ops1 file would not pass for a strict one.
    def test_r10_ops1_owner_vars_holds_only_the_step_allowlist_the_images_and_the_ring_inputs(
        self,
    ) -> None:
        self.assertEqual(check(self.root), [])
        text = (self.ansible / "owner_vars" / "ops1.yml").read_text(encoding="utf-8")
        self.assertIn("pull_trigger_steps:", text)
        self.assertIn("control_plane_db_apps_image:", text)
        self.assertEqual(
            sorted(
                [
                    "ci_step_login_from",
                    "ci_step_login_key",
                    "control_plane_app_image",
                    "control_plane_db_apps_image",
                    "control_plane_db_identity_hostnames",
                    "broker_tunnel_client_demo1_address",
                    "broker_tunnel_client_demo1_host_key",
                    "tenants_paths_enabled",
                    "tenants_paths_micros1_host_key",
                    BACKUP_WORKER_TIMER_KEY,
                    TENANT_BACKUP_ENROL_KEY,
                    CONTROL_PLANE_BACKUP_TIMER_KEY,
                    ERASURE_LATE_TEXTFILE_KEY,
                    CONTROL_PLANE_IDENTITY_ACCOUNTS_KEY,
                    CONTROL_PLANE_PROVISIONING_KEY,
                    DEMO_LIFECYCLE_BROKER_URL_KEY,
                    FRONTDOOR_SWITCH_KEY,
                    HEALTH_COLLECTOR_HOSTS_KEY,
                    HOST_AGE_IDENTITY_KEY,
                    IDENTITY_SWITCH_KEY,
                    BREAK_GLASS_SWITCH_KEY,
                    "pull_trigger_steps",
                    *RING_CONTROLLER_TEXT_KEYS,
                    *PROVISIONING_CONTROLLER_TEXT_KEYS,
                ]
            ),
            # The sealed list comes and goes with the values the owner seals. The others are
            # optional public values that arrive with the release that needs them.
            sorted(
                set(self._ops1_keys())
                - {
                    HOST_AGE_IDENTITY_SEALED_KEY,
                    DEMO_LIFECYCLE_IMAGE_DIGEST_KEY,
                    BROKER_TUNNEL_CONTAINER_BIND_KEY,
                    *PROVISIONING_CONTROLLER_OPTIONAL_TEXT_KEYS,
                    *MAIL_COLLECTOR_KEYS,
                    # The resend switch: optional, set by the owner for one apply, bool only.
                    RESEND_INVITES_SWITCH_KEY,
                    # The spool paths' owner table and alias block: optional, set with the path.
                    "spool_paths_hosts",
                    "spool_paths_alias_block",
                }
            ),
        )

    # The demo lifecycle broker URL is public text on ops1 alone. A non-text value is refused by
    # name, and the key is required there, so a file that drops it is refused as an inexact key set.
    def test_r10_ops1_demo_lifecycle_broker_url_must_be_text(self) -> None:
        self._edit(
            "owner_vars/ops1.yml",
            "demo_lifecycle_broker_url: 'http",
            "demo_lifecycle_broker_url: 7\n#",
        )
        self._assert_one(f"R10 owner_vars/ops1.yml: {DEMO_LIFECYCLE_BROKER_URL_KEY} must be text")

    # The trial image's digest is public text on ops1 alone, and optional: the real file passes
    # without it, a file that carries it passes, and a non-text value is refused by name.
    def test_r10_ops1_may_hold_the_demo_lifecycle_image_digest(self) -> None:
        self.assertEqual(check(self.root), [])
        self._edit(
            "owner_vars/ops1.yml",
            "demo_lifecycle_broker_url: 'http",
            f"demo_lifecycle_image_digest: 'sha256:{'a' * 64}'\ndemo_lifecycle_broker_url: 'http",
        )
        self.assertEqual(check(self.root), [])

    def test_r10_ops1_demo_lifecycle_image_digest_must_be_text(self) -> None:
        self._edit(
            "owner_vars/ops1.yml",
            "demo_lifecycle_broker_url: 'http",
            "demo_lifecycle_image_digest: 7\ndemo_lifecycle_broker_url: 'http",
        )
        self._assert_one("R10 owner_vars/ops1.yml: demo_lifecycle_image_digest must be text")

    # The identity step's account list is 'listed' on ops1, which the real file holds. The one
    # value passes; any other value, empty included, is refused by name; the key on another host
    # is refused as a key that host does not allow.
    def test_r10_ops1_identity_accounts_listed_passes(self) -> None:
        self.assertIn(
            f"{CONTROL_PLANE_IDENTITY_ACCOUNTS_KEY}: listed",
            (self.ansible / "owner_vars" / "ops1.yml").read_text(encoding="utf-8"),
        )
        self.assertEqual(check(self.root), [])

    def test_r10_ops1_identity_accounts_refuses_any_other_value(self) -> None:
        for bad in ("''", "true", "'Listed'", "'listed '", "['owner@example.test']"):
            with self.subTest(value=bad):
                self._reset()
                self._edit(
                    "owner_vars/ops1.yml",
                    f"{CONTROL_PLANE_IDENTITY_ACCOUNTS_KEY}: listed",
                    f"{CONTROL_PLANE_IDENTITY_ACCOUNTS_KEY}: {bad}",
                )
                self._assert_one(
                    f"R10 owner_vars/ops1.yml: {CONTROL_PLANE_IDENTITY_ACCOUNTS_KEY} "
                    "must be 'listed'"
                )

    def test_r10_identity_accounts_on_another_host_is_refused(self) -> None:
        self._edit(
            "owner_vars/edge1.yml",
            "ci_login_keys: []",
            f"ci_login_keys: []\n{CONTROL_PLANE_IDENTITY_ACCOUNTS_KEY}: listed",
        )
        self._assert_one("R10 owner_vars/edge1.yml: must hold exactly")

    def _set_bind_address(self, value: str) -> None:
        """Set the value on the line ops1 holds. Its value is read, not spelled: the trial
        network's own test refuses the gateway's address in this file."""
        key = "broker_tunnel_client_container_bind_address: "
        held = (self.ansible / "owner_vars/ops1.yml").read_text(encoding="utf-8").splitlines()
        lines = [each for each in held if each.startswith(key)]
        if lines:
            [line] = lines
            self._edit("owner_vars/ops1.yml", line, key + value)
            return
        url = "demo_lifecycle_broker_url: 'http"
        self._edit("owner_vars/ops1.yml", url, f"{key}{value}\n{url}")

    def test_r10_ops1_tunnel_bind_address_is_judged_after_its_line_was_deleted(self) -> None:
        """The way back from the trial network deletes the line; the two tests below still hold."""
        path = self.ansible / "owner_vars/ops1.yml"
        key = "broker_tunnel_client_container_bind_address: "
        kept = [
            each
            for each in path.read_text(encoding="utf-8").splitlines(keepends=True)
            if not each.startswith(key)
        ]
        path.write_text("".join(kept), encoding="utf-8")
        self._set_bind_address("7")
        self._assert_one(
            "R10 owner_vars/ops1.yml: broker_tunnel_client_container_bind_address must be text"
        )

    def test_r10_ops1_may_hold_the_tunnel_container_bind_address(self) -> None:
        self.assertEqual(check(self.root), [])
        self._set_bind_address("'172.17.0.1'")
        self.assertEqual(check(self.root), [])

    def test_r10_ops1_tunnel_container_bind_address_must_be_text(self) -> None:
        self._set_bind_address("7")
        self._assert_one(
            "R10 owner_vars/ops1.yml: broker_tunnel_client_container_bind_address must be text"
        )

    # The identity hostnames are a mapping of exactly the four names, each text. A fifth name, a
    # missing name or a non-text value is refused by name, so the identity step never gets a
    # configuration the role's pattern check would have to catch.
    def test_r10_ops1_may_omit_the_identity_switch_and_it_must_be_a_bool(self) -> None:
        self._edit("owner_vars/ops1.yml", "control_plane_identity_enabled: true\n", "")
        self.assertEqual(check(self.root), [])
        self._reset()
        self._edit(
            "owner_vars/ops1.yml",
            "control_plane_identity_enabled: true\n",
            "control_plane_identity_enabled: 'yes'\n",
        )
        self._assert_one("R10 owner_vars/ops1.yml: control_plane_identity_enabled must be a bool")

    def test_r10_ops1_resend_switch_is_optional_a_bool_and_ops1s_alone(self) -> None:
        self._edit("owner_vars/ops1.yml", "control_plane_identity_enabled: true\n", "")
        self.assertEqual(check(self.root), [])
        self._reset()
        self._edit(
            "owner_vars/ops1.yml",
            "control_plane_identity_enabled: true\n",
            f"control_plane_identity_enabled: true\n{RESEND_INVITES_SWITCH_KEY}: true\n",
        )
        self.assertEqual(check(self.root), [])
        self._reset()
        self._edit(
            "owner_vars/ops1.yml",
            "control_plane_identity_enabled: true\n",
            f"control_plane_identity_enabled: true\n{RESEND_INVITES_SWITCH_KEY}: 'yes'\n",
        )
        self._assert_one(f"R10 owner_vars/ops1.yml: {RESEND_INVITES_SWITCH_KEY} must be a bool")
        self._reset()
        path = self.ansible / "owner_vars" / "edge1.yml"
        path.write_text(
            path.read_text(encoding="utf-8") + f"{RESEND_INVITES_SWITCH_KEY}: true\n",
            encoding="utf-8",
        )
        self._assert_one("R10 owner_vars/edge1.yml: must hold")

    def test_r10_the_identity_switch_is_ops1s_alone(self) -> None:
        for host in ("edge1", "edget"):
            with self.subTest(host=host):
                self._reset()
                path = self.ansible / "owner_vars" / f"{host}.yml"
                text = path.read_text(encoding="utf-8")
                path.write_text(text + f"{IDENTITY_SWITCH_KEY}: true\n", encoding="utf-8")
                self._assert_one(f"R10 owner_vars/{host}.yml: must hold")

    def test_r10_ops1_identity_hostnames_must_be_four_text_names(self) -> None:
        self._edit(
            "owner_vars/ops1.yml",
            "  frontdoor: 'start.publicpress.co.uk'\n",
            "  frontdoor: 7\n",
        )
        self._assert_one(
            "R10 owner_vars/ops1.yml: control_plane_db_identity_hostnames values must be text"
        )

    def test_r10_ops1_identity_hostnames_must_name_exactly_four_hosts(self) -> None:
        self._edit(
            "owner_vars/ops1.yml",
            "  identity: 'id.publicpress.co.uk'\n",
            "  identity: 'id.publicpress.co.uk'\n  extra: 'x.publicpress.co.uk'\n",
        )
        self._assert_one("R10 owner_vars/ops1.yml: control_plane_db_identity_hostnames must hold")

    # The step account's two values are public text and a list of text, read by type only (the
    # role holds the shapes). Each wrong type is refused by name, each missing key is refused as a
    # key set that is not exact, and neither is allowed on another host's file.
    def test_r10_ops1_step_login_key_must_be_text(self) -> None:
        self._edit(
            "owner_vars/ops1.yml", "ci_step_login_key: 'ssh-ed25519", "ci_step_login_key: 7\n#"
        )
        self._assert_one("R10 owner_vars/ops1.yml: ci_step_login_key must be text")

    def test_r10_ops1_step_login_from_must_be_a_list_of_text(self) -> None:
        self._edit(
            "owner_vars/ops1.yml",
            "ci_step_login_from:\n  - '10.20.1.10'\n",
            "ci_step_login_from: 10.20.1.10\n",
        )
        self._assert_one(
            "R10 owner_vars/ops1.yml: ci_step_login_from must be a list of text entries"
        )
        self._reset()
        self._edit(
            "owner_vars/ops1.yml",
            "ci_step_login_from:\n  - '10.20.1.10'\n",
            "ci_step_login_from:\n  - 10\n",
        )
        self._assert_one(
            "R10 owner_vars/ops1.yml: ci_step_login_from must be a list of text entries"
        )

    def test_r10_ops1_step_login_missing_is_refused(self) -> None:
        self._edit(
            "owner_vars/ops1.yml",
            "ci_step_login_from:\n  - '10.20.1.10'\n",
            "",
        )
        self._assert_one("R10 owner_vars/ops1.yml: must hold exactly")

    def test_r10_the_step_login_values_are_ops1s_alone(self) -> None:
        self._edit(
            "owner_vars/edge1.yml",
            "ci_login_keys: []\n",
            "ci_login_keys: []\nci_step_login_key: x\n",
        )
        self._assert_one("R10 owner_vars/edge1.yml: must hold exactly")

    # The ring controller role's five inputs are public text, empty until the owner sets them. The
    # check reads only the type; the role holds the shapes. Each key, set to a non-text value, is
    # refused by name; each key missing is refused as a key set that is not exact; and none is
    # allowed on another host's file. The positive control above is the real file passing.
    def test_r10_ops1_ring_controller_inputs_must_be_text(self) -> None:
        for key in sorted(RING_CONTROLLER_TEXT_KEYS):
            with self.subTest(key=key):
                self._reset()
                self._edit("owner_vars/ops1.yml", f"{key}: ''", f"{key}: 7")
                self._assert_one(f"R10 owner_vars/ops1.yml: {key} must be text")

    def test_r10_ops1_ring_controller_inputs_missing_is_refused(self) -> None:
        for key in sorted(RING_CONTROLLER_TEXT_KEYS):
            with self.subTest(key=key):
                self._reset()
                self._edit("owner_vars/ops1.yml", f"{key}: ''\n", "")
                self._assert_one("R10 owner_vars/ops1.yml: must hold exactly")

    def test_r10_the_ring_controller_inputs_are_ops1s_alone(self) -> None:
        self._edit(
            "owner_vars/edge1.yml",
            "ci_login_keys: []\n",
            "ci_login_keys: []\nring_controller_host_bundle_sha256: ''\n",
        )
        self._assert_one("R10 owner_vars/edge1.yml: must hold exactly")

    # The image is the one value of the role's interface the owner may fix for ops1; it must be
    # text, and a file without it is refused as a missing key (the key set is exact).
    def test_r10_ops1_apps_image_is_not_text(self) -> None:
        self._edit(
            "owner_vars/ops1.yml",
            "control_plane_db_apps_image: ",
            "control_plane_db_apps_image: 7\n#",
        )
        self._assert_one("R10 owner_vars/ops1.yml: control_plane_db_apps_image must be text")

    def test_r10_ops1_apps_image_missing(self) -> None:
        self._write("owner_vars/ops1.yml", "---\npull_trigger_steps: []\n")
        self._assert_one("R10 owner_vars/ops1.yml: must hold exactly")

    def test_r10_the_apps_image_is_ops1s_alone(self) -> None:
        self._edit(
            "owner_vars/edge1.yml",
            "ci_login_keys: []\n",
            "ci_login_keys: []\ncontrol_plane_db_apps_image: x\n",
        )
        self._assert_one("R10 owner_vars/edge1.yml: must hold exactly")

    # The control plane's image pin is optional: without it the host stays on its last pinned image,
    # so allowing the key changes nothing until the owner sets it. The real file must pass with and
    # without the key, so a check that refused the key would not pass for a strict one.
    def test_r10_ops1_control_plane_pin_is_optional_and_ops1s_alone(self) -> None:
        self.assertEqual(check(self.root), [])
        self.assertEqual(
            {
                "ops1": frozenset(
                    (
                        "control_plane_app_image",
                        BACKUP_WORKER_TIMER_KEY,
                        TENANT_BACKUP_ENROL_KEY,
                        CONTROL_PLANE_BACKUP_TIMER_KEY,
                        ERASURE_LATE_TEXTFILE_KEY,
                        CONTROL_PLANE_IDENTITY_ACCOUNTS_KEY,
                        CONTROL_PLANE_PROVISIONING_KEY,
                        FRONTDOOR_SWITCH_KEY,
                        HEALTH_COLLECTOR_HOSTS_KEY,
                        "demo_lifecycle_image_digest",
                        "broker_tunnel_client_container_bind_address",
                        IDENTITY_SWITCH_KEY,
                        BREAK_GLASS_SWITCH_KEY,
                        RESEND_INVITES_SWITCH_KEY,
                    )
                )
                | HOST_AGE_IDENTITY_KEYS
                | PROVISIONING_CONTROLLER_OPTIONAL_TEXT_KEYS
                | RING_CONTROLLER_OPTIONAL_TEXT_KEYS
                | SPOOL_OPS1_KEYS
                | MAIL_COLLECTOR_KEYS,
                **{host: HOST_AGE_IDENTITY_KEYS for host in ("app1", "db1", "edge1")},
                "micros1": HOST_AGE_IDENTITY_KEYS
                | frozenset(
                    (
                        STORAGE_GATEWAY_REPLACE_KEY,
                        "safety_service_local_answer_enabled",
                        "safety_service_arachnid_base_url",
                    )
                ),
                "edget": SPOOL_JUMP_VARS | frozenset(("edge_stack_first_image",)),
                "appt1": SPOOL_APPT1_KEYS,
                "demo1": frozenset(
                    ("demo1_gate_image_digest", "demo1_egress_spool_drain_token_sha256")
                ),
            },
            dict(OPTIONAL_OWNER_KEYS),
        )
        # ops1 sets the pin (the portal image the control plane deploys); the check still allows a
        # file that leaves it out, and refuses it on any other host.
        self.assertIn("control_plane_app_image", self._ops1_keys())
        path = self.ansible / "owner_vars" / "ops1.yml"
        text = path.read_text(encoding="utf-8")
        kept = "".join(
            line
            for line in text.splitlines(keepends=True)
            if not line.startswith("control_plane_app_image:")
        )
        self.assertNotEqual(text, kept, "the sabotage removed nothing")
        path.write_text(kept, encoding="utf-8")
        self.assertEqual(check(self.root), [])
        self.assertNotIn("control_plane_app_image", self._ops1_keys())
        self._edit(
            "owner_vars/ops1.yml",
            "ring_controller_host_bundle_url: ''\n",
            "ring_controller_host_bundle_url: ''\n" + PIN_LINE,
        )
        self.assertEqual(check(self.root), [])

    # The edge image the first pin of edge-t is made from is optional and edget's alone: without it
    # a host with no pin is refused by the role as before, and with it the role pins that image
    # once. The real file must pass with and without the key; its shape is the role's, here only
    # its type.
    def test_r10_edget_first_image_is_optional_and_edgets_alone(self) -> None:
        self.assertEqual(check(self.root), [])
        path = self.ansible / "owner_vars" / "edget.yml"
        text = path.read_text(encoding="utf-8")
        kept = "".join(
            line
            for line in text.splitlines(keepends=True)
            if not line.startswith("edge_stack_first_image:")
        )
        self.assertNotEqual(text, kept, "the sabotage removed nothing")
        path.write_text(kept, encoding="utf-8")
        self.assertEqual(check(self.root), [])
        path.write_text(text, encoding="utf-8")
        self.assertEqual(check(self.root), [])
        self._edit(
            "owner_vars/edget.yml",
            "edge_stack_first_image: '",
            "edge_stack_first_image: 7  # '",
        )
        self._assert_one("R10 owner_vars/edget.yml: edge_stack_first_image must be text")

    def test_r10_edget_must_hold_the_edge_stack_switch(self) -> None:
        self._edit("owner_vars/edget.yml", "edge_stack_enabled: true\n", "")
        self._assert_one("R10 owner_vars/edget.yml: must hold exactly")

    def test_r10_edget_switch_is_a_bool(self) -> None:
        self._edit("owner_vars/edget.yml", "edge_stack_enabled: true", "edge_stack_enabled: 'no'")
        self._assert_one("R10 owner_vars/edget.yml: edge_stack_enabled must be a bool")

    EDGE_ENTRY_KEY_TEXT = (
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH4BMWTrLt4jaXNkHrNI6ELNNRRBbUzK5TpuWOSinHMU"
    )

    def test_r10_edget_must_hold_the_edge_entry_switch_and_key(self) -> None:
        for line in (
            "edge_entry_enabled: true\n",
            f"edge_entry_key: '{self.EDGE_ENTRY_KEY_TEXT}'\n",
        ):
            with self.subTest(line=line[:20]):
                self._edit("owner_vars/edget.yml", line, "")
                self._assert_one("R10 owner_vars/edget.yml: must hold exactly")
                self._reset()

    def test_r10_edget_edge_entry_switch_is_a_bool(self) -> None:
        self._edit("owner_vars/edget.yml", "edge_entry_enabled: true", "edge_entry_enabled: 'no'")
        self._assert_one("R10 owner_vars/edget.yml: edge_entry_enabled must be a bool")

    def test_r10_edget_edge_entry_key_is_text(self) -> None:
        self._edit(
            "owner_vars/edget.yml",
            f"edge_entry_key: '{self.EDGE_ENTRY_KEY_TEXT}'",
            "edge_entry_key: 7",
        )
        self._assert_one("R10 owner_vars/edget.yml: edge_entry_key must be text")

    def test_r10_edge1_may_not_set_the_edge_entry_keys(self) -> None:
        path = self.ansible / "owner_vars" / "edge1.yml"
        path.write_text(
            path.read_text(encoding="utf-8") + "edge_entry_enabled: false\n", encoding="utf-8"
        )
        self._assert_one("R10 owner_vars/edge1.yml: must hold exactly")

    def test_r10_edge1_may_not_set_the_edge_stack_switch(self) -> None:
        path = self.ansible / "owner_vars" / "edge1.yml"
        path.write_text(
            path.read_text(encoding="utf-8") + "edge_stack_enabled: false\n", encoding="utf-8"
        )
        self._assert_one("R10 owner_vars/edge1.yml: must hold exactly")

    MX1_SITES = "mail_reconcilers_sites_key_enabled"
    MX1_COLLECTOR = "mail_reconcilers_collector_enabled"
    MX1_RETURN_PATH = "mail_reconcilers_return_path_enabled"
    MX1_DSN = "mail_reconcilers_dsn_submission_enabled"

    def _write_mx1(self, text: str) -> None:
        self._write("owner_vars/mx1.yml", text)

    def test_r10_mx1_must_hold_all_three_switches(self) -> None:
        self._write_mx1(f"{self.MX1_SITES}: true\n")
        self._assert_one("R10 owner_vars/mx1.yml: must hold exactly")
        self._write_mx1(f"{self.MX1_SITES}: true\n{self.MX1_COLLECTOR}: false\n")
        self._assert_one("R10 owner_vars/mx1.yml: must hold exactly")

    def test_r10_mx1_return_path_switch_is_a_bool(self) -> None:
        self._write_mx1(
            f"{self.MX1_SITES}: true\n{self.MX1_COLLECTOR}: false\n{self.MX1_RETURN_PATH}: 'true'\n"
            f"{self.MX1_DSN}: true\n"
        )
        self._assert_one(f"R10 owner_vars/mx1.yml: {self.MX1_RETURN_PATH} must be a bool")

    def test_r10_mx1_may_not_hold_another_key(self) -> None:
        self._write_mx1(
            f"{self.MX1_SITES}: true\n{self.MX1_COLLECTOR}: false\n{self.MX1_RETURN_PATH}: true\n"
            f"{self.MX1_DSN}: true\nedge_entry_enabled: false\n"
        )
        self._assert_one("R10 owner_vars/mx1.yml: must hold exactly")

    def test_r10_mx1_switches_are_bools(self) -> None:
        for value in ("'true'", "1"):
            with self.subTest(value=value):
                self._write_mx1(
                    f"{self.MX1_SITES}: {value}\n{self.MX1_COLLECTOR}: false\n"
                    f"{self.MX1_RETURN_PATH}: true\n{self.MX1_DSN}: true\n"
                )
                self._assert_one(f"R10 owner_vars/mx1.yml: {self.MX1_SITES} must be a bool")
                self._reset()

    def test_r10_ops1_may_not_set_the_mx1_switches(self) -> None:
        path = self.ansible / "owner_vars" / "ops1.yml"
        path.write_text(
            path.read_text(encoding="utf-8") + f"{self.MX1_SITES}: true\n", encoding="utf-8"
        )
        self._assert_one("R10 owner_vars/ops1.yml: must hold exactly")

    def test_r10_edget_must_hold_the_acme_mailbox(self) -> None:
        self._edit("owner_vars/edget.yml", "edge_stack_acme_email: 'acme@branchleft.co.uk'\n", "")
        self._assert_one("R10 owner_vars/edget.yml: must hold exactly")

    def test_r10_edget_acme_mailbox_is_text(self) -> None:
        self._edit(
            "owner_vars/edget.yml",
            "edge_stack_acme_email: 'acme@branchleft.co.uk'",
            "edge_stack_acme_email: 1",
        )
        self._assert_one("R10 owner_vars/edget.yml: edge_stack_acme_email must be text")

    def test_r10_edge1_must_hold_the_acme_mailbox(self) -> None:
        self._edit("owner_vars/edge1.yml", "edge_stack_acme_email: 'acme@branchleft.co.uk'\n", "")
        self._assert_one("R10 owner_vars/edge1.yml: must hold exactly")

    def test_r10_edge1_may_not_set_the_first_image(self) -> None:
        path = self.ansible / "owner_vars" / "edge1.yml"
        path.write_text(
            path.read_text(encoding="utf-8") + "edge_stack_first_image: x\n", encoding="utf-8"
        )
        self._assert_one("R10 owner_vars/edge1.yml: must hold exactly")

    # The provisioning switch is an optional bool on ops1: the control_plane role turns the
    # API's scale on from it, and an absent key keeps the API off. The positive controls come
    # first: the real file passes without the key, and passes with it as true and as false, so a
    # check that refused the key would not pass for a strict one.
    def test_r10_ops1_provisioning_switch_is_an_optional_bool_on_ops1_alone(self) -> None:
        self.assertEqual(check(self.root), [])
        self.assertIn(CONTROL_PLANE_PROVISIONING_KEY, self._ops1_keys())
        for value in ("true", "false"):
            with self.subTest(value=value):
                self._reset()
                self._edit(
                    "owner_vars/ops1.yml",
                    f"{CONTROL_PLANE_PROVISIONING_KEY}: true\n",
                    f"{CONTROL_PLANE_PROVISIONING_KEY}: {value}\n",
                )
                self.assertEqual(check(self.root), [])
        with self.subTest(absent=True):
            self._reset()
            self._edit(
                "owner_vars/ops1.yml",
                f"{CONTROL_PLANE_PROVISIONING_KEY}: true\n",
                "",
            )
            self.assertEqual(check(self.root), [])
        for host in ("edge1", "edget"):
            with self.subTest(host=host):
                self._reset()
                path = self.ansible / "owner_vars" / f"{host}.yml"
                path.write_text(
                    path.read_text(encoding="utf-8") + f"{CONTROL_PLANE_PROVISIONING_KEY}: true\n",
                    encoding="utf-8",
                )
                self._assert_one(f"R10 owner_vars/{host}.yml: must hold")

    def test_r10_ops1_provisioning_switch_must_be_a_bool(self) -> None:
        for value in ("'true'", "1", "'no'", "[true]"):
            with self.subTest(value=value):
                self._reset()
                self._edit(
                    "owner_vars/ops1.yml",
                    "ring_controller_host_bundle_url: ''\n",
                    "ring_controller_host_bundle_url: ''\n"
                    f"{CONTROL_PLANE_PROVISIONING_KEY}: {value}\n",
                )
                self._assert_one(
                    f"R10 owner_vars/ops1.yml: {CONTROL_PLANE_PROVISIONING_KEY} must be a bool"
                )

    # The backup worker's timer switch is an optional bool on ops1 alone. The real file passes
    # without the key and with it as true, and a non-bool is refused by name.
    def test_r10_ops1_backup_worker_timer_is_an_optional_bool(self) -> None:
        self.assertEqual(check(self.root), [])
        self.assertIn(BACKUP_WORKER_TIMER_KEY, self._ops1_keys())
        for value in ("'true'", "1", "[true]"):
            with self.subTest(value=value):
                self._reset()
                self._edit(
                    "owner_vars/ops1.yml",
                    f"{BACKUP_WORKER_TIMER_KEY}: true\n",
                    f"{BACKUP_WORKER_TIMER_KEY}: {value}\n",
                )
                self._assert_one(
                    f"R10 owner_vars/ops1.yml: {BACKUP_WORKER_TIMER_KEY} must be a bool"
                )
        with self.subTest(absent=True):
            self._reset()
            self._edit("owner_vars/ops1.yml", f"{BACKUP_WORKER_TIMER_KEY}: true\n", "")
            self.assertEqual(check(self.root), [])

    # The erasure waiting-count reader's switch is an optional bool on ops1 alone. The real file
    # passes with it as true, and a non-bool is refused by name.
    def test_r10_ops1_erasure_late_textfile_is_an_optional_bool(self) -> None:
        self.assertEqual(check(self.root), [])
        self.assertIn(ERASURE_LATE_TEXTFILE_KEY, self._ops1_keys())
        for value in ("'true'", "1", "[true]"):
            with self.subTest(value=value):
                self._reset()
                self._edit(
                    "owner_vars/ops1.yml",
                    f"{ERASURE_LATE_TEXTFILE_KEY}: true\n",
                    f"{ERASURE_LATE_TEXTFILE_KEY}: {value}\n",
                )
                self._assert_one(
                    f"R10 owner_vars/ops1.yml: {ERASURE_LATE_TEXTFILE_KEY} must be a bool"
                )
        with self.subTest(absent=True):
            self._reset()
            self._edit("owner_vars/ops1.yml", f"{ERASURE_LATE_TEXTFILE_KEY}: true\n", "")
            self.assertEqual(check(self.root), [])

    def _set_frontdoor_switch(self, line: str | None) -> None:
        """Make the copy's ops1 switch exactly `line` (None: the key absent), whatever main holds,
        so these tests do not move when the owner's real value does."""
        self._reset()
        path = self.ansible / "owner_vars" / "ops1.yml"
        kept = [
            text
            for text in path.read_text(encoding="utf-8").splitlines(keepends=True)
            if not text.startswith(f"{FRONTDOOR_SWITCH_KEY}:")
        ]
        if kept and not kept[-1].endswith("\n"):
            kept[-1] += "\n"
        if line is not None:
            kept.append(f"{FRONTDOOR_SWITCH_KEY}: {line}\n")
        path.write_text("".join(kept), encoding="utf-8")

    # The front door's switch is an optional bool on ops1 alone: the control_plane role starts the
    # front door from it, and an absent key keeps it held. Each case writes its own value first, so
    # the test reads the check, not the owner's file; the positive control runs before each refusal.
    def test_r10_ops1_frontdoor_switch_is_an_optional_bool_on_ops1_alone(self) -> None:
        for value in ("true", "false"):
            with self.subTest(value=value):
                self._set_frontdoor_switch(value)
                self.assertEqual(check(self.root), [])
        with self.subTest(absent=True):
            self._set_frontdoor_switch(None)
            self.assertEqual(check(self.root), [])
        for host in ("edge1", "edget"):
            with self.subTest(host=host):
                self._reset()
                path = self.ansible / "owner_vars" / f"{host}.yml"
                path.write_text(
                    path.read_text(encoding="utf-8") + f"{FRONTDOOR_SWITCH_KEY}: true\n",
                    encoding="utf-8",
                )
                self._assert_one(f"R10 owner_vars/{host}.yml: must hold")

    def test_r10_ops1_frontdoor_switch_must_be_a_bool(self) -> None:
        for value in ("'true'", "1", "'no'", "[true]"):
            with self.subTest(value=value):
                self._set_frontdoor_switch(value)
                self._assert_one(f"R10 owner_vars/ops1.yml: {FRONTDOOR_SWITCH_KEY} must be a bool")

    def test_r10_ops1_other_unknown_keys_are_still_refused(self) -> None:
        for key in ("control_plane_provisioning_scale", "control_plane_provisioning_enable"):
            with self.subTest(key=key):
                self._reset()
                self._edit(
                    "owner_vars/ops1.yml",
                    "ring_controller_host_bundle_url: ''\n",
                    f"ring_controller_host_bundle_url: ''\n{key}: true\n",
                )
                self._assert_one("R10 owner_vars/ops1.yml: must hold exactly")

    # The ring controller's ledger endpoint is ops1's optional owner value: absent is the
    # role's inert default (no ledger is published), and it is text and ops1's alone.
    def test_r10_ops1_ring_controller_ledger_endpoint_is_optional_text(self) -> None:
        key = "ring_controller_host_ledger_endpoint"
        self.assertEqual(check(self.root), [])
        self.assertIn(key, OWNER_VARS_KEYS["ops1"])
        self.assertIn(key, OPTIONAL_OWNER_KEYS["ops1"])
        for value in ("''", "'https://nbg1.your-objectstorage.com'"):
            with self.subTest(value=value):
                self._reset()
                self._edit(
                    "owner_vars/ops1.yml",
                    "ring_controller_host_bundle_url: ''\n",
                    f"ring_controller_host_bundle_url: ''\n{key}: {value}\n",
                )
                self.assertEqual(check(self.root), [])
        for value in ("7", "true", "[a]"):
            with self.subTest(wrong=value):
                self._reset()
                self._edit(
                    "owner_vars/ops1.yml",
                    "ring_controller_host_bundle_url: ''\n",
                    f"ring_controller_host_bundle_url: ''\n{key}: {value}\n",
                )
                self._assert_one(f"R10 owner_vars/ops1.yml: {key} must be text")

    def test_r10_the_ring_controller_ledger_endpoint_is_ops1s_alone(self) -> None:
        key = "ring_controller_host_ledger_endpoint"
        for host in ("edge1", "edget", "demo1"):
            with self.subTest(host=host):
                self.assertNotIn(key, OWNER_VARS_KEYS[host])

    # The storage gateway's admin origin and CA certificate are ops1's optional owner values:
    # absent keeps the gateway off, and each is text and ops1's alone. The certificate is several
    # lines, so it is tried as the block the owner would write.
    def test_r10_ops1_storage_gateway_inputs_are_optional_text(self) -> None:
        url, certificate = sorted(PROVISIONING_CONTROLLER_OPTIONAL_TEXT_KEYS, reverse=True)
        self.assertEqual(url, "provisioning_controller_host_storage_gateway_url")
        self.assertEqual(check(self.root), [])
        anchor = "ring_controller_host_bundle_url: ''\n"
        given = (
            f"{url}: 'https://192.0.2.1:8444'\n"
            f"{certificate}: |\n"
            "  -----BEGIN CERTIFICATE-----\n  MIIB\n  -----END CERTIFICATE-----\n"
        )
        for lines in (given, f"{url}: ''\n{certificate}: ''\n"):
            with self.subTest(lines=lines):
                self._reset()
                self._edit("owner_vars/ops1.yml", anchor, anchor + lines)
                self.assertEqual(check(self.root), [])
        for key in (url, certificate):
            for value in ("7", "true", "[a]"):
                with self.subTest(key=key, wrong=value):
                    self._reset()
                    self._edit("owner_vars/ops1.yml", anchor, f"{anchor}{key}: {value}\n")
                    self._assert_one(f"R10 owner_vars/ops1.yml: {key} must be text")

    def test_r10_the_storage_gateway_inputs_are_ops1s_alone(self) -> None:
        for key in PROVISIONING_CONTROLLER_OPTIONAL_TEXT_KEYS:
            for host, allowed in OWNER_VARS_KEYS.items():
                with self.subTest(key=key, host=host):
                    self.assertEqual(key in allowed, host == "ops1")

    # The mail collector role's eight inputs are ops1's owner values: the owner sets the
    # image, the sending host, the demo domain and the drained hosts there. Each is optional, as
    # an absent key leaves the role's own inert default. The positive control: a file that sets
    # all eight passes. Without the keys in the allowed set it is refused as an inexact key set,
    # which is the red the runbook's P2 reads for.
    MAIL_COLLECTOR_LINES = (
        "mail_collector_image: 'ghcr.io/branchleft/mail-collector@sha256:" + "a" * 64 + "'\n"
        "mail_collector_smtp_host: 'smtp.example.test'\n"
        "mail_collector_demo_mail_domain: 'demo.example.test'\n"
        "mail_collector_hosts:\n"
        "  - slug: demo1\n    kind: demo\n    app_host_ip: 10.0.0.5\n"
        "mail_collector_smtp_port: 587\n"
        "mail_collector_smtp_secure: false\n"
        "mail_collector_shim_scheme: http\n"
        "mail_collector_shim_port: 8080\n"
    )

    def _set_ops1_mail_collector(self, lines: str) -> None:
        path = self.ansible / "owner_vars" / "ops1.yml"
        path.write_text(path.read_text(encoding="utf-8") + lines, encoding="utf-8")

    def test_r10_ops1_may_set_every_mail_collector_input(self) -> None:
        self.assertEqual(check(self.root), [])
        self.assertEqual(
            {
                "mail_collector_image",
                "mail_collector_smtp_host",
                "mail_collector_demo_mail_domain",
                "mail_collector_hosts",
                "mail_collector_smtp_port",
                "mail_collector_smtp_secure",
                "mail_collector_shim_scheme",
                "mail_collector_shim_port",
            },
            set(MAIL_COLLECTOR_KEYS),
        )
        self.assertTrue(MAIL_COLLECTOR_KEYS <= OWNER_VARS_KEYS["ops1"])
        self.assertTrue(MAIL_COLLECTOR_KEYS <= OPTIONAL_OWNER_KEYS["ops1"])
        self._set_ops1_mail_collector(self.MAIL_COLLECTOR_LINES)
        self.assertEqual(check(self.root), [])

    def test_r10_ops1_each_mail_collector_input_alone_is_allowed(self) -> None:
        for line in self.MAIL_COLLECTOR_LINES.replace("\n  - slug", " - slug").split("\n"):
            key = line.split(":", 1)[0]
            if key not in MAIL_COLLECTOR_KEYS:
                continue
            with self.subTest(key=key):
                self._reset()
                if key == "mail_collector_hosts":
                    self._set_ops1_mail_collector("mail_collector_hosts: []\n")
                else:
                    self._set_ops1_mail_collector(line + "\n")
                self.assertEqual(check(self.root), [])

    def test_r10_ops1_mail_collector_inputs_must_have_the_right_type(self) -> None:
        wrong = {
            "mail_collector_image": ("7", "must be text"),
            "mail_collector_smtp_host": ("[a]", "must be text"),
            "mail_collector_demo_mail_domain": ("true", "must be text"),
            "mail_collector_shim_scheme": ("7", "must be text"),
            "mail_collector_hosts": ("demo1", "must be a list"),
            "mail_collector_smtp_port": ("'587'", "must be a whole number"),
            "mail_collector_shim_port": ("true", "must be a whole number"),
            "mail_collector_smtp_secure": ("'no'", "must be a bool"),
        }
        for key, (value, problem) in wrong.items():
            name = key
            with self.subTest(key=name):
                self._reset()
                self._set_ops1_mail_collector(f"{name}: {value}\n")
                self._assert_one(f"R10 owner_vars/ops1.yml: {name} {problem}")

    def test_r10_the_mail_collector_inputs_are_ops1s_alone(self) -> None:
        for host in ("edge1", "edget"):
            with self.subTest(host=host):
                self._reset()
                path = self.ansible / "owner_vars" / f"{host}.yml"
                path.write_text(
                    path.read_text(encoding="utf-8") + "mail_collector_smtp_host: x\n",
                    encoding="utf-8",
                )
                self._assert_one(f"R10 owner_vars/{host}.yml: must hold")

    # The health collector's one input is ops1's owner value: the estate's tenant hosts and their
    # private addresses. It is optional (an empty list is the role's inert default), a list, and
    # ops1's alone. The real file sets it, so each case first replaces that block.
    HEALTH_HOSTS_BLOCK = (
        "health_collector_host_hosts:\n  - name: app-t1\n    address: '10.20.1.201'\n"
    )

    def _set_health_hosts(self, replacement: str) -> None:
        self._edit("owner_vars/ops1.yml", self.HEALTH_HOSTS_BLOCK, replacement)

    def test_r10_ops1_may_set_the_health_collector_hosts(self) -> None:
        self.assertEqual(check(self.root), [])
        self.assertIn(HEALTH_COLLECTOR_HOSTS_KEY, OWNER_VARS_KEYS["ops1"])
        self.assertIn(HEALTH_COLLECTOR_HOSTS_KEY, OPTIONAL_OWNER_KEYS["ops1"])
        for replacement in ("health_collector_host_hosts: []\n", ""):
            with self.subTest(replacement=replacement):
                self._reset()
                self._set_health_hosts(replacement)
                self.assertEqual(check(self.root), [])

    def test_r10_the_health_collector_hosts_must_be_a_list(self) -> None:
        self._set_health_hosts("health_collector_host_hosts: app-t1\n")
        self._assert_one("R10 owner_vars/ops1.yml: health_collector_host_hosts must be a list")

    def test_r10_the_tenants_paths_switch_must_be_a_list_of_text(self) -> None:
        self.assertEqual(check(self.root), [])
        for value in ("tenants-gateway", "[7]", "true"):
            with self.subTest(value=value):
                self._reset()
                self._edit(
                    "owner_vars/ops1.yml",
                    "tenants_paths_enabled: []\n",
                    f"tenants_paths_enabled: {value}\n",
                )
                self._assert_one(
                    "R10 owner_vars/ops1.yml: tenants_paths_enabled must be a list of text entries"
                )

    def test_r10_the_health_collector_hosts_are_ops1s_alone(self) -> None:
        for host in ("edge1", "edget"):
            with self.subTest(host=host):
                self._reset()
                path = self.ansible / "owner_vars" / f"{host}.yml"
                path.write_text(
                    path.read_text(encoding="utf-8") + "health_collector_host_hosts: []\n",
                    encoding="utf-8",
                )
                self._assert_one(f"R10 owner_vars/{host}.yml: must hold")

    # The host_age_identity role's two keys. The real ops1 file already sets the switch, so its
    # cases add only the list; edge1's file sets neither.
    SEALED_ENTRY = (
        "host_age_identity_sealed:\n  - name: probe\n    src: sealed/HOST/probe.age\n"
        "    dest: /etc/branchleft/sealed/probe\n"
        "    owner: root\n    group: root\n    mode: '0600'\n"
    )

    def _append(self, host: str, text: str) -> None:
        path = self.ansible / "owner_vars" / f"{host}.yml"
        path.write_text(path.read_text(encoding="utf-8") + text, encoding="utf-8")

    def test_r10_a_sealed_value_may_be_listed_once_the_switch_is_on(self) -> None:
        switch = "host_age_identity_enabled: true\n"
        for host, text in (
            ("ops1", self.SEALED_ENTRY),
            ("edge1", switch + self.SEALED_ENTRY),
            ("edge1", switch),
            ("edge1", "host_age_identity_sealed: []\n"),
        ):
            with self.subTest(host=host, text=text[:32]):
                self._reset()
                self._append(host, text.replace("HOST", host))
                self.assertEqual(check(self.root), [])

    def test_r10_a_sealed_value_with_the_switch_off_is_refused(self) -> None:
        # edge1's own file turns the switch on (the switch commit), so the case first takes that
        # line out: a switch that is absent or false is what this test is about.
        for switch in ("", "host_age_identity_enabled: false\n"):
            with self.subTest(switch=switch):
                self._reset()
                path = self.ansible / "owner_vars" / "edge1.yml"
                path.write_text(
                    path.read_text(encoding="utf-8").replace(
                        "host_age_identity_enabled: true\n", ""
                    ),
                    encoding="utf-8",
                )
                self._append("edge1", switch + self.SEALED_ENTRY.replace("HOST", "edge1"))
                self._assert_one(
                    "R10 owner_vars/edge1.yml: host_age_identity_sealed needs "
                    "host_age_identity_enabled: true"
                )

    def test_r10_the_age_identity_keys_have_their_types(self) -> None:
        for text, problem in (
            ("host_age_identity_enabled: 'true'\n", "host_age_identity_enabled must be a bool"),
            ("host_age_identity_enabled: 1\n", "host_age_identity_enabled must be a bool"),
            ("host_age_identity_sealed: probe\n", "host_age_identity_sealed must be a list"),
        ):
            with self.subTest(text=text):
                self._reset()
                self._append("edge1", text)
                self._assert_one(f"R10 owner_vars/edge1.yml: {problem}")

    def test_r10_the_age_identity_keys_are_allowed_only_where_the_role_is_applied(self) -> None:
        for host, keys in OWNER_VARS_KEYS.items():
            wanted = HOST_AGE_IDENTITY_KEYS if host in HOST_AGE_IDENTITY_HOSTS else frozenset()
            self.assertEqual(HOST_AGE_IDENTITY_KEYS & keys, wanted, host)
        self._append("edget", "host_age_identity_sealed: []\n")
        self._assert_one("R10 owner_vars/edget.yml: must hold")

    # The storage gateway's replace switch is micros1's alone, and a bool. micros1's owner_vars file
    # comes in a later change than this rule, so the rule is read from the table and the checker.
    def test_r10_the_storage_replace_key_is_micros1s_alone(self) -> None:
        for host, keys in OWNER_VARS_KEYS.items():
            with self.subTest(host=host):
                self.assertEqual(STORAGE_GATEWAY_REPLACE_KEY in keys, host == "micros1")
                optional = OPTIONAL_OWNER_KEYS.get(host, frozenset())
                self.assertEqual(STORAGE_GATEWAY_REPLACE_KEY in optional, host == "micros1")

    def test_r10_the_storage_replace_key_is_refused_on_any_other_host(self) -> None:
        # Each host with an owner_vars file in the tree: a host without one cannot be appended to.
        for host in ("ops1", "edge1", "demo1", "appt1", "edget"):
            with self.subTest(host=host):
                self._reset()
                self._append(host, f"{STORAGE_GATEWAY_REPLACE_KEY}: true\n")
                self._assert_one(f"R10 owner_vars/{host}.yml: must hold exactly")

    def test_r10_the_storage_replace_key_must_be_a_bool(self) -> None:
        problem = [f"{STORAGE_GATEWAY_REPLACE_KEY} must be a bool"]
        for value in ("true", 1, None):
            with self.subTest(value=value):
                doc: dict[str, object] = {STORAGE_GATEWAY_REPLACE_KEY: value}
                self.assertIn(problem[0], _owner_key_problems(doc))
        self.assertNotIn(problem[0], _owner_key_problems({STORAGE_GATEWAY_REPLACE_KEY: True}))
        self.assertNotIn(problem[0], _owner_key_problems({STORAGE_GATEWAY_REPLACE_KEY: False}))

    # The local answer's switch and the hash source's origin are micros1's. The role refuses the
    # switch without the origin, so the committed file must hold both or neither.
    def test_r10_the_local_answer_keys_are_micros1s_alone(self) -> None:
        for key in ("safety_service_local_answer_enabled", "safety_service_arachnid_base_url"):
            for host, keys in OWNER_VARS_KEYS.items():
                with self.subTest(key=key, host=host):
                    self.assertEqual(key in keys, host == "micros1")
        switch = "safety_service_local_answer_enabled must be a bool"
        self.assertIn(switch, _owner_key_problems({"safety_service_local_answer_enabled": "true"}))
        problem = "safety_service_arachnid_base_url must be text"
        self.assertIn(problem, _owner_key_problems({"safety_service_arachnid_base_url": 1}))

    def test_r10_micros1_with_the_local_answer_on_names_the_hash_source(self) -> None:
        path = ROOT / "ansible" / "owner_vars" / "micros1.yml"
        values = yaml.safe_load(path.read_text(encoding="utf-8"))
        self.assertIs(values.get("safety_service_local_answer_enabled"), True)
        self.assertEqual(
            values.get("safety_service_arachnid_base_url"), "https://shield.projectarachnid.com"
        )
        self.assertEqual(check(self.root), [])

    def test_r10_micros1_lists_the_age_identity_role(self) -> None:
        self.assertIn("micros1", HOST_AGE_IDENTITY_HOSTS)
        roles_file = ROOT / "ansible" / "checks" / "host_roles" / "micros1.yml"
        roles = yaml.safe_load(roles_file.read_text(encoding="utf-8"))
        self.assertIn("host_age_identity", roles)
        self.assertEqual(check(self.root), [])

    def test_r10_the_age_identity_hosts_are_the_hosts_that_list_the_role(self) -> None:
        for host, old, new, problem in (
            ("mx1", "- host_inputs\n", "- host_inputs\n- host_age_identity\n", "lists"),
            ("db1", "- host_age_identity\n", "", "is in HOST_AGE_IDENTITY_HOSTS but does not list"),
        ):
            with self.subTest(host=host):
                self._reset()
                self._edit(f"checks/host_roles/{host}.yml", old, new)
                self._assert_one(f"R10 checks/host_roles/{host}.yml: {host} {problem}")

    def test_r10_ops1_control_plane_pin_must_be_text(self) -> None:
        self._edit(
            "owner_vars/ops1.yml",
            "ring_controller_host_bundle_url: ''\n",
            "ring_controller_host_bundle_url: ''\ncontrol_plane_app_image: 7\n",
        )
        self._assert_one("R10 owner_vars/ops1.yml: control_plane_app_image must be text")

    def test_r10_the_control_plane_pin_is_not_allowed_on_another_host(self) -> None:
        for host in ("edge1", "edget"):
            with self.subTest(host=host):
                self._reset()
                path = self.ansible / "owner_vars" / f"{host}.yml"
                path.write_text(
                    path.read_text(encoding="utf-8") + "control_plane_app_image: x\n",
                    encoding="utf-8",
                )
                self._assert_one(f"R10 owner_vars/{host}.yml: must hold")

    def test_r10_a_required_ops1_key_is_still_required_beside_the_optional_pin(self) -> None:
        self._write("owner_vars/ops1.yml", "---\ncontrol_plane_app_image: x\n")
        self._assert_one("R10 owner_vars/ops1.yml: must hold exactly")

    def _ops1_keys(self) -> list[str]:
        doc = _load(self.ansible / "owner_vars" / "ops1.yml", [], "ops1.yml")
        if not isinstance(doc, dict):
            self.fail("ops1.yml must load as a mapping of owner_vars keys")
        return [str(key) for key in doc]

    # W5: the role's step variable is the second key of the guard and must never be set by an
    # owner file. R10 holds the key set to exactly the allow-list.
    def test_r10_ops1_owner_vars_sets_the_role_step_variable(self) -> None:
        self._edit(
            "owner_vars/ops1.yml",
            "pull_trigger_steps:\n",
            "control_plane_db_step: migrate\npull_trigger_steps:\n",
        )
        self._assert_one("R10 owner_vars/ops1.yml: must hold exactly")

    # W5 on the check itself: with the variable added to the allowed set the same file passes,
    # so the test above is red only because the set is exact. The set is restored whatever happens.
    def test_r10_the_exact_key_set_is_what_refuses_the_role_step_variable(self) -> None:
        self._edit(
            "owner_vars/ops1.yml",
            "pull_trigger_steps:\n",
            "control_plane_db_step: migrate\npull_trigger_steps:\n",
        )
        original = OWNER_VARS_KEYS["ops1"]
        OWNER_VARS_KEYS["ops1"] = original | {"control_plane_db_step"}
        try:
            findings = check(self.root)
        finally:
            OWNER_VARS_KEYS["ops1"] = original
        self.assertFalse(any(f.startswith("R10 owner_vars/ops1.yml") for f in findings), findings)

    # W7: the allow-list is a list of {id, tag, word} mappings, all text. The ids, tags and
    # words are the program's to judge (test_step_allowlist.py), so only the shape is refused.
    def test_r10_ops1_steps_is_a_string(self) -> None:
        self._write("owner_vars/ops1.yml", "---\npull_trigger_steps: migrate\n")
        self._assert_one("R10 owner_vars/ops1.yml: pull_trigger_steps must be a list")

    def test_r10_ops1_step_entry_has_a_fourth_field(self) -> None:
        self._edit(
            "owner_vars/ops1.yml",
            "    word: MIGRATE-OPS1\n",
            "    word: MIGRATE-OPS1\n    extra: x\n",
        )
        self._assert_one("R10 owner_vars/ops1.yml: a pull_trigger_steps entry must hold exactly")

    def test_r10_ops1_step_entry_has_a_word_that_is_not_text(self) -> None:
        self._edit("owner_vars/ops1.yml", "word: MIGRATE-OPS1", "word: 1234")
        self._assert_one("R10 owner_vars/ops1.yml: a pull_trigger_steps entry needs a text")

    # R10: the allow-list is ops1's alone; edge1's file may not carry it.
    def test_r10_edge1_owner_vars_carries_the_step_allowlist(self) -> None:
        self._edit(
            "owner_vars/edge1.yml",
            "ci_login_keys: []\n",
            "ci_login_keys: []\npull_trigger_steps: []\n",
        )
        self._assert_one("R10 owner_vars/edge1.yml: must hold exactly")

    # W8: the play loads ops1's owner file exactly while the file exists (the both-ways rule).
    def test_r2_ops1_owner_vars_entry_dropped_from_vars_files(self) -> None:
        self._edit("playbooks/ops1.yml", "    - '{{ playbook_dir }}/../owner_vars/ops1.yml'\n", "")
        self._assert_one("R2 ops1.yml: vars_files must be exactly")

    def test_r2_ops1_owner_vars_entry_without_the_file(self) -> None:
        (self.ansible / "owner_vars" / "ops1.yml").unlink()
        self._assert_one("R2 ops1.yml: vars_files must be exactly")

    # W2: control_plane_db is applied on ops1 only while ops1's list names it.
    def test_r2_control_plane_db_off_ops1_list(self) -> None:
        self._edit(
            "checks/host_roles/ops1.yml",
            "- control_plane_backup\n- control_plane_db\n",
            "- control_plane_backup\n",
        )
        self._assert_one("R2 ops1.yml: role control_plane_db is not on ops1's list")

    # W3: only ops1 may apply it. edge1 has no entry for it, and so is refused.
    def test_r2_control_plane_db_on_another_host(self) -> None:
        path = self.ansible / "playbooks" / "edge1.yml"
        path.write_text(
            path.read_text(encoding="utf-8").rstrip("\n")
            + "\n    - role: ../roles/control_plane_db # noqa: role-name[path]\n",
            encoding="utf-8",
        )
        self._assert_one("R2 edge1.yml: role control_plane_db is not on edge1's list")

    # W4: the role's second key is the step variable, and it is never set in a play. The only
    # form of a role entry after the pull roles is `role: ../roles/NAME`.
    def test_r2_control_plane_db_entry_sets_the_step_variable(self) -> None:
        self._edit(
            "playbooks/ops1.yml",
            "    - role: ../roles/control_plane_db # noqa: role-name[path]\n",
            "    - role: ../roles/control_plane_db # noqa: role-name[path]\n"
            "      vars:\n        control_plane_db_step: migrate\n",
        )
        self._assert_one("R2 ops1.yml: a role entry after the pull roles must be only")

    # R10: the name rule. A README, a nested file, another suffix and a link are refused.
    def test_r10_owner_vars_readme_is_refused(self) -> None:
        self._write("owner_vars/README.md", "# Notes\n\nProse only.\n")
        self._assert_one("R10 README.md: must be an exact .yml")

    def test_r10_owner_vars_nested_file_is_refused(self) -> None:
        self._write("owner_vars/sub/edge1.yml", "---\nci_login_keys: []\n")
        self._assert_one("R10 sub/edge1.yml: a .yml must sit at the top of owner_vars/")

    def test_r10_owner_vars_other_suffix_is_refused(self) -> None:
        self._write("owner_vars/edge1.yaml", "---\nci_login_keys: []\n")
        self._assert_one("R10 edge1.yaml: must be an exact .yml")

    def test_r10_owner_vars_link_is_refused(self) -> None:
        (self.ansible / "owner_vars" / "link.yml").symlink_to("edge1.yml")
        self._assert_one("R10 link.yml: is a link")

    # R2: the playbook must load the owner_vars file when it exists, and only then.
    def test_r2_owner_vars_entry_dropped_from_vars_files(self) -> None:
        self._edit(
            "playbooks/edge1.yml", "    - '{{ playbook_dir }}/../owner_vars/edge1.yml'\n", ""
        )
        self._assert_one("R2 edge1.yml: vars_files must be exactly")

    def test_r2_owner_vars_entry_without_the_file(self) -> None:
        (self.ansible / "owner_vars" / "edge1.yml").unlink()
        self._assert_one("R2 edge1.yml: vars_files must be exactly")

    def test_r2_owner_vars_entry_names_another_hosts_file(self) -> None:
        self._edit("playbooks/edge1.yml", "../owner_vars/edge1.yml", "../owner_vars/ops1.yml")
        self._assert_one("R2 edge1.yml: vars_files must be exactly")

    def test_r2_vars_files_gains_a_fourth_entry(self) -> None:
        self._edit(
            "playbooks/edge1.yml",
            "    - '{{ playbook_dir }}/../owner_vars/edge1.yml'\n",
            "    - '{{ playbook_dir }}/../owner_vars/edge1.yml'\n"
            "    - '{{ playbook_dir }}/../owner_vars/other.yml'\n",
        )
        self._assert_one("R2 edge1.yml: vars_files must be exactly")

    # R2: edge1 may set one play var beside enrolled_host, the deploy_tooling class, pinned by
    # HOST_PLAY_VARS. The positive control first: the real edge1 play carries it and the tree
    # is green, so a check that refused every extra var would not pass.
    def test_r2_pinned_play_var_passes_on_edge1(self) -> None:
        text = (self.ansible / "playbooks" / "edge1.yml").read_text(encoding="utf-8")
        self.assertIn("    deploy_tooling_host_class: gateway\n", text)
        self.assertEqual(check(self.root), [])

    # R2: the pinned value is exact, so a different class is refused (sabotage a).
    def test_r2_pinned_play_var_with_another_class(self) -> None:
        self._edit(
            "playbooks/edge1.yml",
            "deploy_tooling_host_class: gateway",
            "deploy_tooling_host_class: app",
        )
        self._assert_one("R2 edge1.yml: vars must be exactly")

    # R2: dropping the pinned var is refused too, the pin is the whole value (sabotage b).
    def test_r2_pinned_play_var_removed(self) -> None:
        self._edit("playbooks/edge1.yml", "    deploy_tooling_host_class: gateway\n", "")
        self._assert_one("R2 edge1.yml: vars must be exactly")

    # R2: a host with no row in the table keeps the exact pin (sabotage c).
    def test_r2_pinned_play_var_on_a_host_with_no_row(self) -> None:
        self._edit(
            "playbooks/demo1.yml",
            "    enrolled_host: demo1\n",
            "    enrolled_host: demo1\n    deploy_tooling_host_class: gateway\n",
        )
        self._assert_one("R2 demo1.yml: vars must be exactly")

    # R2: the class of a host with a row is exact too, so ops1 cannot be moved to another class
    # in its playbook (sabotage c2).
    def test_r2_internal_class_with_another_class(self) -> None:
        self._edit(
            "playbooks/ops1.yml",
            "deploy_tooling_host_class: internal",
            "deploy_tooling_host_class: gateway",
        )
        self._assert_one("R2 ops1.yml: vars must be exactly")

    # R2: an extra key beside the pinned one is refused (sabotage d).
    def test_r2_pinned_play_var_with_an_extra_key(self) -> None:
        self._edit(
            "playbooks/edge1.yml",
            "    deploy_tooling_host_class: gateway\n",
            "    deploy_tooling_host_class: gateway\n    deploy_tooling_extra: x\n",
        )
        self._assert_one("R2 edge1.yml: vars must be exactly")

    # R9 through R2: the role is applied only while it is on edge1's list (sabotage e).
    def test_r2_deploy_tooling_off_the_list(self) -> None:
        self._edit(
            "checks/host_roles/edge1.yml",
            "- ci_jump\n- deploy_verifier\n- deploy_tooling\n",
            "- ci_jump\n- deploy_verifier\n",
        )
        self._assert_one("R2 edge1.yml: role deploy_tooling is not on edge1's list")

    # R2, post_tasks: ops1 carries exactly one post task, the include of the file that ends the run
    # red on the identity problem. Each sabotage below is red on its own finding.
    ENDING_INCLUDE_LINE = (
        "      ansible.builtin.include_tasks: includes/fail_on_identity_problem.yml\n"
    )
    ENDING_BLOCK = (
        "  post_tasks:\n"
        "    - name: End the run red when the identity step did not complete\n"
        + ENDING_INCLUDE_LINE
    )
    ENDING_FINDING = "R2 ops1.yml: post_tasks must be exactly"
    ENDING_FILE_FINDING = "R2 playbooks/includes/fail_on_identity_problem.yml"

    def _ending_file(self) -> Path:
        return self.ansible / "playbooks" / "includes" / "fail_on_identity_problem.yml"

    def test_post_tasks_the_real_tree_carries_the_ending_and_the_file_is_one_fail(self) -> None:
        self.assertEqual(check(ROOT), [])
        play = yaml.safe_load((ROOT / "ansible" / "playbooks" / "ops1.yml").read_text())[0]
        self.assertEqual(
            play["post_tasks"],
            [
                {
                    "name": "End the run red when the identity step did not complete",
                    "ansible.builtin.include_tasks": "includes/fail_on_identity_problem.yml",
                }
            ],
        )
        tasks = yaml.safe_load(
            (
                ROOT / "ansible" / "playbooks" / "includes" / "fail_on_identity_problem.yml"
            ).read_text()
        )
        self.assertEqual(
            tasks,
            [
                {
                    "name": "End the run red when the identity step did not complete",
                    "ansible.builtin.fail": {"msg": "{{ control_plane_identity_problem }}"},
                    "when": "control_plane_identity_problem | default('') | length > 0",
                }
            ],
        )

    def test_post_tasks_missing_from_ops1_is_refused(self) -> None:
        self._edit("playbooks/ops1.yml", self.ENDING_BLOCK, "")
        self._assert_one(self.ENDING_FINDING)

    def test_post_tasks_changed_target_is_refused(self) -> None:
        self._edit(
            "playbooks/ops1.yml",
            self.ENDING_INCLUDE_LINE,
            "      ansible.builtin.include_tasks: includes/require_signers.yml\n",
        )
        self._assert_one(self.ENDING_FINDING)

    def test_post_tasks_extra_task_before_the_ending_is_refused(self) -> None:
        self._edit(
            "playbooks/ops1.yml",
            "  post_tasks:\n",
            "  post_tasks:\n    - name: Extra\n      ansible.builtin.debug:\n        msg: hi\n",
        )
        self._assert_one(self.ENDING_FINDING)

    def test_post_tasks_extra_task_after_the_ending_is_refused(self) -> None:
        self._edit(
            "playbooks/ops1.yml",
            self.ENDING_INCLUDE_LINE,
            self.ENDING_INCLUDE_LINE
            + "    - name: Extra\n      ansible.builtin.debug:\n        msg: hi\n",
        )
        self._assert_one(self.ENDING_FINDING)

    def test_post_tasks_ending_with_a_when_is_refused(self) -> None:
        self._edit(
            "playbooks/ops1.yml",
            self.ENDING_INCLUDE_LINE,
            self.ENDING_INCLUDE_LINE + "      when: true\n",
        )
        self._assert_one(self.ENDING_FINDING)

    def test_post_tasks_ending_with_tags_is_refused(self) -> None:
        self._edit(
            "playbooks/ops1.yml",
            self.ENDING_INCLUDE_LINE,
            self.ENDING_INCLUDE_LINE + "      tags: always\n",
        )
        self._assert_one(self.ENDING_FINDING)

    def test_post_tasks_ending_with_ignore_errors_is_refused(self) -> None:
        self._edit(
            "playbooks/ops1.yml",
            self.ENDING_INCLUDE_LINE,
            self.ENDING_INCLUDE_LINE + "      ignore_errors: true\n",
        )
        self._assert_one(self.ENDING_FINDING)

    def test_post_tasks_on_another_host_is_refused(self) -> None:
        for host in ("edge1", "app1", "db1", "demo1"):
            with self.subTest(host=host):
                path = self.ansible / "playbooks" / f"{host}.yml"
                path.write_text(path.read_text(encoding="utf-8") + self.ENDING_BLOCK, "utf-8")
                self._assert_one(f"R2 {host}.yml: play key post_tasks is not allowed")
                self.setUp()

    def test_post_tasks_included_file_message_changed_is_refused(self) -> None:
        self._edit(
            "playbooks/includes/fail_on_identity_problem.yml",
            "msg: '{{ control_plane_identity_problem }}'",
            "msg: 'failed'",
        )
        self._assert_one(self.ENDING_FILE_FINDING)

    def test_post_tasks_included_file_when_removed_is_refused(self) -> None:
        self._edit(
            "playbooks/includes/fail_on_identity_problem.yml",
            "  when: control_plane_identity_problem | default('') | length > 0\n",
            "",
        )
        self._assert_one(self.ENDING_FILE_FINDING)

    def test_post_tasks_included_file_second_task_is_refused(self) -> None:
        path = self._ending_file()
        path.write_text(
            path.read_text(encoding="utf-8")
            + "- name: Extra\n  ansible.builtin.debug:\n    msg: hi\n",
            encoding="utf-8",
        )
        self._assert_one(self.ENDING_FILE_FINDING)

    def test_post_tasks_included_file_missing_is_refused(self) -> None:
        self._ending_file().unlink()
        self._assert_one(self.ENDING_FILE_FINDING)


class _PurePythonAnyTagLoader(yaml.SafeLoader):  # type: ignore[misc]
    """_AnyTagLoader's reader on the pure-Python parser: the reference its parse is held to."""


_PurePythonAnyTagLoader.add_multi_constructor("", _construct_any_tag)

# Texts neither parser may read. Parity is on the refusal, not on the wording of the message.
UNREADABLE = ("a: [\n", "a: b: c\n", "a:\n\t- b\n", "a: !unsafe x\n", "- !vault |\n  $X\n", "{")


def _outcome(text: str, loader: type) -> tuple[str, object]:
    try:
        return "read", yaml.load(text, Loader=loader)  # noqa: S506
    except (ValueError, yaml.YAMLError):
        return "refused", None


class LoaderParity(unittest.TestCase):
    """The reader is libyaml where PyYAML has it; it must agree with the pure SafeLoader.

    One known divergence is pinned below: a tab inside a plain scalar, which libyaml reads.
    """

    def _texts(self) -> list[tuple[Path, str]]:
        paths = sorted((*ROOT.glob("ansible/**/*.yml"), *ROOT.glob("ansible/**/*.yaml")))
        return [(path, path.read_text(encoding="utf-8")) for path in paths if path.is_file()]

    def test_the_loader_is_libyaml_when_pyyaml_has_it(self) -> None:
        if yaml.__with_libyaml__:
            self.assertIs(_BASE_LOADER, yaml.CSafeLoader)
        else:
            self.assertIs(_BASE_LOADER, yaml.SafeLoader)

    def test_the_loader_reads_every_file_as_the_pure_python_loader_does(self) -> None:
        texts = self._texts()
        self.assertGreater(len(texts), 50, "the glob found too few files to be a parity check")
        for path, text in texts:
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertEqual(
                    _outcome(text, _BASE_LOADER), _outcome(text, yaml.SafeLoader), "strict"
                )
                self.assertEqual(
                    _outcome(text, _AnyTagLoader), _outcome(text, _PurePythonAnyTagLoader), "any"
                )

    def test_the_one_known_divergence_is_a_tab_inside_a_plain_scalar(self) -> None:
        # Recorded so the class docstring cannot drift from the facts: the pure loader refuses
        # the text, libyaml reads it. Where PyYAML has no libyaml the loaders are the same.
        text = "a: x\ty\n"
        pure = _outcome(text, yaml.SafeLoader)
        self.assertEqual(pure[0], "refused")
        if yaml.__with_libyaml__:
            self.assertEqual(_outcome(text, _BASE_LOADER)[0], "read")
        else:
            self.assertEqual(_outcome(text, _BASE_LOADER), pure)

    def test_the_loader_refuses_what_the_pure_python_loader_refuses(self) -> None:
        for text in UNREADABLE:
            with self.subTest(text=text):
                strict = _outcome(text, _BASE_LOADER)
                self.assertEqual(strict, _outcome(text, yaml.SafeLoader))
                if "!" in text:
                    self.assertEqual(strict[0], "refused", "a tag is refused by the strict loader")
                    self.assertEqual(
                        _outcome(text, _AnyTagLoader), _outcome(text, _PurePythonAnyTagLoader)
                    )
                    self.assertEqual(_outcome(text, _AnyTagLoader)[0], "read")
                else:
                    self.assertEqual(strict[0], "refused")


class LoadCache(unittest.TestCase):
    """The parse is cached by file text. The file is read on every call, so an edit is seen."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "play.yml"

    def test_an_edit_of_the_same_length_is_read_not_replayed(self) -> None:
        self.path.write_text("signers: [aaaa]\n", encoding="utf-8")
        self.assertEqual(_load(self.path, [], "x"), {"signers": ["aaaa"]})
        before = self.path.stat()
        self.path.write_text("signers: [bbbb]\n", encoding="utf-8")
        self.assertEqual(self.path.stat().st_size, before.st_size, "the case is a same-size edit")
        self.assertEqual(_load(self.path, [], "x"), {"signers": ["bbbb"]})

    def test_a_caller_that_changes_a_loaded_value_does_not_change_the_next_load(self) -> None:
        self.path.write_text("signers: [aaaa]\nnested: {inner: [1, 2]}\n", encoding="utf-8")
        first = _load(self.path, [], "x")
        if not isinstance(first, dict):
            self.fail(f"expected a mapping, got {type(first).__name__}")
        first["signers"].append("zzzz")
        first["nested"]["inner"].clear()
        first["added"] = True
        second = _load(self.path, [], "x")
        self.assertEqual(second, {"signers": ["aaaa"], "nested": {"inner": [1, 2]}})

    def test_an_unreadable_file_is_a_finding_every_time_under_the_callers_label(self) -> None:
        self.path.write_text("a: [\n", encoding="utf-8")
        first: list[str] = []
        second: list[str] = []
        self.assertIsNone(_load(self.path, first, "R2 one.yml"))
        self.assertIsNone(_load(self.path, second, "R6 two.yml"))
        self.assertEqual(len(first), 1)
        self.assertEqual(len(second), 1)
        self.assertTrue(first[0].startswith("R2 one.yml: cannot be read as YAML: "))
        self.assertTrue(second[0].startswith("R6 two.yml: cannot be read as YAML: "))
        self.assertEqual(first[0].split(": ", 2)[2], second[0].split(": ", 2)[2])

    def test_a_file_fixed_after_a_failed_read_is_read(self) -> None:
        self.path.write_text("a: [\n", encoding="utf-8")
        self.assertIsNone(_load(self.path, [], "x"))
        self.path.write_text("a: [1]\n", encoding="utf-8")
        findings: list[str] = []
        self.assertEqual(_load(self.path, findings, "x"), {"a": [1]})
        self.assertEqual(findings, [])

    def test_the_two_loaders_do_not_share_a_result(self) -> None:
        self.path.write_text("- hosts: all\n  note: !unsafe '{{ x }}'\n", encoding="utf-8")
        for _ in range(2):
            strict: list[str] = []
            self.assertIsNone(_load(self.path, strict, "strict"))
            self.assertEqual(len(strict), 1)
            self.assertEqual(
                _load(self.path, [], "any", _AnyTagLoader),
                [{"hosts": "all", "note": "{{ x }}"}],
            )

    def test_the_cache_holds_a_parse_per_text_not_per_call(self) -> None:
        self.path.write_text("only: this-text-is-unique-to-the-cache-test\n", encoding="utf-8")
        _load(self.path, [], "x")
        held = len(_PARSED)
        _load(self.path, [], "x")
        self.assertEqual(len(_PARSED), held)


if __name__ == "__main__":
    unittest.main()
