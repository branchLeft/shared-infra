"""Tests that an enrolled host playbook runs the pull roles, then only its own approved roles.

check_enrolment holds each enrolled playbook to ansible_runtime then pull_trigger, then only
plain `role: ../roles/NAME` entries from that host's list in
ansible/checks/host_roles/HOST.yml. Each test edits a copy of the real ansible/ tree. A positive
case runs first for every host, so a
check that refused everything would not pass for a working one. A sabotage that matches nothing
fails the test.
"""

from __future__ import annotations

import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml  # type: ignore[import-untyped]
from check_enrolment import (
    HOST_PLAY_VARS,
    HOST_ROLES_DIR,
    PLAY_KEYS,
    ROOT,
    check,
    read_host_roles_raw,
)

ENROLLED = ("edge1", "ops1", "app1", "db1", "demo1")
SECOND_PLAY = "- name: Second play\n  hosts: all\n  roles:\n    - role: ../roles/host_baseline\n"
# Each text is one more key of the play, at the play's indent, appended after `roles`.
EXTRA_PLAY_KEYS = {
    "tasks": (
        "  tasks:\n    - name: Apply\n      ansible.builtin.include_role:\n        name: made_up\n"
    ),
    "post_tasks": (
        "  post_tasks:\n    - name: Apply\n      ansible.builtin.import_role:\n"
        "        name: made_up\n"
    ),
    "handlers": (
        "  handlers:\n    - name: Apply\n      ansible.builtin.include_role:\n"
        "        name: made_up\n"
    ),
    "environment": "  environment:\n    HARMLESS: '1'\n",
    "module_defaults": "  module_defaults:\n    ansible.builtin.debug:\n      msg: hello\n",
    "collections": "  collections:\n    - ansible.posix\n",
    "strategy": "  strategy: free\n",
    "become": "  become: true\n",
    "become_user": "  become_user: root\n",
    "import_playbook": "  import_playbook: other.yml\n",
    "include_vars": "  include_vars: other.yml\n",
    "vars_prompt": "  vars_prompt:\n    - name: answer\n      prompt: Answer\n",
}
# The four loaders a pre_tasks entry could use to run something else, with the text after the
# colon. A role loader takes a name on the next line, a task-file loader a file on the same line.
LOADERS = {
    "include_role": "\n        name: made_up\n",
    "import_role": "\n        name: made_up\n",
    "include_tasks": " other.yml\n",
    "import_tasks": " other.yml\n",
}
LOADER_ENTRY = "    - role: ../roles/host_inputs # noqa: role-name[path]\n"
REFUSE_LINE = "      ansible.builtin.include_tasks: includes/refuse_other_hosts.yml\n"
SIGNER_LINE = "      ansible.builtin.include_tasks: includes/require_signers.yml\n"


# The last pull role in every enrolled playbook. Whatever follows it is the host's own roles.
TRIGGER_ENTRY = "    - role: ../roles/pull_trigger # noqa: role-name[path]\n"
# The roles a real playbook applies after the pull roles: host_baseline (this change) and the
# roles main wired before it (status_page, ci_login, host_inputs, breakglass_mint_host,
# breakglass_grant_host), then edge1's host_inputs (the loader goes first, R11), edge_firewall
# (after host_baseline for Docker), egress_nat (after the firewall role: it reads its table),
# ci_jump (directly after ci_login; it only reports until the owner enables it), deploy_tooling and
# edge_stack (which needs Docker from host_baseline and the compose unit and deploy wrapper that
# the deploy tooling installs), then edge1's node_exporter and tenant_scrape_tunnel (after the edge
# stack; the tunnel's edge1 half only reports until its data is filled), then edge1's monitoring
# roles (exporters_and_collectors, edge_ban_owner, ntfy_pager, host_tls_identity, then
# monitoring_stack: the stack mounts the identity's directory, so the role goes first), then
# sweego_receiver (last of all: it refuses to run until its secret files exist), app1's host_inputs,
# host_baseline, breakglass_grant_host, website_app1, publicpress_website_app1 and
# wedding_website_app1 (all after host_baseline has installed Docker), then app1's deploy_tooling
# and deploy_slot_keys (in that order: the slot keys need the wrapper the tooling installs), app1's
# promote_host (the host applier of the signed-image route, which hands each move to that wrapper),
# app1's tenant_onboarding, and app1's export_bundler, then the node exporter (last of all, so a
# disk refusal holds nothing else back),

# db1's host_baseline, egress_nat (bare: the host has no public address), host_look, db1_stack,
# db1_backup_timers and db1_grants (after the loader, which goes first; db1_grants follows the
# timers that deliver the dump programs it checks), ops1's host_inputs (first), ci_step_login
# right after host_baseline, egress_nat (bare) right after it, host_look, control_plane_db (its
# delivery migrates the image before control_plane's deploy wrapper moves the stack onto it),
# nextcloud_stack (before control_plane: its first snapshot stops the run on an unhealthy
# Nextcloud, so the repairing role runs first), control_plane, then the status page (it binds the
# private address, so it follows the drop's role), backup_worker and backup_restore (the restore
# reads the worker's
# variables, so it follows), then the node exporter, mail_collector_inputs (it only reads),
# mail_collector, spool_paths (it reads mail_collector's descriptors), ring_controller_host,
# provisioning_controller_host, tenant_backup_enrol (off until the owner's one switch; it follows
# the backup worker, the restore drill's environment and the controller's role, whose files it
# reads),
# health_collector_host (inert until its host list is written), then
# support_access_collect_host (it reads that list), then
# broker_tunnel_client last of all (inert until demo1's values are set), and demo1's broker_deploy
# (first: demo1_build reads what it leaves behind), two build roles and
# spool_path_account. ops1 and db1 also apply
# deploy_tooling (class internal) straight after deploy_verifier, before the deploy wrapper roles.
# One test holds the real playbooks to exactly these; the fixtures start from the pull roles alone.
APPLIED_ON_MAIN = {
    "edge1": [
        "host_inputs",
        "host_age_identity",
        "host_baseline",
        "host_look",
        "owner_login_keys",
        "edge_firewall",
        "egress_nat",
        "ci_login",
        "ci_jump",
        "deploy_verifier",
        "deploy_tooling",
        "edge_stack",
        "node_exporter",
        "tenant_scrape_tunnel",
        "exporters_and_collectors",
        "edge_ban_owner",
        "ntfy_pager",
        "host_tls_identity",
        "monitoring_stack",
        "sweego_receiver",
    ],
    "ops1": [
        "host_inputs",
        "host_age_identity",
        "host_baseline",
        "ci_step_login",
        "egress_nat",
        "host_look",
        "owner_login_keys",
        "breakglass_mint_host",
        "safety_service",
        "safety_channel_key",
        "deploy_verifier",
        "deploy_tooling",
        "control_plane_db",
        "erasure_late_textfile",
        "nextcloud_stack",
        "nextcloud_backup",
        "control_plane",
        "status_page",
        "backup_worker",
        "media_backup",
        "backup_restore",
        "binlog_pull",
        "control_plane_backup",
        "node_exporter",
        "mail_collector_inputs",
        "mail_collector",
        "mail_collector_metrics",
        "spool_paths",
        "node_runtime",
        "ring_controller_host",
        "provisioning_controller_host",
        "warmup_controller",
        "tenant_backup_enrol",
        "ops1_image_push",
        "tenants_paths",
        "health_collector_host",
        "support_access_collect_host",
        "tunnel_keys",
        "database_login_values",
        "broker_tunnel_client",
    ],
    "app1": [
        "host_inputs",
        "host_age_identity",
        "host_baseline",
        "host_look",
        "owner_login_keys",
        "breakglass_grant_host",
        "deploy_verifier",
        "website_app1",
        "publicpress_website_app1",
        "wedding_website_app1",
        "deploy_tooling",
        "deploy_slot_keys",
        "promote_host",
        "tenant_onboarding",
        "export_bundler",
        "node_exporter",
        "slot_image_textfile",
    ],
    "db1": [
        "host_inputs",
        "host_age_identity",
        "host_baseline",
        "egress_nat",
        "host_look",
        "owner_login_keys",
        "deploy_verifier",
        "deploy_tooling",
        "db1_stack",
        "db1_backup_timers",
        "node_exporter",
        "db1_grants",
    ],
    "demo1": [
        "host_inputs",
        "broker_deploy",
        "verdict_hop",
        "demo1_build",
        "demo1_egress_spool",
        "demo1_gate",
        "demo1_edge",
        "spool_path_account",
        "host_look",
        "owner_login_keys",
        "host_tls_identity",
        "node_exporter_public",
        "demo1_image_settle",
        "export_bundler",
    ],
}
# The play-vars lines a playbook on main carries after enrolled_host (HOST_PLAY_VARS).
PINNED_PLAY_VARS = {
    "app1": (
        "    deploy_tooling_host_class: app\n    deploy_tooling_policy_variant: standard\n"
        "    deploy_tooling_policy_db_host: '10.20.1.20'\n"
    ),
    "ops1": "    deploy_tooling_host_class: internal\n",
    "db1": "    deploy_tooling_host_class: internal\n",
}


def _entry(name: str, extra: str = "") -> str:
    return f"    - role: ../roles/{name}\n{extra}"


class TriggerEntryCountError(ValueError):
    """The playbook text does not hold exactly one pull_trigger entry."""

    def __init__(self, count: int) -> None:
        super().__init__(f"expected one pull_trigger entry, found {count}")


def _pull_roles_only(text: str) -> str:
    """A real playbook cut after its pull_trigger entry, so the roles wired after it drop away.

    The fixtures add roles of their own to this text. Built on the whole real file, a fixture
    would apply a role twice, or put it before the trigger, once the real file applies it too.

    Raises:
        TriggerEntryCountError: the text holds no pull_trigger entry, or more than one.
    """
    count = text.count(TRIGGER_ENTRY)
    if count != 1:
        raise TriggerEntryCountError(count)
    return text[: text.index(TRIGGER_ENTRY) + len(TRIGGER_ENTRY)]


class PullRolesOnly(unittest.TestCase):
    PLAYBOOK = "  roles:\n    - role: ../roles/ansible_runtime\n" + TRIGGER_ENTRY

    def test_the_roles_after_the_trigger_are_dropped(self) -> None:
        wired = self.PLAYBOOK + _entry("host_baseline") + _entry("breakglass_mint_host")
        self.assertEqual(_pull_roles_only(wired), self.PLAYBOOK)

    def test_a_playbook_ending_at_the_trigger_is_unchanged(self) -> None:
        self.assertEqual(_pull_roles_only(self.PLAYBOOK), self.PLAYBOOK)

    def test_no_trigger_entry_fails_loudly(self) -> None:
        with self.assertRaisesRegex(ValueError, "found 0"):
            _pull_roles_only("  roles:\n" + _entry("host_baseline"))

    def test_two_trigger_entries_fail_loudly(self) -> None:
        with self.assertRaisesRegex(ValueError, "found 2"):
            _pull_roles_only(self.PLAYBOOK + TRIGGER_ENTRY)


def _split_ending(playbook: str) -> tuple[str, str]:
    """A playbook as the text up to its last role, and its post_tasks with the comment above them.
    The second part is empty for a playbook that has none, which is every host's but ops1's."""
    match = re.search(r"^(?:  #.*\n)*  post_tasks:\n", playbook, re.MULTILINE)
    if match is None:
        return playbook, ""
    return playbook[: match.start()], playbook[match.start() :]


def _applied_roles(playbook: str) -> list[str]:
    """The roles after the two pull roles that a host's playbook on main already applies."""
    entries = yaml.safe_load(playbook)[0]["roles"][2:]
    return [Path(entry["role"]).name for entry in entries]


class HostRoleLists(unittest.TestCase):
    real: dict[str, str]
    original: dict[str, str]
    ending: dict[str, str]
    listed: dict[str, list[str]]

    @classmethod
    def setUpClass(cls) -> None:
        """What every test only reads, read once from the tree on main. A test edits the copy
        it makes in setUp, never these, so they are the same for each test as a fresh read
        of the copy would give."""
        # `real` is each playbook as it is on main, with whatever it applies after the pull
        # roles. `original` is the same text cut after pull_trigger: the base every fixture
        # builds on, so a role wired into a real playbook cannot collide with a fixture's own.
        # `ending` is what follows the last role: ops1's post task, which R2 requires, and nothing
        # for the others.
        cls.real = {
            host: (ROOT / "ansible" / "playbooks" / f"{host}.yml").read_text(encoding="utf-8")
            for host in ENROLLED
        }
        cls.original = {host: _pull_roles_only(text) for host, text in cls.real.items()}
        cls.ending = {host: _split_ending(text)[1] for host, text in cls.real.items()}
        cls.listed = {
            host: [str(role) for role in roles]
            for host, roles in read_host_roles_raw(ROOT / "ansible").items()
            if isinstance(roles, list)
        }

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        shutil.copytree(ROOT / "ansible", self.root / "ansible", symlinks=True)
        self.ansible = self.root / "ansible"

    def _playbook(self, host: str, extra: str, bare: bool = False) -> None:
        """Put every enrolled playbook back to its pull roles and its ending, then add text to one,
        between the two. With bare, that one is first stripped of the loader entry it carries, so
        its roles can be re-listed."""
        for name, text in self.original.items():
            if bare and name == host:
                text = text.replace(LOADER_ENTRY, "")
            added = extra if name == host else ""
            path = self.ansible / "playbooks" / f"{name}.yml"
            path.write_text(text + added + self.ending[name], encoding="utf-8")

    def _replace_in(self, host: str, old: str, new: str) -> None:
        """Put every enrolled playbook back to its pull roles only, then change one text in one."""
        self._playbook(host, "")
        path = self.ansible / "playbooks" / f"{host}.yml"
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text, f"the sabotage matched nothing in {host}.yml")
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    def _list_file(self, host: str, text: str) -> None:
        (self.ansible / HOST_ROLES_DIR / f"{host}.yml").write_text(text, encoding="utf-8")

    def _findings(self, label: str, everything: list[str] | None = None) -> list[str]:
        """The findings that start with label. A caller that already holds the findings for
        this tree passes them as everything, so the check is not run over the tree again."""
        if everything is None:
            everything = check(self.root)
        return [finding for finding in everything if finding.startswith(label)]

    def _assert_refused(
        self, host: str, contains: str, everything: list[str] | None = None
    ) -> None:
        """Assert an R2 finding for host holds contains. The check runs once, and a failure
        message is built from those findings, never from a second run."""
        if everything is None:
            everything = check(self.root)
        findings = self._findings(f"R2 {host}.yml", everything)
        self.assertTrue(
            any(contains in finding for finding in findings),
            f"expected an R2 {host}.yml finding with {contains!r}, got {everything}",
        )

    def test_the_real_tree_passes(self) -> None:
        self.assertEqual(check(ROOT), [])

    # The playbooks on main apply exactly the roles named in APPLIED_ON_MAIN after the pull roles.
    def test_the_playbooks_on_main_apply_the_expected_roles(self) -> None:
        for host in ENROLLED:
            text = (self.ansible / "playbooks" / f"{host}.yml").read_text(encoding="utf-8")
            after = _split_ending(text)[0].partition(TRIGGER_ENTRY)[2]
            expected = "".join(
                f"    - role: ../roles/{name} # noqa: role-name[path]\n"
                for name in APPLIED_ON_MAIN.get(host, [])
            )
            with self.subTest(host=host):
                self.assertEqual(after, expected)
                self.assertEqual(self.ending[host] != "", host == "ops1")

    # Safety class: the page is published by a role the owner lists. Take it off ops1's list and the
    # playbook that applies it is refused. Red with the line removed from the list, green with it.
    def test_the_status_page_needs_its_place_on_ops1_list(self) -> None:
        path = self.ansible / HOST_ROLES_DIR / "ops1.yml"
        text = path.read_text(encoding="utf-8")
        self.assertIn("- status_page\n", text, "the sabotage matched nothing")
        self.assertEqual(self._findings("R2 ops1.yml"), [])
        self._list_file("ops1", text.replace("- status_page\n", "", 1))
        self._assert_refused("ops1", "role status_page is not on ops1's list")

    # Safety class: ring_controller_host generates a signing key on a host that holds the owner's
    # calendar data, so it is on ops1's list and on no other host's. The control is the list,
    # which is the owner's merge. Green first: the real tree passes and the role is on exactly
    # one list. Red when the role is added to app1's or edge1's list and either host's playbook
    # applies it (the exactly-one test and the refusal), and red when it is dropped from ops1's
    # list.
    def test_ring_controller_host_is_on_ops1_list_and_no_other(self) -> None:
        self.assertEqual(check(ROOT), [])
        holders = [host for host, names in self.listed.items() if "ring_controller_host" in names]
        self.assertEqual(holders, ["ops1"])
        for host in ("app1", "edge1"):
            with self.subTest(host=host):
                self.assertNotIn("ring_controller_host", self.listed[host])
                self._playbook(host, _entry("ring_controller_host"))
                self._assert_refused(host, f"role ring_controller_host is not on {host}'s list")

    def test_ring_controller_host_dropped_from_ops1_list_is_refused(self) -> None:
        path = self.ansible / HOST_ROLES_DIR / "ops1.yml"
        text = path.read_text(encoding="utf-8")
        self.assertIn("- ring_controller_host\n", text, "the sabotage matched nothing")
        self._list_file("ops1", text.replace("- ring_controller_host\n", "", 1))
        self._assert_refused("ops1", "role ring_controller_host is not on ops1's list")

    # Safety class: promote_host installs the applier that moves a tenant stack to the image a
    # signed ledger names, with the one signer it trusts, so it is on app1's list and on no other
    # host's.
    # The control is the list, which is the owner's merge. Green first: the real tree passes and
    # the role is on exactly one list. Red when the role is added to another host's list and that
    # host's playbook applies it, and red when it is dropped from app1's list.
    def test_promote_host_is_on_app1_list_and_no_other(self) -> None:
        self.assertEqual(check(ROOT), [])
        holders = [host for host, names in self.listed.items() if "promote_host" in names]
        self.assertEqual(holders, ["app1"])
        for host in ("ops1", "edge1"):
            with self.subTest(host=host):
                self.assertNotIn("promote_host", self.listed[host])
                self._playbook(host, _entry("promote_host"))
                self._assert_refused(host, f"role promote_host is not on {host}'s list")

    def test_promote_host_dropped_from_app1_list_is_refused(self) -> None:
        path = self.ansible / HOST_ROLES_DIR / "app1.yml"
        text = path.read_text(encoding="utf-8")
        self.assertIn("- promote_host\n", text, "the sabotage matched nothing")
        self._list_file("app1", text.replace("- promote_host\n", "", 1))
        self._assert_refused("app1", "role promote_host is not on app1's list")

    # Safety class: mail_collector installs the unit that carries the sending credentials on ops1,
    # so it is on ops1's list and on no other host's. The control is the list, which is the owner's
    # merge. Green first: the real tree passes and the role is on exactly one list. Red when the
    # role is added to app1's or edge1's list and either host's playbook applies it, and red when
    # it is dropped from ops1's list.
    def test_mail_collector_is_on_ops1_list_and_no_other(self) -> None:
        self.assertEqual(check(ROOT), [])
        holders = [host for host, names in self.listed.items() if "mail_collector" in names]
        self.assertEqual(holders, ["ops1"])
        for host in ("app1", "edge1"):
            with self.subTest(host=host):
                self.assertNotIn("mail_collector", self.listed[host])
                self._playbook(host, _entry("mail_collector"))
                self._assert_refused(host, f"role mail_collector is not on {host}'s list")

    def test_mail_collector_dropped_from_ops1_list_is_refused(self) -> None:
        path = self.ansible / HOST_ROLES_DIR / "ops1.yml"
        text = path.read_text(encoding="utf-8")
        self.assertIn("- mail_collector\n", text, "the sabotage matched nothing")
        self._list_file("ops1", text.replace("- mail_collector\n", "", 1))
        self._assert_refused("ops1", "role mail_collector is not on ops1's list")

    # Safety class: spool_paths holds the ssh key to every spool, so it is on ops1's list and on no
    # other host's, and spool_path_account, the account that key logs in as, is on demo1's and
    # app-t1's lists and on no other host's. The control is the list, which is the owner's merge.
    # Green first: the real tree passes and each role is on exactly its own hosts' lists. Red when
    # either is added to another host's list, and red when either is dropped from its own list.
    def test_the_spool_path_roles_are_each_on_their_own_hosts_lists(self) -> None:
        self.assertEqual(check(ROOT), [])
        for role, homes in (
            ("spool_paths", ["ops1"]),
            ("spool_path_account", ["appt1", "demo1"]),
            ("tenant_mail_spool", ["appt1"]),
        ):
            holders = self._holders_of(role)
            self.assertEqual(holders, homes)
            for host in ("app1", "edge1", "db1"):
                if host in homes:
                    continue
                with self.subTest(role=role, host=host):
                    self._playbook(host, _entry(role))
                    self._assert_refused(host, f"role {role} is not on {host}'s list")

    def _holders_of(self, role: str) -> list[str]:
        """Every host whose list in host_roles/ names the role, appt1 included."""
        return sorted(
            path.stem
            for path in (self.ansible / HOST_ROLES_DIR).glob("*.yml")
            if f"- {role}\n" in path.read_text(encoding="utf-8")
        )

    def test_a_spool_path_role_dropped_from_its_list_is_refused(self) -> None:
        for role, home in (
            ("spool_paths", "ops1"),
            ("spool_path_account", "demo1"),
            ("spool_path_account", "appt1"),
            ("tenant_mail_spool", "appt1"),
        ):
            with self.subTest(role=role, home=home):
                path = self.ansible / HOST_ROLES_DIR / f"{home}.yml"
                text = path.read_text(encoding="utf-8")
                self.assertIn(f"- {role}\n", text, "the sabotage matched nothing")
                self._list_file(home, text.replace(f"- {role}\n", "", 1))
                self._assert_refused(home, f"role {role} is not on {home}'s list")
                self._list_file(home, text)

    # Safety class: db1 is the production database host. It applies the two pull roles, the loader
    # of its private inputs, the host baseline, the stack, the backup timers, the node exporter,
    # then the grants, and none of the other roles on its list, which R9 allows because a playbook
    # may apply a subset. Red when any role is added, dropped, doubled or moved (the grants before
    # the timers or the stack), green with the eight named in this order. The grants come last
    # because the role checks the dump programs the timers deliver against pinned digests before
    # it changes the dump account. tunnel_account is held back: it has no main entry (a play
    # reaches it only with tasks_from, which R2 refuses), it runs on db1 and on a replica host
    # with no enrolled playbook, and its five input files are not carried by the loader.
    def test_db1_applies_the_grants_last_after_the_stack_and_the_timers(self) -> None:
        text = (ROOT / "ansible" / "playbooks" / "db1.yml").read_text(encoding="utf-8")
        names = [Path(entry["role"]).name for entry in yaml.safe_load(text)[0]["roles"]]
        self.assertEqual(
            names,
            [
                "ansible_runtime",
                "pull_trigger",
                "host_inputs",
                "host_age_identity",
                "host_baseline",
                "egress_nat",
                "host_look",
                "owner_login_keys",
                "deploy_verifier",
                "deploy_tooling",
                "db1_stack",
                "db1_backup_timers",
                "node_exporter",
                "db1_grants",
            ],
        )
        for held_back in ("tunnel_account",):
            self.assertNotIn(held_back, names)
        self.assertEqual(check(ROOT), [])

    # edge1 applies the loader first, then the NAT gateway (egress_nat) right after the baseline,
    # whose Docker and iptables its reconciler needs, then the edge stack after the CI login
    # and the deploy tooling, which installs the compose unit and deploy wrapper the stack uses,
    # then the three monitoring roles: the collectors, the edge ban owner (after the collectors,
    # which create the textfile directory it writes to), the pager, and the monitoring stack last
    # (it hashes the pager's files and decides the one restart of its unit), then the Sweego
    # receiver after all of them, because it refuses to run until the owner has placed its secret
    # files and that refusal must not hold the roles before it back. The edge stack is
    # ahead of the monitoring roles so that a monitoring failure cannot hold the edge delivery.
    # Red when any role moves or is dropped, green with the roles named in this order.
    def test_edge1_applies_the_edge_stack_then_the_pager_before_the_monitoring_stack(self) -> None:
        text = (ROOT / "ansible" / "playbooks" / "edge1.yml").read_text(encoding="utf-8")
        names = [Path(entry["role"]).name for entry in yaml.safe_load(text)[0]["roles"]]
        self.assertEqual(
            names,
            [
                "ansible_runtime",
                "pull_trigger",
                "host_inputs",
                "host_age_identity",
                "host_baseline",
                "host_look",
                "owner_login_keys",
                "edge_firewall",
                "egress_nat",
                "ci_login",
                "ci_jump",
                "deploy_verifier",
                "deploy_tooling",
                "edge_stack",
                "node_exporter",
                "tenant_scrape_tunnel",
                "exporters_and_collectors",
                "edge_ban_owner",
                "ntfy_pager",
                "host_tls_identity",
                "monitoring_stack",
                "sweego_receiver",
            ],
        )
        self.assertEqual(names.index("ci_jump"), names.index("ci_login") + 1)
        self.assertLess(names.index("ntfy_pager"), names.index("monitoring_stack"))
        # The stack mounts the identity's directory and Prometheus reads its files at config load,
        # so the role runs first and a failure in it restarts nothing onto a missing file.
        self.assertLess(names.index("host_tls_identity"), names.index("monitoring_stack"))
        self.assertEqual(names[-2:], ["monitoring_stack", "sweego_receiver"])
        for monitoring in ("exporters_and_collectors", "ntfy_pager", "monitoring_stack"):
            self.assertLess(names.index("edge_stack"), names.index(monitoring))
        self.assertEqual(names.count("edge_firewall"), 1)
        # The firewall role loads and confirms the masquerade table first; the reconciler that
        # follows it reads that table and, finding it, inserts no masquerade of its own, so the
        # order is the control.
        self.assertLess(names.index("host_baseline"), names.index("edge_firewall"))
        self.assertLess(names.index("edge_firewall"), names.index("egress_nat"))
        self.assertEqual(names.count("egress_nat"), 1)
        self.assertLess(names.index("host_baseline"), names.index("egress_nat"))
        self.assertLess(names.index("egress_nat"), names.index("ci_login"))
        self.assertLess(names.index("egress_nat"), names.index("edge_stack"))
        self.assertEqual(check(ROOT), [])

    # edget (edge-t) applies the loader first, the NAT gateway after the baseline, then the deploy
    # verifier and the deploy tooling, which install the compose unit and deploy wrapper the edge
    # stack uses, then the edge stack, then the scrape tunnel and the node exporter, so a refusal in
    # either cannot hold the stack back. The edge stack is listed here whether or not the owner has
    # switched it on: edget applies it when switched on (edge_stack_enabled in owner_vars/edget.yml,
    # false until the owner turns it on, test_edget_edge_stack_switch.py), and while it is off the
    # role's tasks are skipped. Red when the stack is dropped from the playbook or moves ahead of
    # the tooling, green with the roles named in this order.
    def test_edget_applies_the_edge_stack_after_the_deploy_tooling(self) -> None:
        text = (ROOT / "ansible" / "playbooks" / "edget.yml").read_text(encoding="utf-8")
        names = [Path(entry["role"]).name for entry in yaml.safe_load(text)[0]["roles"]]
        self.assertEqual(
            names,
            [
                "ansible_runtime",
                "pull_trigger",
                "host_inputs",
                "host_baseline",
                "host_look",
                "owner_login_keys",
                "egress_nat",
                "ci_jump",
                "deploy_verifier",
                "deploy_tooling",
                "edge_stack",
                "edge_entry",
                "tenant_scrape_tunnel",
                "node_exporter",
            ],
        )
        self.assertLess(names.index("host_baseline"), names.index("edge_stack"))
        self.assertLess(names.index("deploy_verifier"), names.index("deploy_tooling"))
        self.assertLess(names.index("deploy_tooling"), names.index("edge_stack"))
        self.assertLess(names.index("edge_stack"), names.index("edge_entry"))
        self.assertLess(names.index("edge_entry"), names.index("tenant_scrape_tunnel"))
        self.assertEqual(names[-1], "node_exporter")
        self.assertEqual(check(ROOT), [])

    # ops1 applies the loader first (R11), the roles it had before (the status page follows
    # control_plane, which installs the drop for its port), then the roles that take the loader's
    # inputs or adopt a hand copy, last, so their failure holds nothing else back. The restore
    # reads the worker's variables in the same play, so it follows the worker. The database role
    # precedes control_plane, so the image's migrations are done before the stack moves onto it.
    # Red when any role moves or is dropped, green with the roles named in this order. The node
    # exporter is last, so its disk check cannot hold any other role back.
    def test_ops1_applies_the_loader_first_and_the_backup_restore_after_the_backup_worker(
        self,
    ) -> None:
        text = (ROOT / "ansible" / "playbooks" / "ops1.yml").read_text(encoding="utf-8")
        names = [Path(entry["role"]).name for entry in yaml.safe_load(text)[0]["roles"]]
        self.assertEqual(
            names,
            [
                "ansible_runtime",
                "pull_trigger",
                "host_inputs",
                "host_age_identity",
                "host_baseline",
                "ci_step_login",
                "egress_nat",
                "host_look",
                "owner_login_keys",
                "breakglass_mint_host",
                "safety_service",
                "safety_channel_key",
                "deploy_verifier",
                "deploy_tooling",
                "control_plane_db",
                "erasure_late_textfile",
                "nextcloud_stack",
                "nextcloud_backup",
                "control_plane",
                "status_page",
                "backup_worker",
                "media_backup",
                "backup_restore",
                "binlog_pull",
                "control_plane_backup",
                "node_exporter",
                "mail_collector_inputs",
                "mail_collector",
                "mail_collector_metrics",
                "spool_paths",
                "node_runtime",
                "ring_controller_host",
                "provisioning_controller_host",
                "warmup_controller",
                "tenant_backup_enrol",
                "ops1_image_push",
                "tenants_paths",
                "health_collector_host",
                "support_access_collect_host",
                "tunnel_keys",
                "database_login_values",
                "broker_tunnel_client",
            ],
        )
        self.assertEqual(names[-1], "broker_tunnel_client")
        # The step account follows the baseline directly, so no later role's failure holds back
        # the route a step is sent over.
        self.assertEqual(names.index("ci_step_login"), names.index("host_baseline") + 1)
        # The paths role reads the descriptors the collector role writes, so it follows that role.
        self.assertLess(names.index("mail_collector"), names.index("spool_paths"))
        self.assertLess(names.index("backup_worker"), names.index("backup_restore"))
        # The database role migrates the image before the control plane's deploy wrapper moves the
        # stack onto it, so it precedes that role; on a host the control plane has not reached it
        # waits for the directory that role makes.
        self.assertLess(names.index("control_plane_db"), names.index("control_plane"))
        # The Nextcloud stack's role precedes the control plane, whose first snapshot stops the run
        # while Nextcloud is unhealthy: the repair has to run before that stop is read.
        self.assertLess(names.index("nextcloud_stack"), names.index("control_plane"))
        self.assertEqual(names[2], "host_inputs")
        self.assertEqual(check(ROOT), [])

    # Safety class: ops1 shares its host with Nextcloud, whose data has no other copy. The
    # nextcloud_stack role runs before control_plane, so the control plane's Nextcloud health stop
    # judges a stack the repairing role has already run on. That order is safe only while the
    # stack's role takes nothing from the control plane. This holds each fact it could take:
    # its tasks, handlers, templates, variables and metadata never name the control plane; the
    # shared Compose unit it enables is installed by deploy_tooling, which runs before both; and
    # the one port its stack publishes is not among the ports the control plane's DOCKER-USER
    # drop protects.
    # Red on the old order (the stack's role after the control plane) and when any one fact stops
    # holding, green on the new order.
    def test_ops1_runs_nextcloud_stack_before_control_plane_and_it_needs_nothing_from_it(
        self,
    ) -> None:
        text = (ROOT / "ansible" / "playbooks" / "ops1.yml").read_text(encoding="utf-8")
        names = [Path(entry["role"]).name for entry in yaml.safe_load(text)[0]["roles"]]
        self.assertLess(names.index("nextcloud_stack"), names.index("control_plane"))
        # Both stay after the roles that make what the stack's unit is built from.
        self.assertLess(names.index("deploy_tooling"), names.index("nextcloud_stack"))
        # The role holds no reference to the control plane in any file the run reads.
        role = ROOT / "ansible" / "roles" / "nextcloud_stack"
        read_by_the_run = [
            path
            for directory in ("tasks", "handlers", "templates", "vars", "defaults", "meta")
            for path in sorted((role / directory).rglob("*"))
            if path.is_file()
        ]
        self.assertTrue(read_by_the_run)
        for path in read_by_the_run:
            with self.subTest(file=path.name):
                self.assertNotRegex(
                    path.read_text(encoding="utf-8").lower(),
                    r"control[_-]plane",
                    f"{path} names the control plane, so the role may need it first",
                )
        # The shared Compose unit the stack enables is installed by deploy_tooling, not by the
        # control plane.
        unit = "/etc/systemd/system/branchleft-compose@.service"
        tooling = (ROOT / "ansible" / "roles" / "deploy_tooling" / "vars" / "main.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(unit, tooling)
        control_plane_tasks = (
            ROOT / "ansible" / "roles" / "control_plane" / "tasks" / "main.yml"
        ).read_text(encoding="utf-8")
        self.assertNotIn(f"dest: {unit}", control_plane_tasks)
        # The stack's published port is not one the control plane's drop protects.
        compose = yaml.safe_load(
            (ROOT / "hetzner" / "nextcloud1" / "stack" / "compose.yml").read_text(encoding="utf-8")
        )
        published = {
            str(port).rsplit(":", 2)[-2]
            for service in compose["services"].values()
            for port in service.get("ports", [])
        }
        self.assertEqual(published, {"11000"})
        policy_path = ROOT / "ansible" / "roles" / "deploy_tooling" / "files"
        policy = (policy_path / "branchleft_docker_user_policy.py").read_text(encoding="utf-8")
        match = re.search(r'DEFAULT_PROTECTED_PORTS = "([^"]*)"', policy)
        if match is None:
            self.fail("the isolation reconciler no longer names its protected ports")
        self.assertTrue(published.isdisjoint(match.group(1).split()))

    # Safety class: app1 applies the deploy tooling, which installs the sudo-run deploy wrapper and
    # the Docker firewall policy, then the deploy slot keys, which grant SSH keys to the deploy
    # account. Both come after the website, tooling first, so a failure in either cannot hold the
    # website back and the slot program finds its wrapper; the export bundler follows them, then the
    # node exporter, last of all, so its disk refusal holds nothing back.
    # The play states class app and variant standard, and
    # the checker's table (HOST_PLAY_VARS) says the same; the slots come from the loader's row, not
    # from the play. Red when the table's app1 row is deleted (R2), when the slots leave the
    # loader's row (the registry test), or when either deploy role moves before the loader (R11),
    # green with the tree as it is.
    def test_app1_applies_the_deploy_roles_last_with_class_app_and_slots_from_the_loader(
        self,
    ) -> None:
        text = (ROOT / "ansible" / "playbooks" / "app1.yml").read_text(encoding="utf-8")
        play = yaml.safe_load(text)[0]
        names = [Path(entry["role"]).name for entry in play["roles"]]
        self.assertEqual(
            names,
            [
                "ansible_runtime",
                "pull_trigger",
                "host_inputs",
                "host_age_identity",
                "host_baseline",
                "host_look",
                "owner_login_keys",
                "breakglass_grant_host",
                "deploy_verifier",
                "website_app1",
                "publicpress_website_app1",
                "wedding_website_app1",
                "deploy_tooling",
                "deploy_slot_keys",
                "promote_host",
                "tenant_onboarding",
                "export_bundler",
                "node_exporter",
                "slot_image_textfile",
            ],
        )
        self.assertEqual(
            play["vars"],
            {
                "enrolled_host": "app1",
                "deploy_tooling_host_class": "app",
                "deploy_tooling_policy_variant": "standard",
                "deploy_tooling_policy_db_host": "10.20.1.20",
            },
        )
        # The slots are private and the play must not carry them, nor tenant data of any kind.
        self.assertNotIn("deploy_slot_keys_slots", play["vars"])
        for name in ("deploy_tooling", "deploy_slot_keys"):
            self.assertIn(name, self.listed["app1"])
        self.assertEqual(check(ROOT), [])

    # Safety class: the table is what decides the vars, not the playbook. With app1's row removed
    # the playbook that states class app is refused, so a play cannot name its own class.
    def test_app1_without_its_row_in_the_checker_table_is_refused(self) -> None:
        self.assertEqual(self._findings("R2 app1.yml"), [])
        with mock.patch.dict(HOST_PLAY_VARS, clear=False):
            del HOST_PLAY_VARS["app1"]
            self._assert_refused("app1", "vars must be exactly")

    # Safety class: demo1 is held off host_baseline and egress_nat by its own list in
    # host_roles/demo1.yml. Green first: the real playbook applies exactly the pull roles, then
    # broker_deploy and its build roles, and the real tree passes. Red: each of the two roles added
    # to the real playbook is refused by name, with demo1's list file deleted every applied role is,
    # and with broker_deploy's row removed from the list alone the real playbook is refused.
    def test_demo1_applies_only_its_build_roles(self) -> None:
        text = (ROOT / "ansible" / "playbooks" / "demo1.yml").read_text(encoding="utf-8")
        names = [Path(entry["role"]).name for entry in yaml.safe_load(text)[0]["roles"]]
        self.assertEqual(
            names,
            [
                "ansible_runtime",
                "pull_trigger",
                "host_inputs",
                "broker_deploy",
                "verdict_hop",
                "demo1_build",
                "demo1_egress_spool",
                "demo1_gate",
                "demo1_edge",
                "spool_path_account",
                "host_look",
                "owner_login_keys",
                "host_tls_identity",
                "node_exporter_public",
                "demo1_image_settle",
                "export_bundler",
            ],
        )
        # The account's read-back of the drain port needs the spool running, so it follows the role
        # that starts it.
        self.assertLess(names.index("demo1_egress_spool"), names.index("spool_path_account"))
        self.assertEqual(check(ROOT), [])
        for name in ("host_baseline", "egress_nat"):
            with self.subTest(role=name):
                self.assertNotIn(name, self.listed["demo1"], "the case is a role on demo1's list")
                path = self.ansible / "playbooks" / "demo1.yml"
                path.write_text(self.real["demo1"] + _entry(name), encoding="utf-8")
                self._assert_refused("demo1", f"role {name} is not on demo1's list")
        (self.ansible / "playbooks" / "demo1.yml").write_text(self.real["demo1"], encoding="utf-8")
        path = self.ansible / HOST_ROLES_DIR / "demo1.yml"
        self.assertTrue(path.is_file(), "the sabotage matched nothing")
        listed = path.read_text(encoding="utf-8")
        row = "- broker_deploy\n"
        self.assertIn(row, listed, "the sabotage matched nothing")
        path.write_text(listed.replace(row, "", 1), encoding="utf-8")
        self._assert_refused("demo1", "role broker_deploy is not on demo1's list")
        path.unlink()
        for name in (
            "broker_deploy",
            "demo1_build",
            "demo1_egress_spool",
            "spool_path_account",
            "host_tls_identity",
        ):
            with self.subTest(role=name, list="deleted"):
                self._assert_refused("demo1", f"role {name} is not on demo1's list")

    # Positive control: every role on a host's list, in the list's order and in reverse, passes.
    # Most of these roles have no directory on main, so a name with no role behind it passes too.
    # The loader is the one role whose place is fixed (R11): it goes first in every order.
    def test_every_listed_role_is_accepted_for_its_host(self) -> None:
        for host in ENROLLED:
            applied = _applied_roles(self.original[host])
            roles = [name for name in self.listed[host] if name not in applied]
            for order in (roles, list(reversed(roles)), roles[:1], roles[-1:]):
                first = sorted(order, key=lambda name: name != "host_inputs")
                with self.subTest(host=host, roles=first):
                    self._playbook(host, "".join(_entry(name) for name in first), bare=True)
                    self.assertEqual(check(self.root), [])

    # Rule: a role that is on no list is refused, on each host.
    def test_an_unlisted_role_is_refused(self) -> None:
        for host, name in (
            ("edge1", "made_up"),
            ("ops1", "signer_override"),
            ("app1", "x9"),
            ("db1", "made_up"),
            ("demo1", "made_up"),
        ):
            with self.subTest(host=host, role=name):
                self._playbook(host, _entry(name))
                self._assert_refused(host, f"role {name} is not on {host}'s list")

    # Rule: a listed role carrying anything beyond `role:` is refused, whatever the key.
    def test_a_listed_role_with_other_keys_is_refused(self) -> None:
        cases = (
            ("edge1", "monitoring_stack", "      vars:\n        pull_trigger_signers: [X]\n"),
            ("edge1", "host_baseline", "      vars:\n        harmless: 1\n"),
            ("ops1", "control_plane", "      tags: [never]\n"),
            ("ops1", "host_baseline", "      when: false\n"),
            ("app1", "website_app1", "      become: false\n"),
            ("app1", "deploy_tooling", "      environment:\n        A: b\n"),
            ("app1", "host_baseline", "      delegate_to: elsewhere\n"),
            ("db1", "db1_stack", "      vars:\n        db1_stack_exporter_password: x\n"),
            ("db1", "db1_grants", "      vars:\n        db1_grants_tenants: [x]\n"),
            ("db1", "db1_grants", "      when: false\n"),
            ("demo1", "demo1_build", "      vars:\n        demo1_build_slot_names: ['0']\n"),
            ("demo1", "demo1_egress_spool", "      when: false\n"),
        )
        for host, name, extra in cases:
            with self.subTest(host=host, role=name, extra=extra):
                self._playbook(host, _entry(name, extra))
                self._assert_refused(host, "must be only `role: ../roles/NAME`")

    # Rule: a role is named as `../roles/NAME`. Another spelling of any role is refused.
    def test_a_role_spelled_another_way_is_refused(self) -> None:
        spellings = (
            "    - host_baseline\n",
            "    - role: host_baseline\n",
            "    - role: ../roles/host_baseline/../pull_trigger\n",
            "    - role: ../roles/Host_Baseline\n",
            "    - role: /srv/roles/host_baseline\n",
            "    - role: ../roles/\n",
            "    - role: [../roles/host_baseline]\n",
            "    - name: ../roles/host_baseline\n",
            "    - 7\n",
        )
        for text in spellings:
            with self.subTest(text=text):
                self._playbook("ops1", text)
                self._assert_refused("ops1", "must be only `role: ../roles/NAME`")

    # Rule: the pull roles come first and in order. A swap, a listed role first, a missing
    # runtime entry and a changed runtime variable are each refused.
    def test_the_pull_roles_must_be_first_and_in_order(self) -> None:
        runtime = (
            "    - role: ../roles/ansible_runtime # noqa: role-name[path]\n"
            "      vars:\n"
            "        ansible_runtime_requirements_src: '{{ playbook_dir }}/../requirements.txt'\n"
        )
        trigger = "    - role: ../roles/pull_trigger # noqa: role-name[path]\n"
        head = "  roles:\n"
        for host in ENROLLED:
            text = self.original[host].replace(LOADER_ENTRY, "")
            body = text[text.index(head) + len(head) :]
            self.assertTrue(body.startswith(runtime + trigger), "the sabotage matched nothing")
            # The listed roles a host's playbook applies after the pull roles (ci_login on edge1).
            tail = body[len(runtime + trigger) :]
            variants = {
                "swapped": trigger + runtime + tail,
                "listed role first": _entry("host_baseline") + runtime + trigger + tail,
                "listed role between": runtime + _entry("host_baseline") + trigger + tail,
                "runtime missing": trigger + _entry("host_baseline") + tail,
                "runtime source changed": runtime.replace("/../requirements.txt", "/x.txt")
                + trigger
                + tail,
            }
            for name, new_roles in variants.items():
                with self.subTest(host=host, variant=name):
                    self._playbook(host, "")
                    path = self.ansible / "playbooks" / f"{host}.yml"
                    path.write_text(text.replace(body, new_roles), encoding="utf-8")
                    self._assert_refused(host, "roles must start with the runtime entry")
            with self.subTest(host=host, variant="trigger missing"):
                self._playbook(host, "")
                path = self.ansible / "playbooks" / f"{host}.yml"
                path.write_text(
                    text.replace(body, runtime + _entry("host_baseline") + tail), "utf-8"
                )
                everything = check(self.root)
                found = self._findings(f"R7 {host}.yml", everything) + self._findings(
                    f"R4 trust/{host}.yml", everything
                )
                self.assertTrue(found, everything)

    # Rule: the pull roles carry nothing. A trigger with a var, a tag or a when is refused.
    def test_the_trigger_carries_nothing(self) -> None:
        trigger = "    - role: ../roles/pull_trigger # noqa: role-name[path]\n"
        for host, extra in (
            ("edge1", "      tags: [never]\n"),
            ("ops1", "      when: false\n"),
            ("app1", "      vars:\n        harmless: 1\n"),
        ):
            with self.subTest(host=host, extra=extra):
                self._replace_in(host, trigger, trigger + extra)
                self._assert_refused(host, "roles must start with the runtime entry")

    # Rule: one play per host. A second play is refused whatever it holds, and so is no play.
    def test_a_second_play_is_refused(self) -> None:
        for host in ENROLLED:
            with self.subTest(host=host):
                self._playbook(host, SECOND_PLAY)
                self._assert_refused(host, "expected one play, found 2")
        self._playbook("edge1", "- name: Third\n  hosts: all\n  tasks: []\n" + SECOND_PLAY)
        self._assert_refused("edge1", "expected one play, found 3")

    # Rule: a play holds only the allowed keys. Every other key is refused by name, on each host,
    # because `tasks`, `post_tasks` and `handlers` can apply any role as root, and the rest can
    # change how the pinned play runs. The role in the snippets is on no host's list.
    def test_a_play_key_outside_the_allowed_set_is_refused(self) -> None:
        self.assertEqual(
            PLAY_KEYS,
            {"name", "hosts", "gather_facts", "vars", "vars_files", "pre_tasks", "roles"},
        )
        for host in ENROLLED:
            for key, text in EXTRA_PLAY_KEYS.items():
                # ops1 carries post_tasks by design, pinned to its one ending include by R2
                # (test_check_enrolment, the post_tasks cases), so this key is not refused there.
                if host == "ops1" and key == "post_tasks":
                    continue
                with self.subTest(host=host, key=key):
                    self.assertNotIn(key, PLAY_KEYS, "the case is an allowed key")
                    self._playbook(host, text)
                    self._assert_refused(host, f"play key {key} is not allowed")

    # Rule: the play's `vars` is exactly `enrolled_host: HOST`. Another variable is refused whether
    # it is plain, a templated lookup that runs a command on the controller, an `ansible_*`
    # setting, or an override of a listed role's variable.
    def test_a_variable_in_the_play_vars_is_refused(self) -> None:
        lookup = "\"{{ lookup('ansible.builtin.pipe', 'id') }}\""
        extras = {
            "plain": "    harmless: 1\n",
            "templated lookup": f"    ansible_python_interpreter: {lookup}\n",
            "ansible setting": "    ansible_connection: local\n",
            "role variable": "    ansible_runtime_requirements_src: /tmp/other.txt\n",
        }
        for host in ENROLLED:
            for kind, extra in extras.items():
                with self.subTest(host=host, kind=kind):
                    line = f"    enrolled_host: {host}\n"
                    self._replace_in(host, line, line + extra)
                    self._assert_refused(host, "vars must be exactly")

    # Rule: `vars` must also still hold the host name, and nothing else when it is empty or absent.
    def test_vars_without_the_host_name_is_refused(self) -> None:
        for host in ENROLLED:
            # The whole vars block, first line to vars_files, so every pinned value goes with it.
            text = self.original[host]
            line = text[text.index("  vars:\n") : text.index("  vars_files:\n")]
            for kind, new in (
                ("absent", ""),
                ("empty", "  vars: {}\n"),
                ("other", "  vars:\n    enrolled_host: x\n"),
            ):
                with self.subTest(host=host, kind=kind):
                    self._replace_in(host, line, new)
                    self._assert_refused(host, "vars must be exactly")

    # Rule: every refused key in the play gets its own finding.
    def test_each_refused_play_key_gets_its_own_finding(self) -> None:
        self._playbook("edge1", EXTRA_PLAY_KEYS["tasks"] + EXTRA_PLAY_KEYS["post_tasks"])
        findings = self._findings("R2 edge1.yml")
        for key in ("tasks", "post_tasks"):
            self.assertTrue(
                any(f"play key {key} is not allowed" in finding for finding in findings),
                findings,
            )

    # Rule: pre_tasks is exactly the refusal include then the signer include. No role loader or
    # task-file loader is added after them or put in place of either.
    def test_pre_tasks_cannot_carry_a_loader(self) -> None:
        for host in ENROLLED:
            for loader, body in LOADERS.items():
                with self.subTest(host=host, loader=loader, where="appended"):
                    extra = f"    - name: Extra\n      ansible.builtin.{loader}:{body}"
                    self._replace_in(host, SIGNER_LINE, SIGNER_LINE + extra)
                    self._assert_refused(host, "pre_tasks must be exactly")
                for old in (REFUSE_LINE, SIGNER_LINE):
                    with self.subTest(host=host, loader=loader, where="replacing", old=old):
                        self._replace_in(host, old, f"      ansible.builtin.{loader}:{body}")
                        self._assert_refused(host, "pre_tasks must be exactly")

    # Rule: a role on another host's list is refused. host_baseline is on several lists, so each
    # case uses a role that is on no list of the host it is added to.
    def test_a_role_on_another_hosts_list_is_refused(self) -> None:
        cases = (
            ("edge1", "db1_stack"),
            ("edge1", "tunnel_account"),
            ("ops1", "deploy_slot_keys"),
            ("ops1", "monitoring_stack"),
            ("app1", "breakglass_mint_host"),
            ("app1", "control_plane"),
            ("ops1", "db1_stack"),
            ("db1", "control_plane"),
            ("db1", "status_page"),
            ("demo1", "host_baseline"),
            ("demo1", "control_plane"),
        )
        for host, name in cases:
            with self.subTest(host=host, role=name):
                self.assertNotIn(name, self.listed[host], "the case is not another host's role")
                self._playbook(host, _entry(name))
                self._assert_refused(host, f"role {name} is not on {host}'s list")

    # Rule: the roles a real playbook applies after the pull roles are held to the list too. The
    # fixtures above cut the real file after pull_trigger, so this is the case that keeps the
    # real wired tail under test: the whole real file, plus one role from another host's list.
    def test_an_off_list_role_after_the_wired_roles_is_refused(self) -> None:
        cases = (("ops1", "tunnel_account"), ("edge1", "tunnel_account"), ("app1", "control_plane"))
        for host, name in cases:
            with self.subTest(host=host, role=name):
                self.assertNotIn(name, self.listed[host], "the case is not another host's role")
                for other, text in self.real.items():
                    (self.ansible / "playbooks" / f"{other}.yml").write_text(text, "utf-8")
                self.assertEqual(check(self.root), [], "the real playbooks must pass first")
                path = self.ansible / "playbooks" / f"{host}.yml"
                roles, ending = _split_ending(self.real[host])
                path.write_text(roles + _entry(name) + ending, encoding="utf-8")
                self._assert_refused(host, f"role {name} is not on {host}'s list")

    # Rule: a role is applied once. The pull roles are never listed, so they cannot be added back.
    def test_a_role_applied_twice_is_refused(self) -> None:
        self._playbook("edge1", _entry("host_baseline") + _entry("host_baseline"))
        self._assert_refused("edge1", "role host_baseline is applied twice")
        for name in ("pull_trigger", "ansible_runtime"):
            with self.subTest(role=name):
                self._playbook("ops1", _entry(name))
                self._assert_refused("ops1", f"role {name} is not on ops1's list")

    # Rule: a host with no entry in the list gets the pull roles and nothing else.
    def test_a_host_with_no_list_gets_only_the_pull_roles(self) -> None:
        trust = "---\npull_trigger_signers: []\n"
        # Built on app1, minus its owner_vars line: mx9 has no owner_vars file, and R2 would refuse
        # a copy that names owner_vars/mx9.yml. app1's pinned play vars come out too: mx9 has no
        # row in HOST_PLAY_VARS, so its vars must be exactly enrolled_host; this test is roles only.
        new = (
            self.original["app1"]
            .replace("    - '{{ playbook_dir }}/../owner_vars/app1.yml'\n", "")
            .replace(PINNED_PLAY_VARS["app1"], "")
            .replace("app1", "mx9")
        )
        for extra, passes in (("", True), (_entry("host_baseline"), False)):
            with self.subTest(extra=extra):
                (self.ansible / "playbooks" / "mx9.yml").write_text(new + extra, encoding="utf-8")
                (self.ansible / "trust" / "mx9.yml").write_text(trust, encoding="utf-8")
                found = self._findings("R2 mx9.yml")
                self.assertEqual(found == [], passes, found)

    # R9: the list directory must exist and each host's file be well formed, or that host gets no
    # role beyond the pull roles.
    def test_a_missing_list_directory_refuses_every_extra_role(self) -> None:
        shutil.rmtree(self.ansible / HOST_ROLES_DIR)
        self._playbook("edge1", _entry("host_baseline"))
        everything = check(self.root)
        self.assertTrue(any(f.startswith("R9") for f in everything), everything)
        self._assert_refused("edge1", "role host_baseline is not on edge1's list", everything)

    def test_a_host_with_no_list_file_gets_no_extra_role(self) -> None:
        (self.ansible / HOST_ROLES_DIR / "edge1.yml").unlink()
        self._playbook("edge1", _entry("host_baseline"))
        self._assert_refused("edge1", "role host_baseline is not on edge1's list")

    def test_a_malformed_list_file_is_refused(self) -> None:
        bad_files = (
            "host_baseline\n",
            "edge1: host_baseline\n",
            "[pull_trigger]\n",
            "[ansible_runtime, host_baseline]\n",
            "[host_baseline, host_baseline]\n",
            "['../roles/host_baseline']\n",
            "[Host_Baseline]\n",
            "[1]\n",
            "[host_baseline\n",
            "",
        )
        for text in bad_files:
            with self.subTest(text=text):
                self._list_file("edge1", text)
                self._playbook("edge1", _entry("host_baseline"))
                findings = check(self.root)
                self.assertTrue(any(f.startswith("R9") for f in findings), findings)
                self._assert_refused("edge1", "role host_baseline is not on edge1's list", findings)

    def test_a_list_file_with_a_bad_host_name_or_a_stray_file_is_refused(self) -> None:
        for name in ("Edgex.yml", "edge-1.yml", "edge1.yaml", "notes.txt"):
            with self.subTest(name=name):
                (self.ansible / HOST_ROLES_DIR / name).write_text(
                    "- host_baseline\n", encoding="utf-8"
                )
                self.assertTrue(any(f.startswith("R9") for f in check(self.root)))
                (self.ansible / HOST_ROLES_DIR / name).unlink()

    # Control: one bad host in the list does not take the others' lists with it.
    def test_one_bad_entry_does_not_refuse_another_hosts_roles(self) -> None:
        self._list_file("edge1", "[pull_trigger]\n")
        self._list_file("ops1", "[control_plane]\n")
        self._playbook("ops1", _entry("control_plane"))
        everything = check(self.root)
        self.assertEqual(self._findings("R2 ops1.yml", everything), [])
        self.assertTrue(any(f.startswith("R9") for f in everything), everything)

    # The scan that no role sets the trust settings still runs on a role named in a list.
    def test_a_listed_role_that_sets_the_signers_is_still_refused(self) -> None:
        self._playbook("edge1", _entry("host_baseline"))
        self.assertEqual(check(self.root), [])
        task = self.ansible / "roles" / "host_baseline" / "tasks" / "extra.yml"
        task.write_text(
            "---\n- name: Trust a key\n  ansible.builtin.set_fact:\n"
            "    pull_trigger_signers: [ATTACKERFPR]\n",
            encoding="utf-8",
        )
        findings = check(self.root)
        self.assertTrue(
            any(f.startswith("R6 ansible/roles/host_baseline/tasks/extra.yml") for f in findings),
            findings,
        )


if __name__ == "__main__":
    unittest.main()
