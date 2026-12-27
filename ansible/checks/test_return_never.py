"""Tests for the never-list and the rules that go with it (return_never.py, return_never.json).

The real list is read for its shape. The rules for a guarded role, a never file, a kernel or a
database task, a stateful service and the commit trailer are tested on throwaway repositories
and on text, with a list written for the test. Each rule is broken in a copy and the assertion
that guards it is shown to turn red (``SabotageRules``). See risk_class.md, "The never-list".
"""

from __future__ import annotations

import json
import re
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import cast
from unittest import mock

import return_never
import risk_class
from return_never import (
    GUARDED,
    NEVER,
    ORDINARY,
    NeverListError,
    RoleEntry,
    compose_reason,
    file_is_never,
    file_reason,
    glob_pattern,
    load_never,
    meta_reason,
    task_reason,
    trailer_malformed,
    trailer_never,
)
from risk_class import (
    EMPTY,
    NEVER_PATH,
    PROOF,
    REPO_ROOT,
    UNPROVABLE,
    Outside,
    Rules,
    content_refusals,
    decide,
    load_rules,
    verdict,
)
from test_risk_class import LIST_TEXT, NEVER_TEXT, Repository

REAL = load_never(NEVER_TEXT)
ROLES = REPO_ROOT / "ansible" / "roles"
ROLE = "ansible/roles/guarded"
TRAILER = "Return: never"
STATEFUL_COMPOSE = (
    "services:\n"
    "  web:\n"
    "    image: web:1\n"
    "    volumes:\n"
    "      - ./static:/srv\n"
    "  db:\n"
    "    image: db:1\n"
    "    volumes:\n"
    "      - data:/var/lib/db\n"
    "volumes:\n"
    "  data:\n"
)


def _entry(**fields: object) -> dict[str, object]:
    """Return one never-list role entry as a document, with the named fields replaced."""
    entry: dict[str, object] = {"class": GUARDED, "kind": "store", "why": "a test role"}
    entry.update(fields)
    return entry


def _glob(glob: str, kind: str = "store") -> dict[str, str]:
    return {"glob": glob, "kind": kind, "why": "a test glob"}


def never_text(**roles: dict[str, object]) -> str:
    """Return the real never-list text with test roles added."""
    document: dict[str, object] = json.loads(NEVER_TEXT)
    existing = cast("dict[str, object]", document["roles"])
    document["roles"] = {**existing, **roles}
    return json.dumps(document)


GUARDED_ROLE = _entry(
    provable=[_glob("templates/**"), _glob("tasks/*.yml"), _glob("files/**")],
    never=[_glob("files/*.pub", "key")],
    services={"web": "stateless", "db": "stateful"},
)


def rules_with(**roles: dict[str, object]) -> Rules:
    """Return the real rules with the test roles added to the never-list."""
    return load_rules(LIST_TEXT, never_text(**roles))


def _repo(rules_text: str) -> Repository:
    """Return a throwaway repository whose never-list is ``rules_text``."""
    repo = Repository()
    repo.commit({NEVER_PATH: rules_text})
    return repo


class RealNeverList(unittest.TestCase):
    def test_every_role_it_names_exists(self) -> None:
        missing = sorted(role for role in REAL.roles if not (ROLES / role).is_dir())
        self.assertEqual([], missing)

    def test_every_role_is_classed_once_and_has_a_kind_and_a_reason(self) -> None:
        for role, entry in REAL.roles.items():
            with self.subTest(role=role):
                self.assertIn(entry.cls, (NEVER, GUARDED, ORDINARY))
                self.assertTrue(entry.why.strip())
                self.assertIn(entry.kind, return_never.KINDS)

    def test_a_role_named_twice_is_refused(self) -> None:
        entry = json.dumps({"class": "never", "kind": "store", "why": "x"})
        text = NEVER_TEXT.replace(
            '"roles": {', f'"roles": {{ "ci_jump": {entry}, "ci_jump": {entry}, ', 1
        )
        with self.assertRaises(NeverListError):
            load_never(text)

    def test_every_never_file_it_names_matches_a_file_of_its_role(self) -> None:
        for role, entry in REAL.roles.items():
            files = [
                path.relative_to(ROLES / role).as_posix()
                for path in (ROLES / role).rglob("*")
                if path.is_file()
            ]
            for named in (*entry.never, *entry.provable):
                with self.subTest(role=role, glob=named.glob):
                    pattern = glob_pattern(named.glob)
                    self.assertTrue(any(pattern.match(name) for name in files))

    def test_the_two_controller_roles_name_their_key_files(self) -> None:
        keys = {
            "provisioning_controller_host": "library/provisioning_controller_host_ssh_key.py",
            "ring_controller_host": "library/ring_controller_host_record_key.py",
        }
        for role, path in keys.items():
            with self.subTest(role=role):
                self.assertIn(path, [named.glob for named in REAL.roles[role].never])
                self.assertIn(REAL.roles[role].cls, (NEVER, GUARDED))
                self.assertTrue(file_is_never(REAL.roles[role], path))

    def test_mx1_stack_is_a_never_role(self) -> None:
        self.assertEqual(NEVER, REAL.roles["mx1_stack"].cls)
        self.assertEqual("store", REAL.roles["mx1_stack"].kind)

    def test_the_trailer_is_return_never(self) -> None:
        self.assertEqual(TRAILER, REAL.trailer)

    def test_a_key_file_cannot_be_listed_provable(self) -> None:
        with self.assertRaises(NeverListError):
            load_never(never_text(g=_entry(provable=[_glob("files/*.pub", "key")])))


META = ("meta/argument_specs.yml", "meta/main.yml")
# Every file the real never-list lists provable, role by role. A change to the list that adds or
# drops one is a change to this table, so the owner reads it in the diff of two files.
RELAXED: dict[str, tuple[str, ...]] = {
    "breakglass_grant_host": META,
    "ci_jump": META,
    "ci_login": META,
    "ci_step_login": META,
    "deploy_slot_keys": META,
    "demo1_build": META,
    "tenant_scrape_tunnel": META,
    "tunnel_account": META,
    "export_bundler": ("tasks/_inputs.yml", *META),
    "spool_path_account": ("library/spool_path_listener_check.py", *META),
    "host_baseline": META,
    "host_look": ("tasks/_hostkey.yml", *META),
    "deploy_tooling": ("tasks/_watch.yml", "tasks/_path_checks.yml", *META),
    "control_plane": ("files/provisioning/README.md", *META),
    "monitoring_stack": (
        "library/monitoring_stack_envfile_digest.py",
        "library/monitoring_stack_envfile_keys.py",
        *META,
    ),
    "ring_controller_host": ("handlers/main.yml", *META),
    "provisioning_controller_host": ("handlers/main.yml", *META),
    "storage_gateway": (
        "files/storage-gateway-probe.timer",
        "files/storage_gateway_probe.py",
        *META,
    ),
}
# What the owner's strict readings keep refused, file by file: stores and what writes them,
# schema and migrations, volumes; keys, signer trust and anything that makes or selects a key; the
# kernel firewall and NAT; the trigger and its units; the edge; the firewall-policy program; the
# image prune; the mail stack; the control plane's tasks and Compose files.
STRICT: tuple[tuple[str, str], ...] = (
    # Put back after review: each gates, watches or can undo something the hosts rest on.
    ("host_baseline", "files/20auto-upgrades"),
    ("host_baseline", "tasks/_journal_retention.yml"),
    ("host_baseline", "templates/journald-retention.conf.j2"),
    ("deploy_tooling", "library/deploy_tooling_chain.py"),
    ("deploy_tooling", "library/branchleft_docker_user_watch.py"),
    ("deploy_tooling", "templates/branchleft-docker-user-watch.service.j2"),
    ("deploy_tooling", "templates/branchleft-docker-user-watch.timer.j2"),
    ("control_plane", "library/control_plane_preflight.py"),
    ("provisioning_controller_host", "files/provisioning-controller.timer"),
    ("provisioning_controller_host", "files/provisioning-controller.path"),
    ("provisioning_controller_host", "files/provisioning-controller-relay.path"),
    ("ring_controller_host", "files/ring-controller.timer"),
    ("storage_gateway", "files/storage-gateway-probe.service"),
    ("control_plane", "tasks/main.yml"),
    ("control_plane", "vars/main.yml"),
    ("control_plane", "defaults/main.yml"),
    ("control_plane", "handlers/main.yml"),
    ("control_plane", "files/stack"),
    ("control_plane", "files/reload_hba.sh"),
    ("control_plane", "files/provisioning/seed.json"),
    ("control_plane", "files/branchleft_docker_user_policy.py"),
    ("control_plane", "files/branchleft-docker-user-policy.service"),
    ("deploy_tooling", "files/branchleft_docker_user_policy.py"),
    ("deploy_tooling", "files/branchleft-docker-user-policy.service"),
    ("deploy_tooling", "tasks/_isolation.yml"),
    ("deploy_tooling", "tasks/main.yml"),
    ("deploy_tooling", "handlers/main.yml"),
    ("deploy_tooling", "vars/main.yml"),
    ("deploy_tooling", "defaults/main.yml"),
    ("host_baseline", "files/01-branchleft-hardening.conf"),
    ("host_baseline", "files/branchleft-docker-image-prune.service"),
    ("host_baseline", "files/branchleft-docker-image-prune.timer"),
    ("host_baseline", "files/docker.asc"),
    ("host_baseline", "files/51branchleft-unattended-origins"),
    ("host_baseline", "tasks/_ssh.yml"),
    ("host_baseline", "tasks/_docker.yml"),
    ("host_baseline", "tasks/_docker_image_prune.yml"),
    ("host_baseline", "tasks/_updates_fail2ban.yml"),
    ("host_baseline", "tasks/main.yml"),
    ("host_baseline", "templates/docker.list.j2"),
    ("host_baseline", "templates/jail.local.j2"),
    ("host_baseline", "vars/main.yml"),
    ("host_baseline", "defaults/main.yml"),
    ("host_baseline", "handlers/main.yml"),
    ("host_look", "tasks/main.yml"),
    ("host_look", "tasks/_keys.yml"),
    ("host_look", "tasks/_account.yml"),
    ("host_look", "vars/main.yml"),
    ("ring_controller_host", "files/ring-controller.service"),
    ("ring_controller_host", "templates/ring-controller.env.j2"),
    ("ring_controller_host", "defaults/main.yml"),
    ("ring_controller_host", "tasks/main.yml"),
    ("ring_controller_host", "vars/main.yml"),
    ("ring_controller_host", "library/ring_controller_host_record_key.py"),
    ("provisioning_controller_host", "files/provisioning-controller.service"),
    ("provisioning_controller_host", "files/provisioning-controller-relay.service"),
    ("provisioning_controller_host", "files/provisioning_controller_pass.py"),
    ("provisioning_controller_host", "templates/ssh_config.j2"),
    ("provisioning_controller_host", "templates/secrets.json.j2"),
    ("provisioning_controller_host", "tasks/main.yml"),
    ("monitoring_stack", "tasks/main.yml"),
    ("monitoring_stack", "vars/main.yml"),
    ("monitoring_stack", "files/stack"),
    ("monitoring_stack", "defaults/main.yml"),
    ("storage_gateway", "tasks/main.yml"),
    ("storage_gateway", "templates/storage-gateway.service.j2"),
    ("storage_gateway", "tasks/_listener_rule.yml"),
    ("db1_backup_timers", "files/ghost-platform/db/provision/branchleft-db-prune.service"),
    ("db1_backup_timers", "files/ghost-platform/db/provision/branchleft-db-prune.timer"),
    ("db1_backup_timers", "files/ghost-platform/db/provision/branchleft-db-dump.timer"),
    ("db1_stack", "templates/compose.yml.j2"),
    ("db_t1", "templates/compose.yml.j2"),
    ("nextcloud_stack", "files/stack"),
    ("mail_collector", "files/mail-collector.service"),
    ("export_bundler", "tasks/_entry.yml"),
    ("export_bundler", "tasks/_bundler.yml"),
    ("tunnel_account", "tasks/db1_key.yml"),
    ("tunnel_account", "tasks/_inputs.yml"),
    ("spool_path_account", "defaults/main.yml"),
)
# Refused whole, with no file listed provable.
WHOLE_NEVER = (
    "pull_trigger",
    "edge_stack",
    "mx1_stack",
    "control_plane_db",
    "ansible_runtime",
    "db1_stack",
    "db_t1",
    "db1_backup_timers",
    "nextcloud_stack",
    "mail_collector",
    "edge_firewall",
    "egress_nat",
    "safety_channel_key",
    "host_tls_identity",
    "tenant_mail_spool",
    "tenant_onboarding",
)
PAYLOAD = ("tasks", "handlers", "templates", "files", "defaults", "vars", "meta", "library")


def _files_of(role: str) -> list[str]:
    root = ROLES / role
    return sorted(
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if (path.is_file() or path.is_symlink()) and path.relative_to(root).parts[0] in PAYLOAD
    )


class RelaxedList(unittest.TestCase):
    """The first relaxation of the never-list, entry by entry."""

    def test_the_provable_files_are_exactly_the_ones_the_owner_read(self) -> None:
        listed = {
            role: tuple(named.glob for named in entry.provable)
            for role, entry in REAL.roles.items()
            if entry.provable
        }
        self.assertEqual(RELAXED, listed)

    def test_each_relaxed_role_is_guarded_so_a_new_file_is_never_until_listed(self) -> None:
        for role in RELAXED:
            with self.subTest(role=role):
                self.assertEqual(GUARDED, REAL.roles[role].cls)
                self.assertIsNotNone(file_is_never(REAL.roles[role], "tasks/a_new_file.yml"))

    def test_every_provable_glob_is_inert_and_names_one_file_that_exists(self) -> None:
        for role, entry in REAL.roles.items():
            for named in entry.provable:
                with self.subTest(role=role, glob=named.glob):
                    self.assertEqual("inert", named.kind)
                    self.assertNotIn("*", named.glob)
                    self.assertIn(named.glob, _files_of(role))
                    self.assertTrue(named.why.strip())

    def test_every_strict_refusal_still_holds(self) -> None:
        for role, relative in STRICT:
            with self.subTest(role=role, file=relative):
                self.assertTrue(
                    (ROLES / role / relative).exists() or (ROLES / role / relative).is_symlink(),
                    "the file is gone",
                )
                self.assertIsNotNone(file_is_never(REAL.roles[role], relative))

    def test_the_whole_never_roles_refuse_every_file_they_have(self) -> None:
        for role in WHOLE_NEVER:
            with self.subTest(role=role):
                self.assertEqual(NEVER, REAL.roles[role].cls)
                self.assertEqual((), REAL.roles[role].provable)
                for relative in _files_of(role):
                    self.assertIsNotNone(file_is_never(REAL.roles[role], relative), relative)

    def test_no_provable_file_carries_or_grants_a_key_or_a_login(self) -> None:
        for role, entry in REAL.roles.items():
            for named in entry.provable:
                if named.glob.startswith("meta/"):
                    continue
                with self.subTest(role=role, glob=named.glob):
                    text = (ROLES / role / named.glob).read_text(encoding="utf-8", errors="replace")
                    self.assertNotRegex(
                        text.lower(), r"authorized_keys|sudoers\.d|ssh-keygen|id_ed25519"
                    )

    def test_no_listed_role_declares_dependencies_in_its_metadata(self) -> None:
        for role in REAL.roles:
            meta = ROLES / role / "meta" / "main.yml"
            if meta.is_file():
                with self.subTest(role=role):
                    self.assertNotIn("dependencies", meta.read_text(encoding="utf-8"))

    def test_the_inert_kind_belongs_to_a_provable_glob_only(self) -> None:
        for entry in (
            _entry(kind="inert"),
            _entry(never=[_glob("files/x", "inert")]),
        ):
            with self.subTest(entry=entry), self.assertRaises(NeverListError):
                load_never(never_text(g=entry))
        load_never(never_text(g=_entry(provable=[_glob("files/x", "inert")])))


class FileClasses(unittest.TestCase):
    def _role(self, **fields: object) -> RoleEntry:
        return load_never(never_text(g=_entry(**fields))).roles["g"]

    def test_a_never_role_refuses_every_file(self) -> None:
        entry = self._role(**{"class": NEVER})
        for name in ("tasks/main.yml", "templates/x.j2", "files/a/b", "README.md"):
            with self.subTest(name=name):
                self.assertIsNotNone(file_is_never(entry, name))

    def test_a_new_file_in_a_guarded_role_is_never_until_it_is_listed(self) -> None:
        entry = self._role(provable=[_glob("templates/*.j2")])
        self.assertIsNone(file_is_never(entry, "templates/a.j2"))
        self.assertIsNotNone(file_is_never(entry, "templates/sub/a.j2"))
        self.assertIsNotNone(file_is_never(entry, "templates/new.conf"))
        self.assertIsNotNone(file_is_never(entry, "tasks/main.yml"))

    def test_a_never_glob_wins_over_a_provable_glob(self) -> None:
        entry = self._role(provable=[_glob("files/**")], never=[_glob("files/*.pub", "key")])
        self.assertIsNone(file_is_never(entry, "files/a.conf"))
        self.assertIn("never file", str(file_is_never(entry, "files/a.pub")))

    def test_an_ordinary_role_refuses_only_its_never_files(self) -> None:
        entry = self._role(**{"class": ORDINARY}, never=[_glob("files/keys.yml", "key")])
        self.assertIsNotNone(file_is_never(entry, "files/keys.yml"))
        self.assertIsNone(file_is_never(entry, "files/other.yml"))
        self.assertIsNone(file_is_never(entry, "tasks/main.yml"))

    def test_a_glob_star_stays_in_one_segment_and_a_double_star_does_not(self) -> None:
        self.assertIsNotNone(glob_pattern("files/*.conf").match("files/a.conf"))
        self.assertIsNone(glob_pattern("files/*.conf").match("files/a/b.conf"))
        self.assertIsNotNone(glob_pattern("files/**").match("files/a/b.conf"))
        self.assertIsNone(glob_pattern("files/a.conf").match("files/axconf"))


class GuardedRoleThroughTheClassifier(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = rules_with(guarded=GUARDED_ROLE)
        self.older = frozenset({"guarded"})

    def cls(self, *names: str) -> str:
        return verdict([f"{ROLE}/{name}" for name in names], self.rules, self.older).cls

    def test_a_listed_file_is_proof(self) -> None:
        self.assertEqual(PROOF, self.cls("templates/a.j2"))
        self.assertEqual(PROOF, self.cls("tasks/main.yml", "files/a.conf"))

    def test_a_new_file_nobody_listed_is_unprovable(self) -> None:
        self.assertEqual(UNPROVABLE, self.cls("defaults/main.yml"))
        self.assertEqual(UNPROVABLE, self.cls("templates/a.j2", "handlers/main.yml"))
        self.assertEqual(UNPROVABLE, self.cls("tasks/sub/deep.yml"))

    def test_a_never_file_is_unprovable_though_a_glob_lists_its_directory(self) -> None:
        self.assertEqual(UNPROVABLE, self.cls("files/key.pub"))

    def test_a_file_at_the_top_of_the_role_is_unprovable_as_in_every_role(self) -> None:
        self.assertEqual(UNPROVABLE, self.cls("pyproject.toml"))

    def test_a_reference_from_an_unlisted_file_is_unprovable_and_from_a_listed_one_proof(
        self,
    ) -> None:
        unlisted = risk_class._site_class(f"{ROLE}/defaults/x.yml", self.rules, ())  # noqa: SLF001
        listed = risk_class._site_class(f"{ROLE}/files/a.conf", self.rules, ())  # noqa: SLF001
        self.assertEqual(UNPROVABLE, unlisted)
        self.assertEqual(PROOF, listed)


class MetaRule(unittest.TestCase):
    """A changed meta/main.yml is never when ``dependencies:`` is at either commit."""

    def test_dependencies_at_either_commit_is_never(self) -> None:
        plain = "galaxy_info:\n  author: x\n"
        with_deps = plain + "dependencies:\n  - role: host_baseline\n"
        for older, newer in ((plain, with_deps), (with_deps, plain), (with_deps, with_deps)):
            with self.subTest(older=older, newer=newer):
                self.assertIn("dependencies", str(meta_reason(older, newer)))

    def test_a_meta_file_without_dependencies_is_not_never(self) -> None:
        plain = "galaxy_info:\n  author: x\n  description: the dependencies of nothing\n"
        self.assertIsNone(meta_reason(plain, plain))
        self.assertIsNone(meta_reason(None, plain))

    def test_only_meta_main_is_read(self) -> None:
        self.assertIsNone(file_reason(None, "meta/argument_specs.yml", None, "dependencies: x\n"))
        self.assertIsNotNone(file_reason(None, "meta/main.yml", None, "dependencies: []\n"))


class TaskRules(unittest.TestCase):
    def test_a_kernel_module_or_command_is_never(self) -> None:
        for text in (
            "- ansible.posix.sysctl:\n    name: x\n",
            "- ansible.builtin.command:\n    argv: [nft, list, ruleset]\n",
            "- ansible.builtin.shell: iptables -S\n",
            "- ansible.posix.mount:\n    path: /m\n",
        ):
            with self.subTest(text=text):
                self.assertIn("kernel", str(task_reason(None, text)))

    def test_a_database_module_or_command_is_never(self) -> None:
        for text in (
            "- community.mysql.mysql_user:\n    name: x\n",
            "- community.postgresql.postgresql_db:\n    name: x\n",
            "- mysql_db:\n    name: x\n",
            "- ansible.builtin.command: mysqldump --all\n",
            "- ansible.builtin.shell: psql -c 'select 1'\n",
        ):
            with self.subTest(text=text):
                self.assertIn("database", str(task_reason(None, text)))

    def test_the_older_version_counts_too(self) -> None:
        self.assertIsNotNone(task_reason("- ansible.posix.sysctl:\n    name: x\n", "- debug: {}\n"))

    def test_a_plain_task_and_a_comment_are_not_never(self) -> None:
        self.assertIsNone(task_reason("- debug:\n    msg: x\n", "- debug:\n    msg: y\n"))
        self.assertIsNone(task_reason(None, "# - ansible.posix.sysctl:\n- debug: {}\n"))

    def test_a_task_file_is_read_in_any_role_not_only_a_listed_one(self) -> None:
        self.assertIsNotNone(file_reason(None, "tasks/main.yml", None, "- mysql_db: {}\n"))
        self.assertIsNotNone(file_reason(None, "handlers/h.yml", None, "- mysql_db: {}\n"))
        self.assertIsNone(file_reason(None, "templates/a.j2", None, "- mysql_db: {}\n"))

    def test_a_database_task_in_an_unlisted_role_makes_the_release_unprovable(self) -> None:
        repo = Repository()
        base = repo.commit({"ansible/roles/website_app1/tasks/main.yml": "- debug: {}\n"})
        newer = repo.commit(
            {"ansible/roles/website_app1/tasks/main.yml": "- community.mysql.mysql_user: {}\n"}
        )
        found = decide(repo.root, base, newer)
        self.addCleanup(repo.temp.cleanup)
        self.assertEqual(UNPROVABLE, found.cls)
        self.assertIn("database", found.findings[0].rule)

    def test_a_kernel_task_in_a_guarded_role_is_refused_by_its_content(self) -> None:
        rules = rules_with(guarded=GUARDED_ROLE)
        repo = Repository()
        self.addCleanup(repo.temp.cleanup)
        path = f"{ROLE}/tasks/main.yml"
        base = repo.commit({path: "- debug: {}\n"})
        newer = repo.commit({path: "- ansible.posix.sysctl:\n    name: x\n"})
        refusals = content_refusals(repo.root, base, newer, [path], rules)
        self.assertIn("kernel", refusals[path])
        found = verdict([path], rules, frozenset({"guarded"}), Outside(refusals=refusals))
        self.assertEqual(UNPROVABLE, found.cls)
        clean = verdict([path], rules, frozenset({"guarded"}))
        self.assertEqual(PROOF, clean.cls)


class ComposeRules(unittest.TestCase):
    SERVICES = {"web": "stateless", "db": "stateful"}

    def reason(self, older: str, newer: str) -> str | None:
        return compose_reason(older, newer, self.SERVICES)

    def test_an_unchanged_file_is_not_never(self) -> None:
        self.assertIsNone(self.reason(STATEFUL_COMPOSE, STATEFUL_COMPOSE))

    def test_a_volumes_edit_is_never(self) -> None:
        for name, newer in {
            "a service volume": STATEFUL_COMPOSE.replace("./static:/srv", "./other:/srv"),
            "a service volume added": STATEFUL_COMPOSE.replace(
                "      - ./static:/srv\n", "      - ./static:/srv\n      - ./x:/y\n"
            ),
            "a named volume": STATEFUL_COMPOSE.replace("  data:\n", "  data:\n  more:\n"),
            "a volumes_from": STATEFUL_COMPOSE.replace(
                "    image: web:1\n", "    image: web:1\n    volumes_from: [db]\n"
            ),
        }.items():
            with self.subTest(name=name):
                self.assertIn("volumes", str(self.reason(STATEFUL_COMPOSE, newer)))

    def test_the_image_of_a_stateful_service_is_never(self) -> None:
        newer = STATEFUL_COMPOSE.replace("db:1", "db:2")
        self.assertIn("db", str(self.reason(STATEFUL_COMPOSE, newer)))

    def test_the_image_of_an_undeclared_service_counts_as_stateful(self) -> None:
        newer = STATEFUL_COMPOSE.replace("web:1", "web:2")
        self.assertIsNone(self.reason(STATEFUL_COMPOSE, newer))
        self.assertIn("web", str(compose_reason(STATEFUL_COMPOSE, newer, {"db": "stateful"})))
        self.assertIn("web", str(compose_reason(STATEFUL_COMPOSE, newer, {})))

    def test_a_new_undeclared_service_is_never_and_a_new_stateless_one_is_not(self) -> None:
        added = STATEFUL_COMPOSE.replace(
            "volumes:\n  data:", "  extra:\n    image: x:1\nvolumes:\n  data:"
        )
        self.assertIn("extra", str(self.reason(STATEFUL_COMPOSE, added)))
        declared = {**self.SERVICES, "extra": "stateless"}
        self.assertIsNone(compose_reason(STATEFUL_COMPOSE, added, declared))

    def test_a_template_with_a_control_tag_that_changed_is_never(self) -> None:
        older = "{% if x %}\nservices:\n  web:\n    image: a\n{% endif %}\n"
        self.assertIn("control tag", str(self.reason(older, older + "# more\n")))
        self.assertIsNone(self.reason(older, older))

    def test_a_template_without_a_control_tag_is_read_as_text(self) -> None:
        older = "services:\n  web:\n    image: '{{ web_image }}'\n"
        self.assertIsNone(self.reason(older, older.replace("web_image", "other_image")))
        self.assertIn("web", str(compose_reason(older, older.replace("web_image", "o"), {})))

    def test_only_a_role_with_an_entry_has_its_compose_files_read(self) -> None:
        older, newer = STATEFUL_COMPOSE, STATEFUL_COMPOSE.replace("db:1", "db:2")
        entry = load_never(never_text(guarded=GUARDED_ROLE)).roles["guarded"]
        self.assertIsNotNone(file_reason(entry, "files/compose.yml", older, newer))
        self.assertIsNotNone(file_reason(entry, "templates/compose.yml.j2", older, newer))
        self.assertIsNone(file_reason(None, "files/compose.yml", older, newer))
        self.assertIsNone(file_reason(entry, "files/other.yml", older, newer))

    def test_a_compose_edit_in_a_guarded_role_makes_the_release_unprovable(self) -> None:
        repo = _repo(never_text(guarded=GUARDED_ROLE))
        self.addCleanup(repo.temp.cleanup)
        path = f"{ROLE}/files/compose.yml"
        base = repo.commit({path: STATEFUL_COMPOSE, f"{ROLE}/tasks/main.yml": "- debug: {}\n"})
        harmless = repo.commit({f"{ROLE}/tasks/main.yml": "- debug: {msg: x}\n"})
        self.assertEqual(PROOF, decide(repo.root, base, harmless).cls)
        edit = repo.commit({path: STATEFUL_COMPOSE.replace("db:1", "db:2")})
        found = decide(repo.root, harmless, edit)
        self.assertEqual(UNPROVABLE, found.cls)
        self.assertIn("stateful service db", found.findings[0].rule)


class CommitTrailer(unittest.TestCase):
    def test_the_trailer_is_read_on_a_line_of_its_own(self) -> None:
        for log in (
            "subject\n\nbody\n\nReturn: never\n",
            "subject\n\nReturn:never",
            "subject\n\nReturn:   Never  \n",
            "Return: never\n\nmore text",
            "subject\r\n\r\nReturn: never\r\n",
        ):
            with self.subTest(log=log):
                self.assertTrue(trailer_never(log, TRAILER))

    def test_other_text_is_not_the_trailer(self) -> None:
        for log in (
            "subject\n\nbody\n",
            "subject\n\nReturn: always\n",
            "subject\n\nReturned: never\n",
            "subject\n\nPlease do not Return: never here\n",
            "subject\n\nReturn: never ever\n",
            "",
        ):
            with self.subTest(log=log):
                self.assertFalse(trailer_never(log, TRAILER))

    def test_a_line_that_is_nearly_the_trailer_is_malformed(self) -> None:
        for log in (
            "subject\n\nReturn: never ever\n",
            "subject\n\nReturn: never because it must stay\n",
            "subject\n\nReturn: never.\n",
            "subject\n\n  Return: Never, please\n",
        ):
            with self.subTest(log=log):
                self.assertTrue(trailer_malformed(log, TRAILER))
                self.assertFalse(trailer_never(log, TRAILER))

    def test_the_exact_trailer_and_other_text_are_not_malformed(self) -> None:
        for log in (
            "subject\n\nReturn: never\n",
            "subject\r\n\r\nReturn: never\r\n",
            "subject\n\nReturn: maybe\n",
            "subject\n\nReturned: never\n",
            "subject\n\nReturn: neverland\n",
            "",
        ):
            with self.subTest(log=log):
                self.assertFalse(trailer_malformed(log, TRAILER))

    def _range(self, message: str) -> tuple[Repository, str, str]:
        repo = Repository()
        self.addCleanup(repo.temp.cleanup)
        base = repo.commit({"ansible/roles/website_app1/templates/a.j2": "a"})
        path = repo.root / "ansible/roles/website_app1/templates/b.j2"
        path.write_text("b", encoding="utf-8")
        repo._git("add", "--", "ansible/roles/website_app1/templates/b.j2")  # noqa: SLF001
        repo._git("commit", "-q", "-m", message)  # noqa: SLF001
        return repo, base, repo._git("rev-parse", "HEAD")  # noqa: SLF001

    def test_a_commit_with_the_trailer_makes_a_proof_range_unprovable(self) -> None:
        repo, base, newer = self._range("a fix\n\nReturn: never")
        found = decide(repo.root, base, newer)
        self.assertEqual(UNPROVABLE, found.cls)
        self.assertIn("carries the trailer Return: never", found.findings[-1].rule)

    def test_a_malformed_trailer_makes_the_range_unprovable_and_says_so(self) -> None:
        repo, base, newer = self._range("a fix\n\nReturn: never because it must stay")
        found = decide(repo.root, base, newer)
        self.assertEqual(UNPROVABLE, found.cls)
        self.assertIn("is not exactly the trailer Return: never", found.findings[-1].rule)

    def test_a_trailer_with_a_carriage_return_is_the_trailer(self) -> None:
        repo, base, newer = self._range("a fix\r\n\r\nReturn: never\r\n")
        found = decide(repo.root, base, newer)
        self.assertEqual(UNPROVABLE, found.cls)
        self.assertIn("carries the trailer Return: never", found.findings[-1].rule)

    def test_a_range_without_the_trailer_is_judged_as_before(self) -> None:
        repo, base, newer = self._range("a change\n\nReturn: maybe")
        self.assertEqual(PROOF, decide(repo.root, base, newer).cls)

    def test_the_trailer_only_counts_inside_the_range(self) -> None:
        repo, _base, newer = self._range("a fix\n\nReturn: never")
        later = repo.commit({"ansible/roles/website_app1/templates/c.j2": "c"})
        self.assertEqual(PROOF, decide(repo.root, newer, later).cls)

    def test_the_trailer_makes_an_empty_range_unprovable_and_never_widens_one(self) -> None:
        repo = Repository()
        self.addCleanup(repo.temp.cleanup)
        base = repo.commit({})
        repo._git("commit", "-q", "--allow-empty", "-m", "docs\n\nReturn: never")  # noqa: SLF001
        newer = repo._git("rev-parse", "HEAD")  # noqa: SLF001
        self.assertEqual(UNPROVABLE, decide(repo.root, base, newer).cls)
        plain = repo.commit({"docs/x.md": "x"})
        self.assertEqual(EMPTY, decide(repo.root, newer, plain).cls)


class SabotageRules(unittest.TestCase):
    """Each rule is broken in turn: the assertion that guards it turns red naming the rule."""

    def assert_red(self, assertion: Callable[[], None], name: str) -> None:
        with self.assertRaises(AssertionError) as caught:
            assertion()
        self.assertIn(name, str(caught.exception))

    @staticmethod
    def guarded_new_file_is_never() -> None:
        rules = rules_with(guarded=GUARDED_ROLE)
        found = verdict([f"{ROLE}/defaults/main.yml"], rules, frozenset({"guarded"}))
        if found.cls != UNPROVABLE:
            message = "guarded rule: a new file in a guarded role is not never"
            raise AssertionError(message)

    @staticmethod
    def never_glob_beats_provable() -> None:
        rules = rules_with(guarded=GUARDED_ROLE)
        found = verdict([f"{ROLE}/files/key.pub"], rules, frozenset({"guarded"}))
        if found.cls != UNPROVABLE:
            message = "never glob rule: a never file listed under a provable glob is provable"
            raise AssertionError(message)

    @staticmethod
    def meta_dependencies_is_never() -> None:
        if meta_reason(None, "dependencies:\n  - role: x\n") is None:
            message = "meta rule: a meta/main.yml with dependencies is not never"
            raise AssertionError(message)

    @staticmethod
    def kernel_task_is_never() -> None:
        if task_reason(None, "- ansible.posix.sysctl:\n    name: x\n") is None:
            message = "kernel rule: a sysctl task is not never"
            raise AssertionError(message)

    @staticmethod
    def database_task_is_never() -> None:
        if task_reason(None, "- community.mysql.mysql_user: {}\n") is None:
            message = "database rule: a database module task is not never"
            raise AssertionError(message)

    @staticmethod
    def volumes_edit_is_never() -> None:
        newer = STATEFUL_COMPOSE.replace("./static:/srv", "./other:/srv")
        if compose_reason(STATEFUL_COMPOSE, newer, {"web": "stateless"}) is None:
            message = "volumes rule: a volumes edit is not never"
            raise AssertionError(message)

    @staticmethod
    def stateful_image_is_never() -> None:
        newer = STATEFUL_COMPOSE.replace("db:1", "db:2")
        if compose_reason(STATEFUL_COMPOSE, newer, {"web": "stateless"}) is None:
            message = "stateful image rule: the image of an undeclared service is not never"
            raise AssertionError(message)

    @staticmethod
    def trailer_is_read() -> None:
        if not trailer_never("a\n\nReturn: never\n", TRAILER):
            message = "trailer rule: the trailer is not read"
            raise AssertionError(message)

    @staticmethod
    def crlf_trailer_is_read() -> None:
        if not return_never.trailer_never("a\r\n\r\nReturn: never\r\n", TRAILER):
            message = "trailer rule: a trailer with a carriage return is not read"
            raise AssertionError(message)

    @staticmethod
    def malformed_trailer_is_found() -> None:
        if not return_never.trailer_malformed("a\n\nReturn: never ever\n", TRAILER):
            message = "malformed trailer rule: a nearly-trailer line is not found"
            raise AssertionError(message)

    def test_each_assertion_is_green_on_the_real_rules(self) -> None:
        for assertion in (
            self.crlf_trailer_is_read,
            self.malformed_trailer_is_found,
            self.guarded_new_file_is_never,
            self.never_glob_beats_provable,
            self.meta_dependencies_is_never,
            self.kernel_task_is_never,
            self.database_task_is_never,
            self.volumes_edit_is_never,
            self.stateful_image_is_never,
            self.trailer_is_read,
        ):
            with self.subTest(assertion=assertion.__name__):
                assertion()

    def test_a_guarded_role_that_lists_everything_provable_turns_the_guarded_assertion_red(
        self,
    ) -> None:
        def everything(entry: RoleEntry, relative: str) -> str | None:
            return file_is_never(entry, relative) if entry.cls == NEVER else None

        with mock.patch.object(return_never, "file_is_never", everything):
            self.assert_red(self.guarded_new_file_is_never, "guarded rule")

    def test_a_provable_glob_that_wins_turns_the_never_glob_assertion_red(self) -> None:
        def provable_first(entry: RoleEntry, relative: str) -> str | None:
            if entry.cls == GUARDED and any(
                glob_pattern(named.glob).match(relative) for named in entry.provable
            ):
                return None
            return file_is_never(entry, relative)

        with mock.patch.object(return_never, "file_is_never", provable_first):
            self.assert_red(self.never_glob_beats_provable, "never glob rule")

    def test_the_meta_rule_off_turns_its_assertion_red(self) -> None:
        with mock.patch.object(return_never, "DEPENDENCIES", re.compile(r"(?!)")):
            self.assert_red(self.meta_dependencies_is_never, "meta rule")

    def test_the_kernel_rule_off_turns_its_assertion_red(self) -> None:
        with mock.patch.object(return_never, "scan_task_text", return_value=(set(), set())):
            self.assert_red(self.kernel_task_is_never, "kernel rule")

    def test_the_database_rule_off_turns_its_assertion_red(self) -> None:
        with mock.patch.object(return_never, "DATABASE_MODULE_KEY", re.compile(r"(?!)")):
            self.assert_red(self.database_task_is_never, "database rule")

    def test_the_volumes_rule_off_turns_its_assertion_red(self) -> None:
        facts = return_never.compose_facts

        def blind(text: str) -> return_never.ComposeFacts:
            found = facts(text)
            found.volumes = {}
            return found

        with mock.patch.object(return_never, "compose_facts", blind):
            self.assert_red(self.volumes_edit_is_never, "volumes rule")

    def test_the_stateful_image_rule_off_turns_its_assertion_red(self) -> None:
        facts = return_never.compose_facts

        def blind(text: str) -> return_never.ComposeFacts:
            found = facts(text)
            found.images = {}
            return found

        with mock.patch.object(return_never, "compose_facts", blind):
            self.assert_red(self.stateful_image_is_never, "stateful image rule")

    def test_the_old_trailer_pattern_turns_the_carriage_return_assertion_red(self) -> None:
        def old(log: str, trailer: str) -> bool:
            key, _, value = trailer.partition(":")
            pattern = re.compile(
                rf"^{re.escape(key.strip())}[ \t]*:[ \t]*{re.escape(value.strip())}[ \t]*$",
                re.MULTILINE | re.IGNORECASE,
            )
            return pattern.search(log) is not None

        with mock.patch.object(return_never, "trailer_never", old):
            self.assert_red(self.crlf_trailer_is_read, "carriage return")

    def test_the_malformed_rule_off_turns_its_assertion_red(self) -> None:
        with mock.patch.object(return_never, "trailer_malformed", return_value=False):
            self.assert_red(self.malformed_trailer_is_found, "malformed trailer rule")

    def test_the_malformed_rule_off_turns_the_range_red(self) -> None:
        def malformed_range() -> None:
            repo = Repository()
            self.addCleanup(repo.temp.cleanup)
            base = repo.commit({})
            repo._git("commit", "-q", "--allow-empty", "-m", "x\n\nReturn: never but")  # noqa: SLF001
            newer = repo._git("rev-parse", "HEAD")  # noqa: SLF001
            if decide(repo.root, base, newer).cls != UNPROVABLE:
                message = "malformed trailer rule: a range with it is not unprovable"
                raise AssertionError(message)

        malformed_range()
        with mock.patch.object(return_never, "trailer_malformed", return_value=False):
            self.assert_red(malformed_range, "malformed trailer rule")

    def test_the_trailer_rule_off_turns_the_range_assertion_red(self) -> None:
        def repo_range() -> None:
            repo = Repository()
            self.addCleanup(repo.temp.cleanup)
            base = repo.commit({})
            repo._git("commit", "-q", "--allow-empty", "-m", "x\n\nReturn: never")  # noqa: SLF001
            newer = repo._git("rev-parse", "HEAD")  # noqa: SLF001
            if decide(repo.root, base, newer).cls != UNPROVABLE:
                message = "trailer rule: a range with the trailer is not unprovable"
                raise AssertionError(message)

        repo_range()
        with mock.patch.object(return_never, "range_trailer", return_value=None):
            self.assert_red(repo_range, "trailer rule")


class Reading(unittest.TestCase):
    def test_the_real_never_list_reads_on_disk(self) -> None:
        self.assertEqual(NEVER_TEXT, Path(REPO_ROOT / NEVER_PATH).read_text(encoding="utf-8"))
        self.assertGreater(len(REAL.roles), 40)


if __name__ == "__main__":
    unittest.main()
