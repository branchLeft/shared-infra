"""Tests that the host_inputs loader, its per-host rows and the host role lists agree.

See test_host_inputs_registry.comments.md, block 1.
"""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]
from check_enrolment import (
    HOST_ROLES_DIR,
    PROTECTED_KEYS,
    PULL_ROLES,
    ROOT,
    read_host_roles_raw,
)

LOADER = "host_inputs"
ROW_VAR = "host_inputs_required_by_host"
OPTIONAL_VAR = "host_inputs_optional_by_host"
ESCROW_VAR = "host_inputs_escrow_by_host"
# The only escrow class an input may carry today (the owner's ruling of 18 Dec 2026).
# A class added later is an edit here.
ESCROW_ALLOWED = frozenset(("all",))
SET_TASK_PREFIX = "Set each input"
VALUE_EXPRESSION = "{{{{ host_inputs_doc['{key}'] | default(omit) }}}}"
# Keys that make a task skippable, ignorable, or re-routable. None may appear on any task. A
# loop is not one: the stat of the directories above the file loops over a constant list, and
# an empty loop leaves every directory unconfirmed, which the next task refuses.
FORBIDDEN_TASK_KEYS = frozenset(
    (
        "when",
        "ignore_errors",
        "ignore_unreachable",
        "failed_when",
        "changed_when",
        "tags",
        "check_mode",
        "delegate_to",
        "run_once",
    )
)
# The modules whose result carries the file's content or a value taken from it.
HIDING_MODULES = frozenset(("ansible.builtin.slurp", "ansible.builtin.set_fact"))
CHECK_MODULES = frozenset(("ansible.builtin.assert", "ansible.builtin.fail"))
# The role's own scratch names start with this; an input never may.
INTERNAL_PREFIX = "host_inputs_"


def _mapping(value: object) -> dict[str, object]:
    if isinstance(value, dict):
        return {str(key): item for key, item in value.items()}
    return {}


def _names(value: object) -> list[str]:
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _read(path: Path) -> object:
    if not path.is_file():
        return None
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _flatten(tasks: object) -> list[dict[str, object]]:
    """Every task of a task list, with the tasks inside block, rescue and always after it."""
    flat: list[dict[str, object]] = []
    if not isinstance(tasks, list):
        return flat
    for entry in tasks:
        task = _mapping(entry)
        flat.append(task)
        for section in ("block", "rescue", "always"):
            flat.extend(_flatten(task.get(section)))
    return flat


def _module(task: dict[str, object]) -> str:
    for key in task:
        if key.startswith("ansible.builtin."):
            return key
    return ""


def rows_of(ansible: Path) -> dict[str, list[str]]:
    doc = _mapping(_read(ansible / "roles" / LOADER / "vars" / "main.yml"))
    return {host: _names(names) for host, names in _mapping(doc.get(ROW_VAR)).items()}


def optional_of(ansible: Path) -> dict[str, list[str]]:
    """The inputs of each host's row that the file may leave out."""
    doc = _mapping(_read(ansible / "roles" / LOADER / "vars" / "main.yml"))
    return {host: _names(names) for host, names in _mapping(doc.get(OPTIONAL_VAR)).items()}


def escrow_of(ansible: Path) -> dict[str, dict[str, object]]:
    """The escrow class of each row input, by host and name. Values are kept as written."""
    doc = _mapping(_read(ansible / "roles" / LOADER / "vars" / "main.yml"))
    return {host: _mapping(classes) for host, classes in _mapping(doc.get(ESCROW_VAR)).items()}


def _top_tasks(ansible: Path) -> list[dict[str, object]]:
    doc = _read(ansible / "roles" / LOADER / "tasks" / "main.yml")
    return [_mapping(entry) for entry in doc] if isinstance(doc, list) else []


def _is_input_task(task: dict[str, object]) -> bool:
    keys = _mapping(task.get("ansible.builtin.set_fact"))
    return any(not key.startswith(INTERNAL_PREFIX) for key in keys)


def _required_options(ansible: Path, role: str) -> dict[str, bool]:
    """The options of a role's main entry point, each True when required and with no default.
    A role with no directory yet has none."""
    spec = _mapping(_read(ansible / "roles" / role / "meta" / "argument_specs.yml"))
    options = _mapping(_mapping(_mapping(spec.get("argument_specs")).get("main")).get("options"))
    defaults = _mapping(_read(ansible / "roles" / role / "defaults" / "main.yml"))
    found: dict[str, bool] = {}
    for name, raw in options.items():
        option = _mapping(raw)
        found[name] = (
            option.get("required") is True and "default" not in option and name not in defaults
        )
    return found


def _declared_without_default(ansible: Path, role: str, name: str) -> bool:
    """The role's main entry point declares the option, required or not, and gives it no default."""
    spec = _mapping(_read(ansible / "roles" / role / "meta" / "argument_specs.yml"))
    options = _mapping(_mapping(_mapping(spec.get("argument_specs")).get("main")).get("options"))
    defaults = _mapping(_read(ansible / "roles" / role / "defaults" / "main.yml"))
    return name in options and "default" not in _mapping(options[name]) and name not in defaults


def _declared_with_default(ansible: Path, role: str, name: str) -> bool:
    spec = _mapping(_read(ansible / "roles" / role / "meta" / "argument_specs.yml"))
    options = _mapping(_mapping(_mapping(spec.get("argument_specs")).get("main")).get("options"))
    defaults = _mapping(_read(ansible / "roles" / role / "defaults" / "main.yml"))
    return name in defaults or "default" in _mapping(options.get(name))


def _declares(ansible: Path, role: str, name: str) -> bool:
    """Does the role's main entry point declare the option?"""
    spec = _mapping(_read(ansible / "roles" / role / "meta" / "argument_specs.yml"))
    options = _mapping(_mapping(_mapping(spec.get("argument_specs")).get("main")).get("options"))
    return name in options


def _check_optional(
    rows: dict[str, list[str]], optional: dict[str, list[str]], findings: list[str]
) -> None:
    """An optional input is a name of the same host's row, listed once, on a host with a row."""
    for host, names in sorted(optional.items()):
        label = f"optional {host}"
        if host not in rows:
            findings.append(f"{label}: the host has no row in {ROW_VAR}")
            continue
        if not names or len(set(names)) != len(names):
            findings.append(f"{label}: must be a non-empty list of distinct names")
        for name in names:
            if name not in rows[host]:
                findings.append(f"{label}: {name} is not in the host's row")


def _check_escrow(
    rows: dict[str, list[str]], escrow: dict[str, dict[str, object]], findings: list[str]
) -> None:
    """Every row input carries an escrow class, the allowed one, and nothing else is classed."""
    for host, names in sorted(rows.items()):
        classes = escrow.get(host, {})
        for name in names:
            if name not in classes:
                findings.append(f"escrow {host}: {name} has no escrow class in {ESCROW_VAR}")
            elif classes[name] not in ESCROW_ALLOWED:
                findings.append(
                    f"escrow {host}: {name} has escrow class {classes[name]!r}, not allowed"
                )
        for name in classes:
            if name not in names:
                findings.append(f"escrow {host}: {name} is classed but is not in the host's row")
    for host in sorted(escrow):
        if host not in rows:
            findings.append(f"escrow {host}: the host has no row in {ROW_VAR}")


def _check_rows(
    ansible: Path,
    rows: dict[str, list[str]],
    optional: dict[str, list[str]],
    findings: list[str],
) -> None:
    host_roles = read_host_roles_raw(ansible)
    for host, names in sorted(rows.items()):
        label = f"row {host}"
        if not names or len(set(names)) != len(names):
            findings.append(f"{label}: must be a non-empty list of distinct names")
        listed = _names(host_roles.get(host))
        if LOADER not in listed:
            findings.append(
                f"{label}: {LOADER} is not on {host}'s list in {HOST_ROLES_DIR}/{host}.yml"
            )
        for name in names:
            if name in PROTECTED_KEYS or name.startswith(INTERNAL_PREFIX):
                findings.append(f"{label}: {name} is a protected or internal name")
            required = [
                r for r in listed if r != LOADER and _required_options(ansible, r).get(name)
            ]
            if name in optional.get(host, []):
                # An absent optional input leaves its role's argument unset, so the role must not
                # require it (its argument spec would stop the whole play) but must declare it,
                # and the role's own guard refuses when its switch is on (the role's tests).
                declared = [r for r in listed if r != LOADER and _declares(ansible, r, name)]
                if not declared:
                    findings.append(
                        f"{label}: {name} is optional but no role on {host}'s list declares it"
                    )
                for role in required:
                    findings.append(
                        f"{label}: {name} is optional but role {role} requires it,"
                        " so the play would stop when it is absent"
                    )
            elif not required and not any(
                _declared_without_default(ansible, r, name) for r in listed if r != LOADER
            ):
                # A row name is a row-required input (the loader stops the run when it is absent),
                # so a role on the list may take it as an argument that is optional in its spec: the
                # role then receives the value on every run, and the row keeps it required. Only an
                # argument no role on the list declares at all is refused here.
                findings.append(
                    f"{label}: {name} is not a required argument, without a default, "
                    f"of any role on {host}'s list"
                )
            for role in listed:
                if role != LOADER and _declared_with_default(ansible, role, name):
                    findings.append(f"{label}: role {role} gives {name} a default (ANS-16)")
        playbook = _mapping_list(_read(ansible / "playbooks" / f"{host}.yml"))
        applied = [Path(str(entry.get("role", entry))).name for entry in playbook]
        if LOADER not in applied:
            findings.append(f"{label}: playbooks/{host}.yml does not apply {LOADER}")
        elif set(applied[: applied.index(LOADER)]) - PULL_ROLES:
            findings.append(f"{label}: playbooks/{host}.yml applies a role before {LOADER}")


def _mapping_list(doc: object) -> list[dict[str, object]]:
    """The role entries of the one play of a host playbook."""
    plays = doc if isinstance(doc, list) else []
    roles = _mapping(plays[0]).get("roles") if plays else None
    return [_mapping(entry) for entry in roles] if isinstance(roles, list) else []


def _check_set_task(
    tasks: list[dict[str, object]], rows: dict[str, list[str]], findings: list[str]
) -> None:
    setters = [task for task in tasks if _is_input_task(task)]
    if len(setters) != 1 or not str(setters[0].get("name", "")).startswith(SET_TASK_PREFIX):
        findings.append(f"tasks: want exactly one input task, named '{SET_TASK_PREFIX}...'")
        return
    keys = {
        key: value
        for key, value in _mapping(setters[0]["ansible.builtin.set_fact"]).items()
        if not key.startswith(INTERNAL_PREFIX)
    }
    wanted = sorted({name for names in rows.values() for name in names})
    if sorted(keys) != wanted:
        findings.append(f"tasks: the input task sets {sorted(keys)}, the rows name {wanted}")
    for key, value in keys.items():
        if value != VALUE_EXPRESSION.format(key=key):
            findings.append(f"tasks: the value of {key} must be exactly the loader's expression")
    index = tasks.index(setters[0])
    after = tasks[index + 1 :]
    if any(
        bool(CHECK_MODULES & set(task))
        or "block" in task
        or _module(task) != "ansible.builtin.set_fact"
        or _is_input_task(task)
        for task in after
    ):
        findings.append("tasks: only the clearing of the loader's own facts may follow the inputs")
    if not any(CHECK_MODULES & set(task) for task in tasks[:index]):
        findings.append("tasks: no check comes before the inputs are set")


def _check_tasks(ansible: Path, findings: list[str]) -> None:
    for task in _flatten(_read(ansible / "roles" / LOADER / "tasks" / "main.yml")):
        name = str(task.get("name", "?"))
        for key in sorted(FORBIDDEN_TASK_KEYS & set(task)):
            findings.append(f"tasks: '{name}' has {key}, which could skip or ignore it")
        if _module(task) in HIDING_MODULES and not (
            task.get("no_log") is True and task.get("diff") is False
        ):
            findings.append(f"tasks: '{name}' must have no_log: true and diff: false")


def problems(ansible: Path) -> list[str]:
    """Every way the loader, its rows and the host lists disagree. Empty when they agree."""
    findings: list[str] = []
    rows = rows_of(ansible)
    if not rows:
        findings.append(f"vars/main.yml: {ROW_VAR} holds no host")
    optional = optional_of(ansible)
    _check_optional(rows, optional, findings)
    _check_escrow(rows, escrow_of(ansible), findings)
    _check_rows(ansible, rows, optional, findings)
    _check_set_task(_top_tasks(ansible), rows, findings)
    _check_tasks(ansible, findings)
    return findings


class RealTree(unittest.TestCase):
    def test_the_loader_the_rows_and_the_host_lists_agree(self) -> None:
        self.assertEqual(problems(ROOT / "ansible"), [])

    def test_the_rows_name_the_edge1_edget_ops1_db1_app1_appt1_and_dbt1_inputs(self) -> None:
        # Pinned, so that an edit which changed a row and the loader together still shows.
        self.assertEqual(
            rows_of(ROOT / "ansible"),
            {
                "edge1": [
                    "monitoring_stack_smtp_username",
                    "monitoring_stack_smtp_password",
                    "monitoring_stack_healthchecks_ping_url",
                    "monitoring_stack_alert_recipient_email",
                    "monitoring_stack_mailhost_ping_url",
                    "monitoring_stack_grafana_admin_password",
                    "monitoring_stack_snds_data_url",
                    "ntfy_pager_pager_token",
                    "ntfy_pager_watcher_token",
                    "ntfy_pager_owner_password_hash",
                    "ntfy_pager_machine_password_hash",
                    "ntfy_pager_mx1_token",
                    "ci_jump_user",
                ],
                "edget": ["ci_jump_user", "ci_jump_spool_user"],
                "ops1": [
                    "backup_worker_db_host",
                    "backup_worker_db_user",
                    "backup_worker_db_password",
                    "backup_worker_db_ca_pem",
                    "backup_worker_bucket",
                    "backup_worker_s3_endpoint",
                    "backup_worker_s3_region",
                    "backup_worker_s3_access_key_id",
                    "backup_worker_s3_secret_access_key",
                    "backup_worker_tenants",
                    "backup_restore_state_copy_recipient",
                    "backup_restore_state_copy_dest_access_key_id",
                    "backup_restore_state_copy_estate_bucket",
                    "backup_restore_state_copy_estate_endpoint",
                    "backup_restore_state_copy_estate_region",
                    "backup_restore_state_copy_estate_access_key_id",
                    "backup_restore_state_copy_tenant_bucket",
                    "backup_restore_state_copy_tenant_endpoint",
                    "backup_restore_state_copy_tenant_region",
                    "backup_restore_state_copy_tenant_access_key_id",
                    "control_plane_portal_support_smtp_password",
                    "control_plane_trial_invitees",
                    "control_plane_identity_owner_login",
                    "control_plane_portal_alpha_owner_subject",
                    "provisioning_controller_host_edge1_jump_user",
                    "provisioning_controller_host_edget_jump_user",
                    "provisioning_controller_host_demo_tenant_owner_email",
                    "ring_controller_host_ledger_writer_key",
                    "binlog_pull_db_host",
                    "binlog_pull_db_user",
                    "binlog_pull_db_ca_pem",
                    "control_plane_frontdoor_problem_email",
                    "mail_collector_complaints_url",
                    "mail_collector_complaints_sweego_host",
                ],
                "db1": [
                    "db1_stack_exporter_password",
                    "db1_grants_tenants",
                    "db1_grants_ops1_host",
                ],
                "app1": [
                    "website_app1_smtp_host",
                    "website_app1_smtp_port",
                    "website_app1_smtp_user",
                    "website_app1_smtp_password",
                    "deploy_slot_keys_slots",
                    "wedding_website_app1_mail_from",
                    "wedding_website_app1_contact_email",
                    "wedding_website_app1_smtp_password",
                    "wedding_website_app1_s3_access_key_id",
                    "wedding_website_app1_s3_secret_access_key",
                    "wedding_website_app1_gate_secret",
                    "wedding_website_app1_legacy_auth_secret",
                ],
                "appt1": ["tenant_entry_key", "tenant_entry_from", "tenant_entry_bind_address"],
                "dbt1": [
                    "db_t1_tenant_entry_controller_key",
                    "db_t1_tenant_entry_controller_address",
                ],
                "mx1": ["mx1_abuse_page_token"],
                "demo1": [
                    "broker_deploy_owner_due_diligence_email",
                    "export_bundler_controller_key",
                ],
            },
        )

    def test_the_optional_inputs_are_pinned_per_host(
        self,
    ) -> None:
        # Pinned: an input the file may leave out is a role that runs without it, so each
        # addition is a decision that shows here. Every other input is required.
        self.assertEqual(
            optional_of(ROOT / "ansible"),
            {
                "app1": [
                    "wedding_website_app1_mail_from",
                    "wedding_website_app1_contact_email",
                    "wedding_website_app1_smtp_password",
                    "wedding_website_app1_s3_access_key_id",
                    "wedding_website_app1_s3_secret_access_key",
                    "wedding_website_app1_gate_secret",
                    "wedding_website_app1_legacy_auth_secret",
                ],
                "edge1": ["ntfy_pager_mx1_token", "ci_jump_user"],
                "ops1": [
                    "control_plane_portal_support_smtp_password",
                    "control_plane_trial_invitees",
                    "control_plane_identity_owner_login",
                    "control_plane_portal_alpha_owner_subject",
                    "provisioning_controller_host_edge1_jump_user",
                    "provisioning_controller_host_edget_jump_user",
                    "provisioning_controller_host_demo_tenant_owner_email",
                    "ring_controller_host_ledger_writer_key",
                    "binlog_pull_db_host",
                    "binlog_pull_db_user",
                    "binlog_pull_db_ca_pem",
                    "control_plane_frontdoor_problem_email",
                    "mail_collector_complaints_url",
                    "mail_collector_complaints_sweego_host",
                ],
                "edget": ["ci_jump_user", "ci_jump_spool_user"],
                "mx1": ["mx1_abuse_page_token"],
                "demo1": [
                    "broker_deploy_owner_due_diligence_email",
                    "export_bundler_controller_key",
                ],
            },
        )

    def test_app1_applies_the_loader_then_the_website_role_and_the_deploy_roles(self) -> None:
        # See test_host_inputs_registry.comments.md, block 2.
        playbook = _mapping_list(_read(ROOT / "ansible" / "playbooks" / "app1.yml"))
        applied = [Path(str(entry.get("role", entry))).name for entry in playbook]
        self.assertEqual(
            applied,
            [
                "ansible_runtime",
                "pull_trigger",
                LOADER,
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

    def test_the_secrets_typed_on_two_hosts_are_exactly_the_named_hand_copies(self) -> None:
        # A name on two hosts' rows is a value typed twice by hand. The two named copies are
        # listed here; a new one fails until it is named. ci_jump_user is typed on edge1 and edget.
        # The mail host's token is typed on edge1 and on mx1 under two names, the same value.
        rows = rows_of(ROOT / "ansible")
        hosts_by_name: dict[str, list[str]] = {}
        for host, names in rows.items():
            for name in names:
                hosts_by_name.setdefault(name, []).append(host)
        shared = {name: sorted(hosts) for name, hosts in hosts_by_name.items() if len(hosts) > 1}
        self.assertEqual(shared, {"ci_jump_user": ["edge1", "edget"]})
        self.assertIn("ntfy_pager_mx1_token", rows["edge1"])
        self.assertIn("mx1_abuse_page_token", rows["mx1"])


class Mutations(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.ansible = Path(temp.name) / "ansible"
        real = ROOT / "ansible"
        leave_out = shutil.ignore_patterns("molecule", "tests", "files", "templates")
        for role in (
            LOADER,
            "db1_stack",
            "db1_grants",
            "db1_backup_timers",
            "tunnel_account",
            "ci_jump",
            "control_plane",
            "website_app1",
            "publicpress_website_app1",
            "wedding_website_app1",
            "deploy_tooling",
            "deploy_slot_keys",
            "monitoring_stack",
            "ntfy_pager",
            "node_exporter",
            "exporters_and_collectors",
            "nextcloud_stack",
            "backup_worker",
            "backup_restore",
            "binlog_pull",
            "tenant_onboarding",
            "tenant_entry",
            "db_t1",
            "db_t1_tenant_entry",
            "mx1_abuse_page",
            "broker_deploy",
            "broker_tunnel_client",
            "export_bundler",
            "provisioning_controller_host",
            "ring_controller_host",
            "health_collector_host",
            "mail_collector",
        ):
            shutil.copytree(real / "roles" / role, self.ansible / "roles" / role, ignore=leave_out)
        (self.ansible / "checks").mkdir()
        shutil.copytree(real / HOST_ROLES_DIR, self.ansible / HOST_ROLES_DIR)
        (self.ansible / "playbooks").mkdir()
        for host in ("db1", "app1", "edge1", "edget", "ops1", "appt1", "dbt1", "mx1", "demo1"):
            shutil.copy(
                real / "playbooks" / f"{host}.yml", self.ansible / "playbooks" / f"{host}.yml"
            )

    def _edit(self, relative: str, old: str, new: str) -> None:
        path = self.ansible / relative
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text, f"the mutation matched nothing in {relative}")
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    def _expect(self, fragment: str) -> None:
        found = problems(self.ansible)
        self.assertTrue(any(fragment in finding for finding in found), (fragment, found))

    def test_the_copy_passes_before_any_mutation(self) -> None:
        self.assertEqual(problems(self.ansible), [])

    def test_a_key_set_by_the_loader_with_no_row_is_found(self) -> None:
        self._edit(
            "roles/host_inputs/tasks/main.yml",
            "    db1_grants_ops1_host: ",
            "    control_plane_master_key: \"{{ host_inputs_doc['control_plane_master_key']"
            ' | default(omit) }}"\n    db1_grants_ops1_host: ',
        )
        self._expect("the input task sets")

    def test_a_row_name_the_loader_does_not_set_is_found(self) -> None:
        self._edit(
            "roles/host_inputs/vars/main.yml",
            "    - db1_grants_ops1_host\n",
            "    - db1_grants_ops1_host\n    - db1_backup_extra\n",
        )
        self._expect("the input task sets")

    def test_a_row_name_that_is_no_roles_required_argument_is_found(self) -> None:
        self._edit(
            "roles/host_inputs/vars/main.yml",
            "    - db1_stack_exporter_password\n",
            "    - db1_stack_exporter_passwrod\n",
        )
        self._expect("db1_stack_exporter_passwrod is not a required argument")

    def test_a_default_in_a_roles_defaults_file_is_found(self) -> None:
        path = self.ansible / "roles" / "db1_grants" / "defaults" / "main.yml"
        path.write_text("db1_grants_ops1_host: 192.0.2.1\n", encoding="utf-8")
        self._expect("role db1_grants gives db1_grants_ops1_host a default")
        self._expect("db1_grants_ops1_host is not a required argument")

    def test_a_default_in_a_roles_argument_spec_is_found(self) -> None:
        self._edit(
            "roles/db1_stack/meta/argument_specs.yml",
            "        required: true\n        no_log: true\n",
            "        required: true\n        no_log: true\n        default: changeme\n",
        )
        self._expect("role db1_stack gives db1_stack_exporter_password a default")

    def test_a_default_given_to_the_jump_accounts_name_is_found(self) -> None:
        path = self.ansible / "roles" / "ci_jump" / "defaults" / "main.yml"
        path.write_text(path.read_text(encoding="utf-8") + "ci_jump_user: ''\n", encoding="utf-8")
        self._expect("role ci_jump gives ci_jump_user a default")

    def test_an_optional_name_that_is_not_in_the_hosts_row_is_found(self) -> None:
        self._edit(
            "roles/host_inputs/vars/main.yml",
            "  edge1:\n    - ntfy_pager_mx1_token\n    - ci_jump_user\n  edget:",
            "  edge1:\n    - ntfy_pager_mx1_token\n    - ci_jump_user\n"
            "    - monitoring_stack_smtp_password_x\n  edget:",
        )
        self._expect("monitoring_stack_smtp_password_x is not in the host's row")

    def test_an_optional_host_with_no_row_is_found(self) -> None:
        self._edit(
            "roles/host_inputs/vars/main.yml",
            "  edget:\n    - ci_jump_user\n    - ci_jump_spool_user\n"
            "  mx1:\n    - mx1_abuse_page_token\n\n# A value",
            "  edget:\n    - ci_jump_user\n    - ci_jump_spool_user\n"
            "  mx1:\n    - mx1_abuse_page_token\n  app2:\n    - ci_jump_user\n\n# A value",
        )
        self._expect("optional app2: the host has no row")

    def test_an_optional_name_that_a_role_requires_is_found(self) -> None:
        # An optional input absent from the file leaves the argument unset; a role that requires
        # it would stop the play, so the plan would fail the way the missing key did.
        self._edit(
            "roles/host_inputs/vars/main.yml",
            "  edget:\n    - ci_jump_user\n    - ci_jump_spool_user\n"
            "  mx1:\n    - mx1_abuse_page_token\n\n# A value",
            "  edget:\n    - ci_jump_user\n    - ci_jump_spool_user\n"
            "  mx1:\n    - mx1_abuse_page_token\n"
            "  db1:\n    - db1_stack_exporter_password\n\n# A value",
        )
        self._expect("db1_stack_exporter_password is optional but role db1_stack requires it")

    def test_an_optional_name_that_no_role_declares_is_found(self) -> None:
        self._edit(
            "roles/ci_jump/meta/argument_specs.yml",
            "      ci_jump_user:\n",
            "      ci_jump_user_renamed:\n",
        )
        self._expect("ci_jump_user is optional but no role on edge1's list declares it")

    def test_a_row_input_with_no_escrow_class_is_found(self) -> None:
        self._edit(
            "roles/host_inputs/vars/main.yml",
            "    db1_grants_ops1_host: all\n",
            "",
        )
        self._expect("escrow db1: db1_grants_ops1_host has no escrow class")

    def test_an_escrow_class_other_than_all_is_found(self) -> None:
        self._edit(
            "roles/host_inputs/vars/main.yml",
            "    db1_grants_ops1_host: all\n",
            "    db1_grants_ops1_host: none\n",
        )
        self._expect("escrow db1: db1_grants_ops1_host has escrow class 'none'")

    def test_a_protected_name_in_a_row_is_found(self) -> None:
        self._edit(
            "roles/host_inputs/vars/main.yml",
            "    - db1_grants_ops1_host\n",
            "    - db1_grants_ops1_host\n    - pull_trigger_signers\n",
        )
        self._expect("pull_trigger_signers is a protected or internal name")

    def test_a_host_with_a_row_but_no_loader_on_its_list_is_found(self) -> None:
        self._edit("checks/host_roles/db1.yml", "- host_inputs\n", "")
        self._expect("host_inputs is not on db1's list")

    def test_app1_with_a_row_but_no_loader_on_its_list_is_found(self) -> None:
        self._edit("checks/host_roles/app1.yml", "- host_inputs\n", "")
        self._expect("host_inputs is not on app1's list")

    def test_an_app1_row_name_that_is_no_roles_required_argument_is_found(self) -> None:
        self._edit(
            "roles/host_inputs/vars/main.yml",
            "    - website_app1_smtp_password\n",
            "    - website_app1_smtp_passwrod\n",
        )
        self._expect("website_app1_smtp_passwrod is not a required argument")

    def test_a_default_for_the_website_roles_smtp_port_is_found(self) -> None:
        path = self.ansible / "roles" / "website_app1" / "defaults" / "main.yml"
        path.write_text(
            path.read_text(encoding="utf-8") + "website_app1_smtp_port: '25'\n", encoding="utf-8"
        )
        self._expect("role website_app1 gives website_app1_smtp_port a default")

    def test_the_website_role_applied_before_the_loader_on_app1_is_found(self) -> None:
        self._edit(
            "playbooks/app1.yml",
            "    - role: ../roles/host_inputs # noqa: role-name[path]\n",
            "    - role: ../roles/website_app1 # noqa: role-name[path]\n"
            "    - role: ../roles/host_inputs # noqa: role-name[path]\n",
        )
        self._expect("playbooks/app1.yml applies a role before host_inputs")

    def test_an_app1_input_the_loader_sets_with_no_row_is_found(self) -> None:
        self._edit("roles/host_inputs/vars/main.yml", "    - website_app1_smtp_user\n", "")
        self._expect("the input task sets")

    # Safety class: the deploy slots are private (tenant stack names and public keys), so the loader
    # is their only route onto a pulled host. Red with the name taken from app1's row while the
    # loader still sets it, green with the row as it is.
    def test_the_deploy_slots_dropped_from_app1s_row_are_found(self) -> None:
        self._edit("roles/host_inputs/vars/main.yml", "    - deploy_slot_keys_slots\n", "")
        self._expect("the input task sets")

    def test_a_misspelt_deploy_slots_name_in_app1s_row_is_found(self) -> None:
        self._edit(
            "roles/host_inputs/vars/main.yml",
            "    - deploy_slot_keys_slots\n",
            "    - deploy_slot_keys_slotz\n",
        )
        self._expect("deploy_slot_keys_slotz is not a required argument")

    def test_a_default_for_the_deploy_slots_is_found(self) -> None:
        path = self.ansible / "roles" / "deploy_slot_keys" / "defaults" / "main.yml"
        path.write_text("deploy_slot_keys_slots: []\n", encoding="utf-8")
        self._expect("role deploy_slot_keys gives deploy_slot_keys_slots a default")

    def test_the_deploy_slots_role_applied_before_the_loader_on_app1_is_found(self) -> None:
        self._edit(
            "playbooks/app1.yml",
            "    - role: ../roles/host_inputs # noqa: role-name[path]\n",
            "    - role: ../roles/deploy_slot_keys # noqa: role-name[path]\n"
            "    - role: ../roles/host_inputs # noqa: role-name[path]\n",
        )
        self._expect("playbooks/app1.yml applies a role before host_inputs")

    # Safety class (secrets): the ops1 and edge1 rows are the whole of what their files may hold.
    # Each is red when a key is dropped from the row or a role is applied ahead of the loader, and
    # green on the real tree (test_the_copy_passes_before_any_mutation).
    def test_an_ops1_input_the_loader_sets_with_no_row_is_found(self) -> None:
        self._edit("roles/host_inputs/vars/main.yml", "    - backup_worker_db_password\n", "")
        self._expect("the input task sets")

    def test_an_edge1_input_the_loader_sets_with_no_row_is_found(self) -> None:
        self._edit("roles/host_inputs/vars/main.yml", "    - ntfy_pager_pager_token\n", "")
        self._expect("the input task sets")

    def test_an_ops1_row_name_that_is_no_roles_required_argument_is_found(self) -> None:
        self._edit(
            "roles/host_inputs/vars/main.yml",
            "    - backup_restore_state_copy_recipient\n",
            "    - backup_restore_state_copy_recipeint\n",
        )
        self._expect("backup_restore_state_copy_recipeint is not a required argument")

    def test_a_default_for_an_edge1_input_is_found(self) -> None:
        path = self.ansible / "roles" / "monitoring_stack" / "defaults" / "main.yml"
        path.write_text("---\nmonitoring_stack_smtp_password: x\n", encoding="utf-8")
        self._expect("role monitoring_stack gives monitoring_stack_smtp_password a default")

    def test_ops1_with_a_row_but_no_loader_on_its_list_is_found(self) -> None:
        self._edit("checks/host_roles/ops1.yml", "- host_inputs\n", "")
        self._expect("host_inputs is not on ops1's list")

    def test_a_backup_role_applied_before_the_loader_on_ops1_is_found(self) -> None:
        self._edit(
            "playbooks/ops1.yml",
            "    - role: ../roles/host_inputs # noqa: role-name[path]\n",
            "    - role: ../roles/backup_worker # noqa: role-name[path]\n"
            "    - role: ../roles/host_inputs # noqa: role-name[path]\n",
        )
        self._expect("playbooks/ops1.yml applies a role before host_inputs")

    def test_the_monitoring_stack_applied_before_the_loader_on_edge1_is_found(self) -> None:
        self._edit(
            "playbooks/edge1.yml",
            "    - role: ../roles/host_inputs # noqa: role-name[path]\n",
            "    - role: ../roles/monitoring_stack # noqa: role-name[path]\n"
            "    - role: ../roles/host_inputs # noqa: role-name[path]\n",
        )
        self._expect("playbooks/edge1.yml applies a role before host_inputs")

    def test_a_host_playbook_that_does_not_apply_the_loader_is_found(self) -> None:
        self._edit(
            "playbooks/db1.yml", "    - role: ../roles/host_inputs # noqa: role-name[path]\n", ""
        )
        self._expect("playbooks/db1.yml does not apply host_inputs")

    def test_a_role_applied_before_the_loader_is_found(self) -> None:
        self._edit(
            "playbooks/db1.yml",
            "    - role: ../roles/host_inputs # noqa: role-name[path]\n",
            "    - role: ../roles/db1_stack # noqa: role-name[path]\n"
            "    - role: ../roles/host_inputs # noqa: role-name[path]\n",
        )
        self._expect("applies a role before host_inputs")

    def test_a_when_on_a_task_is_found(self) -> None:
        self._edit(
            "roles/host_inputs/tasks/main.yml",
            "- name: Refuse a file that is not one JSON object\n",
            "- name: Refuse a file that is not one JSON object\n  when: false\n",
        )
        self._expect("has when, which could skip or ignore it")

    def test_an_ignored_failure_in_the_block_is_found(self) -> None:
        self._edit(
            "roles/host_inputs/tasks/main.yml",
            "    - name: Parse the file (no value is shown)\n",
            "    - name: Parse the file (no value is shown)\n      ignore_errors: true\n",
        )
        self._expect("has ignore_errors")

    def test_a_task_that_shows_the_content_is_found(self) -> None:
        self._edit(
            "roles/host_inputs/tasks/main.yml",
            "        host_inputs_doc: '{{ (host_inputs_raw.content | b64decode | from_json) "
            "if host_inputs_file_stat.stat.exists | default(false) else {} }}'\n"
            "      no_log: true\n",
            "        host_inputs_doc: '{{ (host_inputs_raw.content | b64decode | from_json) "
            "if host_inputs_file_stat.stat.exists | default(false) else {} }}'\n",
        )
        self._expect("'Parse the file (no value is shown)' must have no_log: true")

    def test_a_check_after_the_inputs_are_set_is_found(self) -> None:
        path = self.ansible / "roles" / LOADER / "tasks" / "main.yml"
        path.write_text(
            path.read_text(encoding="utf-8")
            + "\n- name: A late check\n  ansible.builtin.assert:\n    that:\n      - true\n",
            encoding="utf-8",
        )
        self._expect("only the clearing of the loader's own facts may follow the inputs")

    def test_a_value_expression_that_is_not_the_loaders_is_found(self) -> None:
        self._edit(
            "roles/host_inputs/tasks/main.yml",
            "{{ host_inputs_doc['db1_grants_tenants'] | default(omit) }}",
            "{{ host_inputs_doc['db1_grants_tenants'] | default([]) }}",
        )
        self._expect("the value of db1_grants_tenants must be exactly the loader's expression")


if __name__ == "__main__":
    unittest.main()
