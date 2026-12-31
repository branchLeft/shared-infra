"""Unit tests for the mail_reconcilers role's guards, read from the role's own files.

The container test proves what the steps do. These tests pin the structure it cannot see go
missing: the tags that keep a step off a plain apply and the tripwire that refuses a tag without
its confirmation, the closed table of credentials, the dry-run gate of the collector, the
preconditions on the root credential files, the no_log on every task that runs a program, and
the list of programs placed, which must stay off every file the mail host's stack role owns.
Each fails when the text it reads changes, so a sabotaged copy of the role goes red here too.
"""

import fnmatch
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import cast

from jinja2 import Environment, select_autoescape
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
REPO = ROLE.parents[2]
PROGRAMS = REPO / "mail" / "provision"
STEPS = ("configure", "mailboxes", "mint", "collector")
COLLECTOR = "67-provision-collector-submission-credential.sh"
PROBE = ROLE / "files" / "check_stalwart_bootstrap_mode.py"
ROWS = {
    "website": "60-provision-website-submission-credential.sh",
    "blog": "61-provision-blog-submission-credential.sh",
    "shim": "62-provision-shim-submission-credential.sh",
    "alerting": "64-provision-alerting-submission-credential.sh",
    "nextcloud": "66-provision-nextcloud-submission-credential.sh",
    "zitadel": "68-provision-zitadel-submission-credential.sh",
    "portal": "69-provision-portal-submission-credential.py",
    "wedding": "71-provision-wedding-submission-credential.py",
}
INSTALLED = (
    "configure_stalwart.py",
    "provision_mailboxes.py",
    "provision_sending_domain.py",
    "provision_website_submission_credential.py",
    "provision_zitadel_submission_credential.py",
    "provision_collector_submission_credential.py",
    "check_collector_sender_scope.py",
    "check_zitadel_sender_scope.py",
    "trigger_acme_renewal.py",
    "list_and_clear_blocked_ips.py",
    "40-configure-stalwart.sh",
    "50-provision-mailboxes.sh",
    *ROWS.values(),
    COLLECTOR,
)
# Every file the mail host's stack role owns. check_role_paths.py skips a destination that is a
# loop item, so it cannot stop this role writing one of them.
STACK_OWNED = (
    "30-deploy-stalwart.sh",
    "63-deploy-mailgun-shim.sh",
    "65-install-local-resolver.sh",
    "70-schedule-dnsbl-check.sh",
    "run-all.sh",
    "shim-compose.yml",
    "render_shim_env.py",
    "shim-env-contracts.json",
    "check_dnsbl_blocklist.py",
    "docker-compose.yml",
    "Caddyfile",
)
Task = dict[str, object]


def _load(path: Path) -> object:
    """Return the parsed YAML of a role file."""
    return cast(object, YAML(typ="safe").load(path.read_text(encoding="utf-8")))


RULE_CONDITIONS = (
    "mail_reconcilers_plan_program_stat.stat.exists",
    "mail_reconcilers_plan_program_stat.stat.isreg",
    "(mail_reconcilers_plan_program_stat.stat.pw_name | default('')) == 'root'",
    "(mail_reconcilers_plan_program_stat.stat.checksum | default('')) ==",
    "mail_reconcilers_plan_admin_stat.stat.exists",
    "mail_reconcilers_plan_admin_stat.stat.isreg",
    "(mail_reconcilers_plan_admin_stat.stat.pw_name | default('')) == 'root'",
    "mail_reconcilers_plan_admin_stat.stat.mode == '0600'",
)


def _tasks(name: str) -> list[Task]:
    """Return every task of a tasks file, with the tasks of its blocks, in file order."""
    found: list[Task] = []

    def walk(items: object) -> None:
        for item in items if isinstance(items, list) else []:
            if isinstance(item, dict):
                found.append(item)
                for key in ("block", "rescue", "always"):
                    walk(item.get(key))

    walk(_load(ROLE / "tasks" / name))
    return found


def _vars() -> dict[str, object]:
    """Return the role's constants."""
    return cast(dict[str, object], _load(ROLE / "vars" / "main.yml"))


def _text(name: str) -> str:
    """Return the text of a tasks file."""
    return (ROLE / "tasks" / name).read_text(encoding="utf-8")


def _module(task: Task) -> str:
    """Return the short module name a task uses, or an empty string."""
    return next(
        (k.rsplit(".", 1)[-1] for k in map(str, task) if k.startswith("ansible.builtin.")), ""
    )


def _args(task: Task, module: str) -> dict[str, object]:
    """Return the arguments a task gives the named built-in module."""
    return cast(dict[str, object], task[f"ansible.builtin.{module}"])


def _that(task: Task) -> list[str]:
    """Return the conditions of an assert task."""
    return cast(dict[str, list[str]], task["ansible.builtin.assert"])["that"]


def _assert_named(name: str, prefix: str) -> Task:
    """Return the one assert task of a tasks file whose name starts with the prefix."""
    found = [
        t for t in _tasks(name) if _module(t) == "assert" and str(t["name"]).startswith(prefix)
    ]
    if len(found) != 1:
        raise AssertionError(f"{len(found)} assert tasks in {name} start with {prefix!r}")
    return found[0]


def _holds(conditions: list[str], **context: object) -> bool:
    """Return whether every condition of an assert is true for the context, as Ansible reads them.

    The conditions are evaluated, not searched, so a test of one fails when its behaviour changes
    and passes when only its spelling does.
    """
    environment = Environment(autoescape=select_autoescape())
    return all(bool(environment.compile_expression(c)(**context)) for c in conditions)


def _all_tasks() -> list[tuple[str, Task]]:
    """Return every task of every tasks file, with the file it is in."""
    return [(p.name, t) for p in sorted((ROLE / "tasks").glob("*.yml")) for t in _tasks(p.name)]


class GuardTests(unittest.TestCase):
    def test_each_step_is_imported_with_the_never_tag_its_own_tag_and_its_own_condition(
        self,
    ) -> None:
        imports = {str(t["name"]): t for t in _tasks("main.yml") if _module(t) == "import_tasks"}
        for step in STEPS:
            task = imports[f"Guarded step {step}"]
            self.assertEqual(task["tags"], ["never", f"mail_reconcilers_{step}"], step)
            self.assertEqual(task["ansible.builtin.import_tasks"], f"_{step}.yml")
            self.assertEqual(task["when"], f"mail_reconcilers_step == '{step}'", step)
        self.assertEqual(_vars()["mail_reconcilers_step_ids"], list(STEPS))

    def test_the_tripwire_runs_on_any_step_tag_and_refuses_a_missing_wrong_or_unrequested_one(
        self,
    ) -> None:
        main = _tasks("main.yml")
        task = next(t for t in main if t.get("ansible.builtin.import_tasks") == "_tripwire.yml")
        self.assertEqual(task["tags"], ["never", *(f"mail_reconcilers_{s}" for s in STEPS)])
        self.assertNotIn("when", task)
        assertion = _tasks("_tripwire.yml")[0]
        self.assertEqual(
            _that(assertion),
            [
                "mail_reconcilers_step is string",
                "mail_reconcilers_step is match(mail_reconcilers_id_pattern)",
                "mail_reconcilers_step in mail_reconcilers_step_ids",
                "('mail_reconcilers_' ~ mail_reconcilers_step) in ansible_run_tags",
            ],
        )
        self.assertIn("REFUSED:", _text("_tripwire.yml"))

    def test_a_plain_apply_reaches_no_program_and_nothing_carries_the_always_tag(self) -> None:
        for task in _tasks("main.yml"):
            if _module(task) != "import_tasks":
                self.assertNotIn(_module(task), {"command", "shell", "raw", "script"}, task["name"])
                self.assertEqual(task.get("tags", []), [], task["name"])
        for name, task in _all_tasks():
            tags = task.get("tags", [])
            self.assertNotIn("always", tags if isinstance(tags, list) else [tags], name)


class CredentialTableTests(unittest.TestCase):
    def test_the_table_is_exactly_the_seven_credentials_and_every_wrapper_exists(self) -> None:
        table = cast(dict[str, str], _vars()["mail_reconcilers_credential_rows"])
        self.assertEqual(table, ROWS)
        for wrapper in table.values():
            self.assertTrue((PROGRAMS / wrapper).is_file(), wrapper)

    def test_the_spec_description_names_exactly_the_table_credentials(self) -> None:
        spec = cast(dict[str, object], _load(ROLE / "meta" / "argument_specs.yml"))
        main = cast(dict[str, object], cast(dict[str, object], spec["argument_specs"])["main"])
        options = cast(dict[str, dict[str, str]], main["options"])
        description = options["mail_reconcilers_credential"]["description"]
        segment = description.split("one of ", 1)[1].split(".", 1)[0]
        named = {word for word in re.findall(r"[a-z]+", segment) if word != "and"}
        table = cast(dict[str, str], _vars()["mail_reconcilers_credential_rows"])
        self.assertEqual(named, set(table))

    def test_mint_refuses_a_credential_outside_the_table_before_anything_else(self) -> None:
        first = _tasks("_mint.yml")[0]
        self.assertEqual(
            _that(first),
            [
                "mail_reconcilers_credential is string",
                "mail_reconcilers_credential is match(mail_reconcilers_id_pattern)",
                "mail_reconcilers_credential in mail_reconcilers_credential_rows",
            ],
        )
        self.assertIn("REFUSED:", str(first["ansible.builtin.assert"]))
        self.assertIn(
            "mail_reconcilers_credential_rows[mail_reconcilers_credential]", _text("_mint.yml")
        )


class CollectorGateTests(unittest.TestCase):
    def test_the_dry_run_comes_first_and_the_real_run_depends_on_it(self) -> None:
        tasks = _tasks("_collector.yml")
        self.assertEqual(
            [_module(t) for t in tasks], ["import_tasks", "command", "assert", "command", "assert"]
        )
        _, dry, gate, real, stored = tasks
        self.assertEqual(
            cast(dict[str, list[str]], dry["ansible.builtin.command"])["argv"][-1], "--dry-run"
        )
        self.assertIs(dry.get("check_mode"), False)
        self.assertEqual(
            _that(gate),
            [
                "mail_reconcilers_run.rc == 0",
                "'DRY RUN, nothing written' in mail_reconcilers_run.stdout",
            ],
        )
        self.assertNotIn("--dry-run", str(real))
        self.assertEqual(real["when"], "not ansible_check_mode")
        self.assertEqual(
            _that(stored),
            [
                "mail_reconcilers_run.rc == 0",
                "'sender scope stored' in mail_reconcilers_run.stdout",
            ],
        )
        self.assertIn("the collector dry run phase did not end clean", _text("_collector.yml"))
        self.assertIn("the collector real run phase did not store", _text("_collector.yml"))

    def test_collector_is_changed_only_by_a_line_that_reports_a_write(self) -> None:
        """The pattern is held to the program's own print lines: a reworded one turns this red."""
        pattern = re.compile(str(_vars()["mail_reconcilers_collector_write_pattern"]))
        program = (PROGRAMS / "provision_collector_submission_credential.py").read_text(
            encoding="utf-8"
        )
        prefix = "provision_collector_submission_credential: "
        for phrase in ("set ", "created the account ", "created the credential for "):
            self.assertIn(prefix + phrase, program, phrase)
        for line in (
            prefix + "set MtaStageMail.isSenderAllowed",
            prefix + "set MtaStageAuth.mustMatchSender",
            prefix + "created the account info@example.test",
            prefix + "created the credential for info@example.test, recorded under 'x'",
            prefix + "restarted stalwart to finish an earlier run's changes",
        ):
            self.assertIsNotNone(pattern.match(line), line)
        for line in (
            prefix + "credential already provisioned, no-op",
            prefix + "restarted stalwart to apply changes",
            prefix + "sender scope stored -- info@example.test may send only",
            prefix + "DRY RUN, nothing written; would change nothing",
        ):
            self.assertIsNone(pattern.match(line), line)
        self.assertIn("mail_reconcilers_collector_write_pattern", _text("_collector.yml"))


class PreconditionTests(unittest.TestCase):
    def test_every_step_checks_the_preconditions_before_it_runs_a_program(self) -> None:
        for step in STEPS:
            tasks = _tasks(f"_{step}.yml")
            at = next(i for i, t in enumerate(tasks) if _module(t) == "import_tasks")
            self.assertEqual(tasks[at]["ansible.builtin.import_tasks"], "_preconditions.yml", step)
            self.assertLess(at, next(i for i, t in enumerate(tasks) if _module(t) == "command"))

    def test_the_three_files_are_checked_without_following_a_link_and_the_admin_one_is_required(
        self,
    ) -> None:
        constants = _vars()
        self.assertEqual(
            constants["mail_reconcilers_admin_credentials"], "/root/.stalwart-admin-credentials"
        )
        self.assertEqual(
            constants["mail_reconcilers_service_credentials"], "/root/.stalwart-service-credentials"
        )
        self.assertEqual(
            constants["mail_reconcilers_mailbox_credentials"], "/root/.stalwart-mailbox-credentials"
        )
        self.assertEqual(
            [
                f["required"]
                for f in cast(
                    list[dict[str, object]], constants["mail_reconcilers_credential_files"]
                )
            ],
            [True, False, False],
        )
        stats = [t for t in _tasks("_preconditions.yml") if _module(t) == "stat"]
        self.assertEqual(len(stats), 2)
        for stat in stats:
            self.assertIs(cast(dict[str, object], stat["ansible.builtin.stat"])["follow"], False)

    def test_every_precondition_refuses_by_name(self) -> None:
        asserts = [t for t in _tasks("_preconditions.yml") if _module(t) == "assert"]
        self.assertEqual(len(asserts), 3)
        for task in asserts:
            fail_msg = cast(dict[str, str], task["ansible.builtin.assert"])["fail_msg"]
            self.assertTrue(fail_msg.startswith("REFUSED:"), task["name"])

    def test_a_credential_file_passes_only_when_it_is_what_the_programs_need(self) -> None:
        """The check is run, not read: a loosened mode or owner test that keeps its text fails."""
        conditions = _that(_assert_named("_preconditions.yml", "Refuse a credential file that is"))

        def verdict(required: bool, **stat: object) -> bool:
            item = {"stat": stat, "item": {"required": required}}
            return _holds(conditions, item=item)

        present = {"exists": True, "isreg": True, "pw_name": "root", "mode": "0600"}
        self.assertTrue(verdict(True, **present))
        self.assertTrue(verdict(False, **present))
        self.assertFalse(verdict(True, exists=False))
        self.assertTrue(verdict(False, exists=False))
        for wrong in (
            {"mode": "0644"},
            {"mode": "0640"},
            {"mode": "0660"},
            {"mode": "0666"},
            {"mode": "0700"},
            {"mode": "0400"},
            {"mode": "0000"},
            {"isreg": False},
            {"pw_name": "nobody"},
            {"pw_name": "rootless"},
        ):
            for required in (True, False):
                self.assertFalse(verdict(required, **{**present, **wrong}), (wrong, required))
        self.assertFalse(verdict(True, exists=True, isreg=True, mode="0600"), "no owner is no root")
        self.assertFalse(
            verdict(False, exists=True, isreg=True, mode="0600"), "no owner is no root"
        )

    def test_the_install_directory_passes_only_as_a_root_directory_of_the_named_mode(self) -> None:
        conditions = _that(_assert_named("_preconditions.yml", "Refuse an install directory"))

        def verdict(**stat: object) -> bool:
            return _holds(
                conditions,
                mail_reconcilers_install_stat={"stat": stat},
                mail_reconcilers_install_dir_mode="0755",
            )

        good = {"exists": True, "isdir": True, "pw_name": "root", "mode": "0755"}
        self.assertTrue(verdict(**good))
        self.assertFalse(verdict(exists=False))
        for wrong in (
            {"mode": "0775"},
            {"mode": "0777"},
            {"mode": "0750"},
            {"isdir": False},
            {"pw_name": "nobody"},
        ):
            self.assertFalse(verdict(**{**good, **wrong}), wrong)

    def test_the_list_of_credential_files_passes_only_as_the_roles_own_three(self) -> None:
        """An extra variable outranks the constant, so an empty list must not skip the checks."""
        constants = _vars()
        admin, service, mailbox = (
            cast(str, constants[f"mail_reconcilers_{kind}_credentials"])
            for kind in ("admin", "service", "mailbox")
        )
        conditions = _that(_assert_named("_preconditions.yml", "Refuse a credential file list"))

        def verdict(files: object) -> bool:
            return _holds(
                conditions,
                mail_reconcilers_credential_files=files,
                mail_reconcilers_admin_credentials=admin,
                mail_reconcilers_service_credentials=service,
                mail_reconcilers_mailbox_credentials=mailbox,
            )

        def row(path: str, *, required: bool = False) -> dict[str, object]:
            return {"path": path, "required": required}

        own = [row(admin, required=True), row(service), row(mailbox)]
        self.assertTrue(verdict(own))
        for wrong in (
            [],
            "[]",
            "",
            None,
            own[:2],
            own[1:],
            [*own, row("/root/other")],
            [own[1], own[0], own[2]],
            [row(admin), row(service), row(mailbox)],
            [row(admin, required=True), row(service, required=True), row(mailbox)],
            [row(admin, required=True), row(service), row("/root/other")],
        ):
            self.assertFalse(verdict(wrong), wrong)

    def test_configure_asks_whether_stalwart_is_in_bootstrap_mode_before_it_runs_the_program(
        self,
    ) -> None:
        tasks = _tasks("_configure.yml")
        modules = [_module(t) for t in tasks]
        self.assertEqual(
            modules, ["import_tasks", "script", "assert", "command", "assert"], "order of the steps"
        )
        _, probe, refusal, run, _ = tasks
        self.assertEqual(cast(dict[str, str], probe["ansible.builtin.script"])["cmd"], PROBE.name)
        self.assertEqual(
            cast(dict[str, str], probe["ansible.builtin.script"])["executable"],
            "/usr/bin/python3 -I",
        )
        self.assertTrue((ROLE / "files" / PROBE.name).is_file())
        self.assertEqual(probe["environment"], "{{ mail_reconcilers_program_environment }}")
        # A read that writes nothing, so a check-mode request asks too and shows the refusal.
        self.assertIs(probe.get("check_mode"), False)
        self.assertNotIn("when", probe)
        self.assertNotIn("when", refusal)
        self.assertEqual(run["when"], "not ansible_check_mode")

    def test_the_refusal_lets_configure_go_on_only_when_the_probe_exited_0(self) -> None:
        conditions = _that(_assert_named("_configure.yml", "Refuse a configure while Stalwart"))

        def verdict(**probe: object) -> bool:
            return _holds(conditions, mail_reconcilers_bootstrap_probe=probe)

        self.assertTrue(verdict(rc=0))
        for rc in (1, 2, 3, 4, 126, 127, -1):
            self.assertFalse(verdict(rc=rc), rc)
        self.assertFalse(verdict(), "a probe that left no exit status is a refusal")
        self.assertFalse(verdict(rc=None))
        self.assertFalse(verdict(rc="0"))
        text = _text("_configure.yml")
        self.assertIn("REFUSED: Stalwart is in bootstrap mode", text)
        self.assertIn("40-configure-stalwart", text + str(_vars()["mail_reconcilers_wrappers"]))
        self.assertIn("RUNBOOK-mx1-provision.md", text)

    def test_the_probe_is_the_one_program_the_role_runs_without_placing_it(self) -> None:
        installed = {
            e["program"] for e in cast(list[dict[str, str]], _vars()["mail_reconcilers_installed"])
        }
        self.assertNotIn(PROBE.name, installed)
        self.assertEqual(sorted(p.name for p in (ROLE / "files").glob("*.py")), [PROBE.name])

    def test_a_program_reads_the_files_that_were_checked(self) -> None:
        env = cast(dict[str, str], _vars()["mail_reconcilers_program_environment"])
        self.assertEqual(
            env["STALWART_CREDENTIALS_PATH"], "{{ mail_reconcilers_admin_credentials }}"
        )
        self.assertEqual(
            env["SERVICE_CREDENTIALS_PATH"], "{{ mail_reconcilers_service_credentials }}"
        )
        self.assertEqual(
            env["MAILBOX_CREDENTIALS_PATH"], "{{ mail_reconcilers_mailbox_credentials }}"
        )
        for name, task in _all_tasks():
            if _module(task) in {"command", "script"}:
                self.assertEqual(
                    task["environment"], "{{ mail_reconcilers_program_environment }}", name
                )


class SecretHandlingTests(unittest.TestCase):
    def test_every_task_that_runs_a_program_has_no_log_and_reads_its_own_exit(self) -> None:
        seen = 0
        for name, task in _all_tasks():
            if _module(task) in {"command", "shell", "raw", "script"}:
                seen += 1
                self.assertIs(task.get("no_log"), True, f"{name}: {task['name']}")
                self.assertIs(task.get("failed_when"), False, f"{name}: {task['name']}")
        # The plan's read, and its two fixed-name reports, which run nothing but carry the same
        # rules.
        # The delivery report switch adds its real run, its plan's read and its three fixed-name
        # reports.
        self.assertEqual(seen, 15)

    def test_the_role_never_reads_or_writes_a_secret_itself(self) -> None:
        for name, task in _all_tasks():
            self.assertNotIn(
                _module(task), {"slurp", "lineinfile", "blockinfile", "template"}, name
            )
            if (
                _module(task) == "copy"
                and task.get("name") != "Write the public half of the sites key, one ssh line"
            ):
                self.assertIn("mail_reconcilers_programs_dir", str(task), name)
        for step in STEPS:
            self.assertNotRegex(
                _text(f"_{step}.yml"), r"lookup\(|slurp|password|secret|stdout_lines"
            )

    def test_a_refusal_shows_only_the_closed_refusal_lines_cut_short(self) -> None:
        shown = str(_vars()["mail_reconcilers_shown_lines"])
        self.assertIn("select('match', mail_reconcilers_refusal_line_pattern)", shown)
        self.assertIn("map('truncate', 200)", shown)

    def test_the_refusal_pattern_matches_the_lines_the_programs_print_and_not_an_api_error(
        self,
    ) -> None:
        pattern = re.compile(str(_vars()["mail_reconcilers_refusal_line_pattern"]))
        printed = (
            ("REFUSED, nothing written", "provision_collector_submission_credential"),
            ("DRY RUN, nothing written", "provision_collector_submission_credential"),
            ("WARNING --", "provision_website_submission_credential"),
        )
        for words, program in printed:
            self.assertIn(words, (PROGRAMS / f"{program}.py").read_text(encoding="utf-8"), words)
            self.assertTrue(pattern.match(f"{program}: {words}: a reason"), words)
        for line in (
            "provision_collector_submission_credential: HTTP 500 from the Stalwart API: {}",
            "provision_mailboxes: could not reach the Stalwart API at http://127.0.0.1:8080: x",
            "configure_stalwart: the Stalwart API at http://127.0.0.1:8080 answered HTTP 500",
            "  REFUSED, nothing written",
        ):
            self.assertIsNone(pattern.match(line), line)


class InstallListTests(unittest.TestCase):
    def _installed(self) -> list[dict[str, str]]:
        return cast(list[dict[str, str]], _vars()["mail_reconcilers_installed"])

    def test_the_install_list_is_exactly_the_twenty_one_programs_each_0755(self) -> None:
        self.assertEqual(sorted(e["program"] for e in self._installed()), sorted(INSTALLED))
        self.assertEqual({e["mode"] for e in self._installed()}, {"0755"})
        self.assertEqual(len(set(INSTALLED)), 21)

    def test_the_install_list_holds_no_file_the_host_stack_role_owns(self) -> None:
        names = {e["program"] for e in self._installed()}
        self.assertEqual(names & set(STACK_OWNED), set())
        classified = cast(dict[str, list[str]], _vars()["mail_reconcilers_not_installed"])
        self.assertEqual(set(classified["mx1_stack"]), set(STACK_OWNED))
        for name in names:
            self.assertFalse(fnmatch.fnmatch(name, "test_*.py") or name.endswith(".md"), name)

    def test_every_file_under_mail_provision_is_installed_or_classified(self) -> None:
        installed = {e["program"] for e in self._installed()}
        classified = cast(dict[str, list[str]], _vars()["mail_reconcilers_not_installed"])
        named = {n for group, items in classified.items() if group != "patterns" for n in items}
        for path in sorted(PROGRAMS.iterdir()):
            by_pattern = any(fnmatch.fnmatch(path.name, p) for p in classified["patterns"])
            self.assertTrue(
                path.name in installed or path.name in named or by_pattern,
                f"{path.name} is neither installed nor classified in vars/main.yml",
            )
            self.assertFalse(path.name in installed and path.name in named, path.name)
        for name in installed | named:
            self.assertTrue(
                (PROGRAMS / name).is_file(), f"{name} is named but not in mail/provision"
            )

    def test_the_programs_are_read_in_place_and_placed_with_the_explicit_mode(self) -> None:
        self.assertEqual(
            _vars()["mail_reconcilers_programs_dir"], "{{ role_path }}/../../../mail/provision"
        )
        places = [t for t in _tasks("main.yml") if _module(t) == "copy"]
        self.assertEqual(len(places), 2, "one task whose diff is hidden and one that shows it")
        for place in places:
            self.assertEqual(
                place["ansible.builtin.copy"],
                {
                    "src": "{{ mail_reconcilers_programs_dir }}/{{ item.program }}",
                    "dest": "{{ mail_reconcilers_install_dir }}/{{ item.program }}",
                    "owner": "root",
                    "group": "root",
                    "mode": "{{ item.mode }}",
                },
            )
        # files/ holds the probe alone; the reconcilers have one home, mail/provision.
        self.assertEqual([p.name for p in (ROLE / "files").glob("*.py")], [PROBE.name])

    def test_the_two_placing_tasks_split_the_install_list_and_only_one_hides_its_diff(self) -> None:
        hidden, shown = (t for t in _tasks("main.yml") if _module(t) == "copy")
        filtered = (
            "{{ mail_reconcilers_installed | %sattr('program', 'in', "
            "mail_reconcilers_installed_hidden) | list }}"
        )
        self.assertEqual(hidden["loop"], filtered % "select")
        self.assertEqual(shown["loop"], filtered % "reject")
        self.assertIs(hidden["diff"], False)
        self.assertNotIn("diff", shown)

    def test_the_hidden_list_names_only_installed_programs_once_each(self) -> None:
        names = cast(list[str], _vars()["mail_reconcilers_installed_hidden"])
        self.assertEqual(len(set(names)), len(names))
        self.assertLessEqual(set(names), {e["program"] for e in self._installed()})

    def test_run_all_steps_the_role_does_not_cover_are_exactly_the_mx1_stack_ones(self) -> None:
        # The credential and DKIM steps run-all.sh still lists must each be a row this role
        # runs. What run-all.sh still does beyond that is the mx1_stack role's to move; this
        # pins that remainder, so it shrinks only by a deliberate edit here.
        steps = re.findall(
            r"^\s+(\d{2}-[\w.-]+\.sh)\s*\\?$",
            (PROGRAMS / "run-all.sh").read_text(encoding="utf-8"),
            flags=re.MULTILINE,
        )
        self.assertTrue(steps, "run-all.sh lists no steps")
        # Compared by step number only, so this file names no script that is due for removal.
        numbers = {step[:2] for step in steps}
        covered = {name[:2] for name in ROWS.values()} | {"40", "50"}
        for step in steps:
            if re.fullmatch(r"6\d-.*credential\.sh", step):
                self.assertIn(step, ROWS.values(), f"{step} is a credential step outside the role")
        self.assertEqual(sorted(numbers - covered), ["00", "10", "20", "30", "63", "65", "70"])


class SystemMailboxTests(unittest.TestCase):
    """The mailboxes step creates alerts@, outcomes@ and noreply@ through the program, and only
    off check mode. The program's own create-when-missing logic is tested beside it."""

    SYSTEM = ("alerts", "noreply")

    def _run_task(self) -> Task:
        found = [t for t in _tasks("_mailboxes.yml") if t.get("name") == "Run mailboxes"]
        self.assertEqual(len(found), 1)
        return found[0]

    def test_the_mailboxes_step_runs_the_mailboxes_wrapper_and_no_other(self) -> None:
        run = self._run_task()
        argv = cast(dict[str, list[str]], run["ansible.builtin.command"])["argv"]
        self.assertEqual(
            argv, ["{{ mail_reconcilers_install_dir }}/{{ mail_reconcilers_wrappers.mailboxes }}"]
        )

    def test_the_mailboxes_run_is_skipped_in_check_mode_and_its_output_is_hidden(self) -> None:
        run = self._run_task()
        self.assertEqual(run["when"], "not ansible_check_mode")
        self.assertIs(run.get("no_log"), True)

    def test_the_program_provisions_each_system_mailbox(self) -> None:
        program = (PROGRAMS / "provision_mailboxes.py").read_text(encoding="utf-8")
        match = re.search(r"^MAILBOXES = \((.*?)\)$", program, flags=re.MULTILINE)
        if match is None:
            self.fail("MAILBOXES is not a tuple literal in provision_mailboxes.py")
        names = re.findall(r'"([a-z]+)"', match.group(1))
        for system in self.SYSTEM:
            self.assertIn(system, names)
        # outcomes@ is created on the collector's domain, from the collector's own constant.
        self.assertRegex(
            program, r'(?m)^RETURN_PATH_MAILBOX = "outcomes"$', msg="return path mailbox"
        )
        self.assertRegex(
            program,
            r"(?m)^RETURN_PATH_DOMAINS = "
            r'\(COLLECTOR_ACCOUNT_DOMAIN, "sites\.publicpress\.co\.uk"\)$',
            msg="return path domains",
        )


def _ansible_holds(conditions: list[str], **context: object) -> bool:
    """Return whether every condition holds, with the two Ansible filters and test the step uses."""
    environment = Environment(autoescape=select_autoescape())
    environment.filters["from_json"] = json.loads
    environment.tests["match"] = lambda value, pattern: (
        isinstance(value, str) and re.match(str(pattern), value) is not None
    )
    environment.tests["search"] = lambda value, pattern: (
        isinstance(value, str) and re.search(str(pattern), value) is not None
    )
    return all(bool(environment.compile_expression(c)(**context)) for c in conditions)


GOOD_VALUE = "v=DKIM1; k=rsa; h=sha256; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC"


def _answer(**changes: object) -> dict[str, object]:
    """Return the program's JSON answer for the sites domain, with the given fields changed."""
    answer: dict[str, object] = {
        "domain": "sites.publicpress.co.uk",
        "selector": "bl",
        "changed": True,
        "records": [
            {"name": "bl._domainkey.sites.publicpress.co.uk", "type": "TXT", "value": GOOD_VALUE}
        ],
        "ssh_public_key": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ" + "A" * 342,
    }
    answer.update(changes)
    return answer


class SitesKeyTests(unittest.TestCase):
    def _context(self, stdout: str, rc: int = 0) -> dict[str, object]:
        constants = _vars()
        return {
            "mail_reconcilers_run": {"rc": rc, "stdout": stdout},
            "mail_reconcilers_sites_key_domain": constants["mail_reconcilers_sites_key_domain"],
            "mail_reconcilers_sites_key_selector": constants["mail_reconcilers_sites_key_selector"],
            "mail_reconcilers_sites_key_record_name": constants[
                "mail_reconcilers_sites_key_record_name"
            ],
            "mail_reconcilers_sites_key_value_pattern": constants[
                "mail_reconcilers_sites_key_value_pattern"
            ],
        }

    def _answer_holds(self, stdout: str, rc: int = 0) -> bool:
        conditions = _that(_assert_named("_sites_key_answer.yml", "Refuse a sites_key answer that"))
        return _ansible_holds(conditions, **self._context(stdout, rc))

    def _record_holds(self, record: dict[str, object]) -> bool:
        conditions = _that(_assert_named("_sites_key_answer.yml", "Refuse a sites_key record that"))
        answer = json.dumps(_answer(records=[record]))
        return _ansible_holds(conditions, **self._context(answer))

    def test_the_program_answer_passes_only_as_the_one_record_for_the_constant_domain(self) -> None:
        self.assertTrue(self._answer_holds(json.dumps(_answer())))
        self.assertTrue(self._answer_holds(json.dumps(_answer(changed=False))))
        for wrong in (
            _answer(domain="other.example.test"),
            _answer(selector="other"),
            _answer(changed="yes"),
            _answer(changed=1),
            _answer(records=[]),
            _answer(records=[_answer()["records"][0]] * 2),  # type: ignore[index]
            {**_answer(), "extra": 1},
        ):
            self.assertFalse(self._answer_holds(json.dumps(wrong)), wrong)
        self.assertFalse(self._answer_holds(json.dumps(_answer()), rc=1))
        self.assertFalse(self._answer_holds("[]"))

    def test_output_that_is_not_json_is_refused_and_is_not_read_as_json(self) -> None:
        # The conditions are in order, so the parse is reached only after the shape check passes.
        for text in ("", "provision_sending_domain: refused, nothing written", "{not json"):
            self.assertFalse(self._answer_holds(text), text)

    def test_the_record_passes_only_as_the_closed_name_type_and_whole_value(self) -> None:
        good = _answer()["records"][0]  # type: ignore[index]
        self.assertTrue(self._record_holds(good))
        for changes in (
            {"name": "other._domainkey.sites.publicpress.co.uk"},
            {"type": "CNAME"},
            {"value": GOOD_VALUE + " trailing"},
            {"value": GOOD_VALUE + "\n"},
            {"value": GOOD_VALUE.replace("k=rsa", "k=ed25519")},
            {"value": "v=DKIM1; k=rsa; h=sha256; p="},
        ):
            self.assertFalse(self._record_holds({**good, **changes}), changes)

    def test_changed_when_reads_no_json_and_is_true_only_for_a_program_that_reports_a_change(
        self,
    ) -> None:
        run = next(t for t in _tasks("_sites_key.yml") if _module(t) == "command")
        expression = str(run["changed_when"])
        self.assertTrue(_ansible_holds([expression], **self._context(json.dumps(_answer()))))
        self.assertFalse(
            _ansible_holds([expression], **self._context(json.dumps(_answer(changed=False))))
        )
        self.assertFalse(_ansible_holds([expression], **self._context("not json")))
        self.assertFalse(_ansible_holds([expression], **self._context(json.dumps(_answer()), 1)))

    def test_the_switches_are_untagged_plain_apply_imports_never_in_check_mode(self) -> None:
        main = _tasks("main.yml")
        for file, switch in (
            ("_sites_key.yml", "mail_reconcilers_sites_key_enabled"),
            ("_collector.yml", "mail_reconcilers_collector_enabled"),
        ):
            found = [t for t in main if t.get("ansible.builtin.import_tasks") == file]
            self.assertEqual(len(found), 2 if file == "_collector.yml" else 1, file)
            switched = found[-1]
            self.assertNotIn("tags", switched, file)
            self.assertEqual(
                switched["when"],
                f"mail_reconcilers_step == '' and not ansible_check_mode and {switch}",
                file,
            )
        previews = [t for t in main if _module(t) == "debug"]
        self.assertEqual(
            [str(t["when"]) for t in previews],
            [
                "mail_reconcilers_step == '' and ansible_check_mode "
                "and mail_reconcilers_collector_enabled"
            ],
        )
        plans = [t for t in main if t.get("ansible.builtin.import_tasks") == "_sites_key_plan.yml"]
        self.assertEqual(
            [str(t["when"]) for t in plans],
            [
                "mail_reconcilers_step == '' and ansible_check_mode "
                "and mail_reconcilers_sites_key_enabled"
            ],
        )

    def test_the_plan_reads_with_the_read_only_flag_and_the_real_run_never_does(self) -> None:
        plan = [
            t
            for t in _tasks("_sites_key_plan.yml")
            if _module(t) == "command"
            and "--read-only" in cast(dict[str, list[str]], t["ansible.builtin.command"])["argv"]
        ]
        self.assertEqual(len(plan), 1)
        argv = cast(dict[str, list[str]], plan[0]["ansible.builtin.command"])["argv"]
        self.assertIn("--read-only", argv)
        self.assertIs(plan[0].get("check_mode"), False)
        self.assertIs(plan[0].get("no_log"), True)
        self.assertIs(plan[0].get("failed_when"), False)
        real = next(t for t in _tasks("_sites_key.yml") if _module(t) == "command")
        self.assertNotIn(
            "--read-only", cast(dict[str, list[str]], real["ansible.builtin.command"])["argv"]
        )

    def test_the_plan_reads_only_a_placed_program_that_is_the_repositorys_byte_for_byte(
        self,
    ) -> None:
        text = _text("_plan_program_ready.yml")
        self.assertIn("checksum_algorithm: sha256", text)
        self.assertIn("rstrip=False", text)
        self.assertIn("| hash('sha256')", text)
        ready = next(
            t for t in _tasks("_plan_program_ready.yml") if t.get("ansible.builtin.set_fact")
        )
        for condition in RULE_CONDITIONS:
            self.assertIn(condition, str(ready["ansible.builtin.set_fact"]))

    def test_an_unreachable_api_shows_the_line_and_does_not_fail_the_plan(self) -> None:
        for task in _tasks("_sites_key_plan.yml"):
            when = str(task.get("when", ""))
            if "rc == 1" in when and task.get("name") != "The sites signing key could not be read":
                self.assertEqual(_module(task), "debug", when)
                self.assertNotEqual(_module(task), "fail", when)

    def test_a_plan_that_did_not_read_reports_a_change_under_a_fixed_name(self) -> None:
        named = [
            t
            for t in _tasks("_sites_key_plan.yml")
            if t.get("name") == "The sites signing key could not be read"
        ]
        self.assertEqual(len(named), 1)
        self.assertIs(
            named[0].get("changed_when") is True or named[0].get("changed_when") == "true", True
        )
        self.assertIs(named[0].get("check_mode"), False)
        when = [str(named[0]["when"])]
        unread = {"mail_reconcilers_plan_ready": False}
        exit_one = {"mail_reconcilers_plan_ready": True, "mail_reconcilers_run": {"rc": 1}}
        read = {"mail_reconcilers_plan_ready": True, "mail_reconcilers_run": {"rc": 0}}
        self.assertTrue(_ansible_holds(when, **unread))
        self.assertTrue(_ansible_holds(when, **exit_one))
        self.assertFalse(_ansible_holds(when, **read))

    def test_a_key_that_would_be_made_reports_a_change_under_its_fixed_name(self) -> None:
        named = [
            t
            for t in _tasks("_sites_key_plan.yml")
            if t.get("name") == "The sites signing key is not made yet"
        ]
        self.assertEqual(len(named), 1)
        when = str(named[0]["when"])
        absent = json.dumps({"changed": True, "records": [], "domain": "x", "selector": "bl"})
        present = json.dumps(_answer())
        context = {
            "mail_reconcilers_plan_ready": True,
            "mail_reconcilers_run": {"rc": 0, "stdout": absent},
        }
        self.assertTrue(_ansible_holds([when], **context))
        context["mail_reconcilers_run"] = {"rc": 0, "stdout": present}
        self.assertFalse(_ansible_holds([when], **context))

    def test_the_fixed_names_have_no_template_and_the_real_run_has_neither(self) -> None:
        for name in (
            "The sites signing key could not be read",
            "The sites signing key is not made yet",
        ):
            self.assertNotIn("{{", name)
            for file in ("_sites_key.yml", "_sites_key_answer.yml", "main.yml"):
                self.assertNotIn(name, _text(file), file)

    def test_the_plan_is_held_to_its_own_three_refusals_and_an_unknown_answer(self) -> None:
        tasks = _tasks("_sites_key_plan.yml")
        fails = [str(t.get("when", "")) for t in tasks if _module(t) == "fail"]
        self.assertTrue(any("rc == 2" in w for w in fails), fails)
        self.assertTrue(any("not (" in w for w in fails), fails)

    def test_both_switches_default_to_off_and_are_declared_bool(self) -> None:
        defaults = cast(dict[str, object], _load(ROLE / "defaults" / "main.yml"))
        self.assertIs(defaults["mail_reconcilers_sites_key_enabled"], False)
        self.assertIs(defaults["mail_reconcilers_collector_enabled"], False)
        spec = (ROLE / "meta" / "argument_specs.yml").read_text(encoding="utf-8")
        for switch in ("mail_reconcilers_sites_key_enabled", "mail_reconcilers_collector_enabled"):
            self.assertRegex(spec, rf"{switch}:\n\s+type: bool\n\s+default: false\n", switch)

    def test_the_sites_key_switch_checks_the_preconditions_before_its_program(self) -> None:
        tasks = _tasks("_sites_key.yml")
        self.assertEqual(tasks[0]["ansible.builtin.import_tasks"], "_preconditions.yml")
        self.assertLess(0, next(i for i, t in enumerate(tasks) if _module(t) == "command"))

    def test_the_run_is_the_placed_program_with_the_constants_and_is_skipped_in_check_mode(
        self,
    ) -> None:
        run = next(t for t in _tasks("_sites_key.yml") if _module(t) == "command")
        argv = cast(dict[str, list[str]], run["ansible.builtin.command"])["argv"]
        self.assertEqual(
            argv[0], "{{ mail_reconcilers_install_dir }}/{{ mail_reconcilers_sites_key_program }}"
        )
        self.assertEqual(argv[1], "{{ mail_reconcilers_sites_key_domain }}")
        self.assertIn("{{ mail_reconcilers_sites_key_selector }}", argv)
        self.assertIn("--dkim-only", argv)
        self.assertIn("--json", argv)
        self.assertEqual(run["when"], "not ansible_check_mode")
        self.assertIs(run.get("no_log"), True)

    def test_the_constants_name_the_one_domain_selector_and_record(self) -> None:
        constants = _vars()
        self.assertEqual(constants["mail_reconcilers_sites_key_domain"], "sites.publicpress.co.uk")
        self.assertEqual(constants["mail_reconcilers_sites_key_selector"], "bl")
        self.assertEqual(
            constants["mail_reconcilers_sites_key_record_name"],
            "bl._domainkey.sites.publicpress.co.uk",
        )
        self.assertEqual(
            constants["mail_reconcilers_sites_key_program"], "provision_sending_domain.py"
        )

    def test_the_answer_shape_and_key_tag_are_held_to_the_program_text(self) -> None:
        program = (PROGRAMS / "provision_sending_domain.py").read_text(encoding="utf-8")
        for text in (
            'f"{selector}._domainkey.{name}"',
            "v=DKIM1; k={tag}; h=sha256; p={public_key}",
            '"Dkim1RsaSha256": "rsa"',
            '{"domain": name, "selector": selector, '
            '"changed": not plan.is_noop, "records": records}',
        ):
            self.assertIn(text, program, text)


RP_ADDRESSES = ["outcomes@trypublicpress.co.uk", "outcomes@sites.publicpress.co.uk"]
RP_FIXED_NAMES = (
    "A delivery report mailbox is not made yet",
    "A delivery report mailbox waits for its domain",
    "The delivery report mailboxes could not be read",
)


def _rp_stdout(*statuses: str) -> str:
    return json.dumps(dict(zip(RP_ADDRESSES, statuses, strict=False)))


def _rp_named(file: str, name: str) -> Task:
    found = [t for t in _tasks(file) if t.get("name") == name]
    if len(found) != 1:
        raise AssertionError(f"{len(found)} tasks named {name!r} in {file}")
    return found[0]


class ReturnPathTests(unittest.TestCase):
    """The delivery report switch: its default, its order, its real run, its three plan names."""

    def _real_holds(self, stdout: str, rc: int = 0) -> bool:
        conditions = _that(_assert_named("_return_path.yml", "Refuse a delivery report answer"))
        context = {
            "mail_reconcilers_run": {"rc": rc, "stdout": stdout},
            "mail_reconcilers_return_path_addresses": RP_ADDRESSES,
        }
        return _ansible_holds(conditions, **context)

    def test_the_switch_is_false_by_default_and_the_addresses_are_the_two_constants(self) -> None:
        defaults = cast(dict[str, object], _load(ROLE / "defaults" / "main.yml"))
        self.assertIs(defaults["mail_reconcilers_return_path_enabled"], False)
        self.assertEqual(_vars()["mail_reconcilers_return_path_addresses"], RP_ADDRESSES)

    def test_the_program_builds_the_same_two_addresses_from_its_domains(self) -> None:
        program = (PROGRAMS / "provision_mailboxes.py").read_text(encoding="utf-8")
        self.assertIn(
            'RETURN_PATH_DOMAINS = (COLLECTOR_ACCOUNT_DOMAIN, "sites.publicpress.co.uk")', program
        )

    def test_the_imports_are_untagged_and_switch_on_plain_apply_or_check_mode_only(self) -> None:
        main = _tasks("main.yml")
        real = [t for t in main if t.get("ansible.builtin.import_tasks") == "_return_path.yml"]
        plan = [t for t in main if t.get("ansible.builtin.import_tasks") == "_return_path_plan.yml"]
        self.assertEqual(len(real), 1)
        self.assertEqual(len(plan), 1)
        self.assertNotIn("tags", real[0])
        self.assertNotIn("tags", plan[0])
        self.assertEqual(
            real[0]["when"],
            "mail_reconcilers_step == '' and not ansible_check_mode "
            "and mail_reconcilers_return_path_enabled",
        )
        self.assertEqual(
            plan[0]["when"],
            "mail_reconcilers_step == '' and ansible_check_mode "
            "and mail_reconcilers_return_path_enabled",
        )

    def test_the_order_is_sites_key_then_return_path_then_collector(self) -> None:
        names = [t.get("ansible.builtin.import_tasks") for t in _tasks("main.yml")]
        sites_plan = names.index("_sites_key_plan.yml")
        return_plan = names.index("_return_path_plan.yml")
        sites = names.index("_sites_key.yml")
        real = names.index("_return_path.yml")
        collector = len(names) - 1 - names[::-1].index("_collector.yml")
        self.assertLess(sites_plan, return_plan)
        self.assertLess(sites, real)
        self.assertLess(real, collector)

    def test_the_real_run_is_the_program_with_return_path_only_and_no_target(self) -> None:
        run = _module_task("_return_path.yml", "command")
        argv = cast(dict[str, list[str]], run["ansible.builtin.command"])["argv"]
        self.assertEqual(argv[1:], ["--return-path-only"])
        self.assertNotIn("--read-only", argv)
        self.assertEqual(run["when"], "not ansible_check_mode")
        self.assertIs(run.get("no_log"), True)

    def test_the_real_run_changes_only_for_a_created_address(self) -> None:
        run = _module_task("_return_path.yml", "command")
        expression = str(run["changed_when"])
        context = {"mail_reconcilers_run": {"rc": 0, "stdout": _rp_stdout("created", "present")}}
        self.assertTrue(_ansible_holds([expression], **context))
        for stdout, rc in (
            (_rp_stdout("present", "domain-absent"), 0),
            (_rp_stdout("present", "present"), 0),
            ("not json", 0),
            (_rp_stdout("created", "present"), 1),
        ):
            with self.subTest(stdout=stdout, rc=rc):
                self.assertFalse(
                    _ansible_holds([expression], mail_reconcilers_run={"rc": rc, "stdout": stdout})
                )

    def test_the_real_answer_passes_only_as_the_two_addresses_with_its_three_words(self) -> None:
        for good in (
            _rp_stdout("created", "present"),
            _rp_stdout("present", "domain-absent"),
            _rp_stdout("created", "created"),
        ):
            self.assertTrue(self._real_holds(good), good)
        for bad in (
            _rp_stdout("would-create", "present"),
            _rp_stdout("present"),
            json.dumps({"outcomes@other.example.test": "present", RP_ADDRESSES[1]: "present"}),
            _rp_stdout("present", "present").replace("present", "PRESENT"),
            json.dumps({**json.loads(_rp_stdout("present", "present")), "extra@x.test": "present"}),
            "",
            "provision_mailboxes: refused, nothing written",
        ):
            self.assertFalse(self._real_holds(bad), bad)
        self.assertFalse(self._real_holds(_rp_stdout("created", "present"), rc=1))

    def test_the_plan_names_its_three_tasks_with_fixed_plain_names(self) -> None:
        names = [str(t.get("name")) for t in _tasks("_return_path_plan.yml")]
        for fixed in RP_FIXED_NAMES:
            self.assertEqual(names.count(fixed), 1, fixed)
            self.assertRegex(fixed, r"^[A-Za-z0-9 ]+$")
        self.assertEqual(len(RP_FIXED_NAMES), 3)

    def test_each_fixed_plan_task_runs_nothing_and_reports_a_change(self) -> None:
        for fixed in RP_FIXED_NAMES:
            task = _rp_named("_return_path_plan.yml", fixed)
            self.assertEqual(_module(task), "command", fixed)
            argv = cast(dict[str, list[str]], task["ansible.builtin.command"])["argv"]
            self.assertEqual(argv, ["/bin/true"], fixed)
            self.assertIs(task["changed_when"], True, fixed)
            self.assertIs(task["check_mode"], False, fixed)

    def test_would_create_names_the_not_made_task_and_only_for_a_read_plan(self) -> None:
        when = str(_rp_named("_return_path_plan.yml", RP_FIXED_NAMES[0])["when"])
        ready = {"mail_reconcilers_plan_ready": True}
        self.assertTrue(
            _ansible_holds(
                [when],
                **ready,
                mail_reconcilers_run={"rc": 0, "stdout": _rp_stdout("would-create", "present")},
            )
        )
        self.assertFalse(
            _ansible_holds(
                [when],
                **ready,
                mail_reconcilers_run={"rc": 0, "stdout": _rp_stdout("present", "domain-absent")},
            )
        )
        self.assertFalse(_ansible_holds([when], mail_reconcilers_plan_ready=False))

    def test_domain_absent_names_the_waits_task_even_when_the_sites_switch_is_on(self) -> None:
        task = _rp_named("_return_path_plan.yml", RP_FIXED_NAMES[1])
        when = str(task["when"])
        self.assertNotIn("mail_reconcilers_sites_key_enabled", when)
        context = {"mail_reconcilers_plan_ready": True}
        self.assertTrue(
            _ansible_holds(
                [when],
                **context,
                mail_reconcilers_run={"rc": 0, "stdout": _rp_stdout("present", "domain-absent")},
            )
        )
        self.assertFalse(
            _ansible_holds(
                [when],
                **context,
                mail_reconcilers_run={"rc": 0, "stdout": _rp_stdout("created", "present")},
            )
        )

    def test_a_plan_that_did_not_read_names_the_could_not_read_task(self) -> None:
        when = str(_rp_named("_return_path_plan.yml", RP_FIXED_NAMES[2])["when"])
        self.assertTrue(_ansible_holds([when], mail_reconcilers_plan_ready=False))
        self.assertTrue(
            _ansible_holds(
                [when],
                mail_reconcilers_plan_ready=True,
                mail_reconcilers_run={"rc": 1, "stdout": ""},
            )
        )
        self.assertFalse(
            _ansible_holds(
                [when],
                mail_reconcilers_plan_ready=True,
                mail_reconcilers_run={"rc": 0, "stdout": _rp_stdout("present", "present")},
            )
        )

    def test_the_plan_refuses_an_exit_2_and_an_answer_it_does_not_understand(self) -> None:
        names = [str(t.get("name")) for t in _tasks("_return_path_plan.yml")]
        fails = [t for t in _tasks("_return_path_plan.yml") if _module(t) == "fail"]
        self.assertEqual(len(fails), 1)
        when = str(fails[0]["when"])
        ready = {
            "mail_reconcilers_plan_ready": True,
            "mail_reconcilers_return_path_addresses": RP_ADDRESSES,
        }
        self.assertTrue(
            _ansible_holds(
                [f"not ({when})"],
                **ready,
                mail_reconcilers_run={"rc": 0, "stdout": _rp_stdout("present", "would-create")},
            )
        )
        self.assertTrue(
            _ansible_holds([when], **ready, mail_reconcilers_run={"rc": 2, "stdout": ""})
        )
        self.assertTrue(
            _ansible_holds([when], **ready, mail_reconcilers_run={"rc": 0, "stdout": "junk"})
        )
        self.assertFalse(
            _ansible_holds([when], **ready, mail_reconcilers_run={"rc": 1, "stdout": ""})
        )
        self.assertTrue(names)

    def test_the_plan_shows_when_the_sites_switch_expects_the_domain(self) -> None:
        debugs = [t for t in _tasks("_return_path_plan.yml") if _module(t) == "debug"]
        self.assertTrue(
            any("mail_reconcilers_sites_key_enabled" in str(t.get("when")) for t in debugs)
        )


def _module_task(file: str, module: str) -> Task:
    found = [t for t in _tasks(file) if _module(t) == module]
    if len(found) != 1:
        raise AssertionError(f"{len(found)} {module} tasks in {file}")
    return found[0]


FAKE_SSH_LINE = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ" + "A" * 342
SITES_ZONE_NAME = "bl._domainkey.sites"


def _sites_context(stdout: str, rc: int = 0) -> dict[str, object]:
    constants = _vars()
    return {
        "mail_reconcilers_run": {"rc": rc, "stdout": stdout},
        "mail_reconcilers_sites_key_domain": constants["mail_reconcilers_sites_key_domain"],
        "mail_reconcilers_sites_key_selector": constants["mail_reconcilers_sites_key_selector"],
        "mail_reconcilers_sites_key_record_name": constants[
            "mail_reconcilers_sites_key_record_name"
        ],
        "mail_reconcilers_sites_key_value_pattern": constants[
            "mail_reconcilers_sites_key_value_pattern"
        ],
        "mail_reconcilers_sites_key_public_pattern": constants[
            "mail_reconcilers_sites_key_public_pattern"
        ],
    }


def _when(task: Task) -> list[str]:
    """Return the conditions of a task's when, as a list."""
    value = task.get("when", [])
    return [value] if isinstance(value, str) else [str(v) for v in cast(list[object], value)]


def _ssh_keys(bits: int, count: int) -> list[str]:
    """Return `count` public lines made at run time by ssh-keygen, for a key of the given size."""
    lines: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(count):
            path = Path(tmp) / f"key{bits}-{i}.pem"
            subprocess.run(  # noqa: S603 - fixed argv, a path of this test's own
                [  # noqa: S607 - the test is skipped where the tool is missing
                    "openssl",
                    "genpkey",
                    "-algorithm",
                    "RSA",
                    "-pkeyopt",
                    f"rsa_keygen_bits:{bits}",
                    "-out",
                    str(path),
                ],
                check=True,
                capture_output=True,
            )
            path.chmod(0o600)
            done = subprocess.run(  # noqa: S603 - fixed argv, a path of this test's own
                ["ssh-keygen", "-y", "-f", str(path)],  # noqa: S607 - skipped where missing
                check=True,
                capture_output=True,
                text=True,
            )
            lines.append(done.stdout.strip())
    return lines


class PublicHalfTests(unittest.TestCase):
    """The public half of the sites key reaches a file once, checked as one ssh line, and the zone's
    record is compared last. Only the public half is named here: the role reads nothing private."""

    def test_the_answer_check_names_the_public_key_with_the_other_four_fields(self) -> None:
        conditions = _that(_assert_named("_sites_key_answer.yml", "Refuse a sites_key answer that"))
        with_key = json.dumps(_answer(ssh_public_key=FAKE_SSH_LINE))
        self.assertTrue(_ansible_holds(conditions, **_sites_context(with_key)))
        without = {k: v for k, v in _answer().items() if k != "ssh_public_key"}
        self.assertFalse(_ansible_holds(conditions, **_sites_context(json.dumps(without))))
        extra = json.dumps({**_answer(ssh_public_key=FAKE_SSH_LINE), "private": "x"})
        self.assertFalse(_ansible_holds(conditions, **_sites_context(extra)))

    @unittest.skipUnless(
        shutil.which("ssh-keygen") and shutil.which("openssl"), "ssh-keygen or openssl missing"
    )
    def test_the_pattern_passes_a_2048_bit_key_line_and_refuses_every_other_shape(self) -> None:
        pattern = str(_vars()["mail_reconcilers_sites_key_public_pattern"])
        for line in _ssh_keys(2048, 3):
            self.assertIsNotNone(re.match(pattern, line), line)
        for line in _ssh_keys(1024, 1) + _ssh_keys(4096, 1):
            self.assertIsNone(re.match(pattern, line), line[:40])
        good = _ssh_keys(2048, 1)[0]
        for bad in (
            good + " operator@host",
            good + "\n",
            good[:-1],
            good + "A",
            good.replace("ssh-rsa ", "ssh-ed25519 "),
            good[:-2] + "==",
            "-----BEGIN PRIVATE KEY-----",
        ):
            self.assertIsNone(re.match(pattern, bad), bad[-20:])

    def test_the_public_file_is_checked_before_it_is_written_and_is_root_0444(self) -> None:
        tasks = _tasks("_sites_key_public.yml")
        modules = [_module(t) for t in tasks]
        self.assertEqual(modules, ["file", "assert", "copy"])
        directory, check, write = tasks
        self.assertEqual(_args(directory, "file")["mode"], "0755")
        self.assertEqual(_args(directory, "file")["state"], "directory")
        self.assertEqual(_args(directory, "file")["owner"], "root")
        copy = _args(write, "copy")
        self.assertEqual(copy["mode"], "0444")
        self.assertEqual(copy["owner"], "root")
        self.assertEqual(copy["group"], "root")
        self.assertEqual(copy["dest"], "{{ mail_reconcilers_sites_key_public_file }}")
        self.assertEqual(
            copy["content"], "{{ (mail_reconcilers_run.stdout | from_json).ssh_public_key }}\n"
        )
        self.assertIs(write.get("no_log"), True)
        self.assertIs(check.get("no_log"), True)
        self.assertIs(directory.get("no_log", False), False)

    @unittest.skipUnless(
        shutil.which("ssh-keygen") and shutil.which("openssl"), "ssh-keygen or openssl missing"
    )
    def test_the_check_before_the_write_holds_for_a_real_line_only(self) -> None:
        check = _assert_named("_sites_key_public.yml", "Refuse a sites public key")
        conditions = _that(check)
        good = json.dumps(_answer(ssh_public_key=_ssh_keys(2048, 1)[0]))
        self.assertTrue(_ansible_holds(conditions, **_sites_context(good)))
        bad = json.dumps(_answer(ssh_public_key=_ssh_keys(4096, 1)[0]))
        self.assertFalse(_ansible_holds(conditions, **_sites_context(bad)))

    def test_the_public_file_task_is_reached_by_the_answer_for_both_the_plan_and_the_real_run(
        self,
    ) -> None:
        last = _tasks("_sites_key_answer.yml")[-1]
        self.assertEqual(last.get("ansible.builtin.import_tasks"), "_sites_key_public.yml")

    def test_the_public_file_and_its_directory_are_the_fixed_constants(self) -> None:
        constants = _vars()
        self.assertEqual(
            constants["mail_reconcilers_sites_key_public_dir"], "/etc/branchleft/mail-sending"
        )
        self.assertEqual(
            constants["mail_reconcilers_sites_key_public_file"],
            "/etc/branchleft/mail-sending/sites-dkim.pub",
        )

    def test_the_zone_check_is_the_last_task_of_the_role_in_file_order(self) -> None:
        main = _tasks("main.yml")
        imports = [str(t.get("ansible.builtin.import_tasks", "")) for t in main]
        self.assertEqual(imports[-1], "_sites_key_zone_record.yml")
        collector = max(i for i, name in enumerate(imports) if name == "_collector.yml")
        self.assertLess(imports.index("_sites_key.yml"), collector)
        self.assertEqual(main[-1].get("when"), "mail_reconcilers_step == ''")

    def test_the_zone_check_only_reads_and_refuses_in_words(self) -> None:
        tasks = _tasks("_sites_key_zone_record.yml")
        self.assertLessEqual({_module(t) for t in tasks}, {"set_fact", "debug", "fail"})
        refusals = [t for t in tasks if _module(t) == "fail"]
        self.assertEqual(len(refusals), 1)
        self.assertIn(
            "REFUSED: the DNS record for the sites signing key in the zone's code is not the key "
            "on this mail server. Correct the record from the public key this mail server shows.",
            str(_args(refusals[0], "fail")["msg"]),
        )

    def test_the_zone_refusal_fires_only_for_a_published_value_that_differs(self) -> None:
        refusal = next(t for t in _tasks("_sites_key_zone_record.yml") if _module(t) == "fail")
        conditions = _when(refusal)
        record = {"name": SITES_ZONE_NAME, "type": "TXT", "value": "v=DKIM1; k=rsa; p=GOOD"}
        self.assertTrue(
            _holds(
                conditions,
                mail_reconcilers_sites_key_record=record,
                mail_reconcilers_zone_sites_values=["v=DKIM1; k=rsa; p=OLD"],
            )
        )
        self.assertFalse(
            _holds(
                conditions,
                mail_reconcilers_sites_key_record=record,
                mail_reconcilers_zone_sites_values=[],
            )
        )
        self.assertFalse(
            _holds(
                conditions,
                mail_reconcilers_sites_key_record=record,
                mail_reconcilers_zone_sites_values=["v=DKIM1; k=rsa; p=GOOD"],
            )
        )

    def test_a_second_record_beside_the_right_one_is_refused_and_never_called_the_same(
        self,
    ) -> None:
        tasks = _tasks("_sites_key_zone_record.yml")
        refusal = next(t for t in tasks if _module(t) == "fail")
        same = next(
            t
            for t in tasks
            if _module(t) == "debug" and "publishes the key" in str(t["ansible.builtin.debug"])
        )
        record = {"name": SITES_ZONE_NAME, "type": "TXT", "value": "v=DKIM1; k=rsa; p=GOOD"}
        good, wrong = "v=DKIM1; k=rsa; p=GOOD", "v=DKIM1; k=rsa; p=OLD"
        for values in ([good, wrong], [wrong, good], [good, good]):
            with self.subTest(values=values):
                context = {
                    "mail_reconcilers_sites_key_record": record,
                    "mail_reconcilers_zone_sites_values": values,
                }
                self.assertTrue(_holds(_when(refusal), **context))
                self.assertFalse(_holds(_when(same), **context))

    def test_the_dns_line_holds_the_whole_value_in_quoted_strings_of_255(self) -> None:
        task = next(
            t
            for t in _tasks("_sites_key_answer.yml")
            if "DNS LINE" in str(t.get("ansible.builtin.debug"))
        )
        message = str(cast(dict[str, str], task["ansible.builtin.debug"])["msg"])
        # Ansible reads a backslash inside a template and inside a condition differently, so none
        # is used.
        self.assertNotIn("\\", message)
        environment = Environment(autoescape=False)  # noqa: S701 (a DNS line, not a web page)
        environment.filters["regex_findall"] = lambda value, pattern: re.findall(pattern, value)
        value = "v=DKIM1; k=rsa; h=sha256; p=" + "A" * 391 + "B"
        shown = environment.from_string(message).render(
            mail_reconcilers_sites_key_record={
                "name": "bl._domainkey.sites.publicpress.co.uk",
                "value": value,
            }
        )
        self.assertEqual(
            "DNS LINE TO PUBLISH: bl._domainkey.sites.publicpress.co.uk. 3600 IN TXT "
            f'"{value[:255]}" "{value[255:]}"',
            shown,
        )

    def test_the_container_test_never_reads_the_real_zone(self) -> None:
        """The container test's key is not the real one: a published record would turn it red."""
        scenario = ROLE / "molecule" / "default"
        converge = cast(list[dict[str, dict[str, str]]], _load(scenario / "converge.yml"))
        zone = converge[0].get("vars", {}).get("mail_reconcilers_zone_file")
        self.assertEqual("{{ playbook_dir }}/files/zone_without_the_record.json", zone)
        self.assertEqual({"rrsets": []}, _load(scenario / "files" / "zone_without_the_record.json"))

    def test_the_not_published_line_is_said_only_for_no_record_with_a_key(self) -> None:
        notice = next(
            t
            for t in _tasks("_sites_key_zone_record.yml")
            if _module(t) == "debug" and "not published yet" in str(_args(t, "debug")["msg"])
        )
        conditions = _when(notice)
        record = {"name": SITES_ZONE_NAME, "type": "TXT", "value": "v=DKIM1; k=rsa; p=GOOD"}
        self.assertTrue(
            _holds(
                conditions,
                mail_reconcilers_sites_key_record=record,
                mail_reconcilers_zone_sites_values=[],
            )
        )
        self.assertFalse(
            _holds(
                conditions,
                mail_reconcilers_sites_key_record=record,
                mail_reconcilers_zone_sites_values=["x"],
            )
        )

    def test_the_zone_file_default_is_the_real_zone_in_the_checkout(self) -> None:
        defaults = _load(ROLE / "defaults" / "main.yml")
        self.assertEqual(
            cast(dict[str, object], defaults)["mail_reconcilers_zone_file"],
            "{{ role_path }}/../../../hetzner/dns/publicpress.co.uk.json",
        )
        self.assertTrue((ROLE / "../../../hetzner/dns/publicpress.co.uk.json").resolve().is_file())

    def test_the_zone_name_is_the_record_name_without_the_zone_suffix(self) -> None:
        constants = _vars()
        self.assertEqual(constants["mail_reconcilers_sites_key_zone_name"], SITES_ZONE_NAME)
        self.assertEqual(
            str(constants["mail_reconcilers_sites_key_record_name"]),
            SITES_ZONE_NAME + ".publicpress.co.uk",
        )


class PlanReadinessTests(unittest.TestCase):
    """The readiness rule of a plan is one file both plans import, with the program's name as its
    variable, so a change to the rule turns both plans' tests red together."""

    def test_both_plans_import_the_one_readiness_file_with_their_own_program(self) -> None:
        main_plans = {
            "_sites_key_plan.yml": "mail_reconcilers_sites_key_program",
            "_return_path_plan.yml": "mail_reconcilers_return_path_program",
        }
        for plan, variable in main_plans.items():
            with self.subTest(plan=plan):
                imported = next(
                    t
                    for t in _tasks(plan)
                    if t.get("ansible.builtin.import_tasks") == "_plan_program_ready.yml"
                )
                self.assertEqual(
                    cast(dict[str, object], imported["vars"])["plan_program"],
                    "{{ " + variable + " }}",
                )

    def test_the_readiness_file_sets_the_one_ready_fact_by_the_byte_for_byte_rule(self) -> None:
        tasks = _tasks("_plan_program_ready.yml")
        self.assertEqual([_module(t) for t in tasks], ["stat", "stat", "set_fact"])
        ready = str(tasks[2]["ansible.builtin.set_fact"])
        self.assertIn("mail_reconcilers_plan_ready", ready)
        for condition in RULE_CONDITIONS:
            self.assertIn(condition, ready)
        self.assertIn("plan_program", ready)
        text = _text("_plan_program_ready.yml")
        self.assertIn("checksum_algorithm: sha256", text)
        self.assertIn("| hash('sha256')", text)
        self.assertIn("rstrip=False", text)

    def test_neither_plan_repeats_the_readiness_rule(self) -> None:
        for plan in ("_sites_key_plan.yml", "_return_path_plan.yml"):
            with self.subTest(plan=plan):
                self.assertNotIn("checksum_algorithm", _text(plan))
                self.assertNotIn("stat.checksum", _text(plan))
                self.assertNotIn(
                    "mail_reconcilers_plan_ready:", _text(plan)
                )  # the definition only; the plans read it


if __name__ == "__main__":
    unittest.main()
