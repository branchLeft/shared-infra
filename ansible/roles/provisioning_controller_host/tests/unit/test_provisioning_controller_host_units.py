"""Unit tests that hold the role's files and tasks to what the provisioning controller host must be.

The tests read the real files, never a copy. Each control that a test names was run red on a
sabotaged copy and green on the file as shipped (the pull request records both). The checks that
look for a forbidden thing are first shown able to find it, on text made to hold it.
"""

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import cast

import jinja2
import provisioning_controller_host_ssh_key as module
from ansible.module_utils.common.arg_spec import ArgumentSpecValidator
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
# edge-t's public address: the role's own value, read from its vars.
EDGET_PUBLIC = str(
    YAML(typ="safe").load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))[
        "provisioning_controller_host_edget_address"
    ]
)
ROOT = ROLE.parents[1]
SERVICE = ROLE / "files" / "provisioning-controller.service"
PATH_UNIT = ROLE / "files" / "provisioning-controller.path"
TIMER = ROLE / "files" / "provisioning-controller.timer"
REGISTER = ROLE / "files" / "register.json"
DEFAULTS = ROLE / "defaults" / "main.yml"
CONFIG_TEMPLATE = ROLE / "templates" / "config.json.j2"
SSH_CONFIG_TEMPLATE = ROLE / "templates" / "ssh_config.j2"
KNOWN_HOSTS_TEMPLATE = ROLE / "templates" / "known_hosts.j2"
PREFIX = "provisioning_controller_host_"
# The two jump account names and the demo tenant's owner address: host inputs, not defaults.
HOST_INPUT_NAMES = (
    PREFIX + "edge1_jump_user",
    PREFIX + "edget_jump_user",
    PREFIX + "demo_tenant_owner_email",
)

# The database source's values with the switch on, as a play that read them would hold them. The
# host is a network name here so that the verified-TLS branch of the template is tested too; the
# socket directory's own case has its own test.
DATABASE_ON: dict[str, object] = {
    PREFIX + "database_enabled": True,
    PREFIX + "database_host": "db.internal.example",
    PREFIX + "database_name": "portal",
    PREFIX + "database_user": "portal_controller",
    PREFIX + "database_password_file": "/made/up/login-password",
}
# The customer stack's object store values, which the operator sets; with them the switch on has
# every required customer value.
CUSTOMER_ON: dict[str, object] = {
    PREFIX + "customer_s3_region": "hel1",
    PREFIX + "customer_s3_endpoint": "https://hel1.your-objectstorage.com",
}
# The keys of the controller's customerStack, copied from `runConfig.ts` (CUSTOMER_KEYS). The first
# five are required; the last three are written only when set.
CUSTOMER_REQUIRED = {"size", "databaseHost", "databasePort", "s3Region", "s3Endpoint"}

# The keys the controller's run configuration accepts, copied from `runConfig.ts` and
# `sshEntryConfig.ts` in branchLeft/ghost-platform (services/provisioning-controller). The
# controller refuses a key it does not know, so a key outside these would stop every run.
# `source`, `database` and `customerStack` are present only with the database switch on.
TOP_KEYS = {
    "stateFile",
    "source",
    "database",
    "customerStack",
    "approvalsFile",
    "registerFile",
    "hosts",
    "sshEntry",
    "dbEntry",
    "edgeEntry",
    "backupEnrolDir",
    "retry",
    "reportTimeoutMs",
}
SSH_KEYS = {
    "keyFile", "knownHostsFile", "jumpHops", "target", "inputs", "sshConfigFile", "sshProgram",
    "timeoutMs", "connectTimeoutSeconds", "maxOutputBytes", "maxPayloadBytes",
}  # fmt: skip
SSH_INPUT_KEYS = {"secretsFile", "stackFile"}
# parseDbEntry in sshEntryConfig.ts: exactly a target endpoint and an absolute hand-over directory.
DB_KEYS = {"target", "handOverDir"}
ENDPOINT_KEYS = {"user", "host", "port"}
HOST_KEYS = {"argv", "timeoutMs"}

FORBIDDEN_MODULES = {"shell", "command", "script", "raw", "slurp", "pipe", "fetch", "lineinfile"}
WRITING_MODULES = {"copy", "template", "file", "get_url", "unarchive"}
# Where the role may put a file: its own directories, its own units, nothing else.
ALLOWED_PREFIXES = (
    "/etc/branchleft/provisioning-controller",
    "/var/lib/branchleft/provisioning-controller",
    # The promotion route's ledger folder: the role makes it, only with the route on (its own task).
    "/var/lib/branchleft/promotion",
    "/opt/branchleft/provisioning-controller",
    "/etc/systemd/system/provisioning-controller.",
    # The site rollout's periodic service and timer (RolloutTimerTests).
    "/etc/systemd/system/provisioning-controller-rollout.",
    # The failure unit that OnFailure= starts (test_provisioning_controller_failure_unit.py).
    "/etc/systemd/system/provisioning-controller-failed.",
    # The approvals relay's own units (test_provisioning_controller_relay_units.py).
    "/etc/systemd/system/provisioning-controller-relay.",
    # The placement recorder's program, installed where its own header documents it (see
    # test_provisioning_controller_host_recorder.py). A prefix match: longer names also pass.
    "/usr/local/sbin/branchleft-placement-record",
)
# The words a model key or an agent program would bring. The unit and the programs hold none.
AGENT_WORDS = ("ANTHROPIC", "OPENAI", "claude", "codex", "API_KEY")
KEY_HOLDERS = {"provisioning_controller_host_ssh_key"}


def load_yaml(path: Path) -> object:
    """Read one YAML file."""
    return YAML(typ="safe").load(path.read_text(encoding="utf-8"))


def _resolve(env: jinja2.Environment, value: object, scope: dict[str, object]) -> object:
    """Render every string in a value, lists included, against the scope."""
    if isinstance(value, str):
        return env.from_string(value).render(**scope)
    if isinstance(value, list):
        return [_resolve(env, item, scope) for item in value]
    return value


def role_vars(outside: dict[str, object] | None = None) -> dict[str, object]:
    """Return the role's fixed variables with every reference to another resolved.

    `outside` is what the roles that ran earlier in the play hold (the database switch, the socket
    directory and the login's password file are theirs), so a test can play the switch on.
    """
    raw = cast(dict[str, object], load_yaml(ROLE / "vars" / "main.yml"))
    defaults = cast(dict[str, object], load_yaml(ROLE / "defaults" / "main.yml"))
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701 - the output is text, never HTML
    # Ansible's own filter, as the role's switch reads it. Rendered text, so "False" is false.
    env.filters["ansible.builtin.bool"] = lambda v: str(v).strip().lower() in ("true", "yes", "1")
    templates: dict[str, object] = {**(outside or {}), **defaults, **raw}
    merged: dict[str, object] = dict(templates)
    # Each pass renders the variable's own text against the last pass's values, so a value that
    # follows another one that follows a third settles in as many passes as the chain is long.
    for _ in range(5):
        merged = {k: _resolve(env, templates[k], merged) for k in templates}
    # The switch is read from another role's name and rendered to text above; the role's tests
    # want the boolean the play would hold.
    switch = PREFIX + "database_enabled"
    merged[switch] = str(merged[switch]).strip().lower() == "true"
    return merged


def filtering_environment() -> jinja2.Environment:
    """Return a Jinja environment with the two list filters the role's loops use."""
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701 - the output is text, never HTML
    env.filters["intersect"] = lambda a, b: [x for x in a if x in b]
    env.filters["difference"] = lambda a, b: [x for x in a if x not in b]
    return env


def render(template: Path, values: dict[str, object]) -> str:
    """Render a role template with the filters the role uses."""
    env = jinja2.Environment(  # noqa: S701 - the output is text, never HTML
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True
    )
    env.filters["to_json"] = json.dumps
    # Ansible's bool filter, as the role's switches read it (see role_vars).
    env.filters["bool"] = lambda v: str(v).strip().lower() in ("true", "yes", "1")
    return env.from_string(template.read_text(encoding="utf-8")).render(**values)


def tasks() -> list[dict[str, object]]:
    """Return the role's tasks, flattened through blocks."""
    out: list[dict[str, object]] = []

    def walk(items: object) -> None:
        for item in cast(list[dict[str, object]], items):
            if "block" in item:
                walk(item["block"])
            else:
                out.append(item)

    walk(load_yaml(ROLE / "tasks" / "main.yml"))
    return out


def module_of(task: dict[str, object]) -> str:
    """Return the short name of the module a task calls."""
    reserved = {"name", "when", "register", "notify", "loop", "loop_control", "no_log", "diff",
                "failed_when", "changed_when", "vars", "check_mode", "tags",
                "delegate_to", "become", "until", "retries", "delay", "ignore_errors"}  # fmt: skip
    (name,) = [k for k in task if k not in reserved]
    return name.rsplit(".", 1)[-1]


def forbidden_in(text: str) -> list[str]:
    """Return the forbidden modules a tasks file calls, found by parsing it."""
    parsed = cast(list[dict[str, object]], YAML(typ="safe").load(text))
    found = []
    for task in parsed:
        try:
            name = module_of(task)
        except ValueError:
            continue
        if name in FORBIDDEN_MODULES:
            found.append(name)
    return found


class UnitTests(unittest.TestCase):
    """What the three unit files say."""

    def test_the_service_hands_the_key_to_the_account_under_the_name_the_config_expects(
        self,
    ) -> None:
        values = role_vars()
        text = SERVICE.read_text(encoding="utf-8")
        key_path = f"{values['provisioning_controller_host_ssh_key_directory']}/{module.KEY_NAME}"
        self.assertIn(
            f"LoadCredential={values['provisioning_controller_host_ssh_key_id']}:{key_path}\n", text
        )
        self.assertEqual(
            values["provisioning_controller_host_ssh_key_runtime_path"],
            f"/run/credentials/{values['provisioning_controller_host_service_unit']}/"
            f"{values['provisioning_controller_host_ssh_key_id']}",
        )

    def test_the_service_runs_as_the_account_and_runs_the_pass_with_the_roles_paths(self) -> None:
        values = role_vars()
        text = SERVICE.read_text(encoding="utf-8")
        self.assertIn(f"User={values['provisioning_controller_host_account']}\n", text)
        self.assertIn(f"Group={values['provisioning_controller_host_account']}\n", text)
        expected = (
            "ExecStart=/usr/bin/flock --exclusive"
            " /var/lib/branchleft/provisioning-controller/run-state.lock"
            f" {values['provisioning_controller_host_pass_program']}"
            f" --program {values['provisioning_controller_host_program']}"
            f" --config {values['provisioning_controller_host_config_file']}"
            f" --approvals {values['provisioning_controller_host_approvals_file']}"
            f" --state {values['provisioning_controller_host_run_state_file']}"
            f" --textfile {values['provisioning_controller_host_metrics_file']}\n"
        )
        self.assertIn(expected, text)
        self.assertIn(
            f"ConditionPathExists={values['provisioning_controller_host_program']}\n", text
        )
        self.assertIn(f"ReadWritePaths={values['provisioning_controller_host_state_dir']}\n", text)

    def test_the_service_is_a_plain_one_shot_with_the_sandbox_and_no_agent(self) -> None:
        text = SERVICE.read_text(encoding="utf-8")
        for needle in ("Type=oneshot", "NoNewPrivileges=yes", "ProtectSystem=strict",
                       "PrivateTmp=yes", "UMask=0077", "RestrictSUIDSGID=yes"):  # fmt: skip
            self.assertIn(needle, text)
        self.assertNotRegex(text, r"(?m)^\s*(Environment|EnvironmentFile)=(?!PATH=)")
        for word in AGENT_WORDS:
            self.assertNotIn(word, text)
        self.assertNotIn("%i", text)

    def test_the_unit_path_is_the_one_the_vars_name(self) -> None:
        values = role_vars()
        text = SERVICE.read_text(encoding="utf-8")
        self.assertIn(
            f"Environment=PATH={values['provisioning_controller_host_unit_path']}\n", text
        )

    def test_the_path_unit_watches_the_ledger_and_starts_the_service(self) -> None:
        values = role_vars()
        text = PATH_UNIT.read_text(encoding="utf-8")
        self.assertIn(
            f"PathChanged={values['provisioning_controller_host_approvals_file']}\n", text
        )
        self.assertIn(f"Unit={values['provisioning_controller_host_service_unit']}\n", text)
        self.assertIn("WantedBy=multi-user.target", text)

    def test_the_timer_starts_the_same_service_and_is_enabled_by_the_role_alone(self) -> None:
        values = role_vars()
        text = TIMER.read_text(encoding="utf-8")
        self.assertIn(f"Unit={values['provisioning_controller_host_service_unit']}\n", text)
        self.assertIn("OnUnitInactiveSec=", text)

    def test_the_service_unit_is_hidden_from_the_plan_diff_and_the_others_are_not(self) -> None:
        """The service unit carries the load directive the plan's scan reads as a credential."""
        values = role_vars()
        pattern = re.compile(
            r"(passw(or)?d|passphrase|secret|token|api[_-]?key|private[_-]?key|credential)"
            r'[A-Za-z0-9_.-]*"?\s*[:=]\s*"?[^\s"]{4,}',
            re.IGNORECASE | re.ASCII,
        )
        hidden = set(cast(list[str], values["provisioning_controller_host_units_hidden"]))
        for name in cast(list[str], values["provisioning_controller_host_units"]):
            matches = any(
                pattern.search(line)
                for line in (ROLE / "files" / name).read_text(encoding="utf-8").splitlines()
            )
            with self.subTest(name):
                self.assertEqual(matches, name in hidden)


class TaskTests(unittest.TestCase):
    """What the tasks may and may not do."""

    def test_no_task_calls_a_module_that_could_read_copy_or_run_the_key(self) -> None:
        self.assertEqual(
            forbidden_in((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")), []
        )

    def test_the_check_is_able_to_find_what_it_looks_for(self) -> None:
        planted = (
            "- name: x\n  ansible.builtin.slurp:\n    src: /etc/x\n"
            "- name: y\n  ansible.builtin.command: id\n"
        )
        self.assertEqual(forbidden_in(planted), ["slurp", "command"])

    def test_only_the_key_module_names_the_key_and_it_is_hidden(self) -> None:
        holders = []
        for task in tasks():
            text = json.dumps(task)
            if "ssh_key_directory" in text or "ssh_key_name" in text or module.KEY_NAME in text:
                holders.append(task)
        self.assertEqual([module_of(t) for t in holders], ["provisioning_controller_host_ssh_key"])
        (task,) = holders
        self.assertIs(task.get("no_log"), True)
        self.assertIs(task.get("diff"), False)

    def test_no_task_registers_or_prints_more_than_the_public_half(self) -> None:
        prints = [t for t in tasks() if module_of(t) == "debug"]
        for task in prints:
            text = json.dumps(task)
            with self.subTest(task["name"]):
                self.assertNotIn("ssh_key_directory", text)
                self.assertNotIn(".stdout", text)
                self.assertNotIn("content", text.replace("route inputs", ""))

    def test_every_written_path_is_one_of_the_roles_own(self) -> None:
        values = role_vars()
        env = filtering_environment()
        checked = 0
        for task in tasks():
            name = module_of(task)
            if name not in WRITING_MODULES:
                continue
            args = cast(dict[str, object], task.get(name) or task[f"ansible.builtin.{name}"])
            raw = str(args.get("dest") or args.get("path"))
            loop = task.get("loop")
            if isinstance(loop, str):
                expression = loop.strip()[2:-2].strip()
                loop = env.compile_expression(expression)(**values)
            items: list[object] = list(cast(list[object], loop)) if loop is not None else [None]
            for item in items:
                if isinstance(item, str):
                    item = _resolve(env, item, values)
                scope = {**values, "item": item}
                if raw.startswith("{{ item }}"):
                    scope["item"] = env.from_string(str(item)).render(**values)
                path = env.from_string(raw).render(**scope)
                if path.startswith("{{") or "{{" in path:
                    continue
                checked += 1
                with self.subTest(path):
                    self.assertTrue(path.startswith(ALLOWED_PREFIXES), path)
        self.assertGreaterEqual(checked, 15)

    def test_the_role_names_no_path_of_another_role_or_the_owners_data(self) -> None:
        text = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8") + (
            ROLE / "vars" / "main.yml"
        ).read_text(encoding="utf-8")
        for other in (
            "control-plane",
            "backup-worker",
            "host-inputs.json",
            "nextcloud",
            "ring-controller",
        ):
            self.assertNotIn(other, text)


class ModuleAgreementTests(unittest.TestCase):
    """The role's constants are the module's."""

    def test_the_key_name_modes_and_comment_agree(self) -> None:
        values = role_vars()
        self.assertEqual(values["provisioning_controller_host_ssh_key_name"], module.KEY_NAME)
        self.assertEqual(
            int(str(values["provisioning_controller_host_ssh_key_mode"]), 8), module.KEY_MODE
        )
        self.assertEqual(
            int(str(values["provisioning_controller_host_ssh_key_directory_mode"]), 8),
            module.DIR_MODE,
        )
        self.assertEqual(module.KEY_MODE, 0o400)
        self.assertEqual(module.DIR_MODE, 0o700)

    def test_the_key_is_not_under_the_directory_the_units_or_the_account_can_reach(self) -> None:
        values = role_vars()
        key_dir = str(values["provisioning_controller_host_ssh_key_directory"])
        self.assertTrue(
            key_dir.startswith(str(values["provisioning_controller_host_config_dir"]) + "/")
        )
        self.assertFalse(key_dir.startswith(str(values["provisioning_controller_host_state_dir"])))
        self.assertNotEqual(
            values["provisioning_controller_host_ssh_key_runtime_path"],
            f"{key_dir}/{module.KEY_NAME}",
        )

    def test_the_public_file_is_outside_the_key_directory(self) -> None:
        values = role_vars()
        public = str(values["provisioning_controller_host_ssh_public_file"])
        self.assertFalse(
            public.startswith(str(values["provisioning_controller_host_ssh_key_directory"]) + "/")
        )


class InterfaceTests(unittest.TestCase):
    """The argument spec and the defaults say the same thing, and refuse what the tasks refuse."""

    def spec(self) -> dict[str, dict[str, object]]:
        """Return the role's options."""
        document = cast(
            dict[str, dict[str, dict[str, dict[str, dict[str, object]]]]],
            load_yaml(ROLE / "meta" / "argument_specs.yml"),
        )
        return document["argument_specs"]["main"]["options"]

    def test_every_default_is_an_option_and_every_option_has_a_default_but_the_host_inputs(
        self,
    ) -> None:
        defaults = cast(dict[str, object], load_yaml(ROLE / "defaults" / "main.yml"))
        self.assertEqual(set(defaults), set(self.spec()) - set(HOST_INPUT_NAMES))

    def test_the_defaults_pass_the_spec_and_only_the_customer_stack_has_a_value(self) -> None:
        defaults = cast(dict[str, object], load_yaml(ROLE / "defaults" / "main.yml"))
        # The customer stack's size, database host and port, and storage region and endpoint are
        # set; every other default is empty, or off.
        self.assertEqual(
            {
                PREFIX + "customer_size",
                PREFIX + "customer_database_host",
                PREFIX + "customer_database_port",
                PREFIX + "customer_s3_region",
                PREFIX + "customer_s3_endpoint",
            },
            # The switches (false) and the empty lists are off; the release-records inputs are
            # empty text.
            {k for k, v in defaults.items() if not (v == "" or v is False or v == [])},
        )
        result = ArgumentSpecValidator(self.spec()).validate(defaults)
        self.assertFalse(result.error_messages)

    def test_the_two_account_names_are_host_inputs_with_no_default_and_no_requirement(
        self,
    ) -> None:
        # A default here would make the role run with a value the owner never gave, and a required
        # option would stop the play when the owner has not seeded the input yet (the host_inputs
        # registry holds the same rule).
        defaults = cast(dict[str, object], load_yaml(ROLE / "defaults" / "main.yml"))
        for name in HOST_INPUT_NAMES:
            with self.subTest(name):
                self.assertNotIn(name, defaults)
                option = self.spec()[name]
                self.assertNotIn("default", option)
                self.assertIsNot(option.get("required"), True)

    def test_the_two_account_names_are_held_out_of_logs(self) -> None:
        for name in HOST_INPUT_NAMES:
            self.assertIs(self.spec()[name].get("no_log"), True)

    def test_the_account_names_are_not_read_from_owner_vars(self) -> None:
        # The names live in ops1's private inputs file, never in the repository: no owner_vars file
        # may name them, so an edit that moved one back would show here.
        for path in (ROOT / "owner_vars").glob("*.yml"):
            text = path.read_text(encoding="utf-8")
            for name in HOST_INPUT_NAMES:
                with self.subTest(path=path.name, name=name):
                    self.assertNotIn(name, text)

    def test_the_patterns_accept_what_they_should_and_refuse_what_they_should_not(self) -> None:
        values = role_vars()
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43
        accepted = {
            "host_key_pattern": [key],
            "user_pattern": ["jump", "j_1-x"],
            "sha256_pattern": ["a" * 64],
            "bundle_url_pattern": ["https://example.test/a/b.tar.gz"],
        }
        refused = {
            "host_key_pattern": [
                key + " root@h",
                key + "\n",
                "ssh-rsa AAAAB3NzaC1yc2E",
                key[:-1],
                "",
            ],
            "user_pattern": ["Jump", "1jump", "j u", "jump\n", "a" * 33, ""],
            "sha256_pattern": ["A" * 64, "a" * 63, "a" * 64 + "\n"],
            "bundle_url_pattern": [
                "http://example.test/a",
                "https://u:p@example.test/a",
                "https://e.test/a?x=1",
            ],
        }
        for name, good in accepted.items():
            pattern = re.compile(str(values[PREFIX + name]))
            for text in good:
                with self.subTest(name=name, text=text):
                    self.assertTrue(pattern.match(text))
        for name, bad in refused.items():
            pattern = re.compile(str(values[PREFIX + name]))
            for text in bad:
                with self.subTest(name=name, text=text):
                    self.assertFalse(pattern.match(text))

    def test_the_customer_stack_patterns_accept_and_refuse_what_the_controller_does(self) -> None:
        values = role_vars()
        accepted = {
            "customer_size_pattern": ["small", "standard", "large"],
            "customer_host_pattern": ["10.20.1.200", "db-1.example"],
            "customer_region_pattern": ["hel1", "eu-west-2"],
            "customer_origin_pattern": ["https://gw.example", "https://gw.example:8443"],
            "customer_endpoint_pattern": [
                "https://hel1.your-objectstorage.com",
                "https://s3.example/prefix",
            ],
        }
        refused = {
            "customer_size_pattern": ["Small", "huge", "standard\n", "", "large "],
            "customer_host_pattern": ["", "-db", "db name", "db.example/x", "db\n"],
            "customer_region_pattern": ["HEL1", "", "eu west", "hel1\n"],
            "customer_origin_pattern": [
                "http://gw.example",
                "https://gw.example/",
                "https://gw.example/path",
                "https://",
            ],
            "customer_endpoint_pattern": [
                "https://s3.example/",
                "http://s3.example",
                "https://",
                "https://s3.example/a b",
                "https://s3.example\n",
            ],
        }
        for name, good in accepted.items():
            pattern = re.compile(str(values[PREFIX + name]))
            for text in good:
                with self.subTest(name=name, text=text):
                    self.assertTrue(pattern.match(text))
        for name, bad in refused.items():
            pattern = re.compile(str(values[PREFIX + name]))
            for text in bad:
                with self.subTest(name=name, text=text):
                    self.assertFalse(pattern.match(text))


# The keys version 0.3.0 reads at each level (runConfig.ts TOP_KEYS; sshEntryConfig.ts REQUIRED_KEYS
# and OPTIONAL_KEYS). A key outside these is refused by name, so a render with one is refused too.
TOP_LEVEL_KEYS = {
    "stateFile",
    "approvalsFile",
    "registerFile",
    "source",
    "database",
    "hosts",
    "sshEntry",
    "dbEntry",
    "edgeEntry",
    "backupEnrolDir",
    "retry",
    "reportTimeoutMs",
    "promotion",
    "rollout",
    "customerStack",
    "storageGateway",
}
SSH_ENTRY_KEYS = {
    "keyFile",
    "knownHostsFile",
    "jumpHops",
    "target",
    "inputs",
    "sshConfigFile",
    "sshProgram",
    "timeoutMs",
    "connectTimeoutSeconds",
    "maxOutputBytes",
    "maxPayloadBytes",
    "requireImageBeforeDeploy",
    "offlineAttestation",
    "releaseRecord",
}
# Switched on, the rollout needs the release-records reader and the trusted keys
# (sshEntry.releaseRecord).
RELEASE_ON = {
    PREFIX + "rollout_enabled": True,
    PREFIX + "rollout_sites": ["alpha-site"],
    PREFIX + "rollout_controller_uid": "1001",
    PREFIX + "release_record_endpoint": "https://nbg1.your-objectstorage.com",
    PREFIX + "release_record_bucket": "branchleft-release-records",
    PREFIX + "release_record_region": "nbg1",
    PREFIX + "release_record_credentials_file": "/root/.aws/release-reader",
    PREFIX + "release_record_trusted_keys_file": "/etc/branchleft/release-keys.pub",
}


OFFLINE_ON: dict[str, object] = {PREFIX + "offline_attestation_enabled": True}
STORE_VALID: dict[str, object] = {
    PREFIX + "release_record_endpoint": "https://nbg1.your-objectstorage.com",
    PREFIX + "release_record_bucket": "branchleft-release-records",
    PREFIX + "release_record_region": "nbg1",
}


def release_records_store_refusals() -> list[dict[str, object]]:
    """Return the offline attestation's assertions on the release-records store, by their names."""
    return [
        task
        for task in tasks()
        if "ansible.builtin.assert" in task
        and "release-records store" in str(task.get("name", "")).lower()
    ]


class OfflineAttestationRefusalTests(unittest.TestCase):
    """The offline attestation switch's store refusals, evaluated from the real task file.

    Sabotage: changing a `length > 0` guard to `length >= 0`, or loosening a shape pattern, turns
    the matching test below red. The shape tests were first shown red, before the assertion existed.
    """

    base: dict[str, object]

    @classmethod
    def setUpClass(cls) -> None:
        cls.base = role_vars()

    def refusing(self, overrides: dict[str, object], switch: bool = True) -> list[str]:
        """Return the names of the store assertions that refuse with these values."""
        scope = {**self.base, **STORE_VALID, **(OFFLINE_ON if switch else {}), **overrides}
        return [
            str(task.get("name"))
            for task in release_records_store_refusals()
            if refuses(task, scope)
        ]

    def test_the_two_store_assertions_are_present(self) -> None:
        self.assertEqual(2, len(release_records_store_refusals()))

    def test_every_store_input_set_in_its_shape_is_accepted(self) -> None:
        self.assertEqual([], self.refusing({}))

    def test_each_missing_store_input_is_refused_by_the_presence_assertion(self) -> None:
        for name in ("endpoint", "bucket", "region"):
            with self.subTest(name=name):
                refused = self.refusing({PREFIX + "release_record_" + name: ""})
                self.assertIn(
                    "Refuse the offline attestation switch on without its release-records store",
                    refused,
                )

    def test_each_malformed_store_input_is_refused_by_the_shape_assertion(self) -> None:
        bad = {
            "endpoint": [
                "nbg1.your-objectstorage.com",
                "http://nbg1.your-objectstorage.com",
                "https://nbg1.example/path",
            ],
            "bucket": ["BranchLeft", "ab"],
            "region": ["NBG1", "n"],
        }
        for name, values in bad.items():
            for value in values:
                with self.subTest(name=name, value=value):
                    refused = self.refusing({PREFIX + "release_record_" + name: value})
                    self.assertIn(
                        "Refuse the offline attestation switch on with a release-records store "
                        "in the wrong shape",
                        refused,
                    )

    def test_the_offline_attestation_refusals_run_before_the_configuration_is_written(self) -> None:
        # A refusal after the write would leave a half-configured block on the host.
        names = [str(task.get("name", "")) for task in tasks()]
        write = names.index(
            "Write the controller's configuration, closed to everyone but the account"
        )
        refusals = [
            index
            for index, name in enumerate(names)
            if "offline attestation" in name.lower() or "release-records reader key" in name.lower()
        ]
        self.assertTrue(refusals)
        for index in refusals:
            with self.subTest(name=names[index]):
                self.assertLess(index, write)

    def test_the_store_is_not_checked_while_the_switch_is_off(self) -> None:
        self.assertEqual(
            [],
            self.refusing({PREFIX + "release_record_endpoint": "nbg1"}, switch=False),
        )


class RolloutHoldListRefusalTests(unittest.TestCase):
    """The hold list's refusal, evaluated from the real task file.

    Sabotage: dropping the slug check on the hold list turns the bad-slug test below red.
    """

    @staticmethod
    def refusing(hold: object) -> list[str]:
        scope = {
            **role_vars(),
            PREFIX + "rollout_enabled": True,
            PREFIX + "rollout_hold_sites": hold,
        }
        return [
            str(task.get("name"))
            for task in tasks()
            if "ansible.builtin.assert" in task
            and "hold list" in str(task.get("name", "")).lower()
            and refuses(task, scope)
        ]

    def test_a_hold_list_of_slugs_is_accepted(self) -> None:
        self.assertEqual(self.refusing(["beta-site"]), [])
        self.assertEqual(self.refusing([]), [])

    def test_a_hold_entry_that_is_not_a_slug_is_refused(self) -> None:
        self.assertEqual(len(self.refusing(["../x"])), 1)
        self.assertEqual(len(self.refusing("beta-site")), 1)


class ConfigTests(unittest.TestCase):
    """The controller's configuration, as the role renders it."""

    @staticmethod
    def rendered(overrides: dict[str, object] | None = None) -> dict[str, object]:
        """Render the configuration with made-up route inputs and any overrides."""
        values = {
            **role_vars(),
            PREFIX + "edge1_jump_user": "jumpone",
            PREFIX + "edget_jump_user": "jumptwo",
            **(overrides or {}),
        }
        return cast(dict[str, object], json.loads(render(CONFIG_TEMPLATE, values)))

    def test_the_database_switch_is_off_and_the_config_names_the_two_files(self) -> None:
        values = role_vars()
        self.assertIs(False, values[PREFIX + "database_enabled"])
        config = self.rendered()
        self.assertNotIn("source", config)
        self.assertNotIn("database", config)
        self.assertEqual(config["approvalsFile"], values[PREFIX + "approvals_file"])
        self.assertEqual(config["registerFile"], values[PREFIX + "register_file"])

    def test_the_backup_enrolment_is_off_in_the_config_unless_the_one_switch_is_on(self) -> None:
        self.assertNotIn("backupEnrolDir", self.rendered())
        self.assertNotIn("backupEnrolDir", self.rendered({"tenant_backup_enrol_enabled": False}))
        on = self.rendered({"tenant_backup_enrol_enabled": True})
        self.assertEqual(on["backupEnrolDir"], "/var/lib/branchleft/backup-enrol")
        self.assertTrue(set(on) <= TOP_KEYS)

    def test_the_unit_may_write_only_the_requests_directory_of_the_exchange(self) -> None:
        text = SERVICE.read_text(encoding="utf-8")
        self.assertIn("ReadWritePaths=-/var/lib/branchleft/backup-enrol/requests\n", text)
        self.assertNotRegex(text, r"ReadWritePaths=-?/var/lib/branchleft/backup-enrol(/results)?\n")

    def test_switched_on_the_config_names_the_database_and_neither_file(self) -> None:
        values = role_vars()
        config = self.rendered(DATABASE_ON)
        self.assertTrue(set(config) <= TOP_KEYS)
        self.assertEqual(config["source"], "database")
        self.assertEqual(
            config["database"],
            {
                "host": DATABASE_ON[PREFIX + "database_host"],
                "port": values[PREFIX + "database_port"],
                "name": DATABASE_ON[PREFIX + "database_name"],
                "user": DATABASE_ON[PREFIX + "database_user"],
                "passwordFile": values[PREFIX + "database_password_runtime_path"],
                "tls": {},
            },
        )
        self.assertNotIn("approvalsFile", config)
        self.assertNotIn("registerFile", config)

    def test_switched_on_with_a_ca_file_names_it_under_tls(self) -> None:
        config = self.rendered(
            {**DATABASE_ON, PREFIX + "database_tls_ca_file": "/etc/branchleft/ca.pem"}
        )
        database = cast(dict[str, object], config["database"])
        self.assertEqual(database["tls"], {"caFile": "/etc/branchleft/ca.pem"})

    def test_switched_off_the_customer_stack_is_not_written_whatever_its_values(self) -> None:
        # With the switch off the file is the same text whatever the customer values are, and no
        # customerStack key appears in it.
        base = {
            **role_vars(),
            PREFIX + "edge1_jump_user": "jumpone",
            PREFIX + "edget_jump_user": "jumptwo",
        }
        plain = render(CONFIG_TEMPLATE, base)
        with_values = render(
            CONFIG_TEMPLATE,
            {
                **base,
                **CUSTOMER_ON,
                PREFIX + "customer_gateway_address": "https://gw.example",
                PREFIX + "customer_gateway_region": "eu-west-2",
                PREFIX + "customer_media_address": "https://media.example",
            },
        )
        self.assertNotIn("customerStack", plain)
        self.assertEqual(plain, with_values)

    def test_switched_on_with_no_sites_the_rollout_writes_no_list_and_holds_the_held_sites(
        self,
    ) -> None:
        config = self.rendered(
            {
                **RELEASE_ON,
                PREFIX + "rollout_sites": [],
                PREFIX + "rollout_hold_sites": ["beta-site"],
            }
        )
        self.assertEqual(
            config["rollout"],
            {
                "enabled": True,
                "holdSites": ["beta-site"],
                "controllerUid": 1001,
                "metricsFile": "/var/lib/branchleft/provisioning-controller-exporter/rollout.prom",
            },
        )

    def test_switched_on_the_rollout_renders_a_release_record_that_version_0_3_0_accepts(
        self,
    ) -> None:
        config = self.rendered(RELEASE_ON)
        self.assertLessEqual(set(config), TOP_LEVEL_KEYS)
        self.assertEqual(
            config["rollout"],
            {
                "enabled": True,
                "sites": ["alpha-site"],
                "controllerUid": 1001,
                "metricsFile": "/var/lib/branchleft/provisioning-controller-exporter/rollout.prom",
            },
        )
        ssh = cast(dict[str, object], config["sshEntry"])
        self.assertLessEqual(set(ssh), SSH_ENTRY_KEYS)
        record = cast(dict[str, object], ssh["releaseRecord"])
        self.assertEqual(set(record), {"store", "trustedKeysFile"})
        store = cast(dict[str, object], record["store"])
        self.assertEqual(set(store), {"endpoint", "bucket", "region", "credentialsFile"})
        # The rules of invalidStoreSettings (offlineProof and sshEntryTransport, 0.3.0).
        self.assertRegex(str(store["endpoint"]), r"^https://[a-z0-9.-]{1,253}(:[0-9]{1,5})?$")
        self.assertRegex(str(store["bucket"]), r"^[a-z0-9][a-z0-9.-]{2,62}$")
        self.assertRegex(str(store["region"]), r"^[a-z0-9-]{2,32}$")
        for path in (store["credentialsFile"], record["trustedKeysFile"]):
            self.assertRegex(str(path), r"^/[A-Za-z0-9._@+/-]+$")
            self.assertNotIn("..", str(path).split("/"))

    def test_the_offline_attestation_is_not_written_by_default(self) -> None:
        self.assertFalse(role_vars()[PREFIX + "offline_attestation_enabled"])
        self.assertNotIn("offlineAttestation", cast(dict[str, object], self.rendered()["sshEntry"]))
        self.assertNotIn(
            "offlineAttestation",
            cast(dict[str, object], self.rendered(RELEASE_ON)["sshEntry"]),
        )

    def test_switched_on_the_offline_attestation_names_the_release_records_reader(self) -> None:
        values = role_vars()
        config = self.rendered({**RELEASE_ON, PREFIX + "offline_attestation_enabled": True})
        ssh = cast(dict[str, object], config["sshEntry"])
        self.assertLessEqual(set(ssh), SSH_ENTRY_KEYS)
        attestation = cast(dict[str, object], ssh["offlineAttestation"])
        self.assertEqual(
            attestation,
            {
                "endpoint": RELEASE_ON[PREFIX + "release_record_endpoint"],
                "bucket": RELEASE_ON[PREFIX + "release_record_bucket"],
                "region": RELEASE_ON[PREFIX + "release_record_region"],
                "credentialsFile": values[PREFIX + "release_records_reader_file"],
            },
        )
        # The rules of invalidStoreSettings (sshEntryTransport.ts, 0.3.0).
        self.assertRegex(str(attestation["endpoint"]), r"^https://[a-z0-9.-]{1,253}(:[0-9]{1,5})?$")
        self.assertRegex(str(attestation["bucket"]), r"^[a-z0-9][a-z0-9.-]{2,62}$")
        self.assertRegex(str(attestation["region"]), r"^[a-z0-9-]{2,32}$")
        self.assertRegex(str(attestation["credentialsFile"]), r"^/[A-Za-z0-9._@+/-]+$")

    def test_the_reader_key_path_is_a_sealed_destination_the_sealing_role_accepts(self) -> None:
        # host_age_identity accepts only dest /etc/branchleft/sealed/<name>, with a
        # name of this shape (tasks/_sealed.yml and the NAME_PATTERN of
        # seal_host_value.py). The exact path is accepted; a path outside that
        # folder, the old one under inputs/, is refused.
        sealed_dest = re.compile(r"^/etc/branchleft/sealed/[a-z][a-z0-9-]{0,62}$")
        path = str(role_vars()[PREFIX + "release_records_reader_file"])
        self.assertEqual(path, "/etc/branchleft/sealed/release-records-reader")
        self.assertIsNotNone(sealed_dest.fullmatch(path))
        inputs = "/var/lib/branchleft/provisioning-controller/inputs"
        old = inputs + "/release-records-reader.credentials"
        self.assertIsNone(sealed_dest.fullmatch(old))
        self.assertIsNone(
            sealed_dest.fullmatch("/etc/branchleft/sealed/nested/release-records-reader")
        )

    def test_switched_on_the_customer_stack_names_the_required_keys_and_the_db_t1_host(
        self,
    ) -> None:
        values = role_vars()
        config = self.rendered({**DATABASE_ON, **CUSTOMER_ON})
        customer = cast(dict[str, object], config["customerStack"])
        self.assertEqual(CUSTOMER_REQUIRED, set(customer))
        self.assertEqual("standard", customer["size"])
        self.assertEqual(values[PREFIX + "db_t1_address"], customer["databaseHost"])
        self.assertEqual(3306, customer["databasePort"])
        self.assertEqual("hel1", customer["s3Region"])
        self.assertEqual("https://hel1.your-objectstorage.com", customer["s3Endpoint"])

    def test_switched_on_each_optional_customer_value_is_written_only_when_set(self) -> None:
        on = {**DATABASE_ON, **CUSTOMER_ON}
        optional = {
            "gateway_address": ("gatewayAddress", "https://gw.example"),
            "gateway_region": ("gatewayRegion", "eu-west-2"),
            "media_address": ("mediaAddress", "https://media.example"),
        }
        bare = cast(dict[str, object], self.rendered(on)["customerStack"])
        self.assertEqual(CUSTOMER_REQUIRED, set(bare))
        for name, (key, value) in optional.items():
            with self.subTest(name=name):
                customer = cast(
                    dict[str, object],
                    self.rendered({**on, PREFIX + "customer_" + name: value})["customerStack"],
                )
                self.assertEqual(CUSTOMER_REQUIRED | {key}, set(customer))
                self.assertEqual(value, customer[key])

    def test_switched_on_only_the_source_and_the_two_files_change(self) -> None:
        off = self.rendered()
        on = self.rendered(DATABASE_ON)
        for key in set(off) - {"approvalsFile", "registerFile"}:
            with self.subTest(key=key):
                self.assertEqual(on[key], off[key])

    def test_switched_off_the_edge_entry_is_absent_from_the_config(self) -> None:
        self.assertNotIn("edgeEntry", self.rendered({PREFIX + "edge_entry_enabled": False}))

    def test_the_edge_entry_is_on_and_reached_through_edge1_only(self) -> None:
        values = role_vars()
        self.assertIs(True, values[PREFIX + "edge_entry_enabled"])
        config = self.rendered()
        self.assertEqual(
            config["edgeEntry"],
            {
                "target": {"user": "edge-entry", "host": values[PREFIX + "edget_address"]},
                "jumpHops": [{"user": "jumpone", "host": values[PREFIX + "edge1_address"]}],
                "platformZone": values[PREFIX + "platform_zone"],
            },
        )
        self.assertTrue(set(config) <= TOP_KEYS)

    def test_the_edge_zone_is_the_one_edge_t_holds(self) -> None:
        stack = cast(dict[str, object], load_yaml(ROOT / "roles/edge_stack/vars/main.yml"))
        zones = cast(dict[str, object], stack["edge_stack_entry_zones"])
        self.assertEqual(zones["platformZone"], role_vars()[PREFIX + "platform_zone"])

    def test_it_is_json_with_only_keys_the_controller_accepts(self) -> None:
        config = self.rendered()
        self.assertTrue(set(config) <= TOP_KEYS)
        ssh = cast(dict[str, object], config["sshEntry"])
        self.assertTrue(set(ssh) <= SSH_KEYS)
        # ownersFile is named only while its gate is on (vars/main.yml),
        # so the expected set follows it.
        gate_on = role_vars()[PREFIX + "owners_key_enabled"] is True
        expected = SSH_INPUT_KEYS | ({"ownersFile"} if gate_on else set())
        self.assertEqual(set(cast(dict[str, object], ssh["inputs"])), expected)
        for spec in cast(dict[str, dict[str, object]], config["hosts"]).values():
            self.assertTrue(set(spec) <= HOST_KEYS)

    def test_it_names_the_roles_paths_and_the_estates_route(self) -> None:
        values = role_vars()
        config = self.rendered()
        self.assertEqual(config["stateFile"], values["provisioning_controller_host_run_state_file"])
        self.assertEqual(
            config["approvalsFile"], values["provisioning_controller_host_approvals_file"]
        )
        self.assertEqual(
            config["registerFile"], values["provisioning_controller_host_register_file"]
        )
        ssh = cast(dict[str, object], config["sshEntry"])
        self.assertEqual(
            ssh["keyFile"], values["provisioning_controller_host_ssh_key_runtime_path"]
        )
        self.assertEqual(
            ssh["knownHostsFile"], values["provisioning_controller_host_known_hosts_file"]
        )
        self.assertEqual(
            ssh["sshConfigFile"], values["provisioning_controller_host_ssh_config_file"]
        )
        self.assertEqual(
            ssh["jumpHops"],
            [
                {"user": "jumpone", "host": "10.20.1.10"},
                {"user": "jumptwo", "host": EDGET_PUBLIC},
            ],
        )
        self.assertEqual(ssh["target"], {"user": "tenant-entry", "host": "10.20.1.201"})

    def test_the_controller_programs_are_the_roles_two_files_and_every_path_is_absolute(
        self,
    ) -> None:
        values = role_vars()
        config = self.rendered()
        controller = cast(dict[str, dict[str, list[str]]], config["hosts"])["controller"]
        self.assertEqual(
            controller["argv"],
            [
                values["provisioning_controller_host_steps_program"],
                "--register", values["provisioning_controller_host_register_file"],
                "--escrow-dir", values["provisioning_controller_host_escrow_dir"],
            ],
        )  # fmt: skip
        self.assertEqual(
            (ROLE / "files" / str(values["provisioning_controller_host_steps_source"])).exists(),
            True,
        )

    def test_the_ssh_paths_have_only_the_characters_the_controller_allows(self) -> None:
        safe = re.compile(r"^/[A-Za-z0-9._@+/-]+$")
        ssh = cast(dict[str, object], self.rendered()["sshEntry"])
        for name in ("keyFile", "knownHostsFile", "sshConfigFile"):
            self.assertRegex(str(ssh[name]), safe)

    def test_the_slot_keys_the_controller_makes_are_under_the_state_directory_it_may_write(
        self,
    ) -> None:
        """The controller makes them in `slot-keys` beside its run state file."""
        values = role_vars()
        self.assertEqual(
            str(Path(str(values["provisioning_controller_host_run_state_file"])).parent),
            values["provisioning_controller_host_state_dir"],
        )
        self.assertIn(
            f"ReadWritePaths={values['provisioning_controller_host_state_dir']}",
            SERVICE.read_text(encoding="utf-8"),
        )

    def test_a_db_entry_is_rendered_and_meets_the_rules_parse_db_entry_applies(self) -> None:
        """parseRunConfig refuses the whole run when sshEntry has no dbEntry (sshEntryConfig.ts)."""
        values = role_vars()
        config = self.rendered()
        self.assertIn("dbEntry", config)
        db = cast(dict[str, object], config["dbEntry"])
        self.assertEqual(set(db), DB_KEYS)
        target = cast(dict[str, object], db["target"])
        self.assertTrue(set(target) <= ENDPOINT_KEYS)
        self.assertEqual(
            target,
            {
                "user": values[PREFIX + "db_entry_user"],
                "host": values[PREFIX + "db_t1_address"],
            },
        )
        self.assertEqual(db["handOverDir"], values[PREFIX + "handover_dir"])
        self.assertTrue(str(db["handOverDir"]).startswith("/"))

    def test_the_hand_over_directory_is_the_accounts_at_0750_as_the_controller_requires(
        self,
    ) -> None:
        """dbHandOver.ts refuses a directory with mode & 0o027 set, or another user's owner."""
        handover_task = [
            spec
            for task in tasks()
            if isinstance(spec := task.get("ansible.builtin.file"), dict)
            and spec.get("path") == "{{ " + PREFIX + "handover_dir }}"
        ]
        self.assertEqual(len(handover_task), 1)
        spec = handover_task[0]
        self.assertEqual(spec["owner"], "{{ " + PREFIX + "account }}")
        self.assertEqual(spec["group"], "{{ " + PREFIX + "account }}")
        self.assertEqual(spec["state"], "directory")
        self.assertEqual(int(str(spec["mode"]), 8) & 0o027, 0)
        self.assertEqual(
            str(Path(str(role_vars()[PREFIX + "handover_dir"])).parent),
            role_vars()[PREFIX + "state_dir"],
        )


def database_refusals() -> list[dict[str, object]]:
    """Return the role's assertions that concern the database switch, by their names."""
    return [
        task
        for task in tasks()
        if "ansible.builtin.assert" in task and "database" in str(task.get("name", "")).lower()
    ]


def refuses(task: dict[str, object], scope: dict[str, object]) -> bool:
    """Return whether the task's assertion stops the run in this scope.

    As Ansible does: the task's `when` is read first, then its `that` statements in order, and the
    first one that reads false refuses. A statement after a failed one is not evaluated.
    """
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701 - text, not HTML
    # Ansible's own test: a regular expression matched from the start, as re.match does. It turns a
    # value that is not text into text first, so only an `is string` line refuses the number 5.
    env.tests["match"] = lambda value, pattern: re.match(str(pattern), str(value)) is not None
    # Ansible's bool and trim filters, as the role's switches and key checks read them
    # (see role_vars).
    env.filters["bool"] = lambda v: str(v).strip().lower() in ("true", "yes", "1")
    env.filters["trim"] = lambda v: str(v).strip()
    when = task.get("when")
    if when is not None and not bool(env.compile_expression(str(when))(**scope)):
        return False
    spec = cast(dict[str, object], task["ansible.builtin.assert"])
    that = spec["that"]
    statements = (
        [str(that)] if isinstance(that, str) else [str(s) for s in cast(list[object], that)]
    )
    return not all(bool(env.compile_expression(s)(**scope)) for s in statements)


# What control_plane_db and control_plane hold when the one switch is on: read by this role by name.
SWITCH_ON_OUTSIDE: dict[str, object] = {
    "control_plane_db_controller_enabled": True,
    "control_plane_controller_socket_dir": "/var/lib/example/socket-dir",
    "control_plane_db_controller_credential_file": "/etc/example/login-password",
}
RUNTIME_DIR = "/run/credentials/provisioning-controller.service/"


class OneSwitchTests(unittest.TestCase):
    """The database switch is the one in control_plane_db, and off it renders nothing new."""

    def test_the_roles_own_switch_is_off_with_no_other_role_in_the_play(self) -> None:
        values = role_vars()
        self.assertIs(False, values[PREFIX + "database_enabled"])
        for name in ("host", "name", "user", "password_file"):
            self.assertEqual("", values[PREFIX + "database_" + name], name)

    def test_with_the_one_switch_on_every_connection_value_follows_it(self) -> None:
        values = role_vars(SWITCH_ON_OUTSIDE)
        self.assertIs(True, values[PREFIX + "database_enabled"])
        self.assertEqual(values[PREFIX + "database_host"], "/var/lib/example/socket-dir")
        self.assertEqual(values[PREFIX + "database_name"], "portal")
        self.assertEqual(values[PREFIX + "database_user"], "portal_controller_login")
        self.assertEqual(values[PREFIX + "database_password_file"], "/etc/example/login-password")

    def test_the_switch_on_with_a_maker_missing_leaves_a_value_empty_and_the_role_refuses(
        self,
    ) -> None:
        values = role_vars({"control_plane_db_controller_enabled": True})
        self.assertEqual("", values[PREFIX + "database_host"])
        self.assertEqual("", values[PREFIX + "database_password_file"])
        scope = {
            **values,
            "provisioning_controller_host_database_secret_stat": {
                "stat": {"exists": True, "isreg": True}
            },
            "ansible_check_mode": False,
        }
        refusing = [task for task in database_refusals() if refuses(task, scope)]
        self.assertEqual(2, len(refusing))

    def test_a_socket_directory_names_tls_off_and_the_credential_copy_the_unit_hands_it(
        self,
    ) -> None:
        values = role_vars(SWITCH_ON_OUTSIDE)
        config = ConfigTests.rendered(
            {
                PREFIX + "database_enabled": True,
                PREFIX + "database_host": values[PREFIX + "database_host"],
                PREFIX + "database_name": values[PREFIX + "database_name"],
                PREFIX + "database_user": values[PREFIX + "database_user"],
            }
        )
        database = cast(dict[str, object], config["database"])
        self.assertEqual("off", database["tls"])
        self.assertEqual(
            RUNTIME_DIR + str(values[PREFIX + "database_credential_id"]), database["passwordFile"]
        )
        self.assertEqual(
            values[PREFIX + "database_password_runtime_path"], database["passwordFile"]
        )
        self.assertTrue(set(config) <= TOP_KEYS)

    def test_a_network_host_keeps_verified_tls(self) -> None:
        database = cast(dict[str, object], ConfigTests.rendered(DATABASE_ON)["database"])
        self.assertEqual({}, database["tls"])

    def test_the_service_unit_itself_knows_nothing_of_the_database(self) -> None:
        text = SERVICE.read_text(encoding="utf-8")
        for word in ("database", "LoadCredential=database", "control-plane"):
            self.assertNotIn(word, text)
        # Exactly one credential: the ssh key's. The broker key is not loaded here: a static
        # unit may name only a source the role always makes; the broker key exists only with
        # the route on.
        self.assertEqual(1, text.count("LoadCredential="))
        self.assertIn(
            "LoadCredential=ssh-key:/etc/branchleft/provisioning-controller/ssh/id_ed25519", text
        )
        self.assertNotIn("broker-key", text)

    def test_the_drop_in_is_installed_only_while_on_and_removed_while_off(self) -> None:
        by_name = {str(t["name"]): t for t in tasks()}
        install = by_name[
            "Install the drop-in that hands the controller its database login's password file"
        ]
        remove = by_name["Remove the drop-in on a host where the database switch is off"]
        copy = cast(dict[str, object], install["ansible.builtin.copy"])
        self.assertEqual(install["when"], "provisioning_controller_host_database_enabled")
        self.assertIs(False, install["diff"])
        self.assertEqual(remove["when"], "not provisioning_controller_host_database_enabled")
        self.assertEqual(
            cast(dict[str, object], remove["ansible.builtin.file"]),
            {"path": "{{ provisioning_controller_host_database_dropin }}", "state": "absent"},
        )
        content = str(copy["content"])
        self.assertEqual(
            content,
            "[Service]\nLoadCredential={{ provisioning_controller_host_database_credential_id }}"
            ":{{ provisioning_controller_host_database_password_file }}\n",
        )
        self.assertEqual((copy["owner"], copy["group"], copy["mode"]), ("root", "root", "0644"))

    def test_the_drop_in_and_the_runtime_path_agree_with_the_unit_the_drop_in_extends(self) -> None:
        values = role_vars(SWITCH_ON_OUTSIDE)
        unit = str(values[PREFIX + "service_unit"])
        self.assertEqual(
            values[PREFIX + "database_dropin"],
            f"{values[PREFIX + 'unit_dir']}/{unit}.d/database.conf",
        )
        self.assertEqual(
            values[PREFIX + "database_password_runtime_path"],
            f"/run/credentials/{unit}/{values[PREFIX + 'database_credential_id']}",
        )
        # The credential's id is not the ssh key's, so the two never share a copy.
        self.assertNotEqual(
            values[PREFIX + "database_credential_id"], values[PREFIX + "ssh_key_id"]
        )


class DatabaseSwitchTests(unittest.TestCase):
    """The database switch's refusals, evaluated from the real task files."""

    base: dict[str, object]

    @classmethod
    def setUpClass(cls) -> None:
        cls.base = role_vars()

    def scope(self, overrides: dict[str, object] | None = None) -> dict[str, object]:
        """The role's variables with the switch on and every input set, then the overrides."""
        stat = {"stat": {"exists": True, "isreg": True}}
        return {
            **self.base,
            **DATABASE_ON,
            "provisioning_controller_host_database_secret_stat": stat,
            "ansible_check_mode": False,
            **(overrides or {}),
        }

    def refusing(self, scope: dict[str, object]) -> list[dict[str, object]]:
        """Return the database assertions that refuse in this scope."""
        return [task for task in database_refusals() if refuses(task, scope)]

    @staticmethod
    def fail_msg(task: dict[str, object]) -> str:
        return str(cast(dict[str, object], task["ansible.builtin.assert"])["fail_msg"])

    def test_the_refusals_are_present_and_none_of_them_is_no_log(self) -> None:
        found = database_refusals()
        self.assertGreaterEqual(len(found), 6)
        for task in found:
            with self.subTest(name=task.get("name")):
                self.assertIsNot(True, task.get("no_log"))

    def test_switched_on_with_every_input_set_nothing_refuses(self) -> None:
        self.assertEqual([], self.refusing(self.scope()))

    def test_switched_off_with_no_input_set_nothing_refuses(self) -> None:
        scope = self.scope(
            {
                PREFIX + "database_enabled": False,
                PREFIX + "database_host": "",
                PREFIX + "database_name": "",
                PREFIX + "database_user": "",
                PREFIX + "database_port": 0,
                PREFIX + "database_password_file": "",
                "provisioning_controller_host_database_secret_stat": {
                    "stat": {"exists": False, "isreg": False}
                },
            }
        )
        self.assertEqual([], self.refusing(scope))

    def test_each_unset_or_bad_connection_input_is_refused_and_named(self) -> None:
        cases: list[tuple[str, object]] = [
            (PREFIX + "database_host", ""),
            (PREFIX + "database_name", ""),
            (PREFIX + "database_user", ""),
            (PREFIX + "database_port", 0),
            (PREFIX + "database_port", 65536),
            (PREFIX + "database_port", "5432"),
            (PREFIX + "database_password_file", ""),
        ]
        for name, bad in cases:
            with self.subTest(name=name, value=bad):
                refusing = self.refusing(self.scope({name: bad}))
                self.assertEqual(1, len(refusing))
                self.assertIn(name, self.fail_msg(refusing[0]))

    def test_a_missing_or_non_regular_secret_file_is_refused_and_a_present_one_is_not(
        self,
    ) -> None:
        missing = {"stat": {"exists": False, "isreg": False}}
        a_directory = {"stat": {"exists": True, "isreg": False}}
        for stat in (missing, a_directory):
            with self.subTest(stat=stat):
                refusing = self.refusing(
                    self.scope({"provisioning_controller_host_database_secret_stat": stat})
                )
                self.assertEqual(1, len(refusing))
                self.assertIn("secret file", self.fail_msg(refusing[0]))

    def test_a_switch_that_is_not_true_or_false_is_refused(self) -> None:
        refusing = self.refusing(self.scope({PREFIX + "database_enabled": "yes"}))
        self.assertEqual(1, len(refusing))
        self.assertIn(PREFIX + "database_enabled", self.fail_msg(refusing[0]))


def customer_refusals() -> list[dict[str, object]]:
    """Return the role's assertions that concern the customer stack, by their names."""
    return [
        task
        for task in tasks()
        if "ansible.builtin.assert" in task and "customer" in str(task.get("name", "")).lower()
    ]


class CustomerStackRefusalTests(unittest.TestCase):
    """The customer stack's refusals, evaluated from the real task files."""

    base: dict[str, object]

    @classmethod
    def setUpClass(cls) -> None:
        cls.base = role_vars()

    def scope(self, overrides: dict[str, object] | None = None) -> dict[str, object]:
        """The role's variables with the switch and the customer values on, then the overrides."""
        return {**self.base, **DATABASE_ON, **CUSTOMER_ON, **(overrides or {})}

    def refusing(self, scope: dict[str, object]) -> list[dict[str, object]]:
        """Return the customer assertions that refuse in this scope."""
        return [task for task in customer_refusals() if refuses(task, scope)]

    @staticmethod
    def fail_msg(task: dict[str, object]) -> str:
        return str(cast(dict[str, object], task["ansible.builtin.assert"])["fail_msg"])

    def test_the_refusals_are_present_and_none_of_them_is_no_log(self) -> None:
        found = customer_refusals()
        self.assertEqual(8, len(found))
        for task in found:
            with self.subTest(name=task.get("name")):
                self.assertIsNot(True, task.get("no_log"))

    def test_switched_on_with_every_customer_input_set_nothing_refuses(self) -> None:
        self.assertEqual([], self.refusing(self.scope()))

    def test_the_storage_defaults_are_the_media_buckets_and_are_accepted(self) -> None:
        defaults = YAML(typ="safe").load(DEFAULTS.read_text(encoding="utf-8"))
        shipped = {name: defaults[name] for name in CUSTOMER_ON}
        source = (ROOT.parent / "hetzner" / "mediaBuckets.ts").read_text(encoding="utf-8")
        location = re.search(r"^export const MEDIA_LOCATION = '([^']+)';$", source, re.MULTILINE)
        address = re.search(r"^export const MEDIA_ENDPOINT = `([^`]+)`;$", source, re.MULTILINE)
        self.assertTrue(location and address, "hetzner/mediaBuckets.ts no longer states them")
        location, address = cast(re.Match[str], location), cast(re.Match[str], address)
        self.assertEqual(location.group(1), shipped[PREFIX + "customer_s3_region"])
        self.assertEqual(
            address.group(1).replace("${MEDIA_LOCATION}", location.group(1)),
            shipped[PREFIX + "customer_s3_endpoint"],
        )
        self.assertEqual([], self.refusing(self.scope(shipped)))

    def test_switched_on_with_the_optional_inputs_unset_nothing_refuses(self) -> None:
        unset: dict[str, object] = {
            PREFIX + "customer_gateway_address": "",
            PREFIX + "customer_gateway_region": "",
            PREFIX + "customer_media_address": "",
        }
        self.assertEqual([], self.refusing(self.scope(unset)))

    def test_switched_off_nothing_refuses_whatever_the_customer_inputs(self) -> None:
        bad = {
            PREFIX + "database_enabled": False,
            PREFIX + "customer_size": "huge",
            PREFIX + "customer_database_host": "db 1",
            PREFIX + "customer_database_port": 0,
            PREFIX + "customer_s3_region": "",
            PREFIX + "customer_s3_endpoint": "http://s3.example",
            PREFIX + "customer_gateway_address": "http://gw.example",
            PREFIX + "customer_gateway_region": "EU WEST",
            PREFIX + "customer_media_address": "https://media.example/",
        }
        self.assertEqual([], self.refusing(self.scope(bad)))

    def test_every_customer_check_is_written_to_run_only_while_the_switch_is_on(self) -> None:
        found = customer_refusals()
        self.assertEqual(8, len(found))
        for task in found:
            with self.subTest(name=task.get("name")):
                self.assertEqual("provisioning_controller_host_database_enabled", task.get("when"))

    def test_the_customer_checks_sit_beside_the_database_checks_before_any_change(self) -> None:
        # The customer checks follow the database checks and come before the route inputs' count,
        # and before the first task that changes the host, so a refusal costs nothing on the host.
        all_tasks = tasks()
        names = [str(task.get("name", "")) for task in all_tasks]
        checks = [
            index
            for index, task in enumerate(all_tasks)
            if "ansible.builtin.assert" in task and "customer" in names[index].lower()
        ]
        self.assertEqual(8, len(checks))
        last_database_check = names.index(
            "Refuse a database switch that is on with no database password file"
        )
        route_count = names.index("Count the route inputs that are set")
        read_only = {"assert", "set_fact", "stat", "debug", "fail"}
        first_change = min(
            index for index, task in enumerate(all_tasks) if module_of(task) not in read_only
        )
        for index in checks:
            with self.subTest(name=names[index]):
                self.assertLess(last_database_check, index)
                self.assertLess(index, route_count)
                self.assertLess(index, first_change)

    def test_each_required_customer_value_empty_or_wrong_is_refused_and_named(self) -> None:
        cases: list[tuple[str, object]] = [
            (PREFIX + "customer_size", "huge"),
            (PREFIX + "customer_size", ""),
            (PREFIX + "customer_size", "Standard"),
            (PREFIX + "customer_database_host", ""),
            (PREFIX + "customer_database_host", "db 1"),
            (PREFIX + "customer_database_port", 0),
            (PREFIX + "customer_database_port", 65536),
            (PREFIX + "customer_database_port", "3306"),
            (PREFIX + "customer_s3_region", ""),
            (PREFIX + "customer_s3_region", "HEL1"),
            (PREFIX + "customer_s3_endpoint", ""),
            (PREFIX + "customer_s3_endpoint", "http://s3.example"),
            (PREFIX + "customer_s3_endpoint", "https://s3.example/"),
            # Not text at all: refused by name, not by an error from the pattern test.
            (PREFIX + "customer_size", 5),
            (PREFIX + "customer_database_host", 5),
            (PREFIX + "customer_s3_region", 5),
            (PREFIX + "customer_s3_endpoint", ["https://s3.example"]),
        ]
        for name, bad in cases:
            with self.subTest(name=name, value=bad):
                refusing = self.refusing(self.scope({name: bad}))
                self.assertEqual(1, len(refusing))
                self.assertIn(name, self.fail_msg(refusing[0]))

    def test_each_optional_customer_value_set_with_the_wrong_shape_is_refused_and_named(
        self,
    ) -> None:
        cases: list[tuple[str, object]] = [
            (PREFIX + "customer_gateway_address", "http://gw.example"),
            (PREFIX + "customer_gateway_address", "https://gw.example/path"),
            (PREFIX + "customer_gateway_region", "EU WEST"),
            (PREFIX + "customer_media_address", "https://media.example/"),
            (PREFIX + "customer_gateway_address", 5),
            (PREFIX + "customer_gateway_region", 5),
            (PREFIX + "customer_media_address", 5),
        ]
        for name, bad in cases:
            with self.subTest(name=name, value=bad):
                refusing = self.refusing(self.scope({name: bad}))
                self.assertEqual(1, len(refusing))
                self.assertIn(name, self.fail_msg(refusing[0]))


class RegisterTests(unittest.TestCase):
    """The tenant register the role delivers."""

    def entry(self) -> dict[str, object]:
        """Return the one entry."""
        document = json.loads(REGISTER.read_text(encoding="utf-8"))
        (entry,) = document["entries"]
        return cast(dict[str, object], entry)

    def test_it_is_the_private_demo_tenant_with_nothing_public(self) -> None:
        entry = self.entry()
        self.assertEqual(entry["tenantId"], "6f3c9a1e-2b7d-4e58-8a14-9d0c5b7e2f61")
        self.assertEqual(entry["appHostSlot"], "demo-tenant")
        self.assertEqual(entry["hostnames"], [])
        self.assertIs(entry["mail"], False)
        self.assertIs(entry["backups"], False)
        self.assertEqual(entry["mediaMode"], "s3")

    def test_it_pins_the_image_by_digest_and_holds_no_secret(self) -> None:
        entry = self.entry()
        self.assertRegex(str(entry["imageDigest"]), r"^sha256:[0-9a-f]{64}$")
        self.assertRegex(str(entry["stateFolder"]), r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
        self.assertNotIn(str(entry["appHostSlot"]), str(entry["stateFolder"]))
        text = REGISTER.read_text(encoding="utf-8").lower()
        for word in ("password", "secret", "token", "key"):
            self.assertNotIn(word, text)


class SshClientFileTests(unittest.TestCase):
    """What the real ssh client applies to each hop, which the controller checks before it runs."""

    def values(self, directory: Path) -> dict[str, object]:
        """Return the vars with the known hosts file moved into a temporary place."""
        values = role_vars()
        values["provisioning_controller_host_known_hosts_file"] = str(directory / "known_hosts")
        return values

    def test_every_hop_is_pinned_batch_only_and_uses_the_key(self) -> None:
        """The controller's own start-up check, run against the rendered file with ssh -G."""
        ssh = shutil.which("ssh")
        self.assertIsNotNone(ssh, "the test needs an ssh client to show what the file does")
        with tempfile.TemporaryDirectory() as holder:
            directory = Path(holder)
            values = self.values(directory)
            config = directory / "ssh_config"
            config.write_text(render(SSH_CONFIG_TEMPLATE, values), encoding="utf-8")
            for address in ("10.20.1.10", EDGET_PUBLIC):
                shown = subprocess.run(  # noqa: S603 - the client named above, a file of this test
                    [str(ssh), "-G", "-F", str(config), "-l", "jumpone", address],
                    capture_output=True, text=True, check=True,
                ).stdout.splitlines()  # fmt: skip
                with self.subTest(address):
                    self.assertIn("stricthostkeychecking true", shown)
                    self.assertIn("batchmode yes", shown)
                    self.assertIn("identitiesonly yes", shown)
                    self.assertIn(f"userknownhostsfile {directory / 'known_hosts'}", shown)
                    self.assertIn("globalknownhostsfile /dev/null", shown)
                    self.assertIn(
                        "identityfile "
                        + str(values["provisioning_controller_host_ssh_key_runtime_path"]),
                        shown,
                    )

    def test_the_target_is_given_no_identity_by_the_file(self) -> None:
        """The slot key is the controller's own -i; the file offers the target no other."""
        ssh = shutil.which("ssh")
        self.assertIsNotNone(ssh)
        with tempfile.TemporaryDirectory() as holder:
            directory = Path(holder)
            config = directory / "ssh_config"
            config.write_text(render(SSH_CONFIG_TEMPLATE, self.values(directory)), encoding="utf-8")
            shown = subprocess.run(  # noqa: S603 - as above
                [str(ssh), "-G", "-F", str(config), "-l", "tenant-entry", "10.20.1.201"],
                capture_output=True, text=True, check=True,
            ).stdout  # fmt: skip
            self.assertNotIn("/run/credentials", shown)

    def test_the_known_hosts_file_pins_the_four_addresses(self) -> None:
        values = {
            **role_vars(),
            PREFIX + "edge1_host_key": "ssh-ed25519 AAAA1",
            PREFIX + "edget_host_key": "ssh-ed25519 AAAA2",
            PREFIX + "app_t1_host_key": "ssh-ed25519 AAAA3",
            PREFIX + "db_t1_host_key": "ssh-ed25519 AAAA4",
        }
        lines = [
            line
            for line in render(KNOWN_HOSTS_TEMPLATE, values).splitlines()
            if not line.startswith("#")
        ]
        self.assertEqual(
            lines,
            [
                "10.20.1.10 ssh-ed25519 AAAA1",
                f"{EDGET_PUBLIC} ssh-ed25519 AAAA2",
                "10.20.1.201 ssh-ed25519 AAAA3",
                "10.20.1.200 ssh-ed25519 AAAA4",
            ],
        )


ROLLOUT_SERVICE = ROLE / "files" / "provisioning-controller-rollout.service"
ROLLOUT_TIMER = ROLE / "files" / "provisioning-controller-rollout.timer"


class RolloutTimerTests(unittest.TestCase):
    """A periodic `--rollout` pass, so a stopped rollout is re-run and its stop record cleared.

    Without it nothing runs the rollout pass, a stop stays at 1 and the daily stop email never ends.
    """

    def test_the_rollout_service_runs_the_rollout_pass_alone(self) -> None:
        text = ROLLOUT_SERVICE.read_text(encoding="utf-8")
        exec_lines = [line for line in text.splitlines() if line.startswith("ExecStart=")]
        self.assertEqual(len(exec_lines), 1)
        exec_line = exec_lines[0]
        self.assertIn(
            "/opt/branchleft/provisioning-controller/current/bin/provisioning-controller", exec_line
        )
        self.assertIn(
            "--config /etc/branchleft/provisioning-controller/config-rollout.json --rollout",
            exec_line,
        )
        self.assertNotIn("--approval", exec_line)
        self.assertNotIn("provisioning-controller-pass", exec_line)
        self.assertIn("Type=oneshot", text)
        self.assertIn("User=provisioning-controller", text)
        self.assertIn(
            "ConditionPathExists=/opt/branchleft/provisioning-controller/current/bin/provisioning-controller",
            text,
        )

    def test_the_rollout_service_can_write_its_metrics_file(self) -> None:
        text = ROLLOUT_SERVICE.read_text(encoding="utf-8")
        self.assertIn("ReadWritePaths=/var/lib/branchleft/provisioning-controller-exporter\n", text)

    def test_the_rollout_timer_starts_the_rollout_service_periodically(self) -> None:
        text = ROLLOUT_TIMER.read_text(encoding="utf-8")
        self.assertIn("Unit=provisioning-controller-rollout.service\n", text)
        self.assertIn("OnUnitActiveSec=", text)
        self.assertIn("WantedBy=timers.target", text)

    def test_the_rollout_units_are_in_the_role_lists(self) -> None:
        values = role_vars()
        units = cast(list[str], values["provisioning_controller_host_units"])
        self.assertIn("provisioning-controller-rollout.service", units)
        self.assertIn("provisioning-controller-rollout.timer", units)
        hidden = cast(list[str], values["provisioning_controller_host_units_hidden"])
        self.assertIn("provisioning-controller-rollout.service", hidden)

    def test_a_task_removes_the_rollout_metrics_file_when_the_switch_is_off(self) -> None:
        removals: list[dict[str, object]] = []
        for task in tasks():
            spec = cast(dict[str, object], task.get("ansible.builtin.file", {}))
            path = str(spec.get("path", ""))
            if spec.get("state") == "absent" and path.endswith("/rollout.prom"):
                removals.append(task)
        self.assertEqual(len(removals), 1, "exactly one task removes rollout.prom")
        when = str(removals[0]["when"])
        self.assertIn("not", when)
        self.assertIn("provisioning_controller_host_rollout_enabled", when)

    def test_a_task_holds_the_rollout_timer_to_the_rollout_switch(self) -> None:
        holds = [t for t in tasks() if "rollout timer" in str(t.get("name", "")).lower()]
        self.assertEqual(len(holds), 1, "exactly one task holds the rollout timer")
        task = holds[0]
        name = module_of(task)
        args = cast(dict[str, object], task.get(name) or task[f"ansible.builtin.{name}"])
        enabled = str(args.get("enabled", ""))
        state = str(args.get("state", ""))
        self.assertIn("provisioning_controller_host_rollout_enabled", enabled)
        self.assertIn("provisioning_controller_host_bundle_sha256", enabled)
        self.assertIn("provisioning_controller_host_rollout_enabled", state)
        self.assertIn("stopped", state)

    def test_the_rollout_unit_has_the_database_drop_in_the_service_unit_has(self) -> None:
        by_name = {str(t["name"]): t for t in tasks()}
        install = by_name[
            "Install the drop-in that hands the rollout unit its database login's password file"
        ]
        args = cast(dict[str, object], install["ansible.builtin.copy"])
        self.assertEqual(args["dest"], "{{ provisioning_controller_host_rollout_dropin }}")
        self.assertEqual(install.get("diff"), False)
        content = str(args["content"])
        self.assertEqual(
            content,
            "[Service]\nLoadCredential={{ provisioning_controller_host_database_credential_id }}"
            ":{{ provisioning_controller_host_database_password_file }}\n",
        )
        values = role_vars(SWITCH_ON_OUTSIDE)
        self.assertEqual(
            values["provisioning_controller_host_rollout_dropin"],
            f"{values['provisioning_controller_host_unit_dir']}/"
            f"{values['provisioning_controller_host_rollout_service_unit']}.d/database.conf",
        )
        remove = by_name[
            "Remove the rollout unit's drop-in on a host where the database switch is off"
        ]
        self.assertEqual(remove.get("when"), "not provisioning_controller_host_database_enabled")

    def test_the_rollout_unit_reads_a_configuration_that_names_its_own_credentials(self) -> None:
        values = role_vars()
        unit = str(values["provisioning_controller_host_rollout_service_unit"])
        config = str(values["provisioning_controller_host_rollout_config_file"])
        text = (ROLE / "files" / "provisioning-controller-rollout.service").read_text(
            encoding="utf-8"
        )
        self.assertIn(f"--config {config} --rollout", text)
        self.assertNotIn("/etc/branchleft/provisioning-controller/config.json", text)
        self.assertEqual(
            values["provisioning_controller_host_rollout_database_password_runtime_path"],
            f"/run/credentials/{unit}/{values['provisioning_controller_host_database_credential_id']}",
        )
        self.assertEqual(
            values["provisioning_controller_host_rollout_ssh_key_runtime_path"],
            f"/run/credentials/{unit}/{values['provisioning_controller_host_ssh_key_id']}",
        )
        by_name = {str(t["name"]): t for t in tasks()}
        write = by_name[
            "Write the rollout pass's configuration, closed to everyone but the account"
        ]
        template = cast(dict[str, object], write["ansible.builtin.template"])
        self.assertEqual(
            template["dest"],
            "{{ provisioning_controller_host_rollout_config_file }}",
        )
        override = cast(dict[str, object], write["vars"])
        self.assertEqual(
            override["provisioning_controller_host_database_password_runtime_path"],
            "{{ provisioning_controller_host_rollout_database_password_runtime_path }}",
        )
        self.assertEqual(
            override["provisioning_controller_host_ssh_key_runtime_path"],
            "{{ provisioning_controller_host_rollout_ssh_key_runtime_path }}",
        )
        self.assertEqual(
            override["provisioning_controller_host_ssh_config_file"],
            "{{ provisioning_controller_host_rollout_ssh_config_file }}",
        )

    def test_both_passes_take_the_same_run_state_lock_before_they_run(self) -> None:
        # The approvals and rollout passes both write the run state, so each waits on one lock.
        lock = "/var/lib/branchleft/provisioning-controller/run-state.lock"
        for name in (
            "provisioning-controller.service",
            "provisioning-controller-rollout.service",
        ):
            text = (ROLE / "files" / name).read_text(encoding="utf-8")
            exec_lines = [line for line in text.splitlines() if line.startswith("ExecStart=")]
            self.assertEqual(len(exec_lines), 1, name)
            self.assertTrue(
                exec_lines[0].startswith(f"ExecStart=/usr/bin/flock --exclusive {lock} /opt/"),
                name,
            )
            self.assertIn(lock.rsplit("/", 1)[0], text)


class PromotionRouteConfigTests(unittest.TestCase):
    """The promotion block of the controller's config: absent while the switch is off.

    Sabotage: remove the switch's `if` in templates/config.json.j2; then
    test_the_block_is_absent_while_off goes red.
    """

    ON: dict[str, object] = {
        PREFIX + "promotion_enabled": True,
        PREFIX + "demo1_address": "10.20.5.5",
        PREFIX + "demo1_host_key": "ssh-ed25519 AAAAdemo",
        "demo_lifecycle_broker_url": "http://172.31.250.1:18090",
        PREFIX + "edge1_jump_user": "jumpone",
        PREFIX + "edget_jump_user": "jumptwo",
    }

    def config(self, overrides: dict[str, object]) -> dict[str, object]:
        values = {
            **role_vars(),
            PREFIX + "edge1_jump_user": "jumpone",
            PREFIX + "edget_jump_user": "jumptwo",
            **overrides,
        }
        return cast(dict[str, object], json.loads(render(CONFIG_TEMPLATE, values)))

    def test_the_block_is_absent_while_off(self) -> None:
        self.assertNotIn("promotion", self.config({}))

    def test_the_block_names_the_demo_export_and_the_controllers_own_key(self) -> None:
        promotion = cast(dict[str, object], self.config(self.ON)["promotion"])
        self.assertIs(True, promotion["enabled"])
        self.assertEqual(promotion["brokerUrl"], "http://127.0.0.1:18090")
        demo_ssh = cast(dict[str, object], promotion["demoSsh"])
        self.assertEqual(demo_ssh["target"], {"user": "promoexport", "host": "10.20.5.5"})
        self.assertEqual(demo_ssh["keyFile"], role_vars()[PREFIX + "ssh_key_runtime_path"])

    def test_the_broker_url_is_the_loopback_end_of_the_tunnel(self) -> None:
        # A host program arrives on lo; broker_tunnel_client drops 172.31.250.1:18090 unless the
        # packet comes from br-trialbk, so the controller reaches the broker at the tunnel's host
        # end.
        promotion = cast(dict[str, object], self.config(self.ON)["promotion"])
        self.assertEqual(promotion["brokerUrl"], "http://127.0.0.1:18090")

    def test_the_broker_key_is_read_by_path_outside_the_ssh_directory(self) -> None:
        # The account reads the key by path: it is the account's own (mode 0400, handed over by the
        # role) in a root-made directory, not under the root-only ssh/ directory.
        promotion = cast(dict[str, object], self.config(self.ON)["promotion"])
        self.assertEqual(
            promotion["brokerKeyFile"],
            "/etc/branchleft/provisioning-controller/promotion-broker/broker-signing-key",
        )
        self.assertNotIn("/ssh/", str(promotion["brokerKeyFile"]))

    def test_the_role_hands_the_broker_key_to_the_account_at_mode_0400(self) -> None:
        tasks = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertIn(
            "path: '{{ provisioning_controller_host_promotion_broker_key_file }}'\n"
            "    owner: '{{ provisioning_controller_host_account }}'\n"
            "    group: '{{ provisioning_controller_host_account }}'\n"
            "    mode: '0400'",
            tasks,
        )

    def test_the_service_does_not_load_the_broker_key_and_may_write_the_promotion_dir(self) -> None:
        text = SERVICE.read_text(encoding="utf-8")
        self.assertNotIn("broker-key", text)
        # The dash lets the unit start where the promotion route is off and the folder is absent.
        self.assertIn("ReadWritePaths=-/var/lib/branchleft/promotion", text)

    def test_the_rollout_pass_does_not_load_the_broker_key(self) -> None:
        text = (ROLE / "files" / "provisioning-controller-rollout.service").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("broker-key", text)
        self.assertEqual(
            role_vars()[PREFIX + "rollout_broker_key_runtime_path"],
            "/etc/branchleft/provisioning-controller/promotion-broker/broker-signing-key",
        )


if __name__ == "__main__":
    unittest.main()


_EXPRESSION_ENV = jinja2.Environment(undefined=jinja2.StrictUndefined, autoescape=True)


class NotOneTaskError(AssertionError):
    """The role does not have exactly one task with the name a test asks for."""

    def __init__(self, name: str, found: int) -> None:
        super().__init__(f"expected one task named {name!r}, found {found}")


def named_task(name: str) -> dict[str, object]:
    """Return the one task with this name.

    Raises:
        NotOneTaskError: when the role does not have exactly one task with that name.

    """
    found = [task for task in tasks() if task.get("name") == name]
    if len(found) != 1:
        raise NotOneTaskError(name, len(found))
    return found[0]


KEYS_REFUSAL = "Refuse a rollout switched on with no trusted public keys"
UID_REFUSAL = "Refuse a rollout switched on without the controller account's uid read from the host"
UID_READ = "Read the service account's uid from the host"


class RolloutGuardTests(unittest.TestCase):
    """The rollout's refusals, uid read and offline attestation block: each red when broken."""

    def test_a_rollout_with_no_trusted_public_keys_is_refused(self) -> None:
        task = named_task(KEYS_REFUSAL)
        keyed = {
            **role_vars(),
            **RELEASE_ON,
            PREFIX + "release_record_public_keys": "ssh-ed25519 AAAA",
        }
        empty = {**keyed, PREFIX + "release_record_public_keys": "  \n"}
        self.assertFalse(refuses(task, keyed))
        self.assertTrue(refuses(task, empty))

    def test_the_rollout_off_needs_no_trusted_public_keys(self) -> None:
        task = named_task(KEYS_REFUSAL)
        off = {
            **role_vars(),
            PREFIX + "rollout_enabled": False,
            PREFIX + "release_record_public_keys": "",
        }
        self.assertFalse(refuses(task, off))

    def test_a_rollout_with_no_uid_read_from_the_host_is_refused(self) -> None:
        task = named_task(UID_REFUSAL)
        read = {**role_vars(), **RELEASE_ON}
        unread = {**read, PREFIX + "rollout_controller_uid": ""}
        self.assertFalse(refuses(task, read))
        self.assertTrue(refuses(task, unread))

    def test_the_rollout_off_needs_no_uid(self) -> None:
        task = named_task(UID_REFUSAL)
        off = {
            **role_vars(),
            PREFIX + "rollout_enabled": False,
            PREFIX + "rollout_controller_uid": "",
        }
        self.assertFalse(refuses(task, off))

    def test_the_uid_is_read_from_field_one_of_the_account_entry_not_the_gid(self) -> None:
        fact = cast(dict[str, object], named_task(UID_READ)["ansible.builtin.set_fact"])
        expression = str(fact[PREFIX + "rollout_controller_uid"])
        expression = expression.strip().removeprefix("{{").removesuffix("}}").strip()
        scope = {
            **role_vars(),
            "getent_passwd": {"provisioning-controller": ["x", "1001", "2002"]},
            PREFIX + "account_present": True,
        }
        self.assertEqual("1001", _EXPRESSION_ENV.compile_expression(expression)(**scope))
        absent = {**scope, PREFIX + "account_present": False}
        self.assertEqual("", _EXPRESSION_ENV.compile_expression(expression)(**absent))

    def test_switched_on_offline_attestation_renders_the_reader_block_and_off_it_is_absent(
        self,
    ) -> None:
        on = ConfigTests.rendered({**RELEASE_ON, PREFIX + "offline_attestation_enabled": True})
        ssh = cast(dict[str, object], on["sshEntry"])
        block = cast(dict[str, object], ssh["offlineAttestation"])
        self.assertEqual(
            block,
            {
                "endpoint": RELEASE_ON[PREFIX + "release_record_endpoint"],
                "bucket": RELEASE_ON[PREFIX + "release_record_bucket"],
                "region": RELEASE_ON[PREFIX + "release_record_region"],
                "credentialsFile": role_vars()[PREFIX + "release_records_reader_file"],
            },
        )
        off = ConfigTests.rendered(RELEASE_ON)
        self.assertNotIn("offlineAttestation", cast(dict[str, object], off["sshEntry"]))

    def test_offline_attestation_with_the_rollout_off_renders_no_empty_store(self) -> None:
        config = ConfigTests.rendered(
            {PREFIX + "rollout_enabled": False, PREFIX + "offline_attestation_enabled": True}
        )
        self.assertNotIn("offlineAttestation", cast(dict[str, object], config["sshEntry"]))

    def test_offline_attestation_on_with_the_rollout_off_is_refused_not_skipped(self) -> None:
        task = named_task(OFFLINE_NEEDS_ROLLOUT)
        off = {
            **role_vars(),
            PREFIX + "rollout_enabled": False,
            PREFIX + "offline_attestation_enabled": True,
        }
        on = {**off, PREFIX + "rollout_enabled": True}
        self.assertTrue(refuses(task, off))
        self.assertFalse(refuses(task, on))
        self.assertFalse(refuses(task, {**off, PREFIX + "offline_attestation_enabled": False}))


OFFLINE_NEEDS_ROLLOUT = "Refuse the offline attestation switch on while the rollout is off"


class SealedReaderPathTests(unittest.TestCase):
    """The reader key's destination is the sealed route's path for its name."""

    def test_the_reader_file_is_the_sealed_destination_for_its_name(self) -> None:
        dest = str(role_vars()[PREFIX + "release_records_reader_file"])
        self.assertTrue(dest.startswith("/etc/branchleft/sealed/"), dest)
        name = dest.removeprefix("/etc/branchleft/sealed/")
        self.assertRegex(name, r"^[a-z][a-z0-9-]{0,62}$")


KEYS_WRITE = "Write the release-record trusted public keys, the account's and closed to others"
READER_SHAPE = (
    "Refuse a rollout switched on with a release-records reader that is not set "
    "or has the wrong shape"
)


def runs(task: dict[str, object], scope: dict[str, object]) -> bool:
    """Return whether the task runs in this scope: every `when` line is true, or there is none."""
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701 - text, not HTML
    env.filters["bool"] = lambda v: str(v).strip().lower() in ("true", "yes", "1")
    when = task.get("when")
    if when is None:
        return True
    lines = [str(when)] if isinstance(when, str) else [str(w) for w in cast(list[object], when)]
    return all(bool(env.compile_expression(line)(**scope)) for line in lines)


class TrustedKeysWriteTests(unittest.TestCase):
    """The release-record trusted keys: one task writes them, rollout on only, mode 0600."""

    def test_the_trusted_keys_are_written_by_exactly_one_task(self) -> None:
        self.assertEqual("copy", module_of(named_task(KEYS_WRITE)))

    def test_the_trusted_keys_write_runs_only_with_the_rollout_on_and_the_account_present(
        self,
    ) -> None:
        task = named_task(KEYS_WRITE)
        on = {**role_vars(), **RELEASE_ON, PREFIX + "account_present": True}
        absent = {**on, PREFIX + "account_present": False}
        off = {**on, PREFIX + "rollout_enabled": False}
        self.assertTrue(runs(task, on))
        self.assertFalse(runs(task, absent))
        self.assertFalse(runs(task, off))

    def test_the_trusted_keys_file_is_mode_0600_and_the_accounts(self) -> None:
        copy = cast(dict[str, object], named_task(KEYS_WRITE)["ansible.builtin.copy"])
        self.assertEqual("0600", copy["mode"])
        self.assertEqual("{{ provisioning_controller_host_account }}", copy["owner"])
        self.assertEqual("{{ provisioning_controller_host_account }}", copy["group"])


class ReleaseReaderShapeTests(unittest.TestCase):
    """The reader shape refusal: a rollout on with a badly shaped reader is refused."""

    def test_a_rollout_with_the_reader_in_the_shape_the_controller_reads_is_not_refused(
        self,
    ) -> None:
        task = named_task(READER_SHAPE)
        self.assertFalse(refuses(task, {**role_vars(), **RELEASE_ON}))

    def test_a_rollout_with_a_badly_shaped_reader_input_is_refused(self) -> None:
        task = named_task(READER_SHAPE)
        bad = {
            "release_record_endpoint": "http://nbg1.your-objectstorage.com",
            "release_record_bucket": "B",
            "release_record_region": "",
            "release_record_credentials_file": "relative/reader",
        }
        for key, value in bad.items():
            with self.subTest(key=key):
                scope = {**role_vars(), **RELEASE_ON, PREFIX + key: value}
                self.assertTrue(refuses(task, scope))

    def test_the_rollout_off_needs_no_reader(self) -> None:
        task = named_task(READER_SHAPE)
        off = {
            **role_vars(),
            PREFIX + "rollout_enabled": False,
            PREFIX + "release_record_bucket": "B",
        }
        self.assertFalse(refuses(task, off))


class KeysRefusalOrderTests(unittest.TestCase):
    """The empty-keys refusal comes before the first task that changes the host."""

    def test_the_empty_keys_refusal_sits_before_any_change(self) -> None:
        all_tasks = tasks()
        names = [str(task.get("name", "")) for task in all_tasks]
        read_only = {"assert", "set_fact", "stat", "debug", "fail"}
        first_change = min(
            index for index, task in enumerate(all_tasks) if module_of(task) not in read_only
        )
        self.assertLess(names.index(KEYS_REFUSAL), first_change)
