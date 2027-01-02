"""Unit tests that hold the role's files and tasks to what the ring controller host must be.

The tests read the real files, never a copy. Each control that a test names was run red on a
sabotaged copy and green on the file as shipped (the pull request records both). The checks that
look for a forbidden thing are first shown able to find it, on text made to hold it.

The model-key and agent-binary deny-list has one home, `modelFreeEnvironment.ts` in the ring
controller (branchLeft/ghost-platform). It is not restated here. This role keeps the unit's
environment to an exact allow-list of names and a fixed PATH, which needs no deny-list; the only
strings below that look like a deny-list entry are the sabotage inputs of the tests themselves.
"""

import ast
import re
import unittest
from collections.abc import Mapping
from pathlib import Path
from typing import cast

import jinja2
from ansible.module_utils.common.arg_spec import ArgumentSpecValidator
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
SERVICE = ROLE / "files" / "ring-controller.service"
TIMER = ROLE / "files" / "ring-controller.timer"
ENV_TEMPLATE = ROLE / "templates" / "ring-controller.env.j2"
DIGEST = "a" * 64
# The controller's own numbers (ghost-platform, services/ring-controller:
# `TICK_UNIT_TIMEOUT_SECONDS`, `longestTickStepMs()` and `TICK_TIMEOUT_MARGIN`).
# One bump is its 60-minute deadline. The longest step is a bake pass over a full ring of 6 with
# a probe and a revert each, plus its hold. The controller's test holds its constant above its
# bound; this one holds the unit's value to the same.
TICK_UNIT_TIMEOUT_SECONDS = 5400
ONE_BUMP_SECONDS = 3600
LONGEST_TICK_STEP_SECONDS = 4020
TICK_TIMEOUT_MARGIN = 1.25

# The names the environment file holds with the bundle digest empty (an inert host). Its file is
# unchanged from before the bundle-scoped names were added, and a test pins that.
ENV_BASE_LIST = [
    "RING_CONTROLLER_RECORD_SIGNING_KEY_NAME",
    "RING_CONTROLLER_RECORD_PUBLIC_KEY_FILE",
    "RING_CONTROLLER_STATE_DIR",
    "RING_CONTROLLER_HOLD_GAUGE_DIR",
    "RING_CONTROLLER_HOLD_APP_ID",
    "RING_CONTROLLER_HOLD_APP_INSTALLATION_ID",
    "RING_CONTROLLER_HOLD_APP_KEY_FILE",
    "RING_CONTROLLER_LEDGER_S3_ENDPOINT",
    "RING_CONTROLLER_LEDGER_WRITER_KEY_FILE",
]
# The names written only once the bundle digest is set: the release-record reader, the register, the probe reader.
ENV_BUNDLE_LIST = [
    "RING_CONTROLLER_RELEASE_RECORD_ENDPOINT",
    "RING_CONTROLLER_RELEASE_RECORD_BUCKET",
    "RING_CONTROLLER_RELEASE_RECORD_REGION",
    "RING_CONTROLLER_RELEASE_RECORD_CREDENTIALS_FILE",
    "RING_CONTROLLER_RELEASE_RECORD_TRUSTED_KEYS_FILE",
    "RING_CONTROLLER_REGISTER_FILE",
    "RING_CONTROLLER_PROBE_PORT",
    "RING_CONTROLLER_PROBE_HOSTS",
]
# Every name the file may hold.
ENV_ALLOW_LIST = ENV_BASE_LIST + ENV_BUNDLE_LIST
# A bundle digest and the release-record inputs, for the renders that write the bundle-scoped names.
BUNDLE_VARIABLES: dict[str, object] = {
    "ring_controller_host_bundle_sha256": DIGEST,
    "ring_controller_host_bundle_url": "https://bundles.example.test/ring.tar.gz",
    "ring_controller_host_release_record_endpoint": "https://store.example.test",
    "ring_controller_host_release_record_bucket": "ring-records",
    "ring_controller_host_release_record_region": "eu-west-1",
    "ring_controller_host_release_record_credentials_file": "/etc/branchleft/ring-controller/reader.cred",
    "ring_controller_host_release_record_trusted_keys_file": "/etc/branchleft/ring-controller/trusted.pem",
    "ring_controller_host_register_file": "/var/lib/branchleft/ring-register/register.json",
    "health_collector_host_hosts": [
        {"name": "app1", "address": "10.0.0.5"},
        {"name": "db1", "address": "172.16.3.9"},
    ],
}
# The one input the role used to take that nothing read. The old name is refused, never ignored.
RETIRED_INPUT = "ring_controller_host_ledger_url"
RETIRED_INPUT_ENV_NAME = "RING_CONTROLLER_LEDGER_URL"
CHECKS = ROLE.parents[1] / "checks"
# What the role no longer has: a push key, a push remote, a pinned host key, an OpenSSH key, and
# the program that made them. A word of one of these in a shipped file is a leftover.
RETIRED_WORDS = (
    "push_remote",
    "push_known_hosts",
    "known_hosts",
    "PUSH_IDENTITY",
    "SIGNING_IDENTITY",
    "ssh-keygen",
    "ssh_keygen",
    "ledger-signing",
    "ledger_key",
    "push_key",
    "keys_directory",
)
# Where the role may put a file: its own directories, its own two units, nothing else.
ALLOWED_PREFIXES = (
    "/etc/branchleft/ring-controller",
    "/var/lib/branchleft/ring-controller",
    "/opt/branchleft/ring-controller",
    "/etc/systemd/system/ring-controller.service",
    "/etc/systemd/system/ring-controller.timer",
)
# The modules whose destination is a path the role writes.
WRITING_MODULES = {"copy", "template", "file", "get_url", "unarchive"}
FORBIDDEN_MODULES = {"shell", "command", "script", "raw", "slurp", "pipe", "fetch", "lineinfile"}
# Paths of other roles and of the owner's data: the role names none of them.
OTHER_PATHS = (
    "/etc/branchleft/control-plane",
    "/etc/branchleft/backup-worker",
    "/etc/branchleft/host-inputs.json",
    "/etc/branchleft/content-safety",
    "/var/lib/nextcloud",
    "/var/lib/branchleft/control-plane",
    "/opt/branchleft/control-plane",
    "/opt/branchleft/backup-worker",
    "nextcloud",
)


def load(path: Path) -> object:
    """Load a YAML file with the safe loader."""
    return YAML(typ="safe").load(path.read_text(encoding="utf-8"))


def role_vars() -> dict[str, object]:
    """Return the role's vars/main.yml."""
    return cast("dict[str, object]", load(ROLE / "vars" / "main.yml"))


WRITER_KEY = "ring_controller_host_ledger_writer_key"
ENDPOINT_DEFAULT = "https://nbg1.your-objectstorage.com"


def role_defaults() -> dict[str, object]:
    """Return the role's defaults/main.yml."""
    return cast("dict[str, object]", load(ROLE / "defaults" / "main.yml"))


def tasks() -> list[dict[str, object]]:
    """Return the role's tasks."""
    return cast("list[dict[str, object]]", load(ROLE / "tasks" / "main.yml"))


def render(text: str, variables: Mapping[str, object] | None = None) -> str:
    """Render a Jinja string with the role's vars, defaults and any extra values.

    The role's own variables hold templates of each other, so they are resolved first, a few
    passes deep, and the text is rendered against the resolved values.
    """
    merged: dict[str, object] = {**role_defaults(), **role_vars(), **(variables or {})}
    # Ansible text and unit files, never HTML, so there is nothing to escape.
    # trim_blocks matches Ansible's template engine, so a block tag leaves no blank line behind.
    environment = jinja2.Environment(  # noqa: S701
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True, trim_blocks=True
    )
    for _ in range(5):
        merged = {key: _render_value(environment, value, merged) for key, value in merged.items()}
    return environment.from_string(text).render(**merged)


def _render_value(
    environment: jinja2.Environment, value: object, scope: dict[str, object]
) -> object:
    """Render a string, or each string of a list, against the scope."""
    if isinstance(value, str) and "{{" in value:
        return environment.from_string(value).render(**scope)
    if isinstance(value, list):
        return [_render_value(environment, item, scope) for item in value]
    return value


def resolved_list(template: str) -> list[str]:
    """Return the items of a loop that is `{{ some_role_list }}` or a literal list as strings."""
    name = template.strip().removeprefix("{{").removesuffix("}}").strip()
    merged = {**role_defaults(), **role_vars()}
    # The split loops of the units: `list | intersect(other)` and `list | difference(other)`.
    split = re.fullmatch(r"(\w+) \| (intersect|difference)\((\w+)\)", name)
    if split:
        whole = [render(str(i)) for i in cast("list[object]", merged[split[1]])]
        other = [render(str(i)) for i in cast("list[object]", merged[split[3]])]
        return [i for i in whole if (i in other) == (split[2] == "intersect")]
    items = merged[name]
    return [render(str(item)) for item in cast("list[object]", items)]


def unit_keys(text: str) -> list[tuple[str, str]]:
    """Return each Key=value line of a unit file as a pair, in file order."""
    return [
        (line.split("=", 1)[0], line.split("=", 1)[1])
        for line in text.splitlines()
        if "=" in line and not line.lstrip().startswith("#") and not line.startswith("[")
    ]


def env_names(text: str) -> list[str]:
    """Return the variable names an environment file defines."""
    return [
        line.split("=", 1)[0]
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#") and "=" in line
    ]


def environment_problems(text: str, required: list[str] | None = None) -> list[str]:
    """Return what is wrong with an environment file: any name off the list, a missing required name, or a model-shaped one."""
    wanted = ENV_BASE_LIST if required is None else required
    problems = [f"name off the allow-list: {n}" for n in env_names(text) if n not in ENV_ALLOW_LIST]
    problems += [f"model-shaped name: {n}" for n in env_names(text) if _model_shaped(n)]
    problems += [f"allow-list name missing: {n}" for n in wanted if n not in env_names(text)]
    return problems


def _model_shaped(name: str) -> bool:
    """Whether a name looks like a model key (a sabotage input of this test, not the deny-list)."""
    return name.endswith("_API_KEY") or name.startswith("ANTHROPIC_")


def module_of(task: dict[str, object]) -> str | None:
    """Return the short name of the module a task calls, or None for a block."""
    keywords = {
        "name", "when", "loop", "loop_control", "register", "notify", "no_log", "diff",
        "failed_when", "changed_when", "check_mode", "tags", "vars", "block", "rescue",
        "always", "become", "environment", "delegate_to", "until", "retries", "delay",
    }  # fmt: skip
    for key in task:
        if key not in keywords:
            return str(key).rsplit(".", 1)[-1]
    return None


def named(name_start: str) -> dict[str, object]:
    """Return the one task whose name starts with the text.

    Raises:
        AssertionError: when no task, or more than one, matches.
    """
    found = [t for t in tasks() if str(t.get("name", "")).startswith(name_start)]
    if len(found) != 1:
        message = f"{len(found)} tasks start with {name_start!r}"
        raise AssertionError(message)
    return found[0]


def args_of(task: dict[str, object]) -> dict[str, object]:
    """Return the arguments of a task's module."""
    module = module_of(task)
    for key, value in task.items():
        if str(key).rsplit(".", 1)[-1] == module and isinstance(value, dict):
            return cast("dict[str, object]", value)
    return {}


class UnitFileTests(unittest.TestCase):
    """The service is a plain, single-instance, hardened unit that matches the process lock."""

    def setUp(self) -> None:
        self.service = SERVICE.read_text(encoding="utf-8")
        self.timer = TIMER.read_text(encoding="utf-8")
        self.service_keys = unit_keys(self.service)

    def values(self, key: str) -> list[str]:
        return [v for k, v in self.service_keys if k == key]

    def test_the_unit_is_plain_never_templated_and_names_no_instance(self) -> None:
        self.assertNotIn("@", SERVICE.name)
        self.assertNotIn("@", TIMER.name)
        for text in (self.service, self.timer):
            self.assertNotIn("%i", text)
            self.assertNotIn("%I", text)
            self.assertNotIn("{{", text)
            self.assertNotIn("{%", text)
        self.assertEqual(role_vars()["ring_controller_host_service_unit"], SERVICE.name)
        self.assertEqual(role_vars()["ring_controller_host_timer_unit"], TIMER.name)

    def test_the_unit_runs_once_per_tick_as_the_service_account_and_not_as_root(self) -> None:
        self.assertEqual(self.values("Type"), ["oneshot"])
        self.assertEqual(self.values("User"), [role_vars()["ring_controller_host_account"]])
        self.assertEqual(self.values("Group"), [role_vars()["ring_controller_host_account"]])
        self.assertNotEqual(self.values("User"), ["root"])

    def test_the_unit_is_hardened(self) -> None:
        for key, value in (
            ("NoNewPrivileges", "yes"),
            ("ProtectSystem", "strict"),
            ("ProtectHome", "yes"),
            ("PrivateTmp", "yes"),
        ):
            with self.subTest(key=key):
                self.assertEqual(self.values(key), [value])
        self.assertEqual(
            self.values("ReadWritePaths"),
            [
                role_vars()["ring_controller_host_state_dir"],
                role_vars()["ring_controller_host_hold_gauge_dir"],
            ],
        )

    def test_the_gauge_file_is_readable_by_node_exporter_under_the_units_umask(self) -> None:
        # The sink writes the textfile gauge at 0644 and the unit's umask applies on top.
        # node-exporter is another account, so group and other read must survive the mask.
        # Without it the textfile collector drops the file and no hold alert can fire on ops1.
        (umask,) = self.values("UMask")
        mode = 0o644 & ~int(umask, 8) & 0o777
        message = f"the gauge would be {mode:04o} under UMask={umask}, unreadable by node-exporter"
        self.assertEqual(mode & 0o044, 0o044, message)

    def test_the_unit_does_not_set_a_private_network_because_the_lock_lives_there(self) -> None:
        # processLock.ts binds an abstract-namespace socket in the network namespace. A private
        # namespace would hide it from a second copy started by hand, so the single-instance
        # guarantee would rest on systemd alone.
        self.assertEqual(self.values("PrivateNetwork"), [])
        self.assertNotRegex(self.service, r"(?mi)^\s*PrivateNetwork\s*=\s*(yes|true|1)")
        self.assertNotIn("JoinsNamespaceOf", self.service)

    def test_the_unit_has_one_environment_file_and_one_environment_the_fixed_path(self) -> None:
        self.assertEqual(
            self.values("EnvironmentFile"), [role_vars()["ring_controller_host_env_file"]]
        )
        self.assertEqual(
            self.values("Environment"),
            ["PATH=" + str(role_vars()["ring_controller_host_unit_path"])],
        )
        self.assertEqual(self.values("PassEnvironment"), [])
        self.assertEqual(self.values("UnsetEnvironment"), [])

    def test_the_path_is_four_system_directories_and_names_no_user_or_release_directory(
        self,
    ) -> None:
        path = str(role_vars()["ring_controller_host_unit_path"]).split(":")
        self.assertEqual(path, ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin"])

    def test_the_unit_names_no_model_key_and_no_agent_binary(self) -> None:
        for text in (self.service, self.timer, ENV_TEMPLATE.read_text(encoding="utf-8")):
            self.assertNotRegex(text, r"[A-Z0-9_]*_API_KEY")
            self.assertNotIn("ANTHROPIC_", text)
            self.assertNotRegex(text, r"(?i)\bclaude\b")

    def test_the_condition_the_start_and_the_link_are_one_path(self) -> None:
        current = str(role_vars()["ring_controller_host_current_link"])
        binary = f"{current}/{role_vars()['ring_controller_host_binary_relative']}"
        self.assertEqual(self.values("ConditionPathExists"), [binary])
        self.assertEqual(self.values("ExecStart"), [binary])

    def test_the_service_is_started_by_the_timer_only(self) -> None:
        self.assertNotIn("[Install]", self.service)
        self.assertIn("[Install]", self.timer)
        self.assertIn(f"Unit={SERVICE.name}", self.timer)
        self.assertIn("WantedBy=timers.target", self.timer)

    def test_the_tick_and_the_timeout_are_the_constants_the_controller_is_told(self) -> None:
        self.assertIn("OnUnitInactiveSec=5min", self.timer)
        self.assertEqual(self.values("TimeoutStartSec"), [str(TICK_UNIT_TIMEOUT_SECONDS)])

    def test_the_timeout_is_above_the_longest_step_one_tick_takes_with_margin(self) -> None:
        """A tick is one bounded step; the unit must outlast the slowest one."""
        timeout = int(self.values("TimeoutStartSec")[0])
        self.assertGreater(timeout, ONE_BUMP_SECONDS)
        self.assertGreaterEqual(timeout, LONGEST_TICK_STEP_SECONDS * TICK_TIMEOUT_MARGIN)
        # The old value, shorter than one bump, is the one that killed a release halfway.
        self.assertGreater(timeout, 1800)

    def test_the_key_reaches_the_account_by_one_systemd_load_and_nothing_else(self) -> None:
        """The key wiring: systemd (root) reads the 0400 file and hands the account a copy."""
        key_file = (
            f"{role_vars()['ring_controller_host_record_key_directory']}/"
            f"{role_vars()['ring_controller_host_record_key_name']}"
        )
        key_id = role_vars()["ring_controller_host_record_key_id"]
        self.assertEqual(self.values("LoadCredential"), [f"{key_id}:{key_file}"])
        # The account is never given the file on disk: no path setting of the unit names it, and
        # no other directive hands a credential in.
        for key, value in self.service_keys:
            if key != "LoadCredential":
                self.assertNotIn("record-signing", value, key)
        for other in ("SetCredential", "ImportCredential", "LoadCredentialEncrypted"):
            self.assertEqual(self.values(other), [], other)
        self.assertEqual(self.values("User"), [role_vars()["ring_controller_host_account"]])

    def test_the_name_the_environment_file_gives_is_the_name_the_unit_loads_the_key_under(
        self,
    ) -> None:
        key_id = str(role_vars()["ring_controller_host_record_key_id"])
        self.assertEqual(self.values("LoadCredential")[0].split(":", 1)[0], key_id)
        text = render(ENV_TEMPLATE.read_text(encoding="utf-8"))
        self.assertIn(f"RING_CONTROLLER_RECORD_SIGNING_KEY_NAME={key_id}\n", text)

    def test_the_load_line_is_the_reason_the_service_unit_is_hidden_from_the_plan(self) -> None:
        # The plan's secret scan reads the directive as an assignment, so the service unit's diff
        # is hidden and the timer's is not. If the directive went, the hide would be for nothing.
        scan = re.compile(
            r"(passw(or)?d|passphrase|secret|token|api[_-]?key|private[_-]?key|credential)"
            r'[A-Za-z0-9_.-]*"?\s*[:=]\s*"?[^\s"]{4,}',
            re.IGNORECASE | re.ASCII,
        )
        self.assertTrue(any(scan.search(line) for line in self.service.split("\n")))
        self.assertFalse(any(scan.search(line) for line in self.timer.split("\n")))
        self.assertFalse(
            any(scan.search(line) for line in ENV_TEMPLATE.read_text("utf-8").split("\n"))
        )


class EnvironmentFileTests(unittest.TestCase):
    """The unit's environment is an exact allow-list of names, all public."""

    def setUp(self) -> None:
        self.template = ENV_TEMPLATE.read_text(encoding="utf-8")

    def sample(self, text: str) -> str:
        return render(text)

    def test_the_rendered_names_equal_the_allow_list_exactly(self) -> None:
        self.assertEqual(env_names(self.sample(self.template)), ENV_BASE_LIST)
        self.assertEqual(environment_problems(self.sample(self.template)), [])

    def test_the_check_can_see_a_model_key_or_a_stray_name_added_to_the_file(self) -> None:
        # The control: the same check, run on text made to hold the forbidden thing, finds it.
        for extra in ("FOO_API_KEY=x", "ANTHROPIC_X=x", "OTHER_NAME=x", "PATH=/tmp/agent"):
            with self.subTest(extra=extra):
                problems = environment_problems(self.sample(self.template) + extra + "\n")
                self.assertTrue(problems, extra)
        self.assertTrue(
            environment_problems(
                self.sample(self.template).replace("RING_CONTROLLER_STATE_DIR", "X")
            )
        )

    def test_the_file_is_public_values_only_and_none_of_them_is_an_input_secret(self) -> None:
        # Every value is a role input or a role constant: nothing is read from a lookup, a
        # file or a fact, so no value can be anything but public.
        for line in self.template.splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                for name in re.findall(r"\{\{\s*([a-z_]+)\s*\}\}", line):
                    self.assertTrue(name.startswith("ring_controller_host_"), name)
        self.assertNotRegex(self.template, r"lookup|query|slurp|ansible_facts|hostvars|vault")

    def test_the_retired_ledger_name_is_not_in_the_file_whatever_the_input_holds(self) -> None:
        for text in (
            render(self.template),
            render(self.template, {RETIRED_INPUT: "https://x.test"}),
        ):
            self.assertNotIn(RETIRED_INPUT_ENV_NAME, text)
            self.assertEqual(env_names(text), ENV_BASE_LIST)


class TaskTests(unittest.TestCase):
    """The tasks keep the key material hidden, touch only the role's paths and refuse early."""

    def test_the_writer_key_file_is_written_only_when_set_as_the_accounts_mode_0400_and_hidden(
        self,
    ) -> None:
        """The control: a mode, an owner, a hide or a guard on the set case goes red here."""
        task = named("Write the ledger writer key file")
        self.assertEqual(module_of(task), "copy")
        args = args_of(task)
        self.assertEqual(args["dest"], "{{ ring_controller_host_ledger_writer_key_file }}")
        self.assertEqual(args["mode"], "0400")
        self.assertEqual(args["owner"], "{{ ring_controller_host_account }}")
        self.assertEqual(args["group"], "{{ ring_controller_host_account }}")
        self.assertIs(task.get("no_log"), True)
        self.assertIs(task.get("diff"), False)
        self.assertIn(
            "ring_controller_host_ledger_writer_key | default('', true) | length > 0",
            str(task.get("when")),
        )
        self.assertIn("ring_controller_host_account_present", str(task.get("when")))

    def test_every_task_that_names_the_writer_key_hides_it_and_its_diff(self) -> None:
        named_key = [t for t in tasks() if "ledger_writer_key" in str(t)]
        self.assertGreaterEqual(len(named_key), 4)
        for task in named_key:
            self.assertIs(task.get("no_log"), True, task.get("name"))
            self.assertIs(task.get("diff"), False, task.get("name"))

    def test_the_refusal_names_the_input_and_never_its_value(self) -> None:
        task = named("Refuse a ledger writer key that is set")
        self.assertEqual(module_of(task), "assert")
        message = str(args_of(task).get("fail_msg", ""))
        self.assertNotIn("ring_controller_host_ledger_writer_key }}", message)
        self.assertIn("ring_controller_host_ledger_writer_key must be one line", message)

    def test_the_only_task_that_writes_the_key_path_is_the_guarded_copy(self) -> None:
        writers = [
            t for t in tasks() if "ledger_writer_key_file" in str(t) and module_of(t) == "copy"
        ]
        self.assertEqual(
            [t.get("name") for t in writers],
            ["Write the ledger writer key file, as two lines, only when the owner has set the key"],
        )

    def test_the_refusals_control_gives_each_case_the_roles_endpoint_default_unless_it_names_one(
        self,
    ) -> None:
        """A case that names no endpoint runs with the role's default, as the converge did.

        Forcing an empty endpoint on every case rewrote the environment file on the control run
        (the default is an origin), so the control changed the host. The sabotage: `default('')`.
        """
        case = (ROLE / "molecule" / "refusals" / "tasks" / "case.yml").read_text(encoding="utf-8")
        self.assertIn(
            "ring_controller_host_ledger_endpoint: "
            "'{{ ring_controller_host_refusals_case.endpoint | "
            "default(scenario_ledger_endpoint) }}'",
            case,
        )
        self.assertNotIn("endpoint | default('')", case)

    def test_the_default_scenario_leaves_the_key_set_for_the_configured_check(self) -> None:
        """The configured check plans the role on the instance verify leaves behind.

        verify unsets the key last, which removes the file, so the last apply verify makes must put
        the key back: otherwise the configured check finds the file missing and reports a change.
        The control: the verify as shipped ends with an apply that unsets the key.
        """
        plays = cast("list[dict[str, object]]", load(ROLE / "molecule" / "default" / "verify.yml"))
        tasks_ = [
            cast("dict[str, object]", task)
            for play in plays
            for task in cast("list[object]", play.get("tasks", []))
        ]
        applies = [t for t in tasks_ if any(str(k).endswith("include_role") for k in t)]
        self.assertTrue(applies)
        self.assertNotIn("vars", applies[-1], applies[-1].get("name"))

    def test_the_refusals_scenario_spells_out_the_roles_endpoint_default(self) -> None:
        """The scenario's copy of the default must equal the role's, so a change of one fails."""
        scenario = cast(
            "dict[str, dict[str, dict[str, dict[str, dict[str, object]]]]]",
            load(ROLE / "molecule" / "refusals" / "molecule.yml"),
        )["provisioner"]["inventory"]["group_vars"]["all"]
        defaults = cast("dict[str, object]", load(ROLE / "defaults" / "main.yml"))
        self.assertEqual(
            scenario["scenario_ledger_endpoint"], defaults["ring_controller_host_ledger_endpoint"]
        )

    def test_the_key_is_made_in_a_directory_of_its_own_that_only_the_account_can_enter(
        self,
    ) -> None:
        """The copy module makes a new file at the umask mode first: the directory must be closed.

        The control: a directory mode another account can enter, an owner that is not the
        account, a directory that is the world-readable config directory, or a file outside
        the directory goes red here (the run test shows the file readable in that case).
        """
        task = named("Make the ledger writer key directory")
        self.assertEqual(module_of(task), "file")
        args = args_of(task)
        self.assertEqual(args["state"], "directory")
        # Root's directory, readable by the account's group only: the account enters it to read
        # the key.
        self.assertEqual(args["owner"], "root")
        self.assertEqual(args["group"], "{{ ring_controller_host_account }}")
        self.assertEqual(
            args["mode"], "{{ ring_controller_host_ledger_writer_key_directory_mode }}"
        )
        self.assertIs(task.get("no_log"), True)
        self.assertIs(task.get("diff"), False)
        variables = role_vars()
        self.assertEqual(variables["ring_controller_host_ledger_writer_key_directory_mode"], "0750")
        directory = render("{{ ring_controller_host_ledger_writer_key_directory }}")
        key_file = render("{{ ring_controller_host_ledger_writer_key_file }}")
        config = render("{{ ring_controller_host_config_dir }}")
        self.assertNotEqual(directory, config)
        self.assertEqual(str(Path(directory).parent), config)
        self.assertEqual(str(Path(key_file).parent), directory)
        # The controller reads the path from the environment file, so the file names the same path.
        self.assertIn(
            f"RING_CONTROLLER_LEDGER_WRITER_KEY_FILE={key_file}\n",
            render(ENV_TEMPLATE.read_text("utf-8")),
        )

    def test_the_directory_is_made_before_the_key_is_written_and_is_never_the_keys_own_task(
        self,
    ) -> None:
        names = [str(t.get("name")) for t in tasks()]
        directory = names.index(str(named("Make the ledger writer key directory").get("name")))
        write = names.index(str(named("Write the ledger writer key file").get("name")))
        self.assertLess(directory, write)
        makers = [
            str(t.get("name"))
            for t in tasks()
            if "ledger_writer_key_directory }}" in str(t) and module_of(t) in WRITING_MODULES
        ]
        self.assertEqual(makers, [names[directory]])

    def test_a_plan_does_not_need_a_file_the_check_mode_copy_cannot_make(self) -> None:
        """Check mode makes nothing, so the assert on the file runs only when the file is there.

        The control: the run test fails the same plan when this guard is taken off.
        """
        stop = named("Stop if the ledger writer key file is not the account's")
        clauses = " ".join(str(c) for c in cast("list[object]", stop["when"]))
        self.assertIn("ansible_check_mode", clauses)
        self.assertIn("ring_controller_host_ledger_writer_key_stat.stat.exists", clauses)
        self.assertIn("ring_controller_host_ledger_writer_key_write is not changed", clauses)

    def test_the_copys_result_is_emptied_and_unsetting_removes_the_file(self) -> None:
        names = [str(t.get("name")) for t in tasks()]
        stop_task = named("Stop if the ledger writer key file is not the account's")
        stop = names.index(str(stop_task.get("name")))
        forget = named("Forget the result of the ledger writer key write")
        self.assertEqual(module_of(forget), "set_fact")
        self.assertEqual(args_of(forget), {"ring_controller_host_ledger_writer_key_write": {}})
        self.assertGreater(names.index(str(forget.get("name"))), stop)
        remove = named("Remove the ledger writer key file when the owner has not set")
        self.assertEqual(module_of(remove), "file")
        self.assertEqual(args_of(remove)["state"], "absent")
        self.assertEqual(args_of(remove)["path"], "{{ item }}")
        self.assertEqual(
            remove["loop"],
            [
                "{{ ring_controller_host_ledger_writer_key_file }}",
                "{{ ring_controller_host_ledger_writer_key_old_file }}",
            ],
        )
        self.assertIn("length == 0", str(remove["when"]))
        self.assertIs(remove.get("no_log"), True)
        self.assertIs(remove.get("diff"), False)

    def test_the_writer_key_shape_takes_two_tokens_and_nothing_more(self) -> None:
        pattern = re.compile(str(role_vars()["ring_controller_host_ledger_writer_key_pattern"]))
        self.assertTrue(pattern.match("AKIAEXAMPLE wJalrXUtnFEMI/K7MDENG+bPxRfiCY="))
        for bad in ("AKIAEXAMPLE", "a  b", "a b c", "a\nb", "a b\n", " a b", "a\tb"):
            self.assertIsNone(pattern.match(bad), repr(bad))

    def test_the_key_module_task_is_hidden_and_its_diff_is_off_and_it_is_the_only_one(self) -> None:
        users = [t for t in tasks() if module_of(t) == "ring_controller_host_record_key"]
        self.assertEqual(len(users), 1)
        task = users[0]
        self.assertIs(task.get("no_log"), True)
        self.assertIs(task.get("diff"), False)
        self.assertNotIn("block", task)
        self.assertEqual(
            args_of(task),
            {
                "directory": "{{ ring_controller_host_record_key_directory }}",
                "public_file": "{{ ring_controller_host_record_public_file }}",
            },
        )

    def test_the_hide_is_not_loosened_by_a_task_that_unhides_it_or_prints_the_result(self) -> None:
        text = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertNotRegex(text, r"no_log:\s*(false|no)")
        self.assertNotRegex(text, r"diff:\s*(true|yes)")
        # The only readers of the module's result are the refusal assert, the public copy and the
        # debug line, and they name the public field and the refusal message only.
        uses = re.findall(r"ring_controller_host_record_key_result\.([a-z_]+)", text)
        self.assertEqual(sorted(set(uses)), ["msg", "public_key"])

    def test_the_role_never_names_the_private_file_outside_the_module_task(self) -> None:
        """Only the module reads the key: no stat, copy, file or fact of any task names it."""
        for task in tasks():
            if module_of(task) == "ring_controller_host_record_key":
                continue
            text = str(task)
            self.assertNotIn("record_key_name", text, task.get("name"))
            self.assertNotIn("record_key_directory", text, task.get("name"))
            self.assertNotIn("record-signing.key", text, task.get("name"))

    def test_the_public_half_is_written_world_readable_from_the_modules_result(self) -> None:
        task = named("Write the public half")
        self.assertEqual(module_of(task), "copy")
        args = args_of(task)
        self.assertEqual(args["content"], "{{ ring_controller_host_record_key_result.public_key }}")
        self.assertEqual(args["dest"], "{{ ring_controller_host_record_public_file }}")
        self.assertEqual(args["owner"], "root")
        self.assertEqual(args["mode"], "{{ ring_controller_host_record_public_mode }}")
        self.assertEqual(role_vars()["ring_controller_host_record_public_mode"], "0444")
        # A plan on a fresh host cannot know it, and must not fail for it.
        self.assertIn("length > 0", str(task["when"]))

    def test_the_key_is_made_after_the_directory_it_sits_in_and_before_the_units(self) -> None:
        names = [str(t.get("name")) for t in tasks()]
        made = names.index(str(named("Make the directories the role owns").get("name")))
        key = names.index(str(named("Make the record-signing key").get("name")))
        public = names.index(str(named("Write the public half").get("name")))
        unit = names.index(str(named("Install the unit whose diff").get("name")))
        self.assertLess(made, key)
        self.assertLess(key, public)
        self.assertLess(public, unit)

    def test_no_task_runs_a_program_reads_a_key_or_looks_up_a_file(self) -> None:
        for task in tasks():
            self.assertNotIn(module_of(task), FORBIDDEN_MODULES, task.get("name"))
        text = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertNotRegex(text, r"lookup\(|query\(|\bpipe\b|\|\s*b64decode|\bslurp\b")
        for task in tasks():
            if module_of(task) == "stat":
                target = str(args_of(task).get("path", ""))
                self.assertNotIn("record_key", target)
                self.assertNotIn("key_name", target)
                self.assertIs(args_of(task).get("get_checksum"), False, task.get("name"))

    def test_no_literal_destination_is_outside_the_roles_own_paths(self) -> None:
        # Every path a writing task names, resolved against vars/main.yml, sits under one of
        # the allowed prefixes. A loop item is resolved against the loop's own list.
        seen: list[str] = []
        for task in tasks():
            if module_of(task) not in WRITING_MODULES:
                continue
            args = args_of(task)
            for key in ("dest", "path"):
                if key not in args:
                    continue
                templates = [str(args[key])]
                if "{{ item }}" in templates[0]:
                    loop = task["loop"]
                    items = (
                        [render(str(i)) for i in cast("list[object]", loop)]
                        if isinstance(loop, list)
                        else resolved_list(str(loop))
                    )
                    templates = [templates[0].replace("{{ item }}", i) for i in items]
                seen.extend(render(template) for template in templates)
        self.assertGreater(len(seen), 8)
        outside = [p for p in seen if not p.startswith(ALLOWED_PREFIXES)]
        self.assertEqual(outside, [])

    def test_no_file_of_the_role_names_a_path_of_another_role_or_the_owners_data(self) -> None:
        for path in sorted(ROLE.rglob("*")):
            if not path.is_file() or "molecule" in path.parts or "tests" in path.parts:
                continue
            if path.suffix not in {".yml", ".j2", ".service", ".timer", ".py"}:
                continue
            text = path.read_text(encoding="utf-8")
            for other in OTHER_PATHS:
                with self.subTest(file=path.name, other=other):
                    self.assertNotIn(other, text)

    def test_the_inputs_are_refused_before_anything_changes(self) -> None:
        changing = {
            "group", "user", "file", "copy", "template", "get_url", "unarchive",
            "systemd_service", "ring_controller_host_record_key",
        }  # fmt: skip
        first_change = next(i for i, t in enumerate(tasks()) if module_of(t) in changing)
        before = tasks()[:first_change]
        self.assertGreaterEqual(len([t for t in before if module_of(t) == "assert"]), 4)
        # And every input is read by an assert before the group is made.
        text = "\n".join(str(t) for t in before)
        for name in role_defaults():
            self.assertIn(name, text)

    def test_the_bundle_is_held_to_its_digest_before_it_is_unpacked_and_before_the_link_moves(
        self,
    ) -> None:
        names = [str(t.get("name")) for t in tasks()]
        download = names.index(named("Download the bundle").get("name"))  # type: ignore[arg-type]
        unpack = names.index(str(named("Unpack the bundle").get("name")))
        check = names.index(str(named("Require the program").get("name")))
        link = names.index(str(named("Point current").get("name")))
        self.assertLess(download, unpack)
        self.assertLess(unpack, check)
        self.assertLess(check, link)
        get_url = args_of(named("Download the bundle"))
        # The sabotage for the digest: remove this key and the bundle scenario's mismatch case
        # goes red, and so does this assertion.
        self.assertEqual(get_url.get("checksum"), "sha256:{{ ring_controller_host_bundle_sha256 }}")
        self.assertEqual(get_url.get("dest"), "{{ ring_controller_host_bundle_file }}")

    def test_the_link_and_every_bundle_step_wait_for_a_digest(self) -> None:
        for start in (
            "Make the directory of this release",
            "Download the bundle",
            "Unpack the bundle",
            "Require the program",
            "Point current",
        ):
            with self.subTest(task=start):
                condition = str(named(start).get("when"))
                self.assertIn("ring_controller_host_bundle_sha256 | length > 0", condition)

    def test_with_no_digest_the_timer_is_disabled_and_stopped_and_with_one_it_is_started(
        self,
    ) -> None:
        # The one task that handles the timer, rendered both ways.
        timer = args_of(named("Hold the timer"))
        for digest, enabled, state in (("", "False", "stopped"), (DIGEST, "True", "started")):
            with self.subTest(digest=digest):
                variables = {"ring_controller_host_bundle_sha256": digest}
                self.assertEqual(render(str(timer["enabled"]), variables), enabled)
                self.assertEqual(render(str(timer["state"]), variables), state)
        self.assertEqual(timer["name"], "{{ ring_controller_host_timer_unit }}")

    def test_the_units_are_static_files_copied_not_templated(self) -> None:
        for start in ("Install the unit whose diff", "Install the other units"):
            install = named(start)
            self.assertEqual(module_of(install), "copy", start)
            self.assertNotIn("content", args_of(install), start)
        self.assertEqual(
            [
                render(str(i))
                for i in cast("list[object]", role_vars()["ring_controller_host_units"])
            ],
            [SERVICE.name, TIMER.name],
        )

    def test_the_service_unit_alone_is_hidden_from_the_plan_and_the_timer_is_shown(self) -> None:
        hidden = named("Install the unit whose diff")
        shown = named("Install the other units")
        self.assertIs(hidden.get("diff"), False)
        self.assertNotIn("diff", shown)
        self.assertEqual(
            hidden["loop"],
            "{{ ring_controller_host_units | intersect(ring_controller_host_units_hidden) }}",
        )
        self.assertEqual(
            shown["loop"],
            "{{ ring_controller_host_units | difference(ring_controller_host_units_hidden) }}",
        )
        self.assertEqual(
            [
                render(str(i))
                for i in cast("list[object]", role_vars()["ring_controller_host_units_hidden"])
            ],
            [SERVICE.name],
        )

    def test_the_account_is_a_system_account_that_cannot_log_in(self) -> None:
        user = args_of(named("Create the service account"))
        self.assertIs(user["system"], True)
        self.assertIs(user["create_home"], False)
        self.assertEqual(user["shell"], "/usr/sbin/nologin")

    def test_the_parents_are_asserted_and_never_changed(self) -> None:
        parents = cast("list[str]", role_vars()["ring_controller_host_parents"])
        self.assertEqual(parents, ["/etc/branchleft", "/opt/branchleft", "/var/lib/branchleft"])
        # The only tasks that name a parent are the stat that reads it and the loop that
        # asserts it: no writing task has one as its path (the prefix test above would refuse
        # it anyway, since a parent is shorter than every allowed prefix).
        for task in tasks():
            if module_of(task) in WRITING_MODULES:
                self.assertNotIn("ring_controller_host_parents", str(task))
        self.assertEqual(module_of(named("Look at the parent directories")), "stat")

    def test_the_state_directory_is_the_accounts_and_closed_to_everyone_else(self) -> None:
        state = args_of(named("Make the state directory"))
        self.assertEqual(state["mode"], "0700")
        self.assertEqual(state["owner"], "{{ ring_controller_host_account }}")


def promotion_record_problems(
    record_dir: str, state_dir: str, task_text: str, env_text: str, rw_paths: list[str]
) -> list[str]:
    """Return what is wrong with the reserved promotion record path.

    The path is a name only: under the state directory, covered by the unit's one writable path,
    and named by no task and by no line of the environment file.
    """
    problems: list[str] = []
    if not record_dir.startswith(state_dir + "/") or ".." in record_dir:
        problems.append(f"not under the state directory: {record_dir}")
    if not any(record_dir == p or record_dir.startswith(p + "/") for p in rw_paths):
        problems.append("not inside a path the unit may write")
    if "ring_controller_host_promotion_record_dir" in task_text or record_dir in task_text:
        problems.append("a task names it, so the role would make or touch it")
    if record_dir in env_text or "PROMOTION" in env_text.upper():
        problems.append("the environment file names it")
    return problems


class PromotionRecordPathTests(unittest.TestCase):
    """The promotion record's path is reserved under the state directory and is built by nothing."""

    def setUp(self) -> None:
        self.record_dir = render("{{ ring_controller_host_promotion_record_dir }}")
        self.state_dir = render("{{ ring_controller_host_state_dir }}")
        self.task_text = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.env_text = ENV_TEMPLATE.read_text(encoding="utf-8")
        self.rw_paths = [
            v.strip()
            for key, value in unit_keys(SERVICE.read_text(encoding="utf-8"))
            if key == "ReadWritePaths"
            for v in value.split()
        ]

    def problems(
        self,
        record_dir: str | None = None,
        task_text: str | None = None,
        env_text: str | None = None,
    ) -> list[str]:
        return promotion_record_problems(
            self.record_dir if record_dir is None else record_dir,
            self.state_dir,
            self.task_text if task_text is None else task_text,
            self.env_text if env_text is None else env_text,
            self.rw_paths,
        )

    def test_the_path_is_under_the_state_directory_and_nothing_names_it(self) -> None:
        self.assertEqual(self.problems(), [])
        self.assertEqual(self.record_dir, "/var/lib/branchleft/ring-controller/promotion-record")

    def test_the_check_sees_a_path_moved_out_of_the_state_directory(self) -> None:
        problems = self.problems(record_dir="/var/lib/branchleft/promotion-record")
        self.assertIn("not under the state directory", " ".join(problems))
        self.assertIn("not inside a path the unit may write", " ".join(problems))

    def test_the_check_sees_a_task_that_would_make_the_directory(self) -> None:
        extra = self.task_text + "\n    path: '{{ ring_controller_host_promotion_record_dir }}'\n"
        self.assertIn("a task names it", " ".join(self.problems(task_text=extra)))

    def test_the_check_sees_the_environment_file_naming_it(self) -> None:
        extra = self.env_text + "RING_CONTROLLER_PROMOTION_RECORD_DIR=x\n"
        self.assertIn("the environment file names it", " ".join(self.problems(env_text=extra)))


class InterfaceTests(unittest.TestCase):
    """The argument spec, the defaults and the patterns agree, and the patterns judge as meant."""

    def test_defaults_mirror_the_spec_and_every_default_is_empty(self) -> None:
        spec = cast(
            "dict[str, dict[str, dict[str, dict[str, dict[str, object]]]]]",
            load(ROLE / "meta" / "argument_specs.yml"),
        )["argument_specs"]["main"]["options"]
        defaults = role_defaults()
        # The writer key is a host_inputs secret: declared with no default, which its
        # own test holds.
        spec = {name: option for name, option in spec.items() if name != WRITER_KEY}
        self.assertEqual(sorted(spec), sorted(defaults))
        for name, option in spec.items():
            self.assertEqual(option["default"], defaults[name], name)
            self.assertEqual(option["type"], "str", name)
            # The endpoint is the account's own origin; every other input stays empty.
            expected = ENDPOINT_DEFAULT if name == "ring_controller_host_ledger_endpoint" else ""
            self.assertEqual(defaults[name], expected, name)
            self.assertNotIn("no_log", option, name)

    def pattern(self, name: str) -> re.Pattern[str]:
        return re.compile(str(role_vars()[name]))

    def test_the_digest_pattern(self) -> None:
        pattern = self.pattern("ring_controller_host_sha256_pattern")
        self.assertTrue(pattern.match(DIGEST))
        for bad in ("a" * 63, "A" * 64, "g" * 64, DIGEST + "\n", " " + DIGEST):
            self.assertIsNone(pattern.match(bad), bad)

    def test_a_url_carries_no_credential_query_or_fragment_and_is_https(self) -> None:
        for name in ("ring_controller_host_bundle_url_pattern",):
            pattern = self.pattern(name)
            for good in (
                "https://example.test/a/b.tar.gz",
                "https://example.test:8443/x",
                "https://a.example.test",
            ):
                self.assertTrue(pattern.match(good), good)
            for bad in (
                "http://example.test/x",
                "https://user:pw@example.test/x",
                "https://user@example.test/x",
                "https://example.test/x?a=b",
                "https://example.test/x#f",
                "https://example.test/x y",
                "https://example.test/x\n",
                "https://example.test/$x",
                "file:///tmp/x",
                "https://example.test/x'y",
            ):
                self.assertIsNone(pattern.match(bad), bad)

    def test_a_ledger_endpoint_is_an_https_origin_and_nothing_more(self) -> None:
        pattern = self.pattern("ring_controller_host_ledger_endpoint_pattern")
        for good in (
            "https://nbg1.your-objectstorage.com",
            "https://example.test:8443",
            "https://a.example.test",
        ):
            self.assertTrue(pattern.match(good), good)
        for bad in (
            "http://example.test",
            "https://example.test/",
            "https://example.test/bucket",
            "https://user:pw@example.test",
            "https://user@example.test",
            "https://example.test?a=b",
            "https://example.test#f",
            "https://example.test x",
            "https://example.test\n",
            "https://$example.test",
            "file:///tmp/x",
            "",
        ):
            self.assertIsNone(pattern.match(bad), bad)

    def test_the_writer_key_is_an_optional_secret_with_no_default(self) -> None:
        """The control: a default, a required flag or a missing no_log on the key goes red here."""
        option = cast(
            "dict[str, dict[str, dict[str, dict[str, dict[str, object]]]]]",
            load(ROLE / "meta" / "argument_specs.yml"),
        )["argument_specs"]["main"]["options"][WRITER_KEY]
        self.assertEqual(option["type"], "str")
        self.assertIs(option["no_log"], True)
        self.assertNotIn("default", option)
        self.assertNotIn("required", option)

    def test_the_role_takes_exactly_its_listed_inputs_and_none_of_them_is_a_push_input(self) -> None:
        spec = cast(
            "dict[str, dict[str, dict[str, dict[str, dict[str, object]]]]]",
            load(ROLE / "meta" / "argument_specs.yml"),
        )["argument_specs"]["main"]["options"]
        self.assertEqual(
            sorted(spec),
            [
                "ring_controller_host_bundle_sha256",
                "ring_controller_host_bundle_url",
                "ring_controller_host_ledger_endpoint",
                "ring_controller_host_ledger_writer_key",
                "ring_controller_host_register_file",
                "ring_controller_host_release_record_bucket",
                "ring_controller_host_release_record_credentials_file",
                "ring_controller_host_release_record_endpoint",
                "ring_controller_host_release_record_region",
                "ring_controller_host_release_record_trusted_keys_file",
            ],
        )

    def test_the_retired_ledger_input_is_in_no_spec_default_pattern_or_template(self) -> None:
        """The removal control: put the input back into any of these and this goes red."""
        spec = cast(
            "dict[str, dict[str, dict[str, dict[str, dict[str, object]]]]]",
            load(ROLE / "meta" / "argument_specs.yml"),
        )["argument_specs"]["main"]["options"]
        self.assertNotIn(RETIRED_INPUT, spec)
        self.assertNotIn(RETIRED_INPUT, role_defaults())
        self.assertFalse([name for name in role_vars() if name.startswith(RETIRED_INPUT)])
        self.assertNotIn(RETIRED_INPUT, ENV_TEMPLATE.read_text(encoding="utf-8"))

    def test_the_retired_ledger_input_is_refused_by_name_before_anything_changes(self) -> None:
        """The refusal control: drop the task, or let it run late, and this goes red."""
        first = tasks()[0]
        self.assertEqual(module_of(first), "assert")
        self.assertEqual(args_of(first)["that"], [f"{RETIRED_INPUT} is not defined"])
        self.assertIn(RETIRED_INPUT, str(args_of(first)["fail_msg"]))
        self.assertNotRegex(str(args_of(first)["fail_msg"]), r"https?:|\{\{")

    def test_the_enrolment_check_keeps_the_retired_ledger_input_out_of_the_allowed_keys(
        self,
    ) -> None:
        """Read from the check's own source: a later edit cannot bring the input back unseen."""
        tree = ast.parse((CHECKS / "check_enrolment.py").read_text(encoding="utf-8"))
        names: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id == "RING_CONTROLLER_TEXT_KEYS"
                for target in node.targets
            ):
                names = {
                    sub.value
                    for sub in ast.walk(node.value)
                    if isinstance(sub, ast.Constant) and isinstance(sub.value, str)
                }
        self.assertEqual(
            names, {"ring_controller_host_bundle_sha256", "ring_controller_host_bundle_url"}
        )

    def test_an_old_push_input_is_refused_by_the_argument_spec_as_ansible_reads_it(self) -> None:
        """The refusal control: put either option back into the spec and this goes red."""
        spec = cast(
            "dict[str, dict[str, dict[str, dict[str, dict[str, object]]]]]",
            load(ROLE / "meta" / "argument_specs.yml"),
        )["argument_specs"]["main"]["options"]
        validator = ArgumentSpecValidator(spec)
        self.assertEqual(validator.validate({}).error_messages, [])
        for old in (
            "ring_controller_host_ledger_push_remote",
            "ring_controller_host_push_known_hosts",
        ):
            with self.subTest(old=old):
                result = validator.validate({old: "any text"})
                self.assertEqual(len(result.error_messages), 1)
                self.assertEqual(set(result.unsupported_parameters), {old})

    def test_no_shipped_file_names_a_retired_push_input_or_key_tool(self) -> None:
        # Every file of the role except its tests, which name the words to look for them.
        skipped = {"tests", "__pycache__", ".mypy_cache", ".ruff_cache"}
        scanned = 0
        for path in sorted(ROLE.rglob("*")):
            if not path.is_file() or skipped & set(path.relative_to(ROLE).parts):
                continue
            scanned += 1
            text = path.read_text(encoding="utf-8")
            for word in RETIRED_WORDS:
                with self.subTest(file=str(path.relative_to(ROLE)), word=word):
                    self.assertNotIn(word, text)
        self.assertGreater(scanned, 20)

    def test_no_shipped_file_names_a_repository_or_an_organisation(self) -> None:
        # The shipped text files only: not the tests, the scenarios or what a tool caches.
        skipped = {"tests", "molecule", "__pycache__", ".mypy_cache", ".ruff_cache"}
        for path in ROLE.rglob("*"):
            if path.is_file() and not skipped & set(path.relative_to(ROLE).parts):
                self.assertNotRegex(
                    path.read_text(encoding="utf-8"), r"promotion-ledger|branchLeft/"
                )


if __name__ == "__main__":
    unittest.main()


# The environment template as it was before the bundle-scoped names. With the bundle digest empty the
# current template must render to exactly this text, so an inert host's file does not change.
PRE_BUNDLE_ENV_TEMPLATE = """# Public values only, written by the ring_controller_host role. The names are an exact list.
# A key, a token or a path to an agent program has no place in this file. The record-signing key
# is not read from a path: the unit gives it to the controller under the name below, in the
# directory systemd names in CREDENTIALS_DIRECTORY.
RING_CONTROLLER_RECORD_SIGNING_KEY_NAME={{ ring_controller_host_record_key_id }}
RING_CONTROLLER_RECORD_PUBLIC_KEY_FILE={{ ring_controller_host_record_public_file }}
RING_CONTROLLER_STATE_DIR={{ ring_controller_host_state_dir }}
# The hold sink. The App key is a path, read at filing time under the signing key's permission rules;
# its contents are never in this file. Empty ids mean the sink cannot file.
RING_CONTROLLER_HOLD_GAUGE_DIR={{ ring_controller_host_hold_gauge_dir }}
RING_CONTROLLER_HOLD_APP_ID={{ ring_controller_host_hold_app_id }}
RING_CONTROLLER_HOLD_APP_INSTALLATION_ID={{ ring_controller_host_hold_installation_id }}
RING_CONTROLLER_HOLD_APP_KEY_FILE={{ ring_controller_host_hold_app_key_file }}
# The ledger's publisher. An empty endpoint means no ledger is published. The writer key is a
# path only, read under the signing key's permission rules; its contents are never in this file.
RING_CONTROLLER_LEDGER_S3_ENDPOINT={{ ring_controller_host_ledger_endpoint }}
RING_CONTROLLER_LEDGER_WRITER_KEY_FILE={{ ring_controller_host_ledger_writer_key_file }}
"""


class BundleScopedEnvironmentTests(unittest.TestCase):
    """The names for the release record, the register and the probe reader are written only with the bundle."""

    def setUp(self) -> None:
        self.template = ENV_TEMPLATE.read_text(encoding="utf-8")

    def test_with_the_bundle_empty_the_file_is_byte_for_byte_the_pre_bundle_file(self) -> None:
        self.assertEqual(render(self.template), render(PRE_BUNDLE_ENV_TEMPLATE))

    def test_the_bundle_empty_render_names_the_base_list_and_no_bundle_name(self) -> None:
        text = render(self.template)
        self.assertEqual(env_names(text), ENV_BASE_LIST)
        for name in ENV_BUNDLE_LIST:
            self.assertNotIn(name, text)

    def test_with_the_bundle_set_the_file_names_every_listed_name_once(self) -> None:
        text = render(self.template, BUNDLE_VARIABLES)
        self.assertEqual(env_names(text), ENV_ALLOW_LIST)
        self.assertEqual(environment_problems(text, ENV_ALLOW_LIST), [])

    def test_the_bundle_set_values_are_the_inputs_and_the_probe_hosts_are_rendered_in_order(self) -> None:
        lines = {
            line.split("=", 1)[0]: line.split("=", 1)[1]
            for line in render(self.template, BUNDLE_VARIABLES).splitlines()
            if "=" in line and not line.startswith("#")
        }
        self.assertEqual(lines["RING_CONTROLLER_RELEASE_RECORD_BUCKET"], "ring-records")
        self.assertEqual(
            lines["RING_CONTROLLER_REGISTER_FILE"], "/var/lib/branchleft/ring-register/register.json"
        )
        self.assertEqual(lines["RING_CONTROLLER_PROBE_PORT"], "9473")
        self.assertEqual(lines["RING_CONTROLLER_PROBE_HOSTS"], '"app1=10.0.0.5 db1=172.16.3.9"')

    def test_an_empty_probe_list_renders_an_empty_quoted_value(self) -> None:
        variables = {**BUNDLE_VARIABLES, "health_collector_host_hosts": []}
        self.assertIn('RING_CONTROLLER_PROBE_HOSTS=""', render(self.template, variables))

    def test_the_probe_port_is_the_probe_readers_port(self) -> None:
        reader = cast(
            "dict[str, object]",
            load(ROLE.parent / "probe_reader" / "vars" / "main.yml"),
        )
        self.assertEqual(role_vars()["ring_controller_host_probe_port"], reader["probe_reader_port"])

    def test_the_bundle_scoped_inputs_are_held_out_of_the_bundle_empty_render_by_a_guard_of_the_template(
        self,
    ) -> None:
        self.assertIn("{% if ring_controller_host_bundle_sha256 | length > 0 %}", self.template)
        self.assertEqual(self.template.count("{% endif %}"), 1)

    def test_the_release_record_group_is_refused_when_set_in_part(self) -> None:
        task = next(
            t
            for t in tasks()
            if t.get("name") == "Refuse a release-record group that is set in part"
        )
        condition = " ".join(str(c) for c in cast("dict[str, object]", task["ansible.builtin.assert"])["that"])  # type: ignore[index]
        self.assertIn("| map('length') | select('gt', 0) | list | length) in [0, 5]", condition)

    def test_the_probe_hosts_are_checked_only_when_the_bundle_is_set(self) -> None:
        task = next(
            t for t in tasks() if t.get("name") == "Refuse a probe host that is not a lower-case name and a private IPv4 address"
        )
        self.assertEqual(task["when"], "ring_controller_host_bundle_sha256 | length > 0")


class NewInputPatternTests(unittest.TestCase):
    """Each input pattern admits its good values and refuses the bad ones, so none can be widened silently."""

    def accepts(self, name: str, value: str) -> bool:
        return re.match(render(str(role_vars()[name])), value) is not None

    def test_the_release_record_endpoint_is_an_https_origin_only(self) -> None:
        name = "ring_controller_host_release_record_endpoint_pattern"
        self.assertTrue(self.accepts(name, "https://store.example.test"))
        self.assertTrue(self.accepts(name, "https://store.example.test:8443"))
        for bad in (
            "http://store.example.test",
            "https://store.example.test/path",
            "https://user@store.example.test",
            "https://store.example.test?x=1",
            "https://a b.test",
            "https://store.example.test\n",
            "https://store.example.test$x",
        ):
            self.assertFalse(self.accepts(name, bad), bad)

    def test_the_release_record_bucket_is_a_lower_case_bucket_name(self) -> None:
        name = "ring_controller_host_release_record_bucket_pattern"
        self.assertTrue(self.accepts(name, "ring-records"))
        for bad in ("Ring-Records", "ab", "ring records", "ring/records", "ring_records", "ring-records\n", "-ring"):
            self.assertFalse(self.accepts(name, bad), bad)

    def test_the_release_record_region_is_a_short_lower_case_word(self) -> None:
        name = "ring_controller_host_release_record_region_pattern"
        self.assertTrue(self.accepts(name, "eu-west-1"))
        for bad in ("E", "eu west", "eu_west", "eu.west", "eu-west-1\n", "a" * 33):
            self.assertFalse(self.accepts(name, bad), bad)

    def test_a_path_is_absolute_and_has_no_space_quote_or_dollar(self) -> None:
        name = "ring_controller_host_absolute_path_pattern"
        self.assertTrue(self.accepts(name, "/etc/branchleft/ring-controller/reader.cred"))
        for bad in ("relative/path", "/etc/a b", '/etc/"a"', "/etc/$HOME", "/etc/a#b", "/etc/a\\b", "/etc/x\n", "/"):
            self.assertFalse(self.accepts(name, bad), bad)

    def test_a_probe_name_is_a_lower_case_short_name(self) -> None:
        name = "ring_controller_host_probe_name_pattern"
        self.assertTrue(self.accepts(name, "app1"))
        for bad in ("App1", "1app", "a", "app 1", "app1\n", "app_1", "a" * 70):
            self.assertFalse(self.accepts(name, bad), bad)

    def test_a_probe_address_is_a_private_ipv4_address_only(self) -> None:
        name = "ring_controller_host_probe_address_pattern"
        for good in ("10.0.0.5", "172.16.3.9", "172.31.250.1", "192.168.1.1"):
            self.assertTrue(self.accepts(name, good), good)
        for bad in (
            "8.8.8.8",
            "172.32.0.1",
            "172.15.0.1",
            "10.0.0",
            "10.0.0.256",
            "10.01.0.1",
            "10.0.0.5\n",
            "10.0.0.5/24",
            "10.0.0.5 ",
        ):
            self.assertFalse(self.accepts(name, bad), bad)
