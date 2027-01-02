"""Unit tests that hold the role's files and tasks to what the collector's host side must be.

The tests read the real files, never a copy. Each control a test names was run red on a
sabotaged copy and green on the file as shipped (the pull request records both). The checks that
look for a forbidden thing are first shown able to find it, on text made to hold it.

The collector holds three secrets (the sending user and password, the drain token and the
heartbeat URL) and none of them is a value here: they are a root-only file that
mail_collector_inputs makes, which the unit waits for.
A collector that cannot start is not a pass, so every test below that guards
the unit also guards the host's side of that rule: with no settings, no descriptor or no
credentials the unit does not run, and with an input missing the role holds it off.
"""

import ast
import base64
import re
import unittest
from collections.abc import Mapping
from pathlib import Path
from typing import cast

import jinja2
from ansible.plugins.filter.core import FilterModule
from ansible.plugins.test.core import TestModule
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
UNIT = ROLE / "files" / "mail-collector.service"
UNIT_ENV_TEMPLATE = ROLE / "templates" / "unit.env.j2"
ENV_TEMPLATE = ROLE / "templates" / "collector.env.j2"
OPS1_VALUES = ROLE.parents[1] / "owner_vars" / "ops1.yml"
IMAGE = "ghcr.io/branchleft/mail-collector@sha256:" + "a" * 64

# The settings the collector's own reader takes from the environment (services/mail-collector/src
# config.ts): the public ones this role writes, and the keys the input file holds. A name outside
# both would be ignored by the collector, so the check for it is a check that the role does not
# drift from the reader.
PUBLIC_NAMES = [
    "COLLECTOR_DESCRIPTOR_DIR",
    "COLLECTOR_DEDUPE_STATE_PATH",
    "COLLECTOR_PIN_STATE_DIR",
    "COLLECTOR_DRAIN_TOKEN_DIR",
    "COLLECTOR_SMTP_HOST",
    "COLLECTOR_SMTP_PORT",
    "COLLECTOR_SMTP_SECURE",
    "COLLECTOR_SHIM_SCHEME",
    "COLLECTOR_SHIM_PORT",
]
CREDENTIAL_NAMES = {
    "COLLECTOR_SMTP_USER",
    "COLLECTOR_SMTP_PASS",
    "COLLECTOR_DRAIN_TOKEN",
    "COLLECTOR_HEARTBEAT_URL",
}
ENV_NAMES = ["MAIL_COLLECTOR_IMAGE", "MAIL_COLLECTOR_USER"]
ALLOWED_PREFIXES = (
    "/etc/branchleft/mail-collector",
    "/var/lib/branchleft/mail-collector",
    "/etc/systemd/system/mail-collector.service",
    # The exporter's own file for the collector's two gauges. Its directory is allowed by name only.
    "/var/lib/branchleft/backup-worker-exporter/mail_collector_state.prom",
)
ALLOWED_EXACT = ("/var/lib/branchleft/backup-worker-exporter",)
WRITING_MODULES = {"copy", "template", "file"}
FORBIDDEN_MODULES = {"shell", "command", "script", "raw", "pipe", "fetch", "lineinfile"}
CHANGING_MODULES = {"group", "user", "file", "copy", "template", "systemd_service", "meta"}


class _Item(str):
    """A loop item that is a file name and also has the `slug` of a host entry."""

    @property
    def slug(self) -> str:
        """Return a slug, so a template that reads `item.slug` renders."""
        return "x"


def load(path: Path) -> object:
    """Load a YAML file with the safe loader."""
    return YAML(typ="safe").load(path.read_text(encoding="utf-8"))


def role_vars() -> dict[str, object]:
    """Return the role's vars/main.yml."""
    return cast("dict[str, object]", load(ROLE / "vars" / "main.yml"))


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
    # The complaint inputs are host inputs with no default: an absent one is unset, which the tasks
    # and the template read as empty (default('')). The harness's own default filter does not, so
    # the unset case is given here as empty.
    unset_host_inputs: dict[str, object] = {
        "mail_collector_complaints_url": "",
        "mail_collector_complaints_sweego_host": "",
    }
    merged: dict[str, object] = {
        **unset_host_inputs,
        **role_defaults(),
        **role_vars(),
        **(variables or {}),
    }
    # Ansible text, unit files and environment files, never HTML, so there is nothing to escape.
    environment = jinja2.Environment(  # noqa: S701
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True, trim_blocks=True
    )
    # Ansible's own filters, so a template is judged by what it does on a host.
    environment.filters.update(FilterModule().filters())
    environment.tests.update(TestModule().tests())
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


def holds(task: dict[str, object], variables: Mapping[str, object]) -> bool:
    """Return whether every condition of an assert task holds for the variables.

    Each condition is judged as Ansible judges it: rendered with the role's own variables, the
    Ansible filters and the Ansible tests (`match`), so a refusal is proven by the task as shipped.
    """
    conditions = cast("list[str]", args_of(task)["that"])
    return all(render("{{ " + c + " }}", variables) == "True" for c in conditions)


def module_of(task: dict[str, object]) -> str | None:
    """Return the short name of the module a task calls."""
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


def unit_values(text: str, key: str) -> list[str]:
    """Return the values of every `key=` line of a unit file, in file order."""
    return [
        line.split("=", 1)[1]
        for line in text.splitlines()
        if line.startswith(f"{key}=") and not line.lstrip().startswith("#")
    ]


def unit_problems(text: str) -> list[str]:
    """Return what is wrong with the unit: each way it could run with more than it is meant to."""
    start = " ".join(unit_values(text, "ExecStart"))
    problems = []
    for flag in ("--read-only", "--cap-drop ALL", "--security-opt no-new-privileges"):
        if flag not in start:
            problems.append(f"missing {flag}")
    if "--user ${MAIL_COLLECTOR_USER}" not in start:
        problems.append("does not run as the account")
    for forbidden in (
        "--privileged", "--publish", " -p ", "--network", "--pid", "--ipc", "--userns",
        "--cap-add", "docker.sock", "--device", "--volumes-from", "--entrypoint", "--env ",
        "--add-host", "--dns",
    ):  # fmt: skip
        if forbidden in start:
            problems.append(f"has {forbidden.strip()}")
    credentials = str(role_vars()["mail_collector_credentials_file"])
    credentials_dir = credentials.rsplit("/", 1)[0]
    descriptors = str(role_vars()["mail_collector_descriptor_dir"])
    for volume in re.findall(r"--volume (\S+)", start):
        if volume.endswith((":rw", ":ro")) is False:
            problems.append(f"volume without a mode: {volume}")
        source = volume.split(":", 1)[0]
        if credentials.startswith(source.rstrip("/") + "/") or source == credentials_dir:
            problems.append(f"credentials mounted into the container: {volume}")
        if source == descriptors and not volume.endswith(":ro"):
            problems.append("descriptor directory is not mounted read-only")
    tokens = role_vars()
    wanted = (
        f"type=bind,source={tokens['mail_collector_drain_token_dir']},"
        f"target={tokens['mail_collector_container_drain_token_dir']},readonly"
    )
    for mount in re.findall(r"--mount[ =](\S+)", start):
        if mount != wanted:
            problems.append(f"a mount other than the drain tokens' read-only one: {mount}")
    return problems


def plan_scan_pattern() -> re.Pattern[str]:
    """The plan's secret scan, read from the check that holds it (ansible/checks)."""
    check = ROLE.parents[1] / "checks" / "test_plan_diff_scan.py"
    (pattern,) = [
        str(ast.literal_eval(node.value.args[0]))
        for node in ast.parse(check.read_text(encoding="utf-8")).body
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Call)
        and ast.unparse(node.targets[0]) == "CREDENTIAL_ASSIGNMENT"
    ]
    return re.compile(pattern, re.IGNORECASE | re.ASCII)


class PlanScanTests(unittest.TestCase):
    """The public files, as they are on the host, hold no line the plan's scan would withhold.

    The check in ansible/checks reads a template before its values are filled in; this one after.
    """

    def test_no_public_file_makes_the_plan_withheld(self) -> None:
        scan = plan_scan_pattern()
        settings = render(
            ENV_TEMPLATE.read_text(encoding="utf-8"), {"mail_collector_smtp_host": "s.example"}
        )
        self.assertIn("COLLECTOR_DRAIN_TOKEN_DIR=/", settings)
        for text in (settings, UNIT.read_text(encoding="utf-8")):
            self.assertEqual([line for line in text.splitlines() if scan.search(line)], [])
        # The control: the same scan sees the longer folder name, in the setting and in a volume.
        self.assertRegex("COLLECTOR_DRAIN_TOKEN_DIR=/drain-tokens", scan)
        self.assertRegex("--volume /etc/x/drain-tokens:/drain-tokens:ro", scan)


class UnitFileTests(unittest.TestCase):
    """The unit runs the pinned image with the least the collector needs, and only when it can."""

    def setUp(self) -> None:
        self.text = UNIT.read_text(encoding="utf-8")

    def test_the_unit_is_a_plain_static_file_named_as_the_role_says(self) -> None:
        self.assertEqual(role_vars()["mail_collector_unit"], UNIT.name)
        for marker in ("{{", "{%", "%i", "%I"):
            self.assertNotIn(marker, self.text)

    def test_the_unit_runs_only_when_the_settings_the_credentials_and_a_descriptor_exist(
        self,
    ) -> None:
        # A condition that is not met leaves the unit inactive instead of failing. No path to a
        # running collector without a real configuration, the owner's credentials and at least
        # one descriptor: with none named the heartbeat would be withheld by design, and starting
        # against a real heartbeat URL before a host is named is not what is meant.
        self.assertEqual(
            unit_values(self.text, "ConditionFileNotEmpty"),
            [
                role_vars()["mail_collector_env_file"],
                role_vars()["mail_collector_credentials_file"],
            ],
        )
        self.assertEqual(
            unit_values(self.text, "ConditionDirectoryNotEmpty"),
            [role_vars()["mail_collector_descriptor_dir"]],
        )
        self.assertEqual(unit_values(self.text, "ConditionPathExists"), [])

    def test_the_unit_is_hardened_and_the_check_can_see_each_way_it_could_be_loosened(self) -> None:
        self.assertEqual(unit_problems(self.text), [])
        # The control: the same check, run on text made to hold each forbidden thing, finds it.
        start = unit_values(self.text, "ExecStart")[0]
        credentials_dir = str(role_vars()["mail_collector_credentials_file"]).rsplit("/", 1)[0]
        descriptors = str(role_vars()["mail_collector_descriptor_dir"])
        loosened = [
            start.replace("--read-only ", ""),
            start.replace("--cap-drop ALL ", ""),
            start.replace("--security-opt no-new-privileges ", ""),
            start.replace("--user ${MAIL_COLLECTOR_USER}", "--user 0:0"),
            start.replace("--rm ", "--rm --privileged "),
            start.replace("--rm ", "--rm --publish 8080:8080 "),
            start.replace("--rm ", "--rm --network host "),
            start.replace("--rm ", "--rm --volume /var/run/docker.sock:/var/run/docker.sock:rw "),
            start.replace("--rm ", f"--rm --volume {credentials_dir}:/creds:ro "),
            start.replace(f"{descriptors}:/descriptors:ro", f"{descriptors}:/descriptors:rw"),
            start.replace("--rm ", "--rm --env COLLECTOR_DRAIN_TOKEN=x "),
            start.replace("target=/dt,readonly", "target=/dt"),
            start.replace("--rm ", f"--rm --mount type=bind,source={credentials_dir},target=/c "),
        ]
        for variant in loosened:
            with self.subTest(variant=variant[:90]):
                self.assertTrue(unit_problems(f"ExecStart={variant}\n"))

    def test_the_unit_mounts_the_descriptors_read_only_and_the_state_read_write_and_nothing_else(
        self,
    ) -> None:
        start = unit_values(self.text, "ExecStart")[0]
        descriptors = str(role_vars()["mail_collector_descriptor_dir"])
        state = str(role_vars()["mail_collector_state_dir"])
        # The third mount, the drain tokens, is written with --mount and checked below.
        self.assertEqual(
            re.findall(r"--volume (\S+)", start),
            [
                f"{descriptors}:{role_vars()['mail_collector_container_descriptor_dir']}:ro",
                f"{state}:{role_vars()['mail_collector_container_state_dir']}:rw",
            ],
        )
        self.assertEqual(
            re.findall(r"--mount (\S+)", start),
            ["type=bind,source=/etc/branchleft/mail-collector/drain-tokens,target=/dt,readonly"],
        )
        self.assertEqual(
            "/etc/branchleft/mail-collector/drain-tokens",
            role_vars()["mail_collector_drain_token_dir"],
        )

    def test_the_container_gets_its_settings_from_the_two_files_in_that_order_and_nothing_else(
        self,
    ) -> None:
        start = unit_values(self.text, "ExecStart")[0]
        self.assertEqual(
            re.findall(r"--env-file (\S+)", start),
            [
                role_vars()["mail_collector_env_file"],
                role_vars()["mail_collector_credentials_file"],
            ],
        )
        self.assertEqual(
            unit_values(self.text, "EnvironmentFile"), [role_vars()["mail_collector_unit_env_file"]]
        )
        self.assertEqual(start.split()[-1], "${MAIL_COLLECTOR_IMAGE}")

    def test_the_unit_names_no_credential_value_and_no_agent_or_model_key(self) -> None:
        for text in (
            self.text,
            UNIT_ENV_TEMPLATE.read_text(encoding="utf-8"),
            ENV_TEMPLATE.read_text(encoding="utf-8"),
        ):
            self.assertNotRegex(text, r"[A-Z0-9_]*_API_KEY")
            self.assertNotRegex(text, r"(?i)\bbearer\b|authorization")
            self.assertNotRegex(text, r"(?i)\bclaude\b")
            for name in CREDENTIAL_NAMES:
                # The whole name: a public setting may begin with the same words.
                self.assertNotRegex(text, rf"(?<![A-Z0-9_]){name}(?![A-Z0-9_])")

    def test_the_unit_restarts_always_with_no_start_limit_and_a_pause_between_tries(self) -> None:
        # A collector that stops is a host whose mail is never collected, so a start limit that
        # leaves it failed after a burst would be the silent failure the unit is built against.
        self.assertEqual(unit_values(self.text, "Restart"), ["always"])
        self.assertEqual(unit_values(self.text, "RestartSec"), ["10"])
        self.assertEqual(unit_values(self.text, "StartLimitIntervalSec"), ["0"])
        self.assertEqual(unit_values(self.text, "StartLimitBurst"), [])

    def test_the_unit_has_a_start_condition_the_sabotaged_unit_does_not(self) -> None:
        # Sabotage control: drop the descriptor condition and the test above must see it gone.
        without = "\n".join(
            line for line in self.text.splitlines() if not line.startswith("ConditionDirectory")
        )
        self.assertEqual(unit_values(without, "ConditionDirectoryNotEmpty"), [])
        self.assertNotEqual(unit_values(self.text, "ConditionDirectoryNotEmpty"), [])


class StopLimitTests(unittest.TestCase):
    """A stop leaves time for the message in hand, and Docker's kill comes before systemd's."""

    # The program gives up on the second provider after this many seconds of silence.
    PROVIDER_SILENCE_S = 20

    def test_the_program_gets_longer_than_an_unanswered_send_and_the_unit_longer_still(
        self,
    ) -> None:
        text = UNIT.read_text(encoding="utf-8")
        stop = unit_values(text, "ExecStop")[0].split()
        self.assertEqual(["/usr/bin/docker", "stop", "--time"], stop[:3])
        self.assertEqual("mail-collector", stop[4])
        program = int(stop[3])
        unit = int(unit_values(text, "TimeoutStopSec")[0])
        self.assertGreaterEqual(program, 2 * self.PROVIDER_SILENCE_S)
        self.assertGreaterEqual(unit, program + 10)


class RenderedFilesTests(unittest.TestCase):
    """The environment files hold public values and exactly the names the collector reads."""

    def public(self, **overrides: object) -> dict[str, str]:
        # The complaint inputs are host inputs with no default: a run without them sets them empty.
        variables: dict[str, object] = {
            "mail_collector_smtp_host": "submit.example",
            "mail_collector_complaints_url": "",
            "mail_collector_complaints_sweego_host": "",
            **overrides,
        }
        text = render(ENV_TEMPLATE.read_text(encoding="utf-8"), variables)
        pairs = [line.split("=", 1) for line in text.splitlines() if line and line[0] != "#"]
        self.assertEqual([name for name, _ in pairs], PUBLIC_NAMES)
        return dict(pairs)

    def test_the_settings_hold_only_names_the_collector_reads_and_none_of_the_credentials(
        self,
    ) -> None:
        values = self.public()
        self.assertTrue(set(values).isdisjoint(CREDENTIAL_NAMES))

    def test_the_sending_target_and_the_drain_surface_are_inputs(self) -> None:
        values = self.public(
            mail_collector_smtp_host="submit.example",
            mail_collector_smtp_port=465,
            mail_collector_smtp_secure=True,
            mail_collector_shim_scheme="https",
            mail_collector_shim_port=8443,
        )
        self.assertEqual(values["COLLECTOR_SMTP_HOST"], "submit.example")
        self.assertEqual(values["COLLECTOR_SMTP_PORT"], "465")
        self.assertEqual(values["COLLECTOR_SMTP_SECURE"], "true")
        self.assertEqual(values["COLLECTOR_SHIM_SCHEME"], "https")
        self.assertEqual(values["COLLECTOR_SHIM_PORT"], "8443")

    def test_the_secure_flag_renders_false_by_default(self) -> None:
        self.assertEqual(self.public()["COLLECTOR_SMTP_SECURE"], "false")

    def test_a_sweego_setting_is_never_written_without_the_sweego_host(self) -> None:
        # The collector refuses a Sweego setting when COLLECTOR_SWEEGO_SMTP_HOST is not set. The
        # role sets that host only with the complaint inputs, so any rendered COLLECTOR_SWEEGO_ name
        # needs the host too.
        # Red when a Sweego line is put back into the template without the host.
        text = render(
            ENV_TEMPLATE.read_text(encoding="utf-8"), {"mail_collector_smtp_host": "s.example"}
        )
        names = [line.split("=", 1)[0] for line in text.splitlines() if line and line[0] != "#"]
        if any(name.startswith("COLLECTOR_SWEEGO_") for name in names):
            self.assertIn("COLLECTOR_SWEEGO_SMTP_HOST", names)

    def test_the_demo_mail_domain_is_written_only_when_set_and_empty_means_demo_mail_is_held(
        self,
    ) -> None:
        # Unset, the collector holds every demo host's mail unsent and unacked, the safe state, so
        # the default writes no line at all rather than an empty one.
        self.assertEqual(role_defaults()["mail_collector_demo_mail_domain"], "")
        self.assertNotIn("COLLECTOR_DEMO_MAIL_DOMAIN", self.public())
        text = render(
            ENV_TEMPLATE.read_text(encoding="utf-8"),
            {
                "mail_collector_smtp_host": "s.example",
                "mail_collector_demo_mail_domain": "demo.example",
            },
        )
        pairs = [line.split("=", 1) for line in text.splitlines() if line and line[0] != "#"]
        names = [name for name, _ in pairs]
        self.assertEqual(
            names, [*PUBLIC_NAMES[:5], "COLLECTOR_DEMO_MAIL_DOMAIN", *PUBLIC_NAMES[5:]]
        )
        self.assertEqual(dict(pairs)["COLLECTOR_DEMO_MAIL_DOMAIN"], "demo.example")
        self.assertNotIn("\n\n", text.split("COLLECTOR_DESCRIPTOR_DIR", 1)[1])

    def test_the_container_paths_are_the_ones_the_unit_mounts(self) -> None:
        values = self.public()
        self.assertEqual(
            values["COLLECTOR_DESCRIPTOR_DIR"],
            role_vars()["mail_collector_container_descriptor_dir"],
        )
        self.assertEqual(
            values["COLLECTOR_DRAIN_TOKEN_DIR"],
            role_vars()["mail_collector_container_drain_token_dir"],
        )
        dedupe = values["COLLECTOR_DEDUPE_STATE_PATH"]
        self.assertTrue(dedupe.startswith(str(role_vars()["mail_collector_container_state_dir"])))

    def test_the_two_state_settings_are_set_and_under_the_persistent_volume_the_unit_mounts(
        self,
    ) -> None:
        # Unset, the collector keeps pins and the record of submitted messages in memory only. Both
        # are written, each under the one directory the unit mounts read-write, which is the host's
        # persistent state directory.
        values = self.public()
        state = str(role_vars()["mail_collector_container_state_dir"])
        start = unit_values(UNIT.read_text(encoding="utf-8"), "ExecStart")[0]
        self.assertIn(f"{role_vars()['mail_collector_state_dir']}:{state}:rw", start)
        for name in (
            "COLLECTOR_DEDUPE_STATE_PATH",
            "COLLECTOR_PIN_STATE_DIR",
        ):
            with self.subTest(name=name):
                self.assertTrue(values[name].startswith(state + "/"), values[name])
        self.assertEqual(
            values["COLLECTOR_PIN_STATE_DIR"], role_vars()["mail_collector_container_pin_dir"]
        )
        # The pin directory the role makes on the host is the one the container sees as the pins.
        host_pins = str(role_vars()["mail_collector_host_pin_dir"])
        host_state = str(role_vars()["mail_collector_state_dir"])
        pin_dir = str(role_vars()["mail_collector_container_pin_dir"])
        self.assertEqual(host_pins.removeprefix(host_state), pin_dir.removeprefix(state))

    def test_no_rendered_file_holds_a_secret_name_or_anything_but_plain_words(self) -> None:
        # The files are public text. A name that smells of a credential, or a value that is not one
        # plain word, is where a secret would hide; the check is shown able to find one below.
        smell = re.compile(r"(?i)pass|secret|token|key|credential|heartbeat")
        rendered = [
            render(
                ENV_TEMPLATE.read_text(encoding="utf-8"), {"mail_collector_smtp_host": "s.example"}
            ),
            render(
                UNIT_ENV_TEMPLATE.read_text(encoding="utf-8"),
                {"mail_collector_uid": "921", "mail_collector_gid": "922"},
            ),
        ]
        for text in rendered:
            for line in (line for line in text.splitlines() if line and line[0] != "#"):
                name, value = line.split("=", 1)
                short = name.removeprefix("COLLECTOR_").removeprefix("MAIL_COLLECTOR_")
                # The one name that says 'token' is the folder the tokens are in: a path, and no
                # token value is written in this file.
                if short != "DRAIN_TOKEN_DIR":
                    self.assertNotRegex(short, smell)
                self.assertRegex(value, r"^[A-Za-z0-9./:@_-]*\Z", name)
        # The control: a planted credential line is found by both halves of the check.
        planted = "COLLECTOR_SMTP_PASS=hunter2 and more\n"
        name, value = planted.split("=", 1)
        self.assertRegex(name.removeprefix("COLLECTOR_"), smell)
        self.assertIsNone(re.match(r"^[A-Za-z0-9./:@_-]*\Z", value.rstrip("\n")))

    def test_the_unit_environment_holds_the_image_and_the_account_and_nothing_else(self) -> None:
        text = render(
            UNIT_ENV_TEMPLATE.read_text(encoding="utf-8"),
            {"mail_collector_uid": "921", "mail_collector_gid": "922"},
        )
        pairs = [line.split("=", 1) for line in text.splitlines() if line and line[0] != "#"]
        self.assertEqual([name for name, _ in pairs], ENV_NAMES)
        self.assertEqual(
            dict(pairs)["MAIL_COLLECTOR_IMAGE"], role_defaults()["mail_collector_image"]
        )
        self.assertEqual(dict(pairs)["MAIL_COLLECTOR_USER"], "921:922")


class InterfaceTests(unittest.TestCase):
    """The argument spec, the defaults and the patterns agree, and the patterns judge as meant."""

    def pattern(self, name: str) -> re.Pattern[str]:
        return re.compile(str(role_vars()[name]))

    def test_defaults_mirror_the_spec(self) -> None:
        spec = cast(
            "dict[str, dict[str, dict[str, dict[str, dict[str, object]]]]]",
            load(ROLE / "meta" / "argument_specs.yml"),
        )["argument_specs"]["main"]["options"]
        defaults = role_defaults()
        # The two complaint inputs are host inputs: no default, so an absent one stays unset.
        host_inputs = {"mail_collector_complaints_url", "mail_collector_complaints_sweego_host"}
        self.assertEqual(sorted(spec), sorted([*defaults, *host_inputs]))
        for name, option in spec.items():
            if name in host_inputs:
                self.assertNotIn("default", option, name)
                continue
            self.assertEqual(option["default"], defaults[name], name)
            self.assertNotIn("no_log", option, name)

    def test_the_default_image_is_the_pinned_collector_digest_not_the_placeholder(self) -> None:
        image = str(role_defaults()["mail_collector_image"])
        # Right shape, so the role accepts it, and not the all-zero placeholder it refuses.
        self.assertRegex(image, str(role_vars()["mail_collector_image_pattern"]))
        self.assertNotEqual(image, role_vars()["mail_collector_image_placeholder"])
        self.assertEqual(
            image,
            "ghcr.io/branchleft/mail-collector@sha256:"
            "20b6174fae6303d2b1c704362cb7da2e072a8e089d344022e3173fe73b149a0b",
        )

    def test_the_image_ops1_names_is_a_pin_the_role_takes(self) -> None:
        # A value the role refuses would stop the whole apply on ops1 at this role's first task.
        image = str(cast("dict[str, object]", load(OPS1_VALUES))["mail_collector_image"])
        self.assertRegex(image, self.pattern("mail_collector_image_pattern"))
        self.assertNotEqual(image, role_vars()["mail_collector_image_placeholder"])

    def test_the_image_must_be_the_collectors_image_pinned_by_digest(self) -> None:
        pattern = self.pattern("mail_collector_image_pattern")
        self.assertTrue(pattern.match(IMAGE))
        for bad in (
            "",
            "ghcr.io/branchleft/mail-collector:latest",
            "ghcr.io/branchleft/mail-collector:" + "a" * 64,
            "ghcr.io/branchleft/mail-collector",
            "ghcr.io/branchleft/other@sha256:" + "a" * 64,
            "example.test/branchleft/mail-collector@sha256:" + "a" * 64,
            "ghcr.io/branchleft/mail-collector@sha256:" + "A" * 64,
            "ghcr.io/branchleft/mail-collector@sha256:" + "a" * 63,
            IMAGE + "\n",
            IMAGE + " --privileged",
            "--privileged " + IMAGE,
        ):
            self.assertIsNone(pattern.match(bad), bad)

    def test_the_demo_mail_domain_is_a_bare_domain(self) -> None:
        pattern = self.pattern("mail_collector_demo_mail_domain_pattern")
        for good in ("demo.example", "a.b.c.example", "xn--bcher-kva.example", "a-b.example"):
            self.assertTrue(pattern.match(good), good)
        for bad in (
            "", "demo", "https://demo.example", "demo.example/", "user@demo.example",
            "@demo.example", "demo.example ", " demo.example", "de mo.example", "demo.example\n",
            "demo.example:25", "-demo.example", "demo-.example", ".demo.example", "demo..example",
            "demo.example.", "demo_x.example", "demo.example, other.example", "*.demo.example",
        ):  # fmt: skip
            self.assertIsNone(pattern.match(bad), bad)

    def test_a_sending_host_is_one_plain_host_name(self) -> None:
        pattern = self.pattern("mail_collector_smtp_host_pattern")
        for good in ("a", "submit.example", "a-b.c.example", "x" * 253):
            self.assertTrue(pattern.match(good), good)
        for bad in (
            "", "-a.example", "a.example-", "a b", "a/b", "a:587", "a\n", "a$b", "a'b", "x" * 254
        ):  # fmt: skip
            self.assertIsNone(pattern.match(bad), bad)

    def test_the_schemes_are_http_and_https(self) -> None:
        self.assertEqual(role_vars()["mail_collector_shim_schemes"], ["http", "https"])


class TaskTests(unittest.TestCase):
    """The tasks refuse early, hold the collector off without its inputs, touch only its paths."""

    def test_no_task_runs_a_program_or_reads_a_secret(self) -> None:
        for task in tasks():
            self.assertNotIn(module_of(task), FORBIDDEN_MODULES, task.get("name"))
        text = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertNotRegex(text, r"lookup\(|query\(|\bpipe\b")
        self.assertNotRegex(text, r"no_log:\s*(false|no)")

    def test_the_only_slurp_reads_the_stamp_and_nothing_else(self) -> None:
        text = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertEqual(1, len(re.findall(r"ansible\.builtin\.slurp\b", text)))
        reads = [t for t in tasks() if module_of(t) == "slurp"]
        self.assertEqual([STAMP_READ_TASK], [str(t.get("name", "")) for t in reads])
        self.assertEqual("{{ mail_collector_started_stamp_file }}", args_of(reads[0])["src"])

    def test_no_literal_destination_is_outside_the_roles_own_paths(self) -> None:
        seen: list[str] = []
        for task in tasks():
            if module_of(task) not in WRITING_MODULES:
                continue
            args = args_of(task)
            # The loop item stands in as a descriptor entry or a file name, whichever the task
            # loops over; either way the path is built under the descriptor directory.
            variables = {"item": _Item("x.json")}
            seen.extend(
                render(str(args[key]), variables) for key in ("dest", "path") if key in args
            )
        self.assertGreaterEqual(len(seen), 6)
        outside = [p for p in seen if p not in ALLOWED_EXACT and not p.startswith(ALLOWED_PREFIXES)]
        self.assertEqual(outside, [])

    def test_the_role_never_writes_the_credentials_file(self) -> None:
        credentials = str(role_vars()["mail_collector_credentials_file"])
        for task in tasks():
            if module_of(task) in WRITING_MODULES:
                dest = str(args_of(task).get("dest", args_of(task).get("path", "")))
                self.assertNotEqual(
                    render(dest, {"item": _Item("x")}), credentials, task.get("name")
                )
        text = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        # It is named by a stat and an assert only, and a stat of it takes no checksum.
        stat = args_of(named("Look at the credentials file"))
        self.assertIs(stat["get_checksum"], False)
        self.assertEqual(text.count("mail_collector_credentials_file"), 1)

    def test_the_role_writes_descriptors_only_from_the_host_list_and_only_inside_their_directory(
        self,
    ) -> None:
        make = args_of(named("Make the descriptor directory"))
        self.assertEqual(make["state"], "directory")
        directory = str(role_vars()["mail_collector_descriptor_dir"]) + "/"
        writers = [
            task
            for task in tasks()
            if module_of(task) in {"copy", "template"}
            and render(str(args_of(task)["dest"]), {"item": _Item("x")}).startswith(directory)
        ]
        self.assertEqual(
            [task["name"] for task in writers], ["Write each listed host's descriptor"]
        )
        self.assertEqual(writers[0]["loop"], "{{ mail_collector_hosts }}")
        self.assertEqual(args_of(writers[0])["src"], "descriptor.json.j2")
        remove = named("Remove every descriptor")
        self.assertEqual(args_of(remove)["state"], "absent")
        self.assertTrue(
            render(str(args_of(remove)["path"]), {"item": "x.json"}).startswith(directory)
        )

    def test_a_descriptor_is_recorded_before_it_is_written_and_forgotten_after_its_removal(
        self,
    ) -> None:
        # The order is what keeps the record a superset of what the role wrote when a run dies.
        names = [str(task["name"]) for task in tasks()]
        order = [
            next(i for i, n in enumerate(names) if n.startswith(start))
            for start in (
                "Record each listed host",
                "Write each listed host",
                "Remove every descriptor",
                "Forget each recorded",
            )
        ]
        self.assertEqual(order, sorted(order))
        record = args_of(named("Record each listed host"))
        self.assertEqual(
            (record["owner"], record["group"], record["mode"]), ("root", "root", "0644")
        )
        self.assertEqual(record["content"], "")
        directory = str(role_vars()["mail_collector_descriptor_dir"])
        self.assertFalse(
            str(role_vars()["mail_collector_descriptor_record_dir"]).startswith(directory + "/")
        )

    def test_a_descriptor_is_roots_and_not_writable_by_anyone_else(self) -> None:
        write = args_of(named("Write each listed host"))
        self.assertEqual((write["owner"], write["group"], write["mode"]), ("root", "root", "0644"))

    def test_the_hosts_are_judged_and_the_demo_domain_required_before_anything_changes(
        self,
    ) -> None:
        first_change = next(i for i, t in enumerate(tasks()) if _is_change(t))
        for start in (
            "Refuse a host list",
            "Refuse a host entry",
            "Refuse two hosts",
            "Refuse a demo host",
        ):
            with self.subTest(start=start):
                self.assertLess(tasks().index(named(start)), first_change)

    def test_a_host_entry_must_hold_exactly_three_public_keys_with_well_formed_values(self) -> None:
        check = named("Refuse a host entry")
        good = {"slug": "demo-1", "kind": "demo", "app_host_ip": "10.20.1.100"}
        self.assertEqual(sorted(good), role_vars()["mail_collector_host_keys"])
        for address in ("10.0.0.1", "10.255.255.254", "172.16.0.1", "172.31.255.1", "192.168.1.1"):
            with self.subTest(address=address):
                self.assertTrue(holds(check, {"item": {**good, "app_host_ip": address}}))
        self.assertTrue(holds(check, {"item": {**good, "kind": "demo"}}))
        tenant = {**good, "kind": "tenant", "identity": "sites"}
        self.assertTrue(holds(check, {"item": tenant}))
        self.assertFalse(holds(check, {"item": {**tenant, "identity": "single"}}))
        self.assertFalse(
            holds(check, {"item": {k: v for k, v in tenant.items() if k != "identity"}})
        )
        self.assertFalse(holds(check, {"item": {**good, "identity": "sites"}}))
        self.assertFalse(holds(check, {"item": {**tenant, "parent": "x.example"}}))
        self.assertFalse(holds(check, {"item": {**tenant, "mail": {}}}))
        self.assertTrue(holds(check, {"item": {**good, "slug": "a"}}))
        self.assertTrue(holds(check, {"item": {**good, "slug": "a" * 63}}))
        bad_entries: list[object] = [
            {**good, "token": "x"}, {**good, "password": "x"}, {**good, "expires_at": "x"},
            {k: v for k, v in good.items() if k != "slug"},
            {k: v for k, v in good.items() if k != "kind"},
            {k: v for k, v in good.items() if k != "app_host_ip"},
            {}, "demo1", ["demo1"], None,
            *({**good, "app_host_ip": a} for a in (
                "8.8.8.8", "127.0.0.1", "10.0.0", "10.0.0.256", "10.020.1.1", "172.15.0.1",
                "172.32.0.1", "192.169.0.1", "10.0.0.1:8080", "10.0.0.1/8", "example.test", "",
                "10.0.0.1 ", "10.0.0.1\n", "::1", "1.10.0.0.1", 10, None,
            )),
            *({**good, "slug": s} for s in (
                "", "../x", "a/b", "A", "demo_1", "-a", "a-", "a b", ".json", "a.json", "a\n",
                "a" * 64, 1, None,
            )),
            *({**good, "kind": k} for k in ("", "Demo", "other", "tenant ", None)),
        ]  # fmt: skip
        for entry in bad_entries:
            with self.subTest(entry=str(entry)[:50]):
                self.assertFalse(holds(check, {"item": entry}))

    def test_two_hosts_with_one_slug_are_refused_and_two_with_two_are_not(self) -> None:
        check = named("Refuse two hosts")
        one = {"slug": "a", "kind": "tenant", "app_host_ip": "10.0.0.1"}
        two = {**one, "slug": "b"}
        self.assertTrue(holds(check, {"mail_collector_hosts": []}))
        self.assertTrue(holds(check, {"mail_collector_hosts": [one, two]}))
        self.assertFalse(
            holds(check, {"mail_collector_hosts": [one, {**one, "app_host_ip": "10.0.0.2"}]})
        )

    def test_the_list_must_be_a_list(self) -> None:
        check = named("Refuse a host list")
        self.assertTrue(holds(check, {"mail_collector_hosts": []}))
        for bad in ("demo1", {"a": "b"}):
            with self.subTest(bad=str(bad)):
                self.assertFalse(holds(check, {"mail_collector_hosts": bad}))

    def test_a_demo_host_needs_the_demo_mail_domain(self) -> None:
        check = named("Refuse a demo host")
        demo = {"slug": "d", "kind": "demo", "app_host_ip": "10.0.0.1"}
        tenant = {**demo, "kind": "tenant"}
        for hosts, domain, ok in (
            ([], "", True),
            ([tenant], "", True),
            ([demo], "", False),
            ([tenant, demo], "", False),
            ([demo], "demo.example", True),
            ([tenant], "demo.example", True),
        ):
            with self.subTest(kinds=[h["kind"] for h in hosts], domain=domain):
                variables = {
                    "mail_collector_hosts": hosts,
                    "mail_collector_demo_mail_domain": domain,
                }
                self.assertIs(holds(check, variables), ok)

    def test_the_collector_is_not_restarted_for_a_descriptor_change(self) -> None:
        # The collector re-reads the directory on its own refresh; a restart would drop its
        # in-memory state for nothing.
        for task in tasks():
            if "descriptor" in str(task.get("name", "")).lower():
                self.assertNotIn("notify", task, task.get("name"))

    def test_a_placed_credentials_file_must_be_roots_and_mode_0600_or_the_run_stops(self) -> None:
        check = named("Require a placed credentials file")
        self.assertEqual(module_of(check), "assert")
        self.assertEqual(check["when"], "mail_collector_credentials_stat.stat.exists")
        that = "\n".join(str(item) for item in cast("list[object]", args_of(check)["that"]))
        self.assertIn("stat.isreg", that)
        self.assertIn("stat.uid == 0", that)
        self.assertIn("stat.mode == mail_collector_credentials_mode", that)
        # The look does not follow a link. test_credentials_check.py runs both controls.
        self.assertIs(args_of(named("Look at the credentials file")).get("follow"), False)
        self.assertEqual(role_vars()["mail_collector_credentials_mode"], "0600")

    def test_the_descriptor_and_record_directories_are_looked_at_without_following_a_link(
        self,
    ) -> None:
        # The behaviour is run in test_descriptors.py. A stat does not follow a link unless asked,
        # so leaving `follow: false` out changes nothing there; this holds that it is written, as
        # the parents' look is, and that the look and the assert come before any change.
        look = named("Look at the descriptor directory")
        self.assertEqual(module_of(look), "stat")
        self.assertIs(args_of(look).get("follow"), False)
        self.assertEqual(
            look["loop"],
            ["{{ mail_collector_descriptor_dir }}", "{{ mail_collector_descriptor_record_dir }}"],
        )
        check = named("Require the descriptor directory")
        self.assertEqual(module_of(check), "assert")
        self.assertIn(
            "item.stat.isdir", "\n".join(map(str, cast("list[object]", args_of(check)["that"])))
        )
        names = [str(task.get("name")) for task in tasks()]
        first_change = next(i for i, t in enumerate(tasks()) if _is_change(t))
        for start in ("Make the descriptor directory", "Make the record directory"):
            self.assertLess(names.index(str(check["name"])), names.index(start))
        self.assertLess(tasks().index(look), tasks().index(check))
        self.assertLess(tasks().index(check), first_change)

    def test_the_inputs_are_refused_before_anything_changes(self) -> None:
        first_change = next(i for i, t in enumerate(tasks()) if _is_change(t))
        before = tasks()[:first_change]
        self.assertGreaterEqual(len([t for t in before if module_of(t) == "assert"]), 4)
        text = "\n".join(str(t) for t in before)
        for name in role_defaults():
            self.assertIn(name, text)

    def test_a_demo_mail_domain_that_is_set_and_not_a_bare_domain_stops_the_run(self) -> None:
        check = named("Refuse a demo mail domain")
        self.assertEqual(module_of(check), "assert")
        first_change = next(i for i, t in enumerate(tasks()) if _is_change(t))
        self.assertLess(tasks().index(check), first_change)
        for good in ("", "demo.example", "a.b.example"):
            with self.subTest(good=good):
                self.assertTrue(holds(check, {"mail_collector_demo_mail_domain": good}))
        for bad in (
            "https://demo.example", "user@demo.example", "demo.example ", "de mo.example",
            "demo", "demo.example\n", "demo.example:25", ("a" * 63 + ".") * 4 + "example",
        ):  # fmt: skip
            with self.subTest(bad=bad[:30]):
                self.assertFalse(holds(check, {"mail_collector_demo_mail_domain": bad}))

    def test_an_empty_or_unpinned_image_stops_the_run_before_anything_changes(self) -> None:
        # Fail closed: the digest has no default that passes as set. An empty value, a tag and a
        # value that is not a string all fail the assert, so the run stops at the first task.
        check = tasks()[0]
        self.assertEqual(module_of(check), "assert")
        self.assertIn("mail_collector_image", str(check))
        self.assertTrue(holds(check, {"mail_collector_image": IMAGE}))
        for bad in ("", "ghcr.io/branchleft/mail-collector:latest", "sha256:" + "a" * 64, "\n"):
            with self.subTest(image=bad[:30]):
                self.assertFalse(holds(check, {"mail_collector_image": bad}))
        # The all-zero placeholder is the one value that passes the assert and is held off by the
        # run rule instead; the host's play carries the default, so a stop there would fail every
        # apply of ops1 until the owner sets a digest.
        self.assertTrue(
            holds(check, {"mail_collector_image": role_defaults()["mail_collector_image"]})
        )

    def test_a_state_path_that_is_empty_or_not_under_the_persistent_directory_stops_the_run(
        self,
    ) -> None:
        check = named("Refuse a state path")
        self.assertEqual(module_of(check), "assert")
        # The loop covers each of the two paths the collector keeps state in, and the assert is
        # the first change-free gate: it sits before every task that changes the host.
        self.assertEqual(
            check["loop"],
            [
                "{{ mail_collector_container_dedupe_file }}",
                "{{ mail_collector_container_pin_dir }}",
            ],
        )
        first_change = next(i for i, t in enumerate(tasks()) if _is_change(t))
        self.assertLess(tasks().index(check), first_change)
        for good in (
            "/state/dedupe.json",
            "/state/pins",
            "/state/a/b-c_d.json",
        ):
            with self.subTest(good=good):
                self.assertTrue(holds(check, {"item": good}))
        for bad in (
            "", "/elsewhere/dedupe.json", "/state", "/state/", "/statefoo/x", "/state/../etc/x",
            "/state/a b", "state/x", "/state/x\n", "/state/.hidden/../x",
        ):  # fmt: skip
            with self.subTest(bad=bad):
                self.assertFalse(holds(check, {"item": bad}))

    def test_the_pin_directory_is_made_by_the_role_for_the_account_and_closed_to_everyone_else(
        self,
    ) -> None:
        make = named("Make the pin directory")
        self.assertEqual(module_of(make), "file")
        pins = args_of(make)
        self.assertEqual(pins["state"], "directory")
        self.assertEqual(pins["mode"], "0700")
        self.assertEqual(pins["owner"], "{{ mail_collector_account }}")
        self.assertEqual(pins["path"], "{{ mail_collector_host_pin_dir }}")

    def test_the_collector_runs_only_with_a_real_image_and_a_sending_host(self) -> None:
        fact = args_of(named("Note whether the collector is meant to run"))
        run_template = str(fact["mail_collector_run"])
        placeholder = str(role_vars()["mail_collector_image_placeholder"])
        for image, host, expected in (
            (placeholder, "", "False"),
            (placeholder, "submit.example", "False"),
            (IMAGE, "", "False"),
            (IMAGE, "submit.example", "True"),
        ):
            with self.subTest(image=image[-6:], host=host):
                variables = {"mail_collector_image": image, "mail_collector_smtp_host": host}
                self.assertEqual(render(run_template, variables), expected)

    def test_the_collector_is_held_off_unless_it_may_run(self) -> None:
        running = args_of(named("Hold the collector running"))
        off = args_of(named("Hold the collector off"))
        self.assertIs(running["enabled"], True)
        self.assertEqual(running["state"], "started")
        self.assertIs(off["enabled"], False)
        self.assertEqual(off["state"], "stopped")
        self.assertEqual(running["name"], "{{ mail_collector_unit }}")
        self.assertEqual(off["name"], "{{ mail_collector_unit }}")

    def test_the_settings_are_written_only_when_the_collector_is_meant_to_run(self) -> None:
        write = named("Write the collector's settings")
        self.assertEqual(module_of(write), "template")
        self.assertEqual(write["when"], "mail_collector_run | bool")
        remove = named("Remove the collector's settings")
        self.assertEqual(args_of(remove)["state"], "absent")
        self.assertEqual(remove["when"], "not mail_collector_run | bool")

    def test_the_restart_handler_runs_only_for_a_collector_that_is_meant_to_run(self) -> None:
        handlers = cast("list[dict[str, object]]", load(ROLE / "handlers" / "main.yml"))
        restart = next(h for h in handlers if str(h["name"]).startswith("Restart"))
        for run, check, restarts in (
            (False, False, False),
            (False, True, False),
            (True, False, True),
            (True, True, False),
        ):
            with self.subTest(run=run, check=check):
                variables = {"mail_collector_may_run": run, "ansible_check_mode": check}
                expression = "{{ " + str(restart["when"]) + " }}"
                self.assertEqual(render(expression, variables), str(restarts))

    def test_the_account_is_a_system_account_that_cannot_log_in(self) -> None:
        user = args_of(named("Create the collector account"))
        self.assertIs(user["system"], True)
        self.assertIs(user["create_home"], False)
        self.assertEqual(user["shell"], "/usr/sbin/nologin")

    def test_the_state_directory_is_the_accounts_and_closed_to_everyone_else(self) -> None:
        state = args_of(named("Make the state directory"))
        self.assertEqual(state["mode"], "0700")
        self.assertEqual(state["owner"], "{{ mail_collector_account }}")

    def test_the_parents_are_asserted_and_never_changed(self) -> None:
        parents = cast("list[str]", role_vars()["mail_collector_parents"])
        self.assertEqual(parents, ["/etc/branchleft", "/var/lib/branchleft"])
        for task in tasks():
            if module_of(task) in WRITING_MODULES:
                self.assertNotIn("mail_collector_parents", str(task))

    def test_the_unit_is_installed_as_a_static_file(self) -> None:
        install = named("Install the collector unit")
        self.assertEqual(module_of(install), "copy")
        self.assertNotIn("content", args_of(install))


HANDLERS = ROLE / "handlers" / "main.yml"
CONTROL_PLANE_BACKUP = ROLE.parent / "control_plane_backup"
DECISION_TASK = "Work out the collector's decision and its reason"
MAY_RUN_TASK = "Note whether the collector may run"
READ_STATE_TASK = "Read the unit's state before anything in this role changes it"
HOLD_RUNNING_TASK = "Hold the collector running, since it may run"
HOLD_OFF_TASK = "Hold the collector off, since it may not run"
HELD_OFF_NOTE = "Say that the collector is held off, and why"
LEFT_RUNNING_NOTE = "Say that the collector is left running on an older value"
CHECK_MODE_NOTE = "Check mode: the collector's unit is not changed here"
STATE_FILE_TASK = "Write the collector's state for the look"
METRICS_TASK = "Write the collector's metrics for the alert rule and the look"
METRICS_DIR_TASK = "Make sure the textfile directory the exporter reads exists"
GAUGE_LEFT = "mail_collector_left_running_on_older_value"
GAUGE_HELD = "mail_collector_held_off"


def _evaluate(
    state: str,
    *,
    run: bool = True,
    hosts: list[str] | None = None,
    was_running: bool = False,
    check_mode: bool = False,
) -> dict[str, str]:
    """Evaluate the real expressions of the decision, as the role runs them, and render the metrics.

    Returns the rendered values of the may-run flag, the decision and the reason, and the two
    gauges read back from the rendered metrics file text.
    """
    variables: dict[str, object] = {
        "mail_collector_run": run,
        "mail_collector_inputs_state": state,
        "mail_collector_unit_was_running": was_running,
        "mail_collector_hosts": hosts if hosts is not None else ["demo"],
        "ansible_check_mode": check_mode,
    }
    may_args = args_of(named(MAY_RUN_TASK))
    may_run = render(str(may_args["mail_collector_may_run"]), variables)
    variables["mail_collector_may_run"] = may_run == "True"
    decision_args = cast("dict[str, object]", named(DECISION_TASK)["ansible.builtin.set_fact"])
    values = {key: render(str(value), variables) for key, value in decision_args.items()}
    variables.update({"mail_collector_decision": values["mail_collector_decision"]})
    variables.update({"mail_collector_reason": values["mail_collector_reason"]})
    metrics = render(str(args_of(named(METRICS_TASK))["content"]), variables)
    gauges = {
        GAUGE_LEFT: _gauge(metrics, GAUGE_LEFT),
        GAUGE_HELD: _gauge(metrics, GAUGE_HELD),
    }
    return {
        "may_run": may_run,
        "decision": values["mail_collector_decision"],
        "reason": values["mail_collector_reason"],
        **gauges,
    }


def _gauge(text: str, name: str) -> str:
    """Return the value of the gauge line of this name.

    Raises:
        AssertionError: when the gauge line is missing.
    """
    for line in text.splitlines():
        if line.startswith(name + " "):
            return line.split(" ", 1)[1]
    message = f"the metrics text has no line for {name}"
    raise AssertionError(message)


def _is_change(task: dict[str, object]) -> bool:
    """Return whether the task changes something. The unit's state read changes nothing."""
    return module_of(task) in CHANGING_MODULES and str(task.get("name", "")) != READ_STATE_TASK


def _when(task: dict[str, object], variables: Mapping[str, object]) -> bool:
    """Return whether every `when` condition of the task holds for the variables."""
    conditions = task.get("when", [])
    if isinstance(conditions, str):
        conditions = [conditions]
    return all(
        render("{{ " + str(c) + " }}", variables) == "True" for c in cast("list[str]", conditions)
    )


class StateAndMetricsTests(unittest.TestCase):
    """The unit's state is read first, held by the inputs' state, and shown to the look."""

    def test_the_unit_state_is_read_before_any_change(self) -> None:
        index = next(i for i, t in enumerate(tasks()) if str(t.get("name", "")) == READ_STATE_TASK)
        first_change = next(i for i, t in enumerate(tasks()) if _is_change(t))
        self.assertLess(index, first_change)
        read = named(READ_STATE_TASK)
        self.assertEqual("systemd_service", module_of(read))
        self.assertFalse(read.get("check_mode", True))
        self.assertFalse(read.get("failed_when", True))

    def test_the_hold_tasks_follow_the_may_run_flag_and_skip_check_mode(self) -> None:
        running = named(HOLD_RUNNING_TASK)
        off = named(HOLD_OFF_TASK)
        base = {
            "mail_collector_may_run": True,
            "mail_collector_unit_stat": {"stat": {"exists": True}},
            "mail_collector_account_present": True,
            "ansible_check_mode": False,
        }
        self.assertTrue(_when(running, base))
        self.assertFalse(_when(off, base))
        held = {**base, "mail_collector_may_run": False}
        self.assertTrue(_when(off, held))
        self.assertFalse(_when(running, held))
        for task in (running, off):
            self.assertFalse(_when(task, {**base, "ansible_check_mode": True}))

    def test_a_held_collector_is_stopped_and_disabled_and_says_why(self) -> None:
        self.assertEqual(False, args_of(named(HOLD_OFF_TASK))["enabled"])
        self.assertEqual("stopped", args_of(named(HOLD_OFF_TASK))["state"])
        held_note = cast("dict[str, object]", named(HELD_OFF_NOTE)["ansible.builtin.debug"])
        left_note = cast("dict[str, object]", named(LEFT_RUNNING_NOTE)["ansible.builtin.debug"])
        self.assertIn("held off", str(held_note["msg"]))
        self.assertIn("left running", str(left_note["msg"]))

    def test_check_mode_says_the_apply_decides(self) -> None:
        note = named(CHECK_MODE_NOTE)
        self.assertTrue(_when(note, {"ansible_check_mode": True}))
        self.assertFalse(_when(note, {"ansible_check_mode": False}))

    def test_the_handler_restarts_only_when_the_collector_may_run(self) -> None:
        handlers = cast("list[dict[str, object]]", load(HANDLERS))
        restart = next(h for h in handlers if h.get("name") == "Restart the mail collector")
        base = {"ansible_check_mode": False}
        self.assertTrue(_when(restart, {**base, "mail_collector_may_run": True}))
        self.assertFalse(_when(restart, {**base, "mail_collector_may_run": False}))
        self.assertFalse(
            _when(restart, {"ansible_check_mode": True, "mail_collector_may_run": True})
        )

    def test_the_state_file_is_written_with_the_decision_and_reason(self) -> None:
        task = named(STATE_FILE_TASK)
        args = args_of(task)
        self.assertEqual("{{ mail_collector_state_file }}", args["dest"])
        self.assertEqual("0644", args["mode"])
        self.assertEqual("root", args["owner"])
        self.assertIn("mail_collector_decision", str(args["content"]))
        self.assertIn("mail_collector_reason", str(args["content"]))
        self.assertFalse(_when(task, {"ansible_check_mode": True}))

    def test_the_metrics_names_and_file_are_pinned(self) -> None:
        self.assertEqual(
            "mail_collector_state.prom", role_vars().get("mail_collector_metrics_file")
        )
        exporter = cast("dict[str, object]", load(CONTROL_PLANE_BACKUP / "vars" / "main.yml"))
        self.assertEqual(
            exporter["control_plane_backup_metrics_dir"],
            role_vars().get("mail_collector_metrics_dir"),
        )
        args = args_of(named(METRICS_TASK))
        self.assertEqual(
            "{{ mail_collector_metrics_dir }}/{{ mail_collector_metrics_file }}", args["dest"]
        )
        self.assertEqual("0644", args["mode"])
        content = str(args["content"])
        self.assertIn(f"# HELP {GAUGE_LEFT} ", content)
        self.assertIn(f"# TYPE {GAUGE_LEFT} gauge", content)
        self.assertIn(f"# HELP {GAUGE_HELD} ", content)
        self.assertIn(f"# TYPE {GAUGE_HELD} gauge", content)

    def test_the_metrics_directory_is_made_the_way_the_backup_role_makes_it(self) -> None:
        directory = args_of(named(METRICS_DIR_TASK))
        self.assertEqual("{{ mail_collector_metrics_dir }}", directory["path"])
        self.assertEqual("directory", directory["state"])
        self.assertEqual("root", directory["owner"])
        self.assertEqual("root", directory["group"])
        self.assertEqual("0755", directory["mode"])

    def test_an_accepted_and_judged_collector_is_on_and_both_gauges_are_zero(self) -> None:
        got = _evaluate("ready")
        self.assertEqual(
            {
                "may_run": "True",
                "decision": "on",
                "reason": "ready",
                GAUGE_LEFT: "0",
                GAUGE_HELD: "0",
            },
            got,
        )

    def test_a_value_not_usable_with_no_older_file_is_held_off(self) -> None:
        # Cases a, b and d: a value is missing or refused, and the unit was not running.
        got = _evaluate("held")
        self.assertEqual("False", got["may_run"])
        self.assertEqual("off", got["decision"])
        self.assertEqual("value-not-usable", got["reason"])
        self.assertEqual("0", got[GAUGE_LEFT])
        self.assertEqual("1", got[GAUGE_HELD])

    def test_a_value_not_usable_with_the_unit_running_is_left_running(self) -> None:
        got = _evaluate("held", was_running=True)
        self.assertEqual("True", got["may_run"])
        self.assertEqual("left-running", got["decision"])
        self.assertEqual("value-not-usable", got["reason"])
        self.assertEqual("1", got[GAUGE_LEFT])
        self.assertEqual("0", got[GAUGE_HELD])

    def test_no_host_listed_leaves_both_gauges_zero(self) -> None:
        got = _evaluate("held", hosts=[])
        self.assertEqual("off", got["decision"])
        self.assertEqual("no-host-listed", got["reason"])
        self.assertEqual("0", got[GAUGE_LEFT])
        self.assertEqual("0", got[GAUGE_HELD])

    def test_an_unconfigured_collector_leaves_both_gauges_zero(self) -> None:
        got = _evaluate("held", run=False)
        self.assertEqual("off", got["decision"])
        self.assertEqual("not-configured", got["reason"])
        self.assertEqual("0", got[GAUGE_LEFT])
        self.assertEqual("0", got[GAUGE_HELD])


STAMP_READ_TASK = "Read the credentials file the collector was last started with"
IDENTITY_TASK = "Note whether the collector already runs the credentials file in place"
RESTART_TASK = "Restart the collector, for a credentials file it has not started with"
STAMP_TASK = "Record the credentials file the collector now runs with"
STAMP_PATH = "/etc/branchleft/mail-collector/credentials.started"


def _started_with_now(stamp_text: str, inode: int = 7, mtime: float = 1.5) -> dict[str, str]:
    """Render the values of the identity task, as the role runs them, for one stamp text."""
    variables: dict[str, object] = {
        "mail_collector_stamp_read": {"content": base64.b64encode(stamp_text.encode()).decode()},
        "mail_collector_credentials_stat": {"stat": {"inode": inode, "mtime": mtime}},
    }
    args = cast("dict[str, object]", named(IDENTITY_TASK)["ansible.builtin.set_fact"])
    return {key: render(str(value), variables) for key, value in args.items()}


def _running_on(state: str, started: bool) -> dict[str, object]:
    """The variables of a run on a unit that was running, with the stamp check's answer."""
    return {
        "mail_collector_may_run": True,
        "mail_collector_inputs_state": state,
        "mail_collector_unit_was_running": True,
        "mail_collector_unit_stat": {"stat": {"exists": True}},
        "mail_collector_account_present": True,
        "mail_collector_started_with_now": started,
        "ansible_check_mode": False,
    }


class StampAndHostTests(unittest.TestCase):
    """A listed host is needed to run. A running collector restarts when its credentials file is
    not the one it started with. The stamp records inode and mtime, never a value."""

    def test_no_listed_host_holds_a_running_collector_off_and_says_so(self) -> None:
        got = _evaluate("held", hosts=[], was_running=True)
        self.assertEqual("False", got["may_run"])
        self.assertEqual(("off", "no-host-listed"), (got["decision"], got["reason"]))
        self.assertEqual(
            {GAUGE_LEFT: "0", GAUGE_HELD: "0"},
            {GAUGE_LEFT: got[GAUGE_LEFT], GAUGE_HELD: got[GAUGE_HELD]},
        )

    def test_no_listed_host_holds_a_ready_collector_off_too(self) -> None:
        got = _evaluate("ready", hosts=[], was_running=True)
        self.assertEqual("False", got["may_run"])
        self.assertEqual(("off", "no-host-listed"), (got["decision"], got["reason"]))

    def test_the_same_stamp_restarts_nothing(self) -> None:
        got = _started_with_now("7 1.5")
        self.assertEqual("True", got["mail_collector_started_with_now"])
        self.assertFalse(_when(named(RESTART_TASK), _running_on("ready", started=True)))

    def test_a_differing_stamp_restarts(self) -> None:
        got = _started_with_now("3 1.5")
        self.assertEqual("False", got["mail_collector_started_with_now"])
        self.assertTrue(_when(named(RESTART_TASK), _running_on("ready", started=False)))

    def test_an_absent_stamp_on_a_running_collector_restarts(self) -> None:
        got = _started_with_now("")
        self.assertEqual("False", got["mail_collector_started_with_now"])
        self.assertTrue(_when(named(RESTART_TASK), _running_on("ready", started=False)))

    def test_a_left_running_collector_restarts_nothing_and_its_stamp_is_untouched(self) -> None:
        held = _running_on("held", started=False)
        self.assertFalse(_when(named(RESTART_TASK), held))
        self.assertFalse(_when(named(STAMP_TASK), held))

    def test_the_stamp_is_written_after_the_restart_task(self) -> None:
        names = [str(t.get("name", "")) for t in tasks()]
        self.assertLess(names.index(RESTART_TASK), names.index(STAMP_TASK))
        self.assertLess(names.index(HOLD_RUNNING_TASK), names.index(RESTART_TASK))

    def test_nothing_is_restarted_or_stamped_in_check_mode(self) -> None:
        check = {**_running_on("ready", started=False), "ansible_check_mode": True}
        self.assertFalse(_when(named(RESTART_TASK), check))
        self.assertFalse(_when(named(STAMP_TASK), check))

    def test_the_stamp_is_a_root_file_in_the_config_directory_under_a_name_no_reader_takes(
        self,
    ) -> None:
        got = args_of(named(STAMP_TASK))
        self.assertEqual("{{ mail_collector_started_stamp_file }}", got["dest"])
        self.assertEqual(STAMP_PATH, role_vars()["mail_collector_started_stamp_file"])
        self.assertEqual(("0644", "root", "root"), (str(got["mode"]), got["owner"], got["group"]))
        name = Path(STAMP_PATH).name
        self.assertNotIn(name, {"credentials.env", "collector.env", "unit.env"})
        self.assertFalse(name.endswith(".json"))
        self.assertEqual("/etc/branchleft/mail-collector", str(Path(STAMP_PATH).parent))


WAS_RUNNING_TASK = "Note whether the unit was already running, before this run"


def _was_running(active: str, sub: str) -> str:
    """Render the was-running flag, as the role runs it, for one ActiveState and SubState."""
    variables: dict[str, object] = {
        "mail_collector_unit_before": {"status": {"ActiveState": active, "SubState": sub}}
    }
    args = cast("dict[str, object]", named(WAS_RUNNING_TASK)["ansible.builtin.set_fact"])
    return render(str(args["mail_collector_unit_was_running"]), variables)


class RestartLoopTests(unittest.TestCase):
    """A unit in its restart loop (activating, auto-restart) does not work, so it does not count as
    running. Any other activating or running state does."""

    def test_a_unit_in_its_restart_loop_does_not_count_as_running(self) -> None:
        self.assertEqual("False", _was_running("activating", "auto-restart"))

    def test_activating_with_another_substate_counts_as_running(self) -> None:
        self.assertEqual("True", _was_running("activating", "start"))
        self.assertEqual("True", _was_running("activating", "start-pre"))

    def test_active_and_reloading_count_as_running_and_inactive_does_not(self) -> None:
        self.assertEqual("True", _was_running("active", "running"))
        self.assertEqual("True", _was_running("reloading", "reload"))
        self.assertEqual("False", _was_running("inactive", "dead"))


if __name__ == "__main__":
    unittest.main()
