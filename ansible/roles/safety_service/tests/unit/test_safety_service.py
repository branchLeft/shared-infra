"""Unit tests that hold the role's files and tasks to what the safety service's host side must be.

The tests read the real files, never a copy. Each control a test names was run red on a
sabotaged copy and green on the file as shipped (the pull request records both). The checks that
look for a forbidden thing are first shown able to find it, on text made to hold it.

The service holds one credential (the hash source's) and one key (the channel's signing key), and
neither is a value here: both are files the unit waits for. A service that cannot start is not a
pass, so every test below that guards the unit also guards the host's side of that rule: with no
configuration, key or credential the unit does not run, and with an input missing the role holds
it off.
"""

import json
import re
import unittest
from collections.abc import Mapping
from pathlib import Path
from typing import cast

import jinja2
from ansible.plugins.filter.core import FilterModule
from ansible.plugins.filter.mathstuff import FilterModule as MathFilterModule
from ansible.plugins.test.core import TestModule
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
ROLES = ROLE.parent
UNIT = ROLE / "files" / "content-safety.service"
GAUGE_UNIT = ROLE / "files" / "content-safety-gauge.service"
ENV_TEMPLATE = ROLE / "templates" / "service.env.j2"
CONFIG_TEMPLATE = ROLE / "templates" / "config.json.j2"
IMAGE = "ghcr.io/branchleft/content-safety@sha256:" + "a" * 64
PIN = "b" * 64
HOST = {
    "id": "host-one",
    "kind": "demo",
    "endpoint": "https://host-one.example",
    "pin": PIN,
    "safety": {"near": True, "exact": True},
}

# The keys the service's own configuration reader accepts, from its src/config.ts on main. The
# service refuses a key it does not know, so a rendered key outside these lists would keep it from
# starting. pin and next_pin are not in that reader yet: the content-safety change that adds them
# must be released before any host is listed (the list is empty by default).
SERVICE_CONFIG_KEYS = {"arachnid", "channel", "cache", "audit", "shutdownGraceMs", "hosts"}
SERVICE_HOST_KEYS = {"id", "kind", "safety", "endpoint"}
SERVICE_HOST_KEYS_WITH_PIN = SERVICE_HOST_KEYS | {"pin"}
ENV_NAMES = ["SAFETY_SERVICE_IMAGE", "SAFETY_SERVICE_USER"]
ALLOWED_PREFIXES = (
    "/etc/branchleft/safety-service",
    "/etc/branchleft/arachnid",
    "/var/lib/branchleft/safety-service",
    "/var/lib/branchleft/safety-exporter",
    "/etc/systemd/system/content-safety.service",
    # The local answer's own paths: the gauge folder the service writes, and the
    # mount unit of the answer folder, which the role writes only while its switch is on.
    "/var/lib/branchleft/safety-exporter",
    "/etc/systemd/system/run-safety\\x2danswer.mount",
)
WRITING_MODULES = {"copy", "template", "file"}
FORBIDDEN_MODULES = {"shell", "command", "script", "raw", "slurp", "pipe", "fetch", "lineinfile"}
CHANGING_MODULES = {"group", "user", "file", "copy", "template", "systemd_service", "meta"}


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
    merged: dict[str, object] = {**role_defaults(), **role_vars(), **(variables or {})}
    # Ansible text, unit files and JSON, never HTML, so there is nothing to escape.
    environment = jinja2.Environment(  # noqa: S701
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True
    )
    # Ansible's own filters, so a template is judged by what it does on a host.
    environment.filters.update(FilterModule().filters())
    environment.filters.update(MathFilterModule().filters())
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
    secrets = str(role_vars()["safety_service_secrets_dir"])
    credentials = str(role_vars()["safety_service_credential_dir"])
    problems = []
    for flag in ("--read-only", "--cap-drop ALL", "--security-opt no-new-privileges"):
        if flag not in start:
            problems.append(f"missing {flag}")
    if "--user ${SAFETY_SERVICE_USER}" not in start:
        problems.append("does not run as the account")
    for forbidden in (
        "--privileged", "--publish", " -p ", "--network", "--pid", "--ipc", "--userns",
        "--cap-add", "docker.sock", "--device", "--volumes-from", "--env-file", "--entrypoint",
    ):  # fmt: skip
        if forbidden in start:
            problems.append(f"has {forbidden.strip()}")
    if f"--volume {secrets}:{secrets}:ro" not in start:
        problems.append("secrets directory is not mounted read-only")
    if f"--volume {credentials}:{credentials}:ro" not in start:
        problems.append("credential directory is not mounted read-only")
    for volume in re.findall(r"--volume (\S+)", start):
        if volume.endswith((":rw", ":ro")) is False:
            problems.append(f"volume without a mode: {volume}")
    env_flags = re.findall(r"--env (\S+)", start)
    if env_flags != ["SAFETY_SERVICE_CONFIG=" + str(role_vars()["safety_service_config_file"])]:
        problems.append(f"environment passed to the container: {env_flags}")
    return problems


class UnitFileTests(unittest.TestCase):
    """The unit runs the pinned image with the least the service needs, and only when it can."""

    def setUp(self) -> None:
        self.text = UNIT.read_text(encoding="utf-8")

    def test_the_unit_is_a_plain_static_file_named_as_the_role_says(self) -> None:
        self.assertEqual(role_vars()["safety_service_unit"], UNIT.name)
        for marker in ("{{", "{%", "%i", "%I"):
            self.assertNotIn(marker, self.text)

    def test_the_unit_runs_only_when_the_configuration_the_key_and_both_credential_files_exist(
        self,
    ) -> None:
        # A condition that is not met leaves the unit inactive instead of failing, and the service
        # would refuse to start without its credential in any case: no path to a running service
        # without all four.
        expected = [
            role_vars()["safety_service_config_file"],
            role_vars()["safety_service_signing_key_file"],
            role_vars()["safety_service_username_file"],
            role_vars()["safety_service_password_file"],
        ]
        self.assertEqual(unit_values(self.text, "ConditionPathExists"), expected)

    def test_the_unit_is_hardened_and_the_check_can_see_each_way_it_could_be_loosened(self) -> None:
        self.assertEqual(unit_problems(self.text), [])
        # The control: the same check, run on text made to hold each forbidden thing, finds it.
        start = unit_values(self.text, "ExecStart")[0]
        loosened = [
            start.replace("--read-only ", ""),
            start.replace("--cap-drop ALL ", ""),
            start.replace("--security-opt no-new-privileges ", ""),
            start.replace("--user ${SAFETY_SERVICE_USER}", "--user 0:0"),
            start.replace("--rm ", "--rm --privileged "),
            start.replace("--rm ", "--rm --publish 80:80 "),
            start.replace("--rm ", "--rm --network host "),
            start.replace("--rm ", "--rm --volume /var/run/docker.sock:/var/run/docker.sock:rw "),
            start.replace("/etc/branchleft/content-safety:ro", "/etc/branchleft/content-safety:rw"),
            start.replace("/etc/branchleft/arachnid:ro", "/etc/branchleft/arachnid:rw"),
            start.replace("--rm ", "--rm --env HASH_SOURCE_CREDENTIAL=x "),
            start.replace("--rm ", "--rm --env-file /etc/branchleft/x.env "),
        ]
        for variant in loosened:
            with self.subTest(variant=variant[:90]):
                self.assertTrue(unit_problems(f"ExecStart={variant}\n"))

    def test_the_unit_mounts_the_configuration_and_the_secrets_read_only_and_the_state_read_write(
        self,
    ) -> None:
        start = unit_values(GAUGE_UNIT.read_text(encoding="utf-8"), "ExecStart")[0]
        config = str(role_vars()["safety_service_config_dir"])
        secrets = str(role_vars()["safety_service_secrets_dir"])
        credentials = str(role_vars()["safety_service_credential_dir"])
        state = str(role_vars()["safety_service_state_dir"])
        gauge = str(role_vars()["safety_service_gauge_dir"])
        self.assertEqual(
            re.findall(r"--volume (\S+)", start),
            [
                f"{config}:{config}:ro",
                f"{secrets}:{secrets}:ro",
                f"{credentials}:{credentials}:ro",
                f"{state}:{state}:rw",
                f"{gauge}:{gauge}:rw",
            ],
        )

    def test_the_unit_names_no_credential_value_and_no_agent_or_model_key(self) -> None:
        for text in (self.text, ENV_TEMPLATE.read_text(encoding="utf-8")):
            self.assertNotRegex(text, r"[A-Z0-9_]*_API_KEY")
            self.assertNotRegex(text, r"(?i)\bbearer\b|authorization")
            self.assertNotRegex(text, r"(?i)\bclaude\b")

    def test_the_container_gets_the_image_and_account_from_the_environment_file_only(self) -> None:
        self.assertEqual(
            unit_values(self.text, "EnvironmentFile"), [role_vars()["safety_service_env_file"]]
        )
        self.assertIn("${SAFETY_SERVICE_IMAGE}", unit_values(self.text, "ExecStart")[0])
        self.assertEqual(
            unit_values(self.text, "ExecStart")[0].split()[-1], "${SAFETY_SERVICE_IMAGE}"
        )

    def test_the_unit_restarts_on_failure_with_a_bound_on_how_often(self) -> None:
        self.assertEqual(unit_values(self.text, "Restart"), ["on-failure"])
        self.assertEqual(unit_values(self.text, "StartLimitBurst"), ["5"])
        self.assertEqual(unit_values(self.text, "StartLimitIntervalSec"), ["600"])

    def test_every_volume_flag_stands_as_its_own_word(self) -> None:
        # A missing space joins two options into one word: `:ro--volume` is not a flag at all.
        self.assertNotRegex(LOCAL_UNIT.read_text(encoding="utf-8"), r"\S--")


class RenderedFilesTests(unittest.TestCase):
    """The configuration and the environment hold public values and what the service reads."""

    def config(self, **overrides: object) -> dict[str, object]:
        variables: dict[str, object] = {
            "safety_service_arachnid_base_url": "https://hash-source.example",
            "safety_service_hosts": [HOST, {**HOST, "id": "host-two", "kind": "tenant"}],
            **overrides,
        }
        text = render(CONFIG_TEMPLATE.read_text(encoding="utf-8"), variables)
        return cast("dict[str, object]", json.loads(text))

    def test_the_configuration_has_only_the_keys_the_service_reads(self) -> None:
        config = self.config()
        self.assertEqual(set(config), SERVICE_CONFIG_KEYS - {"shutdownGraceMs"})
        for host in cast("list[dict[str, object]]", config["hosts"]):
            self.assertEqual(set(host), SERVICE_HOST_KEYS_WITH_PIN)

    def test_the_gauge_key_is_written_only_when_the_owner_sets_the_variable(self) -> None:
        # The pinned image rejects an unknown key, so the default configuration must not carry it.
        off = self.config()
        self.assertNotIn("hashSourceGauge", off)
        on = self.config(safety_service_hash_source_gauge=True)
        self.assertEqual(
            on["hashSourceGauge"], {"textfile": str(role_vars()["safety_service_gauge_file"])}
        )
        self.assertEqual(set(on) - {"hashSourceGauge"}, set(off))

    def test_every_host_is_judged_by_the_flags_its_own_entry_declares(self) -> None:
        config = self.config(
            safety_service_hosts=[
                HOST,
                {**HOST, "id": "host-two", "safety": {"near": False, "exact": True}},
            ]
        )
        hosts = cast("list[dict[str, object]]", config["hosts"])
        self.assertEqual(hosts[0]["safety"], {"near": True, "exact": True})
        self.assertEqual(hosts[1]["safety"], {"near": False, "exact": True})
        self.assertEqual(
            cast("dict[str, object]", config["arachnid"])["baseUrl"], "https://hash-source.example"
        )

    def test_a_next_pin_is_carried_only_when_the_entry_sets_it(self) -> None:
        without = cast("list[dict[str, object]]", self.config()["hosts"])
        self.assertNotIn("next_pin", without[0])
        with_next = self.config(safety_service_hosts=[{**HOST, "next_pin": "c" * 64}])
        hosts = cast("list[dict[str, object]]", with_next["hosts"])
        self.assertEqual(hosts[0]["next_pin"], "c" * 64)
        self.assertEqual(hosts[0]["pin"], PIN)

    def test_the_configuration_names_the_files_and_holds_no_credential(self) -> None:
        config = self.config()
        arachnid = cast("dict[str, object]", config["arachnid"])
        channel = cast("dict[str, object]", config["channel"])
        self.assertEqual(arachnid["usernameFile"], role_vars()["safety_service_username_file"])
        self.assertEqual(arachnid["passwordFile"], role_vars()["safety_service_password_file"])
        self.assertEqual(channel["signingKeyFile"], role_vars()["safety_service_signing_key_file"])
        self.assertEqual(
            cast("dict[str, object]", config["audit"])["file"],
            role_vars()["safety_service_audit_file"],
        )
        self.assertEqual(set(arachnid), {"baseUrl", "usernameFile", "passwordFile"})
        self.assertNotRegex(
            CONFIG_TEMPLATE.read_text(encoding="utf-8"), r"lookup\(|query\(|slurp|vault"
        )

    def test_the_negative_lifetime_is_inside_the_services_cap(self) -> None:
        ttl = cast("int", role_vars()["safety_service_negative_ttl_ms"])
        self.assertGreater(ttl, 0)
        self.assertLessEqual(ttl, 7 * 24 * 60 * 60 * 1000)

    def test_the_environment_holds_the_image_and_the_account_and_nothing_else(self) -> None:
        text = render(
            ENV_TEMPLATE.read_text(encoding="utf-8"),
            {"safety_service_uid": "921", "safety_service_gid": "922"},
        )
        pairs = [line.split("=", 1) for line in text.splitlines() if line and line[0] != "#"]
        self.assertEqual([name for name, _ in pairs], ENV_NAMES)
        self.assertEqual(
            dict(pairs)["SAFETY_SERVICE_IMAGE"], role_defaults()["safety_service_image"]
        )
        self.assertEqual(dict(pairs)["SAFETY_SERVICE_USER"], "921:922")


class GaugeFileTests(unittest.TestCase):
    """The gauge file is one .prom file in the gauge directory, which is not the state directory."""

    def test_the_gauge_file_ends_in_prom_and_sits_in_the_gauge_directory(self) -> None:
        file = str(role_vars()["safety_service_gauge_file"])
        self.assertTrue(file.endswith(".prom"))
        self.assertEqual(file.rsplit("/", 1)[0], role_vars()["safety_service_gauge_dir"])

    def test_the_gauge_directory_is_outside_the_state_secrets_and_credential_directories(
        self,
    ) -> None:
        gauge = str(role_vars()["safety_service_gauge_dir"])
        for name in (
            "safety_service_state_dir",
            "safety_service_secrets_dir",
            "safety_service_credential_dir",
        ):
            other = str(role_vars()[name])
            self.assertNotEqual(gauge, other, name)
            self.assertFalse(gauge.startswith(other + "/"), name)


class PinsTests(unittest.TestCase):
    """The names the role pins equal the names the roles beside it own."""

    def test_the_secrets_directory_and_key_are_the_key_roles(self) -> None:
        key_vars = cast(
            "dict[str, object]", load(ROLES / "safety_channel_key" / "vars" / "main.yml")
        )
        directory = str(key_vars["safety_channel_key_directory"])
        self.assertEqual(role_vars()["safety_service_secrets_dir"], directory)
        self.assertEqual(
            role_vars()["safety_service_signing_key_file"],
            f"{directory}/{key_vars['safety_channel_key_key_name']}",
        )
        # The credential is never in the key's directory: the key role refuses any other file there
        # (E-DIR-FOREIGN), so an apply would fail on a credential placed beside the key.
        credentials = str(role_vars()["safety_service_credential_dir"])
        self.assertNotEqual(credentials, directory)
        self.assertFalse(credentials.startswith(directory + "/"))
        for name in ("safety_service_username_file", "safety_service_password_file"):
            self.assertEqual(str(role_vars()[name]).rsplit("/", 1)[0], credentials, name)
        self.assertNotEqual(
            role_vars()["safety_service_username_file"], role_vars()["safety_service_password_file"]
        )

    def test_the_role_writes_nothing_in_the_secrets_directory(self) -> None:
        secrets = str(role_vars()["safety_service_secrets_dir"])
        for task in tasks():
            if module_of(task) in WRITING_MODULES:
                dest = str(args_of(task).get("dest", args_of(task).get("path", "")))
                self.assertFalse(render(dest).startswith(secrets), task.get("name"))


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
        self.assertEqual(sorted(spec), sorted(defaults))
        for name, option in spec.items():
            self.assertEqual(option["default"], defaults[name], name)
            self.assertNotIn("no_log", option, name)

    def test_the_default_image_is_a_digest_pin_of_the_services_image(self) -> None:
        self.assertRegex(
            str(role_defaults()["safety_service_image"]),
            str(role_vars()["safety_service_image_pattern"]),
        )

    def test_the_image_must_be_the_services_image_pinned_by_digest(self) -> None:
        pattern = self.pattern("safety_service_image_pattern")
        self.assertTrue(pattern.match(IMAGE))
        for bad in (
            "ghcr.io/branchleft/content-safety:latest",
            "ghcr.io/branchleft/content-safety:" + "a" * 64,
            "ghcr.io/branchleft/content-safety",
            "ghcr.io/branchleft/other@sha256:" + "a" * 64,
            "example.test/branchleft/content-safety@sha256:" + "a" * 64,
            "ghcr.io/branchleft/content-safety@sha256:" + "A" * 64,
            "ghcr.io/branchleft/content-safety@sha256:" + "a" * 63,
            IMAGE + "\n",
            IMAGE + " --privileged",
            "--privileged " + IMAGE,
        ):
            self.assertIsNone(pattern.match(bad), bad)

    def test_an_origin_is_https_with_no_path_credential_query_or_fragment(self) -> None:
        pattern = self.pattern("safety_service_origin_pattern")
        for good in ("https://a.example", "https://a.example:8443", "https://a-b.c.example"):
            self.assertTrue(pattern.match(good), good)
        for bad in (
            "http://a.example",
            "https://a.example/",
            "https://a.example/x",
            "https://u:p@a.example",
            "https://a.example?x=1",
            "https://a.example#f",
            "https://a.example\n",
            "https://a.example y",
            "https://-a.example",
            "file:///x",
        ):
            self.assertIsNone(pattern.match(bad), bad)

    def test_a_host_id_is_one_plain_word_of_at_most_sixty_four(self) -> None:
        pattern = self.pattern("safety_service_host_id_pattern")
        for good in ("a", "host-one", "h.o_s-t9", "x" * 64):
            self.assertTrue(pattern.match(good), good)
        for bad in ("", "x" * 65, "a b", "a/b", "a\n", "a$b", "a'b"):
            self.assertIsNone(pattern.match(bad), bad)

    def test_a_pin_is_64_lower_case_hex_digits_and_nothing_else(self) -> None:
        pattern = self.pattern("safety_service_pin_pattern")
        for good in ("0" * 64, "a" * 64, "0123456789abcdef" * 4):
            self.assertTrue(pattern.match(good), good)
        for bad in (
            "",
            "A" * 64,
            "a" * 63,
            "a" * 65,
            "g" * 64,
            "a" * 64 + "\n",
            "a" * 64 + " ",
            "sha256:" + "a" * 64,
        ):
            self.assertIsNone(pattern.match(bad), bad)

    def test_the_host_kinds_and_keys_are_the_services_plus_the_pin_and_safety(self) -> None:
        self.assertEqual(role_vars()["safety_service_host_kinds"], ["demo", "tenant"])
        self.assertEqual(
            role_vars()["safety_service_host_keys"], sorted(SERVICE_HOST_KEYS_WITH_PIN)
        )
        self.assertEqual(role_vars()["safety_service_host_optional_keys"], ["next_pin"])
        self.assertEqual(role_vars()["safety_service_host_safety_keys"], ["exact", "near"])


def refused_by(entry: object) -> list[str]:
    """Return the name of the first host-entry check that refuses one entry, or nothing.

    The checks run in the order the tasks give, and the first one that refuses ends the play, as a
    failed assert does on a host. Within a check, conditions stop at the first false one, so a
    condition that would error on an entry an earlier one refused is never reached.
    """
    for task in tasks():
        if module_of(task) != "assert" or task.get("loop") != "{{ safety_service_hosts }}":
            continue
        conditions = cast("list[str]", args_of(task)["that"])
        held = all(render("{{ " + c + " }}", {"item": entry}) == "True" for c in conditions)
        if not held:
            return [str(task["name"])]
    return []


class HostEntryTests(unittest.TestCase):
    """A host entry is refused by name before anything is written, for a pin or a flag it lacks."""

    PIN_CHECK = "Refuse a host with no pin"
    NEXT_PIN_CHECK = "Refuse a host whose next pin"
    KEYS_CHECK = "Refuse a host with a key"
    SHAPE_CHECK = "Refuse a host whose id"

    def assert_refused_by(self, entry: object, check: str) -> None:
        refused = refused_by(entry)
        self.assertTrue(any(name.startswith(check) for name in refused), (entry, refused))

    def test_an_entry_with_a_pin_and_both_flags_is_accepted(self) -> None:
        self.assertEqual(refused_by(HOST), [])
        self.assertEqual(refused_by({**HOST, "next_pin": "c" * 64}), [])

    def test_an_entry_without_a_pin_is_refused_by_the_pin_check(self) -> None:
        entry = {key: value for key, value in HOST.items() if key != "pin"}
        self.assert_refused_by(entry, self.PIN_CHECK)

    def test_the_pin_check_names_the_entry_by_its_number_and_never_the_value(self) -> None:
        message = str(args_of(named(self.PIN_CHECK))["fail_msg"])
        self.assertIn("entry {{ ansible_loop.index }}", message)
        self.assertNotIn(PIN, message)

    def test_a_pin_that_is_not_64_lower_case_hex_digits_is_refused(self) -> None:
        for bad in ("A" * 64, "a" * 63, "a" * 65, "g" * 64, "", "a" * 64 + "\n", 1234, None):
            with self.subTest(pin=bad):
                self.assert_refused_by({**HOST, "pin": bad}, self.PIN_CHECK)

    def test_next_pin_is_optional_and_when_set_has_the_pin_shape(self) -> None:
        for bad in ("A" * 64, "a" * 63, "", None, 1234):
            with self.subTest(next_pin=bad):
                self.assert_refused_by({**HOST, "next_pin": bad}, self.NEXT_PIN_CHECK)

    def test_a_key_the_service_does_not_read_is_refused(self) -> None:
        self.assert_refused_by({**HOST, "extra": "x"}, self.KEYS_CHECK)

    def test_a_required_key_missing_is_refused(self) -> None:
        for key in ("endpoint", "id", "kind", "safety"):
            with self.subTest(missing=key):
                entry = {k: v for k, v in HOST.items() if k != key}
                self.assert_refused_by(entry, self.KEYS_CHECK)

    def test_safety_is_exactly_near_and_exact_and_both_booleans(self) -> None:
        for bad in (
            {"near": True},
            {"exact": True},
            {"near": True, "exact": True, "other": True},
            {"near": "yes", "exact": True},
            {"near": 1, "exact": True},
            {"near": True, "exact": None},
            "both",
            None,
        ):
            with self.subTest(safety=bad):
                self.assert_refused_by({**HOST, "safety": bad}, self.SHAPE_CHECK)

    def test_each_combination_of_the_two_flags_is_accepted(self) -> None:
        for near, exact in ((True, True), (False, True), (True, False), (False, False)):
            with self.subTest(near=near, exact=exact):
                entry = {**HOST, "safety": {"near": near, "exact": exact}}
                self.assertEqual(refused_by(entry), [])

    def test_the_entry_checks_run_before_anything_changes(self) -> None:
        first_change = next(i for i, t in enumerate(tasks()) if module_of(t) in CHANGING_MODULES)
        names = [str(t.get("name", "")) for t in tasks()]
        for prefix in (self.PIN_CHECK, self.NEXT_PIN_CHECK, self.KEYS_CHECK, self.SHAPE_CHECK):
            with self.subTest(check=prefix):
                index = next(i for i, name in enumerate(names) if name.startswith(prefix))
                self.assertLess(index, first_change)


class TaskTests(unittest.TestCase):
    """The tasks refuse early, hold the service off without its inputs and touch only its paths."""

    def test_no_task_runs_a_program_or_reads_a_secret(self) -> None:
        for task in tasks():
            self.assertNotIn(module_of(task), FORBIDDEN_MODULES, task.get("name"))
        text = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertNotRegex(text, r"lookup\(|query\(|\bpipe\b|\bslurp\b")
        self.assertNotRegex(text, r"no_log:\s*(false|no)")

    def test_no_literal_destination_is_outside_the_roles_own_paths(self) -> None:
        seen: list[str] = []
        for task in tasks():
            if module_of(task) not in WRITING_MODULES:
                continue
            args = args_of(task)
            seen.extend(render(str(args[key])) for key in ("dest", "path") if key in args)
        self.assertGreaterEqual(len(seen), 6)
        outside = [p for p in seen if not p.startswith(ALLOWED_PREFIXES)]
        self.assertEqual(outside, [])

    def test_the_inputs_are_refused_before_anything_changes(self) -> None:
        first_change = next(i for i, t in enumerate(tasks()) if module_of(t) in CHANGING_MODULES)
        before = tasks()[:first_change]
        self.assertGreaterEqual(len([t for t in before if module_of(t) == "assert"]), 6)
        text = "\n".join(str(t) for t in before)
        for name in role_defaults():
            self.assertIn(name, text)

    def test_the_service_runs_only_when_the_origin_and_a_host_are_both_set(self) -> None:
        fact = args_of(named("Note whether the service is meant to run"))
        run_template = str(fact["safety_service_run"])
        for origin, hosts, expected in (
            ("", [], "False"),
            ("https://a.example", [], "False"),
            ("", [HOST], "False"),
            ("https://a.example", [HOST], "True"),
        ):
            with self.subTest(origin=origin, hosts=len(hosts)):
                variables = {
                    "safety_service_arachnid_base_url": origin,
                    "safety_service_hosts": hosts,
                }
                self.assertEqual(render(run_template, variables), expected)

    def test_the_service_is_held_off_while_either_credential_file_is_absent(self) -> None:
        # The unit's conditions keep it inactive without both files, and a start asked of a unit
        # that stays inactive reports a change on every run, which fails the delivery's second run.
        names = [str(t.get("name")) for t in tasks()]
        look = named("Look for the hash-source credential's two files")
        self.assertEqual(module_of(look), "stat")
        self.assertIs(args_of(look)["get_checksum"], False)
        self.assertEqual(
            [render(str(path)) for path in cast("list[str]", look["loop"])],
            [role_vars()[f"safety_service_{name}_file"] for name in ("username", "password")],
        )
        hold = named("Keep the service off while a hash-source credential file is absent")
        run_template = str(args_of(hold)["safety_service_run"])
        listed = [{"name": "arachnid-username"}, {"name": "arachnid-password"}]
        both = ["arachnid-username", "arachnid-password"]
        for run, there, check, sealed, ok, expected in (
            (True, (True, True), False, [], [], "True"),
            (True, (False, False), False, [], [], "False"),
            (True, (True, False), False, [], [], "False"),
            (True, (False, True), False, [], [], "False"),
            (False, (True, True), False, [], [], "False"),
            # A plan copies nothing, so a listed value the host can open counts as the apply's file.
            (True, (False, False), True, listed, both, "True"),
            (True, (False, False), True, listed, [], "False"),
            (True, (False, False), True, [], both, "False"),
            (True, (False, False), False, listed, both, "False"),
        ):
            with self.subTest(run=run, there=there, check=check, sealed=bool(sealed), ok=bool(ok)):
                variables = {
                    "safety_service_run": run,
                    "safety_service_local_answer_enabled": True,
                    "safety_service_credential_files": {
                        "results": [{"stat": {"exists": exists}} for exists in there]
                    },
                    "ansible_check_mode": check,
                    "host_age_identity_sealed": sealed,
                    "host_age_identity_sealed_ok": ok,
                }
                self.assertEqual(render(run_template, variables), expected)
        # After the copies that can place the files, and before anything reads the answer.
        order = names.index(str(hold["name"]))
        copied = str(named("Copy the listed sealed hash-source password")["name"])
        self.assertGreater(order, names.index(copied))
        marker = "Write the hash-source expected marker"
        for later in (marker, "Write the configuration", "Hold the service to"):
            self.assertLess(order, names.index(str(named(later)["name"])))

    def test_the_service_is_held_off_unless_it_is_meant_to_run(self) -> None:
        hold = args_of(named("Hold the service"))
        for run, enabled, state in (("False", "False", "stopped"), ("True", "True", "started")):
            with self.subTest(run=run):
                variables = {"safety_service_run": run == "True"}
                self.assertEqual(render(str(hold["enabled"]), variables), enabled)
                self.assertEqual(render(str(hold["state"]), variables), state)
        self.assertEqual(hold["name"], "{{ safety_service_unit }}")

    def test_the_configuration_is_written_only_when_the_service_is_meant_to_run(self) -> None:
        write = named("Write the configuration")
        self.assertEqual(module_of(write), "template")
        # Written when the service is meant to run, and under the local answer only once the group's
        # number is known, so a configuration never names a group number it does not have.
        conditions = cast("list[str]", write["when"])
        self.assertEqual(conditions[0], "safety_service_run | bool")
        self.assertIn("safety_service_answer_gid", conditions[1])
        remove = named("Remove the configuration")
        self.assertEqual(args_of(remove)["state"], "absent")
        self.assertEqual(remove["when"], "not safety_service_run | bool")

    def test_the_restart_handler_runs_only_for_a_service_that_is_meant_to_run(self) -> None:
        handlers = cast("list[dict[str, object]]", load(ROLE / "handlers" / "main.yml"))
        restart = next(h for h in handlers if str(h["name"]).startswith("Restart"))
        for run, check, restarts in (
            (False, False, False),
            (False, True, False),
            (True, False, True),
            (True, True, False),
        ):
            with self.subTest(run=run, check=check):
                variables = {"safety_service_run": run, "ansible_check_mode": check}
                expression = "{{ " + str(restart["when"]) + " }}"
                self.assertEqual(render(expression, variables), str(restarts))

    def test_the_account_is_a_system_account_that_cannot_log_in(self) -> None:
        user = args_of(named("Create the service account"))
        self.assertIs(user["system"], True)
        self.assertIs(user["create_home"], False)
        self.assertEqual(user["shell"], "/usr/sbin/nologin")

    def test_the_state_directory_is_the_accounts_and_closed_to_everyone_else(self) -> None:
        state = args_of(named("Make the state directory"))
        self.assertEqual(state["mode"], "0700")
        self.assertEqual(state["owner"], "{{ safety_service_account }}")

    def test_the_parents_are_asserted_and_never_changed(self) -> None:
        parents = cast("list[str]", role_vars()["safety_service_parents"])
        self.assertEqual(parents, ["/etc/branchleft", "/var/lib/branchleft"])
        for task in tasks():
            if module_of(task) in WRITING_MODULES:
                self.assertNotIn("safety_service_parents", str(task))

    def test_a_first_plan_skips_only_the_docker_and_parent_asserts_it_cannot_meet(self) -> None:
        # The playbook is held to the R2 shape, so this role must cope with a fresh host itself, as
        # storage_gateway does. A check-mode plan on a host the role was never applied to finds the
        # docker client or a parent directory missing, because the roles before this one make nothing
        # in check mode. Only that plan skips the assert on what is missing; every other run asserts.
        fact = args_of(
            named("Note whether this is the plan of a host the role was never applied to")
        )
        unit_before = {"stat": {"exists": False}}
        self.assertEqual(
            render(
                str(fact["safety_service_first_plan"]),
                {"ansible_check_mode": True, "safety_service_unit_before": unit_before},
            ),
            "True",
        )
        docker = str(named("Require docker to be")["when"])
        parent = str(named("Require each parent")["when"])
        for plan, present, runs in ((False, False, "True"), (True, False, "False"), (True, True, "True")):
            with self.subTest(first_plan=plan, present=present):
                stats = {"results": [{"stat": {"exists": present}}]}
                docker_vars = {"safety_service_first_plan": plan, "safety_service_stats": stats}
                self.assertEqual(render("{{ " + docker + " }}", docker_vars), runs)
                parent_vars = {"safety_service_first_plan": plan, "item": {"stat": {"exists": present}}}
                self.assertEqual(render("{{ " + parent + " }}", parent_vars), runs)

    def test_the_unit_is_installed_as_a_static_file(self) -> None:
        install = named("Install the service unit")
        self.assertEqual(module_of(install), "copy")
        self.assertNotIn("content", args_of(install))

    def test_the_expected_marker_is_a_file_beside_the_gauge_with_the_gauges_owner(self) -> None:
        expected = str(role_vars()["safety_service_expected_file"])
        self.assertEqual(
            expected,
            str(role_vars()["safety_service_gauge_dir"]) + "/safety_hash_source_expected.prom",
        )
        write = named("Write the hash-source expected marker")
        self.assertEqual(module_of(write), "copy")
        args = args_of(write)
        self.assertEqual(args["dest"], "{{ safety_service_expected_file }}")
        self.assertEqual(args["content"], "safety_hash_source_expected 1\n")
        self.assertEqual(args["owner"], "{{ safety_service_account }}")
        self.assertEqual(args["group"], "{{ safety_service_account }}")
        self.assertEqual(args["mode"], "0644")
        self.assertIs(args["follow"], False)

    def test_the_marker_is_written_only_while_the_switch_and_the_service_are_on(self) -> None:
        write = named("Write the hash-source expected marker")
        expression = "{{ " + str(write["when"]) + " }}"
        for switch, run, written in (
            (False, False, "False"),
            (False, True, "False"),
            (True, False, "False"),
            (True, True, "True"),
        ):
            with self.subTest(switch=switch, run=run):
                variables = {
                    "safety_service_hash_source_gauge": switch,
                    "safety_service_run": run,
                    "safety_service_account_present": True,
                }
                self.assertEqual(render(expression, variables), written)

    def test_both_files_are_removed_whenever_the_switch_or_the_service_is_off(self) -> None:
        gauge = named("Remove the hash-source gauge when")
        marker = named("Remove the hash-source expected marker")
        self.assertEqual(module_of(gauge), "file")
        self.assertEqual(args_of(gauge)["path"], "{{ safety_service_gauge_file }}")
        self.assertEqual(args_of(gauge)["state"], "absent")
        self.assertEqual(module_of(marker), "file")
        self.assertEqual(args_of(marker)["path"], "{{ safety_service_expected_file }}")
        self.assertEqual(args_of(marker)["state"], "absent")
        self.assertEqual(gauge["when"], marker["when"])
        remove = gauge
        expression = "{{ " + str(remove["when"]) + " }}"
        for switch, run, removed in (
            (False, False, "True"),
            (False, True, "True"),
            (True, False, "True"),
            (True, True, "False"),
        ):
            with self.subTest(switch=switch, run=run):
                variables = {"safety_service_hash_source_gauge": switch, "safety_service_run": run}
                self.assertEqual(render(expression, variables), removed)


LOCAL_IMAGE = (
    "ghcr.io/branchleft/content-safety@sha256:"
    "c7a0ec293f67a0bf1cc13a886c9b5720db6f27e431184305afa317fa3dcd0066"
)
LOCAL_UNIT = ROLE / "files" / "content-safety-local.service"
MOUNT_TEMPLATE = ROLE / "templates" / "safety-answer.mount.j2"
ORIGIN = "https://hash-source.example"
ROOT_REPO = ROLE.parents[2]
ANSWER_GID = "61234"


def render_as_ansible(text: str, variables: Mapping[str, object]) -> str:
    """Render a template as Ansible does: trim_blocks on, so a block tag leaves no blank line."""
    merged: dict[str, object] = {**role_defaults(), **role_vars(), **variables}
    environment = jinja2.Environment(  # noqa: S701
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True, trim_blocks=True
    )
    environment.filters.update(FilterModule().filters())
    environment.filters.update(MathFilterModule().filters())
    environment.tests.update(TestModule().tests())
    for _ in range(5):
        merged = {key: _render_value(environment, value, merged) for key, value in merged.items()}
    return environment.from_string(text).render(**merged)


def base_text(path: str) -> str:
    """A file of the role as it stood before the switch was added, from a snapshot in tests/unit.

    A snapshot, not a git object: the base commit is not reachable from the branch in CI.
    """
    return (ROLE / "tests" / "unit" / "base_at_switch_off" / path).read_text(encoding="utf-8")


def local_vars(**extra: object) -> dict[str, object]:
    """The variables of a host with the local answer on and the answer group's number read."""
    return {
        "safety_service_arachnid_base_url": ORIGIN,
        "safety_service_hosts": [],
        "safety_service_local_answer_enabled": True,
        "safety_service_answer_gid": ANSWER_GID,
        "safety_service_uid": "990",
        "safety_service_gid": "990",
        **extra,
    }


class LocalAnswerOffTests(unittest.TestCase):
    """With the switch off, the rendered files are those the service had before the local answer."""

    def off(self) -> dict[str, object]:
        return {
            "safety_service_uid": "990",
            "safety_service_gid": "990",
            "safety_service_arachnid_base_url": ORIGIN,
            "safety_service_hosts": [HOST],
        }

    def test_the_environment_file_is_byte_identical_with_the_switch_off(self) -> None:
        now = render_as_ansible(ENV_TEMPLATE.read_text(encoding="utf-8"), self.off())
        before = render_as_ansible(base_text("templates/service.env.j2"), self.off())
        self.assertEqual(now, before)

    def test_the_configuration_is_byte_identical_with_the_switch_off(self) -> None:
        now = render_as_ansible(CONFIG_TEMPLATE.read_text(encoding="utf-8"), self.off())
        before = render_as_ansible(base_text("templates/config.json.j2"), self.off())
        self.assertEqual(now, before)

    def test_the_unit_with_the_switch_off_is_the_unit_as_it_was(self) -> None:
        self.assertEqual(
            UNIT.read_text(encoding="utf-8"), base_text("files/content-safety.service")
        )

    def test_the_default_image_is_the_one_ops1_runs_and_the_switch_is_off(self) -> None:
        self.assertEqual(
            role_defaults()["safety_service_image"],
            "ghcr.io/branchleft/content-safety@sha256:"
            "306cb9b35751a65de78d14ac2fd6076431270a5371d6c544e94549e4991f4b98",
        )
        self.assertIs(role_defaults()["safety_service_local_answer_enabled"], False)

    def test_micros1_sets_no_image_in_its_playbook_and_ops1_keeps_the_default(self) -> None:
        # R2: per-host image pins belong to the owner's owner_vars file, not the playbook.
        playbooks = ROLES.parent / "playbooks"
        micros1 = cast(list[dict[str, object]], load(playbooks / "micros1.yml"))[0]
        ops1 = cast(list[dict[str, object]], load(playbooks / "ops1.yml"))[0]
        self.assertNotIn("safety_service_image", cast(dict[str, object], micros1.get("vars", {})))
        self.assertNotIn("safety_service_image", cast(dict[str, object], ops1.get("vars", {})))

    def test_micros1_takes_the_local_answer_image_from_the_role_default(self) -> None:
        # R2: the playbook sets no local-answer image; the role default is the accepting build.
        micros1 = cast(list[dict[str, object]], load(ROLES.parent / "playbooks" / "micros1.yml"))[0]
        self.assertNotIn(
            "safety_service_local_answer_image", cast(dict[str, object], micros1.get("vars", {}))
        )

    def test_the_local_image_is_the_signed_build_with_the_local_answer(self) -> None:
        self.assertEqual(role_defaults()["safety_service_local_answer_image"], LOCAL_IMAGE)


class LocalAnswerOnTests(unittest.TestCase):
    """With the switch on: one socket, the origin only as its dial, and bounded resources."""

    def config(self, **extra: object) -> dict[str, object]:
        rendered = render_as_ansible(
            CONFIG_TEMPLATE.read_text(encoding="utf-8"), local_vars(**extra)
        )
        return cast("dict[str, object]", json.loads(rendered))

    def test_the_configuration_holds_the_socket_and_no_host(self) -> None:
        config = self.config()
        self.assertEqual(config["hosts"], [])
        # A host listed while the answer is on is not dialled: the rendered list is still empty.
        self.assertEqual(self.config(safety_service_hosts=[HOST])["hosts"], [])
        self.assertEqual(
            config["localAnswer"],
            {
                "socketPath": "/run/safety-answer/answer.sock",
                "socketGroupId": int(ANSWER_GID),
                "kind": "tenant",
                "safety": {"near": True, "exact": True},
                "deadlineMs": 1500,
                "maxConcurrent": 8,
                "maxQuestionBytes": 16384,
            },
        )

    def test_the_configuration_holds_the_gauge_and_the_cache_bound(self) -> None:
        config = self.config()
        self.assertEqual(
            config["hashSourceGauge"],
            {
                "textfile": "/var/lib/branchleft/safety-exporter/safety_hash_source.prom",
                "failuresBeforeDown": 3,
            },
        )
        self.assertEqual(config["cache"], {"negativeTtlMs": 86400000, "maxEntries": 100000})

    def test_the_configuration_has_only_keys_the_service_reads_in_local_mode(self) -> None:
        self.assertEqual(
            set(self.config()),
            {"arachnid", "audit", "cache", "channel", "hashSourceGauge", "hosts", "localAnswer"},
        )

    def test_the_environment_names_the_local_image_and_the_answer_group(self) -> None:
        text = render_as_ansible(ENV_TEMPLATE.read_text(encoding="utf-8"), local_vars())
        self.assertIn(f"SAFETY_SERVICE_IMAGE={LOCAL_IMAGE}\n", text)
        self.assertIn(f"SAFETY_SERVICE_ANSWER_GROUP={ANSWER_GID}\n", text)

    def test_the_local_unit_bounds_memory_processes_and_log(self) -> None:
        text = LOCAL_UNIT.read_text(encoding="utf-8")
        for flag in (
            "--memory 256m",
            "--memory-swap 256m",
            "--pids-limit 64",
            "--cpus 0.5",
            "--log-opt max-size=10m",
            "--log-opt max-file=3",
            "--read-only",
            "--cap-drop ALL",
            "--no-new-privileges",
        ):
            if flag == "--no-new-privileges":
                self.assertIn("no-new-privileges", text)
            else:
                self.assertIn(flag, text)

    def test_the_local_unit_mounts_the_answer_and_gauge_folders_and_joins_the_group(self) -> None:
        text = LOCAL_UNIT.read_text(encoding="utf-8")
        self.assertIn("--volume /run/safety-answer:/run/safety-answer:rw", text)
        self.assertIn(
            "--volume /var/lib/branchleft/safety-exporter:/var/lib/branchleft/safety-exporter:rw",
            text,
        )
        self.assertIn("--group-add ${SAFETY_SERVICE_ANSWER_GROUP}", text)
        self.assertIn(
            "RequiresMountsFor=/run/safety-answer /var/lib/branchleft/safety-exporter", text
        )

    def test_the_local_unit_publishes_no_port(self) -> None:
        self.assertNotIn("--publish", LOCAL_UNIT.read_text(encoding="utf-8"))
        self.assertNotIn(" -p ", LOCAL_UNIT.read_text(encoding="utf-8"))

    def test_the_local_unit_still_waits_for_its_key_and_both_credential_files(self) -> None:
        text = LOCAL_UNIT.read_text(encoding="utf-8")
        for path in (
            "/etc/branchleft/safety-service/config.json",
            "/etc/branchleft/content-safety/channel-signing.key",
            "/etc/branchleft/arachnid/username",
            "/etc/branchleft/arachnid/password",
        ):
            self.assertIn(f"ConditionPathExists={path}", text)

    def test_ordinary_lookups_go_to_a_bounded_file_apart_from_the_matches(self) -> None:
        # The service refuses a clean-lookups file it cannot size: it needs audit.lookups with a
        # size and a count, and that file must not be the matches file, which keeps for ever.
        audit = cast("dict[str, object]", self.config()["audit"])
        lookups = cast("dict[str, object]", audit["lookups"])
        self.assertEqual(set(lookups), {"file", "maxBytes", "maxFiles"})
        self.assertNotEqual(lookups["file"], audit["file"])
        self.assertEqual(lookups["maxBytes"], 10 * 1024 * 1024)
        self.assertEqual(lookups["maxFiles"], 3)

    def test_the_service_reads_the_hash_source_values_from_the_credential_directory(self) -> None:
        # host_age_identity writes a listed value only at /etc/branchleft/sealed/<name>, which the
        # service cannot read (root-only, and it refuses group-readable files). The role copies each
        # listed value into the credential directory, as the service's own account, and the
        # configuration and the unit name those copies.
        arachnid = cast("dict[str, object]", self.config()["arachnid"])
        self.assertEqual(arachnid["usernameFile"], "/etc/branchleft/arachnid/username")
        self.assertEqual(arachnid["passwordFile"], "/etc/branchleft/arachnid/password")
        text = LOCAL_UNIT.read_text(encoding="utf-8")
        for dest in ("/etc/branchleft/arachnid/username", "/etc/branchleft/arachnid/password"):
            self.assertIn(f"ConditionPathExists={dest}", text)
        self.assertIn("--volume /etc/branchleft/arachnid:/etc/branchleft/arachnid:ro", text)
        self.assertNotIn("/etc/branchleft/sealed", text)

    def test_the_role_copies_each_listed_sealed_value_for_the_service_account_only(self) -> None:
        sealed = "/etc/branchleft/sealed/arachnid-"
        creds = "/etc/branchleft/arachnid/"
        for name_start, src, dest in (
            (
                "Copy the listed sealed hash-source username",
                sealed + "username",
                creds + "username",
            ),
            (
                "Copy the listed sealed hash-source password",
                sealed + "password",
                creds + "password",
            ),
        ):
            copy = named(name_start)
            self.assertEqual(copy["no_log"], True)
            args = args_of(copy)
            self.assertEqual(args["src"], src)
            self.assertEqual(args["dest"], dest)
            self.assertEqual(args["remote_src"], True)
            self.assertEqual(args["owner"], "{{ safety_service_account }}")
            self.assertEqual(args["group"], "{{ safety_service_account }}")
            self.assertEqual(args["mode"], "0400")
            self.assertIn("safety_service_account_present", str(copy["when"]))
            self.assertIn("safety_service_local_answer_enabled", str(copy["when"]))
            self.assertIn("host_age_identity_sealed_ok", str(copy["when"]))

    def test_the_channel_key_role_runs_on_micros1_after_the_service_for_its_account(self) -> None:
        # The unit requires the signing key; micros1's playbook must make it, owned by the account.
        playbook = YAML(typ="safe").load(
            (ROLES.parent / "playbooks" / "micros1.yml").read_text(encoding="utf-8")
        )
        roles = [
            entry
            for play in playbook
            for entry in play.get("roles", [])
            if "safety_" in str(entry.get("role", ""))
        ]
        names = [str(entry["role"]) for entry in roles]
        self.assertEqual(names, ["../roles/safety_service", "../roles/safety_channel_key"])
        # R2: the play sets neither the key owner nor its group.
        key_entry = roles[1]
        self.assertNotIn("safety_channel_key_owner", key_entry.get("vars", {}))
        self.assertNotIn("safety_channel_key_group", key_entry.get("vars", {}))

    def test_the_answer_folder_is_a_small_tmpfs_the_group_enters_and_nothing_else_can(self) -> None:
        text = render_as_ansible(MOUNT_TEMPLATE.read_text(encoding="utf-8"), local_vars())
        self.assertIn("What=tmpfs", text)
        self.assertIn("Where=/run/safety-answer", text)
        self.assertIn(
            f"Options=size=1m,nr_inodes=16,noexec,nosuid,nodev,mode=0750,uid=990,gid={ANSWER_GID}",
            text,
        )

    def test_the_role_refuses_the_local_answer_with_a_host_listed_or_no_origin(self) -> None:
        refusal = named(
            "Refuse the local answer without the hash source's origin, or with a host listed"
        )
        self.assertIn(
            "safety_service_hosts | length == 0",
            str(cast("dict[str, object]", refusal["ansible.builtin.assert"])["that"]),
        )
        self.assertIn(
            "safety_service_arachnid_base_url | length > 0",
            str(cast("dict[str, object]", refusal["ansible.builtin.assert"])["that"]),
        )

    def test_the_login_copies_restart_the_service_when_they_change(self) -> None:
        for name in (
            "Copy the listed sealed hash-source username into the credential directory",
            "Copy the listed sealed hash-source password into the credential directory",
        ):
            self.assertIn("Restart the content-safety service", str(named(name)["notify"]))

    def test_the_login_copies_wait_out_check_mode_because_their_sources_do_not_exist_yet(
        self,
    ) -> None:
        for name in (
            "Copy the listed sealed hash-source username into the credential directory",
            "Copy the listed sealed hash-source password into the credential directory",
        ):
            self.assertIn("not ansible_check_mode", str(named(name)["when"]))

    def test_the_unit_installed_is_the_local_one_only_while_the_switch_is_on(self) -> None:
        plain = named("Install the service unit")
        local = named("Install the local answer's service unit")
        self.assertEqual(args_of(plain)["src"], "{{ safety_service_unit }}")
        self.assertEqual(args_of(local)["src"], "content-safety-local.service")
        self.assertEqual(plain["when"], "not (safety_service_local_answer_enabled | bool or safety_service_hash_source_gauge | bool)")
        self.assertEqual(local["when"], "safety_service_local_answer_enabled | bool")

    def test_the_answer_group_is_made_only_while_the_switch_is_on(self) -> None:
        self.assertEqual(
            named("Make the local answer's group")["when"],
            "safety_service_local_answer_enabled | bool",
        )

    def test_the_key_owner_is_the_service_account_only_while_the_switch_is_on(self) -> None:
        task = named(
            "Name the service account as the signing key's owner while the local answer is on"
        )
        facts = task["ansible.builtin.set_fact"]
        account = "{{ safety_service_account }}"
        self.assertEqual(facts, {"safety_service_key_account": account})
        self.assertEqual(task["when"], "safety_service_local_answer_enabled | bool")

    def test_the_key_role_takes_the_published_account_and_root_without_it(self) -> None:
        defaults = YAML(typ="safe").load(
            (ROLES / "safety_channel_key" / "defaults" / "main.yml").read_text(encoding="utf-8")
        )
        # Plain Jinja: Ansible's own `default` filter does not read Jinja's undefined value.
        environment = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701
        for name in ("safety_channel_key_owner", "safety_channel_key_group"):
            template = environment.from_string(str(defaults[name]))
            self.assertEqual(template.render(), "root")
            self.assertEqual(
                template.render(safety_service_key_account="content-safety"), "content-safety"
            )

    def test_the_mount_is_installed_and_removed_by_the_switch(self) -> None:
        install = named("Install the local answer's folder mount while its switch is on")
        self.assertIn("safety_service_local_answer_enabled | bool", str(install["when"]))
        removal = named("Remove the local answer's folder mount when its switch is off")
        self.assertEqual(removal["when"][0], "not (safety_service_local_answer_enabled | bool)")  # type: ignore[index]


if __name__ == "__main__":
    unittest.main()
