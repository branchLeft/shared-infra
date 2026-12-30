"""Unit tests that hold the role's files, tasks and probe to what the gateway's host must be.

The tests read the real files, never a copy. Each control a test names was run red on a
sabotaged copy and green on the file as shipped (the pull request records both). The checks that
look for a forbidden thing are first shown able to find it, on text made to hold it.

The gateway holds three secrets (the master secret, the real upstream key and the TLS key), and
none is a value here: each is a file the owner places and the unit waits for. The one promise
these tests guard above all is that the tenant port is reachable from one private address and
nowhere else, and that the probe reports it when that stops being true.
"""

import ast
import base64
import contextlib
import hashlib
import io
import json
import re
import unittest
from collections.abc import Mapping
from pathlib import Path
from typing import cast

import jinja2
import storage_gateway_probe as probe
from ansible.plugins.filter.core import FilterModule
from ansible.plugins.test.core import TestModule
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
REPO = ROLE.parents[2]
UNIT = ROLE / "templates" / "storage-gateway.service.j2"
PROBE_UNIT = ROLE / "files" / "storage-gateway-probe.service"
PROBE_TIMER = ROLE / "files" / "storage-gateway-probe.timer"
UNIT_ENV_TEMPLATE = ROLE / "templates" / "service.env.j2"
CONTAINER_ENV_TEMPLATE = ROLE / "templates" / "gateway.env.j2"
RULE_UNIT_TEMPLATE = ROLE / "templates" / "branchleft-sgw-listener-rule.service.j2"
RENDER_TS = REPO / "hetzner" / "monitoring" / "render.ts"
MEDIA_BUCKETS_TS = REPO / "hetzner" / "mediaBuckets.ts"
ADDRESS_PLAN_TS = REPO / "hetzner-host" / "addressPlan.ts"
NODE_EXPORTER_DEFAULTS = REPO / "ansible" / "roles" / "node_exporter" / "defaults" / "main.yml"

# Every setting the gateway's own reader accepts, from its src/config.ts and the master secret
# module. A rendered name outside this set would be ignored by the gateway, and an input the
# gateway needs but the role does not write would keep it from starting.
GATEWAY_ENV_NAMES = {
    "STORAGE_GATEWAY_REGION",
    "STORAGE_GATEWAY_LISTEN_HOST",
    "STORAGE_GATEWAY_LISTEN_PORT",
    "STORAGE_GATEWAY_TLS_CERT_FILE",
    "STORAGE_GATEWAY_TLS_KEY_FILE",
    "STORAGE_GATEWAY_PLAINTEXT_BEHIND_TLS_PROXY",
    "STORAGE_GATEWAY_UPSTREAM_ENDPOINT",
    "STORAGE_GATEWAY_UPSTREAM_REGION",
    "STORAGE_GATEWAY_UPSTREAM_KEY_ID_FILE",
    "STORAGE_GATEWAY_UPSTREAM_SECRET_FILE",
    "STORAGE_GATEWAY_UPSTREAM_DEADLINE_MS",
    "STORAGE_GATEWAY_STORE_PATH",
    "STORAGE_GATEWAY_STORE_ANCHOR_PATH",
    "STORAGE_GATEWAY_SPOOL_DIR",
    "STORAGE_GATEWAY_WRITE_SWITCHES_FILE",
    "STORAGE_GATEWAY_MASTER_SECRET_FILE",
    "STORAGE_GATEWAY_MAX_CONCURRENT_UPLOADS",
    "STORAGE_GATEWAY_ADMIN_KEYS_FILE",
    "STORAGE_GATEWAY_ADMIN_LISTEN_HOST",
    "STORAGE_GATEWAY_ADMIN_LISTEN_PORT",
    "STORAGE_GATEWAY_ADMIN_ALLOW_NON_LOOPBACK",
    "STORAGE_GATEWAY_ADMIN_ERASURE_CALLER_ABSENT",
}
REQUIRED_GATEWAY_ENV_NAMES = {
    "STORAGE_GATEWAY_REGION",
    "STORAGE_GATEWAY_UPSTREAM_ENDPOINT",
    "STORAGE_GATEWAY_UPSTREAM_KEY_ID_FILE",
    "STORAGE_GATEWAY_UPSTREAM_SECRET_FILE",
    "STORAGE_GATEWAY_STORE_PATH",
    "STORAGE_GATEWAY_STORE_ANCHOR_PATH",
    "STORAGE_GATEWAY_SPOOL_DIR",
    "STORAGE_GATEWAY_MASTER_SECRET_FILE",
    "STORAGE_GATEWAY_TLS_CERT_FILE",
    "STORAGE_GATEWAY_TLS_KEY_FILE",
}
# The tasks that may run a command, each a read-only question or the status of a program.
COMMAND_TASKS = {
    "Ask the rule program whether the loaded rule is the wanted one",
    "Report in check mode that the tenant port rule would be installed or reloaded",
    "Read the loaded rule back from the kernel",
}
FORBIDDEN_MODULES = {"shell", "script", "raw", "slurp", "pipe", "fetch", "lineinfile"}
FILE_VARS = (
    "storage_gateway_master_secret_file",
    "storage_gateway_upstream_key_id_file",
    "storage_gateway_upstream_secret_file",
    "storage_gateway_tls_key_file",
    "storage_gateway_tls_cert_file",
)
KEYS_DIR = "/etc/branchleft/storage-gateway-keys"
PRIVATE = "10.20.1.202"
MIB = 1024**2
DEFAULT_UPLOAD_CEILING_MIB = 128
LOCAL_DISK_BYTES = 40 * 10**9


def load(path: Path) -> object:
    """Load a YAML file with the safe loader."""
    return YAML(typ="safe").load(path.read_text(encoding="utf-8"))


def role_vars() -> dict[str, object]:
    """Return the role's vars/main.yml."""
    return cast("dict[str, object]", load(ROLE / "vars" / "main.yml"))


def role_defaults() -> dict[str, object]:
    """Return the role's defaults/main.yml."""
    return cast("dict[str, object]", load(ROLE / "defaults" / "main.yml"))


def tasks(name: str = "main.yml") -> list[dict[str, object]]:
    """Return the tasks of one of the role's task files."""
    return cast("list[dict[str, object]]", load(ROLE / "tasks" / name))


def spec_options() -> dict[str, dict[str, object]]:
    """Return the options of the role's main argument spec."""
    spec = cast("dict[str, object]", load(ROLE / "meta" / "argument_specs.yml"))
    main = cast("dict[str, object]", cast("dict[str, object]", spec["argument_specs"])["main"])
    return cast("dict[str, dict[str, dict[str, object]]]", main)["options"]


def render(text: str, variables: Mapping[str, object] | None = None) -> str:
    """Render a Jinja string with the role's vars, defaults and any extra values."""
    merged: dict[str, object] = {**role_defaults(), **role_vars(), **(variables or {})}
    # Ansible text, unit files and environment files, never HTML, so there is nothing to escape.
    environment = expression_environment()
    for _ in range(5):
        merged = {key: _render_value(environment, value, merged) for key, value in merged.items()}
    return environment.from_string(text).render(**merged)


def expression_environment() -> jinja2.Environment:
    """A Jinja environment with Ansible's filters and tests, as a play renders templates.

    Ansible renders with trim_blocks on, so a block tag on its own line leaves no blank line.
    """
    environment = jinja2.Environment(  # noqa: S701
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True, trim_blocks=True
    )
    environment.filters.update(FilterModule().filters())
    environment.tests.update(TestModule().tests())
    return environment


def evaluate(text: str, overrides: Mapping[str, object] | None = None) -> str:
    """Render one Jinja expression or `{{ }}` string against the role's values, unstripped."""
    scope: dict[str, object] = {**role_defaults(), **role_vars(), **inputs(), **(overrides or {})}
    return expression_environment().from_string(text).render(**scope)


def task_named(name: str) -> dict[str, object]:
    """Return the one task of the role's main task file with this name."""
    found = [task for task in tasks() if task["name"] == name]
    assert len(found) == 1, name  # noqa: S101 - a test helper
    return found[0]


def _render_value(
    environment: jinja2.Environment, value: object, scope: dict[str, object]
) -> object:
    """Render a string, or each string of a list, against the scope."""
    if isinstance(value, str) and "{{" in value:
        return environment.from_string(value).render(**scope)
    if isinstance(value, list):
        return [_render_value(environment, item, scope) for item in value]
    return value


def inputs() -> dict[str, object]:
    """Return the facts the role derives on a host: the private address and the account's ids."""
    return {
        "storage_gateway_private_address": PRIVATE,
        "storage_gateway_uid": "997",
        "storage_gateway_gid": "996",
        # vars/main.yml works it out from the admin inputs; off here, as a host with none given.
        "storage_gateway_admin_on": False,
    }


def gateway_unit(picture: bool = False) -> str:
    """Return the gateway unit as the role renders it, with the picture check off or on."""
    return render(
        UNIT.read_text(encoding="utf-8"),
        {
            "storage_gateway_picture_check": picture,
            "storage_gateway_reader_gid": "995",
            "storage_gateway_safety_gid": "994",
        },
    )


def env_names(text: str) -> list[str]:
    """Return the names an environment file sets, in order."""
    return [
        line.split("=", 1)[0]
        for line in text.splitlines()
        if line.strip() and not line.startswith("#")
    ]


def exec_start(text: str) -> str:
    """Return the unit's ExecStart line.

    Raises:
        AssertionError: when the unit has no ExecStart line, or more than one.
    """
    lines = [line for line in text.splitlines() if line.startswith("ExecStart=")]
    if len(lines) != 1:
        message = f"{len(lines)} ExecStart lines"
        raise AssertionError(message)
    return lines[0].removeprefix("ExecStart=")


def unit_findings(text: str) -> list[str]:
    """Return what is wrong with a gateway unit's text, one finding each; empty when sound."""
    found: list[str] = []
    command = exec_start(text)
    words = command.split()
    networks = [words[i + 1] for i, w in enumerate(words[:-1]) if w == "--network"]
    if networks != ["host"]:
        found.append("the container is not run on exactly the host network")
    for flag in (
        "--publish", "-p", "--publish-all", "-P", "--privileged", "--net", "--pid",
        "--ipc", "--cap-add", "--device",
    ):  # fmt: skip
        if flag in words or any(w.startswith(f"{flag}=") for w in words):
            found.append(f"the container is run with {flag}")
    for flag in ("--read-only", "--cap-drop", "--security-opt"):
        if flag not in words:
            found.append(f"the container is run without {flag}")
    if "docker.sock" in text:
        found.append("the Docker socket is named")
    if re.search(r"\b0\.0\.0\.0\b|\[::\]", command):
        found.append("a wildcard address is named in the command")
    requires = " ".join(line for line in text.splitlines() if line.startswith("Requires="))
    if "branchleft-sgw-listener-rule.service" not in requires:
        found.append("the unit does not require the tenant port rule")
    after = " ".join(line for line in text.splitlines() if line.startswith("After="))
    if "branchleft-sgw-listener-rule.service" not in after:
        found.append("the unit does not follow the tenant port rule")
    return found


class UnitTest(unittest.TestCase):
    """The gateway unit runs on the host network behind the rule, and mounts two directories."""

    def test_the_shipped_unit_has_no_finding(self) -> None:
        self.assertEqual(unit_findings(gateway_unit()), [])

    def test_the_check_finds_each_way_the_port_could_be_opened(self) -> None:
        text = gateway_unit()
        sabotage = {
            "a published port": text.replace("--network host", "--publish 8443:8443/tcp", 1),
            "a bridge network": text.replace("--network host", "--network bridge", 1),
            "no network option": text.replace("--network host ", "", 1),
            "a second publish": text.replace("--read-only", "-p 8444:8444 --read-only", 1),
            "privilege": text.replace("--read-only", "--privileged --read-only", 1),
            "an added capability": text.replace("--cap-drop ALL", "--cap-add NET_ADMIN", 1),
            "a writable root": text.replace("--read-only ", ""),
            "a wildcard address": text.replace("--read-only", "--env X=0.0.0.0 --read-only", 1),
            "no requirement of the rule": text.replace(
                "Requires=docker.service branchleft-sgw-listener-rule.service",
                "Requires=docker.service",
            ),
            "no ordering after the rule": text.replace(
                "After=docker.service branchleft-sgw-listener-rule.service",
                "After=docker.service",
            ),
        }
        sabotage["the Docker socket"] = text + "# /var/run/docker.sock\n"
        for name, changed in sabotage.items():
            with self.subTest(name):
                self.assertNotEqual(changed, text)
                self.assertTrue(unit_findings(changed), f"{name} was not found")

    def test_the_container_log_is_capped_at_thirty_megabytes(self) -> None:
        """The gateway's json-file log is bounded at 10 MB x 3 files, so it cannot fill the disk."""
        text = gateway_unit()
        words = exec_start(text).split()
        options = [words[i + 1] for i, w in enumerate(words[:-1]) if w == "--log-opt"]
        self.assertEqual(sorted(options), ["max-file=3", "max-size=10m"])
        sabotage = {
            "no log cap": text.replace(" --log-opt max-size=10m --log-opt max-file=3", "", 1),
            "a larger file": text.replace("max-size=10m", "max-size=100m", 1),
        }
        for name, changed in sabotage.items():
            with self.subTest(name):
                self.assertNotEqual(changed, text)
                words_changed = exec_start(changed).split()
                changed_options = [
                    words_changed[i + 1]
                    for i, w in enumerate(words_changed[:-1])
                    if w == "--log-opt"
                ]
                self.assertNotEqual(sorted(changed_options), ["max-file=3", "max-size=10m"])

    def test_the_mounts_are_the_two_directories_and_the_keys_are_read_only(self) -> None:
        vars_ = role_vars()
        text = gateway_unit()
        words = exec_start(text).split()
        mounts = [words[i + 1] for i, w in enumerate(words[:-1]) if w == "--volume"]
        want = {
            f"{vars_['storage_gateway_keys_dir']}:{vars_['storage_gateway_keys_dir']}:ro",
            f"{vars_['storage_gateway_state_dir']}:{vars_['storage_gateway_state_dir']}:rw",
        }
        self.assertEqual(set(mounts), want)
        self.assertEqual(len(mounts), 2)
        self.assertNotIn("ConditionPathIsMountPoint", text)

    def test_the_spool_and_the_anchor_are_inside_the_mounted_state_directory(self) -> None:
        vars_ = role_vars()
        state = str(vars_["storage_gateway_state_dir"])
        for name in (
            "storage_gateway_spool_dir",
            "storage_gateway_anchor_dir",
            "storage_gateway_anchor_file",
            "storage_gateway_store_file",
        ):
            with self.subTest(name):
                self.assertTrue(str(vars_[name]).startswith(state + "/"))
        self.assertNotEqual(vars_["storage_gateway_spool_dir"], vars_["storage_gateway_anchor_dir"])

    def test_the_unit_uses_only_the_two_variables_the_environment_file_sets(self) -> None:
        used = set(re.findall(r"\$\{(\w+)\}", exec_start(gateway_unit())))
        rendered = render(UNIT_ENV_TEMPLATE.read_text(encoding="utf-8"), inputs())
        self.assertEqual(used, {"STORAGE_GATEWAY_IMAGE", "STORAGE_GATEWAY_USER"})
        self.assertTrue(used <= set(env_names(rendered)))

    def test_the_unit_names_the_registry_key_directory_the_pulls_use(self) -> None:
        self.assertIn(
            "Environment=DOCKER_CONFIG=/etc/branchleft/registry/docker",
            gateway_unit(),
        )

    def test_the_probe_unit_runs_the_installed_program_with_the_same_port(self) -> None:
        text = PROBE_UNIT.read_text(encoding="utf-8")
        vars_ = role_vars()
        command = exec_start(text)
        self.assertIn(str(vars_["storage_gateway_probe_file"]), command)
        self.assertIn(f"--port {vars_['storage_gateway_port']}", command)
        self.assertIn(f"--output {vars_['storage_gateway_metrics_file']}", command)
        self.assertNotIn("--spool-dir", command)

    def test_the_probe_timer_runs_every_minute(self) -> None:
        text = PROBE_TIMER.read_text(encoding="utf-8")
        self.assertIn("OnUnitActiveSec=1min", text)
        self.assertNotIn("Persistent=true", text)


class RuleTest(unittest.TestCase):
    """The tenant port's input rule admits one source, the app host, and names its own files."""

    def test_the_rule_unit_runs_the_installed_program_for_the_client_and_the_port(self) -> None:
        text = render(RULE_UNIT_TEMPLATE.read_text(encoding="utf-8"), inputs())
        vars_ = role_vars()
        want = (
            f"{vars_['storage_gateway_rule_program_dest']} --allow-source "
            f"{vars_['storage_gateway_client_address']} --self-address {PRIVATE} "
            f"--port {vars_['storage_gateway_port']}"
        )
        lines = [
            line for line in text.splitlines() if line.startswith(("ExecStart=", "ExecReload="))
        ]
        self.assertEqual(lines, [f"ExecStart={want}", f"ExecReload={want}"])
        self.assertIn("Before=storage-gateway.service", text)
        self.assertNotIn("ExecStop=", text)

    def test_every_call_of_the_rule_program_in_the_tasks_uses_the_one_argument_list(
        self,
    ) -> None:
        """A check call without `--self-address` exits 2 and fails the run on a host.

        The two calls take one argument list, built once. The list names all three required
        arguments, and the admin pair only when the admin listener is on.
        """
        calls = []
        for task in tasks("_listener_rule.yml"):
            command = task.get("ansible.builtin.command")
            if isinstance(command, dict) and "--check" in str(command["argv"]):
                calls.append((str(task["name"]), command["argv"]))
        self.assertEqual(len(calls), 2, calls)
        for name, argv in calls:
            with self.subTest(name):
                self.assertEqual(argv, "{{ storage_gateway_rule_args + ['--check'] }}")
        built = next(
            task
            for task in tasks("_listener_rule.yml")
            if task["name"] == "Build the rule program's arguments"
        )
        expression = str(
            cast("dict[str, object]", built["ansible.builtin.set_fact"])[
                "storage_gateway_rule_args"
            ]
        )
        dest = str(role_vars()["storage_gateway_rule_program_dest"])
        off = ast.literal_eval(evaluate(expression, {"storage_gateway_admin_on": False}))
        self.assertEqual(
            off,
            [
                dest,
                "--allow-source",
                "10.20.1.201",
                "--self-address",
                PRIVATE,
                "--port",
                "8443",
            ],
        )
        on = ast.literal_eval(evaluate(expression, {"storage_gateway_admin_on": True}))
        self.assertEqual(on[: len(off)], off)
        self.assertEqual(on[len(off) :], ["--admin-source", "10.20.1.50", "--admin-port", "8444"])

    def test_the_client_is_the_app_host_and_is_not_the_gateway_host(self) -> None:
        plan = ADDRESS_PLAN_TS.read_text(encoding="utf-8")
        client = re.search(r"TENANTS_HOST_IPS = \{[^}]*appT1: '([0-9.]+)'", plan)
        self.assertIsNotNone(client)
        assert client is not None  # noqa: S101 - narrows the type
        self.assertEqual(role_vars()["storage_gateway_client_address"], client.group(1))
        self.assertNotEqual(client.group(1), PRIVATE)

    def test_the_subnet_prefix_is_the_one_node_exporter_binds(self) -> None:
        exporter = cast("dict[str, object]", load(NODE_EXPORTER_DEFAULTS))
        self.assertEqual(
            role_vars()["storage_gateway_subnet_prefix"], exporter["node_exporter_subnet_prefix"]
        )
        self.assertTrue(PRIVATE.startswith(str(role_vars()["storage_gateway_subnet_prefix"])))

    def test_the_rule_program_is_the_one_the_tasks_install(self) -> None:
        vars_ = role_vars()
        source = ROLE / "files" / str(vars_["storage_gateway_rule_program_src"])
        self.assertTrue(source.is_file())
        self.assertIn(
            f'CHAIN = "{vars_["storage_gateway_rule_chain"]}"', source.read_text(encoding="utf-8")
        )
        self.assertTrue(
            str(vars_["storage_gateway_rule_program_dest"]).endswith("sgw-listener-rule")
        )

    def test_the_rule_is_loaded_before_the_gateway_unit_is_installed(self) -> None:
        names = [str(task["name"]) for task in tasks()]
        rule = names.index("Install and load the tenant port's input rule")
        self.assertLess(rule, names.index("Install the gateway unit"))
        self.assertLess(rule, names.index("Hold the gateway to the state its files ask for"))


class EnvironmentTest(unittest.TestCase):
    """The two environment files hold paths and public values, in the gateway's own names."""

    @staticmethod
    def values(text: str) -> dict[str, str]:
        """Return the settings of an environment file."""
        return dict(
            line.split("=", 1) for line in text.splitlines() if "=" in line and line[0] != "#"
        )

    def test_the_container_environment_is_the_gateways_own_names(self) -> None:
        text = render(CONTAINER_ENV_TEMPLATE.read_text(encoding="utf-8"), inputs())
        names = env_names(text)
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue(set(names) <= GATEWAY_ENV_NAMES, set(names) - GATEWAY_ENV_NAMES)
        self.assertTrue(
            REQUIRED_GATEWAY_ENV_NAMES <= set(names), REQUIRED_GATEWAY_ENV_NAMES - set(names)
        )

    def test_the_listener_is_the_private_address_never_a_wildcard_and_has_tls(self) -> None:
        values = self.values(render(CONTAINER_ENV_TEMPLATE.read_text(encoding="utf-8"), inputs()))
        self.assertEqual(values["STORAGE_GATEWAY_LISTEN_HOST"], PRIVATE)
        self.assertEqual(values["STORAGE_GATEWAY_LISTEN_PORT"], "8443")
        self.assertTrue(values["STORAGE_GATEWAY_TLS_CERT_FILE"].startswith(KEYS_DIR))
        self.assertTrue(values["STORAGE_GATEWAY_TLS_KEY_FILE"].startswith(KEYS_DIR))
        self.assertNotIn("STORAGE_GATEWAY_PLAINTEXT_BEHIND_TLS_PROXY", values)
        self.assertNotIn("STORAGE_GATEWAY_ADMIN_KEYS_FILE", values)

    def test_the_concurrent_upload_limit_is_eight_and_the_spool_fits_the_local_disk(self) -> None:
        values = self.values(render(CONTAINER_ENV_TEMPLATE.read_text(encoding="utf-8"), inputs()))
        slots = int(values["STORAGE_GATEWAY_MAX_CONCURRENT_UPLOADS"])
        self.assertEqual(slots, 8)
        # The decided per-tenant upload ceiling is 128 MiB by default (ghost-platform-docs
        # 21-storage-decision.md, Decision 1, "Body size"), and every slot may spool one body.
        # The host is a CX23 with 40 GB of local disk and no volume, so the worst case at the
        # default must be a small part of it: here at most a tenth.
        worst = slots * DEFAULT_UPLOAD_CEILING_MIB * MIB
        self.assertLessEqual(worst * 10, LOCAL_DISK_BYTES)

    def test_the_environment_holds_no_secret_value(self) -> None:
        for template in (UNIT_ENV_TEMPLATE, CONTAINER_ENV_TEMPLATE):
            text = render(template.read_text(encoding="utf-8"), inputs())
            for line in text.splitlines():
                if line.startswith("#") or not line.strip():
                    continue
                value = line.split("=", 1)[1]
                self.assertTrue(
                    value.startswith(("/", "https://"))
                    or re.fullmatch(r"[A-Za-z0-9.:@/_-]+", value),
                    f"{line.split('=', 1)[0]} does not hold a path or a public value",
                )

    def test_the_state_profile_is_not_written(self) -> None:
        """The state profile is its own process with its own keys: a later change."""
        self.assertEqual(role_vars()["storage_gateway_profile"], "media")
        text = render(CONTAINER_ENV_TEMPLATE.read_text(encoding="utf-8"), inputs())
        self.assertNotIn("PROFILE", text)


class InterfaceTest(unittest.TestCase):
    """The defaults mirror the spec; every input has a default and none is a secret."""

    def test_defaults_mirror_the_spec(self) -> None:
        defaults = role_defaults()
        options = spec_options()
        for name, option in options.items():
            with self.subTest(name):
                self.assertIn("default", option)
                self.assertEqual(defaults.get(name), option["default"])
                self.assertFalse(option.get("required"))
        self.assertEqual(set(defaults), set(options))

    def test_no_input_is_a_file_or_an_address_the_owner_could_point_elsewhere(self) -> None:
        self.assertEqual(
            set(spec_options()),
            {
                "storage_gateway_image",
                "storage_gateway_upstream_endpoint",
                "storage_gateway_region",
                "storage_gateway_max_concurrent_uploads",
                "storage_gateway_picture_reader_enabled",
                "storage_gateway_picture_check",
                "storage_gateway_admin_controller_public_key",
                "storage_gateway_admin_erasure_public_key",
                "storage_gateway_admin_erasure_caller_absent",
                "storage_gateway_master_secret_replace",
            },
        )

    def test_the_five_files_are_fixed_names_directly_under_the_keys_directory(self) -> None:
        vars_ = role_vars()
        paths = [str(vars_[name]) for name in FILE_VARS]
        self.assertEqual(len(set(paths)), 5)
        for path in paths:
            with self.subTest(path):
                self.assertEqual(path.rsplit("/", 1)[0], KEYS_DIR)
        self.assertEqual(vars_["storage_gateway_file_inputs"], paths)
        self.assertEqual(
            vars_["storage_gateway_secret_files"],
            [p for p in paths if p != vars_["storage_gateway_tls_cert_file"]],
        )

    def test_the_image_default_is_the_gateways_image_pinned_by_digest(self) -> None:
        pattern = str(role_vars()["storage_gateway_image_pattern"])
        self.assertRegex(str(role_defaults()["storage_gateway_image"]), pattern)
        self.assertNotRegex("ghcr.io/branchleft/priv/storage-gateway:latest", pattern)
        self.assertNotRegex("ghcr.io/branchleft/priv/storage-gateway@sha256:" + "a" * 63, pattern)
        self.assertNotRegex("ghcr.io/branchleft/priv/other@sha256:" + "a" * 64, pattern)

    def test_the_endpoint_and_region_are_the_media_buckets(self) -> None:
        buckets = MEDIA_BUCKETS_TS.read_text(encoding="utf-8")
        location = re.search(r"MEDIA_LOCATION = '(\w+)';", buckets)
        self.assertIsNotNone(location)
        assert location is not None  # noqa: S101 - narrows the type
        defaults = role_defaults()
        self.assertEqual(defaults["storage_gateway_region"], location.group(1))
        self.assertEqual(
            defaults["storage_gateway_upstream_endpoint"],
            f"https://{location.group(1)}.your-objectstorage.com",
        )

    def test_the_origin_and_region_patterns(self) -> None:
        origin = str(role_vars()["storage_gateway_origin_pattern"])
        region = str(role_vars()["storage_gateway_region_pattern"])
        self.assertRegex("https://nbg1.your-objectstorage.com", origin)
        for bad in (
            "http://x.example",
            "https://x.example/path",
            "https://u@x.example",
            "https://x\n",
        ):
            with self.subTest(bad):
                self.assertNotRegex(bad, origin)
        self.assertRegex("nbg1", region)
        self.assertNotRegex("NBG1", region)
        self.assertNotRegex("nbg1\n", region)


class TasksTest(unittest.TestCase):
    """The order of refusal before change, and what the tasks may and may not do."""

    @staticmethod
    def module(task: Mapping[str, object]) -> str | None:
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

    def every_task(self) -> list[dict[str, object]]:
        """Return the tasks of every task file of the role."""
        return [task for name in ("main.yml", "_listener_rule.yml") for task in tasks(name)]

    def test_no_task_uses_a_module_that_reads_or_runs_free_text(self) -> None:
        for task in self.every_task():
            with self.subTest(task["name"]):
                self.assertNotIn(self.module(task), FORBIDDEN_MODULES)

    def test_a_command_is_one_of_the_named_read_only_questions(self) -> None:
        commands = {
            str(task["name"]) for task in self.every_task() if self.module(task) == "command"
        }
        self.assertEqual(commands, COMMAND_TASKS)
        for task in self.every_task():
            if self.module(task) == "command":
                with self.subTest(task["name"]):
                    arguments = cast("dict[str, object]", task["ansible.builtin.command"])
                    self.assertIsInstance(arguments["argv"], (list, str))
                    self.assertIn("changed_when", task)

    def test_every_input_is_refused_before_the_first_task_that_changes_anything(self) -> None:
        changing = {"group", "user", "file", "copy", "template", "systemd_service", "meta"}
        order = [self.module(task) for task in tasks()]
        first_change = next(i for i, m in enumerate(order) if m in changing)
        refusals = [
            i
            for i, task in enumerate(tasks())
            if self.module(task) == "assert" and str(task["name"]).startswith("Refuse")
        ]
        self.assertGreaterEqual(len(refusals), 4)
        self.assertTrue(all(i < first_change for i in refusals[:4]))
        text = json.dumps(tasks()[:first_change])
        for name in (
            "storage_gateway_image",
            "storage_gateway_upstream_endpoint",
            "storage_gateway_region",
            "storage_gateway_max_concurrent_uploads",
            "storage_gateway_private_address",
        ):
            with self.subTest(name):
                self.assertIn(name, text)

    def test_the_status_of_a_secret_file_is_read_without_its_content_or_digest(self) -> None:
        stat_tasks = [
            task
            for task in tasks()
            if self.module(task) == "stat" and "file_inputs" in json.dumps(task)
        ]
        self.assertEqual(len(stat_tasks), 1)
        arguments = cast("dict[str, object]", stat_tasks[0]["ansible.builtin.stat"])
        self.assertIs(arguments["get_checksum"], False)
        self.assertIs(arguments["follow"], False)

    def test_both_environment_files_show_their_diff(self) -> None:
        by_name = {str(task["name"]): task for task in tasks()}
        container = by_name["Write the container's environment file of paths and public values"]
        unit = by_name["Write the unit's environment file of public values"]
        self.assertNotIn("diff", container)
        self.assertNotIn("diff", unit)

    def test_the_gateway_is_held_on_only_with_every_file(self) -> None:
        by_name = {str(task["name"]): task for task in tasks()}
        run = cast(
            "dict[str, object]",
            by_name["Note whether the gateway is meant to run"]["ansible.builtin.set_fact"],
        )
        run_value = str(run["storage_gateway_run"])
        self.assertIn("storage_gateway_files_present", run_value)
        hold = cast(
            "dict[str, object]",
            by_name["Hold the gateway to the state its files ask for"][
                "ansible.builtin.systemd_service"
            ],
        )
        self.assertIn("storage_gateway_run", str(hold["enabled"]))

    def test_a_secret_file_the_gateway_would_refuse_stops_the_run(self) -> None:
        modes = cast("list[str]", role_vars()["storage_gateway_secret_modes"])
        self.assertEqual(modes, ["0400", "0600"])
        names = [str(task["name"]) for task in tasks()]
        self.assertIn(
            "Require each file that holds a secret to be the account's own and closed to others",
            names,
        )
        self.assertIn("Require each file that is there to be a regular file, not a link", names)

    def test_the_spool_and_anchor_directories_are_made_closed_to_everyone_but_the_account(
        self,
    ) -> None:
        made = next(
            task
            for task in tasks()
            if task["name"] == "Make the directories the account owns, closed to everyone else"
        )
        arguments = cast("dict[str, object]", made["ansible.builtin.file"])
        self.assertEqual(arguments["mode"], "0700")
        loop = cast("list[str]", made["loop"])
        for name in ("storage_gateway_spool_dir", "storage_gateway_anchor_dir"):
            self.assertIn("{{ " + name + " }}", loop)

    def test_the_role_has_no_volume_or_mount_task(self) -> None:
        text = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertNotIn("ansible.posix.mount", text)
        self.assertFalse((ROLE / "tasks" / "_spool.yml").exists())
        self.assertNotIn("volume", json.dumps(role_vars()).lower())


TLS_FILES = ("_tls.yml", "_tls_pair.yml", "_tls_cert.yml", "_tls_show.yml")


def tls_tasks() -> list[dict[str, object]]:
    """Return the tasks of the files that make the role's certificate authority and server pair."""
    return [task for name in TLS_FILES for task in tasks(name)]


def tls_task(name: str) -> dict[str, object]:
    """Return the one task of the TLS file with this name."""
    found = [task for task in tls_tasks() if task["name"] == name]
    assert len(found) == 1, name  # noqa: S101 - a test helper
    return found[0]


def body(task: Mapping[str, object]) -> dict[str, object]:
    """Return the arguments of a task's module: the one key with a dotted module name."""
    key = next(k for k in task if "." in str(k))
    return cast("dict[str, object]", task[key])


CHANGING_TLS_MODULES = {"file", "openssl_privatekey", "openssl_csr_pipe", "x509_certificate"}
KEY_TLS_MODULES = {"openssl_privatekey", "openssl_csr_pipe", "x509_certificate"}
N_CA_LOST = "Refuse an authority certificate whose key is gone"
N_OWN = "Note whether this role makes the authority and the server pair"
N_CA_DIR = "Make the certificate authority's directory, closed to everyone but root"
N_CA_KEY = "Make the certificate authority's private key, once"
N_CA_REQ = "Make the certificate authority's request in memory"
N_CA_CERT = "Issue the certificate authority's self-signed certificate"
N_CA_ASKED = "Read what the authority's request asks for"
N_CA_STALE = "Refuse an authority that does not carry the name constraint asked for now"
N_SERVER_KEY = "Make the server's private key, once"
N_SERVER_REQ = "Make the server's certificate request in memory"
N_SERVER_CERT = "Issue the server's certificate from the authority"


class TlsTest(unittest.TestCase):
    """The role's own certificate authority and server pair, and the guards around them."""

    def test_the_file_is_included_just_before_the_five_files_are_looked_at(self) -> None:
        main = tasks()
        index = next(
            i for i, t in enumerate(main) if t.get("ansible.builtin.include_tasks") == "_tls.yml"
        )
        looked = next(
            i
            for i, t in enumerate(main)
            if t.get("name") == "Look at the five files the owner places"
        )
        self.assertEqual(index + 1, looked)
        self.assertEqual(main[index].get("when"), "storage_gateway_account_present")

    def test_the_authority_directory_is_root_only_and_closed_to_everyone_else(self) -> None:
        made = body(tls_task(N_CA_DIR))
        self.assertEqual(made["state"], "directory")
        self.assertEqual(made["path"], "{{ storage_gateway_tls_ca_dir }}")
        self.assertEqual((made["owner"], made["group"], made["mode"]), ("root", "root", "0700"))

    def test_the_authority_key_is_root_only_0400_and_never_regenerated(self) -> None:
        made = body(tls_task(N_CA_KEY))
        self.assertEqual(made["path"], "{{ storage_gateway_tls_ca_key_file }}")
        self.assertEqual(made["type"], "ECC")
        self.assertEqual(made["curve"], "secp256r1")
        self.assertEqual((made["owner"], made["group"], made["mode"]), ("root", "root", "0400"))
        self.assertEqual(made["regenerate"], "never")

    def test_the_authority_certificate_is_a_ca_with_no_path_below_it_and_key_signing_only(
        self,
    ) -> None:
        request = body(tls_task(N_CA_REQ))
        self.assertEqual(request["basic_constraints"], ["CA:TRUE", "pathlen:0"])
        self.assertEqual(request["key_usage"], ["keyCertSign"])
        issued = body(tls_task(N_CA_CERT))
        self.assertEqual(issued["provider"], "selfsigned")
        self.assertEqual(
            issued["selfsigned_not_after"], "+{{ storage_gateway_tls_ca_validity_days }}d"
        )
        self.assertEqual(role_vars()["storage_gateway_tls_ca_validity_days"], 3650)

    def test_the_server_key_is_the_accounts_0400_and_never_regenerated(self) -> None:
        made = body(tls_task(N_SERVER_KEY))
        self.assertEqual(made["path"], "{{ storage_gateway_tls_key_file }}")
        self.assertEqual(made["curve"], "secp256r1")
        self.assertEqual(
            (made["owner"], made["group"], made["mode"]),
            ("{{ storage_gateway_account }}", "{{ storage_gateway_account }}", "0400"),
        )
        self.assertEqual(made["regenerate"], "never")

    def test_the_server_certificate_names_the_private_address_and_is_not_a_ca(self) -> None:
        request = body(tls_task(N_SERVER_REQ))
        self.assertEqual(
            request["subject_alt_name"],
            ["IP:{{ storage_gateway_private_address }}", "IP:127.0.3.202"],
        )
        self.assertEqual(request["basic_constraints"], ["CA:FALSE"])
        self.assertEqual(request["key_usage"], ["digitalSignature"])
        self.assertEqual(request["extended_key_usage"], ["serverAuth"])
        issued = body(tls_task(N_SERVER_CERT))
        self.assertEqual(issued["provider"], "ownca")
        self.assertEqual(issued["ownca_path"], "{{ storage_gateway_tls_ca_cert_file }}")
        self.assertEqual(issued["ownca_privatekey_path"], "{{ storage_gateway_tls_ca_key_file }}")
        self.assertEqual(
            issued["ownca_not_after"], "+{{ storage_gateway_tls_server_validity_days }}d"
        )
        self.assertEqual(role_vars()["storage_gateway_tls_server_validity_days"], 825)

    def test_the_renewal_windows_are_90_days_for_the_server_and_365_for_the_authority(self) -> None:
        self.assertEqual(role_vars()["storage_gateway_tls_server_renew_days"], 90)
        self.assertEqual(role_vars()["storage_gateway_tls_ca_renew_days"], 365)
        server = tls_task("Read how long the server's certificate has left")
        self.assertIn("{{ storage_gateway_tls_server_renew_days }}", json.dumps(server))
        authority = tls_task("Read how long the authority's certificate has left")
        self.assertIn("{{ storage_gateway_tls_ca_renew_days }}", json.dumps(authority))

    def test_a_due_server_certificate_is_issued_again_and_restarts_the_gateway(self) -> None:
        issued = tls_task(N_SERVER_CERT)
        self.assertEqual(issued["notify"], "Restart the storage gateway")
        force = str(body(issued)["force"])

        def forced(there: bool, in_time: bool) -> bool:
            overrides = {
                "storage_gateway_tls_cert_now": {"stat": {"exists": there}},
                "storage_gateway_tls_server_info": {"valid_at": {"horizon": in_time}},
            }
            return evaluate(force, overrides).strip() == "True"

        self.assertTrue(forced(there=True, in_time=False))
        self.assertFalse(forced(there=True, in_time=True))

    def test_a_renewal_is_issued_after_every_other_change_and_close_to_the_restart(self) -> None:
        main = tasks()
        names = [str(task["name"]) for task in main]
        renew = names.index("Renew the server's certificate when it is due or no longer matches")
        flush = names.index("Load the units before they are handled")
        self.assertEqual(main[renew].get("ansible.builtin.include_tasks"), "_tls_cert.yml")
        between = {name for name in names[renew + 1 : flush]}
        self.assertEqual(
            between,
            {
                "Print the authority's public certificate and end dates",
                "Write the admin callers' keys file",
                "Write its SHA-256 digest beside the admin callers' keys file",
            },
        )

    def test_a_due_authority_certificate_is_issued_again_from_the_same_key(self) -> None:
        due = str(
            body(tls_task("Note whether the authority's certificate is due"))[
                "storage_gateway_tls_ca_due"
            ]
        )

        def is_due(there: bool, in_time: bool) -> bool:
            overrides = {
                "storage_gateway_tls_ca_cert_stat": {"stat": {"exists": there}},
                "storage_gateway_tls_ca_info": {"valid_at": {"horizon": in_time}},
            }
            return evaluate(due, overrides).strip() == "True"

        self.assertTrue(is_due(there=False, in_time=True))
        self.assertTrue(is_due(there=True, in_time=False))
        self.assertFalse(is_due(there=True, in_time=True))
        self.assertIs(body(tls_task(N_CA_CERT))["force"], True)
        self.assertEqual(body(tls_task(N_CA_KEY))["regenerate"], "never")

    def test_an_authority_certificate_with_no_key_stops_before_any_change(self) -> None:
        check = tls_task(N_CA_LOST)
        self.assertIn("storage_gateway[ca-key-lost]", str(body(check)["fail_msg"]))
        that = "{{ " + str(body(check)["that"]) + " }}"

        def passes(key: bool, certificate: bool) -> bool:
            overrides = {
                "storage_gateway_tls_ca_key_stat": {"stat": {"exists": key}},
                "storage_gateway_tls_ca_cert_stat": {"stat": {"exists": certificate}},
            }
            return evaluate(that, overrides).strip() == "True"

        self.assertFalse(passes(key=False, certificate=True))
        self.assertTrue(passes(key=True, certificate=False))
        self.assertTrue(passes(key=False, certificate=False))
        pair = tasks("_tls_pair.yml")
        before = pair[: [str(t["name"]) for t in pair].index(N_CA_LOST)]
        for task in before:
            self.assertNotIn(TasksTest.module(task), CHANGING_TLS_MODULES)

    def test_a_pair_placed_by_hand_is_left_alone(self) -> None:
        expression = str(body(tls_task(N_OWN))["storage_gateway_tls_own"])

        def own(ca_key: bool, server_key: bool, server_cert: bool, issuer: str = "") -> bool:
            found = {"issuer": {"commonName": issuer}} if issuer else {}
            overrides = {
                "storage_gateway_tls_ca_key_stat": {"stat": {"exists": ca_key}},
                "storage_gateway_tls_server_key_stat": {"stat": {"exists": server_key}},
                "storage_gateway_tls_server_cert_stat": {"stat": {"exists": server_cert}},
                "storage_gateway_tls_server_found": found,
                "storage_gateway_tls_ca_common_name": "storage-gateway-ca",
            }
            return evaluate(expression, overrides).strip() == "True"

        self.assertTrue(own(False, False, False))  # a fresh host: the role makes all of it
        self.assertTrue(own(True, True, False))  # a run that died before the first certificate
        self.assertTrue(own(True, True, True, issuer="storage-gateway-ca"))  # the role's own pair
        self.assertTrue(
            own(False, True, True, issuer="storage-gateway-ca")
        )  # its authority removed
        self.assertFalse(own(True, True, True, issuer="someone-else"))  # placed over the role's
        self.assertFalse(own(True, True, True))  # a certificate that cannot be read
        self.assertFalse(own(False, True, False))  # a key alone: someone placed it

    def test_every_change_in_the_tls_files_is_behind_the_hand_placed_guard(self) -> None:
        for task in tasks("_tls_pair.yml"):
            if TasksTest.module(task) in CHANGING_TLS_MODULES:
                with self.subTest(task["name"]):
                    self.assertIn("storage_gateway_tls_own", json.dumps(task.get("when", "")))
        included = [
            task
            for name in ("main.yml", "_tls_pair.yml")
            for task in tasks(name)
            if task.get("ansible.builtin.include_tasks") == "_tls_cert.yml"
        ]
        self.assertEqual(len(included), 2)
        for task in included:
            self.assertIn("storage_gateway_tls_own", json.dumps(task["when"]))

    def test_the_library_is_installed_first_and_check_mode_without_it_skips_the_rest(self) -> None:
        first = tasks("_tls.yml")[0]
        self.assertEqual(body(first)["name"], "{{ storage_gateway_tls_library_package }}")
        self.assertEqual(role_vars()["storage_gateway_tls_library_package"], "python3-cryptography")
        can = str(body(tasks("_tls.yml")[1])["storage_gateway_tls_can_run"])

        def runs(check: bool, changed: bool) -> bool:
            overrides = {
                "ansible_check_mode": check,
                "storage_gateway_tls_library": {"changed": changed},
            }
            return evaluate(can.replace("is changed", ".changed"), overrides).strip() == "True"

        self.assertFalse(runs(check=True, changed=True))
        self.assertTrue(runs(check=True, changed=False))
        self.assertTrue(runs(check=False, changed=True))

    def test_the_service_account_cannot_write_where_root_writes_the_pair(self) -> None:
        made = body(task_named("Make the keys directory, root's and readable by the account"))
        self.assertEqual(
            (made["owner"], made["group"], made["mode"]),
            ("root", "{{ storage_gateway_account }}", "0750"),
        )
        owned = task_named("Make the directories the account owns, closed to everyone else")
        self.assertNotIn("{{ storage_gateway_keys_dir }}", cast("list[str]", owned["loop"]))

    def test_what_is_printed_is_the_public_certificate_and_no_key(self) -> None:
        text = (ROLE / "tasks" / "_tls_show.yml").read_text(encoding="utf-8")
        self.assertIn("storage_gateway_tls_ca_cert_file", text)
        self.assertNotIn("_key_file", text)

    def test_every_task_that_handles_a_key_or_a_certificate_hides_it(self) -> None:
        for task in tls_tasks():
            module = TasksTest.module(task)
            key_stat = module == "stat" and "_key_file" in json.dumps(body(task).get("path", ""))
            if module in KEY_TLS_MODULES or key_stat:
                with self.subTest(task["name"]):
                    self.assertIs(task.get("no_log"), True)
                    self.assertIs(task.get("diff"), False)

    def test_no_stat_task_reads_the_digest_of_a_key(self) -> None:
        for task in tls_tasks():
            if TasksTest.module(task) == "stat":
                with self.subTest(task["name"]):
                    what = json.dumps([body(task)["path"], task.get("loop", [])])
                    if "_key_file" in what or "_dir" in what:
                        self.assertIs(body(task)["get_checksum"], False)
                    elif body(task).get("get_checksum", True):
                        self.assertNotIn("_key_file", what)

    def test_a_certificate_the_gateway_was_not_started_with_owes_a_restart_until_recorded(
        self,
    ) -> None:
        owed = tls_task(
            "Owe a restart when the certificate differs from the one the gateway was started with"
        )
        self.assertEqual(owed["notify"], "Restart the storage gateway")
        self.assertIs(owed["changed_when"], True)
        names = [str(task["name"]) for task in tasks()]
        record = names.index("Record the certificate the gateway was started with")
        self.assertGreater(record, names.index("Load the units before they are handled"))
        written = body(task_named("Record the certificate the gateway was started with"))
        self.assertEqual(written["dest"], "{{ storage_gateway_tls_served_stamp }}")

    def test_a_plan_reads_no_date_from_a_certificate_that_is_not_there(self) -> None:
        dates = tls_task("Read the end date of each certificate that is there")
        self.assertEqual(dates["when"], "item.stat.exists")

    def test_an_authority_without_the_constraint_asked_for_now_stops_the_run(self) -> None:
        that = cast("list[str]", body(tls_task(N_CA_STALE))["that"])
        asked = {"2.5.29.30": {"critical": True, "value": "asked"}}

        def passes(carried: dict[str, object]) -> bool:
            overrides = {
                "storage_gateway_tls_ca_info": {"extensions_by_oid": carried},
                "storage_gateway_tls_ca_asked": {"extensions_by_oid": asked},
            }
            return all(evaluate("{{ " + e + " }}", overrides).strip() == "True" for e in that)

        self.assertTrue(passes(dict(asked)))
        self.assertFalse(passes({}))  # made before the constraint
        self.assertFalse(passes({"2.5.29.30": {"critical": True, "value": "an old address"}}))
        self.assertFalse(passes({"2.5.29.30": {"critical": False, "value": "asked"}}))

    def test_the_authority_is_held_to_the_request_whether_or_not_it_is_due(self) -> None:
        for name in (N_CA_REQ, N_CA_ASKED, N_CA_STALE):
            with self.subTest(name):
                self.assertNotIn("storage_gateway_tls_ca_due", json.dumps(tls_task(name)["when"]))
        names = [str(t["name"]) for t in tasks("_tls_pair.yml")]
        self.assertLess(names.index(N_CA_STALE), names.index(N_CA_CERT))
        self.assertLess(names.index(N_CA_STALE), names.index(N_SERVER_KEY))

    def test_the_request_tasks_report_no_change(self) -> None:
        for name in (N_CA_REQ, N_SERVER_REQ):
            with self.subTest(name):
                self.assertIs(tls_task(name)["changed_when"], False)

    def test_no_key_is_replaced_and_the_authority_certificate_only_when_due(self) -> None:
        for name in (N_CA_KEY, N_SERVER_KEY):
            with self.subTest(name):
                self.assertEqual(body(tls_task(name))["regenerate"], "never")
                self.assertIn("exists", json.dumps(tls_task(name)["when"]))
        self.assertIn("storage_gateway_tls_ca_due", json.dumps(tls_task(N_CA_CERT)["when"]))

    def test_the_readme_no_longer_says_the_owner_places_the_tls_key_or_makes_no_certificate(
        self,
    ) -> None:
        text = (ROLE / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("does not make the TLS certificate", text)
        self.assertNotIn("the TLS key (the owner does", text)
        self.assertNotIn("and the TLS key are made and placed by the owner", text)
        self.assertIn("/etc/branchleft/storage-gateway-ca/ca.crt", text)
        self.assertIn("90 days", text)
        self.assertIn("365 days", text)


CONTROLLER_KEY = base64.b64encode(bytes(range(32))).decode("ascii")
ERASURE_KEY = base64.b64encode(bytes(range(1, 33))).decode("ascii")
N_SHAPE = (
    "Refuse an admin key that is not a base64 Ed25519 public key, or a switch that is not a boolean"
)
N_NO_CONTROLLER = "Refuse the erasure key or the caller-absent switch without the controller key"
N_NEITHER = (
    "Refuse a controller key given with neither the erasure key nor the caller-absent switch"
)
N_BOTH = "Refuse the erasure key given together with the caller-absent switch"
N_EQUAL = "Refuse the two admin callers' keys being equal"


N_IMAGE = "Refuse the caller-absent switch while the pinned image cannot read it"


class PinnedImageTest(unittest.TestCase):
    def holds(self, absent: bool, image_reads_it: bool) -> bool:
        arguments = cast("dict[str, object]", task_named(N_IMAGE)["ansible.builtin.assert"])
        that = cast("list[str]", arguments["that"])
        overrides = {
            "storage_gateway_admin_erasure_caller_absent": absent,
            "storage_gateway_image_reads_erasure_absent": image_reads_it,
        }
        return all(evaluate("{{ " + c + " }}", overrides).strip() == "True" for c in that)

    def test_the_switch_is_refused_until_the_pinned_image_reads_it(self) -> None:
        self.assertFalse(self.holds(absent=True, image_reads_it=False))
        self.assertTrue(self.holds(absent=False, image_reads_it=False))
        self.assertTrue(self.holds(absent=True, image_reads_it=True))
        self.assertIs(role_vars()["storage_gateway_image_reads_erasure_absent"], False)


STOP_FOR_OFF = "Stop the gateway before the rule stops guarding an admin listener being turned off"
RULE_INCLUDE = "Install and load the tenant port's input rule"
KEYS_WRITE = "Write the admin callers' keys file"
DIGEST_WRITE = "Write its SHA-256 digest beside the admin callers' keys file"
FLUSH = "Load the units before they are handled"


class AdminFailedRunTest(unittest.TestCase):
    """A run that stops part way leaves no admin port unguarded and no old key trusted."""

    def names(self) -> list[str]:
        return [str(task.get("name", "")) for task in tasks()]

    def test_turning_off_removes_what_would_serve_the_port_before_the_rule_is_reloaded(
        self,
    ) -> None:
        names = self.names()
        rule = names.index(RULE_INCLUDE)
        for name in (
            STOP_FOR_OFF,
            "Remove the container environment file so that no boot serves the listener",
            "Remove the admin callers' keys before the rule stops guarding their port",
        ):
            self.assertLess(names.index(STOP_FOR_OFF) - 1, names.index(name), name)
            self.assertLess(names.index(name), rule, name)

    def test_nothing_that_can_fail_lies_between_a_new_key_and_the_restart(self) -> None:
        names = self.names()
        flush = names.index(FLUSH)
        self.assertEqual(names[flush - 2 : flush], [KEYS_WRITE, DIGEST_WRITE])

    def test_a_key_whose_last_character_was_mistyped_is_refused(self) -> None:
        pattern = str(role_vars()["storage_gateway_admin_key_pattern"])
        python = re.compile(pattern)
        for key in (CONTROLLER_KEY, ERASURE_KEY):
            self.assertIsNotNone(python.match(key))
            self.assertIsNone(
                python.match(key[:42] + "B="), "a last character no 32-byte key ends in"
            )


def admin_overrides(controller: str, erasure: str, absent: object) -> dict[str, object]:
    """The three admin inputs as a host would be given them."""
    return {
        "storage_gateway_admin_controller_public_key": controller,
        "storage_gateway_admin_erasure_public_key": erasure,
        "storage_gateway_admin_erasure_caller_absent": absent,
        # The image guard has its own test; here the pinned image is taken to read the switch.
        "storage_gateway_image_reads_erasure_absent": True,
    }


def failing_admin_refusals(controller: str, erasure: str, absent: object) -> list[str]:
    """The names of the admin refusals whose conditions fail for these inputs."""
    refusals = [
        task
        for task in tasks()
        if str(task["name"]).startswith("Refuse") and "admin" in json.dumps(task)
    ]
    failing: list[str] = []
    for task in refusals:
        arguments = cast("dict[str, object]", task["ansible.builtin.assert"])
        for expression in cast("list[str]", arguments["that"]):
            result = evaluate(
                "{{ " + expression + " }}", admin_overrides(controller, erasure, absent)
            )
            if result.strip() != "True":
                failing.append(str(task["name"]))
                break
    return failing


class AdminTest(unittest.TestCase):
    """The admin listener is off unless the controller's key comes with exactly one more input."""

    def test_the_six_admin_refusals_are_in_the_task_file(self) -> None:
        refusals = [
            t for t in tasks() if str(t["name"]).startswith("Refuse") and "admin" in json.dumps(t)
        ]
        self.assertEqual(len(refusals), 6)
        self.assertEqual(
            {str(t["name"]) for t in refusals},
            {N_SHAPE, N_NO_CONTROLLER, N_NEITHER, N_BOTH, N_EQUAL, N_IMAGE},
        )

    def test_the_admin_is_off_with_no_inputs_given(self) -> None:
        expression = str(role_vars()["storage_gateway_admin_on"])
        self.assertEqual(evaluate(expression).strip(), "False")
        self.assertEqual(failing_admin_refusals("", "", False), [])

    def test_the_admin_is_on_with_the_controller_and_exactly_one_more(self) -> None:
        expression = str(role_vars()["storage_gateway_admin_on"])
        for controller, erasure, absent, want in (
            (CONTROLLER_KEY, ERASURE_KEY, False, "True"),
            (CONTROLLER_KEY, "", True, "True"),
            (CONTROLLER_KEY, "", False, "False"),
            ("", "", False, "False"),
        ):
            with self.subTest(controller=bool(controller), erasure=bool(erasure), absent=absent):
                self.assertEqual(
                    evaluate(expression, admin_overrides(controller, erasure, absent)).strip(), want
                )

    def test_the_valid_combinations_pass_every_refusal(self) -> None:
        for controller, erasure, absent in (
            (CONTROLLER_KEY, ERASURE_KEY, False),
            (CONTROLLER_KEY, "", True),
            ("", "", False),
        ):
            with self.subTest(erasure=bool(erasure), absent=absent):
                self.assertEqual(failing_admin_refusals(controller, erasure, absent), [])

    def test_each_refused_combination_is_refused_by_the_named_check(self) -> None:
        cases = (
            (CONTROLLER_KEY, "", False, N_NEITHER, "controller key with neither"),
            ("", ERASURE_KEY, False, N_NO_CONTROLLER, "erasure key without controller"),
            ("", "", True, N_NO_CONTROLLER, "caller-absent without controller"),
            (CONTROLLER_KEY, ERASURE_KEY, True, N_BOTH, "erasure key and caller-absent"),
            (CONTROLLER_KEY, CONTROLLER_KEY, False, N_EQUAL, "equal keys"),
            ("not-a-key", ERASURE_KEY, False, N_SHAPE, "controller not base64"),
            (CONTROLLER_KEY[:-1], ERASURE_KEY, False, N_SHAPE, "controller 43 characters"),
            (CONTROLLER_KEY + "A", ERASURE_KEY, False, N_SHAPE, "controller 45 characters"),
            (CONTROLLER_KEY[:-1] + "\n", ERASURE_KEY, False, N_SHAPE, "trailing line break"),
            (CONTROLLER_KEY, ERASURE_KEY, "yes", N_SHAPE, "caller-absent not a boolean"),
        )
        for controller, erasure, absent, named, label in cases:
            with self.subTest(label):
                self.assertIn(named, failing_admin_refusals(controller, erasure, absent))

    def test_the_key_pattern_takes_44_characters_for_32_bytes_only(self) -> None:
        pattern = str(role_vars()["storage_gateway_admin_key_pattern"])
        self.assertIsNotNone(re.match(pattern, CONTROLLER_KEY))
        for bad in (
            CONTROLLER_KEY[:-1],
            CONTROLLER_KEY + "A",
            CONTROLLER_KEY + "\n",
            CONTROLLER_KEY[:-1] + "-",
            "=" * 44,
        ):
            with self.subTest(bad):
                self.assertIsNone(re.match(pattern, bad))

    def test_the_callers_file_holds_exactly_the_keys_given_as_json(self) -> None:
        expression = str(
            cast(
                "dict[str, object]",
                task_named("Build the admin callers' keys file text from the public keys given")[
                    "ansible.builtin.set_fact"
                ],
            )["storage_gateway_admin_callers_text"]
        )
        both = evaluate(expression, admin_overrides(CONTROLLER_KEY, ERASURE_KEY, False))
        self.assertEqual(
            json.loads(both),
            {"provisioning-controller": CONTROLLER_KEY, "erasure-job": ERASURE_KEY},
        )
        alone = evaluate(expression, admin_overrides(CONTROLLER_KEY, "", True))
        self.assertEqual(json.loads(alone), {"provisioning-controller": CONTROLLER_KEY})
        self.assertNotIn("\n", both)

    def test_the_digest_is_the_sha256_of_the_exact_bytes_written(self) -> None:
        text_expression = str(
            cast(
                "dict[str, object]",
                task_named("Build the admin callers' keys file text from the public keys given")[
                    "ansible.builtin.set_fact"
                ],
            )["storage_gateway_admin_callers_text"]
        )
        text = evaluate(text_expression, admin_overrides(CONTROLLER_KEY, ERASURE_KEY, False))
        digest_expression = str(
            cast(
                "dict[str, object]",
                task_named("Take the digest of the admin callers' keys file text")[
                    "ansible.builtin.set_fact"
                ],
            )["storage_gateway_admin_callers_digest"]
        )
        digest = evaluate(digest_expression, {"storage_gateway_admin_callers_text": text}).strip()
        self.assertEqual(digest, hashlib.sha256(text.encode("utf-8")).hexdigest())
        written = evaluate(
            str(
                cast(
                    "dict[str, object]",
                    task_named("Write the admin callers' keys file")["ansible.builtin.copy"],
                )["content"]
            ),
            {"storage_gateway_admin_callers_text": text},
        )
        self.assertEqual(written, text)
        self.assertEqual(hashlib.sha256(written.encode("utf-8")).hexdigest(), digest)

    def test_the_files_are_root_read_only_and_written_only_when_on(self) -> None:
        for name, dest in (
            ("Write the admin callers' keys file", "storage_gateway_admin_keys_file"),
            (
                "Write its SHA-256 digest beside the admin callers' keys file",
                "storage_gateway_admin_digest_file",
            ),
        ):
            with self.subTest(name):
                task = task_named(name)
                arguments = cast("dict[str, object]", task["ansible.builtin.copy"])
                self.assertEqual(arguments["dest"], "{{ " + dest + " }}")
                self.assertEqual(arguments["mode"], "0444")
                self.assertEqual(arguments["owner"], "root")
                self.assertEqual(arguments["group"], "root")
                self.assertIn("storage_gateway_admin_on | bool", json.dumps(task["when"]))
                self.assertIn(
                    "Restart the storage gateway", cast("str | list[str]", task["notify"])
                )

    def test_both_files_are_removed_when_the_admin_is_off(self) -> None:
        task = task_named(
            "Remove the admin callers' keys file and its digest when the admin listener is off"
        )
        arguments = cast("dict[str, object]", task["ansible.builtin.file"])
        self.assertEqual(arguments["state"], "absent")
        self.assertEqual(
            task["loop"],
            ["{{ storage_gateway_admin_keys_file }}", "{{ storage_gateway_admin_digest_file }}"],
        )
        self.assertEqual(task["when"], "not (storage_gateway_admin_on | bool)")

    def test_both_files_are_in_the_keys_directory_the_container_already_mounts(self) -> None:
        vars_ = role_vars()
        self.assertEqual(str(vars_["storage_gateway_admin_keys_file"]).rsplit("/", 1)[0], KEYS_DIR)
        self.assertEqual(
            str(vars_["storage_gateway_admin_digest_file"]).rsplit("/", 1)[0], KEYS_DIR
        )

    def test_the_admin_source_is_ops1_as_the_address_plan_holds_it(self) -> None:
        plan = ADDRESS_PLAN_TS.read_text(encoding="utf-8")
        ops1 = re.search(r"HOST_IPS = \{[^}]*ops1: '([0-9.]+)'", plan)
        self.assertIsNotNone(ops1)
        assert ops1 is not None  # noqa: S101 - narrows the type
        self.assertEqual(role_vars()["storage_gateway_admin_source"], ops1.group(1))
        self.assertNotEqual(ops1.group(1), PRIVATE)

    def test_the_gateway_environment_is_unchanged_when_the_admin_is_off(self) -> None:
        text = render(CONTAINER_ENV_TEMPLATE.read_text(encoding="utf-8"), inputs())
        self.assertNotIn("ADMIN", text)
        self.assertTrue(text.endswith("STORAGE_GATEWAY_MAX_CONCURRENT_UPLOADS=8\n"))
        self.assertNotIn("\n\n", text)

    def test_the_gateway_environment_names_the_admin_when_on(self) -> None:
        text = render(
            CONTAINER_ENV_TEMPLATE.read_text(encoding="utf-8"),
            {**inputs(), "storage_gateway_admin_on": True},
        )
        values = EnvironmentTest.values(text)
        self.assertEqual(
            values["STORAGE_GATEWAY_ADMIN_KEYS_FILE"],
            role_vars()["storage_gateway_admin_keys_file"],
        )
        self.assertEqual(values["STORAGE_GATEWAY_ADMIN_LISTEN_HOST"], PRIVATE)
        self.assertEqual(values["STORAGE_GATEWAY_ADMIN_LISTEN_PORT"], "8444")
        self.assertEqual(values["STORAGE_GATEWAY_ADMIN_ALLOW_NON_LOOPBACK"], "true")
        self.assertNotIn("STORAGE_GATEWAY_ADMIN_ERASURE_CALLER_ABSENT", values)
        self.assertTrue(set(env_names(text)) <= GATEWAY_ENV_NAMES)
        self.assertNotIn("\n\n", text)

    def test_the_caller_absent_setting_is_named_only_when_it_is_true(self) -> None:
        on = render(
            CONTAINER_ENV_TEMPLATE.read_text(encoding="utf-8"),
            {
                **inputs(),
                "storage_gateway_admin_on": True,
                "storage_gateway_admin_erasure_caller_absent": True,
            },
        )
        self.assertEqual(
            EnvironmentTest.values(on)["STORAGE_GATEWAY_ADMIN_ERASURE_CALLER_ABSENT"], "true"
        )
        off = render(
            CONTAINER_ENV_TEMPLATE.read_text(encoding="utf-8"),
            {
                **inputs(),
                "storage_gateway_admin_on": True,
                "storage_gateway_admin_erasure_caller_absent": False,
            },
        )
        self.assertNotIn("STORAGE_GATEWAY_ADMIN_ERASURE_CALLER_ABSENT", off)

    def test_the_rule_unit_passes_the_admin_pair_only_when_on(self) -> None:
        want = " --admin-source 10.20.1.50 --admin-port 8444"
        on = render(
            RULE_UNIT_TEMPLATE.read_text(encoding="utf-8"),
            {**inputs(), "storage_gateway_admin_on": True},
        )
        execs = [line for line in on.splitlines() if line.startswith(("ExecStart=", "ExecReload="))]
        self.assertEqual(len(execs), 2)
        for line in execs:
            self.assertTrue(line.endswith(want), line)
        off = render(RULE_UNIT_TEMPLATE.read_text(encoding="utf-8"), inputs())
        self.assertNotIn("--admin", off)


class ProbeTest(unittest.TestCase):
    """The probe reports the gateway's port beyond the private address, red then green."""

    PRIVATE_LISTENER = f"LISTEN 0 511 {PRIVATE}:8443 0.0.0.0:*\n"
    LOOPBACK_ADMIN = "LISTEN 0 511 127.0.0.1:8444 0.0.0.0:*\n"
    UNRELATED = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::]:22 [::]:*\n"

    def listeners(self, text: str) -> list[str]:
        """Return the listeners the probe flags in the `ss` text."""
        return probe.public_listeners(text, PRIVATE, probe.WATCHED_PORTS)

    def test_the_port_on_the_private_address_alone_is_not_reachable_from_outside(self) -> None:
        text = self.PRIVATE_LISTENER + self.LOOPBACK_ADMIN + self.UNRELATED
        self.assertEqual(self.listeners(text), [])
        self.assertEqual(
            probe.Exposure(
                public_addresses=0, public_listeners=0, public_answers=0
            ).outside_reachable,
            0,
        )

    def test_opening_the_port_to_every_address_is_found_and_closing_it_is_not(self) -> None:
        """The sabotage of the brief: red with the port opened, green with it put back."""
        for wildcard in (
            "0.0.0.0:8443",
            "*:8443",
            "[::]:8443",
            "10.20.1.99:8443",
            "203.0.113.7:8443",
        ):
            with self.subTest(wildcard):
                red = f"LISTEN 0 511 {wildcard} 0.0.0.0:*\n" + self.UNRELATED
                found = self.listeners(red)
                self.assertEqual(len(found), 1)
                exposure = probe.Exposure(0, len(found), 0)
                self.assertEqual(exposure.outside_reachable, 1)
                green = self.PRIVATE_LISTENER + self.UNRELATED
                self.assertEqual(
                    probe.Exposure(0, len(self.listeners(green)), 0).outside_reachable, 0
                )

    def test_the_admin_port_beyond_loopback_is_found(self) -> None:
        self.assertEqual(self.listeners("LISTEN 0 511 0.0.0.0:8444 0.0.0.0:*\n"), ["0.0.0.0:8444"])

    def test_an_answer_on_a_global_address_is_found(self) -> None:
        answered = probe.answering_addresses(
            ["203.0.113.7"], [8443], lambda address, port: (address, port) == ("203.0.113.7", 8443)
        )
        self.assertEqual(answered, ["203.0.113.7:8443"])
        self.assertEqual(probe.Exposure(1, 0, len(answered)).outside_reachable, 1)
        self.assertEqual(
            probe.answering_addresses(["203.0.113.7"], [8443], lambda _a, _p: False), []
        )

    def test_global_addresses_are_read_from_the_ip_document(self) -> None:
        document = json.dumps(
            [
                {"addr_info": [{"local": "127.0.0.1"}, {"local": "::1"}]},
                {"addr_info": [{"local": PRIVATE}, {"local": "fe80::1"}, {"local": "100.64.1.1"}]},
                {"addr_info": [{"local": "203.0.113.7"}, {"local": "2001:db8::1"}]},
            ]
        )
        # The documentation ranges are not global; a real public address is.
        self.assertEqual(probe.global_addresses(document), [])
        real = json.dumps([{"addr_info": [{"local": "46.225.95.167"}, {"local": PRIVATE}]}])
        self.assertEqual(probe.global_addresses(real), ["46.225.95.167"])
        for broken in ("", "not json", "{}", "[1]", '[{"addr_info": 3}]', '[{"addr_info": [3]}]'):
            with self.subTest(broken):
                self.assertEqual(probe.global_addresses(broken), [])

    def test_the_log_is_counted_by_event_and_a_bad_line_is_skipped(self) -> None:
        lines = [
            json.dumps({"event": "request", "status": 200}),
            json.dumps({"event": "request", "status": 503}),
            json.dumps({"event": "request", "status": 500}),
            json.dumps({"event": "request", "status": "500"}),
            json.dumps({"event": "request", "status": True}),
            json.dumps({"event": "upstream-call", "outcome": "timeout"}),
            json.dumps({"event": "upstream-call", "outcome": "ok"}),
            json.dumps({"event": "request-refused", "status": 503}),
            "not json",
            "[1, 2]",
            "",
        ]
        counts = probe.count_log_lines(lines)
        self.assertEqual(counts, probe.LogCounts(requests=5, server_errors=2, deadline_hits=1))

    def test_the_textfile_names_are_the_ones_the_rules_read(self) -> None:
        text = probe.render_metrics(
            now=1000.9,
            up=True,
            counts=probe.LogCounts(3, 1, 2),
            exposure=probe.Exposure(0, 0, 0),
        )
        names = re.findall(r"^# TYPE (\S+) gauge$", text, re.MULTILINE)
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(len(names), 7)
        self.assertTrue(all(name.startswith(probe.METRIC_PREFIX) for name in names))
        self.assertIn("branchleft_storage_gateway_probe_timestamp_seconds 1000", text)
        self.assertIn("branchleft_storage_gateway_up 1", text)
        self.assertIn("branchleft_storage_gateway_window_deadline_hits 2", text)
        self.assertIn("branchleft_storage_gateway_outside_reachable 0", text)
        self.assertTrue(text.endswith("\n"))

    def test_the_probe_reports_the_picture_switch_and_says_nothing_when_unset(self) -> None:
        for value, expected in (("on", 1), ("off", 0), (None, None), ("true", None)):
            with self.subTest(value=value):
                text = probe.render_metrics(
                    now=0,
                    up=True,
                    counts=probe.LogCounts(0, 0, 0),
                    exposure=probe.Exposure(0, 0, 0),
                    picture_check=probe.picture_check_setting(value),
                )
                line = f"branchleft_storage_gateway_picture_check {expected}"
                if expected is None:
                    self.assertNotIn("picture_check", text)
                else:
                    self.assertIn(line, text)

    def test_the_probe_environment_names_the_switch_the_probe_reads(self) -> None:
        template = (ROLE / "templates" / "service.env.j2").read_text(encoding="utf-8")
        line = f"{probe.PICTURE_CHECK_ENV}={{{{ 'on' if storage_gateway_picture_check | bool "
        self.assertIn(line + "else 'off' }}\n", template)

    def test_every_metric_the_rules_read_is_one_the_probe_writes(self) -> None:
        rules = RENDER_TS.read_text(encoding="utf-8")
        used = set(re.findall(r"branchleft_storage_gateway_\w+", rules))
        text = probe.render_metrics(
            now=0, up=False, counts=probe.LogCounts(0, 0, 0), exposure=probe.Exposure(0, 0, 0),
            reader_up=True, picture_check=True,
        )  # fmt: skip
        written = set(re.findall(r"^# TYPE (\S+) gauge$", text, re.MULTILINE))
        self.assertTrue(used, "the rules read no gateway metric")
        self.assertTrue(used <= written, used - written)

    def test_a_probe_pointed_at_a_public_address_refuses_to_run(self) -> None:
        arguments = [
            "--address", "8.8.8.8", "--port", "8443", "--unit", "x.service",
            "--output", "/nonexistent/out.prom",
        ]  # fmt: skip
        with contextlib.redirect_stderr(io.StringIO()) as captured:
            code = probe.main(arguments)
        self.assertEqual(code, 2)
        self.assertIn("not a private address", captured.getvalue())

    def test_the_textfile_is_written_whole_and_readable(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "storage_gateway.prom"
            target.write_text("old\n", encoding="utf-8")
            probe.write_atomically(target, "new\n")
            self.assertEqual(target.read_text(encoding="utf-8"), "new\n")
            self.assertEqual(target.stat().st_mode & 0o777, 0o644)
            self.assertEqual([p.name for p in Path(directory).iterdir()], ["storage_gateway.prom"])


if __name__ == "__main__":
    unittest.main()
