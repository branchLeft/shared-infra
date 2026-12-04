"""Unit tests that hold the role's files, tasks and probe to what the gateway's host must be.

The tests read the real files, never a copy. Each control a test names was run red on a
sabotaged copy and green on the file as shipped (the pull request records both). The checks that
look for a forbidden thing are first shown able to find it, on text made to hold it.

The gateway holds three secrets (the master secret, the real upstream key and the TLS key), and
none is a value here: each is a file the owner places and the unit waits for. The one promise
these tests guard above all is that the tenant port is reachable from one private address and
nowhere else, and that the probe reports it when that stops being true.
"""

import contextlib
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
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
REPO = ROLE.parents[2]
UNIT = ROLE / "files" / "storage-gateway.service"
PROBE_UNIT = ROLE / "files" / "storage-gateway-probe.service"
PROBE_TIMER = ROLE / "files" / "storage-gateway-probe.timer"
UNIT_ENV_TEMPLATE = ROLE / "templates" / "service.env.j2"
CONTAINER_ENV_TEMPLATE = ROLE / "templates" / "gateway.env.j2"
RULE_UNIT_TEMPLATE = ROLE / "templates" / "branchleft-sgw-listener-rule.service.j2"
RENDER_TS = REPO / "hetzner" / "monitoring" / "render.ts"
MEDIA_BUCKETS_TS = REPO / "hetzner" / "mediaBuckets.ts"
TENANTS_TS = REPO / "hetzner" / "tenants.ts"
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
    "Ask whether the spool volume is already a mount point",
    "Ask again whether the spool volume is a mount point",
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
GIB = 1024**3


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
    environment = jinja2.Environment(  # noqa: S701
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True
    )
    environment.filters.update(FilterModule().filters())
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


def inputs() -> dict[str, object]:
    """Return the facts the role derives on a host: the private address and the account's ids."""
    return {
        "storage_gateway_private_address": PRIVATE,
        "storage_gateway_uid": "997",
        "storage_gateway_gid": "996",
    }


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
    """The gateway unit runs on the host network behind the rule, and mounts three directories."""

    def test_the_shipped_unit_has_no_finding(self) -> None:
        self.assertEqual(unit_findings(UNIT.read_text(encoding="utf-8")), [])

    def test_the_check_finds_each_way_the_port_could_be_opened(self) -> None:
        text = UNIT.read_text(encoding="utf-8")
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

    def test_the_unit_waits_for_the_spool_to_be_a_mount_point(self) -> None:
        text = UNIT.read_text(encoding="utf-8")
        vars_ = role_vars()
        self.assertEqual(
            [line for line in text.splitlines() if line.startswith("ConditionPathIsMountPoint=")],
            [f"ConditionPathIsMountPoint={vars_['storage_gateway_spool_mount']}"],
        )

    def test_the_mounts_are_the_three_directories_and_the_keys_are_read_only(self) -> None:
        vars_ = role_vars()
        words = exec_start(UNIT.read_text(encoding="utf-8")).split()
        mounts = [words[i + 1] for i, w in enumerate(words[:-1]) if w == "--volume"]
        want = {
            f"{vars_['storage_gateway_keys_dir']}:{vars_['storage_gateway_keys_dir']}:ro",
            f"{vars_['storage_gateway_state_dir']}:{vars_['storage_gateway_state_dir']}:rw",
            f"{vars_['storage_gateway_spool_mount']}:{vars_['storage_gateway_spool_mount']}:rw",
        }
        self.assertEqual(set(mounts), want)
        self.assertEqual(len(mounts), 3)

    def test_the_spool_and_the_anchor_are_inside_the_mounted_volume(self) -> None:
        vars_ = role_vars()
        mount = str(vars_["storage_gateway_spool_mount"])
        for name in (
            "storage_gateway_spool_dir",
            "storage_gateway_anchor_dir",
            "storage_gateway_anchor_file",
        ):
            with self.subTest(name):
                self.assertTrue(str(vars_[name]).startswith(mount + "/"))
        # The store is on the system disk, outside the volume: restoring an old store does not
        # restore its anchor with it.
        self.assertFalse(str(vars_["storage_gateway_store_file"]).startswith(mount))

    def test_the_unit_uses_only_the_two_variables_the_environment_file_sets(self) -> None:
        used = set(re.findall(r"\$\{(\w+)\}", exec_start(UNIT.read_text(encoding="utf-8"))))
        rendered = render(UNIT_ENV_TEMPLATE.read_text(encoding="utf-8"), inputs())
        self.assertEqual(used, {"STORAGE_GATEWAY_IMAGE", "STORAGE_GATEWAY_USER"})
        self.assertTrue(used <= set(env_names(rendered)))

    def test_the_unit_names_the_registry_key_directory_the_pulls_use(self) -> None:
        self.assertIn(
            "Environment=DOCKER_CONFIG=/etc/branchleft/registry/docker",
            UNIT.read_text(encoding="utf-8"),
        )

    def test_the_probe_unit_runs_the_installed_program_with_the_same_port(self) -> None:
        text = PROBE_UNIT.read_text(encoding="utf-8")
        vars_ = role_vars()
        command = exec_start(text)
        self.assertIn(str(vars_["storage_gateway_probe_file"]), command)
        self.assertIn(f"--port {vars_['storage_gateway_port']}", command)
        self.assertIn(f"--output {vars_['storage_gateway_metrics_file']}", command)
        self.assertIn(f"--spool-dir {vars_['storage_gateway_spool_mount']}", command)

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
            f"{vars_['storage_gateway_client_address']} --port {vars_['storage_gateway_port']}"
        )
        lines = [
            line for line in text.splitlines() if line.startswith(("ExecStart=", "ExecReload="))
        ]
        self.assertEqual(lines, [f"ExecStart={want}", f"ExecReload={want}"])
        self.assertIn("Before=storage-gateway.service", text)
        self.assertNotIn("ExecStop=", text)

    def test_the_client_is_the_app_host_and_the_listen_address_is_the_reserved_one(self) -> None:
        plan = ADDRESS_PLAN_TS.read_text(encoding="utf-8")
        client = re.search(r"TENANTS_HOST_IPS = \{[^}]*appT1: '([0-9.]+)'", plan)
        reserved = re.search(r"TENANTS_RESERVED_HOST_IPS = \{[^}]*gwT1: '([0-9.]+)'", plan)
        self.assertIsNotNone(client)
        assert client is not None  # noqa: S101 - narrows the type
        self.assertEqual(role_vars()["storage_gateway_client_address"], client.group(1))
        if reserved is None:
            self.skipTest("the gateway host's address is not yet reserved in hetzner-host")
        self.assertEqual(PRIVATE, reserved.group(1))
        self.assertNotEqual(client.group(1), reserved.group(1))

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
        self.assertLess(
            rule, names.index("Hold the gateway to the state its files and spool ask for")
        )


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

    def test_the_concurrent_upload_limit_is_eight_and_the_spool_holds_that_many(self) -> None:
        values = self.values(render(CONTAINER_ENV_TEMPLATE.read_text(encoding="utf-8"), inputs()))
        slots = int(values["STORAGE_GATEWAY_MAX_CONCURRENT_UPLOADS"])
        self.assertEqual(slots, 8)
        tenants = TENANTS_TS.read_text(encoding="utf-8")
        spool = re.search(r"GW_T1_SPOOL_GB_DEFAULT = (\d+);", tenants)
        if spool is None:
            self.skipTest("the gateway host's spool size is not yet declared in hetzner/")
        # The worst case is every slot at the largest per-upload ceiling, 5 GiB.
        self.assertLessEqual(slots * 5 * GIB, int(spool.group(1)) * 10**9)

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
        return [
            task
            for name in ("main.yml", "_spool.yml", "_listener_rule.yml")
            for task in tasks(name)
        ]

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
                    self.assertIsInstance(arguments["argv"], list)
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

    def test_the_container_environment_file_hides_its_diff_and_the_other_shows_it(self) -> None:
        by_name = {str(task["name"]): task for task in tasks()}
        hidden = by_name["Write the container's environment file of paths and public values"]
        shown = by_name["Write the unit's environment file of public values"]
        self.assertIs(hidden["diff"], False)
        self.assertNotIn("diff", shown)

    def test_the_gateway_is_held_on_only_with_every_file_and_a_mounted_spool(self) -> None:
        by_name = {str(task["name"]): task for task in tasks()}
        run = cast(
            "dict[str, object]",
            by_name["Note whether the gateway is meant to run"]["ansible.builtin.set_fact"],
        )
        run_value = str(run["storage_gateway_run"])
        self.assertIn("storage_gateway_files_present", run_value)
        self.assertIn("storage_gateway_spool_mounted", run_value)
        hold = cast(
            "dict[str, object]",
            by_name["Hold the gateway to the state its files and spool ask for"][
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

    def test_the_spool_is_mounted_only_for_exactly_one_attached_volume(self) -> None:
        by_name = {str(task["name"]): task for task in tasks("_spool.yml")}
        mount = by_name["Mount the spool volume"]
        self.assertEqual(
            mount["when"],
            [
                "storage_gateway_volume_devices.files | length == 1",
                "storage_gateway_spool_before.rc != 0",
            ],
        )
        refusal = cast(
            "dict[str, object]",
            by_name["Refuse a host with more than one attached volume"]["ansible.builtin.assert"],
        )
        self.assertEqual(refusal["that"], ["storage_gateway_volume_devices.files | length <= 1"])
        arguments = cast("dict[str, object]", mount["ansible.posix.mount"])
        self.assertEqual(arguments["state"], "mounted")
        self.assertIn("nofail", str(role_vars()["storage_gateway_volume_options"]))

    def test_the_spool_and_anchor_are_made_only_once_the_volume_is_mounted(self) -> None:
        names = [str(task["name"]) for task in tasks("_spool.yml")]
        made = tasks("_spool.yml")[-1]
        self.assertIn("storage_gateway_spool_mounted", cast("list[str]", made["when"]))
        arguments = cast("dict[str, object]", made["ansible.builtin.file"])
        self.assertEqual(arguments["mode"], "0700")
        self.assertLess(
            names.index("Mount the spool volume"),
            names.index("Note whether the spool volume is mounted"),
        )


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
            spool_mounted=True,
        )
        names = re.findall(r"^# TYPE (\S+) gauge$", text, re.MULTILINE)
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(len(names), 8)
        self.assertTrue(all(name.startswith(probe.METRIC_PREFIX) for name in names))
        self.assertIn("branchleft_storage_gateway_probe_timestamp_seconds 1000", text)
        self.assertIn("branchleft_storage_gateway_up 1", text)
        self.assertIn("branchleft_storage_gateway_window_deadline_hits 2", text)
        self.assertIn("branchleft_storage_gateway_outside_reachable 0", text)
        self.assertTrue(text.endswith("\n"))

    def test_every_metric_the_rules_read_is_one_the_probe_writes(self) -> None:
        rules = RENDER_TS.read_text(encoding="utf-8")
        used = set(re.findall(r"branchleft_storage_gateway_\w+", rules))
        text = probe.render_metrics(
            now=0, up=False, counts=probe.LogCounts(0, 0, 0), exposure=probe.Exposure(0, 0, 0),
            spool_mounted=False,
        )  # fmt: skip
        written = set(re.findall(r"^# TYPE (\S+) gauge$", text, re.MULTILINE))
        self.assertTrue(used, "the rules read no gateway metric")
        self.assertTrue(used <= written, used - written)

    def test_a_probe_pointed_at_a_public_address_refuses_to_run(self) -> None:
        arguments = [
            "--address", "8.8.8.8", "--port", "8443", "--unit", "x.service",
            "--spool-dir", "/nonexistent", "--output", "/nonexistent/out.prom",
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
