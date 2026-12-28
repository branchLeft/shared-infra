"""Unit tests for the db_t1 role: what its rendered files and its tasks must say.

The role is proven on a host only by the gated apply. These tests hold the properties a
review would otherwise have to find by eye: no listener beyond the private address, one source
admitted to it, no root account reachable from another host, no call-home agent, the
configuration actually mounted, the deploy only ever on an empty host, and the owner-placed root
file never read or written.
Each one fails when the line it guards is removed (the sabotage record is in the pull
request). They need no network and no Docker.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import branchleft_dbt1_listener_rule as program
import jinja2
import yaml

ROLE = Path(__file__).resolve().parents[2]
ROOT = ROLE.parents[2]
VARS: dict[str, object] = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
DEFAULTS: dict[str, object] = yaml.safe_load(
    (ROLE / "defaults" / "main.yml").read_text(encoding="utf-8")
)
DEPLOY_SOURCE = (ROOT / "hetzner" / "provision" / "branchleft_deploy.py").read_text(
    encoding="utf-8"
)
DIGEST = "a" * 64
GOOD_IMAGE = f"ghcr.io/branchleft/percona-server@sha256:{DIGEST}"
# The digest the Percona image workflow pushed, scanned with no blocking finding and
# attested on the default branch of ghost-platform (run 43331723453, commit 1289eb507b95).
SCANNED_IMAGE = (
    "ghcr.io/branchleft/percona-server@sha256:"
    "20e400e5558480067f8d72610b27064efa97d260d51f9e86af60afb69fd93696"
)
ROOT_KEY = "MYSQL_ROOT_PASSWORD"


def mapping(value: object) -> dict[str, object]:
    """Return a mapping with text keys.

    Raises:
        TypeError: the value is not a mapping.
    """
    if not isinstance(value, dict):
        message = f"expected a mapping, got {type(value).__name__}"
        raise TypeError(message)
    return {str(key): item for key, item in value.items()}


def sequence(value: object) -> list[object]:
    """Return a list.

    Raises:
        TypeError: the value is not a list.
    """
    if not isinstance(value, list):
        message = f"expected a list, got {type(value).__name__}"
        raise TypeError(message)
    return list(value)


def text_var(name: str) -> str:
    """Return a text variable of the role's vars.

    Raises:
        TypeError: the variable is not text.
    """
    value = VARS[name]
    if not isinstance(value, str):
        message = f"{name} is not text"
        raise TypeError(message)
    return value


def render(template: str) -> str:
    """Render one of the role's templates with the role's own fixed values."""
    source = (ROLE / "templates" / template).read_text(encoding="utf-8")
    # Text files, not HTML: escaping would change what is rendered.
    environment = jinja2.Environment(  # noqa: S701
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True
    )
    return environment.from_string(source).render(**VARS)


def compose() -> dict[str, object]:
    """Return the rendered compose file as data.

    Raises:
        TypeError: the file is not a mapping.
    """
    loaded: object = yaml.safe_load(render("compose.yml.j2"))
    if not isinstance(loaded, dict):
        message = "the compose file is not a mapping"
        raise TypeError(message)
    return {str(key): value for key, value in loaded.items()}


def services() -> dict[str, dict[str, object]]:
    """Return the compose file's services, each as a mapping.

    Raises:
        AssertionError: the file holds a service other than mysql, the exporter and its account.
        TypeError: the services or a service is not a mapping.
    """
    found = compose()["services"]
    if not isinstance(found, dict) or sorted(found) != [
        "exporter-account",
        "mysql",
        "mysqld-exporter",
    ]:
        message = (
            "the compose file must hold the mysql, exporter-account and mysqld-exporter "
            "services and no other"
        )
        raise AssertionError(message)
    result: dict[str, dict[str, object]] = {}
    for name, service in found.items():
        if not isinstance(service, dict):
            message = f"the {name} service is not a mapping"
            raise TypeError(message)
        result[str(name)] = {str(key): value for key, value in service.items()}
    return result


def mysql_service() -> dict[str, object]:
    """Return the mysql service of the compose file."""
    return services()["mysql"]


def account_service() -> dict[str, object]:
    """Return the exporter-account service of the compose file."""
    return services()["exporter-account"]


def exporter_service() -> dict[str, object]:
    """Return the mysqld-exporter service of the compose file."""
    return services()["mysqld-exporter"]


def cnf_settings() -> dict[str, str]:
    """Return the key and value of every setting line of the rendered configuration."""
    settings: dict[str, str] = {}
    for line in render("branchleft.cnf.j2").splitlines():
        match = re.fullmatch(r"([a-z_-]+)\s*=\s*(\S+)", line.strip())
        if match:
            settings[match.group(1).replace("-", "_")] = match.group(2)
    return settings


def task_files() -> dict[str, list[dict[str, object]]]:
    """Return the tasks of each task file of the role.

    Raises:
        TypeError: a task file is not a list.
    """
    files: dict[str, list[dict[str, object]]] = {}
    # main.yml first: the order the role runs its files in.
    for path in sorted(
        (ROLE / "tasks").glob("*.yml"), key=lambda p: (p.name != "main.yml", p.name)
    ):
        loaded: object = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(loaded, list):
            message = f"{path.name} is not a list"
            raise TypeError(message)
        files[path.name] = [
            {str(key): value for key, value in task.items()}
            for task in loaded
            if isinstance(task, dict)
        ]
    return files


def all_tasks() -> list[dict[str, object]]:
    """Return every task of the role, in file order."""
    return [task for tasks in task_files().values() for task in tasks]


def task_named(fragment: str) -> dict[str, object]:
    """Return the one task whose name contains the fragment.

    Raises:
        AssertionError: there is not exactly one such task.
    """
    found = [task for task in all_tasks() if fragment in str(task.get("name"))]
    if len(found) != 1:
        message = f"expected one task named like {fragment!r}, found {len(found)}"
        raise AssertionError(message)
    return found[0]


def arguments_of(task: dict[str, object]) -> dict[str, object]:
    """Return the arguments a task gives its module."""
    return mapping(task[module_of(task)])


def module_of(task: dict[str, object]) -> str:
    """Return the fully qualified module a task calls.

    Raises:
        AssertionError: the task does not call exactly one builtin module.
    """
    names = [key for key in task if str(key).startswith("ansible.builtin.")]
    if len(names) != 1:
        message = f"task {task.get('name')!r} must call exactly one builtin module"
        raise AssertionError(message)
    return str(names[0])


class ComposeContract(unittest.TestCase):
    """The rendered compose file."""

    def test_the_image_comes_from_the_pin_and_is_never_a_literal(self) -> None:
        self.assertEqual(mysql_service()["image"], "${IMAGE}")

    def test_the_project_name_is_the_stack_name_the_deploy_program_looks_up(self) -> None:
        self.assertEqual(compose()["name"], VARS["db_t1_stack"])

    def test_root_is_created_for_localhost_only(self) -> None:
        # The Percona entrypoint creates root for every host when this is unset.
        environment = mapping(mysql_service()["environment"])
        self.assertEqual(environment.get("MYSQL_ROOT_HOST"), "localhost")

    def test_the_call_home_agent_is_switched_off(self) -> None:
        environment = mapping(mysql_service()["environment"])
        self.assertEqual(str(environment.get("PERCONA_TELEMETRY_DISABLE")), "1")

    def test_the_root_value_comes_from_the_unit_environment_and_fails_closed(self) -> None:
        environment = mapping(mysql_service()["environment"])
        value = str(environment[ROOT_KEY])
        self.assertTrue(value.startswith("${MYSQL_ROOT_PASSWORD:?"), value)
        self.assertNotIn("MYSQL_ROOT_PASSWORD_FILE", environment)

    def test_no_port_is_published_and_the_host_network_is_used(self) -> None:
        service = mysql_service()
        self.assertNotIn("ports", service)
        self.assertNotIn("expose", service)
        self.assertEqual(service["network_mode"], "host")

    def test_the_configuration_is_one_file_over_the_image_option_directory(self) -> None:
        volumes = sequence(mysql_service()["volumes"])
        self.assertIn("./conf.d/branchleft.cnf:/etc/my.cnf.d/branchleft.cnf:ro", volumes)
        # A directory mount would hide the image's own option files.
        self.assertNotIn(
            "/etc/my.cnf.d:", " ".join(str(v) for v in volumes).replace("/etc/my.cnf.d/", "")
        )

    def test_the_data_and_the_socket_are_mounted(self) -> None:
        volumes = sequence(mysql_service()["volumes"])
        self.assertIn("mysql-data:/var/lib/mysql", volumes)
        self.assertIn("./run/mysqld:/var/run/mysqld", volumes)
        self.assertIn("mysql-data", mapping(compose()["volumes"]))

    def test_the_database_gets_time_to_shut_down_cleanly(self) -> None:
        self.assertEqual(mysql_service()["stop_grace_period"], "2m")

    def test_the_health_check_is_a_real_query_that_reads_the_settings_back(self) -> None:
        health = mapping(mysql_service()["healthcheck"])
        test = sequence(health["test"])
        self.assertEqual(test[0], "CMD-SHELL")
        command = str(test[1])
        self.assertNotIn("mysqladmin", command)
        self.assertNotIn("ping", command)
        for needle in (
            "skip_networking = 0",
            f"@@version = '{VARS['db_t1_server_version']}'",
            f"@@global.server_id = {VARS['db_t1_server_id']}",
            f"@@global.bind_address = '{VARS['db_t1_private_address']}'",
            f"@@global.port = {VARS['db_t1_port']}",
            "@@global.gtid_mode = 'ON'",
            "@@global.enforce_gtid_consistency = 'ON'",
            "@@global.log_bin = 1",
            "@@global.binlog_format = 'ROW'",
            "@@global.require_secure_transport = 1",
            # The X protocol listens on every address, so the check reads it back as off.
            "NOT EXISTS (SELECT 1 FROM information_schema.PLUGINS WHERE PLUGIN_NAME = 'mysqlx'"
            " AND PLUGIN_STATUS = 'ACTIVE')",
        ):
            self.assertIn(needle, " ".join(command.split()))

    def test_the_health_check_never_carries_the_root_value_in_the_file(self) -> None:
        health = mapping(mysql_service()["healthcheck"])
        command = str(sequence(health["test"])[1])
        # Compose turns $$ into $, so the shell in the container expands it.
        self.assertIn('MYSQL_PWD="$$MYSQL_ROOT_PASSWORD"', command)
        self.assertNotIn("${MYSQL_ROOT_PASSWORD", command)
        self.assertNotIn("-p", command.replace("--protocol", ""))

    def test_the_health_check_has_a_start_period_for_the_first_initialisation(self) -> None:
        health = mapping(mysql_service()["healthcheck"])
        self.assertEqual(health["start_period"], "120s")


EXPORTER_IMAGE = re.compile(r"ghcr\.io/branchleft/mysqld-exporter@sha256:[0-9a-f]{64}")
TUNNEL_UNIT = ROOT / "hetzner" / "provision" / "branchleft-db-tunnel.service"


class ExporterContract(unittest.TestCase):
    """The metrics exporter beside the database."""

    def test_the_image_is_the_attested_one_pinned_by_digest(self) -> None:
        self.assertEqual(exporter_service()["image"], VARS["db_t1_exporter_image"])
        self.assertRegex(str(exporter_service()["image"]), EXPORTER_IMAGE.pattern)

    def test_the_exporter_listens_on_loopback_and_publishes_nothing(self) -> None:
        service = exporter_service()
        self.assertEqual(service["network_mode"], "host")
        self.assertNotIn("ports", service)
        self.assertNotIn("expose", service)
        listen = [
            str(argument).split("=", 1)[1]
            for argument in sequence(service["command"])
            if str(argument).startswith("--web.listen-address=")
        ]
        self.assertEqual(listen, [f"127.0.0.1:{VARS['db_t1_exporter_metrics_port']}"])

    def test_the_port_is_the_one_the_replica_tunnel_forwards(self) -> None:
        unit = TUNNEL_UNIT.read_text(encoding="utf-8")
        forward = re.search(r"-L \$\{DB_TUNNEL_SOURCE_ADDRESS\}:\d+:127\.0\.0\.1:(\d+)", unit)
        self.assertIsNotNone(forward)
        assert forward is not None  # noqa: S101 - narrows the type for the line below
        self.assertEqual(int(forward.group(1)), VARS["db_t1_exporter_metrics_port"])

    def test_the_credentials_are_a_read_only_file_that_must_already_exist(self) -> None:
        mounts = [
            mapping(volume)
            for volume in sequence(exporter_service()["volumes"])
            if isinstance(volume, dict)
        ]
        self.assertEqual(len(mounts), 1)
        mount = mounts[0]
        self.assertEqual(mount["source"], VARS["db_t1_exporter_cnf_path"])
        self.assertEqual(mount["target"], "/etc/mysqld-exporter/.my.cnf")
        self.assertIs(mount["read_only"], True)
        self.assertIs(mapping(mount["bind"])["create_host_path"], False)

    def test_no_credential_is_in_the_environment_or_the_command(self) -> None:
        service = exporter_service()
        self.assertNotIn("environment", service)
        for argument in sequence(service["command"]):
            self.assertNotRegex(str(argument).lower(), "password|pwd")

    def test_it_starts_only_once_the_database_is_healthy_and_is_judged_on_mysql_up(self) -> None:
        service = exporter_service()
        # The exporter's health check needs the account, so it starts only after the account
        # service says the exporter can log in.
        self.assertEqual(
            mapping(service["depends_on"]),
            {
                "mysql": {"condition": "service_healthy"},
                "exporter-account": {"condition": "service_healthy"},
            },
        )
        command = str(sequence(mapping(service["healthcheck"])["test"])[1])
        self.assertIn('grep -qx "mysql_up 1"', command)
        self.assertIn(f"127.0.0.1:{VARS['db_t1_exporter_metrics_port']}", command)

    def test_the_exporter_file_is_not_one_this_role_writes_or_reads(self) -> None:
        path = str(VARS["db_t1_exporter_cnf_path"])
        for tasks in task_files().values():
            self.assertNotIn(path, str(tasks))
        self.assertNotIn(path, str(DEFAULTS))


class ExporterAccountContract(unittest.TestCase):
    """The service that makes the exporter's account, so the first deploy needs no hand step."""

    def test_it_runs_the_database_image_from_the_pin_never_a_literal(self) -> None:
        self.assertEqual(account_service()["image"], "${IMAGE}")

    def test_it_runs_as_the_user_that_can_read_the_closed_credentials_file(self) -> None:
        uid = VARS["db_t1_exporter_uid"]
        self.assertEqual(uid, 65534)
        self.assertEqual(account_service()["user"], f"{uid}:{uid}")

    def test_it_has_no_network_and_publishes_nothing(self) -> None:
        service = account_service()
        self.assertEqual(service["network_mode"], "none")
        self.assertNotIn("ports", service)
        self.assertNotIn("expose", service)

    def test_it_is_started_after_the_database_is_healthy_and_is_judged_on_a_real_login(
        self,
    ) -> None:
        service = account_service()
        self.assertEqual(
            mapping(service["depends_on"]), {"mysql": {"condition": "service_healthy"}}
        )
        target = str(VARS["db_t1_exporter_account_script_target"])
        self.assertEqual(
            mapping(service["healthcheck"])["test"], ["CMD", "/bin/sh", target, "check"]
        )
        self.assertEqual(service["entrypoint"], ["/bin/sh", target, "serve"])

    def test_it_mounts_the_program_and_the_credentials_read_only_and_by_name(self) -> None:
        mounts = {
            str(mapping(volume)["source"]): mapping(volume)
            for volume in sequence(account_service()["volumes"])
            if isinstance(volume, dict)
        }
        for source, target in (
            (
                VARS["db_t1_exporter_account_script_path"],
                VARS["db_t1_exporter_account_script_target"],
            ),
            (VARS["db_t1_exporter_cnf_path"], "/etc/mysqld-exporter/.my.cnf"),
        ):
            with self.subTest(str(source)):
                mount = mounts[str(source)]
                self.assertEqual(mount["target"], target)
                self.assertIs(mount["read_only"], True)
                self.assertIs(mapping(mount["bind"])["create_host_path"], False)
        self.assertIn("./run/mysqld:/var/run/mysqld", sequence(account_service()["volumes"]))

    def test_the_only_environment_is_the_root_value_from_the_units_file_failing_closed(
        self,
    ) -> None:
        environment = mapping(account_service()["environment"])
        self.assertEqual(list(environment), [ROOT_KEY])
        self.assertRegex(str(environment[ROOT_KEY]), r"^\$\{MYSQL_ROOT_PASSWORD:\?[^}]+\}$")

    def test_the_credentials_file_is_not_read_or_written_by_a_task(self) -> None:
        # The program reads it inside the container. A task that copied it would put the value
        # in a second place on the host and in a result.
        text = yaml.safe_dump(all_tasks())
        self.assertNotIn(str(VARS["db_t1_exporter_cnf_path"]), text)

    def test_the_program_is_delivered_before_the_deploy_reads_the_compose_file(self) -> None:
        main = [str(task.get("name")) for task in task_files()["main.yml"]]
        deliver = main.index(
            "Deliver the program that makes the exporter's account in the database"
        )
        self.assertLess(
            deliver, main.index("Pin the image and start the stack once, on an empty host")
        )
        arguments = arguments_of(task_named("Deliver the program that makes the exporter's"))
        self.assertEqual(arguments["src"], "{{ db_t1_exporter_account_script_src }}")
        self.assertEqual(arguments["dest"], "{{ db_t1_exporter_account_script_path }}")
        self.assertEqual(
            (arguments["owner"], arguments["group"], arguments["mode"]), ("root", "root", "0644")
        )
        self.assertTrue((ROLE / "files" / str(VARS["db_t1_exporter_account_script_src"])).is_file())


class LogRetentionContract(unittest.TestCase):
    """Each container's log is bounded in size and rotated, never left to grow."""

    def test_every_service_keeps_three_files_of_ten_megabytes(self) -> None:
        for name, service in services().items():
            with self.subTest(name):
                logging = mapping(service["logging"])
                self.assertEqual(logging["driver"], "json-file")
                self.assertEqual(mapping(logging["options"]), {"max-size": "10m", "max-file": "3"})


class ConfigurationContract(unittest.TestCase):
    """The rendered MySQL configuration."""

    def test_the_server_listens_on_the_private_address_only(self) -> None:
        settings = cnf_settings()
        self.assertEqual(settings["bind_address"], "10.20.1.200")
        self.assertEqual(settings["bind_address"], VARS["db_t1_private_address"])
        self.assertEqual(settings["port"], str(VARS["db_t1_port"]))
        rendered = render("branchleft.cnf.j2")
        # Neither a wildcard nor loopback, and no second bind line that could widen the first.
        for wildcard in ("0.0.0.0", "*", "::"):  # noqa: S104
            self.assertNotIn(f"bind-address = {wildcard}", rendered)
        self.assertEqual(len(re.findall(r"^bind[-_]address\b", rendered, re.MULTILINE)), 1)

    def test_the_x_protocol_listener_is_off(self) -> None:
        # It listens on every address whatever bind-address says.
        self.assertEqual(cnf_settings()["mysqlx"], "OFF")

    def test_gtid_mode_and_the_binary_log_are_on_from_the_first_start(self) -> None:
        settings = cnf_settings()
        self.assertEqual(settings["gtid_mode"], "ON")
        self.assertEqual(settings["enforce_gtid_consistency"], "ON")
        self.assertEqual(settings["log_bin"], "mysql-bin")
        self.assertEqual(settings["binlog_format"], "ROW")
        self.assertEqual(settings["sync_binlog"], "1")

    def test_the_server_id_is_the_pinned_one(self) -> None:
        self.assertEqual(cnf_settings()["server_id"], str(VARS["db_t1_server_id"]))

    def test_transport_security_and_the_character_set_match_the_proof(self) -> None:
        settings = cnf_settings()
        self.assertEqual(settings["require_secure_transport"], "ON")
        self.assertEqual(settings["character_set_server"], "utf8mb4")
        self.assertEqual(settings["collation_server"], "utf8mb4_unicode_ci")

    def test_the_socket_is_where_the_bind_mount_and_the_health_check_expect(self) -> None:
        self.assertEqual(cnf_settings()["socket"], "/var/run/mysqld/mysqld.sock")
        health = mapping(mysql_service()["healthcheck"])
        command = str(sequence(health["test"])[1])
        self.assertIn("--socket=/var/run/mysqld/mysqld.sock", command)


class PinsAndNames(unittest.TestCase):
    """The values that must agree with the deploy program and with the other checks."""

    def test_the_stack_name_is_one_the_deploy_program_accepts(self) -> None:
        match = re.search(r'^STACK_NAME = re\.compile\(r"([^"]+)"\)', DEPLOY_SOURCE, re.MULTILINE)
        self.assertIsNotNone(match)
        self.assertRegex(text_var("db_t1_stack"), match.group(1) if match else "")

    def test_the_paths_are_the_ones_the_deploy_program_builds(self) -> None:
        stack = text_var("db_t1_stack")
        self.assertIn('CONFIG_DIR = "/etc/branchleft"', DEPLOY_SOURCE)
        self.assertIn('STACK_DIR = "/opt/branchleft"', DEPLOY_SOURCE)
        self.assertEqual(VARS["db_t1_image_env_path"], f"/etc/branchleft/{stack}.image.env")
        self.assertEqual(VARS["db_t1_compose_path"], f"/opt/branchleft/{stack}/compose.yml")
        self.assertEqual(VARS["db_t1_secrets_path"], f"/etc/branchleft/{stack}.env")
        self.assertEqual(VARS["db_t1_unit"], f"branchleft-compose@{stack}.service")

    def test_the_pin_line_is_the_one_the_deploy_program_writes(self) -> None:
        self.assertIn('handle.write(f"IMAGE={image}\\n")', DEPLOY_SOURCE)
        self.assertEqual(VARS["db_t1_image_env_prefix"], "IMAGE=")

    def test_the_deploy_program_path_is_the_installed_wrapper(self) -> None:
        self.assertEqual(VARS["db_t1_deploy_program"], "/usr/local/sbin/branchleft-deploy")

    def test_the_version_is_the_one_the_proof_measured(self) -> None:
        self.assertEqual(VARS["db_t1_server_version"], "8.0.46-37")

    def test_the_default_is_the_one_scanned_and_attested_digest_and_nothing_else(self) -> None:
        self.assertEqual(DEFAULTS, {"db_t1_image": SCANNED_IMAGE})
        self.assertRegex(SCANNED_IMAGE, text_var("db_t1_image_pattern"))

    def test_the_image_is_in_the_deploy_programs_register_with_the_workflow_that_signs_it(
        self,
    ) -> None:
        image = DEFAULTS["db_t1_image"]
        self.assertIsInstance(image, str)
        name = str(image).partition("@")[0]
        # The deploy program verifies only an image whose name is in its register; a name
        # outside it is pinned unverified. So the name must be there, against this signer.
        register = re.search(
            r"^ATTESTED_IMAGES: dict\[str, str\] = \{(?P<body>.*?)^\}", DEPLOY_SOURCE, re.M | re.S
        )
        self.assertIsNotNone(register)
        body = register.group("body") if register else ""
        self.assertIn(
            f'"{name}": f"{{ATTESTED_REPO}}/.github/workflows/percona-image.yml"',
            body,
        )

    def test_the_other_compose_names_cover_the_files_compose_also_reads(self) -> None:
        names = sequence(VARS["db_t1_other_compose_names"])
        for name in (
            "compose.yaml",
            "docker-compose.yml",
            "compose.override.yml",
            "docker-compose.override.yaml",
            ".env",
        ):
            self.assertIn(name, names)

    def test_no_path_of_this_role_is_a_path_of_the_other_database_role(self) -> None:
        other = yaml.safe_load(
            (ROLE.parent / "db1_stack" / "vars" / "main.yml").read_text(encoding="utf-8")
        )
        mine = {
            v for k, v in VARS.items() if k.endswith(("_path", "_directory")) and isinstance(v, str)
        }
        theirs = {v for v in other.values() if isinstance(v, str) and v.startswith("/")}
        shared = {"/etc/branchleft", "/opt/branchleft", "/run/systemd/system"}
        self.assertEqual((mine & theirs) - shared, set())


class ImagePattern(unittest.TestCase):
    """The shape of the one input."""

    def accepts(self, image: str) -> bool:
        return re.match(text_var("db_t1_image_pattern"), image) is not None

    def test_a_digest_in_the_organisation_registry_is_accepted(self) -> None:
        self.assertTrue(self.accepts(GOOD_IMAGE))
        self.assertTrue(self.accepts(f"ghcr.io/branchleft/a/b-c.d@sha256:{DIGEST}"))

    def test_everything_else_is_refused(self) -> None:
        for image in (
            "ghcr.io/branchleft/percona-server:8.0",
            f"ghcr.io/branchleft/percona-server:8.0@sha256:{DIGEST}",
            f"percona/percona-server@sha256:{DIGEST}",
            f"docker.io/branchleft/percona-server@sha256:{DIGEST}",
            f"ghcr.io/other/percona-server@sha256:{DIGEST}",
            f"ghcr.io/branchleft/Percona@sha256:{DIGEST}",
            f"ghcr.io/branchleft/percona-server@sha256:{DIGEST[:-1]}",
            f"ghcr.io/branchleft/percona-server@sha256:{DIGEST.upper()}",
            f"ghcr.io/branchleft/percona-server@sha256:{DIGEST}\n",
            f"ghcr.io/branchleft/percona-server@sha256:{DIGEST} x",
            f"ghcr.io/branchleft/../x@sha256:{DIGEST}",
        ):
            with self.subTest(image=image):
                self.assertFalse(self.accepts(image))


class SecretFileShape(unittest.TestCase):
    """The two line patterns, applied to one line at a time the way lineinfile applies them."""

    good = ROOT_KEY + "=" + "A1b2" * 8

    def expected(self, line: str) -> bool:
        return re.search(text_var("db_t1_secret_line_pattern"), line) is not None

    def stray(self, line: str) -> bool:
        return re.search(text_var("db_t1_secret_stray_pattern"), line) is not None

    def test_the_expected_line_is_accepted_and_is_not_stray(self) -> None:
        for line in (self.good, self.good + "\n", ROOT_KEY + "=" + "z" * 128 + "\n"):
            with self.subTest(line=line):
                self.assertTrue(self.expected(line))
                self.assertFalse(self.stray(line))

    def test_a_line_that_would_break_the_first_start_is_not_expected(self) -> None:
        for line in (
            ROOT_KEY + "=" + "a" * 31,
            ROOT_KEY + "=" + "a" * 129,
            ROOT_KEY + "=" + "a" * 31 + "'",
            ROOT_KEY + '="' + "a" * 32 + '"',
            ROOT_KEY + "=" + "a" * 31 + "$",
            ROOT_KEY + "=" + "a" * 31 + " ",
            ROOT_KEY + "=" + "a" * 32 + "\r\n",
            " " + self.good,
            "export " + self.good,
        ):
            with self.subTest(line=line):
                self.assertFalse(self.expected(line))
                self.assertTrue(self.stray(line))

    def test_a_line_that_could_override_the_pin_is_stray(self) -> None:
        for line in (
            f"IMAGE=ghcr.io/branchleft/x@sha256:{DIGEST}\n",
            f"  IMAGE=ghcr.io/branchleft/x@sha256:{DIGEST}\n",
            "COMPOSE_FILE=other.yml\n",
            "# a comment\n",
        ):
            with self.subTest(line=line):
                self.assertTrue(self.stray(line))

    def test_a_blank_line_is_not_stray(self) -> None:
        for line in ("\n", "   \n", ""):
            with self.subTest(line=line):
                self.assertFalse(self.stray(line))


class TaskContract(unittest.TestCase):
    """The tasks: what they may call, in what order, and under what condition."""

    def test_the_role_installs_no_package_and_runs_no_shell_and_no_docker(self) -> None:
        allowed = {
            "ansible.builtin.assert",
            "ansible.builtin.command",
            "ansible.builtin.copy",
            "ansible.builtin.debug",
            "ansible.builtin.file",
            "ansible.builtin.include_tasks",
            "ansible.builtin.lineinfile",
            "ansible.builtin.set_fact",
            "ansible.builtin.slurp",
            "ansible.builtin.stat",
            "ansible.builtin.systemd_service",
            "ansible.builtin.template",
        }
        self.assertEqual({module_of(task) for task in all_tasks()} - allowed, set())
        text = yaml.safe_dump(all_tasks())
        for word in ("ansible.builtin.shell", "docker compose", "sudo", "become"):
            self.assertNotIn(word, text)

    def test_the_only_commands_of_the_pin_are_the_check_mode_report_and_the_deploy(self) -> None:
        commands = [
            task
            for task in task_files()["_pin.yml"]
            if module_of(task) == "ansible.builtin.command"
        ]
        self.assertEqual(len(commands), 2)
        report, deploy = commands
        self.assertEqual(report["ansible.builtin.command"], {"argv": ["true"]})
        self.assertIs(report["check_mode"], False)
        self.assertEqual(report["when"], ["ansible_check_mode", "db_t1_deploy_needed | bool"])
        self.assertNotIn("check_mode", deploy)
        self.assertEqual(
            deploy["ansible.builtin.command"],
            {
                "argv": [
                    "{{ db_t1_deploy_program }}",
                    "{{ db_t1_stack }}",
                    "{{ db_t1_image }}",
                ]
            },
        )

    def test_the_pin_is_compared_with_a_real_line_break_not_a_backslash_and_n(self) -> None:
        # Inside an Ansible expression a backslash and n are two characters, so a pin that
        # was written correctly would never match and the role would refuse its own pin.
        for path in sorted((ROLE / "tasks").glob("*.yml")):
            self.assertNotIn("\\n", path.read_text(encoding="utf-8"), path.name)
        self.assertEqual(VARS["db_t1_line_end"], "\n")
        fact = task_named("Work out what the pin and the data directory say")
        self.assertIn("db_t1_image_env_prefix ~ db_t1_image ~ db_t1_line_end", str(fact))

    def test_the_deploy_runs_only_when_an_image_is_given_and_no_pin_exists(self) -> None:
        deploy = task_named("Pin the image to the stack and start it")
        self.assertEqual(deploy["when"], "db_t1_deploy_needed | bool")
        fact = task_named("Work out whether the image is to be deployed")
        text = str(fact["ansible.builtin.set_fact"])
        self.assertIn('db_t1_image != ""', text)
        self.assertIn("not (db_t1_pin_present | bool)", text)

    def test_the_refusals_come_before_the_deploy(self) -> None:
        names = [str(task.get("name")) for task in task_files()["_pin.yml"]]
        deploy = next(i for i, n in enumerate(names) if n.startswith("Pin the image to the stack"))
        for fragment in (
            "Refuse to replace the image of a database that was already deployed",
            "Refuse to deploy over a data directory that has no pin",
            "Refuse a root file that is absent",
            "Refuse a root file whose lines are not the one expected line",
        ):
            index = next(i for i, n in enumerate(names) if n.startswith(fragment))
            self.assertLess(index, deploy, fragment)

    def test_a_pin_that_differs_is_refused_not_replaced(self) -> None:
        refusal = task_named("Refuse to replace the image of a database that was already deployed")
        self.assertEqual(
            arguments_of(refusal)["that"],
            ["db_t1_image == '' or not (db_t1_pin_present | bool) or (db_t1_pin_matches | bool)"],
        )

    def test_initialised_data_without_a_pin_is_refused(self) -> None:
        refusal = task_named("Refuse to deploy over a data directory that has no pin")
        expected = (
            "db_t1_image == '' or (db_t1_pin_present | bool) or not (db_t1_data_initialised | bool)"
        )
        self.assertEqual(arguments_of(refusal)["that"], [expected])

    def test_the_role_never_writes_the_pin_or_the_root_file(self) -> None:
        protected = {VARS["db_t1_image_env_path"], VARS["db_t1_secrets_path"]}
        variables = {"{{ db_t1_image_env_path }}", "{{ db_t1_secrets_path }}"}
        for task in all_tasks():
            module = module_of(task)
            arguments = task[module]
            if not isinstance(arguments, dict):
                continue
            target = arguments.get("dest", arguments.get("path"))
            if module in {"ansible.builtin.template", "ansible.builtin.file"}:
                self.assertNotIn(target, protected | variables, task["name"])
            if module == "ansible.builtin.lineinfile":
                self.assertEqual(arguments["state"], "absent", task["name"])
                self.assertIs(task["check_mode"], True, task["name"])

    def test_every_task_that_looks_into_the_root_file_hides_its_output_and_diff(self) -> None:
        for task in all_tasks():
            if module_of(task) != "ansible.builtin.lineinfile":
                continue
            self.assertIs(task["no_log"], True, task["name"])
            self.assertIs(task["diff"], False, task["name"])

    def test_the_root_file_is_only_looked_at_when_a_deploy_is_due(self) -> None:
        for task in all_tasks():
            text = str(task)
            if "db_t1_secrets_" in text and "set_fact" not in text:
                self.assertEqual(task.get("when"), "db_t1_deploy_needed | bool", task["name"])

    def test_the_stat_of_the_root_file_does_not_follow_a_link(self) -> None:
        task = task_named("Look at the root file the unit reads")
        self.assertIs(arguments_of(task)["follow"], False)
        self.assertIs(arguments_of(task)["get_checksum"], False)

    def test_the_root_file_must_be_closed_and_owned_by_root(self) -> None:
        task = task_named("Refuse a root file that is absent")
        that = sequence(arguments_of(task)["that"])
        for condition in (
            "db_t1_secrets_stat.stat.isreg",
            "db_t1_secrets_stat.stat.uid == db_t1_root_user_id",
            "db_t1_secrets_stat.stat.gid == db_t1_root_group_id",
            "db_t1_secrets_stat.stat.mode == db_t1_secret_file_mode",
        ):
            self.assertIn(condition, that)
        self.assertEqual(VARS["db_t1_secret_file_mode"], "0600")
        self.assertEqual((VARS["db_t1_root_user_id"], VARS["db_t1_root_group_id"]), (0, 0))

    def test_the_compose_file_is_rendered_with_its_diff_hidden(self) -> None:
        task = task_named("Render the compose file the deploy program reads")
        self.assertIs(task["diff"], False)

    def test_a_second_compose_file_is_refused(self) -> None:
        task = task_named("Refuse a second compose file or a compose environment file")
        self.assertEqual(
            arguments_of(task)["that"],
            ["db_t1_other_compose_files.results | selectattr('stat.exists') | list | length == 0"],
        )

    def test_the_socket_directory_belongs_to_the_container_user(self) -> None:
        task = task_named("Create the socket directory")
        arguments = arguments_of(task)
        self.assertEqual(arguments["owner"], "{{ db_t1_container_uid }}")
        self.assertEqual(arguments["mode"], "0755")
        self.assertEqual(VARS["db_t1_container_uid"], 1001)

    def test_the_unit_is_enabled_and_not_started(self) -> None:
        task = task_named("Enable the stack's unit")
        arguments = arguments_of(task)
        self.assertEqual(set(arguments), {"name", "enabled"})
        self.assertIs(arguments["enabled"], True)

    def test_the_image_input_is_checked_before_anything_changes(self) -> None:
        first = all_tasks()[0]
        self.assertEqual(first["ansible.builtin.include_tasks"], "_inputs.yml")
        refusal = task_files()["_inputs.yml"][0]
        self.assertIn("db_t1_image_pattern", str(refusal))


def address_plan() -> dict[str, str]:
    """Return the tenants network's host addresses from hetzner-host/addressPlan.ts.

    Raises:
        AssertionError: the block is not in the file.
    """
    plan = (ROOT / "hetzner-host" / "addressPlan.ts").read_text(encoding="utf-8")
    block = re.search(r"TENANTS_HOST_IPS = \{(.*?)\}", plan, re.DOTALL)
    if block is None:
        message = "TENANTS_HOST_IPS is not in hetzner-host/addressPlan.ts"
        raise AssertionError(message)
    return dict(re.findall(r"(\w+): '([0-9.]+)'", block.group(1)))


ROLE_FILES = [
    path
    for path in sorted(ROLE.rglob("*"))
    if path.is_file()
    and "tests" not in path.relative_to(ROLE).parts
    and "molecule" not in path.relative_to(ROLE).parts
    and not any(
        part.startswith(".") or part == "__pycache__" for part in path.relative_to(ROLE).parts
    )
]
# The words of a registry login. Only the README may name them, to say they are gone.
AUTH_WORDS = (
    "db_t1_registry",
    "registry_key",
    "registry key",
    "/etc/branchleft/registry",
    "DOCKER_CONFIG",
    "config.json",
    "ghcr-read-key",
    "read:packages",
    "ghp_",
    "docker login",
)


class NoRegistryAuthContract(unittest.TestCase):
    """The image is pulled anonymously by digest: no login, key, path or input remains."""

    SPEC = yaml.safe_load((ROLE / "meta" / "argument_specs.yml").read_text(encoding="utf-8"))

    def test_the_role_names_no_registry_login_in_any_file_but_its_readme(self) -> None:
        for path in ROLE_FILES:
            if path.name == "README.md":
                continue
            text = path.read_text(encoding="utf-8")
            for word in AUTH_WORDS:
                with self.subTest(file=str(path.relative_to(ROLE)), word=word):
                    self.assertNotIn(word.lower(), text.lower())

    def test_the_task_file_that_wrote_the_key_is_gone(self) -> None:
        self.assertFalse((ROLE / "tasks" / "_registry_key.yml").exists())
        for task in all_tasks():
            self.assertNotIn("registry key", str(task).lower(), task["name"])
            self.assertNotIn("registry read", str(task).lower(), task["name"])

    def test_the_one_input_is_the_image(self) -> None:
        options = mapping(mapping(mapping(self.SPEC["argument_specs"])["main"])["options"])
        self.assertEqual(set(options), {"db_t1_image"})

    def test_no_default_or_var_is_a_registry_input(self) -> None:
        for name in (*DEFAULTS, *VARS):
            self.assertNotIn("registry", name)

    def test_the_only_digest_pinned_images_are_the_two_public_ones(self) -> None:
        pinned = set()
        for path in ROLE_FILES:
            if path.name != "README.md":
                text = path.read_text(encoding="utf-8")
                pinned |= set(re.findall(r"[a-z0-9./-]+(?=@sha256:[0-9a-f]{64})", text))
        self.assertEqual(
            pinned,
            {"ghcr.io/branchleft/percona-server", "ghcr.io/branchleft/mysqld-exporter"},
        )

    def test_the_readme_says_the_package_must_be_public_before_the_first_apply(self) -> None:
        text = " ".join((ROLE / "README.md").read_text(encoding="utf-8").split())
        self.assertIn("The package must be public before the first apply", text)
        self.assertIn("no login", text)


class ListenerRuleContract(unittest.TestCase):
    """The host firewall rule that admits the application host to the database, and its order."""

    def test_the_addresses_are_the_address_plans_for_db_t1_and_app_t1(self) -> None:
        plan = address_plan()
        self.assertEqual(VARS["db_t1_private_address"], plan["dbT1"])
        self.assertEqual(VARS["db_t1_client_address"], plan["appT1"])
        self.assertNotEqual(VARS["db_t1_private_address"], VARS["db_t1_client_address"])

    def test_no_template_writes_an_address_of_its_own(self) -> None:
        for path in sorted((ROLE / "templates").glob("*.j2")):
            self.assertNotRegex(path.read_text(encoding="utf-8"), r"10\.20\.\d", path.name)

    def test_the_port_is_one_value_in_the_server_the_check_and_the_rule(self) -> None:
        self.assertEqual(VARS["db_t1_port"], 3306)
        self.assertEqual(cnf_settings()["port"], "3306")
        self.assertIn("@@global.port = 3306", " ".join(render("compose.yml.j2").split()))
        self.assertIn("--port 3306", render("branchleft-dbt1-listener-rule.service.j2"))

    def test_the_x_protocol_and_the_exporter_stay_off_the_private_address(self) -> None:
        # The X protocol (33060) is off, and the exporter's port is not the database port.
        self.assertEqual(cnf_settings()["mysqlx"], "OFF")
        self.assertEqual(VARS["db_t1_exporter_listen_address"], "127.0.0.1")
        self.assertNotEqual(VARS["db_t1_exporter_metrics_port"], VARS["db_t1_port"])

    def test_the_program_and_the_role_agree_on_the_chain_and_the_probe_status(self) -> None:
        self.assertEqual(VARS["db_t1_rule_chain"], program.CHAIN)
        self.assertEqual(VARS["db_t1_rule_probe_differs_status"], program.CHECK_DIFFERS_STATUS)
        self.assertEqual(
            VARS["db_t1_rule_program_dest"], "/usr/local/sbin/branchleft-dbt1-listener-rule"
        )
        self.assertEqual(VARS["db_t1_rule_program_src"], "branchleft_dbt1_listener_rule.py")
        self.assertTrue((ROLE / "files" / text_var("db_t1_rule_program_src")).is_file())

    def test_the_unit_runs_the_program_with_the_one_source_and_the_port_at_boot_and_on_reload(
        self,
    ) -> None:
        unit = render("branchleft-dbt1-listener-rule.service.j2")
        command = (
            f"{VARS['db_t1_rule_program_dest']} --allow-source {VARS['db_t1_client_address']}"
            f" --self-address {VARS['db_t1_private_address']} --port {VARS['db_t1_port']}"
        )
        self.assertIn(f"\nExecStart={command}\n", unit)
        self.assertIn(f"\nExecReload={command}\n", unit)
        self.assertIn("\nType=oneshot\n", unit)
        self.assertIn("\nRemainAfterExit=yes\n", unit)
        # The program retries five times; the unit bounds the whole run.
        self.assertIn("\nTimeoutStartSec=300\n", unit)
        self.assertEqual(program.ATTEMPTS, 5)
        self.assertIn("\nWantedBy=multi-user.target\n", unit)
        # Stopping the unit must leave the rule in place.
        self.assertNotRegex(unit, r"(?m)^ExecStop")

    def test_the_unit_is_before_docker_and_the_drop_in_makes_docker_require_and_follow_it(
        self,
    ) -> None:
        unit = render("branchleft-dbt1-listener-rule.service.j2")
        self.assertIn(f"\nBefore={VARS['db_t1_rule_docker_unit_name']}\n", unit)
        self.assertEqual(VARS["db_t1_rule_docker_unit_name"], "docker.service")
        dropin = render("branchleft-dbt1-listener-rule-docker.conf.j2")
        name = VARS["db_t1_rule_unit_name"]
        self.assertIn(f"\nRequires={name}\n", dropin)
        self.assertIn(f"\nAfter={name}\n", dropin)
        self.assertIn("\n[Unit]\n", dropin)
        dropin_dest = text_var("db_t1_rule_docker_dropin_dest")
        self.assertEqual(Path(dropin_dest).parent, Path("/etc/systemd/system/docker.service.d"))
        self.assertEqual(
            VARS["db_t1_rule_docker_dropin_dir"], "/etc/systemd/system/docker.service.d"
        )
        self.assertTrue(text_var("db_t1_rule_docker_dropin_dest").endswith(".conf"))
        self.assertEqual(
            VARS["db_t1_rule_unit_dest"], f"/etc/systemd/system/{VARS['db_t1_rule_unit_name']}"
        )

    def test_the_rule_unit_is_never_restarted_because_docker_requires_it(self) -> None:
        # A restart of a required unit restarts the unit that requires it: Docker, and the database.
        for task in all_tasks():
            if module_of(task) == "ansible.builtin.systemd_service":
                self.assertNotEqual(arguments_of(task).get("state"), "restarted", task["name"])
        reload_task = task_named(
            "Load the database port rule when the files or the loaded rule changed"
        )
        self.assertEqual(arguments_of(reload_task)["state"], "reloaded")
        self.assertEqual(arguments_of(reload_task)["name"], "{{ db_t1_rule_unit_name }}")

    def test_the_program_is_installed_root_owned_and_not_writable_by_others(self) -> None:
        task = task_named("Install the database port rule program")
        arguments = arguments_of(task)
        self.assertEqual(arguments["mode"], "0755")
        self.assertEqual(arguments["owner"], "{{ db_t1_root_user_id }}")
        self.assertEqual(arguments["group"], "{{ db_t1_root_group_id }}")
        self.assertEqual(arguments["dest"], "{{ db_t1_rule_program_dest }}")
        self.assertEqual((VARS["db_t1_root_user_id"], VARS["db_t1_root_group_id"]), (0, 0))
        self.assertEqual(
            (ROLE / "files" / text_var("db_t1_rule_program_src")).read_bytes()[:21],
            b"#!/usr/bin/python3 -I",
        )

    def test_the_rule_is_loaded_after_the_configuration_and_before_the_deploy(self) -> None:
        main = task_files()["main.yml"]
        includes = [
            str(task.get("ansible.builtin.include_tasks"))
            for task in main
            if "ansible.builtin.include_tasks" in task
        ]
        self.assertLess(includes.index("_listener_rule.yml"), includes.index("_pin.yml"))
        names = [str(task.get("name")) for task in main]
        rendered = next(
            i for i, n in enumerate(names) if n.startswith("Render the MySQL configuration")
        )
        rule = next(i for i, n in enumerate(names) if n.startswith("Load the rule that admits"))
        self.assertLess(rendered, rule)

    def test_the_plan_asks_the_program_and_says_what_would_change(self) -> None:
        probe = task_named("Ask the rule program whether the loaded rule is the wanted one")
        self.assertIs(probe["check_mode"], False)
        self.assertEqual(sequence(arguments_of(probe)["argv"])[-1], "--check")
        self.assertIn("db_t1_rule_probe_differs_status", str(probe["changed_when"]))
        self.assertIn("db_t1_rule_probe_differs_status", str(probe["failed_when"]))
        report = task_named("Report in check mode that the database port rule would be installed")
        self.assertEqual(arguments_of(report), {"argv": ["true"]})
        self.assertIs(report["changed_when"], True)

    def test_the_read_back_asks_the_kernel_and_systemd_after_the_load(self) -> None:
        names = [str(task.get("name")) for task in task_files()["_listener_rule.yml"]]
        load = names.index("Load the database port rule when the files or the loaded rule changed")
        back = names.index("Read the loaded rule back from the kernel")
        refuse = next(
            i
            for i, n in enumerate(names)
            if n.startswith("Refuse a database port rule that is not loaded")
        )
        self.assertLess(load, back)
        self.assertLess(back, refuse)
        that = str(arguments_of(task_files()["_listener_rule.yml"][refuse])["that"])
        for needle in (
            "readback.rc == 0",
            "ActiveState == 'active'",
            "UnitFileState == 'enabled'",
            ".Requires",
            ".After",
        ):
            self.assertIn(needle, that)

    def test_the_program_never_touches_a_policy_another_chain_or_another_port(self) -> None:
        text = program.restore_text("10.20.1.201", "10.20.1.200", "3306")
        self.assertNotIn("INPUT", text)
        self.assertNotIn("-P ", text)
        self.assertNotIn("-X", text)
        self.assertEqual(sorted(set(re.findall(r"--dport (\d+)", text))), ["3306"])
        source = (ROLE / "files" / text_var("db_t1_rule_program_src")).read_text(encoding="utf-8")
        for forbidden in ("-D", "-X", "-P", "--flush", '-t", "nat', "nft"):
            self.assertNotIn(f'"{forbidden}"', source)

    def test_the_readme_states_the_design_and_not_the_old_loopback_claim(self) -> None:
        readme = (ROLE / "README.md").read_text(encoding="utf-8")
        self.assertTrue("\n## The listener rule\n" in readme)
        self.assertNotIn(
            "listen on loopback only and the\n  compose file publishes nothing", readme
        )
        self.assertNotIn("**Loopback only.**", readme)

    def test_systemd_reads_the_files_again_when_an_earlier_run_died_before_it_did(self) -> None:
        names = [str(task.get("name")) for task in task_files()["_listener_rule.yml"]]
        asked = names.index("Ask systemd whether it holds an older copy of the unit or the drop-in")
        reload = names.index("Make systemd read the unit and the drop-in")
        self.assertLess(names.index("Install the database port rule unit"), asked)
        self.assertEqual(asked + 1, reload)
        self.assertEqual(
            sequence(task_files()["_listener_rule.yml"][asked]["loop"]),
            ["{{ db_t1_rule_unit_name }}", "{{ db_t1_rule_docker_unit_name }}"],
        )
        when = str(task_files()["_listener_rule.yml"][reload]["when"])
        self.assertIn("db_t1_rule_units_held.results", when)
        self.assertIn("NeedDaemonReload", when)

    def test_the_probe_is_skipped_in_a_plan_that_would_replace_the_program(self) -> None:
        # In a plan the program is not replaced, so the installed one is the old program, which
        # does not know --self-address. The probe must not ask it; the next task reports the
        # change.
        probe = task_named("Ask the rule program whether the loaded rule is the wanted one")
        conditions = probe["when"]
        if not isinstance(conditions, list):
            self.fail("the probe's when is not a list of conditions")
        self.assertIn(
            "not (ansible_check_mode and (db_t1_rule_program.changed | default(false)))",
            conditions,
        )
        self.assertIn("db_t1_rule_program_now.stat.exists", conditions)
        report = task_named(
            "Report in check mode that the database port rule would be installed or reloaded"
        )
        self.assertIn("db_t1_rule_program.changed", str(report["when"]))


if __name__ == "__main__":
    unittest.main()
