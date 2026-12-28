#!/usr/bin/env python3
"""Pins the control-plane stack's contract with the host it shares.

See test_control_plane_stack.md.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import stack_keys_check  # noqa: E402  (needs the path above when run by file)

HETZNER = pathlib.Path(__file__).resolve().parent.parent
REPOSITORY = HETZNER.parent
COMPOSE = HETZNER / "control-plane" / "stack" / "compose.yml"
SITES = REPOSITORY / "sites.ts"
PG_HBA = HETZNER / "control-plane" / "stack" / "postgres" / "pg_hba.conf"
INIT_OVERLAY = HETZNER / "control-plane" / "stack" / "compose.init.yml"
PLACEMENT = COMPOSE.parent / "placement" / "estate.json"
# The one image a new site may start on before our own test site runs it. Remove this once the
# register holds the same image; until then any third image is refused.
NEW_SITES_FIRST_RUN_IMAGE = "sha256:afbb44891f4168eb67ff4bb2c22b5a15a4100a266cb4f815461f26fa8cb5d224"
UNIT = HETZNER / "provision" / "branchleft-compose@.service"
FIXTURE = HETZNER / "provision" / "fixtures" / "stack-keys-quoted-env-file.yml"

# Every reference to the database administrator's credential: the Zitadel
# variables that carry it and the env-file variable it is read from.
ADMIN_REFERENCE = re.compile(r"POSTGRES_ADMIN|DB_ADMIN")
ADMIN_PASSWORD_VARIABLE = "CONTROL_PLANE_DB_ADMIN_PASSWORD"

# The names `docker compose` reads from a directory when no -f is given.
COMPOSE_DEFAULT_FILES = frozenset(
    f"{base}{suffix}"
    for base in ("compose", "docker-compose")
    for suffix in (".yaml", ".yml", ".override.yaml", ".override.yml")
)

OPS1_PRIVATE_IP = "10.20.1.50"

# ops1 is a cx23 (2 vCPU, hetzner/estate/Pulumi.production.yaml). Docker refuses a `cpus` ceiling
# above the host's cores, so no service may ask for more.
OPS1_VCPUS = 2

# What postgres's entrypoint needs after `cap_drop: [ALL]`: it chowns its data directory and then
# switches to the postgres user. Measured off-host: without SETUID the container exits with
# "failed switching to 'postgres': operation not permitted".
DATABASE_CAPABILITIES = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"]

# The edge's private address as ops1 sees it, read from its one home rather than copied here.
ADDRESS_PLAN = REPOSITORY / "hetzner-host" / "addressPlan.ts"
EDGE_PRIVATE_IP_PATTERN = re.compile(r"\bedge1:\s*'(\d{1,3}(?:\.\d{1,3}){3})'")

# The owner's reading of ops1 before this stack existed: `free -m` on the host
# reported 3009 MB available, no swap, with Nextcloud already running. Both
# numbers are measurements, not vendor sizing.
HOST_AVAILABLE_MB = 3009
# The margin the stack's limits must leave unclaimed even if every container
# reached its limit at once. A third of the available memory.
REQUIRED_MARGIN_MB = 1000

SERVICES = {"db", "zitadel", "portal", "console", "frontdoor", "provisioning"}
APPLICATION_SERVICES = {"portal", "console", "frontdoor"}


def compose_text() -> str:
    return COMPOSE.read_text(encoding="utf-8")


def code_lines(text: str) -> list[str]:
    """Lines with whole-line comments and trailing comments removed."""
    lines = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lines.append(re.sub(r"\s+#.*\Z", "", raw.rstrip()))
    return lines


def service_blocks(text: str) -> dict[str, list[str]]:
    """Each service's lines, from the `services:` section only."""
    blocks: dict[str, list[str]] = {}
    in_services = False
    current: str | None = None
    for line in code_lines(text):
        if re.match(r"\A\S", line):
            in_services = line.rstrip() == "services:"
            current = None
            continue
        if not in_services:
            continue
        header = re.match(r"\A  ([a-z][a-z0-9-]*):\s*\Z", line)
        if header:
            current = header.group(1)
            blocks[current] = []
        elif current is not None:
            blocks[current].append(line)
    return blocks


def mem_limit_mb(block: list[str]) -> int | None:
    for line in block:
        match = re.match(r"\A    mem_limit:\s*(\d+)([mg])\s*\Z", line)
        if match:
            return int(match.group(1)) * (1024 if match.group(2) == "g" else 1)
    return None


def published_ports(block: list[str]) -> list[str]:
    ports = []
    in_ports = False
    for line in block:
        if re.match(r"\A    ports:\s*\Z", line):
            in_ports = True
        elif in_ports and (match := re.match(r"\A      - '?([^'\s]+)'?\s*\Z", line)):
            ports.append(match.group(1))
        elif in_ports:
            in_ports = False
    return ports


def hba_wiring() -> tuple[str, str]:
    """How compose.yml wires the rules into the db container: (host source, container file).
    The container file is the one `-c hba_file=` selects; the host source is the single read-only mount whose
    container side is its directory. This is the one home of the wiring; the real-server test reads it from here.
    """
    block = "\n".join(service_blocks(compose_text())["db"])
    selected = re.findall(r"'hba_file=(/[^']+)'", block)
    if len(selected) != 1:
        raise AssertionError(f"expected one hba_file argument on the db service, found {len(selected)}")
    container_directory = selected[0].rsplit("/", 1)[0]
    mounts = [
        source
        for source, target in re.findall(r"^\s+- (\S+):(/\S+?):ro\s*$", block, re.MULTILINE)
        if target == container_directory
    ]
    if len(mounts) != 1:
        raise AssertionError(f"expected one read-only mount of {container_directory}, found {len(mounts)}")
    return mounts[0], selected[0]


def hba_rules() -> list[list[str]]:
    """Each pg_hba.conf rule as its whitespace-separated fields, comments dropped."""
    rules = []
    for raw in PG_HBA.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            rules.append(line.split())
    return rules


# The seven portal logins (ghost-platform portal/data/provision/manifest.ts) each need a rule. The provisioner
# connects after provisioning commits, and the migrator is what the full provision and migrate-only runs use.
# The migrator is not a superuser; the file admits it to the portal database alone. The documents reader and the
# prospect login are the front door's and the documents gate's: INSERT and a column-limited SELECT on the
# demo-request tables for the prospect, two tables for the reader, each on the portal database alone.
PORTAL_LOGINS = {
    "portal_tenant_login",
    "portal_owner_login",
    "portal_provisioner_login",
    "portal_migrator_login",
    "portal_documents_reader_login",
    "portal_prospect_login",
    "portal_account_maker_login",
}

# Every reference to the migrator's credential: the login's name and the names of the
# password and URL the owner places for it. No compose service may carry any of them.
MIGRATOR_REFERENCE = re.compile(r"(?i)migrator")

# The one table of who may reach which database: pg_hba.conf must admit exactly
# these pairs to password authentication and refuse every other. The static test
# below reads the file against it, and test_control_plane_hba_server.py starts a
# real server on the file and connects against the same table.
EXPECTED_DATABASES: dict[str, frozenset[str]] = {
    "zitadel": frozenset({"zitadel"}),
    **{login: frozenset({"portal"}) for login in sorted(PORTAL_LOGINS)},
    "postgres": frozenset({"postgres", "zitadel", "portal"}),
}

# The accepting local rules pg_hba.conf may hold: the administrator on every database of the stack, and the
# read-only look login on the portal database alone, over the local socket and scram-sha-256. Nothing else.
EXPECTED_LOCAL_RULES = [
    ["local", "all", "postgres", "scram-sha-256"],
    ["local", "portal", "look", "scram-sha-256"],
]


def local_admission_problem(rules: list[list[str]]) -> str | None:
    """None when the accepting local rules are exactly EXPECTED_LOCAL_RULES, in order; else what differs."""
    admitted = [r for r in rules if r[0] == "local" and r[-1] != "reject"]
    if admitted != EXPECTED_LOCAL_RULES:
        return f"accepting local rules are {admitted}, expected {EXPECTED_LOCAL_RULES}"
    return None


# Each row is one service's YAML fragment, with the sentinel value that must never be echoed.
MASTER_KEY_ENVIRONMENT_ROWS = (
    ("mapping", "environment:\n  ZITADEL_MASTERKEY: NEVERECHO\n", "ZITADEL_MASTERKEY"),
    ("block list", "environment:\n  - ZITADEL_MASTERKEY=NEVERECHO\n", "ZITADEL_MASTERKEY"),
    ("bare list entry", "environment:\n  - ZITADEL_MASTERKEY\n", "ZITADEL_MASTERKEY"),
    ("quoted list entry", "environment:\n  - 'ZITADEL_MASTERKEY=NEVERECHO'\n", "ZITADEL_MASTERKEY"),
    ("flow list", "environment: [ZITADEL_MASTERKEY=NEVERECHO]\n", "ZITADEL_MASTERKEY"),
    ("flow mapping", "environment: {ZITADEL_MASTERKEY: NEVERECHO}\n", "ZITADEL_MASTERKEY"),
    ("lower case", "environment:\n  - zitadel_masterkey=NEVERECHO\n", "zitadel_masterkey"),
    ("other name", "environment:\n  - SOME_MASTERKEY_FILE_X=NEVERECHO\n", "SOME_MASTERKEY_FILE_X"),
    (
        "master key not first",
        "environment:\n  - TZ=UTC\n  - ZITADEL_MASTERKEY=NEVERECHO\n",
        "ZITADEL_MASTERKEY",
    ),
)

MASTER_KEY_COMMAND_ROWS = (
    ("string", "command: 'start-from-setup --masterkey NEVERECHO'\n", "--masterkey"),
    ("string joined value", "command: '--masterkey=NEVERECHO'\n", "--masterkey=NEVERECHO"),
    ("string FromEnv", "command: 'start --masterkeyFromEnv'\n", "--masterkeyFromEnv"),
    (
        "string joined file path",
        "command: 'start --masterkeyFile=/run/secrets/zitadel-masterkey'\n",
        "--masterkeyFile=/run/secrets/zitadel-masterkey",
    ),
    ("string bare file flag", "command: 'start --masterkeyFile'\n", "--masterkeyFile"),
    ("string other path", "command: 'start --masterkeyFile /somewhere/else'\n", "--masterkeyFile"),
    ("string capitals", "command: 'start --MASTERKEY NEVERECHO'\n", "--MASTERKEY"),
    ("flow list", 'command: ["start", "--masterkey", "NEVERECHO"]\n', "--masterkey"),
    ("flow list joined value", 'command: ["start", "--masterkey=NEVERECHO"]\n', "--masterkey=NEVERECHO"),
    ("flow list FromEnv", 'command: ["start", "--masterkeyFromEnv"]\n', "--masterkeyFromEnv"),
    (
        "flow list joined file path",
        'command: ["start", "--masterkeyFile=/run/secrets/zitadel-masterkey"]\n',
        "--masterkeyFile=/run/secrets/zitadel-masterkey",
    ),
    ("flow list bare file flag", 'command: ["start", "--masterkeyFile"]\n', "--masterkeyFile"),
    ("flow list other path", 'command: ["--masterkeyFile", "/somewhere/else"]\n', "--masterkeyFile"),
    (
        "block list",
        "command:\n  - start\n  - --masterkey\n  - NEVERECHO\n",
        "--masterkey",
    ),
)

SECRET_FILE_WIRING_ROWS = (
    ("string command", "command: 'start-from-setup --masterkeyFile /run/secrets/zitadel-masterkey --tlsMode external'\n"),
    (
        "flow list command",
        'command: ["start-from-setup", "--masterkeyFile", "/run/secrets/zitadel-masterkey", "--tlsMode", "external"]\n',
    ),
    ("environment mapping", "environment:\n  TZ: UTC\n"),
    ("environment list", "environment:\n  - TZ=UTC\n"),
    ("secrets list", "secrets:\n  - zitadel-masterkey\n"),
)


def stack_document(name: str, body: str) -> object:
    """A one-service stack file, parsed in memory; body holds the service's keys, unindented."""
    document: object = yaml.safe_load(f"services:\n  {name}:\n    image: example\n{textwrap.indent(body, '    ')}")
    return document


def assert_refused(test: unittest.TestCase, document: object, service: str, *expected: str) -> list[str]:
    """Some problem must name the service and contain every expected substring."""
    problems = stack_keys_check.violations(document, "case")
    named = [
        problem
        for problem in problems
        if f"service '{service}'" in problem and all(text in problem for text in expected)
    ]
    test.assertTrue(named, f"no problem names service '{service}' and {expected}: {problems}")
    return problems


class ControlPlaneStackTests(unittest.TestCase):
    def test_the_parser_finds_exactly_the_six_services(self):
        self.assertEqual(set(service_blocks(compose_text())), SERVICES)

    def test_every_service_declares_a_memory_limit(self):
        for name, block in service_blocks(compose_text()).items():
            with self.subTest(service=name):
                self.assertIsNotNone(mem_limit_mb(block), f"{name} has no mem_limit")

    def test_the_limits_fit_the_measured_available_memory_with_a_margin(self):
        total = sum(mem_limit_mb(block) or 0 for block in service_blocks(compose_text()).values())
        self.assertGreater(total, 0)
        self.assertLessEqual(
            total,
            HOST_AVAILABLE_MB - REQUIRED_MARGIN_MB,
            f"the stack's limits sum to {total} MB; {HOST_AVAILABLE_MB} MB is available "
            f"and {REQUIRED_MARGIN_MB} MB must stay unclaimed. A bigger limit is a "
            "decision about the host, which is the owner's.",
        )

    def test_only_private_and_loopback_addresses_are_published(self):
        for name, block in service_blocks(compose_text()).items():
            for port in published_ports(block):
                with self.subTest(service=name, port=port):
                    self.assertRegex(port, rf"\A({OPS1_PRIVATE_IP}|127\.0\.0\.1):\d+:\d+\Z")

    def test_every_ports_entry_is_short_form_on_a_private_or_loopback_address(self):
        """A long-form mapping or an inline list slips past the address check above."""
        short = re.compile(rf"\A      - '({OPS1_PRIVATE_IP}|127\.0\.0\.1):\d+:\d+'\Z")
        for name, block in service_blocks(compose_text()).items():
            in_ports = False
            for line in block:
                if re.match(r"\A    ports:", line):
                    with self.subTest(service=name, line=line):
                        self.assertEqual(line, "    ports:", "ports must be a block list")
                    in_ports = True
                elif in_ports and re.match(r"\A      ", line):
                    with self.subTest(service=name, line=line):
                        self.assertRegex(line, short)
                elif in_ports:
                    in_ports = False

    def test_no_service_shares_the_host_namespaces_or_runs_privileged(self):
        forbidden = re.compile(
            r"\A    (network_mode|pid|ipc|uts|userns_mode|privileged|devices):"
        )
        for name, block in service_blocks(compose_text()).items():
            for line in block:
                with self.subTest(service=name, line=line):
                    self.assertIsNone(forbidden.match(line))

    def test_every_service_is_locked_down_at_runtime(self):
        """CON-5, CON-6 and CON-10: read-only, no capability, no new privilege, bounded."""
        services = yaml.safe_load(compose_text())["services"]
        self.assertEqual(set(services), SERVICES)
        for name, service in services.items():
            with self.subTest(service=name):
                self.assertIs(service.get("read_only"), True)
                self.assertEqual(service.get("cap_drop"), ["ALL"])
                self.assertEqual(service.get("security_opt"), ["no-new-privileges:true"])
                pids = service.get("pids_limit")
                self.assertTrue(isinstance(pids, int) and 0 < pids <= 1024, pids)
                cpus = service.get("cpus")
                # ops1 is a cx23 with 2 vCPU, and Docker refuses a ceiling above the host's cores.
                self.assertTrue(isinstance(cpus, (int, float)) and 0 < cpus <= OPS1_VCPUS, cpus)

    def test_only_the_database_is_given_capabilities_back_and_only_the_five_it_needs(self):
        services = yaml.safe_load(compose_text())["services"]
        for name, service in services.items():
            with self.subTest(service=name):
                if name == "db":
                    self.assertEqual(sorted(service["cap_add"]), DATABASE_CAPABILITIES)
                else:
                    self.assertNotIn("cap_add", service)

    def test_the_database_has_writable_scratch_paths_and_its_data_volume_stays_writable(self):
        db = yaml.safe_load(compose_text())["services"]["db"]
        self.assertEqual(sorted(db["tmpfs"]), ["/tmp", "/var/run/postgresql"])
        data = [entry for entry in db["volumes"] if entry.endswith(":/var/lib/postgresql/data")]
        self.assertEqual(data, ["db-data:/var/lib/postgresql/data"])

    def test_the_sign_in_service_image_names_its_tag_beside_the_digest(self):
        image = yaml.safe_load(compose_text())["services"]["zitadel"]["image"]
        self.assertRegex(image, r"\Aghcr\.io/zitadel/zitadel:v\d+\.\d+\.\d+@sha256:[0-9a-f]{64}\Z")

    def test_every_service_is_first_in_line_for_an_out_of_memory_kill(self):
        for name, block in service_blocks(compose_text()).items():
            with self.subTest(service=name):
                values = [
                    int(m.group(1))
                    for line in block
                    if (m := re.match(r"\A    oom_score_adj:\s*(\d+)\s*\Z", line))
                ]
                self.assertEqual(len(values), 1, f"{name} has no oom_score_adj")
                self.assertGreaterEqual(values[0], 500)

    def test_the_master_key_is_a_secret_file_and_never_in_any_environment(self):
        text = compose_text()
        blocks = service_blocks(text)
        self.assertIn("--masterkeyFile /run/secrets/zitadel-masterkey", "\n".join(blocks["zitadel"]))
        self.assertNotIn("masterkeyFromEnv", text)
        self.assertIn("      - zitadel-masterkey", blocks["zitadel"])
        for name, block in blocks.items():
            for line in block:
                with self.subTest(service=name, line=line):
                    self.assertNotRegex(line.upper(), r"MASTERKEY\w*:")

    def test_the_database_publishes_nothing(self):
        self.assertEqual(published_ports(service_blocks(compose_text())["db"]), [])

    def test_the_applications_publish_the_ports_the_edge_routes_to(self):
        blocks = service_blocks(compose_text())
        sites = SITES.read_text(encoding="utf-8")
        for name, port in (("portal", 8301), ("console", 8302), ("frontdoor", 8304)):
            with self.subTest(service=name):
                self.assertEqual(published_ports(blocks[name]), [f"{OPS1_PRIVATE_IP}:{port}:{port}"])
                self.assertIn(f"PORT: '{port}'", "\n".join(blocks[name]))
                # The front door's sites.ts entry is removed until it is switched on (workspace#4823);
                # its compose service is held, not routed, so only the two live applications are routed.
                if name != "frontdoor":
                    self.assertIn(f"port: {port}", sites, "sites.ts no longer routes this port")

    def test_the_applications_trust_the_edge_as_their_one_proxy(self):
        """The compose gives each application its proxy list, and the list is the edge alone.
        The applications read it from the container environment; the env file only fills ${VAR} references,
        so a variable the compose does not name never reaches them.
        """
        edge = EDGE_PRIVATE_IP_PATTERN.search(ADDRESS_PLAN.read_text(encoding="utf-8"))
        self.assertIsNotNone(edge, "addressPlan.ts no longer lists edge1 in HOST_IPS")
        services = yaml.safe_load(compose_text())["services"]
        for name, variable in (
            ("portal", "PORTAL_TRUSTED_PROXIES"),
            ("console", "CONSOLE_TRUSTED_PROXIES"),
            ("frontdoor", "FRONTDOOR_TRUSTED_PROXIES"),
        ):
            with self.subTest(service=name):
                self.assertEqual(str(services[name]["environment"].get(variable)), edge.group(1))
        for name in ("db", "zitadel"):
            with self.subTest(service=name):
                self.assertNotIn("TRUSTED_PROXIES", "\n".join(service_blocks(compose_text())[name]))

    def test_the_portal_support_mail_goes_to_sales_through_mx1_as_its_own_login(self):
        """The rendered portal environment names the Professional enquiry recipient and the mx1 login.
        The support mailer turns itself off when the sender and login differ, so both are pinned to one sales@ account.
        The password is a file in a directory the portal mounts; the environment never names a secret.
        """
        services = yaml.safe_load(compose_text())["services"]
        environment = {key: str(value) for key, value in services["portal"]["environment"].items()}
        self.assertEqual(environment["PORTAL_SUPPORT_RECIPIENT"], "sales@branchleft.co.uk")
        self.assertEqual(environment["PORTAL_SUPPORT_SENDER"], "sales@branchleft.co.uk")
        self.assertEqual(environment["PORTAL_SUPPORT_SMTP_USER"], "sales@branchleft.co.uk")
        self.assertEqual(environment["PORTAL_SUPPORT_SMTP_HOST"], "mx1.branchleft.co.uk")
        self.assertEqual(environment["PORTAL_SUPPORT_SMTP_PORT"], "587")
        mounts = [str(volume).split(":") for volume in services["portal"]["volumes"]]
        self.assertIn(["/etc/branchleft/control-plane/portal-support", "/run/portal-support", "ro"], mounts)
        self.assertTrue(environment["PORTAL_SUPPORT_SMTP_PASSWORD_FILE"].startswith("/run/portal-support/"))
        secret_values = [
            name for name in environment if "PASSWORD" in name and name != "PORTAL_SUPPORT_SMTP_PASSWORD_FILE"
        ]
        self.assertEqual(secret_values, [], "a support password must be a file, never an environment value")
        for name in ("db", "zitadel", "console"):
            with self.subTest(service=name):
                self.assertNotIn("PORTAL_SUPPORT", "\n".join(service_blocks(compose_text())[name]))

    def test_the_edge_address_is_written_once_in_the_compose(self):
        """One literal, shared by both applications through an anchor, never typed twice."""
        edge = EDGE_PRIVATE_IP_PATTERN.search(ADDRESS_PLAN.read_text(encoding="utf-8"))
        self.assertIsNotNone(edge, "addressPlan.ts no longer lists edge1 in HOST_IPS")
        written = [line for line in code_lines(compose_text()) if edge.group(1) in line]
        self.assertEqual(len(written), 1, written)

    def test_third_party_images_are_pinned_by_digest_and_the_applications_use_the_pin(self):
        blocks = service_blocks(compose_text())
        for name in ("db", "zitadel"):
            with self.subTest(service=name):
                image = next(line for line in blocks[name] if line.startswith("    image:"))
                self.assertRegex(image, r"@sha256:[0-9a-f]{64}\Z")
        for name in APPLICATION_SERVICES:
            with self.subTest(service=name):
                self.assertIn("    image: ${IMAGE}", blocks[name])

    def test_the_applications_wait_for_the_reconciler_behind_a_profile(self):
        blocks = service_blocks(compose_text())
        for name in APPLICATION_SERVICES:
            with self.subTest(service=name):
                self.assertIn("    profiles: [apps]", blocks[name])
        for name in ("db", "zitadel"):
            with self.subTest(service=name):
                self.assertFalse(any("profiles:" in line for line in blocks[name]))

    def test_the_two_applications_hold_separate_database_logins_and_entry_points(self):
        blocks = service_blocks(compose_text())
        portal, console = "\n".join(blocks["portal"]), "\n".join(blocks["console"])
        self.assertIn("dist/tenant/main.js", portal)
        self.assertIn("dist/console/main.js", console)
        self.assertIn("portal-database-url", portal)
        self.assertNotIn("console-database-url", portal)
        self.assertIn("console-database-url", console)
        self.assertNotIn("portal-database-url", console)

    def test_the_front_door_holds_the_prospect_login_alone_and_none_of_the_other_applications_files(self):
        blocks = service_blocks(compose_text())
        front = "\n".join(blocks["frontdoor"])
        self.assertIn("dist/frontdoor/main.js", front)
        self.assertIn("prospect-database-url", front)
        for other in ("portal-database-url", "console-database-url", "provisioning", "zitadel-masterkey"):
            with self.subTest(other=other):
                self.assertNotIn(other, front)
        for name in ("portal", "console", "provisioning"):
            with self.subTest(service=name):
                self.assertNotIn("prospect-database-url", "\n".join(blocks[name]))
                self.assertNotIn("frontdoor-accounts", "\n".join(blocks[name]))
        services = yaml.safe_load(compose_text())["services"]
        self.assertEqual(
            services["frontdoor"]["secrets"], ["identity-outputs", "prospect-database-url", "frontdoor-accounts"]
        )
        self.assertNotIn("volumes", services["frontdoor"])
        environment = services["frontdoor"]["environment"]
        self.assertEqual(environment["FRONTDOOR_DATABASE_URL_FILE"], "/run/secrets/prospect-database-url")
        self.assertEqual(environment["FRONTDOOR_ACCOUNTS"], "listed")
        self.assertEqual(environment["FRONTDOOR_ACCOUNT_LIST_FILE"], "/run/secrets/frontdoor-accounts")

    def test_the_front_door_takes_its_scale_from_the_one_switch_file_as_a_literal(self):
        """The replica count is a literal in one of two source files, and the role copies the held or the on one
        to frontdoor.switch.yml. compose.yml reaches it through the one allowed extends. No ${...} sits on it."""
        text = compose_text()
        frontdoor = yaml.safe_load(text)["services"]["frontdoor"]
        self.assertNotIn("scale", frontdoor)
        self.assertEqual(frontdoor["extends"], {"file": "frontdoor.switch.yml", "service": "frontdoor"})
        self.assertNotIn("FRONTDOOR_SCALE", text)
        for source, want in (("frontdoor.held.yml", 0), ("frontdoor.on.yml", 1)):
            with self.subTest(source=source):
                document = yaml.safe_load((COMPOSE.parent / source).read_text(encoding="utf-8"))
                self.assertEqual(document, {"services": {"frontdoor": {"scale": want}}})

    def test_the_checker_allows_only_the_front_door_switch_extends_and_checks_both_sources(self):
        allowed = {"services": {"frontdoor": {"extends": {"file": "frontdoor.switch.yml", "service": "frontdoor"}}}}
        self.assertEqual(stack_keys_check.violations(allowed, "case"), [])
        other_file = {"services": {"frontdoor": {"extends": {"file": "other.yml", "service": "frontdoor"}}}}
        self.assertTrue(stack_keys_check.violations(other_file, "case"))
        other_service = {"services": {"web": {"extends": {"file": "frontdoor.switch.yml", "service": "frontdoor"}}}}
        self.assertTrue(stack_keys_check.violations(other_service, "case"))
        self.assertEqual(stack_keys_check.switch_source_problems(COMPOSE.parent), [])
        for bad in (
            {"services": {"frontdoor": {"scale": 0, "env_file": "/run/secrets/x"}}},
            {"services": {"frontdoor": {"scale": "${FRONTDOOR_SCALE:-0}"}}},
            {"services": {"frontdoor": {"scale": 2}}},
        ):
            with tempfile.TemporaryDirectory() as directory:
                pathlib.Path(directory, "frontdoor.held.yml").write_text(yaml.safe_dump(bad), encoding="utf-8")
                pathlib.Path(directory, "frontdoor.on.yml").write_text(
                    yaml.safe_dump({"services": {"frontdoor": {"scale": 1}}}), encoding="utf-8"
                )
                with self.subTest(bad=bad):
                    self.assertTrue(stack_keys_check.switch_source_problems(directory))

    def test_compose_renders_the_front_door_held_and_on_in_both_interpolation_modes(self):
        """Runs the real render with synthetic values, from a copy of the stack with the switch file in each state."""
        docker = shutil.which("docker")
        if docker is None:
            self.skipTest("docker is not installed here")
        synthetic = {
            "IMAGE": "registry.example.invalid/app@sha256:" + "a" * 64,
            "CONTROL_PLANE_DB_ADMIN_PASSWORD": "synthetic-admin",
            "CONTROL_PLANE_ZITADEL_DB_PASSWORD": "synthetic-zitadel",
            "CONTROL_PLANE_ZITADEL_FIRST_ADMIN_USERNAME": "synthetic-admin-user",
            "CONTROL_PLANE_ZITADEL_FIRST_ADMIN_PASSWORD": "synthetic-admin-password",
        }
        for source, want in (("frontdoor.held.yml", 0), ("frontdoor.on.yml", 1)):
            with tempfile.TemporaryDirectory() as directory:
                pathlib.Path(directory, "compose.yml").write_text(compose_text(), encoding="utf-8")
                pathlib.Path(directory, "frontdoor.switch.yml").write_text(
                    (COMPOSE.parent / source).read_text(encoding="utf-8"), encoding="utf-8"
                )
                for flags in ([], ["--no-interpolate"]):
                    with self.subTest(source=source, flags=flags):
                        result = subprocess.run(
                            [docker, "compose", "--profile", "*", "config", *flags, "--format", "json"],
                            cwd=directory,
                            env={**os.environ, **synthetic},
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(result.returncode, 0, result.stderr)
                        model = json.loads(result.stdout)
                        self.assertEqual(model["services"]["frontdoor"]["scale"], want)

    def test_the_front_door_container_probe_needs_no_route_the_pinned_image_might_lack(self):
        """Signed out, the form page answers 401, so the container probe accepts any answer under 500 and
        needs no route the pinned image might lack: a stack is never rolled back over a probe. The external
        probes read /healthz (sites.ts probePath, held by the monitoring render test). The probe refuses a
        server error and follows no redirect."""
        probe = " ".join(str(word) for word in yaml.safe_load(compose_text())["services"]["frontdoor"]["healthcheck"]["test"])
        self.assertNotIn("healthz", probe)
        self.assertIn("127.0.0.1:8304/", probe)
        self.assertIn("redirect: 'manual'", probe)
        self.assertIn("r.status < 500", probe)

    def test_the_hostnames_are_the_ruled_ones(self):
        text = compose_text()
        self.assertIn("ZITADEL_EXTERNALDOMAIN: id.publicpress.co.uk", text)
        self.assertIn("PORTAL_PUBLIC_ORIGIN: https://portal.publicpress.co.uk", text)
        self.assertIn("CONSOLE_PUBLIC_ORIGIN: https://console.branchleft.co.uk", text)
        self.assertIn("FRONTDOOR_PUBLIC_ORIGIN: https://start.publicpress.co.uk", text)
        self.assertIn("FRONTDOOR_ISSUER_URL: https://id.publicpress.co.uk", text)

    def test_nothing_touches_nextcloud_or_the_docker_socket(self):
        text = "\n".join(code_lines(compose_text())).lower()
        self.assertNotIn("nextcloud", text)
        self.assertNotIn("docker.sock", text)

    def test_every_secret_comes_from_the_env_file_and_is_declared_required(self):
        text = compose_text()
        for variable in re.findall(r"\$\{(CONTROL_PLANE_[A-Z_]+)", text):
            with self.subTest(variable=variable):
                self.assertIn(f"${{{variable}:?", text)
        for line in code_lines(text):
            if re.search(r"(PASSWORD|MASTERKEY):", line):
                with self.subTest(line=line.strip()):
                    self.assertIn("${", line)

    def test_the_first_administrator_never_keeps_a_vendor_default_password(self):
        text = compose_text()
        self.assertIn("ZITADEL_FIRSTINSTANCE_ORG_HUMAN_PASSWORD: ${", text)
        self.assertIn("ZITADEL_FIRSTINSTANCE_ORG_HUMAN_PASSWORDCHANGEREQUIRED: 'true'", text)

    def test_the_service_account_is_created_by_the_first_start(self):
        text = compose_text()
        self.assertIn("ZITADEL_FIRSTINSTANCE_PATPATH: /state/reconciler.pat", text)
        self.assertIn("ZITADEL_FIRSTINSTANCE_ORG_MACHINE_MACHINE_USERNAME: reconciler", text)

    def test_the_ready_healthcheck_probes_over_the_same_scheme_the_service_serves(self):
        block = "\n".join(service_blocks(compose_text())["zitadel"])
        self.assertIn("'/app/zitadel', 'ready'", block)
        self.assertIn("ZITADEL_TLS_ENABLED: 'false'", block)

    def test_the_sign_in_service_is_reachable_on_loopback_for_owner_recovery(self):
        ports = published_ports(service_blocks(compose_text())["zitadel"])
        self.assertIn("127.0.0.1:8300:8080", ports)
        self.assertIn(f"{OPS1_PRIVATE_IP}:8300:8080", ports)

    def test_the_console_reads_placement_settings_it_accepts(self):
        """The console stops at start on a file it refuses, so the file is held to its rules here.

        A new site starts on the image our own test site runs, or on the one image named for a first run,
        and its media goes to a bucket that is declared.
        """
        settings = json.loads(PLACEMENT.read_text(encoding="utf-8"))
        self.assertEqual(set(settings), {"hosts", "perHostLimit", "mediaBucket", "imageDigest", "mediaMode"})
        self.assertEqual(settings["hosts"], ["app-t1"])
        self.assertIs(type(settings["perHostLimit"]), int)
        self.assertIn(settings["perHostLimit"], range(2, 1000), "our own test site holds one place")
        self.assertEqual(settings["mediaMode"], "gateway")
        buckets = (REPOSITORY / "hetzner/mediaBuckets.ts").read_text(encoding="utf-8")
        declared = re.search(r"SHARED_BUCKET_NAMES = \[(.*?)\]", buckets, re.DOTALL)
        assert declared, "hetzner/mediaBuckets.ts no longer lists SHARED_BUCKET_NAMES"
        self.assertIn(settings["mediaBucket"], re.findall(r"'([^']+)'", declared.group(1)))
        register = REPOSITORY / "ansible/roles/provisioning_controller_host/files/register.json"
        entries = json.loads(register.read_text(encoding="utf-8"))["entries"]
        self.assertEqual(len(entries), 1)
        self.assertIn(settings["imageDigest"], {entries[0]["imageDigest"], NEW_SITES_FIRST_RUN_IMAGE})
        self.assertNotEqual(
            entries[0]["imageDigest"],
            NEW_SITES_FIRST_RUN_IMAGE,
            "our own test site runs this image now: remove NEW_SITES_FIRST_RUN_IMAGE",
        )
        self.assertRegex(settings["imageDigest"], r"\Asha256:[0-9a-f]{64}\Z")

    def test_a_changed_placement_file_recreates_the_console(self):
        """Compose recreates a service only when its configuration changes, so the file's checksum is part of it."""
        console = yaml.safe_load(compose_text())["services"]["console"]
        self.assertIn("./placement:/run/placement:ro", console["volumes"])
        self.assertEqual(console["environment"]["CONSOLE_PLACEMENT_FILE"], f"/run/placement/{PLACEMENT.name}")
        self.assertEqual(
            console["environment"]["CONSOLE_PLACEMENT_SHA256"],
            hashlib.sha256(PLACEMENT.read_bytes()).hexdigest(),
            "placement/estate.json changed: write this checksum in compose.yml",
        )

    def test_the_database_mounts_the_hba_directory_and_selects_the_file_in_it_at_start(self):
        # A directory, not the single file: a delivered file replaces the old one by rename,
        # and a single-file bind mount keeps pointing at the old inode on a Linux engine.
        source, container_file = hba_wiring()
        self.assertEqual(source, "./postgres")
        self.assertEqual(container_file, "/etc/postgresql-hba/pg_hba.conf")
        directory = COMPOSE.parent / source
        self.assertTrue(directory.is_dir())
        self.assertEqual(sorted(path.name for path in directory.iterdir()), ["pg_hba.conf"])
        self.assertEqual(PG_HBA, directory / "pg_hba.conf")
        self.assertTrue(PG_HBA.is_file())
        block = "\n".join(service_blocks(compose_text())["db"])
        self.assertNotRegex(block, r"(?m)^\s+- \S*pg_hba\.conf:")

    def test_the_hba_file_ends_in_a_reject_for_host_and_local(self):
        rules = hba_rules()
        self.assertEqual(rules[-2], ["local", "all", "all", "reject"])
        self.assertEqual(rules[-1], ["host", "all", "all", "all", "reject"])

    def test_the_hba_file_never_uses_trust_and_always_uses_scram(self):
        for rule in hba_rules():
            with self.subTest(rule=rule):
                self.assertIn(rule[-1], {"scram-sha-256", "reject"})
        self.assertNotRegex(PG_HBA.read_text(encoding="utf-8"), r"(?im)^[^#]*\b(trust|peer|md5|password)\b")

    def test_each_login_reaches_only_its_own_database(self):
        allowed: dict[str, set[str]] = {}
        for rule in hba_rules():
            if rule[-1] != "scram-sha-256" or rule[0] != "host":
                continue
            databases, user = rule[1].split(","), rule[2]
            with self.subTest(rule=rule):
                self.assertNotIn("all", databases)
                self.assertNotEqual(user, "all")
                self.assertNotIn(rule[3], {"all", "0.0.0.0/0", "::/0"})
            allowed.setdefault(user, set()).update(databases)
        self.assertEqual({user: frozenset(databases) for user, databases in allowed.items()}, EXPECTED_DATABASES)

    def test_every_accepting_host_rule_admits_only_the_stack_network(self):
        accepting = [r for r in hba_rules() if r[0] == "host" and r[-1] != "reject"]
        self.assertTrue(accepting)
        for rule in accepting:
            with self.subTest(rule=rule):
                self.assertEqual(rule[3], "samenet")

    def test_the_local_socket_admits_only_the_administrator_and_the_look_login(self):
        self.assertIsNone(local_admission_problem(hba_rules()))

    def test_a_look_rule_with_any_method_other_than_scram_is_refused(self):
        # Sabotage: the same rule with trust must be named, so the guard goes red.
        rules = [r for r in hba_rules()]
        for index, rule in enumerate(rules):
            if rule[:3] == ["local", "portal", "look"]:
                rules[index] = ["local", "portal", "look", "trust"]
        self.assertIsNotNone(local_admission_problem(rules))

    def test_a_look_rule_on_another_database_is_refused(self):
        rules = [r for r in hba_rules()]
        for index, rule in enumerate(rules):
            if rule[:3] == ["local", "portal", "look"]:
                rules[index] = ["local", "zitadel", "look", "scram-sha-256"]
        self.assertIsNotNone(local_admission_problem(rules))

    def test_a_third_local_login_is_refused(self):
        rules = [r for r in hba_rules()]
        rules.insert(0, ["local", "portal", "portal_migrator_login", "scram-sha-256"])
        self.assertIsNotNone(local_admission_problem(rules))

    def test_the_hba_file_carries_no_secret(self):
        self.assertNotRegex(PG_HBA.read_text(encoding="utf-8"), r"(?i)password\s*[:=]")

    def test_the_runtime_sign_in_service_holds_no_administrator_credential(self):
        block = service_blocks(compose_text())["zitadel"]
        self.assertTrue(block, "the parser found no lines for the sign-in service")
        for line in block:
            with self.subTest(line=line.strip()):
                self.assertNotRegex(line, ADMIN_REFERENCE)
                self.assertNotRegex(line, r"USERNAME:\s*postgres\s*\Z")
        joined = "\n".join(block)
        self.assertIn("ZITADEL_DATABASE_POSTGRES_USER_USERNAME: zitadel", joined)
        self.assertIn("ZITADEL_DATABASE_POSTGRES_USER_PASSWORD: ${CONTROL_PLANE_ZITADEL_DB_PASSWORD:?", joined)

    def test_the_administrator_password_is_given_to_the_database_service_alone(self):
        text = compose_text()
        blocks = service_blocks(text)
        for name, block in blocks.items():
            holders = [line for line in block if ADMIN_PASSWORD_VARIABLE in line]
            with self.subTest(service=name):
                self.assertEqual(len(holders), 1 if name == "db" else 0, holders)
        self.assertEqual(
            sum(ADMIN_PASSWORD_VARIABLE in line for line in code_lines(text)),
            1,
            "the administrator's password variable is read somewhere other than the db service",
        )

    def test_no_compose_service_names_the_migrator_credential(self):
        for path in (COMPOSE, INIT_OVERLAY):
            for line in code_lines(path.read_text(encoding="utf-8")):
                with self.subTest(file=path.name, line=line.strip()):
                    self.assertNotRegex(line, MIGRATOR_REFERENCE)

    def test_the_stack_files_hold_no_file_pulling_key_and_no_unlisted_service_key(self):
        """Checked on parsed YAML: a quoted, flow, anchored or merged key is the same key to Compose."""
        for path in (COMPOSE, INIT_OVERLAY):
            with self.subTest(file=path.name):
                problems = stack_keys_check.check_file(path)
                self.assertEqual(problems, [], "\n".join(problems))

    def test_the_structural_check_still_rejects_a_quoted_env_file(self):
        """The control case: if the check stopped matching, the test above would pass silently."""
        problems = stack_keys_check.check_file(FIXTURE)
        self.assertTrue(
            any("'env_file' pulls another file in" in problem for problem in problems),
            f"the quoted-key fixture was not rejected: {problems}",
        )

    def test_the_checker_refuses_the_master_key_in_every_environment_spelling(self):
        for service in ("zitadel", "portal"):
            for spelling, body, expected in MASTER_KEY_ENVIRONMENT_ROWS:
                with self.subTest(service=service, spelling=spelling):
                    problems = assert_refused(self, stack_document(service, body), service, expected)
                    for problem in problems:
                        self.assertNotIn("NEVERECHO", problem)

    def test_the_checker_refuses_every_master_key_command_spelling(self):
        for service in ("zitadel", "portal"):
            for spelling, body, expected in MASTER_KEY_COMMAND_ROWS:
                with self.subTest(service=service, spelling=spelling):
                    assert_refused(self, stack_document(service, body), service, expected)

    def test_the_checker_accepts_the_secret_file_wiring(self):
        for service in ("zitadel", "portal"):
            for spelling, body in SECRET_FILE_WIRING_ROWS:
                with self.subTest(service=service, spelling=spelling):
                    self.assertEqual(stack_keys_check.violations(stack_document(service, body), "case"), [])
        for path in (COMPOSE, INIT_OVERLAY):
            with self.subTest(file=path.name):
                self.assertEqual(stack_keys_check.check_file(path), [])

    def test_the_checker_refuses_a_command_it_cannot_split(self):
        for service in ("zitadel", "portal"):
            with self.subTest(service=service):
                document = stack_document(service, "command: 'start \"--masterkeyFile'\n")
                assert_refused(self, document, service, "command", "cannot be split")

    def test_the_checker_refuses_a_command_or_environment_it_cannot_read(self):
        rows = (
            ("environment", "environment:\n  - {ZITADEL_MASTERKEY: NEVERECHO}\n"),
            ("environment", "environment: 5\n"),
            ("environment", "environment:\n  - 5\n"),
            ("command", "command: 5\n"),
            ("command", "command: {a: b}\n"),
            ("command", 'command: ["start", 5]\n'),
            ("command", 'command: ["start", ["nested"]]\n'),
        )
        for service in ("zitadel", "portal"):
            for field, body in rows:
                with self.subTest(service=service, body=body):
                    problems = assert_refused(self, stack_document(service, body), service, field, "unsupported shape")
                    for problem in problems:
                        self.assertNotIn("NEVERECHO", problem)
                        self.assertNotIn("ZITADEL_MASTERKEY", problem)

    def test_the_runtime_command_runs_the_setup_phase_and_never_the_init_phase(self):
        block = service_blocks(compose_text())["zitadel"]
        commands = [line for line in block if line.startswith("    command:")]
        self.assertEqual(len(commands), 1, commands)
        self.assertRegex(commands[0], r"\A    command: start-from-setup\s")
        self.assertNotRegex(commands[0], r"start-from-init|command:\s*init\b")

    def test_the_init_overlay_is_init_only_and_the_only_file_with_the_administrator_credential(self):
        text = INIT_OVERLAY.read_text(encoding="utf-8")
        blocks = service_blocks(text)
        self.assertEqual(set(blocks), {"zitadel"})
        block = blocks["zitadel"]
        self.assertEqual([line for line in block if line.startswith("    command:")], ["    command: init"])
        self.assertIn("      ZITADEL_DATABASE_POSTGRES_ADMIN_USERNAME: postgres", block)
        self.assertTrue(
            any(
                line.startswith("      ZITADEL_DATABASE_POSTGRES_ADMIN_PASSWORD: ${CONTROL_PLANE_DB_ADMIN_PASSWORD:?")
                for line in block
            ),
            "the overlay must read the administrator password from the env file, required",
        )
        self.assertIn("    restart: 'no'", block)
        for line in block:
            with self.subTest(line=line.strip()):
                self.assertNotRegex(line, r"\A    (ports|profiles|depends_on|image|secrets):")
        self.assertNotRegex(text, r"(?m)^[^#\n]*\bstart(-from-\w+)?\b")

    def test_nothing_in_the_stack_directory_is_read_by_default_except_compose_yml(self):
        self.assertNotIn(INIT_OVERLAY.name, COMPOSE_DEFAULT_FILES)
        present = {path.name for path in COMPOSE.parent.iterdir()}
        self.assertEqual(present & COMPOSE_DEFAULT_FILES, {COMPOSE.name}, present)

    def test_the_unit_never_reads_the_init_overlay(self):
        unit = UNIT.read_text(encoding="utf-8")
        executed = [
            line for line in unit.splitlines() if line.startswith(("ExecStart", "ExecStartPre", "Environment"))
        ]
        self.assertTrue(executed)
        for line in executed:
            with self.subTest(line=line):
                self.assertNotRegex(line, r"compose\.init|COMPOSE_FILE|\s-f\s|--file")
        self.assertNotIn("COMPOSE_FILE", compose_text())


if __name__ == "__main__":
    unittest.main()
