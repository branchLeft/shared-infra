"""Tests for the owner-run seeding tool of a host's private inputs file.

The tool writes /etc/branchleft/host-inputs.json as root; tests run it against a temporary
directory with the user id and prompts injected. The table is held to the loader and the roles; a
leak test scans output for planted sentinels.
"""

from __future__ import annotations

import io
import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path
from unittest import mock

import seed_host_inputs as tool
import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
ROLES = ROOT / "ansible" / "roles"

# A host of the loader's rows that the tool does not seed. None now: db1 is seeded by typed inputs
# only. A new host in the loader's rows fails until it is named here or in the tool.
UNSUPPORTED: frozenset[str] = frozenset()

# db1's three typed inputs. Placeholders only: a documentation address and a made-up password.
DB1_TYPED_VALUE = "db1-placeholder-not-a-secret"
DB1_TENANTS = "alpha-shop beta-shop"
DB1_OPS1_HOST = "192.0.2.10"

PEM = "-----BEGIN CERTIFICATE-----\nMIIBsentinelcertbody\n-----END CERTIFICATE-----\n"
RECIPIENT_A = "age1" + "q" * 58
RECIPIENT_B = "age1" + "p" * 58

# Each input, with the live file and the name in it that the hand install left. Written here by
# hand, not read from the tool, so a wrong table in the tool is not agreed with by its own test.
EDGE1_LIVE: dict[str, tuple[str, str]] = {
    "monitoring_stack_smtp_username": ("monitoring.env", "SMTP_USERNAME"),
    "monitoring_stack_smtp_password": ("monitoring.env", "SMTP_PASSWORD"),
    "monitoring_stack_healthchecks_ping_url": ("monitoring.env", "HEALTHCHECKS_PING_URL"),
    "monitoring_stack_alert_recipient_email": ("monitoring.env", "ALERT_RECIPIENT_EMAIL"),
    "monitoring_stack_mailhost_ping_url": ("monitoring.env", "MAILHOST_PING_URL"),
    "monitoring_stack_grafana_admin_password": ("monitoring.env", "GRAFANA_ADMIN_PASSWORD"),
    "monitoring_stack_snds_data_url": ("monitoring.env", "SNDS_DATA_URL"),
    "ntfy_pager_pager_token": ("ntfy-pager.env", "NTFY_PAGER_TOKEN"),
    "ntfy_pager_watcher_token": ("ntfy-pager.env", "NTFY_WATCHER_TOKEN"),
    "ntfy_pager_owner_password_hash": ("ntfy-pager.env", "NTFY_OWNER_PASSWORD_HASH"),
    "ntfy_pager_machine_password_hash": ("ntfy-pager.env", "NTFY_MACHINE_PASSWORD_HASH"),
}
OPS1_LIVE: dict[str, tuple[str, str]] = {
    "backup_worker_db_host": ("backup-worker.env", "BACKUP_WORKER_DB_HOST"),
    "backup_worker_db_user": ("backup-worker.env", "BACKUP_WORKER_MYSQL_USER"),
    "backup_worker_db_password": ("backup-worker.env", "DB_DUMP_MYSQL_PWD"),
    "backup_worker_bucket": ("backup-worker.env", "BACKUP_WORKER_COPY_PRIMARY_BUCKET"),
    "backup_worker_s3_endpoint": ("backup-worker.env", "BACKUP_WORKER_COPY_PRIMARY_ENDPOINT"),
    "backup_worker_s3_region": ("backup-worker.env", "BACKUP_WORKER_COPY_PRIMARY_REGION"),
    "backup_worker_s3_access_key_id": (
        "backup-worker.env",
        "BACKUP_WORKER_COPY_PRIMARY_ACCESS_KEY_ID",
    ),
    "backup_worker_s3_secret_access_key": (
        "backup-worker.env",
        "BACKUP_WORKER_COPY_PRIMARY_SECRET_ACCESS_KEY",
    ),
    "backup_restore_state_copy_recipient": ("state-copy.env", "STATE_COPY_RECIPIENT"),
    "backup_restore_state_copy_dest_access_key_id": (
        "state-copy.env",
        "STATE_COPY_DEST_ACCESS_KEY_ID",
    ),
    "backup_restore_state_copy_estate_bucket": ("state-copy.env", "STATE_COPY_ESTATE_BUCKET"),
    "backup_restore_state_copy_estate_endpoint": ("state-copy.env", "STATE_COPY_ESTATE_ENDPOINT"),
    "backup_restore_state_copy_estate_region": ("state-copy.env", "STATE_COPY_ESTATE_REGION"),
    "backup_restore_state_copy_estate_access_key_id": (
        "state-copy.env",
        "STATE_COPY_ESTATE_ACCESS_KEY_ID",
    ),
    "backup_restore_state_copy_tenant_bucket": ("state-copy.env", "STATE_COPY_TENANT_BUCKET"),
    "backup_restore_state_copy_tenant_endpoint": ("state-copy.env", "STATE_COPY_TENANT_ENDPOINT"),
    "backup_restore_state_copy_tenant_region": ("state-copy.env", "STATE_COPY_TENANT_REGION"),
    "backup_restore_state_copy_tenant_access_key_id": (
        "state-copy.env",
        "STATE_COPY_TENANT_ACCESS_KEY_ID",
    ),
}
APP1_LIVE: dict[str, tuple[str, str]] = {
    "website_app1_smtp_host": ("website.env", "CONTACT_SMTP_HOST"),
    "website_app1_smtp_port": ("website.env", "CONTACT_SMTP_PORT"),
    "website_app1_smtp_user": ("website.env", "CONTACT_SMTP_USER"),
    "website_app1_smtp_password": ("website.env", "CONTACT_SMTP_PASSWORD"),
}
STACKS_KEY = "tenant_compose_stacks"
APP1_KEYS = (*APP1_LIVE, STACKS_KEY)
# Two made-up tenants and their uids, in the order the volume program lists them.
STACK_CLAIMS = (("tenant-a", 30901), ("tenant-b", 30902))
# The app1 slot list is typed, never live: one stack, its public key, and no adopt by default.
SLOTS_KEY = "deploy_slot_keys_slots"
SLOT_STACK = "tenant-alpha"
SLOT_KEY = "ssh-ed25519 " + "A" * 68
SLOT_LINE = f"{SLOT_STACK} {SLOT_KEY}"
# What a fill of app1 is answered at the slot prompt: one line, then the empty line that ends it.
SLOT_ANSWERS = (SLOT_LINE, "")
# No host's row holds the tenant stacks yet (the tenant ring's app host gets that row later), so
# app1's real row neither seeds nor sets them. The tests of the tool's stack path give app1's row
# the key for the length of each test, in the place a row would hold it, because app1's other
# inputs are the ones the rig lays out. TableTests and FillTests run on the real rows.
STACKS_ROUTED = mock.patch.dict(
    tool.HOSTS,
    {"app1": (*(key for key in tool.HOSTS["app1"] if key != SLOTS_KEY), STACKS_KEY, SLOTS_KEY)},
)
# Typed only on edge1: the CI jump account's name exists nowhere on the host to read.
JUMP_KEY = "ci_jump_user"
SPOOL_KEY = "ci_jump_spool_user"
# Typed only too: the mail host's publish-only ntfy token, one value that edge1 and mx1 both hold.
MX1_KEY = "ntfy_pager_mx1_token"
MX1_HOST_KEY = "mx1_abuse_page_token"
CA_KEY = "backup_worker_db_ca_pem"
TENANTS_KEY = "backup_worker_tenants"
TENANTS = [
    {"slug": "alpha", "recipient": RECIPIENT_A},
    {"slug": "beta", "recipient": RECIPIENT_B},
]
EDGE1_KEYS = (*EDGE1_LIVE, MX1_KEY, JUMP_KEY)
# The one typed ops1 key: no live file holds it, so the tool asks for it hidden, once.
PORTAL_SMTP_KEY = "control_plane_portal_support_smtp_password"
# The alpha owner sign-in subject: set alone with --set, never filled from a live file.
ALPHA_SUBJECT_KEY = "control_plane_portal_alpha_owner_subject"
OPS1_KEYS = (*OPS1_LIVE, CA_KEY, TENANTS_KEY, PORTAL_SMTP_KEY)


def value_for(key: str) -> str:
    """A distinct value per key, with the characters a URL or a secret really carries."""
    return f"SENT-{key}-a=b&c=d%2F=="


def stack_texts(slug: str) -> dict[str, str]:
    """The three files of a made-up tenant's stack, as the role would deliver them. Every text
    carries a sentinel, and the compose file of tenant-b has Windows line ends and no final
    newline, so a copy that tidied a file would not equal what is live."""
    compose = (
        f"# SENT-compose-{slug}\nname: {slug}\nservices:\n  ghost:\n    image: ${{IMAGE}}\n"
        "    environment:\n      database__connection__password: "
        "${GHOST_database__connection__password}\n"
    )
    if slug == "tenant-b":
        compose = compose.replace("\n", "\r\n").rstrip("\r\n")
    return {
        "compose_text": compose,
        "secrets_env_text": f"GHOST_database__connection__password=SENT-secret-{slug}-a=b&c==\n",
        "image_env_text": f"IMAGE=registry.example/{slug}@sha256:{'ab' * 32}\n",
    }


def stacks_document() -> list[dict[str, object]]:
    return [{"slug": slug, "uid": uid, **stack_texts(slug)} for slug, uid in STACK_CLAIMS]


def mapping_of(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise TypeError(type(value).__name__)
    return {str(key): item for key, item in value.items()}


def list_of(value: object) -> list[object]:
    if not isinstance(value, list):
        raise TypeError(type(value).__name__)
    return list(value)


def yaml_of(path: Path) -> dict[str, object]:
    return mapping_of(yaml.safe_load(path.read_text(encoding="utf-8")))


def template_pairs(path: Path) -> set[tuple[str, str]]:
    """(variable, NAME) of each NAME={{ variable }} line of an env template."""
    found: set[tuple[str, str]] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([A-Z][A-Z0-9_]*)=\{\{ (\w+) \}\}", line)
        if match:
            found.add((match.group(2), match.group(1)))
    return found


def tool_pairs(filename: str) -> set[tuple[str, str]]:
    return {
        (key, source.name)
        for key, sources in tool.SOURCES.items()
        for source in sources
        if source.kind == tool.ENV and source.filename == filename
    }


def input_of(expression: object) -> str:
    match = re.fullmatch(r"\{\{ (\w+) \}\}", str(expression))
    if match is None:
        raise ValueError(str(expression))
    return match.group(1)


def table_problems(rows: Mapping[str, Sequence[str]]) -> list[str]:
    """Every way the tool's rows and table disagree with the loader's rows."""
    found: list[str] = []
    for host, keys in rows.items():
        if host in tool.HOSTS:
            if set(tool.HOSTS[host]) != set(keys):
                found.append(f"{host}: the tool's row differs from the loader's row")
        elif host not in UNSUPPORTED:
            found.append(f"{host}: a host with a loader row that the tool does not classify")
    for host in tool.HOSTS:
        if host not in rows:
            found.append(f"{host}: a host of the tool with no loader row")
    return found


class TableTests(unittest.TestCase):
    """The tool's one table, held to the loader's rows and to the roles that write the files."""

    def setUp(self) -> None:
        self.loader = yaml_of(ROLES / "host_inputs" / "vars" / "main.yml")
        rows = mapping_of(self.loader["host_inputs_required_by_host"])
        self.rows = {host: [str(key) for key in list_of(keys)] for host, keys in rows.items()}

    def test_the_rows_of_the_tool_equal_the_loaders_rows_both_ways(self) -> None:
        self.assertEqual([], table_problems(self.rows))
        for host, keys in tool.HOSTS.items():
            self.assertEqual(len(keys), len(set(keys)), host)

    def test_the_ledger_writer_key_is_typed_once_with_set_and_never_filled(self) -> None:
        """The control: a key the fill asks for, or a non-hidden source, goes red."""
        key = "ring_controller_host_ledger_writer_key"
        self.assertIn(key, tool.HOSTS["ops1"])
        self.assertIn(key, tool.SET_ONLY)
        self.assertEqual(tool.SOURCES[key][0].kind, tool.TYPED)

    def test_a_set_only_key_is_an_optional_input_of_every_row_that_holds_it(self) -> None:
        optional = mapping_of(self.loader["host_inputs_optional_by_host"])
        for host, keys in tool.HOSTS.items():
            for key in tool.SET_ONLY.intersection(keys):
                self.assertIn(key, [str(k) for k in list_of(optional.get(host, []))], host)

    def test_a_new_loader_key_without_a_tool_mapping_is_found(self) -> None:
        rows = {host: [*keys] for host, keys in self.rows.items()}
        rows["edge1"].append("monitoring_stack_a_new_input")
        self.assertEqual(
            ["edge1: the tool's row differs from the loader's row"], table_problems(rows)
        )

    def test_a_new_loader_host_is_found_until_it_is_classified(self) -> None:
        rows = {**self.rows, "mx9": ["mx9_input"]}
        self.assertEqual(
            ["mx9: a host with a loader row that the tool does not classify"],
            table_problems(rows),
        )

    def test_every_key_of_a_row_has_a_source_and_no_source_is_orphaned(self) -> None:
        in_rows = {key for keys in tool.HOSTS.values() for key in keys}
        self.assertEqual(in_rows, set(tool.SOURCES) - tool.NOT_YET_ROUTED)
        for key, sources in tool.SOURCES.items():
            self.assertTrue(sources, key)

    def test_a_key_not_yet_routed_is_in_no_row_and_has_a_source(self) -> None:
        # Once a row names the key, it leaves the list: the list only shrinks.
        in_rows = {key for keys in tool.HOSTS.values() for key in keys}
        self.assertEqual(set(), in_rows & tool.NOT_YET_ROUTED)
        self.assertEqual(set(), tool.NOT_YET_ROUTED - set(tool.SOURCES))
        self.assertEqual(frozenset({STACKS_KEY}), tool.NOT_YET_ROUTED)
        for host, keys in self.rows.items():
            self.assertNotIn(STACKS_KEY, keys, host)

    def test_the_unsupported_hosts_are_real_hosts_of_the_loader(self) -> None:
        self.assertEqual(set(), UNSUPPORTED - set(self.rows))
        self.assertEqual(set(), UNSUPPORTED & set(tool.HOSTS))

    def test_the_destination_and_its_rules_are_the_loaders(self) -> None:
        self.assertEqual(
            str(self.loader["host_inputs_path"]), f"{tool.CONFIG_DIR}/{tool.DEST_NAME}"
        )
        self.assertEqual(list(self.loader["host_inputs_ancestors"]), list(tool.ANCESTORS))  # type: ignore[call-overload]
        self.assertEqual(self.loader["host_inputs_owner_uid"], tool.ROOT_UID)
        self.assertEqual(self.loader["host_inputs_group_gid"], tool.ROOT_GID)
        self.assertEqual(str(self.loader["host_inputs_file_mode"]), f"{tool.FILE_MODE:04o}")

    def test_monitoring_env_names_equal_the_roles(self) -> None:
        monitoring = yaml_of(ROLES / "monitoring_stack" / "vars" / "main.yml")
        keys = [mapping_of(item) for item in list_of(monitoring["monitoring_stack_env_keys"])]
        role = {(input_of(item["value"]), str(item["key"])) for item in keys}
        pager = self.pager_pairs()
        # The hand runbook put the four NTFY_ lines in monitoring.env before the role wrote
        # them to the pager's own file, so that file is the second place to look for them.
        self.assertEqual(role | pager, tool_pairs("monitoring.env"))
        self.assertEqual(
            f"{tool.CONFIG_DIR}/monitoring.env", str(monitoring["monitoring_stack_env_file"])
        )

    def pager_pairs(self) -> set[tuple[str, str]]:
        pager = yaml_of(ROLES / "ntfy_pager" / "vars" / "main.yml")
        names = mapping_of(pager["ntfy_pager_env_names"])
        pairs: set[tuple[str, str]] = set()
        for entry in list_of(pager["ntfy_pager_env_lines"]):
            item = mapping_of(entry)
            match = re.fullmatch(r"\{\{ ntfy_pager_env_names\.(\w+) \}\}", str(item["key"]))
            if match is None:
                raise ValueError(str(item["key"]))
            pairs.add((input_of(item["value"]), str(names[match.group(1)])))
        return pairs

    def test_pager_env_names_equal_the_role_and_come_first(self) -> None:
        pager = yaml_of(ROLES / "ntfy_pager" / "vars" / "main.yml")
        self.assertEqual(self.pager_pairs(), tool_pairs("ntfy-pager.env"))
        self.assertEqual(f"{tool.CONFIG_DIR}/ntfy-pager.env", str(pager["ntfy_pager_env_file"]))
        for _, name in self.pager_pairs():
            key = next(k for k, ss in tool.SOURCES.items() for s in ss if s.name == name)
            self.assertEqual(
                ["ntfy-pager.env", "monitoring.env"], [s.filename for s in tool.SOURCES[key]]
            )

    def test_backup_worker_env_names_equal_the_role(self) -> None:
        worker = yaml_of(ROLES / "backup_worker" / "vars" / "main.yml")
        ops1 = set(self.rows["ops1"])
        role = {
            pair
            for pair in template_pairs(
                ROLES / "backup_worker" / "templates" / "backup-worker.env.j2"
            )
            if pair[0] in ops1
        }
        self.assertEqual(role, tool_pairs("backup-worker.env"))
        self.assertEqual(
            f"{tool.CONFIG_DIR}/backup-worker.env", str(worker["backup_worker_env_file"])
        )

    def test_state_copy_env_names_equal_the_role(self) -> None:
        restore = yaml_of(ROLES / "backup_restore" / "vars" / "main.yml")
        # The bucket, endpoint and region of the destination are the worker's inputs repeated
        # on a line of the file; the file is not their source.
        role = {
            pair
            for pair in template_pairs(ROLES / "backup_restore" / "templates" / "state-copy.env.j2")
            if pair[0].startswith("backup_restore_state_copy_")
        }
        self.assertEqual(role, tool_pairs("state-copy.env"))
        self.assertEqual(
            f"{tool.CONFIG_DIR}/state-copy.env", str(restore["backup_restore_state_copy_env_file"])
        )

    def test_website_env_names_equal_the_role(self) -> None:
        website = yaml_of(ROLES / "website_app1" / "defaults" / "main.yml")
        role = template_pairs(ROLES / "website_app1" / "templates" / "website.env.j2")
        self.assertEqual(role, tool_pairs("website.env"))
        self.assertEqual(f"{tool.CONFIG_DIR}/website.env", str(website["website_app1_env_file"]))

    def test_the_stack_paths_and_the_volume_program_are_the_tenant_compose_roles(self) -> None:
        role = yaml_of(ROLES / "tenant_compose" / "vars" / "main.yml")
        self.assertEqual(str(role["tenant_compose_stack_root"]), tool.STACK_ROOT)
        self.assertEqual(str(role["tenant_compose_config_root"]), tool.CONFIG_DIR)
        # One home: the program's path is the role's, and the key's one source is that program.
        self.assertEqual(str(role["tenant_compose_volume_program"]), tool.VOLUME_PROGRAM)
        self.assertEqual((tool.Source(tool.STACKS, tool.VOLUME_PROGRAM),), tool.SOURCES[STACKS_KEY])
        tasks = (ROLES / "tenant_compose" / "tasks" / "_stack.yml").read_text(encoding="utf-8")
        main = (ROLES / "tenant_compose" / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertIn("- --list-claims", main)
        for expected in (
            "tenant_compose_env_path: "
            "'{{ tenant_compose_config_root }}/{{ tenant_compose_stack.slug }}.env'",
            "tenant_compose_image_env_path: "
            "'{{ tenant_compose_config_root }}/{{ tenant_compose_stack.slug }}.image.env'",
            "dest: '{{ tenant_compose_project_dir }}/compose.yml'",
        ):
            self.assertIn(expected, tasks)

    def test_the_slug_uid_and_claim_rules_are_the_roles_module(self) -> None:
        module = (ROLES / "tenant_compose" / "library" / "tenant_compose_check.py").read_text(
            encoding="utf-8"
        )
        self.assertIn(f'SLUG_PATTERN = re.compile(r"{tool.SLUG_PATTERN.pattern}")', module)
        self.assertIn(f"SLUG_MAX_LENGTH = {tool.SLUG_MAX_LENGTH}", module)
        self.assertIn(f'SPOOL_SLUG = "{tool.SPOOL_SLUG}"', module)
        self.assertIn(f'CLAIM_LINE_PATTERN = re.compile(r"{tool.CLAIM_PATTERN.pattern}")', module)
        self.assertIn(f"UID_MIN = {tool.UID_RANGE.start}", module)
        self.assertIn(f"UID_MAX = {tool.UID_RANGE.stop - 1}", module)

    def test_the_ca_and_recipients_files_are_the_workers(self) -> None:
        worker = yaml_of(ROLES / "backup_worker" / "vars" / "main.yml")
        self.assertEqual((tool.Source(tool.WHOLE, "db1-ca.pem"),), tool.SOURCES[CA_KEY])
        self.assertEqual(
            (tool.Source(tool.RECIPIENTS, "backup-worker-recipients"),), tool.SOURCES[TENANTS_KEY]
        )
        self.assertEqual(f"{tool.CONFIG_DIR}/db1-ca.pem", str(worker["backup_worker_ca_file"]))
        self.assertEqual(
            f"{tool.CONFIG_DIR}/backup-worker-recipients",
            str(worker["backup_worker_recipients_file"]),
        )
        template = ROLES / "backup_worker" / "templates" / "backup-worker-recipients.j2"
        self.assertIn(
            "{{ tenant['slug'] }} {{ tenant['recipient'] }}", template.read_text(encoding="utf-8")
        )


class Rig:
    """A temporary /etc/branchleft, a context for the tool, and the answers it will be given."""

    def __init__(
        self,
        test: unittest.TestCase,
        answers: Sequence[str] = (),
        path_answers: Sequence[str] = (),
        euid: int | None = None,
    ) -> None:
        holder = tempfile.TemporaryDirectory()
        test.addCleanup(holder.cleanup)
        self.base = Path(holder.name)
        self.cfg = self.base / "branchleft"
        self.cfg.mkdir()
        self.cfg.chmod(0o755)
        self.answers = list(answers)
        self.jump_answer: str | None = value_for(JUMP_KEY)
        self.mx1_answer: str | None = value_for(MX1_KEY)
        self.path_answers = list(path_answers)
        self.prompts: list[str] = []
        self.flushes = 0
        self.out = io.StringIO()
        self.err = io.StringIO()
        self.uid = os.getuid()
        self.opt = self.base / "opt"
        self.opt.mkdir()
        self.opt.chmod(0o755)
        # What the volume program lists; None stands for a program that cannot be run.
        self.claims_text: str | None = ""
        self.claims_runs = 0
        self.ctx = tool.Context(
            config_dir=self.cfg,
            ancestors=(self.cfg,),
            euid=self.uid if euid is None else euid,
            root_uid=self.uid,
            root_gid=self.cfg.stat().st_gid,
            ask_secret=self.secret,
            ask_path=self.path,
            flush_input=self.flush,
            out=self.out,
            err=self.err,
            stack_root=self.opt,
            list_claims=self.claims,
        )

    def claims(self) -> str:
        self.claims_runs += 1
        if self.claims_text is None:
            raise tool.SeedError("claims")
        return self.claims_text

    def secret(self, prompt: str) -> str:
        self.prompts.append(prompt)
        # The jump account's name is typed on every edge1 fill and never live, whatever else a
        # test queues, so it is answered apart from the queue and the other prompts keep theirs.
        if prompt.startswith(f"{JUMP_KEY}: ") and self.jump_answer is not None:
            return self.jump_answer
        # The portal's support password is typed on every ops1 fill with no live file, so it is
        # answered apart from the queue as well; the other ops1 prompts keep their order.
        if prompt.startswith(f"{PORTAL_SMTP_KEY}: "):
            return value_for(PORTAL_SMTP_KEY)
        if prompt.startswith(f"{MX1_KEY}: ") and self.mx1_answer is not None:
            return self.mx1_answer
        if prompt.startswith(f"{MX1_HOST_KEY}: ") and self.mx1_answer is not None:
            return self.mx1_answer
        if not self.answers:
            raise EOFError
        return self.answers.pop(0)

    def flush(self) -> None:
        self.flushes += 1

    def path(self, prompt: str) -> str:
        self.prompts.append(prompt)
        if not self.path_answers:
            raise EOFError
        return self.path_answers.pop(0)

    def run(self, *argv: str) -> int:
        return tool.main(list(argv), self.ctx)

    @property
    def dest(self) -> Path:
        return self.cfg / tool.DEST_NAME

    @property
    def stdout(self) -> str:
        return self.out.getvalue()

    @property
    def everything(self) -> str:
        return self.out.getvalue() + self.err.getvalue() + "".join(self.prompts)

    def put(self, name: str, text: str, mode: int = 0o600) -> Path:
        path = self.cfg / name
        path.write_text(text, encoding="utf-8")
        path.chmod(mode)
        return path

    def seed_edge1(self, skip: Sequence[str] = (), pager_in_monitoring: bool = False) -> None:
        files: dict[str, list[str]] = {"monitoring.env": [], "ntfy-pager.env": []}
        for key, (filename, name) in EDGE1_LIVE.items():
            if key in skip:
                continue
            if pager_in_monitoring and filename == "ntfy-pager.env":
                filename = "monitoring.env"
            files[filename].append(f"{name}={value_for(key)}\n")
        for filename, lines in files.items():
            if lines:
                self.put(filename, "".join(lines))

    def seed_ops1(self, skip: Sequence[str] = ()) -> None:
        files: dict[str, list[str]] = {"backup-worker.env": [], "state-copy.env": []}
        for key, (filename, name) in OPS1_LIVE.items():
            if key not in skip:
                files[filename].append(f"{name}={value_for(key)}\n")
        for filename, lines in files.items():
            if lines:
                self.put(filename, "".join(lines))
        if CA_KEY not in skip:
            self.put("db1-ca.pem", PEM)
        if TENANTS_KEY not in skip:
            self.put(
                "backup-worker-recipients",
                "".join(f"{t['slug']} {t['recipient']}\n" for t in TENANTS),
            )

    def seed_app1(self, skip: Sequence[str] = ()) -> None:
        lines = [
            f"{name}={app1_value(key)}\n" for key, (_, name) in APP1_LIVE.items() if key not in skip
        ]
        if lines:
            self.put("website.env", "".join(lines))
        if STACKS_KEY not in skip:
            self.seed_stacks()

    def seed_stacks(self, claims: Sequence[tuple[str, int]] = STACK_CLAIMS) -> None:
        """List the tenants as claimed, and lay each one's three files out as they are live."""
        self.claims_text = "".join(f"{slug}={uid}\n" for slug, uid in claims)
        for slug, _ in claims:
            texts = stack_texts(slug)
            directory = self.opt / slug
            directory.mkdir()
            directory.chmod(0o755)
            (directory / "compose.yml").write_bytes(texts["compose_text"].encode("utf-8"))
            (directory / "compose.yml").chmod(0o644)
            self.put(f"{slug}.env", texts["secrets_env_text"])
            self.put(f"{slug}.image.env", texts["image_env_text"])

    def document(self) -> dict[str, object]:
        return mapping_of(json.loads(self.dest.read_text(encoding="utf-8")))


def edge1_document() -> dict[str, object]:
    return {key: value_for(key) for key in EDGE1_KEYS}


def ops1_document() -> dict[str, object]:
    document: dict[str, object] = {key: value_for(key) for key in OPS1_LIVE}
    document[CA_KEY] = PEM
    document[TENANTS_KEY] = TENANTS
    document[PORTAL_SMTP_KEY] = value_for(PORTAL_SMTP_KEY)
    return {key: document[key] for key in OPS1_KEYS}


def app1_value(key: str) -> str:
    """The host, port and user are made-up names, the port as the text a file holds; the password
    is a sentinel, so the leak test covers it."""
    plain = {
        "website_app1_smtp_host": "smtp.example.test",
        "website_app1_smtp_port": "587",
        "website_app1_smtp_user": "mailer.example.test",
    }
    return plain.get(key, value_for(key))


def app1_document(stacks: bool = True) -> dict[str, object]:
    """app1's file as the tool writes it; with the stacks only under STACKS_ROUTED."""
    document: dict[str, object] = {key: app1_value(key) for key in APP1_LIVE}
    if stacks:
        document[STACKS_KEY] = stacks_document()
    document[SLOTS_KEY] = [{"stack": SLOT_STACK, "public_key": SLOT_KEY, "adopt_existing": False}]
    return document


class FillTests(unittest.TestCase):
    def test_edge1_is_filled_from_the_live_files_and_only_two_inputs_are_typed(self) -> None:
        rig = Rig(self)
        rig.seed_edge1()
        self.assertEqual(0, rig.run("--host", "edge1"))
        self.assertEqual(edge1_document(), rig.document())
        self.assertEqual([f"{MX1_KEY}: ", f"{JUMP_KEY}: "], rig.prompts)
        for key in EDGE1_KEYS:
            self.assertIn(key, rig.stdout)
        self.assertIn("still missing (0): none", rig.stdout)
        self.assertIn(f"typed (2): {MX1_KEY}, {JUMP_KEY}", rig.stdout)
        self.assertIn(f"filled from live ({len(EDGE1_LIVE)}):", rig.stdout)
        self.assertNotIn(value_for(JUMP_KEY), rig.everything)
        self.assertNotIn(value_for(MX1_KEY), rig.everything)

    def test_mx1_has_no_live_file_and_its_one_input_is_typed(self) -> None:
        # The mail host's file holds the publish-only token and nothing else, typed hidden.
        rig = Rig(self)
        self.assertEqual(0, rig.run("--host", "mx1"))
        self.assertEqual({MX1_HOST_KEY: value_for(MX1_KEY)}, rig.document())
        self.assertEqual([f"{MX1_HOST_KEY}: "], rig.prompts)
        self.assertIn(f"typed (1): {MX1_HOST_KEY}", rig.stdout)
        self.assertIn("still missing (0): none", rig.stdout)
        self.assertNotIn(value_for(MX1_KEY), rig.everything)

    def test_mx1_with_no_terminal_writes_nothing_and_names_the_key(self) -> None:
        rig = Rig(self)
        rig.mx1_answer = None
        self.assertEqual(1, rig.run("--host", "mx1"))
        self.assertFalse(rig.dest.exists())
        self.assertIn(f"still missing (1): {MX1_HOST_KEY}", rig.stdout)

    def test_the_same_token_on_both_hosts_is_one_value_typed_twice_never_printed(self) -> None:
        edge = Rig(self)
        mail = Rig(self)
        edge.seed_edge1()
        self.assertEqual(0, edge.run("--host", "edge1"))
        self.assertEqual(0, mail.run("--host", "mx1"))
        self.assertEqual(edge.document()[MX1_KEY], mail.document()[MX1_HOST_KEY])

    def test_the_mail_host_token_is_set_alone_on_an_edge1_file_placed_without_it(self) -> None:
        rig = Rig(self)
        rig.seed_edge1()
        document = {k: v for k, v in edge1_document().items() if k != MX1_KEY}
        rig.put(tool.DEST_NAME, json.dumps(document))
        self.assertEqual(0, rig.run("--host", "edge1", "--set", MX1_KEY))
        self.assertEqual(edge1_document(), rig.document())
        self.assertEqual([f"{MX1_KEY}: "], rig.prompts)
        self.assertNotIn(value_for(MX1_KEY), rig.everything)

    def test_edget_has_no_live_file_and_only_the_two_jump_accounts_are_typed(self) -> None:
        # edge-t is a new host: nothing on it to read, so the two inputs of its row are typed,
        # the account the gated run jumps through and the second account for the spool tunnels.
        rig = Rig(self, answers=[value_for(SPOOL_KEY)])
        self.assertEqual(0, rig.run("--host", "edget"))
        self.assertEqual(
            {JUMP_KEY: value_for(JUMP_KEY), SPOOL_KEY: value_for(SPOOL_KEY)}, rig.document()
        )
        self.assertEqual([f"{JUMP_KEY}: ", f"{SPOOL_KEY}: "], rig.prompts)
        self.assertIn(f"typed (2): {JUMP_KEY}, {SPOOL_KEY}", rig.stdout)
        self.assertIn("still missing (0): none", rig.stdout)
        self.assertNotIn(value_for(JUMP_KEY), rig.everything)
        self.assertNotIn(value_for(SPOOL_KEY), rig.everything)

    def test_the_second_account_is_added_to_the_file_edget_already_has(self) -> None:
        # The path the owner takes once the spool tunnels are wanted: edget's file holds the
        # first account's name, and one --set adds the second without touching it.
        rig = Rig(self, answers=["typed-spool-account"])
        rig.jump_answer = None
        rig.put(tool.DEST_NAME, json.dumps({JUMP_KEY: "typed-jump-account"}))
        self.assertEqual(0, rig.run("--host", "edget", "--set", SPOOL_KEY))
        self.assertEqual(
            {JUMP_KEY: "typed-jump-account", SPOOL_KEY: "typed-spool-account"}, rig.document()
        )
        self.assertEqual(0o600, stat.S_IMODE(rig.dest.stat().st_mode))
        self.assertEqual([f"{SPOOL_KEY}: "], rig.prompts)
        self.assertIn(f"set {SPOOL_KEY} ({len('typed-spool-account')} bytes)", rig.stdout)
        self.assertNotIn("typed-spool-account", rig.everything)
        self.assertNotIn("typed-jump-account", rig.everything)

    def test_the_pager_keys_are_found_in_monitoring_env_when_the_pager_file_is_absent(self) -> None:
        rig = Rig(self)
        rig.seed_edge1(pager_in_monitoring=True)
        self.assertFalse((rig.cfg / "ntfy-pager.env").exists())
        self.assertEqual(0, rig.run("--host", "edge1"))
        self.assertEqual(edge1_document(), rig.document())

    def test_the_pager_file_wins_over_monitoring_env(self) -> None:
        rig = Rig(self)
        rig.seed_edge1()
        rig.put(
            "monitoring.env", (rig.cfg / "monitoring.env").read_text() + "NTFY_PAGER_TOKEN=old\n"
        )
        self.assertEqual(0, rig.run("--host", "edge1"))
        self.assertEqual(
            value_for("ntfy_pager_pager_token"), rig.document()["ntfy_pager_pager_token"]
        )

    def test_a_value_is_taken_raw_after_the_first_equals_sign(self) -> None:
        rig = Rig(self)
        rig.seed_edge1(skip=["monitoring_stack_snds_data_url"])
        url = "https://example.invalid/d?key=A%2FB&format=csv&pad=="
        rig.put(
            "monitoring.env", (rig.cfg / "monitoring.env").read_text() + f"SNDS_DATA_URL={url}\n"
        )
        self.assertEqual(0, rig.run("--host", "edge1"))
        self.assertEqual(url, rig.document()["monitoring_stack_snds_data_url"])

    def test_comments_and_blank_lines_are_ignored(self) -> None:
        rig = Rig(self)
        rig.seed_edge1()
        text = (rig.cfg / "monitoring.env").read_text()
        rig.put("monitoring.env", f"# the stack's secrets\n\n{text}\n# end\n")
        self.assertEqual(0, rig.run("--host", "edge1"))
        self.assertEqual(edge1_document(), rig.document())

    def test_ops1_is_filled_from_the_five_live_sources(self) -> None:
        rig = Rig(self, answers=[value_for(PORTAL_SMTP_KEY)])
        rig.seed_ops1()
        self.assertEqual(0, rig.run("--host", "ops1"))
        document = rig.document()
        self.assertEqual(ops1_document(), document)
        self.assertEqual(TENANTS, document[TENANTS_KEY])
        self.assertEqual(PEM, document[CA_KEY])
        self.assertEqual(1, len(rig.prompts))
        self.assertIn(PORTAL_SMTP_KEY, rig.prompts[0])

    def test_ops1_alpha_owner_subject_is_set_alone_and_hidden(self) -> None:
        # The alpha owner's sign-in subject is set once with --set on an ops1 file already written.
        rig = Rig(self, answers=[value_for(PORTAL_SMTP_KEY), value_for(ALPHA_SUBJECT_KEY)])
        rig.seed_ops1()
        self.assertEqual(0, rig.run("--host", "ops1"))
        before = rig.document()
        self.assertNotIn(ALPHA_SUBJECT_KEY, before)
        rig.answers = [value_for(ALPHA_SUBJECT_KEY)]
        self.assertEqual(0, rig.run("--host", "ops1", "--set", ALPHA_SUBJECT_KEY))
        after = {**before, ALPHA_SUBJECT_KEY: value_for(ALPHA_SUBJECT_KEY)}
        self.assertEqual(after, rig.document())
        self.assertEqual(f"{ALPHA_SUBJECT_KEY}: ", rig.prompts[-1])
        self.assertNotIn(value_for(ALPHA_SUBJECT_KEY), rig.everything)

    def test_every_value_but_the_tenants_is_a_string(self) -> None:
        rig = Rig(self, answers=[value_for(PORTAL_SMTP_KEY)])
        rig.seed_ops1()
        rig.run("--host", "ops1")
        for key, value in rig.document().items():
            if key != TENANTS_KEY:
                self.assertIsInstance(value, str, key)

    def test_a_key_missing_live_is_asked_with_a_hidden_prompt_naming_it(self) -> None:
        rig = Rig(self, answers=["typed-snds-value"])
        rig.seed_edge1(skip=["monitoring_stack_snds_data_url"])
        self.assertEqual(0, rig.run("--host", "edge1"))
        self.assertIn("monitoring_stack_snds_data_url", rig.prompts[0])
        self.assertEqual("typed-snds-value", rig.document()["monitoring_stack_snds_data_url"])
        self.assertEqual(3, len(rig.prompts))
        self.assertIn(
            f"typed (3): monitoring_stack_snds_data_url, {MX1_KEY}, {JUMP_KEY}", rig.stdout
        )
        self.assertNotIn("typed-snds-value", rig.everything)

    def test_a_live_value_is_never_prompted_over(self) -> None:
        rig = Rig(self, answers=["typed"])
        rig.seed_edge1()
        rig.run("--host", "edge1")
        self.assertEqual([f"{MX1_KEY}: ", f"{JUMP_KEY}: "], rig.prompts)
        self.assertEqual(["typed"], rig.answers)

    def test_an_empty_answer_writes_nothing_and_names_the_key(self) -> None:
        rig = Rig(self, answers=[""])
        rig.seed_edge1(skip=["monitoring_stack_snds_data_url"])
        self.assertEqual(1, rig.run("--host", "edge1"))
        self.assertFalse(rig.dest.exists())
        self.assertIn("still missing (1): monitoring_stack_snds_data_url", rig.stdout)
        self.assertIn("nothing written", rig.stdout)

    def test_a_blank_answer_counts_as_empty(self) -> None:
        rig = Rig(self, answers=["   "])
        rig.seed_edge1(skip=["monitoring_stack_snds_data_url"])
        self.assertEqual(1, rig.run("--host", "edge1"))
        self.assertFalse(rig.dest.exists())

    def test_no_terminal_writes_nothing_and_lists_every_missing_key(self) -> None:
        rig = Rig(self)
        rig.jump_answer = None
        rig.mx1_answer = None
        self.assertEqual(1, rig.run("--host", "edge1"))
        self.assertFalse(rig.dest.exists())
        self.assertIn(f"still missing ({len(EDGE1_KEYS)}):", rig.stdout)
        for key in EDGE1_KEYS:
            self.assertIn(key, rig.stdout)

    def test_nothing_is_written_when_one_of_twenty_is_missing(self) -> None:
        rig = Rig(self)
        rig.seed_ops1(skip=["backup_restore_state_copy_recipient"])
        self.assertEqual(1, rig.run("--host", "ops1"))
        self.assertFalse(rig.dest.exists())
        self.assertIn("still missing (1): backup_restore_state_copy_recipient", rig.stdout)
        self.assertIn("filled from live (19)", rig.stdout)
        self.assertEqual([], list(rig.cfg.glob("*.tmp")))

    def test_a_value_empty_in_the_live_file_is_missing(self) -> None:
        rig = Rig(self, answers=["typed"])
        rig.seed_edge1()
        text = (
            (rig.cfg / "monitoring.env")
            .read_text()
            .replace(value_for("monitoring_stack_smtp_username"), "")
        )
        rig.put("monitoring.env", text)
        self.assertEqual(0, rig.run("--host", "edge1"))
        self.assertEqual("typed", rig.document()["monitoring_stack_smtp_username"])

    def test_tenants_are_typed_as_lines_until_an_empty_one(self) -> None:
        answers = [f"alpha {RECIPIENT_A}", "not-two-fields", f"beta {RECIPIENT_B}", ""]
        rig = Rig(self, answers=answers)
        rig.seed_ops1(skip=[TENANTS_KEY])
        self.assertEqual(0, rig.run("--host", "ops1"))
        self.assertEqual(TENANTS, rig.document()[TENANTS_KEY])
        self.assertNotIn(RECIPIENT_A, rig.everything)

    def test_no_tenant_typed_is_missing(self) -> None:
        rig = Rig(self, answers=[""])
        rig.seed_ops1(skip=[TENANTS_KEY])
        self.assertEqual(1, rig.run("--host", "ops1"))
        self.assertIn(f"still missing (1): {TENANTS_KEY}", rig.stdout)

    def test_the_ca_is_asked_as_a_path_to_a_pem_file(self) -> None:
        rig = Rig(self)
        rig.seed_ops1(skip=[CA_KEY])
        pem_file = rig.base / "ca.pem"
        pem_file.write_text(PEM, encoding="utf-8")
        pem_file.chmod(0o600)
        rig.path_answers = [str(pem_file)]
        self.assertEqual(0, rig.run("--host", "ops1"))
        self.assertEqual(PEM, rig.document()[CA_KEY])

    def test_a_ca_file_holding_a_private_key_is_refused(self) -> None:
        rig = Rig(self)
        rig.seed_ops1(skip=[CA_KEY])
        pem_file = rig.base / "ca.pem"
        pem_file.write_text(PEM + "-----BEGIN " + "PRIVATE KEY-----\nSENTKEY\n", encoding="utf-8")
        pem_file.chmod(0o600)
        rig.path_answers = [str(pem_file)]
        self.assertEqual(1, rig.run("--host", "ops1"))
        self.assertIn(f"still missing (1): {CA_KEY}", rig.stdout)
        self.assertFalse(rig.dest.exists())

    def test_a_ca_path_that_does_not_exist_is_missing(self) -> None:
        rig = Rig(self, path_answers=[str(Path(tempfile.gettempdir()) / "absent-ca.pem")])
        rig.seed_ops1(skip=[CA_KEY])
        self.assertEqual(1, rig.run("--host", "ops1"))
        self.assertIn(f"still missing (1): {CA_KEY}", rig.stdout)

    def test_a_live_ca_that_is_not_a_certificate_is_not_used(self) -> None:
        rig = Rig(self)
        rig.seed_ops1()
        rig.put("db1-ca.pem", "-----BEGIN " + "PRIVATE KEY-----\nSENTKEY\n")
        self.assertEqual(1, rig.run("--host", "ops1"))
        self.assertIn(CA_KEY, rig.stdout)
        self.assertNotIn("SENTKEY", rig.everything)

    def test_app1_is_filled_from_website_env_and_the_slots_are_typed(self) -> None:
        rig = Rig(self, answers=[SLOT_LINE, ""])
        rig.seed_app1()
        self.assertEqual(0, rig.run("--host", "app1"))
        self.assertEqual(app1_document(stacks=False), rig.document())
        # One prompt for the slot line and one for the empty line that ends the list.
        self.assertEqual(2, len(rig.prompts))
        self.assertTrue(all(SLOTS_KEY in prompt for prompt in rig.prompts))
        self.assertIn(
            "filled from live (4): website_app1_smtp_host, website_app1_smtp_port, "
            "website_app1_smtp_user, website_app1_smtp_password",
            rig.stdout,
        )
        self.assertIn(f"typed (1): {SLOTS_KEY}", rig.stdout)
        self.assertIn("still missing (0): none", rig.stdout)

    def test_app1_seeds_no_tenant_stack_and_never_runs_the_volume_program(self) -> None:
        # app1's row does not hold the stacks: tenant stacks laid out on the host are not read.
        rig = Rig(self, answers=[SLOT_LINE, ""])
        rig.seed_app1()
        self.assertEqual(0, rig.run("--host", "app1"))
        self.assertNotIn(STACKS_KEY, rig.document())
        self.assertNotIn("tenant stacks seeded", rig.stdout)
        self.assertEqual(0, rig.claims_runs)

    def test_setting_the_stacks_on_app1_is_refused_and_changes_nothing(self) -> None:
        rig = Rig(self)
        rig.seed_app1()
        rig.put(tool.DEST_NAME, json.dumps(app1_document(stacks=False)))
        before = rig.dest.read_bytes()
        self.assertEqual(1, rig.run("--host", "app1", "--set", STACKS_KEY))
        self.assertEqual(before, rig.dest.read_bytes())
        self.assertIn(tool.MESSAGES["bad-key"], rig.err.getvalue())
        self.assertEqual(0, rig.claims_runs)

    def test_app1_port_stays_a_string(self) -> None:
        rig = Rig(self, answers=[SLOT_LINE, ""])
        rig.seed_app1()
        self.assertEqual(0, rig.run("--host", "app1"))
        port = rig.document()["website_app1_smtp_port"]
        self.assertEqual("587", port)
        self.assertIsInstance(port, str)

    def test_an_app1_key_missing_from_website_env_is_still_missing_and_nothing_is_written(
        self,
    ) -> None:
        rig = Rig(self)
        rig.seed_app1(skip=["website_app1_smtp_port"])
        self.assertEqual(1, rig.run("--host", "app1"))
        self.assertIn(
            f"still missing (2): website_app1_smtp_port, {SLOTS_KEY}",
            rig.stdout,
        )
        self.assertFalse(rig.dest.exists())

    def test_app1_without_a_slot_is_missing_and_nothing_is_written(self) -> None:
        rig = Rig(self, answers=[""])
        rig.seed_app1()
        self.assertEqual(1, rig.run("--host", "app1"))
        self.assertIn(f"still missing (1): {SLOTS_KEY}", rig.stdout)
        self.assertFalse(rig.dest.exists())


@STACKS_ROUTED
class StackTests(unittest.TestCase):
    """A host's tenant stacks: the tenants the volume program lists, from the files that are live.
    Run as app1 with the key in its row (STACKS_ROUTED); no real row holds it yet."""

    def test_the_stacks_equal_the_live_files_byte_for_byte_in_the_claimed_order(self) -> None:
        rig = Rig(self, answers=SLOT_ANSWERS)
        rig.seed_app1()
        self.assertEqual(0, rig.run("--host", "app1"))
        stacks = list_of(rig.document()[STACKS_KEY])
        self.assertEqual(stacks_document(), stacks)
        for entry in stacks:
            self.assertIsInstance(mapping_of(entry)["uid"], int)
        # The odd one is kept as it is: Windows line ends, no final newline.
        self.assertEqual(
            stack_texts("tenant-b")["compose_text"], mapping_of(stacks[1])["compose_text"]
        )
        self.assertFalse(str(mapping_of(stacks[1])["compose_text"]).endswith("\n"))

    def test_a_stack_is_never_prompted_for(self) -> None:
        rig = Rig(self, answers=SLOT_ANSWERS)
        rig.seed_app1()
        self.assertEqual(0, rig.run("--host", "app1"))
        self.assertNotIn(STACKS_KEY, "".join(rig.prompts))

    def test_the_report_names_the_tenants_and_no_value(self) -> None:
        rig = Rig(self, answers=SLOT_ANSWERS)
        rig.seed_app1()
        self.assertEqual(0, rig.run("--host", "app1"))
        self.assertIn(
            "tenant stacks seeded (2): tenant-a, tenant-b; "
            "claimed with no stack on the host, left out (0): none",
            rig.stdout,
        )

    def test_a_tenant_claimed_with_no_stack_on_the_host_is_left_out_by_name(self) -> None:
        rig = Rig(self, answers=SLOT_ANSWERS)
        rig.seed_app1()
        rig.claims_text = (rig.claims_text or "") + "tenant-c=30903\n"
        self.assertEqual(0, rig.run("--host", "app1"))
        self.assertEqual(stacks_document(), rig.document()[STACKS_KEY])
        self.assertIn("left out (1): tenant-c", rig.stdout)

    def test_a_tenant_with_only_some_of_its_three_files_is_not_guessed(self) -> None:
        for gone in ("tenant-a.env", "tenant-a.image.env"):
            with self.subTest(gone=gone):
                rig = Rig(self, answers=SLOT_ANSWERS)
                rig.seed_app1()
                (rig.cfg / gone).unlink()
                self.assertEqual(1, rig.run("--host", "app1"))
                self.assertIn("tenant-a (some of the stack's three files are missing)", rig.stdout)
                self.assertIn("still missing (1): tenant_compose_stacks", rig.stdout)
                self.assertFalse(rig.dest.exists())

    def test_a_tenant_whose_compose_file_is_missing_is_not_guessed(self) -> None:
        rig = Rig(self, answers=SLOT_ANSWERS)
        rig.seed_app1()
        (rig.opt / "tenant-a" / "compose.yml").unlink()
        self.assertEqual(1, rig.run("--host", "app1"))
        self.assertFalse(rig.dest.exists())

    def test_an_empty_stack_file_is_not_used(self) -> None:
        for name in ("tenant-a.env", "tenant-a.image.env"):
            with self.subTest(name=name):
                rig = Rig(self, answers=SLOT_ANSWERS)
                rig.seed_app1()
                rig.put(name, "  \n")
                self.assertEqual(1, rig.run("--host", "app1"))
                self.assertIn("tenant-a (a stack file is empty)", rig.stdout)
                self.assertFalse(rig.dest.exists())

    def test_a_stack_file_that_is_a_link_is_not_read(self) -> None:
        rig = Rig(self, answers=SLOT_ANSWERS)
        rig.seed_app1()
        target = rig.base / "elsewhere"
        target.write_text("GHOST_x=SENT-linked\n", encoding="utf-8")
        (rig.cfg / "tenant-a.env").unlink()
        (rig.cfg / "tenant-a.env").symlink_to(target)
        self.assertEqual(1, rig.run("--host", "app1"))
        self.assertIn("tenant-a.env (link or unreadable)", rig.stdout)
        self.assertNotIn("SENT-linked", rig.everything)
        self.assertFalse(rig.dest.exists())

    def test_a_stack_file_others_can_write_is_not_read(self) -> None:
        rig = Rig(self, answers=SLOT_ANSWERS)
        rig.seed_app1()
        (rig.opt / "tenant-b" / "compose.yml").chmod(0o666)
        self.assertEqual(1, rig.run("--host", "app1"))
        self.assertIn("tenant-b compose.yml (writable by others)", rig.stdout)
        self.assertFalse(rig.dest.exists())

    def test_a_stack_directory_that_is_a_link_or_open_to_others_is_not_read(self) -> None:
        rig = Rig(self, answers=SLOT_ANSWERS)
        rig.seed_app1()
        (rig.opt / "tenant-a").rename(rig.base / "moved")
        (rig.opt / "tenant-a").symlink_to(rig.base / "moved")
        self.assertEqual(1, rig.run("--host", "app1"))
        self.assertIn(
            "tenant-a directory (not a real directory owned by root and closed)", rig.stdout
        )
        self.assertFalse(rig.dest.exists())
        rig = Rig(self, answers=SLOT_ANSWERS)
        rig.seed_app1()
        (rig.opt / "tenant-b").chmod(0o777)
        self.assertEqual(1, rig.run("--host", "app1"))
        self.assertIn("tenant-b directory (not a real directory", rig.stdout)

    def test_a_program_that_cannot_run_writes_nothing_and_asks_nothing(self) -> None:
        rig = Rig(self, answers=SLOT_ANSWERS)
        rig.seed_app1()
        rig.claims_text = None
        self.assertEqual(1, rig.run("--host", "app1"))
        self.assertIn("volume claims (the program could not be run)", rig.stdout)
        self.assertIn("still missing (1): tenant_compose_stacks", rig.stdout)
        self.assertNotIn(STACKS_KEY, "".join(rig.prompts))
        self.assertFalse(rig.dest.exists())

    def test_no_claims_at_all_writes_nothing(self) -> None:
        rig = Rig(self, answers=SLOT_ANSWERS)
        rig.seed_app1()
        rig.claims_text = ""
        self.assertEqual(1, rig.run("--host", "app1"))
        self.assertIn("still missing (1): tenant_compose_stacks", rig.stdout)
        self.assertFalse(rig.dest.exists())

    def test_a_claim_the_role_would_refuse_never_names_a_path(self) -> None:
        bad = (
            "tenant-a",
            "Tenant-a=30901",
            "../etc=30901",
            "tenant-a/../x=30901",
            "tenant-a=29999",
            "tenant-a=31000",
            "tenant-a=30901\ntenant-b=30901",
            "tenant-a=30901\ntenant-a=30902",
            "mail-spool=30903",
            "a" * 27 + "=30903",
            "-tenant=30903",
            "tenant-=30903",
            "tenant-a=30901 ",
        )
        for text in bad:
            with self.subTest(claims=text):
                rig = Rig(self, answers=SLOT_ANSWERS)
                rig.seed_app1()
                rig.claims_text = text + "\n"
                self.assertEqual(1, rig.run("--host", "app1"))
                self.assertIn("volume claims (malformed)", rig.stdout)
                self.assertFalse(rig.dest.exists())

    # A key that only ever has a typed value: app1's deploy slots.
    TYPED_KEY = SLOTS_KEY
    TYPED_VALUE = [
        {"stack": "tenant-a", "public_key": "ssh-ed25519 SENT-key", "adopt_existing": True}
    ]

    def test_a_stack_is_never_typed_but_set_reads_it_from_the_live_files(self) -> None:
        rig = Rig(self, answers=SLOT_ANSWERS)
        rig.seed_app1()
        self.assertEqual(0, rig.run("--host", "app1"))
        asked = list(rig.prompts)
        rig.put("tenant-a.env", "GHOST_database__connection__password=SENT-rotated\n")
        self.assertEqual(0, rig.run("--host", "app1", "--set", STACKS_KEY))
        self.assertEqual(asked, rig.prompts)
        document = rig.document()
        first = mapping_of(list_of(document[STACKS_KEY])[0])
        self.assertEqual(
            "GHOST_database__connection__password=SENT-rotated\n", first["secrets_env_text"]
        )
        self.assertIn("tenant stacks seeded (2): tenant-a, tenant-b", rig.stdout)

    def test_set_of_the_stacks_changes_that_key_only_and_keeps_a_typed_key_as_it_was(self) -> None:
        rig = Rig(self, answers=SLOT_ANSWERS)
        rig.seed_app1()
        before = dict(app1_document())
        before[self.TYPED_KEY] = self.TYPED_VALUE
        before[STACKS_KEY] = []
        rig.put(tool.DEST_NAME, json.dumps(before))
        rig.put("tenant-a.env", "GHOST_database__connection__password=SENT-rotated\n")
        self.assertEqual(0, rig.run("--host", "app1", "--set", STACKS_KEY))
        after = rig.document()
        self.assertEqual(self.TYPED_VALUE, after[self.TYPED_KEY])
        for key, value in before.items():
            if key != STACKS_KEY:
                self.assertEqual(value, after[key], key)
        self.assertEqual(
            "GHOST_database__connection__password=SENT-rotated\n",
            mapping_of(list_of(after[STACKS_KEY])[0])["secrets_env_text"],
        )
        self.assertEqual([], rig.prompts)

    def test_set_of_the_stacks_with_none_readable_changes_nothing(self) -> None:
        for label, claims in (("no program", None), ("no claims", ""), ("bad claims", "x\n")):
            with self.subTest(label):
                rig = Rig(self, answers=SLOT_ANSWERS)
                rig.seed_app1()
                rig.put(tool.DEST_NAME, json.dumps(app1_document()))
                before = rig.dest.read_bytes()
                rig.claims_text = claims
                self.assertEqual(1, rig.run("--host", "app1", "--set", STACKS_KEY))
                self.assertIn("no tenant stacks could be read", rig.err.getvalue())
                self.assertEqual(before, rig.dest.read_bytes())

    def remove_stack(self, rig: Rig, slug: str, files: Sequence[str] = ("all",)) -> None:
        if "all" in files:
            files = ("compose.yml", f"{slug}.env", f"{slug}.image.env")
        for name in files:
            path = rig.opt / slug / name if name == "compose.yml" else rig.cfg / name
            path.unlink()

    def test_set_of_the_stacks_refuses_when_a_tenant_the_file_holds_would_drop_out(self) -> None:
        for label in ("claimed, stack gone", "no longer claimed"):
            with self.subTest(label):
                rig = Rig(self, answers=SLOT_ANSWERS)
                rig.seed_app1()
                rig.put(tool.DEST_NAME, json.dumps(app1_document()))
                before = rig.dest.read_bytes()
                if label == "no longer claimed":
                    rig.claims_text = "tenant-a=30901\n"
                else:
                    self.remove_stack(rig, "tenant-b")
                self.assertEqual(1, rig.run("--host", "app1", "--set", STACKS_KEY))
                self.assertIn("would drop out (1): tenant-b", rig.stdout)
                self.assertIn("nothing was changed", rig.err.getvalue())
                self.assertEqual(before, rig.dest.read_bytes())
                self.assertNotIn("SENT-secret-tenant-b", rig.everything)

    def test_set_of_the_stacks_refuses_a_claimed_tenant_with_no_stack_even_if_none_is_held(
        self,
    ) -> None:
        rig = Rig(self, answers=SLOT_ANSWERS)
        rig.seed_app1()
        existing = dict(app1_document())
        existing[STACKS_KEY] = []
        rig.put(tool.DEST_NAME, json.dumps(existing))
        before = rig.dest.read_bytes()
        rig.claims_text = (rig.claims_text or "") + "tenant-c=30903\n"
        self.assertEqual(1, rig.run("--host", "app1", "--set", STACKS_KEY))
        self.assertIn("left out (1): tenant-c", rig.stdout)
        self.assertEqual(before, rig.dest.read_bytes())

    def test_set_of_the_stacks_with_one_stack_unusable_and_others_fine_changes_nothing(
        self,
    ) -> None:
        # The file holds one tenant only, so the refusal here is the partial read's own and not
        # the check that a held tenant would drop out.
        for label in ("a file missing", "a file empty"):
            with self.subTest(label):
                rig = Rig(self, answers=SLOT_ANSWERS)
                rig.seed_app1()
                existing = dict(app1_document())
                existing[STACKS_KEY] = list_of(stacks_document())[:1]
                rig.put(tool.DEST_NAME, json.dumps(existing))
                before = rig.dest.read_bytes()
                if label == "a file missing":
                    self.remove_stack(rig, "tenant-b", ("tenant-b.env",))
                else:
                    rig.put("tenant-b.env", "  \n")
                self.assertEqual(1, rig.run("--host", "app1", "--set", STACKS_KEY))
                self.assertIn("no tenant stacks could be read", rig.err.getvalue())
                self.assertEqual(before, rig.dest.read_bytes())
                self.assertNotIn("SENT-secret-tenant-b", rig.everything)

    def test_a_tool_that_does_not_know_a_key_of_the_file_refuses_set_and_changes_nothing(
        self,
    ) -> None:
        rig = Rig(self, answers=SLOT_ANSWERS)
        rig.seed_app1()
        existing = dict(app1_document())
        existing["a_key_outside_the_row"] = "x"
        rig.put(tool.DEST_NAME, json.dumps(existing))
        before = rig.dest.read_bytes()
        self.assertEqual(1, rig.run("--host", "app1", "--set", STACKS_KEY))
        self.assertIn("keys inside this host's row", rig.err.getvalue())
        self.assertEqual(before, rig.dest.read_bytes())

    def test_replace_does_not_keep_a_typed_key_it_asks_again_and_writes_nothing_unanswered(
        self,
    ) -> None:
        # Why the owner step is --set and not --replace: the fill never reads the old file.
        rig = Rig(self)
        rig.seed_app1()
        existing = dict(app1_document())
        existing[self.TYPED_KEY] = self.TYPED_VALUE
        rig.put(tool.DEST_NAME, json.dumps(existing))
        before = rig.dest.read_bytes()
        self.assertEqual(1, rig.run("--host", "app1", "--replace"))
        self.assertIn(f"still missing (1): {self.TYPED_KEY}", rig.stdout)
        self.assertIn(self.TYPED_KEY, "".join(rig.prompts))
        self.assertEqual(before, rig.dest.read_bytes())

    def test_set_of_another_key_keeps_the_stacks(self) -> None:
        rig = Rig(self, answers=[*SLOT_ANSWERS, "smtp.rotated.example.test"])
        rig.seed_app1()
        self.assertEqual(0, rig.run("--host", "app1"))
        self.assertEqual(0, rig.run("--host", "app1", "--set", "website_app1_smtp_host"))
        document = rig.document()
        self.assertEqual("smtp.rotated.example.test", document["website_app1_smtp_host"])
        self.assertEqual(stacks_document(), document[STACKS_KEY])

    def test_replace_reads_the_live_files_again(self) -> None:
        rig = Rig(self, answers=[*SLOT_ANSWERS, *SLOT_ANSWERS])
        rig.seed_app1()
        self.assertEqual(0, rig.run("--host", "app1"))
        rig.put("tenant-a.env", "GHOST_database__connection__password=SENT-rotated\n")
        self.assertEqual(0, rig.run("--host", "app1", "--replace"))
        first = mapping_of(list_of(rig.document()[STACKS_KEY])[0])
        self.assertEqual(
            "GHOST_database__connection__password=SENT-rotated\n", first["secrets_env_text"]
        )

    def test_an_existing_file_is_not_overwritten_without_replace_and_no_program_is_run(
        self,
    ) -> None:
        rig = Rig(self, answers=SLOT_ANSWERS)
        rig.seed_app1()
        rig.put(tool.DEST_NAME, "{}")
        rig.claims_text = None
        self.assertEqual(1, rig.run("--host", "app1"))
        self.assertNotIn("volume claims", rig.stdout)
        self.assertEqual("{}", rig.dest.read_text(encoding="utf-8"))

    def test_the_program_is_run_by_its_fixed_path_with_one_argument_and_no_shell(self) -> None:
        listing = subprocess.CompletedProcess([], 0, stdout=b"tenant-a=30901\n", stderr=b"")
        regular = os.stat_result((stat.S_IFREG | 0o755, 0, 0, 1, tool.ROOT_UID, 0, 0, 0, 0, 0))
        with (
            mock.patch("os.lstat", return_value=regular),
            mock.patch("subprocess.run", return_value=listing) as run,
        ):
            self.assertEqual("tenant-a=30901\n", tool.run_volume_program())
        self.assertEqual([tool.VOLUME_PROGRAM, "--list-claims"], run.call_args.args[0])
        self.assertIsNot(True, run.call_args.kwargs.get("shell"))
        self.assertEqual(subprocess.DEVNULL, run.call_args.kwargs["stdin"])
        self.assertEqual({"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}, run.call_args.kwargs["env"])

    def test_a_program_that_fails_or_that_others_can_write_is_not_trusted(self) -> None:
        failed = subprocess.CompletedProcess([], 1, stdout=b"tenant-a=30901\n", stderr=b"SENT-X")
        regular = os.stat_result((stat.S_IFREG | 0o755, 0, 0, 1, tool.ROOT_UID, 0, 0, 0, 0, 0))
        writable = os.stat_result((stat.S_IFREG | 0o775, 0, 0, 1, tool.ROOT_UID, 0, 0, 0, 0, 0))
        stranger = os.stat_result((stat.S_IFREG | 0o755, 0, 0, 1, 1000, 0, 0, 0, 0, 0))
        link = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, tool.ROOT_UID, 0, 0, 0, 0, 0))
        with (
            mock.patch("os.lstat", return_value=regular),
            mock.patch("subprocess.run", return_value=failed),
        ):
            with self.assertRaises(tool.SeedError):
                tool.run_volume_program()
        for refused in (writable, stranger, link):
            with (
                mock.patch("os.lstat", return_value=refused),
                mock.patch("subprocess.run") as run,
                self.assertRaises(tool.SeedError),
            ):
                tool.run_volume_program()
            self.assertFalse(run.called)
        with (
            mock.patch("os.lstat", side_effect=FileNotFoundError),
            self.assertRaises(tool.SeedError),
        ):
            tool.run_volume_program()


class SourceSafetyTests(unittest.TestCase):
    def test_a_key_found_twice_is_not_guessed_and_is_reported_by_file_and_key(self) -> None:
        rig = Rig(self, answers=["typed"])
        rig.seed_edge1()
        text = (rig.cfg / "monitoring.env").read_text() + "SMTP_USERNAME=second-SENT\n"
        rig.put("monitoring.env", text)
        self.assertEqual(0, rig.run("--host", "edge1"))
        self.assertEqual("typed", rig.document()["monitoring_stack_smtp_username"])
        self.assertIn("monitoring.env SMTP_USERNAME (duplicate)", rig.stdout)
        self.assertNotIn("second-SENT", rig.everything)

    def test_a_live_file_that_is_a_link_is_not_read(self) -> None:
        rig = Rig(self, answers=["typed"])
        rig.seed_edge1(skip=["monitoring_stack_snds_data_url"])
        real = rig.base / "elsewhere.env"
        real.write_text("SNDS_DATA_URL=SENT-linked\n", encoding="utf-8")
        real.chmod(0o600)
        (rig.cfg / "monitoring.env").unlink()
        (rig.cfg / "monitoring.env").symlink_to(real)
        self.assertEqual(1, rig.run("--host", "edge1"))
        self.assertNotIn("SENT-linked", rig.everything)
        self.assertIn("monitoring.env (link or unreadable)", rig.stdout)

    def test_a_live_file_that_others_can_write_is_not_read(self) -> None:
        rig = Rig(self)
        rig.seed_edge1()
        (rig.cfg / "monitoring.env").chmod(0o666)
        self.assertEqual(1, rig.run("--host", "edge1"))
        self.assertIn("monitoring.env (writable by others)", rig.stdout)
        self.assertNotIn("SENT-", rig.everything)

    def test_malformed_recipients_are_not_used(self) -> None:
        rig = Rig(self)
        rig.seed_ops1()
        rig.put("backup-worker-recipients", "alpha\n")
        self.assertEqual(1, rig.run("--host", "ops1"))
        self.assertIn(TENANTS_KEY, rig.stdout)

    def test_parse_env_reports_duplicates_and_keeps_the_text_after_the_first_equals(self) -> None:
        values, duplicates = tool.parse_env("A=1=2\nB=x\nB=y\n#C=z\n\nnot a pair\n")
        self.assertEqual({"A": "1=2", "B": "y"}, values)
        self.assertEqual({"B"}, duplicates)


class WriteTests(unittest.TestCase):
    def test_the_file_is_a_regular_root_file_closed_to_everyone_else(self) -> None:
        rig = Rig(self)
        rig.seed_edge1()
        rig.run("--host", "edge1")
        info = rig.dest.lstat()
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual(0o600, stat.S_IMODE(info.st_mode))
        self.assertEqual(rig.uid, info.st_uid)
        self.assertEqual(rig.ctx.root_gid, info.st_gid)
        self.assertEqual([], [p.name for p in rig.cfg.iterdir() if p.name.endswith(".tmp")])

    def test_an_existing_file_is_left_byte_for_byte_without_replace(self) -> None:
        rig = Rig(self)
        rig.seed_edge1()
        rig.put(tool.DEST_NAME, '{"keep": "this"}\n')
        self.assertEqual(1, rig.run("--host", "edge1"))
        self.assertEqual('{"keep": "this"}\n', rig.dest.read_text())
        self.assertIn("already exists", rig.stdout)
        self.assertEqual([], rig.prompts)

    def test_replace_replaces_an_existing_file_and_keeps_the_mode(self) -> None:
        rig = Rig(self)
        rig.seed_edge1()
        rig.put(tool.DEST_NAME, '{"keep": "this"}\n', mode=0o644)
        self.assertEqual(0, rig.run("--host", "edge1", "--replace"))
        self.assertEqual(edge1_document(), rig.document())
        self.assertEqual(0o600, stat.S_IMODE(rig.dest.stat().st_mode))

    def test_a_file_that_appears_while_the_owner_is_typing_is_not_overwritten(self) -> None:
        rig = Rig(self)
        rig.seed_edge1(skip=["monitoring_stack_snds_data_url"])

        def appears(prompt: str) -> str:
            rig.prompts.append(prompt)
            rig.put(tool.DEST_NAME, '{"appeared": "meanwhile"}\n')
            return "typed"

        rig.ctx.ask_secret = appears
        self.assertEqual(1, rig.run("--host", "edge1"))
        self.assertEqual('{"appeared": "meanwhile"}\n', rig.dest.read_text())
        self.assertEqual([], [p.name for p in rig.cfg.iterdir() if p.name.endswith(".tmp")])

    def test_a_link_at_the_destination_is_replaced_not_followed(self) -> None:
        rig = Rig(self)
        rig.seed_edge1()
        target = rig.base / "target.json"
        target.write_text("target-untouched", encoding="utf-8")
        rig.dest.symlink_to(target)
        self.assertEqual(1, rig.run("--host", "edge1"))
        self.assertEqual("target-untouched", target.read_text())
        self.assertEqual(0, rig.run("--host", "edge1", "--replace"))
        self.assertFalse(rig.dest.is_symlink())
        self.assertEqual("target-untouched", target.read_text())

    def test_a_failed_install_leaves_no_file_and_no_temporary_file(self) -> None:
        rig = Rig(self)
        rig.seed_edge1()
        with mock.patch("os.link", side_effect=OSError(5, "SENT-LINKFAIL")):
            self.assertEqual(1, rig.run("--host", "edge1"))
        self.assertFalse(rig.dest.exists())
        self.assertEqual([], [p.name for p in rig.cfg.iterdir() if p.name.endswith(".tmp")])
        self.assertIn("OSError", rig.err.getvalue())

    def test_the_json_is_the_documents_keys_and_nothing_else(self) -> None:
        rig = Rig(self)
        rig.seed_ops1()
        rig.run("--host", "ops1")
        self.assertEqual(set(OPS1_KEYS), set(rig.document()))

    def test_a_non_root_user_is_refused_before_anything_is_read_or_asked(self) -> None:
        rig = Rig(self, euid=os.getuid() + 1, answers=["x"])
        rig.seed_edge1()
        self.assertEqual(1, rig.run("--host", "edge1"))
        self.assertFalse(rig.dest.exists())
        self.assertEqual([], rig.prompts)
        self.assertIn("must run as root", rig.err.getvalue())

    def test_a_directory_others_can_write_is_refused(self) -> None:
        rig = Rig(self)
        rig.seed_edge1()
        rig.cfg.chmod(0o775)
        self.assertEqual(1, rig.run("--host", "edge1"))
        self.assertFalse(rig.dest.exists())
        self.assertIn("directory", rig.err.getvalue())

    def test_a_directory_that_is_a_link_is_refused(self) -> None:
        rig = Rig(self)
        rig.seed_edge1()
        linked = rig.base / "linked"
        linked.symlink_to(rig.cfg)
        rig.ctx.config_dir = linked
        rig.ctx.ancestors = (linked,)
        self.assertEqual(1, rig.run("--host", "edge1"))
        self.assertFalse(rig.dest.exists())

    def test_a_directory_not_owned_by_root_is_refused(self) -> None:
        rig = Rig(self)
        rig.seed_edge1()
        rig.ctx.root_uid = rig.uid + 1
        self.assertEqual(1, rig.run("--host", "edge1"))
        self.assertFalse(rig.dest.exists())

    def test_an_unknown_host_is_refused(self) -> None:
        for host in ("db9",):
            rig = Rig(self)
            self.assertEqual(1, rig.run("--host", host), host)
            self.assertFalse(rig.dest.exists())

    def test_there_is_no_path_flag_and_no_value_flag(self) -> None:
        for extra in (["--path", "x/y"], ["--value", "x"], ["--dest", "x/y"]):
            rig = Rig(self)
            with self.assertRaises(SystemExit):
                rig.run("--host", "edge1", *extra)


class Db1Tests(unittest.TestCase):
    """db1 has no live file: its three inputs are typed, checked, and written by one fill."""

    def test_db1_is_filled_by_three_typed_inputs_in_row_order(self) -> None:
        rig = Rig(self, answers=[DB1_TYPED_VALUE, DB1_TENANTS, DB1_OPS1_HOST])
        self.assertEqual(0, rig.run("--host", "db1"))
        self.assertEqual(
            {
                "db1_stack_exporter_password": DB1_TYPED_VALUE,
                "db1_grants_tenants": ["alpha-shop", "beta-shop"],
                "db1_grants_ops1_host": DB1_OPS1_HOST,
            },
            rig.document(),
        )
        self.assertEqual(3, len(rig.prompts))
        self.assertIn("typed (3)", rig.stdout)
        self.assertNotIn(DB1_TYPED_VALUE, rig.everything)
        self.assertNotIn(DB1_OPS1_HOST, rig.everything)

    def test_a_duplicate_tenant_slug_refuses_and_writes_nothing(self) -> None:
        rig = Rig(self, answers=[DB1_TYPED_VALUE, "alpha-shop alpha-shop", DB1_OPS1_HOST])
        self.assertEqual(1, rig.run("--host", "db1"))
        self.assertFalse(rig.dest.exists())
        self.assertIn("still missing (1): db1_grants_tenants", rig.stdout)

    def test_a_tenant_slug_outside_the_rule_refuses_and_is_never_printed(self) -> None:
        rig = Rig(self, answers=[DB1_TYPED_VALUE, "Bad_Slug", DB1_OPS1_HOST])
        self.assertEqual(1, rig.run("--host", "db1"))
        self.assertFalse(rig.dest.exists())
        self.assertNotIn("Bad_Slug", rig.everything)

    def test_an_ops1_address_that_is_not_one_ipv4_address_refuses(self) -> None:
        rig = Rig(self, answers=[DB1_TYPED_VALUE, DB1_TENANTS, "192.0.2.0/24"])
        self.assertEqual(1, rig.run("--host", "db1"))
        self.assertFalse(rig.dest.exists())
        self.assertIn("still missing (1): db1_grants_ops1_host", rig.stdout)

    def test_db1_rotation_with_set_changes_only_the_password(self) -> None:
        rig = Rig(self, answers=[DB1_TYPED_VALUE, DB1_TENANTS, DB1_OPS1_HOST])
        self.assertEqual(0, rig.run("--host", "db1"))
        rig.answers = ["rotated-placeholder"]
        self.assertEqual(0, rig.run("--host", "db1", "--set", "db1_stack_exporter_password"))
        document = rig.document()
        self.assertEqual("rotated-placeholder", document["db1_stack_exporter_password"])
        self.assertEqual(["alpha-shop", "beta-shop"], document["db1_grants_tenants"])


class SetTests(unittest.TestCase):
    KEY = "monitoring_stack_snds_data_url"

    def seeded(self, answers: Sequence[str] = ("rotated-value",)) -> Rig:
        rig = Rig(self, answers=answers)
        rig.put(tool.DEST_NAME, json.dumps(edge1_document()))
        return rig

    def test_set_changes_the_one_key_and_no_other(self) -> None:
        rig = self.seeded()
        self.assertEqual(0, rig.run("--host", "edge1", "--set", self.KEY))
        expected = {**edge1_document(), self.KEY: "rotated-value"}
        self.assertEqual(expected, rig.document())
        self.assertEqual(0o600, stat.S_IMODE(rig.dest.stat().st_mode))
        self.assertIn(self.KEY, rig.stdout)
        self.assertIn(f"{len('rotated-value')} bytes", rig.stdout)
        self.assertNotIn("rotated-value", rig.everything)
        self.assertEqual([], [p.name for p in rig.cfg.iterdir() if p.name.endswith(".tmp")])

    def test_the_jump_account_is_added_to_the_file_edge1_already_has(self) -> None:
        # The path the owner takes once: edge1's file holds the eleven live keys from before the
        # jump account was added, and one --set adds the twelfth without touching the rest.
        rig = Rig(self, answers=["typed-jump-account"])
        rig.jump_answer = None
        earlier = {key: value for key, value in edge1_document().items() if key != JUMP_KEY}
        rig.put(tool.DEST_NAME, json.dumps(earlier))
        self.assertEqual(0, rig.run("--host", "edge1", "--set", JUMP_KEY))
        self.assertEqual({**earlier, JUMP_KEY: "typed-jump-account"}, rig.document())
        self.assertEqual(0o600, stat.S_IMODE(rig.dest.stat().st_mode))
        self.assertEqual([f"{JUMP_KEY}: "], rig.prompts)
        self.assertIn(f"set {JUMP_KEY} ({len('typed-jump-account')} bytes)", rig.stdout)
        self.assertNotIn("typed-jump-account", rig.everything)

    def test_set_prompts_with_the_key_name(self) -> None:
        rig = self.seeded()
        rig.run("--host", "edge1", "--set", self.KEY)
        self.assertEqual(1, len(rig.prompts))
        self.assertIn(self.KEY, rig.prompts[0])

    def test_set_refuses_a_key_outside_the_hosts_row_and_does_not_echo_it(self) -> None:
        rig = self.seeded()
        before = rig.dest.read_bytes()
        for key in ("pull_trigger_signers", "backup_worker_db_host", "SENT-pasted-secret"):
            self.assertEqual(1, rig.run("--host", "edge1", "--set", key), key)
        self.assertEqual(before, rig.dest.read_bytes())
        self.assertEqual([], rig.prompts)
        self.assertNotIn("SENT-pasted-secret", rig.everything)

    def test_set_refuses_a_missing_file(self) -> None:
        rig = Rig(self, answers=["x"])
        self.assertEqual(1, rig.run("--host", "edge1", "--set", self.KEY))
        self.assertFalse(rig.dest.exists())
        self.assertEqual([], rig.prompts)

    def test_set_refuses_a_file_with_the_wrong_mode(self) -> None:
        rig = self.seeded()
        rig.dest.chmod(0o644)
        before = rig.dest.read_bytes()
        self.assertEqual(1, rig.run("--host", "edge1", "--set", self.KEY))
        self.assertEqual(before, rig.dest.read_bytes())

    def test_set_refuses_a_file_holding_a_key_outside_the_row(self) -> None:
        rig = Rig(self, answers=["x"])
        rig.put(tool.DEST_NAME, json.dumps({**edge1_document(), "pull_trigger_signers": "x"}))
        before = rig.dest.read_bytes()
        self.assertEqual(1, rig.run("--host", "edge1", "--set", self.KEY))
        self.assertEqual(before, rig.dest.read_bytes())

    def test_set_refuses_a_file_that_is_not_one_json_object(self) -> None:
        for text in ("[1]", '{"a": "SENT-BADJSON', ""):
            rig = Rig(self, answers=["x"])
            rig.put(tool.DEST_NAME, text)
            self.assertEqual(1, rig.run("--host", "edge1", "--set", self.KEY), text)
            self.assertEqual(text, rig.dest.read_text())
            self.assertNotIn("SENT-BADJSON", rig.everything)

    def test_set_refuses_an_empty_answer(self) -> None:
        rig = self.seeded(answers=[""])
        before = rig.dest.read_bytes()
        self.assertEqual(1, rig.run("--host", "edge1", "--set", self.KEY))
        self.assertEqual(before, rig.dest.read_bytes())

    def test_set_with_no_terminal_changes_nothing(self) -> None:
        rig = self.seeded(answers=[])
        before = rig.dest.read_bytes()
        self.assertEqual(1, rig.run("--host", "edge1", "--set", self.KEY))
        self.assertEqual(before, rig.dest.read_bytes())

    def test_set_cannot_be_combined_with_replace(self) -> None:
        rig = self.seeded()
        with self.assertRaises(SystemExit):
            rig.run("--host", "edge1", "--set", self.KEY, "--replace")

    def test_set_by_a_non_root_user_is_refused(self) -> None:
        rig = Rig(self, euid=os.getuid() + 1, answers=["x"])
        rig.put(tool.DEST_NAME, json.dumps(edge1_document()))
        before = rig.dest.read_bytes()
        self.assertEqual(1, rig.run("--host", "edge1", "--set", self.KEY))
        self.assertEqual(before, rig.dest.read_bytes())
        self.assertEqual([], rig.prompts)

    def test_set_of_the_tenants_takes_lines_and_keeps_the_list_shape(self) -> None:
        rig = Rig(self, answers=[f"gamma {RECIPIENT_A}", ""])
        rig.put(tool.DEST_NAME, json.dumps(ops1_document()))
        self.assertEqual(0, rig.run("--host", "ops1", "--set", TENANTS_KEY))
        self.assertEqual([{"slug": "gamma", "recipient": RECIPIENT_A}], rig.document()[TENANTS_KEY])


@STACKS_ROUTED
class SlotTests(unittest.TestCase):
    """The app1 slot list is typed one line each, and each line is held to its shape."""

    def test_a_typed_slot_is_a_mapping_with_a_boolean_adopt_that_defaults_to_false(self) -> None:
        rig = Rig(self, answers=[SLOT_LINE, ""])
        rig.seed_app1()
        self.assertEqual(0, rig.run("--host", "app1"))
        slots = list_of(rig.document()[SLOTS_KEY])
        expected = [{"stack": SLOT_STACK, "public_key": SLOT_KEY, "adopt_existing": False}]
        self.assertEqual(expected, slots)
        self.assertIs(False, mapping_of(slots[0])["adopt_existing"])

    def test_the_literal_adopt_at_the_end_sets_adopt_and_the_key_keeps_its_spaces(self) -> None:
        rig = Rig(self, answers=[f"{SLOT_LINE} adopt", ""])
        rig.seed_app1()
        self.assertEqual(0, rig.run("--host", "app1"))
        self.assertEqual(
            [{"stack": SLOT_STACK, "public_key": SLOT_KEY, "adopt_existing": True}],
            rig.document()[SLOTS_KEY],
        )

    def test_two_slots_are_kept_in_the_order_typed(self) -> None:
        second_key = "ssh-ed25519 " + "B" * 68
        rig = Rig(self, answers=[SLOT_LINE, f"tenant-beta {second_key} adopt", ""])
        rig.seed_app1()
        self.assertEqual(0, rig.run("--host", "app1"))
        self.assertEqual(
            [
                {"stack": SLOT_STACK, "public_key": SLOT_KEY, "adopt_existing": False},
                {"stack": "tenant-beta", "public_key": second_key, "adopt_existing": True},
            ],
            rig.document()[SLOTS_KEY],
        )

    def test_set_replaces_the_slots_and_no_other_key(self) -> None:
        rig = Rig(self, answers=["tenant-gamma ssh-ed25519 " + "G" * 68, ""])
        rig.put(tool.DEST_NAME, json.dumps(app1_document()))
        self.assertEqual(0, rig.run("--host", "app1", "--set", SLOTS_KEY))
        expected = {
            **app1_document(),
            SLOTS_KEY: [
                {
                    "stack": "tenant-gamma",
                    "public_key": "ssh-ed25519 " + "G" * 68,
                    "adopt_existing": False,
                }
            ],
        }
        self.assertEqual(expected, rig.document())
        self.assertEqual(0o600, stat.S_IMODE(rig.dest.stat().st_mode))

    def test_a_malformed_line_writes_nothing_and_exits_non_zero(self) -> None:
        rig = Rig(self, answers=[SLOT_LINE, "onlyastack", ""])
        rig.seed_app1()
        self.assertEqual(1, rig.run("--host", "app1"))
        self.assertFalse(rig.dest.exists())
        self.assertIn(f"still missing (1): {SLOTS_KEY}", rig.stdout)

    def test_a_malformed_line_after_a_good_one_is_not_skipped(self) -> None:
        # The good line first: a tool that skipped the bad line and asked again would
        # reach the empty line holding one slot and write it.
        rig = Rig(self, answers=[SLOT_LINE, "onlyastack", SLOT_LINE.replace("alpha", "beta"), ""])
        rig.seed_app1()
        self.assertEqual(1, rig.run("--host", "app1"))
        self.assertFalse(rig.dest.exists())

    def test_the_first_step_on_the_four_keys_app1_holds_today_adds_the_slots(self) -> None:
        four = {key: app1_value(key) for key in APP1_KEYS}
        rig = Rig(self, answers=[SLOT_LINE, ""])
        rig.put(tool.DEST_NAME, json.dumps(four))
        self.assertEqual(0, rig.run("--host", "app1", "--set", SLOTS_KEY))
        self.assertEqual(
            {
                **four,
                SLOTS_KEY: [{"stack": SLOT_STACK, "public_key": SLOT_KEY, "adopt_existing": False}],
            },
            rig.document(),
        )

    def test_a_pasted_private_key_is_refused_and_pending_input_is_flushed(self) -> None:
        rig = Rig(self, answers=["-----BEGIN " + "OPENSSH PRIVATE KEY-----", "b3BlbnNzaC1rZXk", ""])
        rig.seed_app1()
        self.assertEqual(1, rig.run("--host", "app1"))
        self.assertFalse(rig.dest.exists())
        self.assertGreaterEqual(rig.flushes, 1)
        self.assertNotIn("PRIVATE KEY", rig.everything.replace("PRIVATE KEY'", ""))

    def test_a_line_that_is_not_a_stack_a_key_type_and_a_base64_blob_is_refused(self) -> None:
        for bad in (
            f"{SLOT_STACK} adopt",
            f"{SLOT_STACK} ssh-dss " + "A" * 68,
            f"{SLOT_STACK} ssh-ed25519 not*base64!",
            f"{SLOT_STACK} {'A' * 68}",
            f"{SLOT_STACK} ssh-ed25519",
        ):
            with self.subTest(line_length=len(bad)):
                rig = Rig(self, answers=[bad, ""])
                rig.seed_app1()
                self.assertEqual(1, rig.run("--host", "app1"))
                self.assertFalse(rig.dest.exists())
                self.assertGreaterEqual(rig.flushes, 1)

    def test_a_key_comment_is_dropped_and_adopt_is_the_last_word_after_it(self) -> None:
        rig = Rig(self, answers=[f"{SLOT_LINE} someone@example adopt", ""])
        rig.seed_app1()
        self.assertEqual(0, rig.run("--host", "app1"))
        self.assertEqual(
            [{"stack": SLOT_STACK, "public_key": SLOT_KEY, "adopt_existing": True}],
            rig.document()[SLOTS_KEY],
        )

    def test_a_pasted_private_key_at_the_tenants_prompt_is_refused_and_flushed(self) -> None:
        rig = Rig(self, answers=["-----BEGIN " + "OPENSSH PRIVATE KEY-----", "b3BlbnNzaC1rZXk", ""])
        rig.put(tool.DEST_NAME, json.dumps(ops1_document()))
        self.assertEqual(1, rig.run("--host", "ops1", "--set", TENANTS_KEY))
        self.assertGreaterEqual(rig.flushes, 1)

    def test_a_stack_given_twice_writes_nothing_and_exits_non_zero(self) -> None:
        rig = Rig(self, answers=[SLOT_LINE, f"{SLOT_STACK} ssh-ed25519 {'B' * 68}", ""])
        rig.seed_app1()
        self.assertEqual(1, rig.run("--host", "app1"))
        self.assertFalse(rig.dest.exists())

    def test_a_key_given_twice_writes_nothing_and_exits_non_zero(self) -> None:
        rig = Rig(self, answers=[SLOT_LINE, f"tenant-beta {SLOT_KEY}", ""])
        rig.seed_app1()
        self.assertEqual(1, rig.run("--host", "app1"))
        self.assertFalse(rig.dest.exists())

    def test_a_refusal_with_no_terminal_gives_the_fixed_message_and_no_traceback(self) -> None:
        rig = Rig(self, answers=[SLOT_LINE, f"{SLOT_STACK} ssh-ed25519 not*base64!", ""])
        rig.seed_app1()
        rig.ctx.flush_input = tool.flush_terminal_input
        # /dev/null is a real descriptor that is not a terminal: tcflush raises termios.error there.
        with open(os.devnull) as null, mock.patch("sys.stdin", null):
            self.assertEqual(1, rig.run("--host", "app1"))
        self.assertIn(
            "that line is not 'stack public_key [adopt]', or repeats one.", rig.err.getvalue()
        )
        self.assertNotIn("Traceback", rig.err.getvalue())
        self.assertFalse(rig.dest.exists())

    def test_an_empty_list_writes_nothing_and_exits_non_zero(self) -> None:
        rig = Rig(self, answers=[""])
        rig.seed_app1()
        self.assertEqual(1, rig.run("--host", "app1"))
        self.assertFalse(rig.dest.exists())

    def test_a_typed_slot_is_never_echoed(self) -> None:
        rig = Rig(self, answers=["SENTSTACK ssh-ed25519 SENTSLOTKEY0123456789 adopt", ""])
        rig.seed_app1()
        self.assertEqual(0, rig.run("--host", "app1"))
        self.assertNotIn("SENTSTACK", rig.everything)
        self.assertNotIn("SENTSLOTKEY", rig.everything)
        self.assertIn("SENTSTACK", json.dumps(rig.document()))


@STACKS_ROUTED
class LeakTests(unittest.TestCase):
    """No value reaches stdout, stderr or a prompt, on any path."""

    def sentinels(self) -> list[str]:
        values = [value_for(key) for key in (*EDGE1_KEYS, *OPS1_LIVE, "website_app1_smtp_password")]
        stacks = [
            text
            for slug, _ in STACK_CLAIMS
            for text in ("SENT-secret-" + slug, "SENT-compose-" + slug, "registry.example/" + slug)
        ]
        return [
            *values,
            *stacks,
            "MIIBsentinelcertbody",
            RECIPIENT_A,
            RECIPIENT_B,
            "SENT-TYPED",
            "SENT-LINKFAIL",
            "SENTSTACK",
            "SENTSLOTKEY",
        ]

    def assert_clean(self, rig: Rig, label: str) -> None:
        for sentinel in self.sentinels():
            self.assertNotIn(sentinel, rig.everything, f"{label}: {sentinel}")

    def test_success_paths(self) -> None:
        rig = Rig(self, answers=["SENT-TYPED"])
        rig.seed_edge1(skip=["monitoring_stack_snds_data_url"])
        self.assertEqual(0, rig.run("--host", "edge1"))
        self.assert_clean(rig, "edge1 fill")
        rig = Rig(self)
        rig.seed_ops1()
        self.assertEqual(0, rig.run("--host", "ops1"))
        self.assert_clean(rig, "ops1 fill")
        rig = Rig(self, answers=["SENTSTACK ssh-ed25519 SENTSLOTKEY0123456789", ""])
        rig.seed_app1()
        self.assertEqual(0, rig.run("--host", "app1"))
        self.assert_clean(rig, "app1 fill")

    def test_set_paths(self) -> None:
        rig = Rig(self, answers=["SENT-TYPED"])
        rig.put(tool.DEST_NAME, json.dumps(edge1_document()))
        self.assertEqual(0, rig.run("--host", "edge1", "--set", "monitoring_stack_snds_data_url"))
        self.assert_clean(rig, "set")

    def test_failure_paths(self) -> None:
        cases: list[tuple[str, Rig, tuple[str, ...]]] = []
        missing = Rig(self)
        missing.seed_edge1(skip=["monitoring_stack_snds_data_url"])
        cases.append(("missing", missing, ("--host", "edge1")))
        exists = Rig(self)
        exists.seed_edge1()
        exists.put(tool.DEST_NAME, json.dumps(edge1_document()))
        cases.append(("exists", exists, ("--host", "edge1")))
        duplicate = Rig(self, answers=["SENT-TYPED"])
        duplicate.seed_edge1()
        duplicate.put(
            "monitoring.env",
            (duplicate.cfg / "monitoring.env").read_text() + f"SMTP_USERNAME={value_for('x')}\n",
        )
        cases.append(("duplicate", duplicate, ("--host", "edge1", "--replace")))
        stranger = Rig(self, euid=os.getuid() + 1)
        stranger.seed_edge1()
        cases.append(("non-root", stranger, ("--host", "edge1")))
        bad = Rig(self, answers=["SENT-TYPED"])
        bad.put(tool.DEST_NAME, '{"monitoring_stack_snds_data_url": "' + value_for("bad"))
        cases.append(
            ("bad json", bad, ("--host", "edge1", "--set", "monitoring_stack_snds_data_url"))
        )
        partial = Rig(self)
        partial.seed_app1()
        (partial.cfg / "tenant-a.env").unlink()
        cases.append(("partial stack", partial, ("--host", "app1")))
        no_program = Rig(self)
        no_program.seed_app1()
        no_program.claims_text = None
        cases.append(("no volume program", no_program, ("--host", "app1")))
        bad_claims = Rig(self)
        bad_claims.seed_app1()
        bad_claims.claims_text = "tenant-a=30901\ntenant-a=30902\n"
        cases.append(("bad claims", bad_claims, ("--host", "app1")))
        set_stack = Rig(self, answers=["SENT-TYPED"])
        set_stack.seed_app1()
        set_stack.put(tool.DEST_NAME, json.dumps(app1_document()))
        set_stack.put("tenant-a.env", "GHOST_x=SENT-secret-tenant-a\n")
        cases.append(("set a stack", set_stack, ("--host", "app1", "--set", STACKS_KEY)))
        set_none = Rig(self, answers=["SENT-TYPED"])
        set_none.put(tool.DEST_NAME, json.dumps(app1_document()))
        cases.append(("set a stack, none live", set_none, ("--host", "app1", "--set", STACKS_KEY)))
        for label, rig, argv in cases:
            rig.run(*argv)
            self.assert_clean(rig, label)

    def test_an_exception_whose_text_holds_a_value_is_not_printed(self) -> None:
        # The link installs a new file, so it is tried with no file there; a rename needs one.
        for target, existing, flags in (
            ("os.link", False, ()),
            ("os.fsync", False, ()),
            ("os.replace", True, ("--replace",)),
        ):
            rig = Rig(self)
            rig.seed_edge1()
            if existing:
                rig.put(tool.DEST_NAME, "{}")
            with mock.patch(target, side_effect=OSError(5, "SENT-LINKFAIL")):
                rig.run("--host", "edge1", *flags)
            self.assert_clean(rig, target)
            self.assertIn("OSError", rig.err.getvalue(), target)

    def test_a_value_is_never_an_argument_of_a_process(self) -> None:
        rig = Rig(self)
        rig.seed_edge1()
        with (
            mock.patch("subprocess.run") as run,
            mock.patch("subprocess.Popen") as popen,
            mock.patch("os.system") as system,
        ):
            rig.run("--host", "edge1")
        self.assertFalse(run.called or popen.called or system.called)


class ProductionContextTests(unittest.TestCase):
    def test_the_production_context_points_at_the_real_directory_and_the_real_prompts(self) -> None:
        ctx = tool.production_context()
        self.assertEqual(Path(tool.CONFIG_DIR), ctx.config_dir)
        self.assertEqual(tuple(Path(p) for p in tool.ANCESTORS), ctx.ancestors)
        self.assertEqual(os.geteuid(), ctx.euid)
        self.assertEqual(tool.ROOT_UID, ctx.root_uid)
        self.assertEqual(tool.ROOT_GID, ctx.root_gid)
        self.assertEqual(Path(tool.STACK_ROOT), ctx.stack_root)
        self.assertIs(tool.run_volume_program, ctx.list_claims)


VALID_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "B" * 43
APPT1_KEY = VALID_KEY
DBT1_KEY = VALID_KEY


class TenantEntryInputTests(unittest.TestCase):
    """appt1 and dbt1 are seeded the way app1 is: one command per host, each input typed hidden."""

    def test_appt1_is_filled_from_three_typed_answers_and_the_addresses_are_a_list(self) -> None:
        rig = Rig(self, answers=[APPT1_KEY, "203.0.113.7 10.20.0.0/24", "10.0.0.5"])
        self.assertEqual(0, rig.run("--host", "appt1"))
        self.assertEqual(
            {
                "tenant_entry_key": APPT1_KEY,
                "tenant_entry_from": ["203.0.113.7", "10.20.0.0/24"],
                "tenant_entry_bind_address": "10.0.0.5",
            },
            rig.document(),
        )
        self.assertEqual(3, len(rig.prompts))
        self.assertIn("still missing (0): none", rig.stdout)
        self.assertNotIn(APPT1_KEY, rig.stdout)
        self.assertNotIn("203.0.113.7", rig.stdout)

    def test_dbt1_is_filled_from_its_key_and_its_one_address(self) -> None:
        rig = Rig(self, answers=[DBT1_KEY, "203.0.113.8"])
        self.assertEqual(0, rig.run("--host", "dbt1"))
        self.assertEqual(
            {
                "db_t1_tenant_entry_controller_key": DBT1_KEY,
                "db_t1_tenant_entry_controller_address": "203.0.113.8",
            },
            rig.document(),
        )
        self.assertNotIn(DBT1_KEY, rig.stdout)

    def test_a_token_that_is_not_an_address_or_range_writes_nothing_and_is_not_echoed(self) -> None:
        rig = Rig(self, answers=[APPT1_KEY, "203.0.113.7 not-an-address"])
        self.assertEqual(1, rig.run("--host", "appt1"))
        self.assertFalse(rig.dest.exists())
        self.assertNotIn("not-an-address", rig.everything)

    def test_an_empty_address_line_writes_nothing(self) -> None:
        rig = Rig(self, answers=[APPT1_KEY, ""])
        self.assertEqual(1, rig.run("--host", "appt1"))
        self.assertFalse(rig.dest.exists())

    def test_a_range_wider_than_slash_24_is_refused(self) -> None:
        rig = Rig(self, answers=[APPT1_KEY, "10.0.0.0/16"])
        self.assertEqual(1, rig.run("--host", "appt1"))
        self.assertFalse(rig.dest.exists())

    def test_set_changes_the_address_list_and_keeps_the_key(self) -> None:
        rig = Rig(self, answers=["198.51.100.4"])
        rig.put(
            tool.DEST_NAME,
            json.dumps({"tenant_entry_key": APPT1_KEY, "tenant_entry_from": ["203.0.113.7"]}),
        )
        self.assertEqual(0, rig.run("--host", "appt1", "--set", "tenant_entry_from"))
        self.assertEqual(
            {"tenant_entry_key": APPT1_KEY, "tenant_entry_from": ["198.51.100.4"]},
            rig.document(),
        )

    def test_the_fill_of_dbt1_asks_for_the_controller_key_and_address_only(self) -> None:
        # dbt1's image is public and pulled with no login, so it has no registry inputs.
        rig = Rig(self, answers=[DBT1_KEY, "203.0.113.8"])
        self.assertEqual(0, rig.run("--host", "dbt1"))
        self.assertEqual(2, len(rig.prompts))
        self.assertEqual(
            {
                "db_t1_tenant_entry_controller_key": DBT1_KEY,
                "db_t1_tenant_entry_controller_address": "203.0.113.8",
            },
            rig.document(),
        )

    def test_set_of_the_removed_registry_inputs_is_refused(self) -> None:
        for name in ("db_t1_registry_login", "db_t1_registry_token"):
            with self.subTest(name):
                rig = Rig(self, answers=["ghp_" + "A" * 36])
                self.assertEqual(1, rig.run("--host", "dbt1", "--set", name))
                self.assertNotIn("ghp_", rig.everything)


class Demo1ExportKeyTests(unittest.TestCase):
    """demo1's export route key is set on its own with --set and is never asked for by the fill."""

    KEY = "export_bundler_controller_key"
    EMAIL = "owner@example.invalid"

    def test_the_fill_of_demo1_asks_for_the_address_only_and_leaves_the_key_out(self) -> None:
        rig = Rig(self, answers=[self.EMAIL])
        self.assertEqual(0, rig.run("--host", "demo1"))
        self.assertEqual(1, len(rig.prompts))
        self.assertEqual({"broker_deploy_owner_due_diligence_email": self.EMAIL}, rig.document())

    def test_set_adds_the_key_and_keeps_the_address(self) -> None:
        rig = Rig(self, answers=[VALID_KEY])
        rig.put(tool.DEST_NAME, json.dumps({"broker_deploy_owner_due_diligence_email": self.EMAIL}))
        self.assertEqual(0, rig.run("--host", "demo1", "--set", self.KEY))
        self.assertEqual(
            {"broker_deploy_owner_due_diligence_email": self.EMAIL, self.KEY: VALID_KEY},
            rig.document(),
        )
        self.assertNotIn(VALID_KEY, rig.everything)

    def test_a_key_that_is_not_exactly_one_ed25519_line_is_refused_and_not_echoed(self) -> None:
        for label, bad in TypedValueCheckTests.BAD_KEYS:
            with self.subTest(label):
                rig = Rig(self, answers=[bad])
                rig.put(
                    tool.DEST_NAME,
                    json.dumps({"broker_deploy_owner_due_diligence_email": self.EMAIL}),
                )
                self.assertNotEqual(0, rig.run("--host", "demo1", "--set", self.KEY))
                self.assertNotIn(self.KEY, rig.document())
                if bad:
                    self.assertNotIn(bad, rig.everything)


class TypedValueCheckTests(unittest.TestCase):
    """The key lines and the controller address are checked when typed, before any write."""

    BAD_KEYS = (
        ("an option in front", "no-pty " + VALID_KEY),
        ("a comment", VALID_KEY + " owner@laptop"),
        ("another key type", "ssh-rsa " + VALID_KEY.split(" ", 1)[1]),
        ("two keys on one line", VALID_KEY + " " + VALID_KEY),
        ("a body of the wrong shape", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "B" * 10),
        ("a private key", "-----BEGIN " + "OPENSSH PRIVATE KEY----- " + VALID_KEY),
        ("nothing", ""),
    )
    BAD_ADDRESSES = ("256.1.1.1", "203.0.113", "203.0.113.8/24", "", "not-an-address")

    def test_a_key_is_trimmed_and_stored_exactly(self) -> None:
        rig = Rig(self, answers=["   " + VALID_KEY + "  ", "203.0.113.8"])
        self.assertEqual(0, rig.run("--host", "dbt1"))
        self.assertEqual(VALID_KEY, rig.document()["db_t1_tenant_entry_controller_key"])

    def test_an_address_is_trimmed_and_stored_exactly(self) -> None:
        rig = Rig(self, answers=[VALID_KEY, "  203.0.113.8  "])
        self.assertEqual(0, rig.run("--host", "dbt1"))
        self.assertEqual("203.0.113.8", rig.document()["db_t1_tenant_entry_controller_address"])

    def test_a_key_that_is_not_exactly_one_ed25519_line_writes_nothing(self) -> None:
        for label, bad in self.BAD_KEYS:
            with self.subTest(label):
                rig = Rig(self, answers=[bad, "203.0.113.8"])
                self.assertEqual(1, rig.run("--host", "dbt1"))
                self.assertFalse(rig.dest.exists())
                if bad:
                    self.assertNotIn(bad, rig.everything)

    def test_the_appt1_key_is_checked_the_same_way(self) -> None:
        for label, bad in self.BAD_KEYS:
            with self.subTest(label):
                rig = Rig(self, answers=[bad, "203.0.113.7"])
                self.assertEqual(1, rig.run("--host", "appt1"))
                self.assertFalse(rig.dest.exists())

    def test_an_address_that_is_not_one_ipv4_address_writes_nothing(self) -> None:
        for bad in self.BAD_ADDRESSES:
            with self.subTest(bad):
                rig = Rig(self, answers=[VALID_KEY, bad])
                self.assertEqual(1, rig.run("--host", "dbt1"))
                self.assertFalse(rig.dest.exists())
                if bad:
                    self.assertNotIn(bad, rig.everything)


class Ops1DemoTenantOwnerEmailTests(unittest.TestCase):
    """The owner's one step on ops1 for the demo tenant: `--host ops1 --set KEY`, as the Desk card
    gives it, on a file ops1 already holds. The address is typed hidden, never printed, and no
    other key of the file changes."""

    KEY = "provisioning_controller_host_demo_tenant_owner_email"
    ADDRESS = "owner.demo@example.invalid"

    def test_set_adds_the_address_to_ops1_s_file_and_prints_no_value(self) -> None:
        rig = Rig(self, answers=[self.ADDRESS])
        rig.put(tool.DEST_NAME, json.dumps(ops1_document()))
        self.assertEqual(0, rig.run("--host", "ops1", "--set", self.KEY))
        self.assertEqual({**ops1_document(), self.KEY: self.ADDRESS}, rig.document())
        self.assertEqual(0o600, stat.S_IMODE(rig.dest.stat().st_mode))
        self.assertEqual([f"{self.KEY}: "], rig.prompts)
        self.assertEqual(f"set {self.KEY} ({len(self.ADDRESS)} bytes) in {rig.dest}\n", rig.stdout)
        self.assertNotIn(self.ADDRESS, rig.everything)
        self.assertEqual([], [p.name for p in rig.cfg.iterdir() if p.name.endswith(".tmp")])

    def test_set_again_replaces_the_address(self) -> None:
        rig = Rig(self, answers=["second.owner@example.invalid"])
        rig.put(tool.DEST_NAME, json.dumps({**ops1_document(), self.KEY: self.ADDRESS}))
        self.assertEqual(0, rig.run("--host", "ops1", "--set", self.KEY))
        self.assertEqual("second.owner@example.invalid", rig.document()[self.KEY])

    def test_the_fill_of_ops1_never_asks_for_the_address(self) -> None:
        rig = Rig(self)
        rig.seed_ops1()
        self.assertEqual(0, rig.run("--host", "ops1"))
        self.assertNotIn(self.KEY, rig.document())
        self.assertFalse(any(prompt.startswith(f"{self.KEY}: ") for prompt in rig.prompts))

    def test_set_with_no_file_changes_nothing(self) -> None:
        rig = Rig(self, answers=[self.ADDRESS])
        self.assertEqual(1, rig.run("--host", "ops1", "--set", self.KEY))
        self.assertFalse(rig.dest.exists())
        self.assertNotIn(self.ADDRESS, rig.everything)

    def test_set_is_refused_for_a_host_whose_row_lacks_the_key(self) -> None:
        rig = Rig(self, answers=[self.ADDRESS])
        rig.put(tool.DEST_NAME, json.dumps(edge1_document()))
        self.assertEqual(1, rig.run("--host", "edge1", "--set", self.KEY))
        self.assertNotIn(self.KEY, rig.document())
        self.assertNotIn(self.ADDRESS, rig.everything)


INVITEES_KEY = "control_plane_trial_invitees"
INVITEES_FIRST = "rehearsal-invitee-one@example.test,rehearsal-invitee-two@example.test"
INVITEES_SECOND = "rehearsal-invitee-three@example.test"


class InviteesSetTests(unittest.TestCase):
    """The owner step of the trial-invitees rehearsal: `--set control_plane_trial_invitees`
    on ops1. The typed line is read with a hidden prompt, never printed, and replaces the
    whole list; the command cannot add to a list it does not print, so the owner types
    every address each time."""

    def ops1_with_fill(self) -> Rig:
        rig = Rig(self, answers=[value_for(PORTAL_SMTP_KEY)])
        rig.seed_ops1()
        self.assertEqual(0, rig.run("--host", "ops1"))
        rig.answers = []
        rig.prompts.clear()
        rig.out.truncate(0)
        rig.out.seek(0)
        rig.err.truncate(0)
        rig.err.seek(0)
        return rig

    def test_the_typed_invitees_are_read_hidden_set_alone_and_never_printed(self) -> None:
        rig = self.ops1_with_fill()
        before = rig.document()
        rig.answers = [INVITEES_FIRST]
        self.assertEqual(0, rig.run("--host", "ops1", "--set", INVITEES_KEY))
        self.assertEqual([f"{INVITEES_KEY}: "], rig.prompts)
        document = rig.document()
        self.assertEqual(INVITEES_FIRST, document[INVITEES_KEY])
        self.assertEqual(
            {k: v for k, v in before.items() if k != INVITEES_KEY},
            {k: v for k, v in document.items() if k != INVITEES_KEY},
        )
        self.assertNotIn(INVITEES_FIRST, rig.everything)
        self.assertIn(f"set {INVITEES_KEY} (", rig.stdout)

    def test_the_command_replaces_the_list_it_held_and_keeps_no_earlier_address(self) -> None:
        rig = self.ops1_with_fill()
        rig.answers = [INVITEES_FIRST]
        self.assertEqual(0, rig.run("--host", "ops1", "--set", INVITEES_KEY))
        rig.answers = [INVITEES_SECOND]
        self.assertEqual(0, rig.run("--host", "ops1", "--set", INVITEES_KEY))
        document = rig.document()
        self.assertEqual(INVITEES_SECOND, document[INVITEES_KEY])
        self.assertNotIn(INVITEES_FIRST, json.dumps(document))
        self.assertNotIn(INVITEES_FIRST, rig.everything)
        self.assertNotIn(INVITEES_SECOND, rig.everything)

    def test_an_empty_answer_writes_nothing_and_leaves_the_list_as_it_was(self) -> None:
        rig = self.ops1_with_fill()
        before = rig.document()
        rig.answers = ["   "]
        self.assertNotEqual(0, rig.run("--host", "ops1", "--set", INVITEES_KEY))
        self.assertEqual(before, rig.document())


if __name__ == "__main__":
    unittest.main()
