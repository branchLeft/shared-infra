"""What the broker_deploy files must agree on, read from the files.

The behaviour tests run the release tasks; these hold the facts that no run of them shows:
the pins are well formed and have their files, the Molecule release is the one its pins name,
the readiness port is the environment file's port, and the pin check comes before any task
that writes to the host.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path
from typing import cast

import yaml  # type: ignore[import-untyped]

ROLE = Path(__file__).resolve().parents[2]
SHARDS = ROLE / "molecule" / "default"
VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+\Z")
DIGEST = re.compile(r"^[0-9a-f]{64}\Z")
# The zone paying tenants render under: D10, render-core's demo-tenant descriptor and goldens,
# and ghost-platform's services/broker/systemd/broker.env.example, which has its own test that
# the example's zone is render-core's. Another repo, so the copy stays and this holds the
# template to it.
TENANT_PLATFORM_ZONE = "sites.publicpress.co.uk"
PLAIN_PATH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*\Z")
# The broker's request-signing public key, as the trial server that signs requests published it,
# and the sha256 of its 32 raw bytes. Both are public. A change to either, or to the carried
# file, is a change of key.
VERIFY_KEY_HEX = "89ad2c2d0535e1bea26b4761be06d9a58a020312502c33fb5bcf043681b0949f"
VERIFY_KEY_SHA256 = "25db4947726d6f518594b1cc4e61af694e75400b2278fa60d5a0aa971dde13ba"
# The demo gate's real-traffic counter, which the broker's pre-stop check reads. ghost-platform's
# services/broker/systemd/broker.env.example and demo-host/provision/state-dirs.golden.json name
# the same path, and its stateDirsGolden test holds the example to the golden. Another repo, so
# the copy stays and this holds the template to it. Unset, the check reads zero and refuses every stop.
TRAFFIC_COUNTER_DIR = "/var/lib/branchleft/demo-gate/traffic"
# The unit keys systemd reads only under [Unit]. Under [Service] systemd ignores them.
START_LIMIT_KEYS = ("StartLimitIntervalSec", "StartLimitBurst")
# Modules that only read, decide or refuse: a task of any other module is a write to the host.
READ_ONLY_MODULES = frozenset(
    {
        "ansible.builtin.assert",
        "ansible.builtin.find",
        "ansible.builtin.stat",
        "ansible.builtin.set_fact",
        "ansible.builtin.include_tasks",
    }
)

# What the release pin check may do besides read and refuse: say the role waits while no release
# is carried, and end the role there (test_broker_deploy_wait.py holds where and when). Neither
# reads or writes the host.
SAYS_AND_ENDS = frozenset({"ansible.builtin.debug", "ansible.builtin.meta"})


def load(path: Path) -> object:
    """Return the parsed YAML of a file."""
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def mapping(path: Path) -> dict[str, object]:
    """Return a YAML file that must hold a mapping.

    Raises:
        TypeError: the file does not hold a mapping.
    """
    document = load(path)
    if not isinstance(document, dict):
        message = f"{path.name} is not a mapping"
        raise TypeError(message)
    return cast("dict[str, object]", document)


def tasks(path: Path) -> list[dict[str, object]]:
    """Return a task file's tasks.

    Raises:
        TypeError: the file does not hold a list.
    """
    document = load(path)
    if not isinstance(document, list):
        message = f"{path.name} is not a task list"
        raise TypeError(message)
    return cast("list[dict[str, object]]", document)


def render_refusals(cases: list[dict[str, object]]) -> list[list[str]]:
    """Render each case's `that` expressions with ansible-core's own Templar, in a child.

    The child keeps ansible-core's loading out of this test process, as control_plane's
    render_child does.

    Raises:
        AssertionError: the child process failed.
    """
    program = (
        "import json, sys\n"
        "from ansible.parsing.dataloader import DataLoader\n"
        "from ansible.template import Templar, trust_as_template\n"
        "out = []\n"
        "for case in json.load(sys.stdin):\n"
        "    templar = Templar(loader=DataLoader(), variables=case['variables'])\n"
        "    out.append([str(templar.template(trust_as_template('{{ ' + item + ' }}')))"
        " for item in case['that']])\n"
        "json.dump(out, sys.stdout)\n"
    )
    # The program is a constant and the interpreter is this test's own: no untrusted input.
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", program],
        input=json.dumps(cases),
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    return cast("list[list[str]]", json.loads(done.stdout))


def sha256(path: Path) -> str:
    """Return the sha256 of a file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def files_under(directory: Path) -> set[str]:
    """Return the relative paths of the files under a directory."""
    return {str(path.relative_to(directory)) for path in directory.rglob("*") if path.is_file()}


class Pins(unittest.TestCase):
    """The pinned releases."""

    def setUp(self) -> None:
        """Read the defaults and the spec."""
        self.defaults = mapping(ROLE / "defaults" / "main.yml")
        self.pins = cast("dict[str, dict[str, str]]", self.defaults["broker_deploy_release_pins"])
        specs = mapping(ROLE / "meta" / "argument_specs.yml")
        main = cast("dict[str, dict[str, object]]", specs["argument_specs"])["main"]
        self.options = cast("dict[str, dict[str, object]]", main["options"])

    def test_every_pin_is_a_version_of_plain_paths_with_lower_case_sha256(self) -> None:
        for version, files in self.pins.items():
            with self.subTest(version=version):
                self.assertRegex(version, VERSION)
                self.assertIn("broker.mjs", files)
                for path, digest in files.items():
                    self.assertRegex(path, PLAIN_PATH)
                    self.assertNotIn("..", path.split("/"))
                    self.assertRegex(digest, DIGEST)

    def test_the_default_version_is_empty_or_pinned(self) -> None:
        version = self.defaults["broker_deploy_release_version"]
        self.assertTrue(version == "" or version in self.pins)

    def test_the_spec_defaults_are_the_defaults(self) -> None:
        for name in (
            "broker_deploy_release_version",
            "broker_deploy_release_pins",
            "broker_deploy_release_dir",
        ):
            with self.subTest(name=name):
                self.assertEqual(self.options[name]["default"], self.defaults[name])

    def test_the_spec_defaults_of_the_verify_key_are_the_defaults(self) -> None:
        for name in ("broker_deploy_verify_key_src", "broker_deploy_verify_key_sha256"):
            with self.subTest(name=name):
                self.assertNotIn("required", self.options[name])
                self.assertEqual(self.options[name]["default"], self.defaults[name])

    def test_the_carried_verify_key_is_the_owners_key_as_hex_and_pinned(self) -> None:
        carried = ROLE / "files" / "broker-verify-key.hex"
        self.assertEqual(
            self.defaults["broker_deploy_verify_key_src"],
            "{{ role_path }}/files/broker-verify-key.hex",
        )
        self.assertTrue(carried.is_file() and not carried.is_symlink())
        self.assertEqual(carried.read_text(encoding="ascii"), VERIFY_KEY_HEX + "\n")
        key = bytes.fromhex(VERIFY_KEY_HEX)
        self.assertEqual(len(key), 32)
        self.assertEqual(hashlib.sha256(key).hexdigest(), VERIFY_KEY_SHA256)
        digest = cast("str", self.defaults["broker_deploy_verify_key_sha256"])
        self.assertRegex(digest, DIGEST)
        self.assertEqual(digest, VERIFY_KEY_SHA256)
        self.assertEqual(self.options["broker_deploy_verify_key_sha256"]["default"], digest)

    def test_no_binary_file_is_carried_in_the_role(self) -> None:
        """Every file under the role is text: a tracked binary breaks the repository's scans."""
        for path in sorted(ROLE.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                with self.subTest(path=str(path.relative_to(ROLE))):
                    path.read_bytes().decode("utf-8")
                    self.assertNotIn(b"\x00", path.read_bytes())

    def test_a_release_the_role_carries_is_pinned_exactly(self) -> None:
        carried = ROLE / "files" / "releases"
        if not carried.is_dir():
            return
        for release in sorted(carried.iterdir()):
            with self.subTest(release=release.name):
                self.assertTrue(release.is_dir() and not release.is_symlink())
                self.assertIn(release.name, self.pins)
                self.assertEqual(files_under(release), set(self.pins[release.name]))
                for path, digest in self.pins[release.name].items():
                    self.assertEqual(sha256(release / path), digest)

    def test_every_pinned_version_has_its_files(self) -> None:
        carried = ROLE / "files" / "releases"
        for version in self.pins:
            with self.subTest(version=version):
                self.assertTrue((carried / version).is_dir())


class MoleculeRelease(unittest.TestCase):
    """The stand-in release the container test installs is the one its converge pins."""

    def test_the_converge_pins_are_the_stand_in_files(self) -> None:
        converge = cast("list[dict[str, object]]", load(SHARDS / "converge.yml"))
        play_vars = cast("dict[str, object]", converge[0]["vars"])
        version = cast("str", play_vars["broker_deploy_release_version"])
        pins = cast("dict[str, dict[str, str]]", play_vars["broker_deploy_release_pins"])[version]
        release = SHARDS / "files" / "release" / version
        self.assertEqual(files_under(release), set(pins))
        for path, digest in pins.items():
            with self.subTest(path=path):
                self.assertEqual(sha256(release / path), digest)

    def test_the_converge_pins_the_stand_in_key(self) -> None:
        converge = cast("list[dict[str, object]]", load(SHARDS / "converge.yml"))
        play_vars = cast("dict[str, object]", converge[0]["vars"])
        key = SHARDS / "files" / "verify-key-stand-in.hex"
        self.assertEqual(
            play_vars["broker_deploy_verify_key_src"], "{{ playbook_dir }}/files/" + key.name
        )
        text = key.read_text(encoding="ascii")
        self.assertRegex(text, r"^[0-9a-f]{64}\n\Z")
        raw = bytes.fromhex(text.strip())
        self.assertEqual(raw, b"\x00" * 32)
        self.assertEqual(
            play_vars["broker_deploy_verify_key_sha256"], hashlib.sha256(raw).hexdigest()
        )

    def test_the_verify_step_checks_the_pin_the_converge_sets(self) -> None:
        converge = cast("list[dict[str, object]]", load(SHARDS / "converge.yml"))
        converged = cast("dict[str, object]", converge[0]["vars"])[
            "broker_deploy_verify_key_sha256"
        ]
        verify = cast("list[dict[str, object]]", load(SHARDS / "verify.yml"))
        verified = cast("dict[str, object]", verify[0]["vars"])["verify_key_pinned_sha256"]
        self.assertEqual(verified, converged)


class Agreements(unittest.TestCase):
    """The few values the role holds in two files."""

    def test_the_wrapper_timeout_is_set_and_inside_the_releases_bounds(self) -> None:
        # The release (0.2.1) reads BROKER_WRAPPER_TIMEOUT_MS as a whole number from 1 to
        # 300000 and refuses anything else at start-up. The 30 s default cut docker load short.
        template = (ROLE / "templates" / "broker.env.j2").read_text(encoding="utf-8")
        values = re.findall(r"^BROKER_WRAPPER_TIMEOUT_MS=([0-9]+)$", template, re.MULTILINE)
        self.assertEqual(len(values), 1)
        self.assertTrue(30_000 < int(values[0]) <= 300_000)

    def test_the_traffic_counter_dir_is_set_to_the_gates_counter(self) -> None:
        template = (ROLE / "templates" / "broker.env.j2").read_text(encoding="utf-8")
        values = re.findall(r"^BROKER_TRAFFIC_COUNTER_DIR=(\S+)$", template, re.MULTILINE)
        self.assertEqual(values, [TRAFFIC_COUNTER_DIR])

    def test_the_verdict_hop_gid_is_the_machines_hop_group_gid(self) -> None:
        # The renderer refuses a production verdict source without BROKER_VERDICT_HOP_GID
        # (ghost-platform services/broker, config.ts#verdictHopGidFromEnv). The value is the
        # hop group's gid, one fact with one home in verdict_hop/vars/main.yml.
        template = (ROLE / "templates" / "broker.env.j2").read_text(encoding="utf-8")
        values = re.findall(r"^BROKER_VERDICT_HOP_GID=([0-9]+)$", template, re.MULTILINE)
        self.assertEqual(len(values), 1)
        hop = (ROLE.parent / "verdict_hop" / "vars" / "main.yml").read_text(encoding="utf-8")
        gids = re.findall(r"^verdict_hop_gid: ([0-9]+)$", hop, re.MULTILINE)
        self.assertEqual(values, gids)
        self.assertTrue(1 <= int(values[0]) <= 2_147_483_647)

    def test_the_readiness_port_is_the_environment_files_port(self) -> None:
        constants = mapping(ROLE / "vars" / "main.yml")
        template = (ROLE / "templates" / "broker.env.j2").read_text(encoding="utf-8")
        ports = re.findall(r"^PORT=([0-9]+)$", template, re.MULTILINE)
        self.assertEqual(ports, [str(constants["broker_deploy_port"])])

    def test_the_platform_zone_is_the_tenant_zone_and_inside_an_owned_domain(self) -> None:
        template = (ROLE / "templates" / "broker.env.j2").read_text(encoding="utf-8")
        zones = re.findall(r"^BROKER_PLATFORM_ZONE=(\S+)$", template, re.MULTILINE)
        self.assertEqual(zones, [TENANT_PLATFORM_ZONE])
        owned = re.findall(r"^BROKER_OWNED_DOMAINS=(\S+)$", template, re.MULTILINE)
        self.assertEqual(len(owned), 1)
        domains = owned[0].split(",")
        self.assertTrue(any(zones[0] == d or zones[0].endswith("." + d) for d in domains))

    def test_the_unit_name_is_the_units_file_name(self) -> None:
        constants = mapping(ROLE / "vars" / "main.yml")
        defaults = mapping(ROLE / "defaults" / "main.yml")
        unit_path = Path(str(defaults["broker_deploy_unit_path"]))
        self.assertEqual(constants["broker_deploy_unit_name"], unit_path.name)
        self.assertTrue((ROLE / "files" / str(constants["broker_deploy_unit_name"])).is_file())


class Unit(unittest.TestCase):
    """The unit file puts each key in the section systemd reads it from."""

    def test_the_start_limits_are_under_the_unit_section(self) -> None:
        section: str | None = None
        found: dict[str, list[str | None]] = {}
        unit = (ROLE / "files" / "branchleft-broker.service").read_text(encoding="utf-8")
        for line in unit.splitlines():
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                section = stripped[1:-1]
                continue
            key = stripped.split("=", 1)[0]
            if key in START_LIMIT_KEYS:
                found.setdefault(key, []).append(section)
        for key in START_LIMIT_KEYS:
            with self.subTest(key=key):
                self.assertEqual(found.get(key), ["Unit"])


TMPFILES_SRC = ROLE / "files" / "branchleft-broker.conf"
TMPFILES_DEST = "/etc/tmpfiles.d/branchleft-broker.conf"
LOCK_DIR_LINE = "d /run/branchleft 0755 root root -"


class LockDirectoryTmpfiles(unittest.TestCase):
    """The lock directory is made by tmpfiles, before the unit's namespace is built.

    A ReadWritePaths entry must exist when systemd builds the namespace (226/NAMESPACE otherwise),
    so the unit cannot create it with ExecStartPre; ghost-platform PR 1472 proved this on a real
    systemd boot.
    """

    def test_no_exec_start_pre_creates_a_read_write_path(self) -> None:
        unit = (ROLE / "files" / "branchleft-broker.service").read_text(encoding="utf-8")
        pre = re.findall(r"^ExecStartPre=(.*)$", unit, flags=re.MULTILINE)
        writable = re.findall(r"^ReadWritePaths=(.*)$", unit, flags=re.MULTILINE)[0].split()
        for command in pre:
            for path in writable:
                with self.subTest(path=path):
                    self.assertNotIn(path, command)

    def test_the_tmpfiles_file_declares_the_lock_directory_as_root(self) -> None:
        self.assertTrue(TMPFILES_SRC.is_file())
        lines = [
            line.strip()
            for line in TMPFILES_SRC.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        self.assertIn(LOCK_DIR_LINE, lines)

    def test_the_unit_starts_after_tmpfiles_setup(self) -> None:
        unit = (ROLE / "files" / "branchleft-broker.service").read_text(encoding="utf-8")
        after = re.findall(r"^After=(.*)$", unit, flags=re.MULTILINE)
        self.assertIn("systemd-tmpfiles-setup.service", " ".join(after).split())

    def test_the_role_installs_the_tmpfiles_file_and_creates_the_directory_before_the_start(
        self,
    ) -> None:
        main = tasks(ROLE / "tasks" / "main.yml")
        copied = [
            index
            for index, task in enumerate(main)
            if isinstance(task.get("ansible.builtin.copy"), dict)
            and cast("dict[str, object]", task["ansible.builtin.copy"]).get("dest") == TMPFILES_DEST
        ]
        created = [
            index
            for index, task in enumerate(main)
            if isinstance(task.get("ansible.builtin.command"), dict)
            and cast("dict[str, object]", task["ansible.builtin.command"]).get("argv")
            == ["systemd-tmpfiles", "--create", TMPFILES_DEST]
        ]
        names = [task.get("name") for task in main]
        start = names.index(
            "Start the broker, restart it when what it runs changed, and wait for its answer"
        )
        self.assertEqual(len(copied), 1)
        self.assertEqual(len(created), 1)
        self.assertLess(copied[0], created[0])
        self.assertLess(created[0], start)


class DemoGateCounter(unittest.TestCase):
    """The role creates the traffic counter directory with the gate's owner and mode."""

    def test_the_role_creates_the_counter_with_the_gates_owner_mode_before_the_start(self) -> None:
        # ghost-platform's demo-host/provision/branchleft-demo-gate.tmpfiles has
        # "d /var/lib/branchleft/demo-gate/traffic 0755 1000 1000 -". Another repo, so the values
        # stay here and this holds the role to them.
        main = tasks(ROLE / "tasks" / "main.yml")
        made = [
            task
            for task in main
            if isinstance(task.get("ansible.builtin.file"), dict)
            and cast("dict[str, object]", task["ansible.builtin.file"]).get("path")
            == TRAFFIC_COUNTER_DIR
        ]
        self.assertEqual(len(made), 1)
        self.assertEqual(
            made[0]["ansible.builtin.file"],
            {
                "path": TRAFFIC_COUNTER_DIR,
                "state": "directory",
                "owner": "1000",
                "group": "1000",
                "mode": "0755",
            },
        )
        names = [task.get("name") for task in main]
        start = names.index(
            "Start the broker, restart it when what it runs changed, and wait for its answer"
        )
        self.assertLess(names.index(made[0]["name"]), start)


class Order(unittest.TestCase):
    """The pin check comes before anything is written."""

    def test_only_reads_and_refusals_come_before_the_pin_check(self) -> None:
        main = tasks(ROLE / "tasks" / "main.yml")
        names = [task.get("name") for task in main]
        at = names.index("Hold the release files to their pinned sha256")
        self.assertEqual(main[at].get("ansible.builtin.include_tasks"), "_release_pin.yml")
        for task in main[:at]:
            modules = {key for key in task if key.startswith("ansible.builtin.")}
            with self.subTest(task=task.get("name")):
                self.assertTrue(modules <= READ_ONLY_MODULES, f"{task.get('name')} writes first")

    def test_the_pin_checks_read_and_refuse_and_write_nothing(self) -> None:
        for name in ("_release_pin.yml", "_verify_key_pin.yml", "_image_verify_key_pin.yml"):
            for task in tasks(ROLE / "tasks" / name):
                modules = {key for key in task if key.startswith("ansible.builtin.")}
                with self.subTest(file=name, task=task.get("name")):
                    self.assertTrue(modules <= READ_ONLY_MODULES | SAYS_AND_ENDS)

    def test_the_verify_key_is_held_to_its_pin_before_anything_is_written(self) -> None:
        main = tasks(ROLE / "tasks" / "main.yml")
        names = [task.get("name") for task in main]
        at = names.index("Hold the verify key to its pinned sha256")
        self.assertEqual(main[at].get("ansible.builtin.include_tasks"), "_verify_key_pin.yml")
        first_write = next(
            index
            for index, task in enumerate(main)
            if {key for key in task if key.startswith("ansible.builtin.")} - READ_ONLY_MODULES
        )
        self.assertLess(at, first_write)

    def test_the_key_is_installed_from_the_bytes_the_pin_checked(self) -> None:
        install = tasks(ROLE / "tasks" / "_verify_key.yml")
        copy = cast("dict[str, str]", install[0]["ansible.builtin.copy"])
        self.assertEqual(copy["content"], "{{ broker_deploy_verify_key_bytes }}")
        self.assertNotIn("src", copy)
        self.assertEqual(install[0]["register"], "broker_deploy_key_result")
        checked = " ".join(
            str(task)
            for task in tasks(ROLE / "tasks" / "_verify_key_pin.yml")
            if "ansible.builtin.assert" in task
        )
        pinned = (
            "broker_deploy_verify_key_bytes | hash('sha256') == broker_deploy_verify_key_sha256"
        )
        self.assertIn(pinned, checked)

    def test_the_release_copies_are_split_over_the_pins_by_the_plain_files_list(self) -> None:
        """The hidden copy covers the pins but the plain files; the shown copy is the plain files."""
        defaults = mapping(ROLE / "defaults" / "main.yml")
        version = str(defaults["broker_deploy_release_version"])
        pins = cast("dict[str, dict[str, str]]", defaults["broker_deploy_release_pins"])
        plain = cast("list[str]", defaults["broker_deploy_release_plain_files"])
        if version:
            self.assertTrue(set(plain) <= set(pins[version]))
        release = {
            str(t.get("name", "")): t
            for t in tasks(ROLE / "tasks" / "_release.yml")
            if str(t.get("name", "")).startswith("Deliver the pinned release files")
        }
        hidden = release["Deliver the pinned release files that hold a secret-like line"]
        shown = release["Deliver the pinned release files with no secret-like line"]
        self.assertIn("difference(broker_deploy_release_plain_files)", str(hidden["loop"]))
        self.assertEqual(
            sorted(plain), sorted(str(item) for item in cast("list[object]", shown["loop"]))
        )
        self.assertIn("broker_deploy_release_pins", str(shown["when"]))

    def test_the_restart_follows_every_input_the_broker_reads(self) -> None:
        main = tasks(ROLE / "tasks" / "main.yml")
        fact = next(
            t
            for t in main
            if str(t.get("name", "")).startswith("Work out whether what the broker runs changed")
        )
        expression = str(
            cast("dict[str, str]", fact["ansible.builtin.set_fact"])["broker_deploy_inputs_changed"]
        )
        registered = {
            str(task["register"])
            for name in ("main.yml", "_release.yml", "_verify_key.yml", "_image_verify_key.yml")
            for task in tasks(ROLE / "tasks" / name)
            if "register" in task
        }
        for register in (
            "broker_deploy_release_copy",
            "broker_deploy_release_copy_visible",
            "broker_deploy_link_result",
            "broker_deploy_key_result",
            "broker_deploy_image_key_result",
            "broker_deploy_env_result",
            "broker_deploy_unit_result",
        ):
            with self.subTest(register=register):
                self.assertIn(register, expression)
                self.assertIn(register, registered)


class ListenerBind(unittest.TestCase):
    """The broker's port is read after it answers, and refused unless it listens on loopback only."""

    def test_the_port_is_read_after_the_status_answer_and_held_to_loopback(self) -> None:
        run = tasks(ROLE / "tasks" / "_run.yml")
        status = next(
            i
            for i, t in enumerate(run)
            if t.get("name") == "Wait for the broker to answer its status request"
        )
        read = next(i for i, t in enumerate(run) if t.get("register") == "broker_deploy_listeners")
        refuse = next(
            i
            for i, t in enumerate(run)
            if str(t.get("name", "")).startswith("Refuse a broker that does not listen")
        )
        self.assertLess(status, read)
        self.assertLess(read, refuse)
        self.assertEqual(run[read].get("ansible.builtin.command"), {"argv": ["ss", "-H", "-ltn"]})
        that = " ".join(
            str(item)
            for item in cast(
                "list[object]",
                cast("dict[str, dict[str, object]]", run[refuse])["ansible.builtin.assert"]["that"],
            )
        )
        self.assertIn("broker_deploy_listeners", that)
        self.assertIn("127.0.0.1", that)
        self.assertIn("broker_deploy_port", that)

    def test_the_refusal_passes_loopback_only_and_refuses_every_other_bind(self) -> None:
        run = tasks(ROLE / "tasks" / "_run.yml")
        refuse = next(
            t
            for t in run
            if str(t.get("name", "")).startswith("Refuse a broker that does not listen")
        )
        assertion = cast("dict[str, dict[str, object]]", refuse)["ansible.builtin.assert"]
        that = cast("list[str]", assertion["that"])
        port = 8080
        cases: list[tuple[str, str, bool]] = [
            ("loopback only", f"LISTEN 0 511 127.0.0.1:{port} 0.0.0.0:*\n", True),
            (
                "loopback, and a wildcard on another port",
                f"LISTEN 0 511 127.0.0.1:{port} 0.0.0.0:*\nLISTEN 0 511 0.0.0.0:9999 0.0.0.0:*\n",
                True,
            ),
            ("IPv4 wildcard", f"LISTEN 0 511 0.0.0.0:{port} 0.0.0.0:*\n", False),
            ("star address", f"LISTEN 0 511 *:{port} *:*\n", False),
            ("IPv6 wildcard", f"LISTEN 0 511 [::]:{port} [::]:*\n", False),
            (
                "loopback and a wildcard on the broker's port",
                f"LISTEN 0 511 127.0.0.1:{port} 0.0.0.0:*\nLISTEN 0 511 0.0.0.0:{port} 0.0.0.0:*\n",
                False,
            ),
            ("no listener on the port", "", False),
        ]
        rendered = render_refusals(
            [
                {
                    "that": that,
                    "variables": {
                        "broker_deploy_listeners": {"stdout": stdout},
                        "broker_deploy_port": port,
                    },
                }
                for _, stdout, _ in cases
            ]
        )
        for (label, _, passes), results in zip(cases, rendered, strict=True):
            with self.subTest(case=label):
                self.assertEqual(not any(result != "True" for result in results), passes, results)


if __name__ == "__main__":
    unittest.main()
