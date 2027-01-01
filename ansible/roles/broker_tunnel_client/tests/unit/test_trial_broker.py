"""The trial broker network: only the trial worker reaches it, and one rule keeps it there.

Four holds, each a test class below:
  (a) no file a host runs, under ansible/ or hetzner/ (links followed, each file once), spells the
      trial network, its bridge, subnet or gateway, or joins the worker's namespace, except the allowed
      mentions listed in allowed_mention();
  (c) the rule drops exactly the gateway's port from every interface but the bridge;
  (d) the tunnel's unit requires and follows the rule unit, through a drop-in written only when set.
The network name itself is pinned equal to control_plane's worker by that role's own tests.

Sabotage: the network added to hetzner/control-plane/stack/compose.yml turns (a) red, naming that file.
"""

from __future__ import annotations

import os
import re
import unittest
from pathlib import Path
from typing import Any

import jinja2
import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
ANSIBLE = ROLE.parent.parent
TRIAL_WORKER_UNIT = ANSIBLE / "roles" / "control_plane" / "files" / "branchleft-demo-lifecycle.service"
REAPER_UNIT = ANSIBLE / "roles" / "control_plane" / "files" / "branchleft-demo-reaper.service"
STOP_UNIT = ANSIBLE / "roles" / "control_plane" / "files" / "branchleft-demo-stop.service"
# The three worker units that join the trial network: each names it, for its name only.
WORKER_UNITS = (TRIAL_WORKER_UNIT, REAPER_UNIT, STOP_UNIT)
TUNNEL_UNIT = ROLE / "files" / "branchleft-broker-tunnel.service"
RULE_UNIT = ROLE / "files" / "branchleft-trial-broker-rule.service"
DROPIN = ROLE / "files" / "trial-broker.conf"
RULE_TEMPLATE = ROLE / "templates" / "trial-broker.nft.j2"
MAIN_TASKS = ROLE / "tasks" / "main.yml"
TRIAL_TASKS = ROLE / "tasks" / "_trial_broker.yml"
SKIPPED_DIRS = frozenset({".git", "__pycache__", ".venv", "node_modules", "tests"})
# Stated rule: test code (any directory named tests) and Markdown prose are not run by a host, so they
# are not scanned. Every other file under the two roots is, whatever its kind: a Compose file, unit,
# drop-in, template, program or variables file, through links and not counted twice.
SKIPPED_SUFFIXES = frozenset({".md"})
REPO = ROLE.parents[2]
SCAN_ROOTS = (REPO / "ansible", REPO / "hetzner")
REQUIRED_SCANNED = (
    REPO / "hetzner" / "control-plane" / "stack" / "compose.yml",
    REPO / "ansible" / "roles" / "control_plane" / "files" / "branchleft-demo-lifecycle.service",
)
OPS1_VARS = REPO / "ansible" / "owner_vars" / "ops1.yml"
# The only lines outside the role that may spell the gateway: ops1's two values.
OPS1_ALLOWED_LINES = frozenset(
    {
        "broker_tunnel_client_container_bind_address: '172.31.250.1'",
        "demo_lifecycle_broker_url: 'http://172.31.250.1:18090'",
    }
)
# The host look's list and ops1's health list name the rule's unit, whose name holds the network's.
HOST_LOOK = REPO / "ansible" / "tools" / "host_look.py"
UNIT_LISTS = (
    HOST_LOOK,
    REPO / "ansible" / "tools" / "health" / "ops1.json",
)
RULE_UNIT_LINE = '"branchleft-trial-broker-rule.service",'
NETWORK_VAR = "broker_tunnel_client_trial_network"
NETWORK = "branchleft-trial-broker"
WORKER = "branchleft-demo-lifecycle"
TOKENS = (
    NETWORK,
    "br-trialbk",
    "172.31.250.",
    "broker_tunnel_client_trial_",
)
JOIN_WORKER = re.compile(r"container:\s*['\"]?" + WORKER + r"\b")


def role_vars() -> dict[str, Any]:
    """The role's variables with their own references resolved, as Ansible resolves them."""
    raw = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, autoescape=False)  # noqa: S701

    def resolve(value: object, depth: int = 0) -> object:
        if depth > 5:  # noqa: PLR2004
            raise RecursionError("a role variable refers to itself")
        if isinstance(value, str) and "{{" in value:
            return resolve(env.from_string(value).render(raw), depth + 1)
        return value

    return {key: resolve(value) for key, value in raw.items()}


def render_rule() -> str:
    """Render the rule file the way the role writes it."""
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(RULE_TEMPLATE.parent)),
        undefined=jinja2.StrictUndefined,
        keep_trailing_newline=True,
        autoescape=False,  # noqa: S701 - an nftables file, not HTML
    )
    return env.get_template(RULE_TEMPLATE.name).render(role_vars())


def scanned_files() -> list[Path]:
    """Every file under ansible/ and hetzner/ that a host can run, each once, through links.

    Walks with links followed; a directory reached a second time (by its real path) is not walked again,
    and a file is counted once by its real path, so a symlink into another root cannot grow the list.
    """
    seen_dirs: set[Path] = set()
    seen_files: set[Path] = set()
    found: list[Path] = []
    for root in SCAN_ROOTS:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=True):
            real_dir = Path(dirpath).resolve()
            if real_dir in seen_dirs:
                dirnames[:] = []
                continue
            seen_dirs.add(real_dir)
            dirnames[:] = [name for name in dirnames if name not in SKIPPED_DIRS]
            for name in filenames:
                if Path(name).suffix in SKIPPED_SUFFIXES:
                    continue
                real_file = (Path(dirpath) / name).resolve()
                if real_file in seen_files or not real_file.is_file():
                    continue
                seen_files.add(real_file)
                found.append(real_file)
    return sorted(found)


def allowed_mention(path: Path, line: str, token: str) -> bool:
    """Whether a line may spell this token. The only allowed mentions, listed:
    - the broker_tunnel_client role's own files (it makes the network, its bridge, subnet and gateway);
    - the three worker units (lifecycle, reaper, stop), for the network's name only (each joins it);
    - ops1's two values, which are the gateway's address and nothing else;
    - the rule unit's name, alone on its line, in the host look's list and ops1's health list.
    """
    if ROLE.resolve() in path.parents:
        return True
    if path in {unit.resolve() for unit in WORKER_UNITS}:
        return token == NETWORK
    if path in {listing.resolve() for listing in UNIT_LISTS}:
        return token == NETWORK and line.strip() == RULE_UNIT_LINE
    if path == OPS1_VARS.resolve():
        return token == "172.31.250." and line.strip() in OPS1_ALLOWED_LINES
    return False


def mentions(path: Path, text: str) -> list[str]:
    """Every line of one file that names the network or joins the worker, outside the allowed mentions."""
    hits: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        where = f"{path.relative_to(REPO)}:{number}"
        if JOIN_WORKER.search(line):
            hits.append(f"{where} joins the trial worker's network namespace")
        for token in TOKENS:
            if token in line and not allowed_mention(path, line, token):
                hits.append(f"{where} spells {token!r}")
    return hits


def tasks_of(path: Path) -> list[dict[str, Any]]:
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    return [task for task in loaded if isinstance(task, dict)]


class NothingElseNamesTheNetworkTests(unittest.TestCase):
    """(a) only the three worker units and this role name the network, its bridge, subnet, gateway."""

    def test_no_file_a_host_runs_spells_the_network_outside_the_allowed_mentions(self) -> None:
        found: list[str] = []
        for path in scanned_files():
            found.extend(mentions(path, path.read_text(encoding="utf-8", errors="replace")))
        self.assertEqual(
            found,
            [],
            "a file a host runs names or joins the trial network outside the allowed mentions "
            "(broker_tunnel_client, the three worker units for its name, ops1's two gateway lines, "
            "the rule unit in the two unit lists): "
            + "; ".join(found),
        )

    def test_a_unit_list_may_name_the_rule_unit_and_nothing_more(self) -> None:
        for listing in UNIT_LISTS:
            path = listing.resolve()
            self.assertEqual(mentions(path, f"    {RULE_UNIT_LINE}\n"), [])
            self.assertNotEqual(mentions(path, f"    \"{NETWORK}\",\n"), [])
            self.assertNotEqual(mentions(path, f"    {RULE_UNIT_LINE}  # x\n"), [])

    def test_host_look_may_not_spell_the_gateway(self) -> None:
        line = '    ("gateway", "172.31.250.1"),\n'
        self.assertNotEqual(mentions(HOST_LOOK.resolve(), line), [])

    def test_the_scan_reaches_the_control_plane_and_nextcloud_stacks_and_programs(self) -> None:
        scanned = set(scanned_files())
        for required in REQUIRED_SCANNED:
            self.assertIn(
                required.resolve(),
                scanned,
                f"the scan does not include {required.relative_to(REPO)}: it would not see the file",
            )
        self.assertIn((REPO / "hetzner" / "nextcloud1" / "stack" / "compose.yml").resolve(), scanned)
        self.assertTrue(
            any(path.suffix == ".py" and REPO / "hetzner" in path.parents for path in scanned),
            "the scan reaches no Python program under hetzner/",
        )

    def test_the_scan_counts_each_file_once(self) -> None:
        scanned = scanned_files()
        self.assertEqual(len(scanned), len(set(scanned)))

    def test_a_spelling_that_is_not_the_literal_name_is_caught(self) -> None:
        other = REPO / "hetzner" / "control-plane" / "stack" / "compose.yml"
        cases = {
            "the role variable": "    networks: [\"{{ broker_tunnel_client_trial_network }}\"]\n",
            "the bridge name": "    driver_opts: {bridge: br-trialbk}\n",
            "the gateway": "    ipv4: 172.31.250.1\n",
            "the subnet": "  - subnet: 172.31.250.0/29\n",
            "the worker's namespace": "    network_mode: container:branchleft-demo-lifecycle\n",
            "the worker's namespace by flag": "    --network container:branchleft-demo-lifecycle \\\n",
        }
        for name, text in cases.items():
            with self.subTest(spelling=name):
                self.assertTrue(mentions(other, text), f"{name} is not caught")

    def test_ops1_may_hold_the_gateway_on_its_two_lines_only(self) -> None:
        self.assertEqual(mentions(OPS1_VARS.resolve(), "demo_lifecycle_broker_url: 'http://172.31.250.1:18090'\n"), [])
        self.assertTrue(mentions(OPS1_VARS.resolve(), "other_key: '172.31.250.1'\n"))

    def test_the_worker_is_the_one_unit_that_joins_it(self) -> None:
        network = str(role_vars()[NETWORK_VAR])
        for unit in WORKER_UNITS:
            with self.subTest(unit=unit.name):
                text = unit.read_text(encoding="utf-8")
                self.assertIn(f"--network {network}", text)
                self.assertIn(f"network inspect {network}", text)

    def test_a_unit_other_than_the_three_workers_is_refused_for_the_network_name(self) -> None:
        other = ANSIBLE / "roles" / "control_plane" / "files" / "branchleft-demo-someone.service"
        self.assertNotIn(other.resolve(), {unit.resolve() for unit in WORKER_UNITS})
        self.assertTrue(
            mentions(other, f"--network {NETWORK} \\\n"), "a fourth unit joining the network passed"
        )

    def test_a_worker_unit_may_name_the_network_but_not_its_bridge_or_gateway(self) -> None:
        for unit in (REAPER_UNIT, STOP_UNIT):
            with self.subTest(unit=unit.name):
                self.assertEqual(mentions(unit, f"    --network {NETWORK} \\\n"), [])
                self.assertTrue(
                    mentions(unit, "    driver_opts: {bridge: br-trialbk}\n"), "the bridge passed"
                )
                self.assertTrue(mentions(unit, "    ipv4: 172.31.250.1\n"), "the gateway passed")

    def test_the_three_demo_units_are_the_ones_that_join_it(self) -> None:
        network = str(role_vars()[NETWORK_VAR])
        for unit in WORKER_UNITS:
            text = unit.read_text(encoding="utf-8")
            self.assertIn(f"--network {network}", text, f"{unit.name} must join the trial network")

    def test_another_file_may_not_spell_the_network_name(self) -> None:
        other = ANSIBLE / "roles" / "control_plane" / "files" / "branchleft-other.service"
        self.assertNotEqual(mentions(other, f"ExecStartPre=/usr/bin/docker network inspect {NETWORK}\n"), [])


class RuleTests(unittest.TestCase):
    """(c) the rule drops exactly the gateway and port from every interface but the bridge."""

    def setUp(self) -> None:
        self.rule = render_rule()
        self.vars = role_vars()

    def test_the_rule_drops_the_gateway_port_from_every_other_interface(self) -> None:
        expected = (
            f"ip daddr {self.vars['broker_tunnel_client_trial_gateway']} "
            f"tcp dport {self.vars['broker_tunnel_client_trial_port']} "
            f'iifname != "{self.vars["broker_tunnel_client_trial_bridge"]}" drop'
        )
        self.assertIn(expected, self.rule, "the drop rule for the gateway's port is missing or changed")

    def test_the_rule_drops_nothing_else_and_accepts_by_default(self) -> None:
        lines = [line.strip() for line in self.rule.splitlines() if not line.lstrip().startswith("#") and " drop" in line]
        self.assertEqual(len(lines), 1, f"exactly one drop rule expected, found {lines}")
        self.assertIn("policy accept;", self.rule)

    def test_the_rule_is_in_its_own_table_and_hooked_before_the_default_filter(self) -> None:
        table = self.vars["broker_tunnel_client_trial_table"]
        self.assertIn(f"add table inet {table}\n", self.rule)
        self.assertIn(f"delete table inet {table}\n", self.rule)
        self.assertIn(f"table inet {table} {{", self.rule)
        self.assertIn("type filter hook input priority -300;", self.rule)

    def test_the_rule_never_flushes_the_ruleset_or_another_table(self) -> None:
        self.assertNotIn("flush ruleset", self.rule)
        self.assertNotIn("flush table", self.rule)
        self.assertNotRegex(self.rule, r"(?m)^(add|delete) table (?!inet branchleft_trial_broker)")

    def test_the_rule_unit_loads_that_file_and_flushes_nothing(self) -> None:
        text = RULE_UNIT.read_text(encoding="utf-8")
        load = f"/usr/sbin/nft -f {self.vars['broker_tunnel_client_trial_rules_file']}"
        self.assertEqual(text.count(load), 2, "ExecStart and ExecReload must both load the rule file")
        directives = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
        self.assertNotRegex(directives, r"(?m)^ExecStop=")
        self.assertNotIn("flush ruleset", directives)


class TunnelRequiresRuleTests(unittest.TestCase):
    """(d) the tunnel requires and follows the rule unit, through a drop-in written only when set."""

    def setUp(self) -> None:
        self.vars = role_vars()
        self.rule_unit = str(self.vars["broker_tunnel_client_trial_rule_unit_name"])

    def test_the_drop_in_requires_and_follows_the_rule_unit(self) -> None:
        text = DROPIN.read_text(encoding="utf-8")
        self.assertIn(f"Requires={self.rule_unit}", text.splitlines())
        self.assertIn(f"After={self.rule_unit}", text.splitlines())

    def test_the_drop_in_orders_the_tunnel_after_docker_so_the_network_address_exists(self) -> None:
        lines = DROPIN.read_text(encoding="utf-8").splitlines()
        self.assertIn("After=docker.service", lines)
        self.assertIn("Wants=docker.service", lines)

    def test_the_drop_in_is_the_tunnel_units_own(self) -> None:
        self.assertEqual(
            self.vars["broker_tunnel_client_trial_dropin_file"],
            f"/etc/systemd/system/{self.vars['broker_tunnel_client_unit_name']}.d/trial-broker.conf",
        )

    def test_the_rule_unit_is_installed_and_the_drop_in_written_only_when_set(self) -> None:
        main = tasks_of(MAIN_TASKS)
        imports = [task for task in main if "ansible.builtin.import_tasks" in task]
        trial = [task for task in imports if task["ansible.builtin.import_tasks"] == "_trial_broker.yml"]
        self.assertEqual(len(trial), 1, "the trial tasks must be imported exactly once")
        self.assertEqual(trial[0]["when"], "broker_tunnel_client_bind_in | length > 0")

    def test_the_trial_tasks_come_before_the_tunnel_unit_is_handled(self) -> None:
        names = [task.get("name") for task in tasks_of(MAIN_TASKS)]
        imported = names.index(
            "Make the trial broker network, rule and drop-in when the container bind address is set"
        )
        self.assertLess(imported, names.index("Install the broker tunnel unit"))

    def test_the_bind_address_must_be_the_gateway(self) -> None:
        names = [task.get("name") for task in tasks_of(TRIAL_TASKS)]
        self.assertIn(
            "Refuse a container bind address that is not the trial broker network's gateway", names
        )
        assertion = next(
            task for task in tasks_of(TRIAL_TASKS) if "ansible.builtin.assert" in task
        )
        self.assertIn(
            "broker_tunnel_client_bind_in == broker_tunnel_client_trial_gateway",
            assertion["ansible.builtin.assert"]["that"],
        )


def main_sequence() -> list[dict[str, Any]]:
    """The play's tasks in run order, with the trial import expanded where it stands."""
    sequence: list[dict[str, Any]] = []
    for task in tasks_of(MAIN_TASKS):
        if task.get("ansible.builtin.import_tasks") == "_trial_broker.yml":
            sequence.extend(tasks_of(TRIAL_TASKS))
        else:
            sequence.append(task)
    return sequence


def flushes(task: dict[str, Any]) -> bool:
    return task.get("ansible.builtin.meta") == "flush_handlers"


def position(sequence: list[dict[str, Any]], name: str) -> int:
    return next(index for index, task in enumerate(sequence) if task.get("name") == name)


class HandlerOrderTests(unittest.TestCase):
    """The trial tasks flush no handler, so no tunnel restart runs before its unit exists."""

    def test_the_trial_tasks_never_flush_handlers(self) -> None:
        flushing = [task.get("name") for task in tasks_of(TRIAL_TASKS) if flushes(task)]
        self.assertEqual(
            flushing,
            [],
            "the trial tasks flush every pending handler, so the tunnel's restart (notified "
            "before them) would run before a fresh host's unit is installed",
        )

    def test_no_handler_flush_runs_before_the_tunnel_unit_is_installed(self) -> None:
        sequence = main_sequence()
        install = position(sequence, "Install the broker tunnel unit")
        first_flush = next(index for index, task in enumerate(sequence) if flushes(task))
        self.assertLess(
            install,
            first_flush,
            f"the first handler flush (task {first_flush}) runs before the tunnel unit is "
            f"installed (task {install}): a pending tunnel restart would find no unit",
        )

    def test_the_rule_is_started_before_the_first_flush_that_restarts_the_tunnel(self) -> None:
        sequence = main_sequence()
        started = position(sequence, "Enable the trial broker rule, and load it now (restarted when it changed)")
        first_flush = next(index for index, task in enumerate(sequence) if flushes(task))
        self.assertLess(
            started,
            first_flush,
            "the rule is not loaded before the handler flush that can restart the tunnel onto "
            "the trial address",
        )


class DockerCliTests(unittest.TestCase):
    """The network is read and made with the Docker CLI as argv, not with a Python library."""

    def test_no_docker_library_module_or_package_is_used(self) -> None:
        for path in (ROLE / "tasks").glob("*.yml"):
            text = path.read_text(encoding="utf-8")
            for banned in ("community.docker", "python3-docker"):
                self.assertNotIn(banned, text, f"{path.name} uses {banned}: no host library is installed")

    def test_the_network_is_made_internal_on_its_bridge_with_its_gateway(self) -> None:
        create = next(
            task for task in tasks_of(TRIAL_TASKS)
            if task.get("name") == "Make the trial broker network, internal, with its fixed bridge, subnet and gateway"
        )
        argv = create["ansible.builtin.command"]["argv"]
        self.assertEqual(argv[:3], ["/usr/bin/docker", "network", "create"])
        self.assertIn("--internal", argv)
        self.assertIn("--gateway", argv)
        self.assertIn("--subnet", argv)
        self.assertIn("com.docker.network.bridge.name={{ broker_tunnel_client_trial_bridge }}", argv)


NEVER_DROPIN = ROLE / "files" / "branchleft-never-runs.conf"
NEVER_DIR_TASK = "Make the nftables unit's drop-in directory"
NEVER_COPY_TASK = "Install the drop-in that keeps nftables.service from ever loading its ruleset"
NEVER_RELOAD_TASK = "Make systemd read the nftables drop-in before the package is installed"
INSTALL_TASK = "Install nftables"


def unit_settings(text: str) -> dict[str, list[str]]:
    """Each directive of a unit file, in order, by its name."""
    settings: dict[str, list[str]] = {}
    for line in text.splitlines():
        if line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        settings.setdefault(key, []).append(value)
    return settings


class NeverRunsDropInTests(unittest.TestCase):
    """nftables.service is held by this role's drop-in: its condition is unmet and no command of its own is left."""

    def setUp(self) -> None:
        self.settings = unit_settings(NEVER_DROPIN.read_text(encoding="utf-8"))
        self.never = str(role_vars()["broker_tunnel_client_nftables_never_path"])

    def test_the_units_own_commands_are_replaced(self) -> None:
        # Start keeps one command that does nothing: a oneshot unit with no start and no stop is not loaded.
        wanted = {"ExecStart": ["", "/bin/true"], "ExecStop": [""], "ExecReload": [""]}
        for directive, expected in wanted.items():
            with self.subTest(directive=directive):
                values = self.settings.get(directive, [])
                self.assertEqual(
                    values,
                    expected,
                    f"{directive} is set to {values!r} in the drop-in: nftables.service would run it, "
                    "and its stop flushes every table",
                )

    def test_the_condition_names_the_path_the_role_declares(self) -> None:
        self.assertEqual(self.settings.get("ConditionPathExists"), [self.never])

    def test_nothing_else_creates_or_names_that_path(self) -> None:
        for path in scanned_files():
            if ROLE.resolve() in path.parents:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            self.assertNotIn(self.never, text, f"{path.relative_to(REPO)} names {self.never}: something could create it")

    def test_the_drop_in_is_the_nftables_units_own_path(self) -> None:
        self.assertEqual(
            role_vars()["broker_tunnel_client_nftables_dropin_file"],
            "/etc/systemd/system/nftables.service.d/branchleft-never-runs.conf",
        )

    def test_no_symlink_mask_is_written(self) -> None:
        for task in tasks_of(TRIAL_TASKS):
            file_args = task.get("ansible.builtin.file", {})
            self.assertNotEqual(file_args.get("src"), "/dev/null", f"{task.get('name')} writes a mask")


class NftablesOrderTests(unittest.TestCase):
    """The drop-in is written and read by systemd before the package is installed."""

    def test_the_drop_in_is_written_and_reloaded_before_the_install(self) -> None:
        sequence = main_sequence()
        copy = position(sequence, NEVER_COPY_TASK)
        reload = position(sequence, NEVER_RELOAD_TASK)
        install = position(sequence, INSTALL_TASK)
        self.assertLess(
            copy,
            reload,
            "the nftables drop-in is read by systemd only after it is written: the reload runs too early",
        )
        self.assertLess(
            reload,
            install,
            "nftables is installed before systemd reads its drop-in: the package's start would run "
            "nftables.service with its ruleset",
        )

    def test_the_reload_is_a_direct_task_not_a_handler(self) -> None:
        task = next(t for t in tasks_of(TRIAL_TASKS) if t.get("name") == NEVER_RELOAD_TASK)
        self.assertNotIn("notify", task)
        self.assertEqual(task["ansible.builtin.systemd_service"], {"daemon_reload": True})


if __name__ == "__main__":
    unittest.main()
