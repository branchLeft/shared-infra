"""Unit tests for what the tenant profile places for the edge entry program.

On edge-t the role also makes the two directories the program writes, installs the program and
makes the zone file it reads (README, "The tenant edge's entry files"). Every path and value is a
constant in vars/main.yml. The program has its own copies, and so do the stack's Compose file (it
mounts the routes directory) and the demo broker's environment template (the zone values), so
these tests hold each pair equal. They also hold the shape of the tasks: root-owned, 0755
directories, an executable root-owned program, a world-readable zone file, and nothing that
runs for the estate profile.

Sabotage, the red and then green for the change that made them: change a path in vars/main.yml
without changing it in the program, make a directory 0775, or move the include out of the tenant
profile's condition, and these tests fail; put it back and they pass.
"""

import importlib.util
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

import yaml

ROLE = Path(__file__).resolve().parents[2]
REPO = ROLE.parents[2]
PROGRAM = REPO / "hetzner" / "edge-t" / "entry" / "branchleft_edge_entry.py"
COMPOSE = REPO / "hetzner" / "edge-t" / "stack" / "compose.yml"
ADDRESS_PLAN = REPO / "hetzner-host" / "addressPlan.ts"
CADDYFILE = REPO / "hetzner" / "edge-t" / "stack" / "caddy" / "Caddyfile"
BROKER_ENV = REPO / "ansible" / "roles" / "broker_deploy" / "templates" / "broker.env.j2"


def load_yaml(path: Path) -> object:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def mapping(path: Path) -> dict[str, object]:
    document = load_yaml(path)
    if not isinstance(document, dict):
        message = f"{path} is not a mapping"
        raise TypeError(message)
    return {str(key): value for key, value in document.items()}


def task_list(path: Path) -> list[dict[str, object]]:
    document = load_yaml(path)
    if not isinstance(document, list):
        message = f"{path} is not a list of tasks"
        raise TypeError(message)
    return [
        {str(key): value for key, value in task.items()}
        for task in document
        if isinstance(task, dict)
    ]


def load_program() -> ModuleType:
    spec = importlib.util.spec_from_file_location("branchleft_edge_entry_under_test", PROGRAM)
    if spec is None or spec.loader is None:
        message = f"cannot load {PROGRAM}"
        raise ImportError(message)
    module = importlib.util.module_from_spec(spec)
    # The program's dataclasses look their module up by name while the class is made.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


VARS = mapping(ROLE / "vars" / "main.yml")
TASKS = task_list(ROLE / "tasks" / "_tenant_entry.yml")
MAIN = task_list(ROLE / "tasks" / "main.yml")
RUN = task_list(ROLE / "tasks" / "_run.yml")
PROGRAM_MODULE = load_program()


def text(name: str) -> str:
    value = VARS[name]
    if not isinstance(value, str):
        message = f"{name} is not a string"
        raise TypeError(message)
    return value


def params(task: dict[str, object]) -> dict[str, object]:
    """The arguments of the one module a task calls.

    Raises:
        AssertionError: when the task calls no builtin module with arguments.
    """
    for key, value in task.items():
        if key.startswith("ansible.builtin.") and isinstance(value, dict):
            return {str(k): v for k, v in value.items()}
    message = f"task {task.get('name')} calls no builtin module with arguments"
    raise AssertionError(message)


DIRECTORY_TASKS = {
    "descriptor": (
        "Make the descriptor directory the entry program writes and the certificate check reads"
    ),
    "routes": "Make the routes directory the entry program writes and Caddy reads",
}


def task_named(fragment: str) -> dict[str, object]:
    found = [task for task in TASKS if fragment == str(task.get("name"))]
    if len(found) != 1:
        message = f"{len(found)} tasks name {fragment!r}"
        raise AssertionError(message)
    return found[0]


class PathsMatchTheProgram(unittest.TestCase):
    def test_the_descriptor_directory_is_the_programs(self) -> None:
        self.assertEqual(text("edge_stack_entry_descriptor_dir"), PROGRAM_MODULE.DESCRIPTOR_DIR)

    def test_the_routes_directory_is_the_programs_and_the_compose_mount(self) -> None:
        self.assertEqual(text("edge_stack_entry_routes_dir"), PROGRAM_MODULE.ROUTES_DIR)
        mounts = re.findall(
            r"^\s*- (/etc/branchleft/edge-tenants):/etc/caddy-tenants:ro\s*$",
            COMPOSE.read_text("utf-8"),
            re.M,
        )
        self.assertEqual(mounts, [text("edge_stack_entry_routes_dir")])

    def test_the_zone_file_is_the_programs(self) -> None:
        self.assertEqual(text("edge_stack_entry_zones_file"), PROGRAM_MODULE.ZONES_FILE)

    def test_the_program_is_installed_where_its_name_says(self) -> None:
        self.assertEqual(text("edge_stack_entry_program"), "/usr/local/sbin/branchleft-edge-entry")

    def test_the_zone_values_are_ones_the_program_accepts_and_the_brokers(self) -> None:
        zones = VARS["edge_stack_entry_zones"]
        self.assertIsInstance(zones, dict)
        if not isinstance(zones, dict):
            return
        self.assertEqual(sorted(zones), ["ownedDomains", "platformZone"])
        loaded = PROGRAM_MODULE.Zones(zones["platformZone"], tuple(zones["ownedDomains"]))
        self.assertTrue(PROGRAM_MODULE.is_fqdn(loaded.platform_zone))
        self.assertTrue(all(PROGRAM_MODULE.is_fqdn(domain) for domain in loaded.owned_domains))
        env = BROKER_ENV.read_text(encoding="utf-8")
        broker_zone = re.findall(r"^BROKER_PLATFORM_ZONE=(\S+)$", env, re.M)
        broker_owned = re.findall(r"^BROKER_OWNED_DOMAINS=(\S+)$", env, re.M)
        self.assertEqual([zones["platformZone"]], broker_zone)
        self.assertEqual(",".join(zones["ownedDomains"]), broker_owned[0] if broker_owned else "")

    def test_the_program_names_its_interpreter_and_the_link_reaches_it(self) -> None:
        link = ROLE / "files" / "branchleft_edge_entry.py"
        self.assertTrue(link.is_symlink())
        self.assertEqual(link.resolve(), PROGRAM.resolve())
        self.assertEqual(PROGRAM.read_text(encoding="utf-8").splitlines()[0], "#!/usr/bin/python3")


class TasksHaveTheRightShape(unittest.TestCase):
    def test_both_directories_are_root_owned_0755(self) -> None:
        for name, var in (
            ("descriptor", "edge_stack_entry_descriptor_dir"),
            ("routes", "edge_stack_entry_routes_dir"),
        ):
            with self.subTest(directory=name):
                arguments = params(task_named(DIRECTORY_TASKS[name]))
                self.assertEqual(arguments["path"], "{{ " + var + " }}")
                self.assertEqual(arguments["state"], "directory")
                self.assertEqual(
                    (arguments["owner"], arguments["group"], arguments["mode"]),
                    ("root", "root", "0755"),
                )

    def test_the_program_is_root_owned_0755_and_its_diff_is_the_plans(self) -> None:
        task = task_named("Install the entry program")
        arguments = params(task)
        self.assertEqual(arguments["src"], "branchleft_edge_entry.py")
        self.assertEqual(arguments["dest"], "{{ edge_stack_entry_program }}")
        self.assertEqual(
            (arguments["owner"], arguments["group"], arguments["mode"]), ("root", "root", "0755")
        )
        self.assertNotIn(
            "diff", task, "the approver must read what changes in a program that runs as root"
        )

    def test_the_zone_file_is_world_readable_json_of_the_one_constant(self) -> None:
        arguments = params(task_named("Install the zone file the entry program reads"))
        self.assertEqual(arguments["dest"], "{{ edge_stack_entry_zones_file }}")
        self.assertEqual(
            (arguments["owner"], arguments["group"], arguments["mode"]), ("root", "root", "0644")
        )
        self.assertIn("edge_stack_entry_zones", str(arguments["content"]))
        self.assertIn("to_nice_json", str(arguments["content"]))

    def test_nothing_runs_a_program_or_a_shell(self) -> None:
        for task in TASKS:
            with self.subTest(task=task.get("name")):
                self.assertTrue(set(task) & {"ansible.builtin.file", "ansible.builtin.copy"})
                self.assertFalse(
                    set(task)
                    & {"ansible.builtin.command", "ansible.builtin.shell", "ansible.builtin.raw"}
                )

    def test_the_file_is_included_for_the_tenant_profile_only(self) -> None:
        # It is the last task of the run file, which main.yml reaches only when the owner's switch
        # is on, so the switch gates it; main.yml itself names it nowhere.
        included = [task for task in RUN if "_tenant_entry.yml" in json.dumps(task)]
        self.assertEqual(len(included), 1)
        self.assertIs(RUN[-1], included[0])
        self.assertEqual(str(included[0]["when"]), "edge_stack_profile == 'tenant'")
        self.assertEqual([task for task in MAIN if "_tenant_entry.yml" in json.dumps(task)], [])
        for task in MAIN:
            self.assertTrue(str(task["when"]).startswith("edge_stack_enabled and "))

    def test_no_value_is_an_input(self) -> None:
        defaults = mapping(ROLE / "defaults" / "main.yml")
        self.assertEqual([name for name in defaults if name.startswith("edge_stack_entry_")], [])


class TargetsAndAdminDirectory(unittest.TestCase):
    def test_the_targets_file_is_the_programs(self) -> None:
        self.assertEqual(text("edge_stack_entry_targets_file"), PROGRAM_MODULE.TARGETS_FILE)

    def test_the_targets_are_the_app_hosts_of_the_address_plan_and_no_other(self) -> None:
        # Add an app host to TENANTS_HOST_IPS and not to the file (or the reverse) and this fails.
        plan = ADDRESS_PLAN.read_text("utf-8")
        block = re.search(r"export const TENANTS_HOST_IPS = \{(.*?)\} as const;", plan, re.S)
        self.assertIsNotNone(block)
        entries = re.findall(r"^\s*(\w+):\s*'([0-9.]+)'", block.group(1) if block else "", re.M)
        app_hosts = sorted(ip for name, ip in entries if re.match(r"app[A-Z]", name))
        self.assertTrue(app_hosts, "the plan holds no app host, so the regular expression is wrong")
        targets = VARS["edge_stack_entry_targets"]
        self.assertIsInstance(targets, dict)
        if isinstance(targets, dict):
            self.assertEqual(list(targets), ["appHostIps"])
            self.assertEqual(sorted(targets["appHostIps"]), app_hosts)
        # The database host and the edge itself must never be a target.
        others = [ip for name, ip in entries if not re.match(r"app[A-Z]", name)]
        self.assertTrue(others)
        self.assertEqual(set(others) & set(app_hosts), set())

    def test_the_program_accepts_the_targets_file_it_is_given(self) -> None:
        targets = VARS["edge_stack_entry_targets"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "edge-targets.json"
            path.write_text(json.dumps(targets), encoding="utf-8")
            path.chmod(0o644)
            self.assertEqual(
                list(PROGRAM_MODULE.load_targets(str(path))),
                sorted(targets["appHostIps"]),  # type: ignore[index]
            )

    def test_the_admin_directory_is_where_the_program_and_the_stack_expect_it(self) -> None:
        directory = text("edge_stack_entry_admin_dir")
        self.assertEqual(PROGRAM_MODULE.ADMIN_SOCKET, directory + "/admin.sock")
        mounts = re.findall(
            r"^\s*- (/var/lib/branchleft/edge-admin):/run/caddy-admin\s*$",
            COMPOSE.read_text("utf-8"),
            re.M,
        )
        self.assertEqual(mounts, [directory])
        self.assertIn("admin unix//run/caddy-admin/admin.sock|0600", CADDYFILE.read_text("utf-8"))

    def test_the_admin_directory_is_made_after_the_refusals_before_the_stack_root_only_0700(
        self,
    ) -> None:
        admin = task_list(ROLE / "tasks" / "_tenant_admin.yml")
        self.assertEqual(len(admin), 2)
        state, socket_dir = (params(task) for task in admin)
        self.assertEqual(state["path"], "{{ edge_stack_stamp_dir }}")
        self.assertEqual(state["mode"], "0755")
        self.assertEqual(socket_dir["path"], "{{ edge_stack_entry_admin_dir }}")
        self.assertEqual(
            (socket_dir["owner"], socket_dir["group"], socket_dir["mode"]),
            ("root", "root", "0700"),
        )
        self.assertEqual(socket_dir["state"], "directory")
        names = [str(task.get("ansible.builtin.include_tasks")) for task in RUN]
        index = names.index("_tenant_admin.yml")
        self.assertEqual(names[index - 1], "_classify.yml", "after every refusal")
        self.assertEqual(names[index + 1], "_first.yml", "before the stack can start")
        first = RUN[index]
        self.assertEqual(first["ansible.builtin.include_tasks"], "_tenant_admin.yml")
        self.assertEqual(str(first["when"]), "edge_stack_profile == 'tenant'")

    def test_the_targets_file_is_world_readable_json_of_the_one_constant(self) -> None:
        arguments = params(task_named("Install the targets file the entry program reads"))
        self.assertEqual(arguments["dest"], "{{ edge_stack_entry_targets_file }}")
        self.assertEqual(
            (arguments["owner"], arguments["group"], arguments["mode"]), ("root", "root", "0644")
        )
        self.assertIn("edge_stack_entry_targets", str(arguments["content"]))
        self.assertIn("to_nice_json", str(arguments["content"]))


if __name__ == "__main__":
    unittest.main()
