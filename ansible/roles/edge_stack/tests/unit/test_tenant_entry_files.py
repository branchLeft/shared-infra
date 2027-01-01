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
import unittest
from pathlib import Path
from types import ModuleType

import yaml

ROLE = Path(__file__).resolve().parents[2]
REPO = ROLE.parents[2]
PROGRAM = REPO / "hetzner" / "edge-t" / "entry" / "branchleft_edge_entry.py"
COMPOSE = REPO / "hetzner" / "edge-t" / "stack" / "compose.yml"
BROKER_ENV = REPO / "ansible" / "roles" / "broker_deploy" / "templates" / "broker.env.j2"
ADDRESS_PLAN = REPO / "hetzner-host" / "addressPlan.ts"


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
    "media": "Make the media directory the entry program writes folder lines into and Caddy reads",
    "folders": "Make the folders directory the entry program writes its folder line into",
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

    def test_the_media_paths_are_the_programs(self) -> None:
        self.assertEqual(text("edge_stack_entry_media_dir"), PROGRAM_MODULE.MEDIA_DIR)
        self.assertEqual(
            text("edge_stack_entry_media_folders_dir"),
            str(Path(PROGRAM_MODULE.MEDIA_DIR) / PROGRAM_MODULE.FOLDERS_DIR_NAME),
        )
        self.assertEqual(text("edge_stack_entry_shards_file"), PROGRAM_MODULE.SHARDS_FILE)

    def test_the_media_directory_is_the_programs_and_the_compose_mount(self) -> None:
        mounts = re.findall(
            r"^\s*- (/etc/branchleft/edge-media):/etc/caddy-media:ro\s*$",
            COMPOSE.read_text("utf-8"),
            re.M,
        )
        self.assertEqual(mounts, [text("edge_stack_entry_media_dir")])

    def test_the_shards_source_is_the_rendered_file_the_media_test_holds(self) -> None:
        src = text("edge_stack_entry_shards_src").replace("{{ role_path }}", str(ROLE))
        self.assertEqual(
            Path(src).resolve(), (REPO / "hetzner" / "edge-t" / "media-shards.json").resolve()
        )
        self.assertTrue(Path(src).is_file())

    def test_the_zone_file_is_the_programs(self) -> None:
        self.assertEqual(text("edge_stack_entry_zones_file"), PROGRAM_MODULE.ZONES_FILE)

    def test_the_targets_file_is_the_programs(self) -> None:
        self.assertEqual(text("edge_stack_entry_targets_file"), PROGRAM_MODULE.TARGETS_FILE)

    def test_the_targets_are_the_address_plans_tenant_app_hosts(self) -> None:
        # The plan's TENANTS_HOST_IPS entries named app* are the tenant app hosts (render.md).
        block = re.search(
            r"export const TENANTS_HOST_IPS = \{(?P<body>.*?)\} as const;",
            ADDRESS_PLAN.read_text(encoding="utf-8"),
            re.S,
        )
        self.assertIsNotNone(block, "TENANTS_HOST_IPS is not in the address plan")
        if block is None:
            return
        plan = dict(re.findall(r"^\s*(\w+): '([\d.]+)',", block.group("body"), re.M))
        expected = sorted(address for name, address in plan.items() if name.startswith("app"))
        targets = VARS["edge_stack_entry_targets"]
        self.assertIsInstance(targets, dict)
        if not isinstance(targets, dict):
            return
        self.assertEqual(sorted(targets), ["appHostIps"])
        self.assertEqual(sorted(targets["appHostIps"]), expected)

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

    def test_the_program_names_its_interpreter_and_the_role_reads_it_in_place(self) -> None:
        self.assertFalse((ROLE / "files" / "branchleft_edge_entry.py").exists())
        src = text("edge_stack_entry_program_src").replace("{{ role_path }}", str(ROLE))
        self.assertEqual(Path(src).resolve(), PROGRAM.resolve())
        self.assertEqual(PROGRAM.read_text(encoding="utf-8").splitlines()[0], "#!/usr/bin/python3")


class TasksHaveTheRightShape(unittest.TestCase):
    def test_both_directories_are_root_owned_0755(self) -> None:
        for name, var in (
            ("descriptor", "edge_stack_entry_descriptor_dir"),
            ("routes", "edge_stack_entry_routes_dir"),
            ("media", "edge_stack_entry_media_dir"),
            ("folders", "edge_stack_entry_media_folders_dir"),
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
        self.assertEqual(arguments["src"], "{{ edge_stack_entry_program_src }}")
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

    def test_the_shards_file_is_root_owned_0644_copied_from_the_rendered_source(self) -> None:
        arguments = params(task_named("Install the media shards file the entry program reads"))
        self.assertEqual(arguments["src"], "{{ edge_stack_entry_shards_src }}")
        self.assertEqual(arguments["dest"], "{{ edge_stack_entry_shards_file }}")
        self.assertEqual(
            (arguments["owner"], arguments["group"], arguments["mode"]), ("root", "root", "0644")
        )

    def test_nothing_runs_a_program_or_a_shell(self) -> None:
        # The entry program is never started here. The two commands are a read of the running
        # Caddy container's id and the `caddy reload` that serves a changed media block. No shell.
        commands = {
            "Find the running Caddy container the media block is reloaded in",
            "Reload Caddy so the media site block is served",
        }
        for task in TASKS:
            with self.subTest(task=task.get("name")):
                shells = {"ansible.builtin.shell", "ansible.builtin.raw", "ansible.builtin.script"}
                self.assertFalse(set(task) & shells)
                if "ansible.builtin.command" in task:
                    self.assertIn(str(task.get("name")), commands)
        self.assertEqual(
            sorted(str(task.get("name")) for task in TASKS if "ansible.builtin.command" in task),
            sorted(commands),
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

    def test_the_targets_file_is_written_root_0644_after_the_directories_and_before_the_program(
        self,
    ) -> None:
        arguments = params(task_named("Install the targets file the entry program reads"))
        self.assertEqual(arguments["dest"], "{{ edge_stack_entry_targets_file }}")
        self.assertEqual(
            (arguments["owner"], arguments["group"], arguments["mode"]), ("root", "root", "0644")
        )
        self.assertIn("edge_stack_entry_targets", str(arguments["content"]))
        self.assertIn("to_nice_json", str(arguments["content"]))
        names = [str(task.get("name")) for task in TASKS]
        targets = names.index("Install the targets file the entry program reads")
        self.assertLess(names.index(DIRECTORY_TASKS["routes"]), targets)
        self.assertLess(targets, names.index("Install the entry program"))

    def test_the_media_site_block_is_root_0644_and_written_only_once_the_origin_is_set(
        self,
    ) -> None:
        task = task_named(
            "Write the media site block Caddy imports, once the owner has set the media origin"
        )
        arguments = params(task)
        self.assertEqual(
            arguments["dest"],
            "{{ edge_stack_entry_media_dir }}/{{ edge_stack_media_host }}.caddy",
        )
        self.assertEqual(
            (arguments["owner"], arguments["group"], arguments["mode"]), ("root", "root", "0644")
        )
        self.assertEqual(
            arguments["content"],
            "{{ edge_stack_media_host }} {\n\timport tenant_media\n}\n",
        )
        self.assertIn("edge_stack_entry_media_origin", str(task["when"]))
        self.assertNotIn("edge_stack_entry_media_origin", VARS, "the origin is the owner's value")

    def test_the_media_origin_is_a_bare_host_before_any_file_is_named_from_it(self) -> None:
        names = [str(task.get("name")) for task in TASKS]
        host = names.index("Name the media site from the owner's origin, as a bare host")
        refuse = names.index("Refuse a media origin that is not a bare hostname")
        write = names.index(
            "Write the media site block Caddy imports, once the owner has set the media origin"
        )
        self.assertLess(host, refuse)
        self.assertLess(refuse, write)
        strip = params(TASKS[host])["edge_stack_media_host"]
        self.assertIn("regex_replace('^https?://', '')", str(strip))
        self.assertIn("regex_replace('/+$', '')", str(strip))
        self.assertIn("is match(", str(params(TASKS[refuse])))

    def test_caddy_is_reloaded_when_the_media_block_changes_and_not_in_a_plan(self) -> None:
        write = task_named(
            "Write the media site block Caddy imports, once the owner has set the media origin"
        )
        self.assertEqual(write["register"], "edge_stack_media_block")
        lookup = task_named("Find the running Caddy container the media block is reloaded in")
        self.assertTrue(lookup["check_mode"] is False)
        self.assertIn("label=com.docker.compose.service=caddy", str(params(lookup)["argv"]))
        reload = task_named("Reload Caddy so the media site block is served")
        self.assertIn("edge_stack_media_block is changed", str(reload["when"]))
        self.assertIn("not ansible_check_mode", str(reload["when"]))
        raw_argv = params(reload)["argv"]
        if not isinstance(raw_argv, list):
            message = "the reload argv is not a list"
            raise TypeError(message)
        argv = [str(item) for item in raw_argv]
        at = argv.index("exec")
        self.assertEqual(argv[at + 2 : at + 4], ["caddy", "reload"])
        self.assertIn("edge_stack_caddy_container.stdout", argv[at + 1])
        self.assertIn("/etc/caddy/Caddyfile", argv)
        plan = task_named("Say that Caddy would be reloaded for the media block, in a plan")
        self.assertIn("ansible_check_mode", str(plan["when"]))
        self.assertIn("edge_stack_media_block is changed", str(plan["when"]))

    def test_a_failed_caddy_reload_is_retried_on_the_next_apply(self) -> None:
        # A changed block leaves a pending marker before the reload; the reload also runs while the
        # marker is there, and the marker is cleared only after the reload. So a reload that failed
        # is not skipped by the next apply, which finds the block unchanged.
        marker = "{{ edge_stack_stamp_dir }}/caddy-media-reload-pending"
        names = [str(task.get("name")) for task in TASKS]
        look = names.index("Look for a media reload left pending by an earlier run")
        self.assertEqual(params(TASKS[look])["path"], marker)
        self.assertEqual(TASKS[look]["register"], "edge_stack_media_reload_pending")
        self.assertIs(TASKS[look]["check_mode"], False)
        mark = names.index("Mark the media reload as pending until Caddy has reloaded")
        self.assertEqual(params(TASKS[mark])["path"], marker)
        self.assertEqual(params(TASKS[mark])["state"], "touch")
        self.assertIn("edge_stack_media_block is changed", str(TASKS[mark]["when"]))
        reload = names.index("Reload Caddy so the media site block is served")
        clear = names.index("Clear the pending media reload once Caddy has reloaded")
        self.assertEqual(params(TASKS[clear])["path"], marker)
        self.assertEqual(params(TASKS[clear])["state"], "absent")
        self.assertLess(look, reload)
        self.assertLess(mark, reload)
        self.assertLess(reload, clear)
        self.assertIn("edge_stack_media_reload_pending.stat.exists", str(TASKS[reload]["when"]))
        self.assertIn("edge_stack_media_block is changed", str(TASKS[reload]["when"]))

    def test_no_value_is_an_input(self) -> None:
        defaults = mapping(ROLE / "defaults" / "main.yml")
        self.assertEqual([name for name in defaults if name.startswith("edge_stack_entry_")], [])


if __name__ == "__main__":
    unittest.main()
