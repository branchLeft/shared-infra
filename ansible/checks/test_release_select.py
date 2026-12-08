"""Tests for the hosts a range of commits affects (release_select.py).

The classification is tested over hand-built graphs, without git. The fixture tests write a
small tree of playbooks and roles and read it with build_graph, so the edges the answer rests on
are the ones the scan reads. See release_select.md for the rules.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

import release_select as rs
import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
HOSTS = ("app1", "db1", "demo1")
TASK = "- name: t\n  ansible.builtin.debug:\n    msg: x\n"


def graph(**overrides: object) -> rs.RoleGraph:
    """Return a small graph: app1 runs shared and alpha; db1 runs beta; demo1 runs nothing."""
    base: dict[str, object] = {
        "hosts": frozenset(HOSTS),
        "units": frozenset({"ansible/roles/shared", "ansible/roles/alpha", "ansible/roles/beta"}),
        "host_of": {"ansible/playbooks/app1.yml": "app1", "ansible/playbooks/db1.yml": "db1"},
        "shared": frozenset({"ansible/playbooks/includes/refuse.yml"}),
        "runs_of": {
            "ansible/roles/shared": frozenset({"ansible/playbooks/app1.yml"}),
            "ansible/roles/alpha": frozenset({"ansible/playbooks/app1.yml"}),
            "ansible/roles/beta": frozenset({"ansible/playbooks/db1.yml"}),
        },
        "reads": {"mail/provision": frozenset({"ansible/roles/beta"})},
        "unsure": frozenset(),
    }
    base.update(overrides)
    return rs.RoleGraph(**base)  # type: ignore[arg-type]


class Classification(unittest.TestCase):
    def test_role_reaches_only_the_hosts_that_run_it(self) -> None:
        deciding = rs.decide(["ansible/roles/alpha/tasks/main.yml"], graph())
        self.assertEqual(deciding["app1"], ["ansible/roles/alpha/tasks/main.yml"])
        self.assertEqual(deciding["db1"], [])
        self.assertEqual(deciding["demo1"], [])

    def test_role_with_no_caller_affects_no_host(self) -> None:
        self.assertEqual(rs.hosts_for("ansible/roles/alpha/tasks/main.yml", graph()), {"app1"})
        orphan = graph(units=frozenset({"ansible/roles/orphan"}))
        self.assertEqual(rs.hosts_for("ansible/roles/orphan/tasks/main.yml", orphan), set())

    def test_unknown_role_affects_every_host(self) -> None:
        self.assertEqual(rs.hosts_for("ansible/roles/gone/tasks/main.yml", graph()), set(HOSTS))

    def test_shared_playbook_file_affects_every_host(self) -> None:
        path = "ansible/playbooks/includes/refuse.yml"
        self.assertEqual(rs.hosts_for(path, graph()), set(HOSTS))

    def test_a_role_called_from_a_shared_file_runs_on_every_host(self) -> None:
        shared_caller = graph(
            runs_of={"ansible/roles/beta": frozenset({"ansible/playbooks/includes/refuse.yml"})}
        )
        path = "ansible/roles/beta/tasks/main.yml"
        self.assertEqual(rs.hosts_for(path, shared_caller), set(HOSTS))

    def test_host_owned_files_affect_only_that_host(self) -> None:
        for path in (
            "ansible/playbooks/db1.yml",
            "ansible/playbooks/bootstrap/db1.yml",
            "ansible/owner_vars/db1.yml",
            "ansible/trust/db1.yml",
        ):
            self.assertEqual(rs.hosts_for(path, graph()), {"db1"}, path)

    def test_host_file_for_a_name_that_is_no_host_affects_every_host(self) -> None:
        self.assertEqual(rs.hosts_for("ansible/trust/ghost.yml", graph()), set(HOSTS))

    def test_shared_variables_and_other_ansible_paths_affect_every_host(self) -> None:
        for path in (
            "ansible/owner_vars/common.yml",
            "ansible/requirements.txt",
            "ansible/ansible.cfg",
            "ansible/patterns/fleet/tasks/main.yml",
            "ansible/inventories/production",
            "ansible/harness/run.py",
        ):
            self.assertEqual(rs.hosts_for(path, graph()), set(HOSTS), path)

    def test_paths_no_host_applies_affect_none(self) -> None:
        for path in (
            "docs/readme.txt",
            "ansible/README.md",
            "ansible/roles/alpha/README.md",
            "ansible/checks/check_pins.py",
            "ansible/tests/support/x.py",
            "ansible/roles/alpha/molecule/default/converge.yml",
            "ansible/roles/alpha/tests/test_x.py",
            ".github/workflows/ansible.yml",
        ):
            self.assertEqual(rs.hosts_for(path, graph()), set(), path)

    def test_outside_path_reaches_the_hosts_of_the_roles_that_read_it(self) -> None:
        self.assertEqual(rs.hosts_for("mail/provision/x.sh", graph()), {"db1"})
        self.assertEqual(rs.hosts_for("website/index.html", graph()), set())

    def test_unsure_hosts_are_affected_by_any_changed_path(self) -> None:
        unsure = graph(unsure=frozenset({"ansible/roles/beta"}))
        deciding = rs.decide(["website/index.html", "ansible/roles/alpha/x"], unsure)
        self.assertEqual(deciding["db1"], ["ansible/roles/alpha/x"])
        self.assertEqual(deciding["app1"], ["ansible/roles/alpha/x"])
        self.assertEqual(deciding["demo1"], [])
        everywhere = graph(unsure=frozenset({rs.UNSURE_ALL}))
        self.assertEqual(
            rs.decide(["ansible/roles/alpha/x"], everywhere)["demo1"], ["ansible/roles/alpha/x"]
        )

    def test_decide_keeps_the_order_of_the_paths(self) -> None:
        paths = ["ansible/roles/alpha/b", "ansible/roles/alpha/a", "ansible/roles/alpha/b"]
        self.assertEqual(
            rs.decide(paths, graph())["app1"], ["ansible/roles/alpha/b", "ansible/roles/alpha/a"]
        )

    def test_render_names_hosts_and_the_first_paths(self) -> None:
        rows = [
            rs.Row("app1", True, ("a", "b", "c", "d", "e")),
            rs.Row("db1", False, ()),
            rs.Row("demo1", True, (), note="no tag demo1/*"),
        ]
        self.assertEqual(
            rs.render(rows),
            "app1 affected a, b, c (+2 more)\ndb1 unaffected\ndemo1 affected no tag demo1/*",
        )


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def fixture(root: Path, includes: dict[str, list[str]]) -> None:
    """Write one playbook per host, each listing the roles given, and every role used."""
    roles = {name for names in includes.values() for name in names} | {"shared"}
    for name in sorted(roles):
        write(root / "ansible" / "roles" / name / "tasks" / "main.yml", TASK)
    for host, names in includes.items():
        listed = "".join(f"    - ../roles/{name}\n" for name in names) or "    []\n"
        write(
            root / "ansible" / "playbooks" / f"{host}.yml",
            "- name: play\n  hosts: all\n  roles:\n" + listed
            if names
            else "- name: play\n  hosts: all\n  roles: []\n",
        )


class Fixture(unittest.TestCase):
    """Three hosts, each including the shared role; the change is to that role."""

    def answer(self, includes: dict[str, list[str]], changed: str) -> dict[str, list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture(root, includes)
            return rs.decide([changed], rs.build_graph(root))

    def test_a_change_to_a_role_a_host_includes_affects_that_host(self) -> None:
        changed = "ansible/roles/shared/tasks/main.yml"
        for host in HOSTS:
            includes = {other: ["own_" + other] for other in HOSTS}
            includes[host] = [*includes[host], "shared"]
            deciding = self.answer(includes, changed)
            for other in HOSTS:
                affected = bool(deciding[other])
                self.assertEqual(
                    affected,
                    other == host,
                    f"host {other} affected={affected}, expected {other == host}: "
                    f"role shared is included by host {host}",
                )


TOOL = "ansible/tools/shared_tool.py"
REFERENCE = "    src: '{{ role_path }}/../../tools/shared_tool.py'\n"


class ToolClassification(unittest.TestCase):
    """The tools rule over hand-built graphs: which unit names a file, or the whole directory."""

    def test_a_file_named_by_one_unit_affects_only_that_units_hosts(self) -> None:
        named = graph(tool_refs={"ansible/roles/alpha": frozenset({"look_known_hosts"})})
        self.assertEqual(rs.hosts_for("ansible/tools/look_known_hosts", named), {"app1"})
        self.assertEqual(rs.hosts_for("ansible/tools/look_known_hosts_old", named), set())

    def test_a_directory_named_by_a_unit_covers_the_files_under_it(self) -> None:
        named = graph(tool_refs={"ansible/roles/alpha": frozenset({"look"})})
        self.assertEqual(rs.hosts_for("ansible/tools/look/facts.json", named), {"app1"})

    def test_a_file_nothing_names_affects_no_host(self) -> None:
        named = graph(tool_refs={"ansible/roles/alpha": frozenset({"look_known_hosts"})})
        self.assertEqual(rs.hosts_for("ansible/tools/other.py", named), set())

    def test_a_unit_naming_the_whole_directory_affects_every_file_for_its_hosts(self) -> None:
        whole = graph(tool_whole=frozenset({"ansible/roles/beta"}))
        self.assertEqual(rs.hosts_for("ansible/tools/other.py", whole), {"db1"})
        self.assertEqual(rs.hosts_for("ansible/tools/readme.txt", whole), {"db1"})


class ToolFixture(unittest.TestCase):
    """Three hosts, each with its own role; that role is the one that names the tools file."""

    def answer(self, bodies: dict[str, str]) -> dict[str, list[str]]:
        includes = {host: [f"user_{host}"] for host in HOSTS}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture(root, includes)
            for host, body in bodies.items():
                write(root / "ansible" / "roles" / f"user_{host}" / "tasks" / "main.yml", body)
            return rs.decide([TOOL], rs.build_graph(root))

    def test_a_tools_file_one_role_names_affects_only_that_roles_host(self) -> None:
        for host in HOSTS:
            deciding = self.answer({host: TASK + REFERENCE})
            for other in HOSTS:
                self.assertEqual(
                    bool(deciding[other]),
                    other == host,
                    f"host {other} affected={bool(deciding[other])}: "
                    f"{TOOL} is named by the role of host {host}",
                )

    def test_a_tools_file_no_applied_unit_names_affects_no_host(self) -> None:
        deciding = self.answer({host: TASK for host in HOSTS})
        for host in HOSTS:
            self.assertEqual(deciding[host], [], host)

    def test_an_unresolvable_variable_naming_the_directory_affects_that_roles_host(self) -> None:
        body = TASK + "    src: '{{ tools_root }}/shared_tool.py'\n"
        for host in HOSTS:
            deciding = self.answer({host: body})
            for other in HOSTS:
                self.assertEqual(bool(deciding[other]), other == host, f"{other} for {host}")

    def test_a_variable_defined_in_the_role_with_a_static_value_reaches_nothing(self) -> None:
        body = (
            TASK + "  vars:\n    tools_label: '/etc/ghost'\n" + "    src: '{{ tools_label }}/x'\n"
        )
        deciding = self.answer({"app1": body})
        for host in HOSTS:
            self.assertEqual(deciding[host], [], host)


class PlaybookRoles(unittest.TestCase):
    def test_every_playbook_role_resolves_to_a_directory(self) -> None:
        missing: list[str] = []
        for playbook in sorted((ROOT / "ansible" / "playbooks").glob("*.yml")):
            document = yaml.safe_load(playbook.read_text(encoding="utf-8")) or []
            for play in document:
                for entry in play.get("roles", []) or []:
                    name = entry if isinstance(entry, str) else entry.get("role", entry.get("name"))
                    self.assertIsInstance(name, str, playbook.name)
                    self.assertNotIn("{{", str(name), playbook.name)
                    target = ROOT / "ansible" / "playbooks"
                    resolved = Path(os.path.normpath(target / str(name)))
                    if not resolved.is_dir():
                        missing.append(f"{playbook.name}: {name}")
        self.assertEqual(missing, [])

    def test_every_host_playbook_is_in_the_graph_with_its_roles(self) -> None:
        graph = rs.build_graph(ROOT)
        self.assertEqual(
            graph.hosts,
            frozenset(p.stem for p in (ROOT / "ansible" / "playbooks").glob("*.yml")),
        )
        self.assertIn("demo1", graph.hosts)
        self.assertTrue(rs.hosts_running(graph, "ansible/roles/broker_deploy") == {"demo1"})


if __name__ == "__main__":
    unittest.main()
