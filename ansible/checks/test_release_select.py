"""Tests for the hosts a range of commits affects (release_select.py).

The classification is tested over hand-built graphs, without git. The fixture tests write a
small tree of playbooks and roles and read it with build_graph, so the edges the answer rests on
are the ones the scan reads. The tag and tree tests use throwaway git repositories. See
release_select.md for the rules.

Each way a host could be wrongly named unaffected is a Case: a tree, a changed path, and the one
host that must be affected. The sabotage tests break each mechanism and read the red.
"""

from __future__ import annotations

import contextlib
import functools
import io
import os
import re
import subprocess  # noqa: S404
import tempfile
import unittest
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from pathlib import Path
from unittest import mock

import ci_select
import release_select as rs
import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
HOSTS = ("app1", "db1", "demo1")
TASK = "- name: t\n  ansible.builtin.debug:\n    msg: x\n"
R = "ansible/roles/"
NEVER = re.compile(r"(?!x)x")


@functools.cache
def real_graph() -> rs.RoleGraph:
    """Return the graph of this repository, read once for every test that needs it."""
    return rs.build_graph(ROOT)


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

    def test_unsure_hosts_are_affected_by_a_path_no_host_is_known_to_reach(self) -> None:
        orphan = graph(
            units=frozenset({"ansible/roles/orphan", "ansible/roles/beta"}),
            unsure=frozenset({"ansible/roles/beta"}),
            reads={"hetzner/zz": frozenset({"ansible/roles/orphan"})},
        )
        for path in (
            "ansible/roles/orphan/tasks/main.yml",
            "ansible/tools/nobody_names_this.py",
            "hetzner/zz/unit.service",
        ):
            self.assertEqual(rs.hosts_for(path, orphan), set(), path)
            self.assertEqual(rs.decide([path], orphan)["db1"], [path], path)
            self.assertEqual(rs.decide([path], orphan)["app1"], [], path)

    def test_unsure_hosts_are_not_affected_by_paths_no_host_applies(self) -> None:
        unsure = graph(unsure=frozenset({"ansible/roles/beta"}))
        for path in (
            "ansible/roles/orphan/README.md",
            "ansible/roles/alpha/molecule/default/converge.yml",
            "ansible/roles/alpha/tests/test_x.py",
            "ansible/checks/check_pins.py",
            ".github/workflows/ansible.yml",
            "website/index.html",
        ):
            self.assertEqual(rs.decide([path], unsure)["db1"], [], path)

    def test_a_unit_reading_the_whole_repository_is_reached_by_any_outside_path(self) -> None:
        whole = graph(reads={rs.WHOLE_REPOSITORY: frozenset({"ansible/roles/beta"})})
        self.assertEqual(rs.hosts_for("website/index.html", whole), {"db1"})
        self.assertEqual(rs.decide(["website/index.html"], whole)["db1"], ["website/index.html"])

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


@dataclass(frozen=True)
class Case:
    """A tree in which a changed path must name ``host``, and name no other host.

    ``uses`` are roles added to the host's playbook; ``files`` are written after the base tree, so
    they may replace any file in it. ``mechanism`` says why the host must be named.
    """

    mechanism: str
    host: str
    files: dict[str, str]
    changed: str
    uses: tuple[str, ...] = ()
    others_named: frozenset[str] = field(default_factory=frozenset)


def build_case(root: Path, case: Case) -> None:
    includes = {host: [f"own_{host}"] for host in HOSTS}
    includes[case.host] = [*includes[case.host], *case.uses]
    fixture(root, includes)
    for relative, text in case.files.items():
        write(root / relative, text)


def case_problems(cases: list[Case]) -> list[str]:
    """Return one line for each host a case names wrongly: unnamed that must be, or named."""
    found: list[str] = []
    for case in cases:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_case(root, case)
            deciding = rs.decide([case.changed], rs.build_graph(root))
        for host in HOSTS:
            named = bool(deciding[host])
            expected = host == case.host or host in case.others_named
            if named != expected:
                what = "unaffected, expected affected" if expected else "affected, expected not"
                found.append(f"host {host} {what}: {case.mechanism} (changed {case.changed})")
    return found


CHAINED = "chosen_role: '{{ other_role }}'\nother_role: default_role\n"
IMPORT_TASKS = "- ansible.builtin.import_tasks: ../../lender/tasks/shared.yml\n"
HETZNER_DEFAULT = "unit_src: '{{ role_path }}/../../../hetzner/zzdir/x.service'\n"
TEMPLATED_CLIMB = "page: '{{ role_path }}/../../../{{ site_dir }}/page.txt'\n"
DISPATCH = (
    "- name: run the chosen role\n  ansible.builtin.include_role:\n    name: '{{ chosen_role }}'\n"
)
TARGET = R + "target/tasks/main.yml"
UNRESOLVED = [
    Case(
        "an include_role whose name no file defines, reaching a role no playbook names",
        "app1",
        {R + "dispatch/tasks/main.yml": DISPATCH, TARGET: TASK + "# edit\n"},
        TARGET,
        uses=("dispatch",),
    ),
    Case(
        "an import_role whose name no file defines",
        "db1",
        {
            R + "dispatch/tasks/main.yml": DISPATCH.replace("include_role", "import_role"),
            TARGET: TASK,
        },
        TARGET,
        uses=("dispatch",),
    ),
    Case(
        "an include_role with its name as a key=value argument",
        "demo1",
        {
            R
            + "dispatch/tasks/main.yml": "- ansible.builtin.include_role: name={{ chosen_role }}\n",
            TARGET: TASK,
        },
        TARGET,
        uses=("dispatch",),
    ),
    Case(
        "a role name set in role defaults and overridden by owner_vars",
        "app1",
        {
            R + "dispatch/tasks/main.yml": DISPATCH,
            R + "dispatch/defaults/main.yml": "chosen_role: default_role\n",
            R + "default_role/tasks/main.yml": TASK,
            R + "override_role/tasks/main.yml": TASK + "# edit\n",
            "ansible/owner_vars/app1.yml": "chosen_role: override_role\n",
        },
        R + "override_role/tasks/main.yml",
        uses=("dispatch",),
    ),
    Case(
        "a role name set in role vars and overridden by the play",
        "db1",
        {
            R + "dispatch/tasks/main.yml": DISPATCH,
            R + "dispatch/vars/main.yml": "chosen_role: default_role\n",
            R + "default_role/tasks/main.yml": TASK,
            R + "override_role/tasks/main.yml": TASK + "# edit\n",
        },
        R + "override_role/tasks/main.yml",
        uses=("dispatch",),
    ),
    Case(
        "a role name set through a second variable",
        "demo1",
        {
            R + "dispatch/tasks/main.yml": DISPATCH,
            R + "dispatch/defaults/main.yml": CHAINED,
            R + "default_role/tasks/main.yml": TASK,
            TARGET: TASK,
        },
        TARGET,
        uses=("dispatch",),
    ),
    Case(
        "a roles entry of the host's own playbook with a variable name",
        "db1",
        {
            "ansible/playbooks/db1.yml": (
                "- name: play\n  hosts: all\n  roles:\n    - ../roles/own_db1\n"
                "    - role: '{{ chosen_role }}'\n"
            ),
            TARGET: TASK,
        },
        TARGET,
    ),
    Case(
        "an include_tasks reaching a role whose name is a variable under roles/",
        "app1",
        {
            R + "dispatch/tasks/main.yml": (
                "- ansible.builtin.include_tasks: '{{ playbook_dir }}/../roles/{{ other }}/x.yml'\n"
            ),
            TARGET: TASK,
        },
        TARGET,
        uses=("dispatch",),
    ),
    Case(
        "an include_tasks reaching a role whose name is a variable after a climb",
        "db1",
        {
            R + "dispatch/tasks/main.yml": (
                "- ansible.builtin.include_tasks: '{{ role_path }}/../{{ other }}/tasks/main.yml'\n"
            ),
            TARGET: TASK,
        },
        TARGET,
        uses=("dispatch",),
    ),
]
LENDER = R + "lender/tasks/shared.yml"
BORROWING = [
    Case(
        "an import_tasks of another role's file by a relative path",
        "app1",
        {
            R + "borrower/tasks/main.yml": IMPORT_TASKS,
            LENDER: TASK,
        },
        LENDER,
        uses=("borrower",),
    ),
    Case(
        "an include_tasks of another role's file through role_path",
        "db1",
        {
            R + "borrower/tasks/main.yml": (
                "- ansible.builtin.include_tasks: '{{ role_path }}/../lender/tasks/shared.yml'\n"
            ),
            LENDER: TASK,
        },
        LENDER,
        uses=("borrower",),
    ),
    Case(
        "a template source in another role's templates directory",
        "demo1",
        {
            R + "borrower/tasks/main.yml": (
                "- ansible.builtin.template:\n"
                "    src: '{{ role_path }}/../lender/templates/x.j2'\n    dest: /tmp/x\n"
            ),
            R + "lender/templates/x.j2": "one\n",
        },
        R + "lender/templates/x.j2",
        uses=("borrower",),
    ),
    Case(
        "a script a role ships that runs another role's file by roles/ path",
        "app1",
        {
            R + "borrower/files/run.sh": "#!/bin/sh\nexec sh roles/lender/files/helper.sh\n",
            R + "lender/files/helper.sh": "echo 1\n",
        },
        R + "lender/files/helper.sh",
        uses=("borrower",),
    ),
    Case(
        "a task in the host's own playbook that copies a role's file by a roles/ path",
        "db1",
        {
            "ansible/playbooks/db1.yml": (
                "- name: play\n  hosts: all\n  roles:\n    - ../roles/own_db1\n"
                "  tasks:\n    - ansible.builtin.copy:\n"
                "        src: ../roles/lender/files/helper.sh\n        dest: /tmp/x\n"
            ),
            R + "lender/files/helper.sh": "echo 1\n",
        },
        R + "lender/files/helper.sh",
    ),
]
PROGRAM = "ansible/tools/zz_prog.py"
COPY_PROGRAM = (
    "- ansible.builtin.copy:\n    src: '{{ role_path }}/../../tools/zz_prog.py'\n    dest: /opt/p\n"
)


def tools_case(mechanism: str, host: str, body: str, **files: str) -> Case:
    return Case(
        mechanism,
        host,
        {R + "user/tasks/main.yml": body, PROGRAM: "print(1)\n", **files},
        PROGRAM,
        uses=("user",),
    )


TOOLS = [
    tools_case(
        "a copy of tools/{{ item }} in a loop",
        "app1",
        "- ansible.builtin.copy:\n    src: '{{ role_path }}/../../tools/{{ item }}'\n"
        "    dest: /usr/local/bin/{{ item }}\n  loop:\n    - zz_prog.py\n",
    ),
    tools_case(
        "a copy of tools/zz_{{ name }}.py with a partial name",
        "db1",
        "- ansible.builtin.copy:\n    src: '{{ role_path }}/../../tools/zz_{{ name }}.py'\n"
        "    dest: /usr/local/bin/x\n",
    ),
    tools_case(
        "a shell line that changes into the tools directory with &&",
        "demo1",
        "- ansible.builtin.shell: cd {{ role_path }}/../../tools && python3 zz_prog.py\n",
    ),
    tools_case(
        "a shell line that changes into the quoted tools directory with ;",
        "app1",
        "- ansible.builtin.shell: cd '{{ role_path }}/../../tools'; python3 zz_prog.py\n",
    ),
    tools_case(
        "a copy of a glob in the tools directory",
        "db1",
        "- ansible.builtin.copy:\n    src: '{{ role_path }}/../../tools/*.py'\n    dest: /opt/x\n",
    ),
    tools_case(
        "a script a role ships that changes into a checkout's tools directory",
        "demo1",
        "- ansible.builtin.copy:\n    src: run.sh\n    dest: /opt/run.sh\n",
        **{R + "user/files/run.sh": "#!/bin/sh\ncd /srv/ansible/tools\nexec python3 zz_prog.py\n"},
    ),
    tools_case(
        "a program run from tools/$NAME in a shipped script",
        "app1",
        "- ansible.builtin.copy:\n    src: run.sh\n    dest: /opt/run.sh\n",
        **{R + "user/files/run.sh": "#!/bin/sh\nexec python3 /srv/ansible/tools/$NAME\n"},
    ),
    tools_case(
        "a program run from tools/zz_$NAME.py with a partial name in a shipped script",
        "db1",
        "- ansible.builtin.copy:\n    src: run.sh\n    dest: /opt/run.sh\n",
        **{R + "user/files/run.sh": "#!/bin/sh\nexec python3 /srv/ansible/tools/zz_$NAME.py\n"},
    ),
    Case(
        "a tools file a tools program the role copies imports",
        "demo1",
        {
            R + "user/tasks/main.yml": COPY_PROGRAM,
            PROGRAM: "import zz_lib\n",
            "ansible/tools/zz_lib.py": "VALUE = 1\n",
        },
        "ansible/tools/zz_lib.py",
        uses=("user",),
    ),
    Case(
        "a tools file a tools program the role copies runs by its tools path, two steps down",
        "app1",
        {
            R + "user/tasks/main.yml": COPY_PROGRAM,
            PROGRAM: "from zz_mid import run\n",
            "ansible/tools/zz_mid.py": "import subprocess\nrun = ['ansible/tools/zz_deep.sh']\n",
            "ansible/tools/zz_deep.sh": "echo 1\n",
        },
        "ansible/tools/zz_deep.sh",
        uses=("user",),
    ),
]
OUTSIDE = [
    Case(
        "a role default that builds a hetzner path from role_path, named by no test",
        "app1",
        {
            R + "reader/defaults/main.yml": HETZNER_DEFAULT,
            "hetzner/zzdir/x.service": "[Unit]\n",
        },
        "hetzner/zzdir/x.service",
        uses=("reader",),
    ),
    Case(
        "a role var that climbs from role_path to a directory the literal list does not know",
        "db1",
        {
            R + "reader/vars/main.yml": "page: '{{ role_path }}/../../../website/page.txt'\n",
            "website/page.txt": "one\n",
        },
        "website/page.txt",
        uses=("reader",),
    ),
    Case(
        "a task that climbs from playbook_dir to a directory the literal list does not know",
        "demo1",
        {
            R + "reader/tasks/main.yml": (
                "- ansible.builtin.copy:\n    src: '{{ playbook_dir }}/../../website/page.txt'\n"
                "    dest: /tmp/page\n"
            ),
            "website/page.txt": "one\n",
        },
        "website/page.txt",
        uses=("reader",),
    ),
    Case(
        "a path climbed out of the role to a directory built from a variable",
        "app1",
        {
            R + "reader/defaults/main.yml": TEMPLATED_CLIMB,
            "website/page.txt": "one\n",
        },
        "website/page.txt",
        uses=("reader",),
    ),
]
# The mechanisms the cases above lean on: each name is a module attribute to break, and the
# kind of case that must go red when it is broken.
MECHANISMS: dict[str, tuple[list[Case], Callable[[], AbstractContextManager[object]]]] = {
    "unsure hosts apply to a path no host is known to reach": (
        [*UNRESOLVED[:3], UNRESOLVED[6]],
        lambda: mock.patch.object(
            rs, "applies", side_effect=lambda path, g: bool(rs.hosts_for(path, g))
        ),
    ),
    "a variable role name is unresolved whatever the unit defines": (
        UNRESOLVED[3:6],
        lambda: mock.patch.object(rs, "ReleaseScan", ci_select.RoleScan),
    ),
    "a templated unit name under roles/": (
        UNRESOLVED[7:8],
        lambda: mock.patch.object(rs, "TEMPLATED_UNIT", NEVER),
    ),
    "a templated unit name after a climb out of the role": (
        UNRESOLVED[8:],
        lambda: mock.patch.multiple(rs, TEMPLATED_UNIT=NEVER, CLIMB_TEMPLATED=NEVER),
    ),
    "the text edges of ci_select.references": (
        BORROWING[:4],
        lambda: mock.patch.object(rs, "text_edges", return_value={}),
    ),
    "the text edges read in the playbooks": (
        BORROWING[4:],
        lambda: mock.patch.object(rs, "named_in_text", return_value=False),
    ),
    "a tools name that is partial, with a variable after a prefix": (
        [TOOLS[1], TOOLS[7]],
        lambda: mock.patch.object(rs, "TOOL_PARTIAL", NEVER),
    ),
    "the tools directory named as a whole in a shell line": (
        [TOOLS[2], TOOLS[3], TOOLS[5]],
        lambda: mock.patch.object(rs, "TOOL_WHOLE", NEVER),
    ),
    "a tools name that is templated, globbed or a shell variable": (
        [TOOLS[0], TOOLS[4], TOOLS[6]],
        lambda: mock.patch.multiple(rs, TOOL_PARTIAL=NEVER, TOOL_WHOLE=NEVER),
    ),
    "a tools file another tools file imports or names by its path": (
        TOOLS[8:],
        lambda: mock.patch.object(rs, "tool_uses", return_value={}),
    ),
    "paths a role reads outside ansible/ from its runtime files": (
        OUTSIDE,
        lambda: mock.patch.object(rs, "runtime_reads", return_value=({}, set())),
    ),
}


class Regressions(unittest.TestCase):
    """Each case was a host wrongly named unaffected; the program must name it now."""

    def test_unresolved_references_name_the_hosts_that_hold_them(self) -> None:
        self.assertEqual(case_problems(UNRESOLVED), [])

    def test_a_role_that_borrows_another_roles_file_is_named(self) -> None:
        self.assertEqual(case_problems(BORROWING), [])

    def test_a_templated_partial_or_shell_embedded_tools_reference_names_every_tools_file(
        self,
    ) -> None:
        self.assertEqual(case_problems(TOOLS), [])

    def test_a_runtime_read_outside_ansible_is_attributed_without_a_test(self) -> None:
        self.assertEqual(case_problems(OUTSIDE), [])

    def test_the_cases_name_only_the_host_that_holds_the_reference(self) -> None:
        for cases in (UNRESOLVED, BORROWING, TOOLS, OUTSIDE):
            hosts = {case.host for case in cases}
            self.assertGreater(len(hosts), 1, "vary the host: one case per host at least")

    def test_each_sabotaged_mechanism_turns_its_cases_red_naming_host_and_mechanism(self) -> None:
        for mechanism, (cases, sabotage) in MECHANISMS.items():
            with sabotage():
                found = case_problems(cases)
            self.assertTrue(found, f"breaking '{mechanism}' left every case green")
            for case in cases:
                expected = f"host {case.host} unaffected, expected affected: {case.mechanism}"
                self.assertTrue(
                    any(line.startswith(expected) for line in found),
                    f"breaking '{mechanism}' did not turn red: {expected}\n" + "\n".join(found),
                )

    def test_every_case_is_covered_by_a_sabotage(self) -> None:
        covered = {case.mechanism for cases, _ in MECHANISMS.values() for case in cases}
        every = {
            case.mechanism for group in (UNRESOLVED, BORROWING, TOOLS, OUTSIDE) for case in group
        }
        self.assertEqual(every - covered, set())


class SelectionAgrees(unittest.TestCase):
    """The delivery selector names every host whose unit the shard picker would also test."""

    def agree(self, root: Path, changed: str, graph: rs.RoleGraph) -> list[str]:
        wanted = ci_select.needed_units([changed], root)
        found: list[str] = []
        if wanted is None:
            return [f"ci_select cannot select for {changed}"]
        hosts = rs.hosts_for(changed, graph) | rs.unsure_hosts(graph)
        for unit in sorted(wanted):
            if unit not in graph.units:
                continue
            missing = rs.hosts_running(graph, unit) - hosts
            if missing:
                found.append(
                    f"{changed}: ci_select tests {unit}, but hosts {sorted(missing)} run it "
                    "and are not named"
                )
        return found

    def test_borrowing_cases_select_the_same_units_ci_select_does(self) -> None:
        for case in BORROWING:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                build_case(root, case)
                self.assertEqual(
                    self.agree(root, case.changed, rs.build_graph(root)), [], case.mechanism
                )

    def test_a_sample_of_the_real_trees_role_files_selects_the_same_units(self) -> None:
        graph = real_graph()
        paths = [
            f"{unit}/tasks/main.yml"
            for unit in sorted(graph.units)
            if (ROOT / unit / "tasks" / "main.yml").is_file()
        ]
        self.assertGreater(len(paths), 20)
        problems: list[str] = []
        for path in paths:
            problems += self.agree(ROOT, path, graph)
        self.assertEqual(problems, [])

    def test_the_playbook_form_of_a_text_edge_is_ci_selects(self) -> None:
        samples = (
            "../lender/x",
            "roles/lender",
            "branchleft.lender",
            "patterns/lender/y",
            "../lenderx",
            "../lender_two",
            "roles/lender-two",
            "lender",
            "xroles/lender",
        )
        for sample in samples:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                write(root / R / "lender" / "tasks" / "main.yml", TASK)
                # A quoted value: a comment names nothing, so it cannot hold the form under test.
                write(root / R / "borrower" / "tasks" / "main.yml", TASK + f'note: "{sample}"\n')
                in_ci = (
                    "ansible/roles/borrower"
                    in ci_select.text_references(root)["ansible/roles/lender"]
                )
            self.assertEqual(rs.named_in_text("lender", sample), in_ci, sample)


class ToolReferences(unittest.TestCase):
    """The tools rule over single files: which forms name the directory, which only a file."""

    def refs(self, text: str, inner: str = "tasks/main.yml") -> tuple[frozenset[str], bool]:
        return rs.unit_tool_refs([(inner, text)])

    def test_a_named_file_is_a_name_and_not_the_whole_directory(self) -> None:
        for text in (
            "src: '{{ role_path }}/../../tools/host_look.py'",
            "src: ansible/tools/host_look.py",
            "exec /srv/ansible/tools/host_look.py --flag",
            "src: '{{ playbook_dir }}/../../tools/look/facts.json'",
        ):
            names, whole = self.refs(text)
            self.assertTrue(names, text)
            self.assertFalse(whole, text)

    def test_a_templated_partial_or_shell_embedded_directory_is_the_whole_directory(self) -> None:
        for text in (
            "src: '{{ role_path }}/../../tools/{{ item }}'",
            "src: '{{ role_path }}/../../tools/prog_{{ name }}.py'",
            "src: '{{ role_path }}/../../tools/look/{{ item }}.json'",
            "shell: cd {{ role_path }}/../../tools && python3 prog.py",
            "shell: cd '{{ role_path }}/../../tools'; python3 prog.py",
            "shell: ls {{ role_path }}/../../tools | sort",
            "shell: cd tools && make",
            "src: '{{ role_path }}/../../tools/*.py'",
            "exec python3 /srv/ansible/tools/$PROGRAM",
            'path = f"ansible/tools/{name}"',
            "tools_dir: '{{ role_path }}/../../tools'",
            "dir: '{{ role_path }}/../../tools/'",
            "dir: ansible/tools/",
            "PATH=$PATH:/srv/ansible/tools:/usr/bin",
            "src: '{{ my_tools_dir }}/x.py'",
        ):
            names, whole = self.refs(text)
            self.assertTrue(whole, f"{text!r} did not name the whole directory (names {names})")

    def test_a_word_that_only_contains_tools_names_nothing(self) -> None:
        for text in (
            "dest: /opt/tools.d/x",
            "name: Install the tools",
            "dest: /usr/share/mytools/x",
            "# cd tools && make",
            "    # src: '{{ role_path }}/../../tools/{{ item }}'",
        ):
            self.assertEqual(self.refs(text), (frozenset(), False), text)

    def test_a_shebang_is_code_and_other_full_line_comments_are_not(self) -> None:
        self.assertEqual(self.refs("#!/srv/ansible/tools/runner\n")[0], {"runner"})
        self.assertEqual(self.refs("# ansible/tools/runner\n")[0], frozenset())

    def test_a_tools_variable_defined_in_vars_with_a_static_value_names_nothing(self) -> None:
        use = ("tasks/main.yml", "loop: '{{ firewall_tools }}'\n")
        fixed = ("vars/main.yml", "firewall_tools:\n  - nft\n  - iptables\n")
        self.assertEqual(rs.unit_tool_refs([use, fixed]), (frozenset(), False))

    def test_a_tools_variable_a_default_or_nothing_defines_is_the_whole_directory(self) -> None:
        use = ("tasks/main.yml", "loop: '{{ firewall_tools }}'\n")
        for where in ("defaults/main.yml", "tasks/set.yml"):
            value = (where, "firewall_tools:\n  - nft\n")
            self.assertTrue(rs.unit_tool_refs([use, value])[1], where)
        self.assertTrue(rs.unit_tool_refs([use])[1])
        pointing = ("vars/main.yml", "firewall_tools: '{{ role_path }}/../../tools'\n")
        self.assertTrue(rs.unit_tool_refs([use, pointing])[1])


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

    def answer(
        self, bodies: dict[str, str], extra: dict[str, str] | None = None
    ) -> dict[str, list[str]]:
        includes = {host: [f"user_{host}"] for host in HOSTS}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture(root, includes)
            for host, body in bodies.items():
                write(root / "ansible" / "roles" / f"user_{host}" / "tasks" / "main.yml", body)
            for relative, text in (extra or {}).items():
                write(root / relative, text)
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

    def test_a_variable_defined_in_the_roles_vars_with_a_static_value_reaches_nothing(self) -> None:
        body = TASK + "    src: '{{ tools_label }}/x'\n"
        extra = {"ansible/roles/user_app1/vars/main.yml": "tools_label: '/etc/ghost'\n"}
        deciding = self.answer({"app1": body}, extra)
        for host in HOSTS:
            self.assertEqual(deciding[host], [], host)

    def test_the_same_variable_in_the_roles_defaults_can_be_overridden_so_it_counts(self) -> None:
        body = TASK + "    src: '{{ tools_label }}/x'\n"
        extra = {"ansible/roles/user_app1/defaults/main.yml": "tools_label: '/etc/ghost'\n"}
        self.assertTrue(self.answer({"app1": body}, extra)["app1"])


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
        graph = real_graph()
        self.assertEqual(
            graph.hosts,
            frozenset(p.stem for p in (ROOT / "ansible" / "playbooks").glob("*.yml")),
        )
        self.assertIn("demo1", graph.hosts)
        self.assertIn("demo1", rs.hosts_running(graph, "ansible/roles/broker_deploy"))

    def test_a_playbook_loads_only_its_own_hosts_owner_and_trust_files(self) -> None:
        pattern = re.compile(r"\b(?:owner_vars|trust)/([\w-]+)\.yml")
        loaded: list[str] = []
        for playbook in sorted((ROOT / "ansible" / "playbooks").glob("*.yml")):
            text = ci_select.without_comments(playbook.read_text(encoding="utf-8"))
            for name in pattern.findall(text):
                if name != playbook.stem:
                    loaded.append(f"{playbook.name} loads the file of {name}")
        self.assertEqual(loaded, [])

    def test_every_outside_path_a_runtime_file_names_is_read_by_its_unit(self) -> None:
        graph = real_graph()
        missing: list[str] = []
        for unit in sorted(graph.units):
            for inner, text in rs.unit_texts(ROOT, unit):
                for token in ci_select.outside_reads(text):
                    readers = rs.readers_of(token, graph)
                    if unit not in readers:
                        missing.append(f"{unit}/{inner} reads {token}")
        self.assertEqual(missing, [])


class Repository:
    """A throwaway git repository, committed to without signing."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.git("init", "-q", "-b", "main")

    def git(
        self, *args: str, when: str = "2026-12-01T10:00:00+00:00", stdin: bytes | None = None
    ) -> str:
        env = {
            **os.environ,
            "GIT_COMMITTER_DATE": when,
            "GIT_AUTHOR_DATE": when,
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
        }
        done = subprocess.run(  # noqa: S603
            [
                "/usr/bin/env",
                "git",
                "-C",
                str(self.root),
                "-c",
                "user.name=probe",
                "-c",
                "user.email=probe@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "tag.gpgsign=false",
                *args,
            ],
            capture_output=True,
            check=True,
            env=env,
            input=stdin,
        )
        return done.stdout.decode("utf-8").strip()

    def commit(self, files: dict[str, str], when: str) -> str:
        for relative, text in files.items():
            write(self.root / relative, text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "c", when=when)
        return self.git("rev-parse", "HEAD")

    def tag(self, name: str, commit: str, *, annotated: bool = False, when: str = "") -> None:
        args = ["tag", "-a", "-m", "t", name, commit] if annotated else ["tag", name, commit]
        self.git(*args, when=when or "2026-12-01T10:00:00+00:00")


def run_main(root: Path, *args: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = rs.main(["--root", str(root), *args])
    return code, out.getvalue(), err.getvalue()


def host_tree(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Return the files of a three-host tree, each host running its own role."""
    files: dict[str, str] = {}
    for host in HOSTS:
        files[f"ansible/roles/own_{host}/tasks/main.yml"] = TASK
        files[f"ansible/playbooks/{host}.yml"] = (
            f"- name: play\n  hosts: all\n  roles:\n    - ../roles/own_{host}\n"
        )
    return {**files, **(extra or {})}


class Tags(unittest.TestCase):
    """The newest tag of a host is read by ancestry, and doubt about it names the host."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.repo = Repository(Path(self._tmp.name))
        self.stderr = io.StringIO()

    def newest(self, host: str, tip: str) -> tuple[str | None, str]:
        history = rs.history_of(self.repo.root, tip)
        with contextlib.redirect_stderr(self.stderr):
            return rs.newest_tag(self.repo.root, host, history)

    def two_commits(self, older_when: str, newer_when: str) -> tuple[str, str]:
        first = self.repo.commit({"f.txt": "1\n"}, older_when)
        second = self.repo.commit({"f.txt": "2\n"}, newer_when)
        return first, second

    def test_no_tag_is_a_host_with_no_tag(self) -> None:
        _, second = self.two_commits("2026-12-01T10:00:00+00:00", "2026-12-02T10:00:00+00:00")
        self.assertEqual(self.newest("app1", second), (None, "no tag app1/*"))

    def test_the_newest_tag_is_the_one_whose_commit_contains_the_others(self) -> None:
        first, second = self.two_commits("2026-12-01T10:00:00+00:00", "2026-12-02T10:00:00+00:00")
        self.repo.tag("app1/2026.12.01.1", first)
        self.repo.tag("app1/2026.12.02.1", second)
        self.assertEqual(self.newest("app1", second), (second, ""))
        self.assertEqual(self.newest("app1", first), (first, ""))

    def test_the_order_is_ancestry_not_the_commit_date_or_the_tag_date(self) -> None:
        # The newer commit carries the older date, and the older tag is cut last.
        first, second = self.two_commits("2026-12-05T10:00:00+00:00", "2026-12-01T10:00:00+00:00")
        self.repo.tag("app1/2026.12.01.1", first, annotated=True, when="2026-12-09T10:00:00+00:00")
        self.repo.tag("app1/2026.12.02.1", second, annotated=True, when="2026-12-03T10:00:00+00:00")
        self.assertEqual(self.newest("app1", second), (second, ""))

    def test_nine_and_ten_on_one_second_follow_the_history(self) -> None:
        same = "2026-12-08T10:00:00+00:00"
        first, second = self.two_commits(same, same)
        self.repo.tag("app1/2026.12.08.9", first)
        self.repo.tag("app1/2026.12.08.10", second)
        self.assertEqual(self.newest("app1", second), (second, ""))

    def test_a_tag_on_a_commit_the_newer_does_not_contain_is_ignored_with_a_warning(self) -> None:
        base = self.repo.commit({"f.txt": "1\n"}, "2026-12-01T10:00:00+00:00")
        self.repo.git("checkout", "-q", "-b", "side")
        side = self.repo.commit({"g.txt": "side\n"}, "2026-12-05T10:00:00+00:00")
        self.repo.git("checkout", "-q", "main")
        tip = self.repo.commit({"f.txt": "2\n"}, "2026-12-02T10:00:00+00:00")
        self.repo.tag("app1/2026.12.01.1", base)
        self.repo.tag("app1/2026.12.05.1", side)
        self.assertEqual(self.newest("app1", tip), (base, ""))
        self.assertIn("app1/2026.12.05.1", self.stderr.getvalue())
        self.assertIn("not an ancestor", self.stderr.getvalue())

    def test_a_host_whose_only_tag_is_off_the_history_has_no_usable_tag(self) -> None:
        self.repo.commit({"f.txt": "1\n"}, "2026-12-01T10:00:00+00:00")
        self.repo.git("checkout", "-q", "-b", "side")
        side = self.repo.commit({"g.txt": "side\n"}, "2026-12-05T10:00:00+00:00")
        self.repo.git("checkout", "-q", "main")
        tip = self.repo.commit({"f.txt": "2\n"}, "2026-12-02T10:00:00+00:00")
        self.repo.tag("app1/2026.12.05.1", side)
        self.assertEqual(self.newest("app1", tip), (None, "no usable tag app1/*"))
        self.assertIn("warning", self.stderr.getvalue())

    def test_a_rollback_tag_cut_later_on_an_older_commit_names_the_host(self) -> None:
        for annotated in (False, True):
            with self.subTest(annotated=annotated):
                self.setUp()
                first, second = self.two_commits(
                    "2026-12-01T10:00:00+00:00", "2026-12-02T10:00:00+00:00"
                )
                self.repo.tag("app1/2026.12.02.1", second, annotated=annotated)
                self.repo.tag("app1/2026.12.03.1", first, annotated=annotated)
                commit, reason = self.newest("app1", second)
                self.assertIsNone(commit)
                self.assertIn("rollback", reason)

    def test_tags_on_two_branches_neither_containing_the_other_name_the_host(self) -> None:
        base = self.repo.commit({"f.txt": "1\n"}, "2026-12-01T10:00:00+00:00")
        self.repo.git("checkout", "-q", "-b", "side")
        side = self.repo.commit({"g.txt": "side\n"}, "2026-12-02T10:00:00+00:00")
        self.repo.git("checkout", "-q", "main")
        main = self.repo.commit({"f.txt": "2\n"}, "2026-12-03T10:00:00+00:00")
        self.repo.git("merge", "-q", "--no-ff", "-m", "m", "side", when="2026-12-04T10:00:00+00:00")
        tip = self.repo.git("rev-parse", "HEAD")
        self.repo.tag("app1/2026.12.02.1", side)
        self.repo.tag("app1/2026.12.03.1", main)
        self.assertNotEqual(base, tip)
        commit, reason = self.newest("app1", tip)
        self.assertIsNone(commit)
        self.assertIn("do not follow one another", reason)

    def test_another_hosts_tags_and_a_shared_prefix_are_not_this_hosts(self) -> None:
        first, second = self.two_commits("2026-12-01T10:00:00+00:00", "2026-12-02T10:00:00+00:00")
        self.repo.tag("app1x/2026.12.02.1", second)
        self.repo.tag("app/2026.12.02.1", second)
        self.repo.tag("app1/2026.12.01.1", first)
        self.assertEqual(self.newest("app1", second), (first, ""))

    def test_a_name_that_is_not_the_whole_form_is_never_read_as_a_tag(self) -> None:
        first, second = self.two_commits("2026-12-01T10:00:00+00:00", "2026-12-02T10:00:00+00:00")
        self.repo.tag("app1/2026.12.01.1", first)
        forged = (
            "app1/x/y",
            "app1/2026.12.03.1/extra",
            "app1/2026.12.03.1-rc1",
            "app1/2026.12.03",
            "app1/2026-12-03.1",
            "app1/latest",
            "app1/2026.13.45.1",
            "app1/2026.02.30.1",
            "app1/2026.12.03.01",
            "app1/2026.12.03.0",
        )
        for name in forged:
            self.repo.tag(name, second)
        self.assertEqual(self.newest("app1", second), (first, ""))
        for name in forged:
            self.assertIn(f"ignoring tag {name}", self.stderr.getvalue())

    def test_the_reader_checks_the_day_and_the_number_as_the_cutter_does(self) -> None:
        names = ("a/2026.13.45.1", "a/2026.12.03.01", "a/2026.12.03.0", "a/2026.12.03.10")
        self.assertEqual([rs.host_tag_parts(n) is not None for n in names], [False] * 3 + [True])

    def test_a_host_that_is_a_prefix_of_another_reads_none_of_its_tags(self) -> None:
        _, second = self.two_commits("2026-12-01T10:00:00+00:00", "2026-12-02T10:00:00+00:00")
        self.repo.tag("app1/2026.12.02.1", second)
        self.assertEqual(self.newest("app", second), (None, "no tag app/*"))
        self.assertEqual(self.newest("app1", second), (second, ""))

    def test_only_the_whole_form_matches(self) -> None:
        for name in ("edge1/2026.12.08.1", "demo1/2026.01.31.12", "a/0000.00.00.0"):
            self.assertIsNotNone(rs.HOST_TAG.fullmatch(name), name)
        for name in (
            "edge1/x/y",
            "edge1/2026.12.08.1\n",
            "edge1/2026.12.08.1/x",
            "edge1/２０２６.12.08.1",
            "Edge1/2026.12.08.1",
            "edge1/2026.12.08.",
            "/2026.12.08.1",
            "edge-1/2026.12.08.1",
        ):
            self.assertIsNone(rs.HOST_TAG.fullmatch(name), name)

    def test_since_tags_reads_each_host_from_its_own_tag(self) -> None:
        first = self.repo.commit(host_tree(), "2026-12-01T10:00:00+00:00")
        second = self.repo.commit(
            {"ansible/roles/own_app1/tasks/main.yml": TASK + "# edit\n"},
            "2026-12-02T10:00:00+00:00",
        )
        self.repo.tag("app1/2026.12.01.1", first)
        self.repo.tag("db1/2026.12.01.1", first)
        self.repo.tag("db1/2026.12.02.1", second)
        rows = {row.host: row for row in rs.since_tag_rows(self.repo.root, second)}
        self.assertTrue(rows["app1"].affected)
        self.assertEqual(rows["app1"].paths, ("ansible/roles/own_app1/tasks/main.yml",))
        self.assertFalse(rows["db1"].affected)
        self.assertTrue(rows["demo1"].affected)
        self.assertEqual(rows["demo1"].note, "no tag demo1/*")


class Tree(unittest.TestCase):
    """The graph is read from the working tree, so that tree must be the newer commit."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.repo = Repository(Path(self._tmp.name))
        self.first = self.repo.commit(host_tree(), "2026-12-01T10:00:00+00:00")
        self.second = self.repo.commit(
            {"ansible/roles/own_db1/tasks/main.yml": TASK + "# edit\n"}, "2026-12-02T10:00:00+00:00"
        )

    def test_the_tree_at_the_newer_commit_gives_the_answer(self) -> None:
        code, out, _ = run_main(self.repo.root, "affected", self.first, self.second)
        self.assertEqual(code, 0)
        self.assertEqual(
            out.splitlines(),
            [
                "app1 unaffected",
                "db1 affected ansible/roles/own_db1/tasks/main.yml",
                "demo1 unaffected",
            ],
        )

    def test_a_tree_at_another_commit_is_refused(self) -> None:
        self.repo.git("checkout", "-q", self.first)
        code, out, err = run_main(self.repo.root, "affected", self.first, self.second)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("working tree is at", err)
        self.assertIn(self.first[:12], err)

    def test_a_tree_with_a_change_or_a_new_file_is_refused(self) -> None:
        write(self.repo.root / "ansible/playbooks/extra.yml", "- hosts: all\n  roles: []\n")
        code, out, err = run_main(self.repo.root, "affected", self.first, self.second)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("changes or untracked files", err)
        (self.repo.root / "ansible/playbooks/extra.yml").unlink()
        write(self.repo.root / "ansible/roles/own_db1/tasks/main.yml", "changed\n")
        code, _, err = run_main(self.repo.root, "affected", self.first, self.second)
        self.assertEqual(code, 2)
        self.assertIn("changes or untracked files", err)

    def test_a_tree_added_in_the_range_is_named_at_the_newer_commit(self) -> None:
        third = self.repo.commit(
            {"ansible/playbooks/edge9.yml": "- hosts: all\n  roles: []\n"},
            "2026-12-03T10:00:00+00:00",
        )
        code, out, _ = run_main(self.repo.root, "affected", self.second, third)
        self.assertEqual(code, 0)
        self.assertEqual(len(out.splitlines()), 4)
        self.assertIn("edge9 affected ansible/playbooks/edge9.yml", out)
        self.repo.git("checkout", "-q", self.second)
        code, out, err = run_main(self.repo.root, "affected", self.second, third)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("check out the newer commit", err)

    def test_the_tree_check_is_what_refuses(self) -> None:
        self.repo.git("checkout", "-q", self.first)
        with mock.patch.object(rs, "require_tree_at"):
            code, out, _ = run_main(self.repo.root, "affected", self.first, self.second)
        self.assertEqual(code, 0, "sabotaged: the stale tree was read without a word")
        self.assertEqual(len(out.splitlines()), 3)

    def test_since_tags_also_refuses_a_tree_that_is_not_the_newer_commit(self) -> None:
        self.repo.git("checkout", "-q", self.first)
        code, _, err = run_main(self.repo.root, "since-tags", self.second)
        self.assertEqual(code, 2)
        self.assertIn("working tree is at", err)

    def test_a_file_name_that_is_not_utf8_is_exit_two(self) -> None:
        blob = self.repo.git("hash-object", "-w", "--stdin", stdin=b"x\n")
        tree = self.repo.git("rev-parse", f"{self.second}^{{tree}}")
        entries = self.repo.git("ls-tree", "-z", tree).split("\0")
        listing = ("\0".join(entry for entry in entries if entry) + "\0").encode("utf-8")
        bad = f"100644 blob {blob}\t".encode() + b"caf\xe9.txt\0"
        new_tree = self.repo.git("mktree", "-z", stdin=listing + bad)
        third = self.repo.git("commit-tree", new_tree, "-p", self.second, "-m", "bad name")
        code, out, err = run_main(self.repo.root, "affected", self.second, third)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("not UTF-8", err)


class Exit(unittest.TestCase):
    def test_an_id_that_is_not_a_commit_is_exit_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            Repository(Path(tmp))
            code, out, err = run_main(Path(tmp), "affected", "main", "HEAD")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("is not a commit id", err)


if __name__ == "__main__":
    unittest.main()
