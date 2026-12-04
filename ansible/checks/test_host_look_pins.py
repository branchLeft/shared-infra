"""Pins on the host_look role: the forced command and the read-only sudoers grant.

The role's constants are held equal to their home, `ansible/tools/host_look.py`, and each control is
shown to fail by sabotage: a judge reads the lines the role would write (the sudoers file and the
key line), and the same judge is run over a corpus of sabotaged lines, each of which must be refused
(red), then over the role's own lines, which must pass (green). The same judge is also run over a
copy of the role with one file changed, so a change to the role's files, not only to a string in the
test, goes red.

The forced command needs an SSH server, which the role's container test has not, so this test is the
control on the key line; the container test proves what sudo does for the account.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import sys
import tempfile
import unittest
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
_SPEC = importlib.util.spec_from_file_location(
    "host_look_under_test", ROOT / "ansible" / "tools" / "host_look.py"
)
if _SPEC is None or _SPEC.loader is None:
    raise ImportError("ansible/tools/host_look.py cannot be loaded")  # noqa: TRY003, EM101
host_look = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = host_look
_SPEC.loader.exec_module(host_look)

ROLE = ROOT / "ansible" / "roles" / "host_look"
KEY_BODY = "A" * 68
KEY = f"ssh-ed25519 {KEY_BODY} PLACEHOLDER_comment"
SHAPE_HOME = ROOT / "ansible" / "patterns" / "sudoers_and_keys" / "vars" / "main.yml"
SOURCE_LIMIT = re.compile(r"from=|from_addresses", re.IGNORECASE)
PLACEHOLDER = re.compile(r"\{\{ (\w+) \}\}")


def _variables(path: Path) -> dict[str, object]:
    document: object = yaml.safe_load(path.read_text(encoding="utf-8"))
    return (
        {str(key): value for key, value in document.items()} if isinstance(document, dict) else {}
    )


def _render(text: str, variables: Mapping[str, object]) -> str:
    """Replace `{{ name }}` with the value of a plain variable, until nothing is left to replace."""
    for _ in range(8):
        replaced = PLACEHOLDER.sub(
            lambda match: str(variables.get(match.group(1), match.group(0))), text
        )
        if replaced == text:
            return text
        text = replaced
    return text


def role_lines(role: Path) -> tuple[list[str], str]:
    """The sudoers lines the role would write, and the key line it would write for KEY."""
    variables = _variables(role / "vars" / "main.yml")
    variables["host_look_public_key"] = KEY
    raw = variables.get("host_look_sudoers_lines")
    sudoers = [_render(str(line), variables) for line in raw] if isinstance(raw, list) else []
    template = (role / "templates" / "authorized_keys.j2").read_text(encoding="utf-8")
    return sudoers, _render(template.rstrip("\n"), variables)


def judge_sudoers(lines: Sequence[str]) -> list[str]:
    """What is wrong with a sudoers file for the look account: anything but the two exact lines."""
    found: list[str] = []
    if list(lines) != list(host_look.SUDOERS_LINES):
        found.append("the sudoers lines are not exactly the two the program names")
    grants = [line for line in lines if "NOPASSWD" in line]
    for line in grants:
        if not line.endswith(f'NOPASSWD: {host_look.PROGRAM_PATH} ""'):
            found.append("the grant is not the one program with the empty argument list")
    if len(grants) != 1:
        found.append("there is not exactly one grant")
    for line in lines:
        if re.search(r"\bALL\s*$|\*|\bsudoedit\b|SETENV|[,;&|]", line.split("NOPASSWD:")[-1]):
            found.append("a grant is wider than one program")
    return found


KEY_LINE = re.compile(
    r'restrict,command="sudo ' + re.escape(host_look.PROGRAM_PATH) + r'" '
    r"ssh-ed25519 [A-Za-z0-9+/]{68}( [ -~]*)?\Z"
)


def judge_key_line(line: str) -> list[str]:
    """What is wrong with the one authorised-keys line: any option or command but the fixed ones."""
    found: list[str] = []
    if not KEY_LINE.fullmatch(line):
        found.append("the key line is not restrict, the one forced command, and one ed25519 key")
    if SOURCE_LIMIT.search(line.split("ssh-ed25519")[0]):
        found.append("the key line has a from option (an owner ruling is needed to add one)")
    if line != f"{host_look.KEY_OPTIONS} {KEY}":
        found.append("the key line differs from the program's KEY_OPTIONS and the declared key")
    return found


SUDOERS_SABOTAGE: tuple[tuple[str, list[str]], ...] = (
    ("any command", [host_look.SUDOERS_LINES[0], "ansible-look ALL=(root) NOPASSWD: ALL"]),
    (
        "the program without the empty argument list",
        [host_look.SUDOERS_LINES[0], f"ansible-look ALL=(root) NOPASSWD: {host_look.PROGRAM_PATH}"],
    ),
    (
        "a wildcard argument",
        [
            host_look.SUDOERS_LINES[0],
            f'ansible-look ALL=(root) NOPASSWD: {host_look.PROGRAM_PATH} "*"',
        ],
    ),
    (
        "a shell beside the program",
        [
            host_look.SUDOERS_LINES[0],
            f'ansible-look ALL=(root) NOPASSWD: {host_look.PROGRAM_PATH} "", /bin/sh',
        ],
    ),
    (
        "the pipeline's trigger program",
        [
            host_look.SUDOERS_LINES[0],
            "ansible-look ALL=(root) NOPASSWD: /usr/local/sbin/pull-trigger --mode apply",
        ],
    ),
    (
        "another user",
        [
            host_look.SUDOERS_LINES[0],
            f'ansible-ci ALL=(root) NOPASSWD: {host_look.PROGRAM_PATH} ""',
        ],
    ),
    ("no environment line", [host_look.SUDOERS_LINES[1]]),
    ("a third line", [*host_look.SUDOERS_LINES, "ansible-look ALL=(root) NOPASSWD: /bin/ls"]),
    (
        "setenv",
        [
            host_look.SUDOERS_LINES[0],
            f'ansible-look ALL=(root) NOPASSWD:SETENV: {host_look.PROGRAM_PATH} ""',
        ],
    ),
)

KEY_SABOTAGE: tuple[tuple[str, str], ...] = (
    ("no restrict", f'command="sudo {host_look.PROGRAM_PATH}" {KEY}'),
    (
        "a source limit added",
        f'restrict,from="203.0.113.7",command="sudo {host_look.PROGRAM_PATH}" {KEY}',
    ),
    ("no forced command", f"restrict {KEY}"),
    ("a shell as the command", f'restrict,command="sudo /bin/sh" {KEY}'),
    ("the pipeline's program", f'restrict,command="sudo /usr/local/sbin/pull-trigger" {KEY}'),
    ("an argument on the command", f'restrict,command="sudo {host_look.PROGRAM_PATH} units" {KEY}'),
    ("the command without sudo", f'restrict,command="{host_look.PROGRAM_PATH}" {KEY}'),
    ("pty allowed", f'restrict,pty,command="sudo {host_look.PROGRAM_PATH}" {KEY}'),
    (
        "port forwarding allowed",
        f'restrict,port-forwarding,command="sudo {host_look.PROGRAM_PATH}" {KEY}',
    ),
    ("a second line", f"{host_look.KEY_OPTIONS} {KEY}\n{host_look.KEY_OPTIONS} {KEY}"),
    ("the key bare", KEY),
)


def _copy_role(target: Path) -> Path:
    destination = target / "host_look"
    shutil.copytree(ROLE, destination, ignore=shutil.ignore_patterns("molecule", "README.md"))
    return destination


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if old not in text:
        raise AssertionError(f"{path.name} does not hold {old!r}")  # noqa: TRY003, EM102
    path.write_text(text.replace(old, new), encoding="utf-8")


def _tasks_findings(role: Path) -> list[str]:
    """Keep the sudoers task visible and checked, and the key and program tasks as ANS-16 wants."""
    found: list[str] = []
    sudoers_tasks = yaml.safe_load((role / "tasks" / "_sudoers.yml").read_text(encoding="utf-8"))
    task = sudoers_tasks[0]
    if task.get("no_log") not in (None, False) or task.get("diff") is False:
        found.append("the sudoers task is hidden from the plan")
    validate = task["ansible.builtin.copy"].get("validate")
    if validate != "/usr/sbin/visudo -csf %s":
        found.append("the sudoers file is not checked by visudo -csf")
    if task["ansible.builtin.copy"].get("mode") != "0440":
        found.append("the sudoers file is not mode 0440")
    key_tasks = yaml.safe_load((role / "tasks" / "_keys.yml").read_text(encoding="utf-8"))
    writers = [t for t in key_tasks if "ansible.posix.authorized_key" in t]
    if len(writers) != 1:
        found.append("there is not exactly one key-writing task")
    elif writers[0].get("no_log") is not True or writers[0].get("diff") is not False:
        found.append("the key task does not hide itself from the log and the diff")
    elif writers[0]["ansible.posix.authorized_key"].get("exclusive") is not True:
        found.append("the key file is not exclusive, so another key could stay")
    program = yaml.safe_load((role / "tasks" / "_program.yml").read_text(encoding="utf-8"))[0]
    arguments = program["ansible.builtin.copy"]
    if arguments.get("mode") != "0755" or arguments.get("owner") != "root":
        found.append("the program is not root's, mode 0755")
    return found


def role_findings(role: Path) -> list[str]:
    """Every finding about a role directory: the judges over its lines, and its constants."""
    found: list[str] = []
    sudoers, key_line = role_lines(role)
    found += judge_sudoers(sudoers)
    found += judge_key_line(key_line)
    variables = _variables(role / "vars" / "main.yml")
    if variables.get("host_look_program") != host_look.PROGRAM_PATH:
        found.append("host_look_program differs from the program's PROGRAM_PATH")
    if variables.get("host_look_user") != host_look.LOOK_USER:
        found.append("host_look_user differs from the program's LOOK_USER")
    if variables.get("host_look_sudoers_name") != host_look.LOOK_USER:
        found.append("the sudoers file name is not the account's name")
    shapes = _variables(SHAPE_HOME).get("sudoers_and_keys_key_shapes")
    mine = variables.get("host_look_key_shape")
    if not isinstance(shapes, list) or mine not in shapes:
        found.append("host_look_key_shape is not an entry of the sudoers_and_keys pattern")
    source = str(variables.get("host_look_program_src", ""))
    if not source.endswith("/../../tools/host_look.py"):
        found.append("the program is not read from ansible/tools/host_look.py")
    for path in (role / "tasks").glob("*.yml"):
        if SOURCE_LIMIT.search(path.read_text(encoding="utf-8")):
            found.append(f"{path.name} mentions a source limit")
    found += _tasks_findings(role)
    return found


class JudgeTests(unittest.TestCase):
    def test_the_programs_own_lines_pass_both_judges(self) -> None:
        self.assertEqual(judge_sudoers(host_look.SUDOERS_LINES), [])
        self.assertEqual(judge_key_line(f"{host_look.KEY_OPTIONS} {KEY}"), [])

    def test_each_sabotaged_sudoers_file_is_refused(self) -> None:
        for label, lines in SUDOERS_SABOTAGE:
            with self.subTest(label):
                self.assertNotEqual(judge_sudoers(lines), [])

    def test_each_sabotaged_key_line_is_refused(self) -> None:
        for label, line in KEY_SABOTAGE:
            with self.subTest(label):
                self.assertNotEqual(judge_key_line(line), [])

    def test_the_corpus_goes_through_a_judge_with_no_guard(self) -> None:
        """Red: with the judge replaced by one that accepts everything, no case is refused."""
        accepts_all: Callable[[object], list[str]] = lambda _: []  # noqa: E731
        refused = [label for label, lines in SUDOERS_SABOTAGE if accepts_all(lines)]
        refused += [label for label, line in KEY_SABOTAGE if accepts_all(line)]
        self.assertEqual(refused, [])
        self.assertGreater(len(SUDOERS_SABOTAGE) + len(KEY_SABOTAGE), 15)


class RoleTests(unittest.TestCase):
    def test_the_role_as_it_is_has_no_finding(self) -> None:
        self.assertEqual(role_findings(ROLE), [])

    def test_the_key_task_runs_only_when_a_key_is_declared(self) -> None:
        main = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        keys = [task for task in main if task.get("ansible.builtin.import_tasks") == "_keys.yml"]
        self.assertEqual([task.get("when") for task in keys], ["host_look_public_key | length > 0"])

    def test_each_sabotaged_copy_of_the_role_is_refused_and_the_restored_copy_is_not(self) -> None:
        keys_py = "tasks/_keys.yml"
        vars_yml = "vars/main.yml"
        template = "templates/authorized_keys.j2"
        sudoers = "tasks/_sudoers.yml"
        options = "host_look_key_options: restrict"
        cases: tuple[tuple[str, str, str, str], ...] = (
            ("the grant loses its empty argument list", vars_yml, ' ""\'', "'"),
            ("the grant becomes any command", vars_yml, '{{ host_look_program }} ""\'', "ALL'"),
            ("the key loses restrict", vars_yml, options, "host_look_key_options: no-pty"),
            ("the key gets a source limit", vars_yml, options, options + ',from="203.0.113.7"'),
            (
                "the key's command is a shell",
                template,
                "sudo {{ host_look_program }}",
                "sudo /bin/sh",
            ),
            (
                "the key's command takes an argument",
                template,
                '{{ host_look_program }}"',
                '{{ host_look_program }} units"',
            ),
            ("the key file stops being exclusive", keys_py, "exclusive: true", "exclusive: false"),
            ("the key task shows its diff", keys_py, "  diff: false\n", ""),
            (
                "the sudoers task loses its check",
                sudoers,
                "validate: /usr/sbin/visudo -csf %s\n",
                "",
            ),
            ("the sudoers task is hidden", sudoers, "-csf %s\n", "-csf %s\n  no_log: true\n"),
            ("the program is world-writable", "tasks/_program.yml", "mode: '0755'", "mode: '0777'"),
            (
                "the account is another",
                vars_yml,
                "host_look_user: ansible-look",
                "host_look_user: ansible-ci",
            ),
            (
                "the program is another path",
                vars_yml,
                "/usr/local/sbin/host-look",
                "/usr/local/bin/host-look",
            ),
        )
        for label, relative, old, new in cases:
            with self.subTest(label), tempfile.TemporaryDirectory() as scratch:
                copy = _copy_role(Path(scratch))
                self.assertEqual(role_findings(copy), [], "the copy starts clean (green)")
                _edit(copy / relative, old, new)
                self.assertNotEqual(role_findings(copy), [], "the sabotaged copy is refused (red)")


EDGE_HOSTS = ("edge1", "edget")


def _applied_plainly(host: str, playbook_text: str, list_text: str, owner_text: str) -> list[str]:
    """What is wrong with how a host applies host_look; empty when it is applied as on the others.

    The role is on the host's list once, its playbook entry is exactly `role: ../roles/host_look`
    (no parameter, tag or condition that could change the key or the grant), and the host's owner
    file holds no `host_look_` value.
    """
    findings: list[str] = []
    listed = yaml.safe_load(list_text)
    if not isinstance(listed, list) or listed.count("host_look") != 1:
        findings.append(f"{host}: host_look is not on the host's list exactly once")
    plays = yaml.safe_load(playbook_text)
    roles = plays[0].get("roles", []) if isinstance(plays, list) and plays else []
    entries = [
        r for r in roles if isinstance(r, dict) and str(r.get("role", "")).endswith("/host_look")
    ]
    if len(entries) != 1:
        findings.append(f"{host}: the playbook applies host_look {len(entries)} times")
    elif set(entries[0]) != {"role"}:
        findings.append(f"{host}: the host_look entry carries more than its role")
    if "host_look_" in owner_text:
        findings.append(f"{host}: the owner file sets a host_look variable")
    return findings


class EdgeHostTests(unittest.TestCase):
    """edge1 and edget apply the role as the other hosts do, with nothing that moves a constant."""

    def _texts(self, host: str) -> tuple[str, str, str]:
        base = ROOT / "ansible"
        return (
            (base / "playbooks" / f"{host}.yml").read_text(encoding="utf-8"),
            (base / "checks" / "host_roles" / f"{host}.yml").read_text(encoding="utf-8"),
            (base / "owner_vars" / f"{host}.yml").read_text(encoding="utf-8"),
        )

    def test_each_edge_host_applies_the_role_plainly(self) -> None:
        for host in EDGE_HOSTS:
            self.assertEqual(_applied_plainly(host, *self._texts(host)), [], host)

    def test_each_sabotaged_edge_host_is_refused(self) -> None:
        for host in EDGE_HOSTS:
            playbook, listing, owner = self._texts(host)
            entry = "    - role: ../roles/host_look # noqa: role-name[path]\n"
            self.assertIn(entry, playbook)
            cases = {
                "the role is off the host's list": (
                    playbook,
                    listing.replace("- host_look\n", ""),
                    owner,
                ),
                "the playbook does not apply it": (playbook.replace(entry, ""), listing, owner),
                "the playbook gives it a parameter": (
                    playbook.replace(
                        entry, entry + "      vars:\n        host_look_public_key: ''\n"
                    ),
                    listing,
                    owner,
                ),
                "the owner file sets its key": (
                    playbook,
                    listing,
                    owner + "host_look_public_key: x\n",
                ),
            }
            for label, texts in cases.items():
                with self.subTest(host=host, case=label):
                    self.assertNotEqual(_applied_plainly(host, *texts), [], label)


if __name__ == "__main__":
    unittest.main()
