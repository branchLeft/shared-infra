"""The paths the program, this role and every declaring role must agree on.

A role imports no role (ANS-12), so each copy is held equal to the program's by these tests.
"""

import re
import unittest
from pathlib import Path

import host_record as hr

ROLE = Path(__file__).resolve().parents[2]
ROLES = ROLE.parent


def scalar(path: Path, name: str) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith(name + ":"):
            return line.split(":", 1)[1].strip().strip("'\"")
    raise KeyError(name)


def declared(path: Path, name: str) -> list[str]:
    """The directories a vars file declares: one line, or the lines of a literal block.

    Raises:
        KeyError: the file has no such variable.
    """
    lines = path.read_text(encoding="utf-8").splitlines()
    for index, line in enumerate(lines):
        if line == f"{name}: |":
            found: list[str] = []
            for following in lines[index + 1 :]:
                if following and not following.startswith(" "):
                    break
                found.append(following.strip())
            return [item for item in found if item]
        if line.startswith(f"{name}:"):
            return [line.split(":", 1)[1].strip()]
    raise KeyError(name)


def declaring_roles() -> list[Path]:
    """Every role whose vars name a host record declaration."""
    return sorted(
        vars_file
        for vars_file in ROLES.glob("*/vars/main.yml")
        if re.search(r"^\w+_declaration_file:", vars_file.read_text(encoding="utf-8"), re.MULTILINE)
    )


class ProgramAndRoleAgree(unittest.TestCase):
    def test_the_program_is_installed_where_the_role_says_with_a_root_only_mode(self) -> None:
        vars_file = ROLE / "vars" / "main.yml"
        self.assertEqual(scalar(vars_file, "host_record_program"), "/usr/local/sbin/host-record")
        self.assertEqual(scalar(vars_file, "host_record_mode"), "0700")
        self.assertEqual(scalar(vars_file, "host_record_owner"), "root")
        self.assertEqual(scalar(vars_file, "host_record_group"), "root")

    def test_the_role_and_the_program_name_the_same_declaration_directory(self) -> None:
        vars_file = ROLE / "vars" / "main.yml"
        self.assertEqual(scalar(vars_file, "host_record_declaration_dir"), hr.DECLARATION_DIR)

    def test_the_program_installed_is_the_one_in_files(self) -> None:
        self.assertTrue((ROLE / "files" / "host_record.py").is_file())
        self.assertTrue(
            (ROLE / "files" / "host_record.py")
            .read_text(encoding="utf-8")
            .startswith("#!/usr/bin/python3\n")
        )


class EveryDeclaringRoleAgrees(unittest.TestCase):
    def test_at_least_the_two_roles_that_declare_today_are_found(self) -> None:
        names = {path.parent.parent.name for path in declaring_roles()}
        self.assertGreaterEqual(names, {"host_record", "seed_host_inputs_tool"})

    def test_each_copy_of_the_directory_each_file_name_and_each_declared_path_is_valid(
        self,
    ) -> None:
        for vars_file in declaring_roles():
            role = vars_file.parent.parent.name
            prefix = next(
                match.group(1)
                for line in vars_file.read_text(encoding="utf-8").splitlines()
                if (match := re.match(r"(\w+)_declaration_file:", line))
            )
            with self.subTest(role=role):
                self.assertEqual(prefix, role)
                self.assertEqual(scalar(vars_file, f"{prefix}_declaration_dir"), hr.DECLARATION_DIR)
                declaration_file = scalar(vars_file, f"{prefix}_declaration_file")
                self.assertEqual(declaration_file, f"{hr.DECLARATION_DIR}/{role}.dirs")
                self.assertRegex(Path(declaration_file).name, hr.DECLARATION_NAME)
                directories = declared(vars_file, f"{prefix}_declaration")
                self.assertTrue(directories)
                for directory in directories:
                    self.assertTrue(hr.valid_directory(directory), directory)

    def test_each_declaring_role_writes_its_file_root_owned_and_not_writable_by_others(
        self,
    ) -> None:
        for vars_file in declaring_roles():
            role = vars_file.parent.parent.name
            tasks = (vars_file.parent.parent / "tasks" / "main.yml").read_text(encoding="utf-8")
            writers = [t for t in tasks.split("\n- name:") if f"{role}_declaration_file" in t]
            with self.subTest(role=role):
                self.assertEqual(len(writers), 1)
                for line in ("owner: root", "group: root", "mode: '0644'"):
                    self.assertIn(f"    {line}\n", writers[0] + "\n")


if __name__ == "__main__":
    unittest.main()
