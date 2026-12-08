"""Tests for risk_class: the reviewed list, the classifier, the tool references and git.

The classifier and the reference scanner are tested without git. The git front end is tested
on throwaway repositories, so a rename, a deletion and a bad revision are seen as git reports
them.
"""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from collections.abc import Iterator
from pathlib import Path

from risk_class import (
    EMPTY,
    HIGH,
    LIST_PATH,
    REPO_ROOT,
    ROUTINE,
    Finding,
    ListError,
    Rules,
    classify,
    load_rules,
    main,
    tool_reference_problems,
    tool_references,
    verdict,
)

LIST_TEXT = (REPO_ROOT / LIST_PATH).read_text(encoding="utf-8")
REAL = load_rules(LIST_TEXT)
ROLES = REPO_ROOT / "ansible" / "roles"
TEMPLATE = "ansible/roles/{role}/templates/guarded.j2"


def _rules(**changes: object) -> Rules:
    """Return the real rules with the named list entries replaced, for a fixture."""
    document: dict[str, object] = json.loads(LIST_TEXT)
    document.update(changes)
    return load_rules(json.dumps(document))


def _judge(
    paths: list[str], rules: Rules = REAL, roles: frozenset[str] | None = None
) -> list[Finding]:
    """Classify ``paths``; every role on disk counts as existing unless ``roles`` says otherwise."""
    if roles is None:
        roles = frozenset(path.name for path in ROLES.iterdir() if path.is_dir())
    return classify(paths, rules, roles)


class RealList(unittest.TestCase):
    def test_every_role_the_list_names_exists_under_ansible_roles(self) -> None:
        named = REAL.lock_out_roles | REAL.data_roles
        missing = sorted(role for role in named if not (ROLES / role).is_dir())
        self.assertEqual([], missing)

    def test_a_change_in_each_listed_role_is_high_risk_naming_the_role(self) -> None:
        for role in sorted(REAL.lock_out_roles | REAL.data_roles):
            with self.subTest(role=role):
                found = _judge([TEMPLATE.format(role=role)])
                self.assertEqual(1, len(found))
                self.assertIn(role, found[0].rule)

    def test_a_data_file_in_an_ordinary_role_is_routine(self) -> None:
        self.assertEqual([], _judge(["ansible/roles/website_app1/templates/site.j2"]))

    def test_the_release_path_is_high_risk(self) -> None:
        for path in (
            "ansible/playbooks/app1.yml",
            "ansible/inventories/production/hosts.yml",
            ".github/workflows/ansible-delivery.yml",
            ".github/workflows/ci.yml",
            "ansible/roles/pull_trigger/files/pull_trigger.py",
            "ansible/checks/risk_class.json",
            "ansible/tools/seed_host_inputs.py",
        ):
            with self.subTest(path=path):
                self.assertEqual(HIGH, verdict([path], REAL, frozenset()).cls)

    def test_a_change_outside_ansible_is_routine(self) -> None:
        self.assertEqual(ROUTINE, verdict(["hetzner/edge/render.ts"], REAL, frozenset()).cls)

    def test_the_list_names_the_three_installed_tools_and_the_trigger_reads(self) -> None:
        self.assertEqual(
            {
                "ansible/tools/host_look.py",
                "ansible/tools/look_known_hosts",
                "ansible/tools/look/facts.json",
                "ansible/tools/seed_host_inputs.py",
            },
            set(REAL.installed_tools),
        )


class NotHostReaching(unittest.TestCase):
    def test_a_change_of_only_not_host_reaching_kinds_is_empty(self) -> None:
        paths = [
            "docs/index.md",
            "ansible/roles/website_app1/README.md",
            "ansible/roles/website_app1/molecule/default/converge.yml",
            "ansible/roles/website_app1/tests/unit/test_site.py",
            "ansible/checks/check_enrolment.py",
            "ansible/tools/README.md",
            ".github/workflows/ansible.yml",
        ]
        self.assertEqual(EMPTY, verdict(paths, REAL, frozenset()).cls)

    def test_an_empty_range_is_empty(self) -> None:
        self.assertEqual(EMPTY, verdict([], REAL, frozenset()).cls)

    def test_an_uninstalled_tool_is_not_host_reaching_but_an_installed_one_is(self) -> None:
        self.assertEqual(
            EMPTY, verdict(["ansible/tools/carry_broker_release.py"], REAL, frozenset()).cls
        )
        self.assertEqual(HIGH, verdict(["ansible/tools/host_look.py"], REAL, frozenset()).cls)

    def test_a_release_workflow_is_kept_out_of_the_dropped_github_tree(self) -> None:
        self.assertEqual(
            HIGH, verdict([".github/workflows/publish-edge-caddy.yml"], REAL, frozenset()).cls
        )
        self.assertEqual(EMPTY, verdict([".github/workflows/standards.yml"], REAL, frozenset()).cls)

    def test_a_malformed_path_is_never_dropped(self) -> None:
        self.assertEqual(HIGH, verdict(["docs/../ansible/x.md"], REAL, frozenset()).cls)


class PureClassifier(unittest.TestCase):
    def test_a_lock_out_role_is_high_whatever_the_path(self) -> None:
        found = _judge(["ansible/roles/ci_jump/defaults/main.yml"])
        self.assertEqual(["lock-out role ci_jump"], [f.rule for f in found])

    def test_a_new_role_is_high_even_in_its_templates(self) -> None:
        found = _judge(["ansible/roles/brand_new/templates/x.j2"], roles=frozenset())
        self.assertEqual(["new role brand_new"], [f.rule for f in found])

    def test_a_role_file_outside_its_data_directories_is_high(self) -> None:
        for path in (
            "ansible/roles/website_app1/handlers/main.yml",
            "ansible/roles/website_app1/meta/main.yml",
        ):
            with self.subTest(path=path):
                self.assertNotEqual([], _judge([path]))

    def test_a_path_outside_every_known_kind_under_ansible_is_high(self) -> None:
        found = _judge(["ansible/unknown_dir/x.yml"])
        self.assertEqual(["ansible path of no routine kind"], [f.rule for f in found])

    def test_malformed_paths_are_high(self) -> None:
        for path in ("/etc/passwd", "../x", "a//b", "ansible/roles/a/../x", "", "a\\b"):
            with self.subTest(path=path):
                self.assertEqual(["malformed path"], [f.rule for f in _judge([path])])

    def test_every_path_is_judged_so_one_high_path_decides_a_range(self) -> None:
        found = _judge(["docs/a.md", "ansible/playbooks/app1.yml", "hetzner/x.ts"])
        self.assertEqual(["ansible/playbooks/app1.yml"], [f.path for f in found])


class FailClosedList(unittest.TestCase):
    def test_an_empty_file_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules("")

    def test_a_file_that_is_not_json_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules("{")

    def test_a_document_that_is_not_an_object_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules("[]")

    def test_the_wrong_schema_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules(json.dumps({**json.loads(LIST_TEXT), "schema": 1}))

    def test_a_missing_role_list_is_refused(self) -> None:
        document = json.loads(LIST_TEXT)
        del document["data_roles"]
        with self.assertRaises(ListError):
            load_rules(json.dumps(document))

    def test_an_empty_role_list_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules(json.dumps({**json.loads(LIST_TEXT), "lock_out_roles": []}))

    def test_a_name_that_is_not_a_role_name_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules(json.dumps({**json.loads(LIST_TEXT), "data_roles": ["../x"]}))

    def test_an_installed_tool_outside_the_tools_directory_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules(
                json.dumps({**json.loads(LIST_TEXT), "installed_tools": ["ansible/roles/x"]})
            )

    def test_an_empty_installed_list_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules(json.dumps({**json.loads(LIST_TEXT), "installed_tools": []}))

    def test_a_prefix_entry_without_a_rule_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules(
                json.dumps({**json.loads(LIST_TEXT), "high_risk_prefixes": [{"prefix": "x/"}]})
            )

    def test_a_missing_not_host_reaching_section_is_refused(self) -> None:
        document = json.loads(LIST_TEXT)
        del document["not_host_reaching"]
        with self.assertRaises(ListError):
            load_rules(json.dumps(document))


class ToolReferences(unittest.TestCase):
    def test_every_reference_a_role_or_playbook_makes_into_ansible_tools_is_listed(self) -> None:
        self.assertEqual([], tool_reference_problems(REPO_ROOT, REAL))

    def test_the_scan_finds_the_known_installs(self) -> None:
        names = {ref.target for ref in tool_references(REPO_ROOT, REAL)}
        self.assertLessEqual(
            {"ansible/tools/host_look.py", "ansible/tools/seed_host_inputs.py"}, names
        )

    def test_a_reference_to_an_unlisted_file_is_a_problem_naming_it(self) -> None:
        with _tree(
            {"ansible/roles/a/tasks/main.yml": "src: '{{ role_path }}/../../tools/extra.py'\n"}
        ) as root:
            problems = tool_reference_problems(
                root, _rules(installed_tools=["ansible/tools/extra.py"])
            )
            self.assertEqual([], problems)
            problems = tool_reference_problems(
                root, _rules(installed_tools=["ansible/tools/other.py"])
            )
            self.assertEqual(1, len(problems))
            self.assertIn("ansible/tools/extra.py", problems[0])

    def test_a_whole_directory_reference_is_a_problem(self) -> None:
        with _tree(
            {"ansible/roles/a/tasks/main.yml": "src: '{{ role_path }}/../../tools/'\n"}
        ) as root:
            problems = tool_reference_problems(root, REAL)
            self.assertEqual(1, len(problems))
            self.assertIn("directory reference", problems[0])

    def test_an_unresolvable_reference_is_a_problem(self) -> None:
        with _tree({"ansible/roles/a/tasks/main.yml": "src: '{{ x }}/tools/{{ y }}'\n"}) as root:
            problems = tool_reference_problems(root, REAL)
            self.assertEqual(1, len(problems))
            self.assertIn("unresolvable reference", problems[0])

    def test_a_comment_and_a_test_directory_are_not_read(self) -> None:
        text = "# src: '{{ role_path }}/../../tools/'\n"
        with _tree(
            {
                "ansible/roles/a/tasks/main.yml": text,
                "ansible/roles/a/tests/x.yml": "ansible/tools/\n",
            }
        ) as root:
            self.assertEqual([], tool_reference_problems(root, REAL))

    def test_a_word_that_is_not_a_path_is_not_a_reference(self) -> None:
        with _tree({"ansible/roles/a/tasks/main.yml": "name: install tools\n"}) as root:
            self.assertEqual([], tool_reference_problems(root, REAL))


@contextlib.contextmanager
def _tree(files: dict[str, str]) -> Iterator[Path]:
    """Yield a temporary repository root with the files written and the tools dir present."""
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        (root / "ansible" / "tools").mkdir(parents=True)
        for relative in ("ansible/tools/extra.py", "ansible/tools/other.py"):
            (root / relative).write_text("x\n", encoding="utf-8")
        for relative, text in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        yield root


def _run(repo: Path, older: str, newer: str) -> tuple[int, list[str]]:
    """Run the program on a range; return its exit code and its output lines."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = main([older, newer], repo=repo)
    return code, out.getvalue().splitlines()


class Repository:
    """A throwaway git repository with the real path list committed in it."""

    def __init__(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self._git("init", "-q")
        self.commit(
            {
                "ansible/checks/risk_class.json": LIST_TEXT,
                "ansible/roles/website_app1/templates/a.j2": "a",
            }
        )

    def _git(self, *args: str) -> str:
        done = subprocess.run(  # noqa: S603 - fixed git subcommands in a throwaway repository
            [  # noqa: S607 - git from PATH, as every check here
                "git",
                "-C",
                str(self.root),
                "-c",
                "user.name=risk-class-test",
                "-c",
                "user.email=risk-class-test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                *args,
            ],
            capture_output=True,
            check=True,
            text=True,
        )
        return done.stdout.strip()

    def commit(self, files: dict[str, str | None]) -> str:
        """Write each file (None deletes it), commit, and return the commit id."""
        for relative, text in files.items():
            if text is None:
                self._git("rm", "-q", "--", relative)
                continue
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            self._git("add", "--", relative)
        self._git("commit", "-q", "--allow-empty", "-m", "change")
        return self._git("rev-parse", "HEAD")


class GitFrontEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = Repository()
        self.addCleanup(self.repo.temp.cleanup)
        self.base = self.repo.commit({})

    def test_a_routine_range_prints_routine_and_exits_zero(self) -> None:
        newer = self.repo.commit({"ansible/roles/website_app1/templates/b.j2": "b"})
        self.assertEqual((0, [ROUTINE]), _run(self.repo.root, self.base, newer))

    def test_a_docs_only_range_prints_empty_and_exits_zero(self) -> None:
        newer = self.repo.commit({"docs/x.md": "x"})
        self.assertEqual((0, [EMPTY]), _run(self.repo.root, self.base, newer))

    def test_a_rename_out_of_a_data_directory_counts_both_paths(self) -> None:
        older = self.repo.commit({"ansible/roles/website_app1/templates/c.j2": "c"})
        newer = self.repo.commit(
            {
                "ansible/roles/website_app1/templates/c.j2": None,
                "ansible/roles/website_app1/tasks/c.yml": "c",
            }
        )
        code, lines = _run(self.repo.root, older, newer)
        self.assertEqual(0, code)
        self.assertEqual(HIGH, lines[0])
        self.assertIn("ansible/roles/website_app1/tasks/c.yml", "\n".join(lines))

    def test_a_deleted_lock_out_file_is_high_naming_the_path(self) -> None:
        older = self.repo.commit({"ansible/roles/ci_jump/defaults/main.yml": "x"})
        newer = self.repo.commit({"ansible/roles/ci_jump/defaults/main.yml": None})
        code, lines = _run(self.repo.root, older, newer)
        self.assertEqual(HIGH, lines[0])
        self.assertIn("  ansible/roles/ci_jump/defaults/main.yml  lock-out role ci_jump", lines)
        self.assertEqual(0, code)

    def test_a_bad_revision_is_high_with_a_git_error(self) -> None:
        code, lines = _run(self.repo.root, "0" * 40, self.base)
        self.assertEqual(0, code)
        self.assertEqual(HIGH, lines[0])
        self.assertIn("git error", "\n".join(lines))

    def test_a_list_missing_from_the_checkout_is_high(self) -> None:
        newer = self.repo.commit({"ansible/roles/website_app1/templates/d.j2": "d"})
        (self.repo.root / LIST_PATH).unlink()
        _code, lines = _run(self.repo.root, self.base, newer)
        self.assertEqual(HIGH, lines[0])
        self.assertIn("unreadable list", "\n".join(lines))

    def test_a_malformed_list_in_the_checkout_is_high(self) -> None:
        newer = self.repo.commit({"ansible/roles/website_app1/templates/d.j2": "d"})
        (self.repo.root / LIST_PATH).write_text("", encoding="utf-8")
        _code, lines = _run(self.repo.root, self.base, newer)
        self.assertEqual(HIGH, lines[0])

    def test_the_wrong_number_of_arguments_prints_high_risk_and_exits_two(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = main(["only-one"], repo=self.repo.root)
        self.assertEqual(2, code)
        self.assertEqual(HIGH, out.getvalue().splitlines()[0])


if __name__ == "__main__":
    unittest.main()
