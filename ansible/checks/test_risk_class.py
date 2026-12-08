"""Tests for risk_class: the list, the four classes, attribution, container modules, tools and git.

The classifier and the scans are tested on fixture trees without git. The git front end is
tested on throwaway repositories, so a rename, a deletion and a bad revision are seen as git
reports them.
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
    CONTENT,
    EMPTY,
    LIST_PATH,
    PROOF,
    REPO_ROOT,
    UNPROVABLE,
    ListError,
    Outside,
    Rules,
    build_outside,
    load_rules,
    main,
    tool_reference_problems,
    tool_references,
    unlisted_container_users,
    verdict,
)

LIST_TEXT = (REPO_ROOT / LIST_PATH).read_text(encoding="utf-8")
REAL = load_rules(LIST_TEXT)
ROLES = REPO_ROOT / "ansible" / "roles"
TEMPLATE = "ansible/roles/{role}/templates/guarded.j2"
ON_DISK = frozenset(path.name for path in ROLES.iterdir() if path.is_dir())


def _rules(**changes: object) -> Rules:
    """Return the real rules with the named list entries replaced, for a fixture."""
    document: dict[str, object] = json.loads(LIST_TEXT)
    document.update(changes)
    return load_rules(json.dumps(document))


def _cls(paths: list[str], rules: Rules = REAL, roles: frozenset[str] = ON_DISK) -> str:
    """Return the class of a range of ``paths``; every role on disk is an older role."""
    return verdict(paths, rules, roles).cls


class RealList(unittest.TestCase):
    def test_every_role_the_list_names_exists_under_ansible_roles(self) -> None:
        named = REAL.lock_out_roles | REAL.data_roles | REAL.container_roles
        missing = sorted(role for role in named if not (ROLES / role).is_dir())
        self.assertEqual([], missing)

    def test_a_change_in_each_unprovable_role_is_unprovable_naming_the_role(self) -> None:
        for role in sorted(REAL.lock_out_roles | REAL.data_roles | REAL.container_roles):
            with self.subTest(role=role):
                found = verdict([TEMPLATE.format(role=role)], REAL, ON_DISK).findings
                self.assertEqual(UNPROVABLE, found[0].cls)
                self.assertIn(role, found[0].rule)

    def test_the_list_names_the_four_installed_tools(self) -> None:
        self.assertEqual(
            {
                "ansible/tools/host_look.py",
                "ansible/tools/look_known_hosts",
                "ansible/tools/look/facts.json",
                "ansible/tools/seed_host_inputs.py",
            },
            set(REAL.installed_tools),
        )


class EmptyClass(unittest.TestCase):
    def test_a_change_of_only_not_host_reaching_kinds_is_empty(self) -> None:
        paths = [
            "docs/index.md",
            "ansible/roles/website_app1/README.md",
            "ansible/roles/website_app1/molecule/default/converge.yml",
            "ansible/roles/website_app1/tests/unit/test_site.py",
            "ansible/checks/check_enrolment.py",
            "ansible/tools/README.md",
            "ansible/harness/run.py",
            ".github/workflows/standards.yml",
        ]
        self.assertEqual(EMPTY, _cls(paths))

    def test_an_empty_range_is_empty(self) -> None:
        self.assertEqual(EMPTY, _cls([]))

    def test_an_uninstalled_tool_is_empty(self) -> None:
        self.assertEqual(EMPTY, _cls(["ansible/tools/carry_broker_release.py"]))

    def test_a_path_outside_ansible_that_no_role_reads_is_empty(self) -> None:
        self.assertEqual(EMPTY, _cls(["hetzner/edge/render.ts"]))


class ContentClass(unittest.TestCase):
    def test_templates_files_defaults_and_vars_of_a_role_not_on_the_list_are_content(self) -> None:
        for kind in ("templates/x.j2", "files/x.conf", "defaults/main.yml", "vars/main.yml"):
            with self.subTest(kind=kind):
                self.assertEqual(CONTENT, _cls([f"ansible/roles/website_app1/{kind}"]))


class ProofClass(unittest.TestCase):
    def test_tasks_handlers_meta_and_library_of_a_role_not_on_the_list_are_proof(self) -> None:
        for kind in ("tasks/main.yml", "handlers/main.yml", "meta/main.yml", "library/m.py"):
            with self.subTest(kind=kind):
                self.assertEqual(PROOF, _cls([f"ansible/roles/website_app1/{kind}"]))

    def test_a_new_role_is_proof_even_in_its_templates(self) -> None:
        self.assertEqual(PROOF, _cls(["ansible/roles/brand_new/templates/x.j2"], roles=frozenset()))

    def test_playbooks_inventories_patterns_and_owner_values_are_proof(self) -> None:
        for path in (
            "ansible/playbooks/app1.yml",
            "ansible/inventories/production/hosts.yml",
            "ansible/patterns/x.yml",
            "ansible/owner_vars/ops1.yml",
        ):
            with self.subTest(path=path):
                self.assertEqual(PROOF, _cls([path]))

    def test_an_installed_tool_is_proof(self) -> None:
        self.assertEqual(PROOF, _cls(["ansible/tools/host_look.py"]))


class UnprovableClass(unittest.TestCase):
    def test_a_lock_out_role_is_unprovable_whatever_the_path(self) -> None:
        found = verdict(["ansible/roles/ci_jump/defaults/main.yml"], REAL, ON_DISK).findings
        self.assertEqual(["lock-out role ci_jump"], [f.rule for f in found])

    def test_a_data_role_is_unprovable_whatever_the_path(self) -> None:
        self.assertEqual(UNPROVABLE, _cls(["ansible/roles/backup_worker/templates/x.j2"]))

    def test_a_container_unexercisable_role_is_unprovable_whatever_the_path(self) -> None:
        self.assertEqual(UNPROVABLE, _cls(["ansible/roles/tenant_compose/tasks/main.yml"]))

    def test_the_signer_include_and_the_trust_tree_are_unprovable(self) -> None:
        self.assertEqual(UNPROVABLE, _cls(["ansible/playbooks/includes/require_signers.yml"]))
        self.assertEqual(UNPROVABLE, _cls(["ansible/trust/app1.yml"]))

    def test_the_trigger_program_is_unprovable(self) -> None:
        self.assertEqual(UNPROVABLE, _cls(["ansible/roles/pull_trigger/files/pull_trigger.py"]))

    def test_a_delivery_or_release_workflow_is_unprovable(self) -> None:
        self.assertEqual(UNPROVABLE, _cls([".github/workflows/publish-edge-caddy.yml"]))
        self.assertEqual(UNPROVABLE, _cls([".github/workflows/ansible-delivery.yml"]))

    def test_the_list_and_its_check_are_unprovable(self) -> None:
        self.assertEqual(UNPROVABLE, _cls(["ansible/checks/risk_class.json"]))
        self.assertEqual(UNPROVABLE, _cls(["ansible/checks/risk_class.py"]))

    def test_a_path_inside_ansible_of_unknown_kind_is_unprovable(self) -> None:
        self.assertEqual(UNPROVABLE, _cls(["ansible/unknown_dir/x.yml"]))
        self.assertEqual(UNPROVABLE, _cls(["ansible/service_register.yml"]))

    def test_a_malformed_path_is_never_dropped(self) -> None:
        self.assertEqual(UNPROVABLE, _cls(["docs/../ansible/x.md"]))
        for path in ("/etc/passwd", "../x", "a//b", "ansible/roles/a/../x", "", "a\\b"):
            with self.subTest(path=path):
                self.assertEqual(UNPROVABLE, _cls([path]))

    def test_a_role_file_of_no_known_kind_is_unprovable(self) -> None:
        self.assertEqual(UNPROVABLE, _cls(["ansible/roles/website_app1/pyproject.toml"]))
        self.assertEqual(UNPROVABLE, _cls(["ansible/roles/website_app1/x/y.yml"]))


class Severity(unittest.TestCase):
    def test_the_most_severe_class_present_decides_the_range(self) -> None:
        cases = [
            (["docs/x.md"], EMPTY),
            (["docs/x.md", "ansible/roles/website_app1/templates/a.j2"], CONTENT),
            (
                [
                    "ansible/roles/website_app1/templates/a.j2",
                    "ansible/roles/website_app1/tasks/t.yml",
                ],
                PROOF,
            ),
            (["ansible/roles/website_app1/tasks/t.yml", "ansible/playbooks/app1.yml"], PROOF),
            (
                [
                    "ansible/roles/website_app1/templates/a.j2",
                    "ansible/playbooks/includes/require_signers.yml",
                ],
                UNPROVABLE,
            ),
            (
                ["ansible/roles/website_app1/tasks/t.yml", "ansible/checks/risk_class.json"],
                UNPROVABLE,
            ),
        ]
        for paths, expected in cases:
            with self.subTest(paths=paths):
                self.assertEqual(expected, _cls(paths))

    def test_each_class_boundary_is_a_distinct_class(self) -> None:
        self.assertEqual(EMPTY, _cls(["docs/a.md"]))
        self.assertEqual(CONTENT, _cls(["ansible/roles/website_app1/vars/a.yml"]))
        self.assertEqual(PROOF, _cls(["ansible/roles/website_app1/handlers/a.yml"]))
        self.assertEqual(UNPROVABLE, _cls(["ansible/roles/ci_jump/vars/a.yml"]))


class Attribution(unittest.TestCase):
    """A path outside ansible/ takes the class of the role or playbook that reads it."""

    REPO = frozenset({"hetzner/monitoring/stack/x.yml", "hetzner/other.ts", "mail/y.sh"})

    def _outside(self, files: dict[str, str], repo: frozenset[str] = REPO) -> Outside:
        with _tree(files) as root:
            return build_outside(root, REAL, repo, ON_DISK)

    def test_a_template_that_reads_an_outside_file_makes_it_content(self) -> None:
        text = "src: '{{ playbook_dir }}/../../../hetzner/monitoring/stack/x.yml'\n"
        outside = self._outside({"ansible/roles/website_app1/templates/t.j2": text})
        self.assertEqual(
            CONTENT, verdict(["hetzner/monitoring/stack/x.yml"], REAL, ON_DISK, outside).cls
        )

    def test_a_task_that_copies_an_outside_file_makes_it_content(self) -> None:
        text = "- name: copy\n  ansible.builtin.copy:\n    src: hetzner/monitoring/stack/x.yml\n"
        outside = self._outside({"ansible/roles/website_app1/tasks/main.yml": text})
        self.assertEqual(
            CONTENT, verdict(["hetzner/monitoring/stack/x.yml"], REAL, ON_DISK, outside).cls
        )

    def test_a_task_that_only_reads_an_outside_file_makes_it_proof(self) -> None:
        text = "- name: check\n  ansible.builtin.shell: cat hetzner/other.ts\n"
        outside = self._outside({"ansible/roles/website_app1/tasks/main.yml": text})
        self.assertEqual(PROOF, verdict(["hetzner/other.ts"], REAL, ON_DISK, outside).cls)

    def test_a_locked_role_that_reads_an_outside_file_makes_it_unprovable(self) -> None:
        text = "src: hetzner/other.ts\n"
        outside = self._outside({"ansible/roles/ci_jump/templates/t.j2": text})
        self.assertEqual(UNPROVABLE, verdict(["hetzner/other.ts"], REAL, ON_DISK, outside).cls)

    def test_an_outside_file_nothing_under_ansible_reads_is_empty(self) -> None:
        outside = self._outside({"ansible/roles/website_app1/tasks/main.yml": "name: x\n"})
        self.assertEqual(EMPTY, verdict(["mail/y.sh"], REAL, ON_DISK, outside).cls)

    def test_an_unresolvable_reference_makes_its_role_proof(self) -> None:
        text = "src: hetzner/missing.yml\n"
        files = {
            "ansible/roles/website_app1/tasks/main.yml": text,
            "ansible/roles/website_app1/templates/t.j2": "x\n",
        }
        outside = self._outside(files)
        self.assertEqual(
            PROOF,
            verdict(["ansible/roles/website_app1/templates/t.j2"], REAL, ON_DISK, outside).cls,
        )


class ContainerModules(unittest.TestCase):
    def test_every_role_that_uses_a_container_unexercisable_module_is_on_the_list(self) -> None:
        self.assertEqual([], unlisted_container_users(REPO_ROOT, REAL))

    def test_a_sysctl_task_in_an_unlisted_role_is_a_problem_naming_the_role(self) -> None:
        text = "- name: x\n  ansible.posix.sysctl:\n    name: net.ipv4.ip_forward\n"
        with _tree({"ansible/roles/website_app1/tasks/main.yml": text}) as root:
            problems = unlisted_container_users(root, REAL)
            self.assertEqual(["website_app1 uses sysctl and is not on the list"], problems)

    def test_an_iptables_argv_and_a_templated_iptables_command_are_found(self) -> None:
        argv = "- name: a\n  ansible.builtin.command:\n    argv: [iptables, -S]\n"
        templated = "- name: b\n  ansible.builtin.command:\n    argv: ['{{ site_iptables }}', -S]\n"
        with _tree({"ansible/roles/website_app1/tasks/a.yml": argv}) as root:
            self.assertEqual(1, len(unlisted_container_users(root, REAL)))
        with _tree({"ansible/roles/website_app1/tasks/b.yml": templated}) as root:
            self.assertEqual(1, len(unlisted_container_users(root, REAL)))

    def test_a_command_line_in_a_comment_is_not_read(self) -> None:
        text = "# - name: x\n#   ansible.posix.sysctl:\n- name: y\n  debug: {msg: ok}\n"
        with _tree({"ansible/roles/website_app1/tasks/main.yml": text}) as root:
            self.assertEqual([], unlisted_container_users(root, REAL))


class ToolReferences(unittest.TestCase):
    def test_every_reference_a_role_or_playbook_makes_into_ansible_tools_is_listed(self) -> None:
        self.assertEqual([], tool_reference_problems(REPO_ROOT, REAL))

    def test_the_scan_finds_the_known_installs(self) -> None:
        names = {ref.target for ref in tool_references(REPO_ROOT, REAL)}
        self.assertLessEqual(
            {"ansible/tools/host_look.py", "ansible/tools/seed_host_inputs.py"}, names
        )

    def test_a_reference_to_an_unlisted_file_is_a_problem_naming_it(self) -> None:
        text = "src: '{{ role_path }}/../../tools/extra.py'\n"
        with _tree({"ansible/roles/a/tasks/main.yml": text}) as root:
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
        files = {
            "ansible/roles/a/tasks/main.yml": text,
            "ansible/roles/a/tests/x.yml": "ansible/tools/\n",
        }
        with _tree(files) as root:
            self.assertEqual([], tool_reference_problems(root, REAL))

    def test_a_word_that_is_not_a_path_is_not_a_reference(self) -> None:
        with _tree({"ansible/roles/a/tasks/main.yml": "name: install tools\n"}) as root:
            self.assertEqual([], tool_reference_problems(root, REAL))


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
            load_rules(json.dumps({**json.loads(LIST_TEXT), "schema": 3}))

    def test_a_missing_role_list_is_refused(self) -> None:
        document = json.loads(LIST_TEXT)
        del document["data_roles"]
        with self.assertRaises(ListError):
            load_rules(json.dumps(document))

    def test_an_empty_role_list_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules(json.dumps({**json.loads(LIST_TEXT), "lock_out_roles": []}))

    def test_an_empty_container_list_is_refused(self) -> None:
        with self.assertRaises(ListError):
            load_rules(json.dumps({**json.loads(LIST_TEXT), "container_unexercisable_roles": []}))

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
                json.dumps({**json.loads(LIST_TEXT), "unprovable_prefixes": [{"prefix": "x/"}]})
            )

    def test_a_missing_not_host_reaching_section_is_refused(self) -> None:
        document = json.loads(LIST_TEXT)
        del document["not_host_reaching"]
        with self.assertRaises(ListError):
            load_rules(json.dumps(document))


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

    def test_a_content_range_prints_content_and_the_path_that_decided_it(self) -> None:
        newer = self.repo.commit({"ansible/roles/website_app1/templates/b.j2": "b"})
        code, lines = _run(self.repo.root, self.base, newer)
        self.assertEqual(0, code)
        self.assertEqual(CONTENT, lines[0])
        self.assertIn(
            "  content  ansible/roles/website_app1/templates/b.j2  "
            "templates of role website_app1, not on the list",
            lines,
        )

    def test_a_docs_only_range_prints_empty_and_exits_zero(self) -> None:
        newer = self.repo.commit({"docs/x.md": "x"})
        self.assertEqual((0, [EMPTY]), _run(self.repo.root, self.base, newer))

    def test_a_rename_out_of_a_content_directory_counts_both_paths(self) -> None:
        older = self.repo.commit({"ansible/roles/website_app1/templates/c.j2": "c"})
        newer = self.repo.commit(
            {
                "ansible/roles/website_app1/templates/c.j2": None,
                "ansible/roles/website_app1/tasks/c.yml": "c",
            }
        )
        code, lines = _run(self.repo.root, older, newer)
        self.assertEqual(0, code)
        self.assertEqual(PROOF, lines[0])
        self.assertIn("ansible/roles/website_app1/tasks/c.yml", "\n".join(lines))

    def test_a_deleted_lock_out_file_is_unprovable_naming_the_path(self) -> None:
        older = self.repo.commit({"ansible/roles/ci_jump/defaults/main.yml": "x"})
        newer = self.repo.commit({"ansible/roles/ci_jump/defaults/main.yml": None})
        code, lines = _run(self.repo.root, older, newer)
        self.assertEqual(UNPROVABLE, lines[0])
        self.assertIn(
            "  unprovable  ansible/roles/ci_jump/defaults/main.yml  lock-out role ci_jump", lines
        )
        self.assertEqual(0, code)

    def test_a_bad_revision_is_unprovable_with_a_git_error(self) -> None:
        code, lines = _run(self.repo.root, "0" * 40, self.base)
        self.assertEqual(0, code)
        self.assertEqual(UNPROVABLE, lines[0])
        self.assertIn("git error", "\n".join(lines))

    def test_a_list_missing_from_the_checkout_is_unprovable(self) -> None:
        newer = self.repo.commit({"ansible/roles/website_app1/templates/d.j2": "d"})
        (self.repo.root / LIST_PATH).unlink()
        _code, lines = _run(self.repo.root, self.base, newer)
        self.assertEqual(UNPROVABLE, lines[0])
        self.assertIn("unreadable list", "\n".join(lines))

    def test_a_malformed_list_in_the_checkout_is_unprovable(self) -> None:
        newer = self.repo.commit({"ansible/roles/website_app1/templates/d.j2": "d"})
        (self.repo.root / LIST_PATH).write_text("", encoding="utf-8")
        _code, lines = _run(self.repo.root, self.base, newer)
        self.assertEqual(UNPROVABLE, lines[0])

    def test_the_wrong_number_of_arguments_prints_unprovable_and_exits_two(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = main(["only-one"], repo=self.repo.root)
        self.assertEqual(2, code)
        self.assertEqual(UNPROVABLE, out.getvalue().splitlines()[0])


if __name__ == "__main__":
    unittest.main()
