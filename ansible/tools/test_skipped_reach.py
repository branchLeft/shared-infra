"""Tests for the reach of a skipped role: which changed paths a release pair can reach it by.

Each way a path can reach a skipped role is built on a small throwaway git repository, changed in
one commit, and read twice: by `skipped_reach` and through the harness's own `Runner`. Every
mechanism has a sabotage test: the same check runs with the mechanism broken and must be red,
and the red names what read as clean. An applied role changed the same ways must not be refused.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from unittest import mock

import host_roundtrip as rt
import skipped_reach as sr

ENTRIES = {
    "alpha": ["    - role: ../roles/alpha", "      vars:", "        alpha_x: 1"],
    "skipme": ["    - role: ../roles/skipme", "      vars:", "        skipme_x: 1"],
    "other": ["    - role: ../roles/other"],
}


def playbook(order: tuple[str, ...] = ("alpha", "skipme", "other"), play_extra: str = "") -> str:
    """The host playbook: the play's keys, then the roles in this order."""
    head = [
        "---",
        "- name: A host",
        "  hosts: all",
        "  vars:",
        "    enrolled_host: demo",
        "    play_wide_flag: 1",
        "  vars_files:",
        "    - '{{ playbook_dir }}/../owner_vars/demo.yml'",
    ]
    extra = [play_extra] if play_extra else []
    lines = [*head, *extra, "  roles:", *(line for name in order for line in ENTRIES[name]), ""]
    return "\n".join(lines)


PLAYBOOK = playbook()
PULLER = "- ansible.builtin.include_role:\n    name: skipme\n"
FILES = {
    "ansible/playbooks/demo.yml": PLAYBOOK,
    "ansible/owner_vars/demo.yml": "named_by_skipme: a\nunnamed_by_skipme: a\nalpha_key: a\n",
    "ansible/roles/alpha/tasks/main.yml": "- debug: msg={{ alpha_key }}\n",
    "ansible/roles/other/tasks/main.yml": "- debug: msg=x\n",
    "ansible/roles/skipme/tasks/main.yml": (
        "- debug: msg={{ named_by_skipme }}{{ play_wide_flag }}\n"
        "- ansible.builtin.template:\n"
        "    src: '{{ role_path }}/../../patterns/compose_stack/templates/compose.yaml.j2'\n"
        "    dest: /etc/x\n"
    ),
    "ansible/roles/skipme/README.md": "notes\n",
    "ansible/roles/skipme/tasks/notes.yml": "# see ansible/patterns/unrelated/x.j2\n- debug: x\n",
    "ansible/roles/skipme/tasks/pull.yml": (
        "- ansible.builtin.include_role:\n"
        "    name: helper\n"
        "- block:\n"
        "    - ansible.builtin.import_role:\n"
        "        name: helper2\n"
    ),
    "ansible/roles/skipme/meta/main.yml": (
        "dependencies:\n  - role: branchleft.helper3\n  - helper4\n"
    ),
    "ansible/roles/helper/tasks/main.yml": "- debug: x\n",
    "ansible/roles/helper/tasks/more.yml": "- ansible.builtin.include_role: {name: deep}\n",
    "ansible/roles/deep/tasks/main.yml": "- debug: x\n",
    "ansible/roles/helper2/tasks/main.yml": "- debug: x\n",
    "ansible/roles/helper3/tasks/main.yml": "- debug: x\n",
    "ansible/roles/helper4/tasks/main.yml": "- debug: x\n",
    "ansible/roles/puller/tasks/main.yml": PULLER,
    "ansible/library/mod.py": "a\n",
    "ansible/playbooks/filter_plugins/f.py": "a\n",
    "ansible/patterns/compose_stack/templates/compose.yaml.j2": "a\n",
    "ansible/patterns/unrelated/x.j2": "a\n",
    "hetzner/edge/stack/Caddyfile": "a\n",
    "hetzner/shared/conf/site": "a\n",
    "hetzner/other/file": "a\n",
}
# Links as the real tree holds them: a role's `files/stack` leads out of the role, and the
# directory it leads to holds a link of its own.
LINKS = {
    "ansible/roles/skipme/files/stack": "../../../../hetzner/edge/stack",
    "hetzner/edge/stack/extra": "../../shared/conf",
    "ansible/roles/skipme/files/late": "../../../../hetzner/late/dir",
    "ansible/roles/skipme/files/gone": "../../../../hetzner/gone/dir",
    "ansible/roles/other/files/stack": "../../../../hetzner/other",
}
LATE = "hetzner/late/dir/new"
GONE = "hetzner/gone/dir/old"


class Repo:
    """A throwaway repository with the layout above and a helper to commit a change."""

    def __init__(self, files: Mapping[str, str] | None = None) -> None:
        self.path = Path(tempfile.mkdtemp())
        self.git("init", "-q")
        for name, text in {**FILES, GONE: "a\n", **(files or {})}.items():
            self.write(name, text)
        for link, target in LINKS.items():
            self.link(link, target)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "older")
        self.older = self.git("rev-parse", "HEAD")

    def git(self, *argv: str) -> str:
        out = sr.git(
            self.path, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
            "-c", "commit.gpgsign=false", *argv,
        )  # fmt: skip
        return out.decode("utf-8").strip()

    def write(self, name: str, text: str) -> None:
        target = self.path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    def link(self, name: str, target: str) -> None:
        where = self.path / name
        where.parent.mkdir(parents=True, exist_ok=True)
        where.unlink(missing_ok=True)
        os.symlink(target, where)

    def change(self, edits: Mapping[str, str | None]) -> str:
        """Commit the edits (None deletes the file) and return the new commit."""
        for name, text in edits.items():
            if text is None:
                (self.path / name).unlink()
            else:
                self.write(name, text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "newer")
        return self.git("rev-parse", "HEAD")

    def reached(self, newer: str, roles: set[str] | None = None) -> list[str]:
        found = sr.skipped_reach(self.path, "demo", roles or {"skipme"}, self.older, newer)
        return [reached.line() for reached in found]

    def through_runner(self, newer: str) -> list[str]:
        """The same question asked the way the harness asks it."""
        scenario = rt.Scenario("demo", {"skipme": "needs a kernel"}, {}, None, {}, ())
        older_tree, newer_tree = rt.Tree(self.older, self.path), rt.Tree(newer, self.path)
        runner = rt.Runner(
            mock.create_autospec(rt.Engine, instance=True),
            scenario,
            older_tree,
            newer_tree,
            Path(tempfile.mkdtemp()),
            os.environ,
        )
        return runner.skipped_role_changes()


class ReachTest(unittest.TestCase):
    def check_reads_as(
        self,
        what: str,
        edits: Mapping[str, str | None],
        path: str,
        files: Mapping[str, str] | None = None,
    ) -> None:
        """The edit must read `skipme via PATH`, both directly and through the harness."""
        repo = Repo(files)
        newer = repo.change(edits)
        expected = [f"skipme via {path}"]
        for found in (repo.reached(newer), repo.through_runner(newer)):
            if found != expected:
                self.fail(f"fail-open: {what} read as {found}, wanted {expected}")

    def check_symlink_target_change(self) -> None:
        self.check_reads_as(
            "a change under a skipped role's symlink target",
            {"hetzner/edge/stack/Caddyfile": "b\n"},
            "hetzner/edge/stack/Caddyfile",
        )

    def check_link_to_link(self) -> None:
        self.check_reads_as(
            "a change under the target of a link held in a linked directory",
            {"hetzner/shared/conf/site": "b\n"},
            "hetzner/shared/conf/site",
        )

    def check_target_added_by_the_newer_commit(self) -> None:
        self.check_reads_as(
            "a file added under a link target that did not exist at the older commit",
            {LATE: "a\n"},
            LATE,
        )

    def check_target_removed_by_the_newer_commit(self) -> None:
        self.check_reads_as(
            "a file removed from a link target that does not exist at the newer commit",
            {GONE: None},
            GONE,
        )

    def check_pattern_edit(self) -> None:
        self.check_reads_as(
            "an edit to a pattern the skipped role names",
            {"ansible/patterns/compose_stack/templates/compose.yaml.j2": "b\n"},
            "ansible/patterns/compose_stack/templates/compose.yaml.j2",
        )

    def check_entry_vars_edit(self) -> None:
        self.check_reads_as(
            "an edit to the vars: of the skipped role's playbook entry",
            {"ansible/playbooks/demo.yml": PLAYBOOK.replace("skipme_x: 1", "skipme_x: 2")},
            "ansible/playbooks/demo.yml",
        )

    def check_vars_file_key_change(self) -> None:
        self.check_reads_as(
            "a changed key of a vars file that the skipped role names",
            {"ansible/owner_vars/demo.yml": "named_by_skipme: b\nunnamed_by_skipme: a\n"},
            "ansible/owner_vars/demo.yml",
        )

    def check_play_level_var_change(self) -> None:
        self.check_reads_as(
            "a changed play-level var that the skipped role names",
            {
                "ansible/playbooks/demo.yml": PLAYBOOK.replace(
                    "play_wide_flag: 1", "play_wide_flag: 2"
                )
            },
            "ansible/playbooks/demo.yml",
        )

    def check_play_key_change_not_named(self) -> None:
        self.check_reads_as(
            "a changed play-level var that no skipped role names",
            {
                "ansible/playbooks/demo.yml": PLAYBOOK.replace(
                    "enrolled_host: demo", "enrolled_host: b"
                )
            },
            "ansible/playbooks/demo.yml",
        )

    def check_play_environment_change(self) -> None:
        self.check_reads_as(
            "a play-level become added to the play",
            {"ansible/playbooks/demo.yml": playbook(play_extra="  become: true")},
            "ansible/playbooks/demo.yml",
        )

    def check_vars_files_list_change(self) -> None:
        self.check_reads_as(
            "a file added to the play's vars_files",
            {
                "ansible/playbooks/demo.yml": playbook().replace(
                    "demo.yml'\n", "demo.yml'\n    - '{{ playbook_dir }}/../owner_vars/extra.yml'\n"
                )
            },
            "ansible/playbooks/demo.yml",
        )

    def check_role_order_change(self) -> None:
        self.check_reads_as(
            "a role moved from after the skipped role to before it",
            {"ansible/playbooks/demo.yml": playbook(("alpha", "other", "skipme"))},
            "ansible/playbooks/demo.yml",
        )

    def check_role_added_before(self) -> None:
        extra = playbook().replace(
            "    - role: ../roles/alpha\n",
            "    - role: ../roles/helper\n    - role: ../roles/alpha\n",
        )
        self.check_reads_as(
            "a role added ahead of the skipped role",
            {"ansible/playbooks/demo.yml": extra},
            "ansible/playbooks/demo.yml",
        )

    def check_included_role_change(self) -> None:
        self.check_reads_as(
            "a change to a role the skipped role includes by name",
            {"ansible/roles/helper/tasks/main.yml": "- debug: y\n"},
            "ansible/roles/helper/tasks/main.yml",
        )

    def check_imported_role_change(self) -> None:
        self.check_reads_as(
            "a change to a role the skipped role imports by name",
            {"ansible/roles/helper2/tasks/main.yml": "- debug: y\n"},
            "ansible/roles/helper2/tasks/main.yml",
        )

    def check_dependency_change(self) -> None:
        for dependency in ("helper3", "helper4"):
            self.check_reads_as(
                f"a change to {dependency}, a dependency in the skipped role's meta",
                {f"ansible/roles/{dependency}/tasks/main.yml": "- debug: y\n"},
                f"ansible/roles/{dependency}/tasks/main.yml",
            )

    def check_second_order_include_change(self) -> None:
        self.check_reads_as(
            "a change to a role that a role the skipped role includes, includes",
            {"ansible/roles/deep/tasks/main.yml": "- debug: y\n"},
            "ansible/roles/deep/tasks/main.yml",
        )

    def check_pulling_role_change(self) -> None:
        self.check_reads_as(
            "a change to a role that includes the skipped role",
            {"ansible/roles/puller/tasks/main.yml": PULLER + "- debug: y\n"},
            "ansible/roles/puller/tasks/main.yml",
        )

    def check_dynamic_include_change(self) -> None:
        template = "- ansible.builtin.include_role:\n    name: '{{ which }}'\n"
        broken = "- ansible.builtin.include_role: [\n"
        for text in (template, broken):
            self.check_reads_as(
                "a change to any role when the skipped role includes one it cannot name",
                {"ansible/roles/other/tasks/main.yml": "- debug: y\n"},
                "ansible/roles/other/tasks/main.yml",
                {"ansible/roles/skipme/tasks/dyn.yml": text},
            )

    def check_shared_plugin_change(self) -> None:
        for path in ("ansible/library/mod.py", "ansible/playbooks/filter_plugins/f.py"):
            self.check_reads_as(
                "a change to a module or plugin directory every role can load from",
                {path: "b\n"},
                path,
            )

    def check_directory_change(self) -> None:
        self.check_reads_as(
            "a change inside the skipped role's own directory",
            {"ansible/roles/skipme/tasks/main.yml": "- debug: msg=y\n"},
            "ansible/roles/skipme/tasks/main.yml",
        )

    def check_an_applied_role_is_not_refused(self) -> None:
        repo = Repo()
        newer = repo.change(
            {
                "ansible/roles/other/tasks/main.yml": "- debug: msg=changed\n",
                "ansible/roles/alpha/tasks/main.yml": "- debug: msg=changed\n",
                "ansible/playbooks/demo.yml": PLAYBOOK.replace("alpha_x: 1", "alpha_x: 2"),
                "ansible/owner_vars/demo.yml": "named_by_skipme: a\nalpha_key: b\n",
                "hetzner/other/file": "b\n",
                "ansible/patterns/unrelated/x.j2": "b\n",
            }
        )
        for found in (repo.reached(newer), repo.through_runner(newer)):
            if found:
                self.fail(f"refused: a change no skipped role is reached by read as {found}")

    def test_a_change_under_a_symlink_target_is_not_proven(self) -> None:
        self.check_symlink_target_change()

    def test_a_change_under_a_link_inside_a_linked_directory_is_not_proven(self) -> None:
        self.check_link_to_link()

    def test_links_are_resolved_at_both_commits(self) -> None:
        self.check_target_added_by_the_newer_commit()
        self.check_target_removed_by_the_newer_commit()

    def test_an_edit_to_a_pattern_the_role_names_is_not_proven(self) -> None:
        self.check_pattern_edit()

    def test_an_edit_to_the_entry_vars_is_not_proven(self) -> None:
        self.check_entry_vars_edit()

    def test_a_changed_vars_file_key_the_role_names_is_not_proven(self) -> None:
        self.check_vars_file_key_change()

    def test_a_changed_play_level_var_the_role_names_is_not_proven(self) -> None:
        self.check_play_level_var_change()

    def test_a_changed_play_var_no_role_names_is_not_proven(self) -> None:
        self.check_play_key_change_not_named()

    def test_a_changed_play_level_key_is_not_proven(self) -> None:
        self.check_play_environment_change()

    def test_a_change_to_the_vars_files_list_is_not_proven(self) -> None:
        self.check_vars_files_list_change()

    def test_a_role_moved_around_the_skipped_role_is_not_proven(self) -> None:
        self.check_role_order_change()

    def test_a_role_added_ahead_of_the_skipped_role_is_not_proven(self) -> None:
        self.check_role_added_before()

    def test_a_role_the_skipped_role_includes_or_imports_by_name_is_not_proven(self) -> None:
        self.check_included_role_change()
        self.check_imported_role_change()

    def test_a_dependency_in_the_skipped_roles_meta_is_not_proven(self) -> None:
        self.check_dependency_change()

    def test_a_role_included_by_an_included_role_is_not_proven(self) -> None:
        self.check_second_order_include_change()

    def test_a_role_that_includes_the_skipped_role_is_not_proven(self) -> None:
        self.check_pulling_role_change()

    def test_an_include_that_cannot_be_named_reaches_every_role(self) -> None:
        self.check_dynamic_include_change()

    def test_a_shared_module_or_plugin_directory_is_not_proven(self) -> None:
        self.check_shared_plugin_change()

    def test_a_role_that_pulls_in_nothing_the_skipped_role_uses_is_not_refused(self) -> None:
        repo = Repo()
        newer = repo.change({"ansible/roles/other/tasks/main.yml": "- debug: y\n"})
        self.assertEqual(repo.reached(newer), [])

    def test_a_change_in_the_role_directory_is_not_proven(self) -> None:
        self.check_directory_change()

    def test_an_applied_role_is_not_refused(self) -> None:
        self.check_an_applied_role_is_not_refused()

    def test_a_vars_file_key_the_role_does_not_name_is_not_refused(self) -> None:
        repo = Repo()
        newer = repo.change(
            {"ansible/owner_vars/demo.yml": "named_by_skipme: a\nunnamed_by_skipme: b\n"}
        )
        self.assertEqual(repo.reached(newer), [])

    def test_an_unparseable_vars_file_is_not_read_as_unchanged(self) -> None:
        repo = Repo()
        newer = repo.change({"ansible/owner_vars/demo.yml": "- a\n- b\n"})
        self.assertEqual(repo.reached(newer), ["skipme via ansible/owner_vars/demo.yml"])

    def test_no_change_reaches_nothing(self) -> None:
        repo = Repo()
        self.assertEqual(repo.reached(repo.older), [])

    def test_a_bad_commit_is_an_error_not_no_change(self) -> None:
        repo = Repo()
        with self.assertRaisesRegex(sr.ReachError, "git diff failed"):
            sr.skipped_reach(repo.path, "demo", {"skipme"}, repo.older, "0" * 40)

    def test_a_missing_playbook_is_an_error_not_no_change(self) -> None:
        repo = Repo()
        newer = repo.change({"ansible/roles/other/tasks/main.yml": "b\n"})
        with self.assertRaisesRegex(sr.ReachError, "ansible/playbooks/nohost.yml is not in"):
            sr.skipped_reach(repo.path, "nohost", {"skipme"}, repo.older, newer)

    def test_a_name_that_is_not_a_role_is_refused(self) -> None:
        repo = Repo()
        with self.assertRaisesRegex(sr.ReachError, "not a role name"):
            sr.skipped_reach(repo.path, "demo", {"../x"}, repo.older, repo.older)

    def test_a_git_failure_in_the_harness_is_an_error_not_no_change(self) -> None:
        repo = Repo()
        newer = repo.change({"hetzner/edge/stack/Caddyfile": "b\n"})
        repo.older = "0" * 40
        with self.assertRaisesRegex(rt.RoundTripError, "cannot tell what the skipped roles"):
            repo.through_runner(newer)

    def test_the_harness_refusal_names_the_role_and_the_path(self) -> None:
        repo = Repo()
        newer = repo.change({"hetzner/edge/stack/Caddyfile": "b\n"})
        found = repo.through_runner(newer)
        self.assertEqual(
            "; ".join(f"release changes skipped role {c}" for c in found),
            "release changes skipped role skipme via hetzner/edge/stack/Caddyfile",
        )


class SabotageTest(unittest.TestCase):
    """Break each mechanism: the check that needs it must go red, naming what read as clean."""

    def red(self, name: str, replacement: object, check: Callable[[], None], what: str) -> None:
        with (
            mock.patch.object(sr, name, replacement),
            self.assertRaisesRegex(AssertionError, what),
        ):
            check()

    def test_sabotage_without_the_link_reader_a_symlink_target_change_is_red(self) -> None:
        reach = ReachTest()
        self.red(
            "link_prefixes",
            lambda *_: {},
            reach.check_symlink_target_change,
            "fail-open: a change under a skipped",
        )

    def test_sabotage_without_following_links_a_link_in_a_linked_directory_is_red(self) -> None:
        reach = ReachTest()
        self.red(
            "follow_links",
            lambda *_: None,
            reach.check_link_to_link,
            "fail-open: a change under the target of a link held",
        )

    def test_sabotage_reading_links_at_one_commit_only_is_red(self) -> None:
        reach = ReachTest()
        real = sr.link_prefixes
        with mock.patch.object(
            sr, "link_prefixes", lambda snaps, role: real(tuple(snaps)[1:], role)
        ):
            with self.assertRaisesRegex(AssertionError, "fail-open: a file removed"):
                reach.check_target_removed_by_the_newer_commit()
        with mock.patch.object(
            sr, "link_prefixes", lambda snaps, role: real(tuple(snaps)[:1], role)
        ):
            with self.assertRaisesRegex(AssertionError, "fail-open: a file added"):
                reach.check_target_added_by_the_newer_commit()

    def test_sabotage_without_the_reference_scan_a_pattern_edit_is_red(self) -> None:
        reach = ReachTest()
        self.red(
            "token_prefixes",
            lambda *_: {},
            reach.check_pattern_edit,
            "fail-open: an edit to a pattern",
        )

    def test_sabotage_without_the_entry_comparison_a_vars_edit_is_red(self) -> None:
        reach = ReachTest()
        self.red(
            "entry_reaches",
            lambda *_: False,
            reach.check_entry_vars_edit,
            "fail-open: an edit to the vars",
        )

    def test_sabotage_without_the_vars_file_keys_a_key_change_is_red(self) -> None:
        reach = ReachTest()
        self.red(
            "vars_reach",
            lambda *_: None,
            reach.check_vars_file_key_change,
            "fail-open: a changed key of a vars file",
        )

    def test_sabotage_without_the_play_vars_a_play_level_change_is_red(self) -> None:
        reach = ReachTest()
        self.red(
            "play_reaches",
            lambda *_: False,
            reach.check_play_level_var_change,
            "fail-open: a changed play-level var",
        )

    def test_sabotage_without_the_directory_a_role_change_is_red(self) -> None:
        reach = ReachTest()
        real = sr.role_prefixes

        def no_directory(
            snaps: Iterable[sr.Snapshot],
            texts: Mapping[str, str],
            role: str,
            graph: Mapping[str, set[str]],
        ) -> dict[str, str]:
            found = real(snaps, texts, role, graph)
            del found[f"ansible/roles/{role}"]
            return found

        self.red(
            "role_prefixes",
            no_directory,
            reach.check_directory_change,
            "fail-open: a change inside",
        )

    def test_sabotage_without_every_play_key_a_play_level_change_is_red(self) -> None:
        reach = ReachTest()
        for check, what in (
            (reach.check_play_key_change_not_named, "a changed play-level var that no skipped"),
            (reach.check_play_environment_change, "a play-level become"),
            (reach.check_vars_files_list_change, "a file added to the play's vars_files"),
        ):
            self.red("play_reaches", lambda *_: False, check, f"fail-open: {what}")

    def test_sabotage_without_the_role_order_a_move_is_red(self) -> None:
        reach = ReachTest()
        self.red(
            "order_reaches",
            lambda *_: False,
            reach.check_role_order_change,
            "fail-open: a role moved",
        )

    def test_sabotage_without_the_role_order_an_added_role_is_red(self) -> None:
        reach = ReachTest()
        self.red(
            "order_reaches",
            lambda *_: False,
            reach.check_role_added_before,
            "fail-open: a role added ahead",
        )

    def test_sabotage_without_reading_include_role_an_included_role_is_red(self) -> None:
        reach = ReachTest()
        self.red(
            "included_roles",
            lambda *_: set(),
            reach.check_included_role_change,
            "fail-open: a change to a role the skipped role includes",
        )

    def test_sabotage_without_reading_dependencies_a_dependency_is_red(self) -> None:
        reach = ReachTest()
        self.red(
            "dependency_roles",
            lambda *_: set(),
            reach.check_dependency_change,
            "fail-open: a change to helper3",
        )

    def test_sabotage_without_following_includes_a_second_order_include_is_red(self) -> None:
        reach = ReachTest()

        def one_step(graph: Mapping[str, set[str]], role: str) -> set[str]:
            return set(graph.get(role, ()))

        with mock.patch.object(sr, "pulled_in", one_step):
            with self.assertRaisesRegex(
                AssertionError, "fail-open: a change to a role that a role"
            ):
                reach.check_second_order_include_change()

    def test_sabotage_without_the_roles_that_pull_it_in_a_pulling_role_is_red(self) -> None:
        reach = ReachTest()
        self.red(
            "pulling",
            lambda *_: set(),
            reach.check_pulling_role_change,
            "fail-open: a change to a role that includes the skipped",
        )

    def test_sabotage_without_the_unnamed_include_every_role_is_red(self) -> None:
        reach = ReachTest()
        self.red(
            "expand_dynamic",
            lambda *_: set(),
            reach.check_dynamic_include_change,
            "fail-open: a change to any role when",
        )

    def test_sabotage_without_the_shared_directories_a_plugin_change_is_red(self) -> None:
        reach = ReachTest()
        self.red(
            "shared_prefixes",
            lambda: {},
            reach.check_shared_plugin_change,
            "fail-open: a change to a module or plugin directory",
        )

    def test_sabotage_a_reach_that_refuses_everything_fails_the_applied_role_case(self) -> None:
        reach = ReachTest()
        self.red(
            "reaching_prefix",
            lambda path, _: path,
            reach.check_an_applied_role_is_not_refused,
            "^refused: ",
        )


def real_head() -> str | None:
    """The full id of this repository's HEAD, or None when the tests do not run in a clone."""
    try:
        return sr.git(rt.REPO_ROOT, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    except sr.ReachError:
        return None


class RealTreeTest(unittest.TestCase):
    """The reach, held against the repository these tests run in."""

    def setUp(self) -> None:
        head = real_head()
        if head is None or not (rt.REPO_ROOT / "ansible" / "roles").is_dir():
            self.skipTest("not a clone of the repository")
        self.snap = sr.snapshot(rt.REPO_ROOT, head, None)

    def test_the_reach_holds_every_link_target_the_risk_check_reads(self) -> None:
        roles = sorted(
            {p.split("/")[2] for p in self.snap.entries if p.startswith("ansible/roles/")}
        )
        linked = 0
        for role in roles:
            expected = {
                link.target
                for link in self.snap.links
                if link.target is not None and link.path.startswith(f"ansible/roles/{role}/")
            }
            found = sr.link_prefixes([self.snap], role)
            self.assertEqual(set(found), expected, f"{role}: the reach and the risk check disagree")
            linked += len(expected)
        self.assertGreater(linked, 10, "no role link was read from the real tree")

    def test_a_link_out_of_the_edge_stack_role_reaches_the_edge_files(self) -> None:
        prefixes = self.prefixes("edge_stack")
        self.assertIn("hetzner/edge/stack", prefixes)
        self.assertTrue(sr.in_prefixes("hetzner/edge/stack/Caddyfile", prefixes))
        self.assertFalse(sr.in_prefixes("ansible/roles/host_baseline/tasks/main.yml", prefixes))

    def prefixes(self, role: str) -> dict[str, str]:
        """The reach of a role on the real tree, with the reference graph of every role."""
        shas = [sha for _, sha in sr.role_payload(self.snap, role)]
        shas += [sha for _role, _path, sha in sr.reference_files(self.snap)]
        texts = sr.read_blobs(rt.REPO_ROOT, shas, None)
        graph = sr.reference_graph([self.snap], texts)
        return sr.role_prefixes([self.snap], texts, role, graph)

    def test_a_pattern_a_role_names_is_in_its_reach_on_the_real_tree(self) -> None:
        roles = sorted(
            {p.split("/")[2] for p in self.snap.entries if p.startswith("ansible/roles/")}
        )
        names = [
            role
            for role in roles
            if any(prefix.startswith("ansible/patterns/") for prefix in self.prefixes(role))
        ]
        self.assertTrue(names, "no role reaches a pattern on the real tree: the scan reads nothing")


if __name__ == "__main__":
    unittest.main()
