# docs-lint-disable-next-line DL009 ruff rule codes, not ticket ids
# ruff: noqa: S101, D102, S603, S607, TRY003, ANN401
"""Tests for the reach of a skipped role: which changed paths a release pair can reach it by.

Each way a path can reach a skipped role is built on a small throwaway git repository, changed in
one commit, and read twice: by `skipped_reach` and through the harness's own `Runner`. Every
mechanism has a sabotage test: the same check runs with the mechanism broken and must be red,
and the red names what read as clean. An applied role changed the same ways must not be refused.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from collections.abc import Callable, Mapping
from pathlib import Path
from unittest import mock

import host_roundtrip as rt
import skipped_reach as sr

PLAYBOOK = "\n".join(
    [
        "---",
        "- name: A host",
        "  hosts: all",
        "  vars:",
        "    enrolled_host: demo",
        "    play_wide_flag: 1",
        "  vars_files:",
        "    - '{{ playbook_dir }}/../owner_vars/demo.yml'",
        "  roles:",
        "    - role: ../roles/alpha # noqa: role-name[path]",
        "      vars:",
        "        alpha_x: 1",
        "    - role: ../roles/skipme # noqa: role-name[path]",
        "      vars:",
        "        skipme_x: 1",
        "    - role: ../roles/other # noqa: role-name[path]",
        "",
    ]
)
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
        done = subprocess.run(
            ["git", "-C", str(self.path), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
             "-c", "commit.gpgsign=false", *argv],
            capture_output=True, text=True, check=True,
        )  # fmt: skip
        return done.stdout.strip()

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
    def check_reads_as(self, what: str, edits: Mapping[str, str | None], path: str) -> None:
        """The edit must read `skipme via PATH`, both directly and through the harness."""
        repo = Repo()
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

        def no_directory(snaps: object, texts: Mapping[str, str], role: str) -> dict[str, str]:
            found = real(snaps, texts, role)  # type: ignore[arg-type]
            del found[f"ansible/roles/{role}"]
            return found

        self.red(
            "role_prefixes",
            no_directory,
            reach.check_directory_change,
            "fail-open: a change inside",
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
        texts = sr.read_blobs(
            rt.REPO_ROOT,
            [sha for _, sha in sr.role_payload(self.snap, "edge_stack")],
            None,
        )
        prefixes = sr.role_prefixes([self.snap], texts, "edge_stack")
        self.assertIn("hetzner/edge/stack", prefixes)
        self.assertTrue(sr.in_prefixes("hetzner/edge/stack/Caddyfile", prefixes))
        self.assertFalse(sr.in_prefixes("ansible/roles/host_baseline/tasks/main.yml", prefixes))

    def test_a_pattern_a_role_names_is_in_its_reach_on_the_real_tree(self) -> None:
        names = [
            role
            for role in sorted(
                {p.split("/")[2] for p in self.snap.entries if p.startswith("ansible/roles/")}
            )
            if any(
                prefix.startswith("ansible/patterns/")
                for prefix in sr.role_prefixes(
                    [self.snap],
                    sr.read_blobs(
                        rt.REPO_ROOT, [sha for _, sha in sr.role_payload(self.snap, role)], None
                    ),
                    role,
                )
            )
        ]
        self.assertTrue(names, "no role reaches a pattern on the real tree: the scan reads nothing")


if __name__ == "__main__":
    unittest.main()
