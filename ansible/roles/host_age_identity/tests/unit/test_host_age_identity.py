"""Unit tests for the host's age identity: the switch, the once-only key and its no_log rules.

The role makes /etc/branchleft/host-age/identity.txt once and publishes only the public half
(README). These tests read the real YAML and hold the shape the behaviour depends on:

- the switch defaults to false and the role includes nothing while it is false
  (test_the_switch_defaults_off, test_the_include_is_gated);
- the identity is made only when it is absent, by age-keygen -pq -o with creates: on the same path
  (test_the_identity_is_made_once);
- no task writes the identity's content, so an identity already there stays byte-identical
  (test_no_task_writes_the_identity_content);
- the key tasks are no_log and diff: false, and only the public file is world-readable
  (test_key_tasks_are_no_log_and_public_only).

Sabotage, red and then green, is recorded in the pull request: set the switch true in defaults;
drop `creates:` or the `not exists` guard from the identity task; add `force: true` or a content
line to the identity file task; drop no_log from the public copy.
"""

import ast
import posixpath
import re
import subprocess  # noqa: S404
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from typing import cast

import yaml

Node = dict[str, object]

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks" / "_identity.yml"
MAIN = ROLE / "tasks" / "main.yml"
DEFAULTS = ROLE / "defaults" / "main.yml"
SWITCH = "host_age_identity_enabled"
COMMAND = "ansible.builtin.command"
FILE = "ansible.builtin.file"
COPY = "ansible.builtin.copy"


def load(path: Path) -> object:
    return cast(object, yaml.safe_load(path.read_text(encoding="utf-8")))


def task_list() -> list[Node]:
    document = load(TASKS)
    if not isinstance(document, list):
        message = f"{TASKS} is not a task list"
        raise TypeError(message)
    return cast(list[Node], document)


def named(name_part: str) -> Node:
    found = [task for task in task_list() if name_part in str(task.get("name", ""))]
    if len(found) != 1:
        message = f"expected one task named like {name_part!r}, found {len(found)}"
        raise AssertionError(message)
    return found[0]


class SwitchTests(unittest.TestCase):
    def test_the_switch_defaults_off(self) -> None:
        defaults = load(DEFAULTS)
        assert isinstance(defaults, dict)
        self.assertIs(cast(Node, defaults)[SWITCH], False)

    def test_the_include_is_gated(self) -> None:
        document = load(MAIN)
        assert isinstance(document, list)
        # The first task only sets the facts to "not judged"; everything else is in the gated block.
        self.assertEqual(len(document), 2)
        block = cast(Node, document[1])
        self.assertEqual(block["when"], f"{SWITCH} | bool")
        includes = [
            t["ansible.builtin.include_tasks"]
            for t in cast(list[Node], block["block"])
            if "ansible.builtin.include_tasks" in t
        ]
        self.assertEqual(includes, ["_identity.yml", "_sealed.yml"])


class IdentityTests(unittest.TestCase):
    def test_the_identity_is_made_only_when_absent(self) -> None:
        task = named("Make the identity once")
        command = cast(Node, task[COMMAND])
        argv = cast(list[str], command["argv"])
        self.assertEqual(argv[:3], ["age-keygen", "-pq", "-o"])
        self.assertEqual(command["creates"], "{{ host_age_identity_file }}")
        self.assertIn("not host_age_identity_before.stat.exists", cast(list[str], task["when"]))

    def test_the_identity_is_made_without_printing(self) -> None:
        task = named("Make the identity once")
        self.assertIs(task["no_log"], True)
        self.assertIs(task["diff"], False)

    def test_the_identity_is_made_once(self) -> None:
        make = named("Make the identity once")
        self.assertIn("creates", cast(Node, make[COMMAND]))
        before = named("Look for the identity before anything is made")
        self.assertEqual(before["register"], "host_age_identity_before")


class ExistingIdentityTests(unittest.TestCase):
    def test_no_task_writes_the_identity_content(self) -> None:
        for task in task_list():
            if "ansible.builtin.file" in task or FILE in task:
                args = cast(Node, task[FILE])
                self.assertNotIn("content", args)
                self.assertNotIn("src", args)
                self.assertNotEqual(args.get("state"), "touch")
            if COPY in task:
                self.assertNotIn(
                    "{{ host_age_identity_file }}",
                    str(cast(Node, task[COPY]).get("dest")),
                    task.get("name"),
                )
            if COMMAND in task:
                self.assertNotIn("stdin", cast(Node, task[COMMAND]))

    def test_the_mode_task_never_forces_a_write(self) -> None:
        mode = named("Keep the identity root-only")
        args = cast(Node, mode[FILE])
        self.assertEqual(args["state"], "file")
        self.assertNotIn("force", args)


class PublicHalfTests(unittest.TestCase):
    def test_key_tasks_are_no_log_and_public_only(self) -> None:
        for name_part in (
            "Make the identity once",
            "Keep the identity root-only",
            "Derive the public half",
            "Publish only the public half",
        ):
            with self.subTest(name_part):
                task = named(name_part)
                self.assertIs(task["no_log"], True)
                self.assertIs(task["diff"], False)

    def test_only_the_public_file_is_world_readable(self) -> None:
        publish = cast(Node, named("Publish only the public half")[COPY])
        self.assertEqual(publish["dest"], "{{ host_age_identity_public_file }}")
        self.assertEqual(publish["mode"], "0644")
        identity = cast(Node, named("Keep the identity root-only")[FILE])
        self.assertEqual(identity["mode"], "0600")
        directory = cast(Node, named("Make the directory of the identity")[FILE])
        self.assertEqual(directory["mode"], "0700")


class PublishedNewlineTests(unittest.TestCase):
    """The published public half is the key and exactly one real newline: 63 bytes, not 64."""

    def publish_content(self) -> str:
        content = cast(Node, named("Publish only the public half")[COPY])["content"]
        assert isinstance(content, str)
        return content

    def test_the_newline_is_a_real_newline_not_two_characters(self) -> None:
        content = self.publish_content()
        self.assertTrue(content.endswith("}}\n"), content)
        self.assertNotIn("\\n", content, "a literal backslash-n would publish two extra bytes")

    def test_verify_requires_the_key_and_one_newline_in_63_bytes(self) -> None:
        verify = (ROLE / "molecule" / "default" / "verify.yml").read_text(encoding="utf-8")
        self.assertIn("length in [63, 1960]", verify)
        self.assertIn("age1pq1[a-z0-9]{1952})\\n\\Z", verify)


class OrphanRefusalTests(unittest.TestCase):
    """A missing identity beside a published public half is refused before anything is made."""

    def test_the_refusal_comes_before_the_identity_is_made(self) -> None:
        names = [str(task.get("name", "")) for task in task_list()]
        refuse = next(i for i, n in enumerate(names) if "Refuse to make a new identity" in n)
        make = next(i for i, n in enumerate(names) if "Make the identity once" in n)
        self.assertLess(refuse, make)

    def test_the_refusal_is_an_assert_on_the_identity_and_the_public_half(self) -> None:
        refusal = named("Refuse to make a new identity")
        self.assertIn(
            "host_age_identity_before.stat.exists",
            str(cast(Node, refusal["ansible.builtin.assert"])["that"]),
        )
        self.assertIn(
            "host_age_identity_public_before.stat.exists",
            str(cast(Node, refusal["ansible.builtin.assert"])["that"]),
        )
        self.assertIn(
            "nothing was written", str(cast(Node, refusal["ansible.builtin.assert"])["fail_msg"])
        )

    def test_converge_runs_the_orphan_case_and_restores_the_identity(self) -> None:
        converge = (ROLE / "molecule" / "default" / "converge.yml").read_text(encoding="utf-8")
        self.assertIn("Remove the identity, leaving the public half in place", converge)
        self.assertIn("Put the original identity back byte for byte", converge)
        self.assertIn("rescue:", converge)


class LogScanTests(unittest.TestCase):
    """verify.yml scans the converge log for the age secret marker, with a canary first."""

    def test_verify_scans_the_log_for_the_secret_marker_without_printing_it(self) -> None:
        verify = (ROLE / "molecule" / "default" / "verify.yml").read_text(encoding="utf-8")
        self.assertIn("'AGE-SECRET-KEY' not in host_age_identity_verify_log", verify)
        self.assertIn(
            "Publish only the public half at its fixed path' in host_age_identity_verify_log",
            verify,
        )
        document = load(ROLE / "molecule" / "default" / "verify.yml")
        assert isinstance(document, list)
        play = cast(list[Node], document)[0]
        tasks = cast(list[Node], play["tasks"])
        scan = [t for t in tasks if "AGE-SECRET-KEY" in str(t)]
        self.assertTrue(scan)
        for task in scan:
            self.assertIs(task.get("no_log"), True, task.get("name"))


class PlaybookStructureTests(unittest.TestCase):
    """Each Molecule playbook is one play whose keys are play keys and whose tasks are under
    tasks:."""

    PLAY_KEYS = {"name", "hosts", "gather_facts", "tasks"}

    def test_every_molecule_playbook_is_one_play_with_tasks_under_tasks(self) -> None:
        for name in ("converge.yml", "verify.yml"):
            with self.subTest(name):
                document = load(ROLE / "molecule" / "default" / name)
                assert isinstance(document, list)
                self.assertEqual(len(document), 1)
                play = cast(Node, document[0])
                self.assertLessEqual(set(play), self.PLAY_KEYS)
                for task in cast(list[Node], play["tasks"]):
                    self.assertIn("name", task)
                    self.assertNotIn("ansible.builtin.copy", play)


def flatten(tasks: list[dict[str, object]]) -> list[dict[str, object]]:
    """Every task, with the tasks of each block, rescue and always section included."""
    found: list[dict[str, object]] = []
    for task in tasks:
        found.append(task)
        for section in ("block", "rescue", "always"):
            inner = task.get(section)
            if isinstance(inner, list):
                found.extend(flatten(cast(list[dict[str, object]], inner)))
    return found


class SealedValueTests(unittest.TestCase):
    """Values sealed to this host are judged one by one; only the good ones are installed, and a
    refused
    value leaves its destination and its status line behind. Each rule is held by reading the
    YAML."""

    def _top(self) -> list[dict[str, object]]:
        text = (ROLE / "tasks" / "_sealed.yml").read_text(encoding="utf-8")
        return cast(list[dict[str, object]], yaml.safe_load(text))

    def _tasks(self) -> list[dict[str, object]]:
        return flatten(self._top())

    def _judge(self) -> list[dict[str, object]]:
        return cast(list[dict[str, object]], load(ROLE / "tasks" / "_judge_one.yml"))

    def _judge_flat(self) -> list[dict[str, object]]:
        return flatten(self._judge())

    def _install_one(self) -> list[dict[str, object]]:
        return flatten(cast(list[dict[str, object]], load(ROLE / "tasks" / "_install_one.yml")))

    def _block(self) -> dict[str, object]:
        blocks = [t for t in self._top() if "block" in t]
        self.assertEqual(len(blocks), 1)
        return blocks[0]

    def _block_items(self) -> list[dict[str, object]]:
        return cast(list[dict[str, object]], self._block()["block"])

    def _named(self, tasks: list[dict[str, object]], part: str) -> dict[str, object]:
        found = [t for t in tasks if part in str(t.get("name"))]
        self.assertEqual(len(found), 1, part)
        return found[0]

    def _decrypt(self) -> dict[str, object]:
        for task in self._judge_flat():
            command = task.get("ansible.builtin.command")
            if isinstance(command, dict) and "age" in cast(list[str], command.get("argv", [])):
                return task
        self.fail("no task runs age -d")

    def test_the_decrypt_task_is_no_log_and_diff_false(self) -> None:
        task = self._decrypt()
        self.assertIs(task.get("no_log"), True)
        self.assertIs(task.get("diff"), False)

    def test_the_decrypt_task_uses_this_hosts_identity_only(self) -> None:
        argv = cast(
            list[str], cast(dict[str, object], self._decrypt()["ansible.builtin.command"])["argv"]
        )
        self.assertIn("-i", argv)
        self.assertIn("{{ host_age_identity_file }}", argv)
        self.assertEqual(argv[1], "-d")

    def test_a_refusal_names_the_files_and_never_a_value(self) -> None:
        for task in self._tasks() + self._judge_flat() + self._install_one():
            if "ansible.builtin.assert" not in task:
                continue
            fail_msg = str(cast(dict[str, object], task["ansible.builtin.assert"]).get("fail_msg"))
            self.assertNotIn("stdout", fail_msg)
            self.assertNotIn("stderr", fail_msg)
            self.assertNotIn(".plain", fail_msg)

    def test_the_closed_list_is_checked_before_anything_is_copied(self) -> None:
        first = self._top()[0]
        self.assertIn("ansible.builtin.assert", first)
        checks = " ".join(
            str(c)
            for c in cast(
                list[object], cast(dict[str, object], first["ansible.builtin.assert"])["that"]
            )
        )
        self.assertIn("root', 'provisioning-controller", checks.replace('"', "'"))
        self.assertIn("'0640'", checks)

    def test_the_key_is_checked_before_the_first_value_is_judged(self) -> None:
        # Hard stops, before any decrypt: the age program runs, and the identity is a root-only
        # regular file.
        items = self._block_items()
        names = [str(t.get("name")) for t in items]
        judge = names.index("Judge each sealed value on its own")
        version = self._named(items, "Check the age program runs")
        self.assertEqual(
            cast(dict[str, object], version["ansible.builtin.command"])["argv"],
            ["age", "--version"],
        )
        self.assertLess(
            names.index("Check the age program runs, before anything is decrypted"), judge
        )
        key = self._named(items, "Refuse a host identity")
        self.assertLess(names.index(str(key["name"])), judge)
        checks = " ".join(
            str(c)
            for c in cast(
                list[object], cast(dict[str, object], key["ansible.builtin.assert"])["that"]
            )
        )
        self.assertIn("isreg", checks)
        self.assertIn("'0600'", checks)
        self.assertIn("host_age_identity_owner", checks)

    def test_each_value_is_judged_on_its_own_with_all_five_states(self) -> None:
        text = (ROLE / "tasks" / "_judge_one.yml").read_text(encoding="utf-8")
        for state in ("not-opened", "wrong-access", "empty", "blank"):
            self.assertIn(f"host_age_identity_one_state: {state}", text)
        judged = self._named(self._judge(), "Record this value's state")
        self.assertIn("host_age_identity_judged", str(judged["ansible.builtin.set_fact"]))

    def test_a_value_that_failed_its_decrypt_is_never_looked_at(self) -> None:
        # Every check after the decrypt is gated on the state still being ok, so a refused value is
        # not read.
        judge = self._judge_flat()
        decrypt_index = next(
            i for i, t in enumerate(judge) if t.get("name") == self._decrypt().get("name")
        )
        for task in judge[decrypt_index + 1 :]:
            if any(
                part in str(task.get("name"))
                for part in (
                    "Check the access word",
                    "Drop the first line",
                    "size",
                    "Look for a blank",
                )
            ):
                self.assertIn(
                    "host_age_identity_one_state", str(task.get("when")), task.get("name")
                )

    def test_no_assert_or_fail_judges_a_value(self) -> None:
        # The only asserts left are the hard stops: the closed list, owners and groups, and the
        # identity.
        forbidden = ("decrypt", "word", "blank", "size", "one_state", "judged", "state")
        for task in self._tasks() + self._judge_flat() + self._install_one():
            self.assertNotIn("ansible.builtin.fail", task)
            if "ansible.builtin.assert" not in task:
                continue
            that = str(cast(dict[str, object], task["ansible.builtin.assert"])["that"])
            for word in forbidden:
                self.assertNotIn(word, that, task.get("name"))

    def test_the_install_loops_only_over_the_good_values(self) -> None:
        install = self._named(self._tasks(), "Install each good value")
        self.assertEqual(install["loop"], "{{ host_age_identity_good }}")
        self.assertEqual(install["ansible.builtin.include_tasks"], "_install_one.yml")
        good = self._named(self._tasks(), "Keep the listed values that are ok")
        self.assertIn("host_age_identity_sealed_ok", str(good["ansible.builtin.set_fact"]))
        self.assertIn("selectattr('name', 'in'", str(good["ansible.builtin.set_fact"]))
        for task in self._tasks():
            if task.get("ansible.builtin.include_tasks") == "_install_one.yml":
                self.assertEqual(task.get("loop"), "{{ host_age_identity_good }}")

    def test_each_value_task_is_no_log_and_diff_false(self) -> None:
        for task in self._judge_flat() + self._install_one():
            module = [k for k in task if k.startswith("ansible.builtin.")]
            if not module or module[0] in ("ansible.builtin.set_fact", "ansible.builtin.assert"):
                continue
            with self.subTest(task.get("name")):
                self.assertIs(task.get("no_log"), True, task.get("name"))
                self.assertIs(task.get("diff"), False, task.get("name"))

    def test_the_debug_line_uses_only_names_and_states(self) -> None:
        debug = self._named(self._tasks(), "Say each refused value")
        msg = str(cast(dict[str, object], debug["ansible.builtin.debug"])["msg"])
        used = set(re.findall(r"item\.(\w+)", msg))
        self.assertLessEqual(used, {"name", "state", "disposition"})
        for banned in ("stdout", "stderr", "checksum", "size", "rc", "content"):
            self.assertNotIn(banned, msg)
        loop = cast(dict[str, object], debug["loop_control"])
        self.assertEqual(loop["label"], "{{ item.name }}")

    def test_both_facts_are_set_on_every_path(self) -> None:
        main = load(MAIN)
        assert isinstance(main, list)
        first = cast(dict[str, object], main[0])
        self.assertIn("ansible.builtin.set_fact", first)
        facts = cast(dict[str, object], first["ansible.builtin.set_fact"])
        self.assertEqual(facts["host_age_identity_sealed_ok"], [])
        self.assertIs(facts["host_age_identity_sealed_judged"], False)
        self.assertIn("ansible.builtin.set_fact", first)
        sealed_judged = self._named(self._block_items(), "Record that the values were judged")
        self.assertIs(
            cast(dict[str, object], sealed_judged["ansible.builtin.set_fact"])[
                "host_age_identity_sealed_judged"
            ],
            True,
        )
        ok_names = self._named(self._tasks(), "Name the values that are ok")
        self.assertIn("host_age_identity_sealed_ok", str(ok_names["ansible.builtin.set_fact"]))

    def test_the_status_file_is_written_atomically_root_only_0644_in_the_block(self) -> None:
        status = self._named(self._tasks(), "Write the status file")
        args = cast(dict[str, object], status["ansible.builtin.template"])
        self.assertEqual(args["src"], "sealed-status.j2")
        self.assertEqual(args["dest"], "{{ host_age_identity_status_file }}")
        self.assertEqual((args["owner"], args["group"], args["mode"]), ("root", "root", "0644"))
        self.assertIn(status, flatten(cast(list[dict[str, object]], self._block()["block"])))
        template = (ROLE / "templates" / "sealed-status.j2").read_text(encoding="utf-8")
        self.assertEqual(
            set(re.findall(r"line\.(\w+)", template)), {"name", "state", "disposition"}
        )

    def test_the_status_is_removed_when_no_value_is_listed_and_not_in_check_mode(self) -> None:
        main = load(MAIN)
        assert isinstance(main, list)
        removal = self._named(flatten(main), "Remove the status file when no sealed value")
        self.assertIn("not ansible_check_mode", cast(list[str], removal["when"]))
        self.assertIn("host_age_identity_sealed | length == 0", cast(list[str], removal["when"]))

    def test_a_play_that_stops_removes_the_earlier_status_and_still_fails(self) -> None:
        # Left behind, it would say `ok new` for a value this run was to replace.
        main = load(MAIN)
        assert isinstance(main, list)
        rescue = cast(list[dict[str, object]], cast(dict[str, object], main[1])["rescue"])
        self.assertEqual(len(rescue), 2)
        removal = cast(dict[str, object], rescue[0]["ansible.builtin.file"])
        self.assertEqual(removal["path"], "{{ host_age_identity_status_file }}")
        self.assertEqual(removal["state"], "absent")
        self.assertEqual(rescue[0]["when"], "not ansible_check_mode")
        # Only the failed task's name is repeated: its result could hold more than a name.
        failure = str(cast(dict[str, object], rescue[1]["ansible.builtin.fail"])["msg"])
        self.assertIn("ansible_failed_task.name", failure)
        self.assertNotIn("ansible_failed_result", failure)

    def test_nothing_is_written_in_check_mode(self) -> None:
        # Check mode: the whole decrypt block is skipped, the judging and status are inside it, and
        # the removal of the status file is gated. Held for the value, the status file and the
        # folders.
        block = self._block()
        self.assertIn("not ansible_check_mode", str(block.get("when")))
        inside = flatten(cast(list[dict[str, object]], block["block"]))
        for part in ("Judge each sealed value", "Install each good value", "Write the status file"):
            self.assertIn(self._named(inside, part), inside)
        self.assertNotIn("check_mode", self._decrypt())

    def test_a_value_is_installed_at_its_path_with_its_root_attributes_and_its_value_bytes_only(
        self,
    ) -> None:
        # A value listed with root access: staged with root:root 0600 (its entry's attributes), then
        # renamed
        # to its destination. The staged file is the value only: the dd drop of the first line.
        made = [
            t
            for t in self._install_one()
            if "ansible.builtin.copy" in t
            and cast(dict[str, object], t["ansible.builtin.copy"]).get("remote_src") is True
        ]
        args = cast(dict[str, object], made[0]["ansible.builtin.copy"])
        self.assertEqual(
            args["src"], "{{ host_age_identity_work_dir }}/{{ host_age_identity_one.name }}.plain"
        )
        self.assertEqual(
            (args["owner"], args["group"], args["mode"]),
            (
                "{{ host_age_identity_one.owner }}",
                "{{ host_age_identity_one.group }}",
                "{{ host_age_identity_one.mode }}",
            ),
        )
        drop = [
            t
            for t in self._judge_flat()
            if "iflag=skip_bytes" in str(t.get("ansible.builtin.command"))
        ]
        self.assertEqual(len(drop), 1)
        skip = [
            a
            for a in cast(dict[str, list[str]], drop[0]["ansible.builtin.command"])["argv"]
            if a.startswith("skip=")
        ]
        self.assertIn("| length + 1", skip[0])
        self.assertIn(
            "of={{ host_age_identity_work_dir }}/{{ host_age_identity_one.name }}.plain",
            str(drop[0]["ansible.builtin.command"]),
        )
        self.assertIn("['root', 'root', '0600']", str(self._top()[0]))

    def test_a_refused_value_never_touches_its_destination_so_an_older_file_stays(self) -> None:
        # Only the rename in _install_one writes at a destination, and only for good values. Judging
        # and
        # the status task read a destination, and nothing else writes there.
        writes = []
        for task in self._judge_flat() + self._tasks():
            for module in (
                "ansible.builtin.copy",
                "ansible.builtin.template",
                "ansible.builtin.file",
                "ansible.builtin.command",
            ):
                args = task.get(module)
                if isinstance(args, dict) and ".dest" in str(args):
                    writes.append(task.get("name"))
                if (
                    module == "ansible.builtin.command"
                    and isinstance(args, dict)
                    and ".dest" in str(args.get("argv", ""))
                ):
                    writes.append(task.get("name"))
        self.assertEqual(writes, [])
        moves = [t for t in self._install_one() if "ansible.builtin.command" in t]
        self.assertEqual(len(moves), 1)
        self.assertEqual(
            cast(dict[str, list[str]], moves[0]["ansible.builtin.command"])["argv"][0], "mv"
        )

    def test_the_staging_folder_is_root_only_beside_the_destinations_and_made_afresh(self) -> None:
        defaults = cast(dict[str, object], load(DEFAULTS))
        self.assertEqual(defaults["host_age_identity_stage_dir"], "/etc/branchleft/sealed/.staging")
        made = [
            cast(dict[str, object], t["ansible.builtin.file"])
            for t in self._tasks()
            if "ansible.builtin.file" in t
            and cast(dict[str, object], t["ansible.builtin.file"]).get("path")
            == "{{ host_age_identity_stage_dir }}"
            and cast(dict[str, object], t["ansible.builtin.file"]).get("state") == "directory"
        ]
        self.assertEqual(len(made), 1)
        self.assertEqual(
            (made[0]["owner"], made[0]["group"], made[0]["mode"]), ("root", "root", "0700")
        )
        cleared = [
            t
            for t in self._tasks()
            if "ansible.builtin.file" in t
            and cast(dict[str, object], t["ansible.builtin.file"]).get("path")
            == "{{ host_age_identity_stage_dir }}"
            and cast(dict[str, object], t["ansible.builtin.file"]).get("state") == "absent"
        ]
        # Once before the folder is made (a stopped run's leftovers) and once in the always section.
        self.assertEqual(len(cleared), 2)

    def _entry_checks(self) -> list[dict[str, object]]:
        return [
            t
            for t in self._tasks()
            if "ansible.builtin.command" in t
            and cast(
                list[str], cast(dict[str, object], t["ansible.builtin.command"]).get("argv", [])
            )[:1]
            == ["getent"]
        ]

    def test_an_owner_or_group_the_host_lacks_is_refused_before_anything_is_opened(self) -> None:
        # Evaluate the real refusal's conditions with a lookup that found nothing (getent exits 2),
        # and with
        # one that found the name (exit 0). The first must be refused; the second must pass.
        import jinja2

        tasks = self._tasks()
        refusal = next(
            t
            for t in tasks
            if "ansible.builtin.assert" in t and "not on this host" in str(t.get("name"))
        )
        checks = self._entry_checks()
        self.assertEqual(len(checks), 2, "one lookup for owners and one for groups")
        order = [str(t.get("name")) for t in tasks]
        self.assertLess(
            order.index(str(refusal["name"])), order.index("Judge each sealed value on its own")
        )
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)

        def holds(rc: int) -> bool:
            names = {str(c["register"]): {"results": [{"rc": rc, "item": "x"}]} for c in checks}
            conditions = cast(
                list[str], cast(dict[str, object], refusal["ansible.builtin.assert"])["that"]
            )
            return all(
                env.from_string("{{ " + c + " }}").render(**names) == "True" for c in conditions
            )

        self.assertFalse(holds(2), "a missing group or owner must be refused")
        self.assertTrue(holds(0), "a present group and owner must pass")

    def test_the_sealed_folder_is_made_with_a_tight_mode(self) -> None:
        made = [
            cast(dict[str, object], t["ansible.builtin.file"])
            for t in self._tasks()
            if "ansible.builtin.file" in t
            and cast(dict[str, object], t["ansible.builtin.file"]).get("path")
            == "/etc/branchleft/sealed"
        ]
        self.assertEqual(len(made), 1)
        self.assertEqual(made[0]["state"], "directory")
        self.assertEqual(made[0]["owner"], "root")
        self.assertIn(made[0]["mode"], ("0711", "0710", "0701", "0700", "0750"))

    def test_the_working_files_are_removed_in_an_always_section_whatever_fails(self) -> None:
        block = self._block()
        always = cast(list[dict[str, object]], block.get("always"))
        self.assertTrue(always, "the block has no always section")
        removal = [t for t in always if "ansible.builtin.file" in t]
        self.assertEqual(len(removal), 2)
        paths = {cast(dict[str, object], t["ansible.builtin.file"])["path"] for t in removal}
        self.assertEqual(
            paths, {"{{ host_age_identity_work_dir }}", "{{ host_age_identity_stage_dir }}"}
        )
        for task in removal:
            args = cast(dict[str, object], task["ansible.builtin.file"])
            self.assertEqual(args["state"], "absent")
            self.assertIs(task.get("check_mode"), False)
        judge = self._named(
            flatten(cast(list[dict[str, object]], block["block"])), "Judge each sealed value"
        )
        self.assertEqual(judge["ansible.builtin.include_tasks"], "_judge_one.yml")

    def test_the_working_folder_is_memory_and_root_only(self) -> None:
        defaults = cast(dict[str, object], load(DEFAULTS))
        self.assertTrue(str(defaults["host_age_identity_work_dir"]).startswith("/run/"))
        made = [
            cast(dict[str, object], t["ansible.builtin.file"])
            for t in self._tasks()
            if "ansible.builtin.file" in t
            and cast(dict[str, object], t["ansible.builtin.file"]).get("path")
            == "{{ host_age_identity_work_dir }}"
            and cast(dict[str, object], t["ansible.builtin.file"]).get("state") == "directory"
        ]
        self.assertEqual(len(made), 1)
        self.assertEqual(made[0]["mode"], "0700")
        self.assertEqual(made[0]["owner"], "root")

    def test_the_role_and_the_tool_state_the_access_word_the_same_way(self) -> None:
        tool = (ROLE.parents[1] / "tools" / "seal_host_value.py").read_text(encoding="utf-8")
        self.assertIn('ENVELOPE_PREFIX: Final = "branchleft-sealed-v1 access="', tool)

    def test_the_line_dropped_is_counted_without_a_newline_escape(self) -> None:
        # Found by the Molecule run: Ansible does not unescape "\\n" inside a Jinja string, so it
        # counted
        # two bytes for the newline and the value lost its first byte. The newline is a plain `+ 1`.
        drops = [
            t
            for t in self._judge_flat()
            if "iflag=skip_bytes" in str(t.get("ansible.builtin.command"))
        ]
        self.assertEqual(len(drops), 1)
        skip = [
            a
            for a in cast(dict[str, list[str]], drops[0]["ansible.builtin.command"])["argv"]
            if a.startswith("skip=")
        ]
        self.assertEqual(len(skip), 1)
        self.assertNotIn("\\", skip[0])
        self.assertIn("| length + 1", skip[0])


def list_entries(owner_vars: Path) -> list[dict[str, str]]:
    """The host_age_identity_sealed entries of one owner_vars file, or none when it has no list."""
    data = load(owner_vars)
    if not isinstance(data, dict) or not isinstance(data.get("host_age_identity_sealed"), list):
        return []
    return cast(list[dict[str, str]], data["host_age_identity_sealed"])


def sealed_entry_problems(host: str, entries: list[dict[str, str]], files_root: Path) -> list[str]:
    """What is wrong with a host's entries: each src is sealed/<host>/<name>.age and exists."""
    problems: list[str] = []
    for entry in entries:
        name, src = str(entry.get("name", "")), str(entry.get("src", ""))
        expected = f"sealed/{host}/{name}.age"
        if PurePosixPath(src).is_absolute():
            problems.append(f"{name}: src {src!r} is absolute")
        elif ".." in PurePosixPath(src).parts:
            problems.append(f"{name}: src {src!r} has a '..' part")
        elif src != expected:
            problems.append(f"{name}: src {src!r} is not {expected!r}")
        elif not (files_root / src).is_file():
            problems.append(f"{name}: {src!r} is missing under files/")
    return problems


def lists_role(node: object, role: str = "host_age_identity") -> bool:
    """Whether a playbook node names the role: as `role: <path>/<role>` or as a bare list item."""
    if isinstance(node, dict):
        named = node.get("role")
        if isinstance(named, str) and PurePosixPath(named).name == role:
            return True
        return any(lists_role(value, role) for value in node.values())
    if isinstance(node, list):
        return any(
            (isinstance(item, str) and PurePosixPath(item).name == role) or lists_role(item, role)
            for item in node
        )
    return False


def playbook_hosts() -> set[str]:
    """The hosts whose ansible/playbooks/<host>.yml lists the host_age_identity role."""
    playbooks = ROLE.parents[1] / "playbooks"
    return {path.stem for path in playbooks.glob("*.yml") if lists_role(load(path))}


def tool_constant(name: str) -> object:
    """A module-level constant of the sealing tool, read from its source without importing it.

    Raises:
        AssertionError: when the tool has no such constant.
    """
    tree = ast.parse((ROLE.parents[1] / "tools" / "seal_host_value.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == name
            and node.value is not None
        ):
            return ast.literal_eval(node.value)
    message = f"the tool has no constant {name}"
    raise AssertionError(message)


class SealedFolderTests(unittest.TestCase):
    """A sealed entry lives in its own host's folder under files/, and the file is there."""

    def test_every_listed_sealed_entry_is_in_its_hosts_folder_and_its_file_exists(self) -> None:
        for owner_vars in sorted((ROLE.parents[1] / "owner_vars").glob("*.yml")):
            entries = list_entries(owner_vars)
            with self.subTest(host=owner_vars.stem):
                problems = sealed_entry_problems(owner_vars.stem, entries, ROLE / "files")
                self.assertEqual(problems, [])

    def test_the_rule_passes_a_right_entry_and_reports_each_wrong_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            files = Path(tmp)
            (files / "sealed" / "ops1").mkdir(parents=True)
            (files / "sealed" / "ops1" / "db-pass.age").write_bytes(b"x")
            (files / "sealed" / "db1").mkdir(parents=True)
            (files / "sealed" / "db1" / "other.age").write_bytes(b"x")
            cases = {
                "right": ([{"name": "db-pass", "src": "sealed/ops1/db-pass.age"}], None),
                "other host": ([{"name": "other", "src": "sealed/db1/other.age"}], "is not"),
                "absolute": ([{"name": "db-pass", "src": "/etc/passwd"}], "is absolute"),
                "dotdot": ([{"name": "db-pass", "src": "sealed/ops1/../ops1/db-pass.age"}], "'..'"),
                "missing": ([{"name": "gone", "src": "sealed/ops1/gone.age"}], "missing"),
            }
            for label, (entries, expected) in cases.items():
                with self.subTest(label):
                    problems = sealed_entry_problems("ops1", entries, files)
                    if expected is None:
                        self.assertEqual(problems, [])
                    else:
                        self.assertEqual(len(problems), 1)
                        self.assertIn(expected, problems[0])


class ToolHostsTests(unittest.TestCase):
    """The sealing tool takes exactly the hosts whose playbook runs the role."""

    def test_the_tool_hosts_are_the_hosts_whose_playbook_lists_the_role(self) -> None:
        hosts = cast(tuple[str, ...], tool_constant("HOSTS"))
        self.assertIsInstance(hosts, tuple)
        self.assertEqual(set(hosts), playbook_hosts())
        self.assertEqual(len(set(hosts)), len(hosts))
        self.assertTrue(hosts)


SEALED_KEY = "host_age_identity_sealed"
REPO = ROLE.parents[2]
ANSIBLE = ROLE.parents[1]
SEALED_PREFIX = "ansible/roles/host_age_identity/files/sealed/"
DEFAULTS_REL = "ansible/roles/host_age_identity/defaults/main.yml"
SPEC_REL = "ansible/roles/host_age_identity/meta/argument_specs.yml"
PLAYBOOK_DIR = re.compile(r"\{\{\s*playbook_dir\s*\}\}")


def key_holders(node: object, path: tuple[str, ...] = ()) -> list[tuple[tuple[str, ...], object]]:
    """Every mapping that holds the sealed-list key at any depth: (the keys above it, its value)."""
    found: list[tuple[tuple[str, ...], object]] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == SEALED_KEY:
                found.append((path, value))
            found.extend(key_holders(value, (*path, str(key))))
    elif isinstance(node, list):
        for index, item in enumerate(node):
            found.extend(key_holders(item, (*path, str(index))))
    return found


def allowed_reason(rel: str, path: tuple[str, ...], value: object) -> str | None:
    """Why the sealed list may be set here, or None. Each reason is one exact place."""
    parts = PurePosixPath(rel).parts
    in_owner_file = parts[:2] == ("ansible", "owner_vars") and len(parts) == 3
    if in_owner_file and rel.endswith(".yml") and path == ():
        return "the host's owner file" if isinstance(value, list) else None
    if rel == DEFAULTS_REL and path == () and value == []:
        return "the role's default, which stays empty"
    is_spec = path[-1:] == ("options",) and isinstance(value, dict) and "type" in value
    if rel == SPEC_REL and is_spec:
        return "the argument spec describes the variable and sets nothing"
    if "molecule" in parts:
        return "a Molecule scenario"
    return None


def sealed_key_violations(rel: str, document: object) -> list[str]:
    """The places in one YAML document that set the sealed list with no allowed reason."""
    problems: list[str] = []
    for path, value in key_holders(document):
        if allowed_reason(rel, path, value) is None:
            where = "/".join(path) or "the top level"
            problems.append(f"{rel}: {SEALED_KEY} is set under {where}")
    return problems


def yaml_documents(path: Path) -> list[object]:
    """Every document of one YAML file."""
    return list(yaml.safe_load_all(path.read_text(encoding="utf-8")))


def loaded_owner_vars(playbook: object) -> set[str]:
    """The repository paths of the owner_vars files that a playbook loads in vars_files."""
    loaded: set[str] = set()
    if not isinstance(playbook, list):
        return loaded
    for play in playbook:
        if not isinstance(play, dict) or not isinstance(play.get("vars_files"), list):
            continue
        for item in play["vars_files"]:
            if isinstance(item, str):
                expanded = PLAYBOOK_DIR.sub("ansible/playbooks", item)
                loaded.add(posixpath.normpath(expanded))
    return loaded


def unloaded_entries(host: str, entries: object, playbook: object) -> list[str]:
    """A problem when an owner file lists sealed entries and its playbook does not load it."""
    if not isinstance(entries, list) or not entries:
        return []
    owner_file = f"ansible/owner_vars/{host}.yml"
    if owner_file in loaded_owner_vars(playbook):
        return []
    return [f"{owner_file} lists sealed entries, but ansible/playbooks/{host}.yml does not load it"]


def stray_age_files(paths: list[str]) -> list[str]:
    """The .age files under ansible/ that are not in the role's sealed folder."""
    return [
        path
        for path in paths
        if path.startswith("ansible/")
        and path.endswith(".age")
        and not path.startswith(SEALED_PREFIX)
    ]


class SealedListPlacementTests(unittest.TestCase):
    """The sealed list is set only where a value may come from, never by a play, role or group."""

    ENTRY = [{"name": "db-pass", "src": "sealed/ops1/db-pass.age"}]

    def test_each_allowed_place_passes_and_each_other_place_is_reported(self) -> None:
        cases: list[tuple[str, object, int]] = [
            ("ansible/owner_vars/ops1.yml", {SEALED_KEY: self.ENTRY}, 0),
            ("ansible/owner_vars/sub/ops1.yml", {SEALED_KEY: self.ENTRY}, 1),
            ("ansible/owner_vars/db1.yaml", {SEALED_KEY: self.ENTRY}, 1),
            ("ansible/owner_vars/ops1.yml", {"nested": {SEALED_KEY: self.ENTRY}}, 1),
            (DEFAULTS_REL, {SEALED_KEY: []}, 0),
            (DEFAULTS_REL, {SEALED_KEY: self.ENTRY}, 1),
            (SPEC_REL, {"argument_specs": {"main": {"options": {SEALED_KEY: {"type": "x"}}}}}, 0),
            (SPEC_REL, {"argument_specs": {"main": {"options": {SEALED_KEY: {"default": []}}}}}, 1),
            (
                "ansible/roles/host_age_identity/molecule/default/converge.yml",
                [{"vars": {SEALED_KEY: self.ENTRY}}],
                0,
            ),
            ("ansible/playbooks/db1.yml", [{"vars": {SEALED_KEY: self.ENTRY}}], 1),
            (
                "ansible/roles/provisioning_controller_host/tasks/main.yml",
                [{"vars": {SEALED_KEY: self.ENTRY}}],
                1,
            ),
            ("ansible/group_vars/all.yml", {SEALED_KEY: self.ENTRY}, 1),
            (
                "ansible/roles/x/tasks/main.yml",
                [{"ansible.builtin.set_fact": {SEALED_KEY: self.ENTRY}}],
                1,
            ),
        ]
        for rel, document, expected in cases:
            with self.subTest(rel=rel, expected=expected):
                self.assertEqual(len(sealed_key_violations(rel, document)), expected)

    def test_every_yaml_file_under_ansible_sets_the_list_only_where_allowed(self) -> None:
        problems: list[str] = []
        for path in sorted(ANSIBLE.rglob("*")):
            if path.suffix not in {".yml", ".yaml"} or not path.is_file():
                continue
            rel = path.relative_to(REPO).as_posix()
            try:
                documents = yaml_documents(path)
            except yaml.YAMLError as error:
                problems.append(f"{rel} does not parse as YAML: {error}")
                continue
            for document in documents:
                problems.extend(sealed_key_violations(rel, document))
        self.assertEqual(problems, [])


class SealedEntryLoadTests(unittest.TestCase):
    """A host's owner file with sealed entries is loaded by its playbook in vars_files."""

    ENTRY = [{"name": "db-pass"}]

    def test_a_loaded_owner_file_passes_and_a_missing_one_is_reported(self) -> None:
        loaded = [{"hosts": "x", "vars_files": ["{{ playbook_dir }}/../owner_vars/db1.yml"]}]
        other = [{"hosts": "x", "vars_files": ["{{ playbook_dir }}/../owner_vars/ops1.yml"]}]
        inline = [{"hosts": "x", "vars": {"a": "{{ playbook_dir }}/../owner_vars/db1.yml"}}]
        self.assertEqual(unloaded_entries("db1", self.ENTRY, loaded), [])
        self.assertEqual(len(unloaded_entries("db1", self.ENTRY, other)), 1)
        self.assertEqual(len(unloaded_entries("db1", self.ENTRY, inline)), 1)
        self.assertEqual(unloaded_entries("db1", [], other), [])

    def test_every_owner_file_with_entries_is_loaded_by_its_playbook(self) -> None:
        problems: list[str] = []
        for owner_vars in sorted((ANSIBLE / "owner_vars").glob("*.yml")):
            entries = list_entries(owner_vars)
            if not entries:
                continue
            playbook = ANSIBLE / "playbooks" / f"{owner_vars.stem}.yml"
            if not playbook.is_file():
                problems.append(f"{owner_vars.stem}.yml lists sealed entries and has no playbook")
                continue
            problems.extend(unloaded_entries(owner_vars.stem, entries, load(playbook)))
        self.assertEqual(problems, [])


class SealedFileLocationTests(unittest.TestCase):
    """A sealed .age file is committed only in the role's sealed folder."""

    def test_the_rule_reports_each_age_file_outside_the_folder(self) -> None:
        self.assertEqual(
            stray_age_files(
                [
                    "ansible/roles/host_age_identity/files/sealed/ops1/db-pass.age",
                    "ansible/roles/host_age_identity/files/sealed-old/x.age",
                    "ansible/owner_vars/x.age",
                    "docs/elsewhere.age",
                    "ansible/roles/host_age_identity/README.md",
                ]
            ),
            [
                "ansible/roles/host_age_identity/files/sealed-old/x.age",
                "ansible/owner_vars/x.age",
            ],
        )

    def test_no_tracked_age_file_under_ansible_is_outside_the_sealed_folder(self) -> None:
        listed = subprocess.run(  # noqa: S603
            ["git", "ls-files", "-z", "--", "ansible"],  # noqa: S607
            cwd=REPO,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        self.assertEqual(stray_age_files(listed.split("\0")), [])


METRIC_TEMPLATE = "sealed-values.prom.j2"
METRIC_DIR = "{{ host_age_identity_metrics_dir }}"
METRIC_FILE = "{{ host_age_identity_metrics_file }}"


def role_task_files() -> list[list[dict[str, object]]]:
    found: list[list[dict[str, object]]] = []
    for path in sorted(ROLE.rglob("*.yml")):
        if "molecule" in path.parts or "tests" in path.parts:
            continue
        document = load(path)
        if isinstance(document, list) and all(isinstance(item, dict) for item in document):
            found.append(flatten(cast(list[dict[str, object]], document)))
    return found


class SealedMetricTests(unittest.TestCase):
    """The refused sealed values are one textfile metric, written into the exporter's folder only when
    that folder is already there. The role never makes the folder, and check mode writes nothing."""

    def _tasks(self) -> list[dict[str, object]]:
        return flatten(cast(list[dict[str, object]], load(ROLE / "tasks" / "_sealed.yml")))

    def _main(self) -> list[dict[str, object]]:
        return flatten(cast(list[dict[str, object]], load(MAIN)))

    def _named(self, tasks: list[dict[str, object]], part: str) -> dict[str, object]:
        found = [t for t in tasks if part in str(t.get("name", ""))]
        self.assertEqual(len(found), 1, part)
        return found[0]

    def _render(self, statuses: list[tuple[str, str]]) -> list[str]:
        import jinja2

        template = (ROLE / "templates" / METRIC_TEMPLATE).read_text(encoding="utf-8")
        rendered = jinja2.Template(template).render(
            host_age_identity_status=[
                {"name": name, "state": state, "disposition": "none"} for name, state in statuses
            ]
        )
        return [line for line in rendered.splitlines() if line.strip()]

    def test_the_metric_is_written_atomically_root_only_0644_inside_the_block(self) -> None:
        task = self._named(self._tasks(), "Write the sealed-value metric")
        args = cast(dict[str, object], task["ansible.builtin.template"])
        self.assertEqual(args["src"], METRIC_TEMPLATE)
        self.assertEqual(args["dest"], METRIC_FILE)
        self.assertEqual((args["owner"], args["group"], args["mode"]), ("root", "root", "0644"))
        self.assertIn(task, self._block_items())

    def _block_items(self) -> list[dict[str, object]]:
        top = cast(list[dict[str, object]], load(ROLE / "tasks" / "_sealed.yml"))
        blocks = [t for t in top if "block" in t]
        self.assertEqual(len(blocks), 1)
        return flatten(cast(list[dict[str, object]], blocks[0]["block"]))

    def test_one_line_per_listed_value_in_list_order_refused_as_one_and_ok_as_zero(self) -> None:
        lines = self._render(
            [("alpha", "ok"), ("bravo", "not-opened"), ("charlie", "empty"), ("delta", "wrong-access")]
        )
        self.assertEqual(
            lines,
            [
                "# HELP branchleft_sealed_value_refused 1 when this host refused a value sealed to it, 0 when it opened it.",
                "# TYPE branchleft_sealed_value_refused gauge",
                'branchleft_sealed_value_refused{name="alpha",state="ok"} 0',
                'branchleft_sealed_value_refused{name="bravo",state="not-opened"} 1',
                'branchleft_sealed_value_refused{name="charlie",state="empty"} 1',
                'branchleft_sealed_value_refused{name="delta",state="wrong-access"} 1',
            ],
        )

    def test_the_metric_is_fed_the_whole_status_list_not_a_filtered_one(self) -> None:
        # A refused value is the point of the metric: a filter that dropped it would hide it.
        task = self._named(self._tasks(), "Write the sealed-value metric")
        self.assertNotIn("rejectattr", str(task))
        self.assertNotIn("selectattr", str(task))
        template = (ROLE / "templates" / METRIC_TEMPLATE).read_text(encoding="utf-8")
        self.assertIn("{% for line in host_age_identity_status %}", template)

    def test_the_metric_is_written_only_into_an_existing_root_owned_folder_that_is_not_a_link(
        self,
    ) -> None:
        stat = self._named(self._tasks(), "Look at the exporter's folder")
        probe = cast(dict[str, object], stat["ansible.builtin.stat"])
        self.assertEqual(probe["path"], METRIC_DIR)
        self.assertIs(probe["follow"], False)
        write = self._named(self._tasks(), "Write the sealed-value metric")
        when = " ".join(cast(list[str], write["when"]))
        for condition in (
            "exists",
            "isdir",
            "not",
            "islnk",
            "== 'root'",
        ):
            self.assertIn(condition, when)
        note = self._named(self._tasks(), "Say the sealed-value metric was not written:")
        self.assertIn("ansible.builtin.debug", note)

    def _metric_block(self) -> dict[str, object]:
        top = cast(list[dict[str, object]], load(ROLE / "tasks" / "_sealed.yml"))
        inner = cast(list[dict[str, object]], next(t for t in top if "block" in t)["block"])
        found = [t for t in inner if "block" in t and "metric" in str(t.get("name", ""))]
        self.assertEqual(len(found), 1)
        return found[0]

    def test_a_metric_that_cannot_be_written_never_stops_the_delivery(self) -> None:
        # Without a rescue of its own, a full disk would reach the role's rescue, which removes the
        # status file and stops the play, although every value was installed.
        block = self._metric_block()
        inner = [str(t.get("name")) for t in cast(list[dict[str, object]], block["block"])]
        self.assertTrue(any("Look at the exporter's folder" in name for name in inner))
        self.assertTrue(any("Write the sealed-value metric" in name for name in inner))
        rescue = cast(list[dict[str, object]], block["rescue"])
        self.assertEqual([list(t)[1] for t in rescue], ["ansible.builtin.debug"])
        removal = self._named(self._main(), "Remove the sealed-value metric when no sealed value")
        self.assertIs(removal["failed_when"], False)

    def test_the_metric_is_never_a_change_to_report(self) -> None:
        # On a fresh server the folder comes later in the first run, so the second run writes the file
        # for the first time. A second run must report no change.
        write = self._named(self._tasks(), "Write the sealed-value metric")
        self.assertIs(write["changed_when"], False)

    def test_an_owner_without_a_name_does_not_break_the_folder_check(self) -> None:
        for part in ("Write the sealed-value metric", "Say the sealed-value metric was not written:"):
            task = self._named(self._tasks(), part)
            self.assertIn("pw_name | default('')", str(task["when"]), part)

    def test_no_task_of_the_role_makes_the_exporter_folder(self) -> None:
        for tasks in role_task_files():
            for task in tasks:
                args = task.get("ansible.builtin.file")
                if isinstance(args, dict) and args.get("path") in (METRIC_DIR, METRIC_FILE):
                    self.assertNotEqual(args.get("state"), "directory", task.get("name"))
                    self.assertNotEqual(args.get("state"), "touch", task.get("name"))

    def test_the_metric_file_is_removed_when_no_value_is_listed_and_not_in_check_mode(self) -> None:
        removal = self._named(self._main(), "Remove the sealed-value metric when no sealed value")
        args = cast(dict[str, object], removal["ansible.builtin.file"])
        self.assertEqual(args["path"], METRIC_FILE)
        self.assertEqual(args["state"], "absent")
        when = cast(list[str], removal["when"])
        self.assertIn("host_age_identity_sealed | length == 0", when)
        self.assertIn("not ansible_check_mode", when)

    def test_the_metric_default_paths_are_the_exporter_folder_and_its_file(self) -> None:
        defaults = cast(dict[str, object], load(DEFAULTS))
        self.assertEqual(
            defaults["host_age_identity_metrics_dir"],
            "/var/lib/branchleft/backup-worker-exporter",
        )
        self.assertEqual(
            defaults["host_age_identity_metrics_file"],
            "{{ host_age_identity_metrics_dir }}/sealed_values.prom",
        )


if __name__ == "__main__":
    unittest.main()
