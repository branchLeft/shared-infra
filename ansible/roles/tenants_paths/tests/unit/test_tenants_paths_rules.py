"""Tests of the role's assert rules, and of the task order they rely on.

Each rule is an assert task of the role, run as the task files write it. The expressions
module evaluates it with the inputs a real run gives. A case the rule must refuse is a broken
input, named for the rule in the test. The good case is the input the role itself writes.
The keys are made up and have no private half.
"""

from __future__ import annotations

import base64
import unittest
from pathlib import Path
from typing import cast

import tenants_paths_expressions as expressions
from tenants_paths_expressions import Context, Value

ROLE = expressions.ROLE
TASKS = expressions.TASKS
HOP_SOURCE = "10.20.1.210"
NOLOGIN = "/usr/sbin/nologin"


def shipped_row(public_key: str) -> dict[str, Value]:
    row = dict(
        cast(list[dict[str, Value]], expressions.role_variables()["tenants_paths_targets"])[0]
    )
    row["public_key"] = public_key
    return row


def micros_row(public_key: str) -> dict[str, Value]:
    return {
        "name": "tenants-micros",
        "far_host": "dbt1",
        "address": "10.20.1.202",
        "port": 8444,
        "listen": "127.0.3.202",
        "host_key_var": "provisioning_controller_host_db_t1_host_key",
        "public_key": public_key,
        "private_key_file": "/etc/branchleft/tunnel-keys/tenants-micros/id_ed25519",
    }


def far_rows() -> list[dict[str, Value]]:
    return [
        shipped_row(expressions.made_up_key("dbt1")),
        micros_row(expressions.made_up_key("micros")),
    ]


def far_task(fragment: str) -> dict[str, Value]:
    return expressions.find_task(expressions.load_yaml_list(TASKS / "_far.yml"), fragment)


def ops1_task(fragment: str) -> dict[str, Value]:
    return expressions.find_task(expressions.load_yaml_list(TASKS / "_ops1.yml"), fragment)


class PermitOpenIsOneLine(unittest.TestCase):
    """sshd -T prints every permitted destination on one line; the rule compares them as a set."""

    def setUp(self) -> None:
        self.task = far_task("Assert sshd permits exactly this host's destinations")
        self.context: Context = expressions.role_variables({"tenants_paths_far_rows": far_rows()})

    def _passes(self, line: str) -> bool:
        context = {
            **self.context,
            "tenants_paths_effective": {"stdout_lines": ["authenticationmethods publickey", line]},
        }
        return expressions.passes(self.task, context)

    def test_one_line_with_both_destinations_holds(self) -> None:
        self.assertTrue(self._passes("permitopen 10.20.1.200:3306 10.20.1.202:8444"))

    def test_the_destinations_in_another_order_hold(self) -> None:
        self.assertTrue(self._passes("permitopen 10.20.1.202:8444 10.20.1.200:3306"))

    def test_an_extra_destination_on_the_line_is_refused(self) -> None:
        self.assertFalse(
            self._passes("permitopen 10.20.1.200:3306 10.20.1.202:8444 10.20.1.200:22")
        )

    def test_a_missing_destination_is_refused(self) -> None:
        self.assertFalse(self._passes("permitopen 10.20.1.200:3306"))

    def test_no_permitopen_line_is_refused(self) -> None:
        self.assertFalse(self._passes("permitlisten none"))


class TheReadBackTableIsHeldWhole(unittest.TestCase):
    """Every setting of the role's table is read back, not only a few."""

    def setUp(self) -> None:
        self.task = far_task("Assert sshd applies the settings the role wrote")
        self.table = cast(
            dict[str, str], expressions.role_variables()["tenants_paths_expected_effective"]
        )
        self.lines = [f"{key} {value}" for key, value in self.table.items()]

    def _passes(self, lines: list[str]) -> bool:
        context = expressions.role_variables({"tenants_paths_effective": {"stdout_lines": lines}})
        return expressions.passes(self.task, context)

    def test_the_settings_the_role_wrote_hold(self) -> None:
        self.assertTrue(self._passes(self.lines))

    def test_a_loosened_setting_is_refused(self) -> None:
        loosened = [line.replace("permittunnel no", "permittunnel yes") for line in self.lines]
        self.assertFalse(self._passes(loosened))

    def test_a_setting_the_table_holds_but_sshd_does_not_print_is_refused(self) -> None:
        self.assertFalse(
            self._passes([line for line in self.lines if not line.startswith("permituserrc ")])
        )


def key_line_text(rows: list[dict[str, Value]]) -> str:
    return expressions.render_template(
        "authorized_keys.j2",
        {
            "tenants_paths_far_rows": rows,
            "tenants_paths_hop_source": HOP_SOURCE,
            "tenants_paths_nologin": NOLOGIN,
        },
    )


class KeyLinesHeldToTheirRows(unittest.TestCase):
    """The authorized keys on disk are one comment and one exact line per row, and nothing else."""

    def setUp(self) -> None:
        self.count_task = far_task(
            "Assert the authorized keys on disk hold the one comment and one line per row"
        )
        self.row_task = far_task("Assert each row's key line is on disk")
        self.rows = far_rows()
        self.good = key_line_text(self.rows)

    def _context(self, text: str) -> Context:
        encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
        return expressions.role_variables(
            {
                "tenants_paths_far_rows": self.rows,
                "tenants_paths_keys_on_disk": {"content": encoded},
            }
        )

    def _passes(self, text: str) -> bool:
        context = self._context(text)
        return expressions.passes(self.count_task, context) and expressions.passes(
            self.row_task, context
        )

    def test_the_text_the_role_writes_holds(self) -> None:
        self.assertTrue(self._passes(self.good))

    def test_a_second_permitopen_on_a_line_is_refused(self) -> None:
        broken = self.good.replace(",command=", ',permitopen="10.20.1.200:22",command=', 1)
        self.assertFalse(self._passes(broken))

    def test_a_line_without_from_is_refused(self) -> None:
        self.assertFalse(self._passes(self.good.replace(f',from="{HOP_SOURCE}"', "", 1)))

    def test_a_line_with_another_key_is_refused(self) -> None:
        self.assertFalse(
            self._passes(
                self.good.replace(str(self.rows[0]["public_key"]).split(" ")[1], "AAAAother", 1)
            )
        )

    def test_a_line_with_a_comment_field_is_refused(self) -> None:
        lines = self.good.splitlines()
        lines[1] = lines[1] + " scraper"
        self.assertFalse(self._passes("\n".join(lines) + "\n"))

    def test_an_extra_key_line_is_refused(self) -> None:
        self.assertFalse(self._passes(self.good + self.good.splitlines()[1] + "\n"))

    def test_another_comment_line_is_refused(self) -> None:
        self.assertFalse(self._passes(self.good.replace("# Written", "# Edited", 1)))


class TableRowAddressesAndPorts(unittest.TestCase):
    """A row's address is on 10.20.1.0/24, its port a whole number from 1 to 65535 but not 22.

    No two rows share both.
    """

    def setUp(self) -> None:
        self.task = expressions.find_task(
            expressions.load_yaml_list(TASKS / "_validate.yml"), "address, port or pair"
        )
        self.good = cast(
            list[dict[str, Value]], expressions.role_variables()["tenants_paths_targets"]
        )
        self.first = self.good[0]

    def _passes(self, rows: list[dict[str, Value]]) -> bool:
        return expressions.passes(
            self.task, expressions.role_variables({"tenants_paths_targets": rows})
        )

    def _row(self, **changes: Value) -> list[dict[str, Value]]:
        row = dict(self.first)
        row.update(changes)
        return [row]

    def test_the_shipped_table_holds(self) -> None:
        self.assertTrue(self._passes(self.good))

    def test_two_rows_on_one_host_with_different_ports_hold(self) -> None:
        second = dict(self.first, name="tenants-other", listen="127.0.3.201", port=3307)
        self.assertTrue(self._passes([self.first, second]))

    def test_an_address_outside_the_subnet_is_refused(self) -> None:
        self.assertFalse(self._passes(self._row(address="10.20.2.5")))

    def test_an_address_beyond_255_is_refused(self) -> None:
        self.assertFalse(self._passes(self._row(address="10.20.1.256")))

    def test_an_address_with_a_leading_zero_is_refused(self) -> None:
        self.assertFalse(self._passes(self._row(address="10.20.1.01")))

    def test_port_22_is_refused(self) -> None:
        self.assertFalse(self._passes(self._row(port=22)))

    def test_port_zero_is_refused(self) -> None:
        self.assertFalse(self._passes(self._row(port=0)))

    def test_a_port_above_65535_is_refused(self) -> None:
        self.assertFalse(self._passes(self._row(port=65536)))

    def test_a_port_given_as_text_is_refused(self) -> None:
        self.assertFalse(self._passes(self._row(port="3306")))

    def test_two_rows_with_the_same_address_and_port_are_refused(self) -> None:
        second = dict(self.first, name="tenants-other", listen="127.0.3.201")
        self.assertFalse(self._passes([self.first, second]))


def on_with_no_key(enabled: list[str], table: list[dict[str, Value]]) -> list[str]:
    """The names switched on whose row holds no public key, or that are no row."""
    keyed = {str(row["name"]) for row in table if row["public_key"]}
    return sorted(set(enabled) - keyed)


class ARowIsOnOnlyWhileItsFarEndHoldsItsKey(unittest.TestCase):
    """ops1 would dial an account that is not there, and the far host could ban its address."""

    def setUp(self) -> None:
        self.task = ops1_task("Refuse an enabled row whose far end holds no key")
        self.row = shipped_row(expressions.made_up_key("dbt1"))

    def _passes(self, public_key: str) -> bool:
        row = dict(self.row, public_key=public_key)
        context = expressions.role_variables(
            {"tenants_paths_targets": [row], "tenants_paths_enabled": [row["name"]]}
        )
        return expressions.passes(self.task, context)

    def test_a_row_with_its_key_holds(self) -> None:
        self.assertTrue(self._passes(str(self.row["public_key"])))

    def test_a_row_with_no_key_is_refused(self) -> None:
        self.assertFalse(self._passes(""))

    def test_a_row_with_a_malformed_key_is_refused(self) -> None:
        self.assertFalse(self._passes("ssh-ed25519 short"))

    def test_it_is_refused_before_anything_is_written(self) -> None:
        names = task_names(TASKS / "_ops1.yml")
        self.assertLess(
            names.index("Refuse an enabled row whose far end holds no key"),
            names.index("Create the path account on ops1"),
        )

    def test_each_row_the_owner_file_turns_on_holds_a_key(self) -> None:
        owner = expressions.load_yaml_mapping(ROLE.parents[1] / "owner_vars" / "ops1.yml")
        enabled = cast(list[str], owner["tenants_paths_enabled"])
        table = cast(list[dict[str, Value]], expressions.role_variables()["tenants_paths_targets"])
        self.assertEqual([], on_with_no_key(enabled, table))

    def test_a_row_turned_on_with_no_key_is_named(self) -> None:
        table = [dict(self.row, public_key="")]
        self.assertEqual(["tenants-db"], on_with_no_key(["tenants-db"], table))
        self.assertEqual([], on_with_no_key(["tenants-db"], [self.row]))


class EnabledKeyFileMode(unittest.TestCase):
    """An enabled row's key file is refused when group or others can read or write it."""

    def setUp(self) -> None:
        self.task = ops1_task("Refuse an enabled row whose key file is absent")
        self.row = shipped_row(expressions.made_up_key("dbt1"))

    def _passes(self, stat: dict[str, Value]) -> bool:
        results = [{"item": self.row, "stat": stat}]
        context = expressions.role_variables({"tenants_paths_key_stat": {"results": results}})
        return expressions.passes(self.task, context)

    def _stat(self, mode: str | None) -> dict[str, Value]:
        stat: dict[str, Value] = {"exists": True, "isreg": True, "islnk": False, "pw_name": "root"}
        if mode is not None:
            stat["mode"] = mode
        return stat

    def test_owner_only_modes_hold(self) -> None:
        self.assertTrue(self._passes(self._stat("0600")))
        self.assertTrue(self._passes(self._stat("0400")))

    def test_a_group_readable_key_is_refused(self) -> None:
        self.assertFalse(self._passes(self._stat("0640")))

    def test_a_world_readable_key_is_refused(self) -> None:
        self.assertFalse(self._passes(self._stat("0644")))

    def test_a_group_writable_key_is_refused(self) -> None:
        self.assertFalse(self._passes(self._stat("0660")))

    def test_an_other_writable_key_is_refused(self) -> None:
        self.assertFalse(self._passes(self._stat("0602")))

    def test_a_key_with_no_mode_is_refused(self) -> None:
        self.assertFalse(self._passes({"exists": False}))


class TheArgumentSpecNamesTheSwitch(unittest.TestCase):
    def test_enabled_is_a_list_of_strings_defaulting_to_empty(self) -> None:
        spec = expressions.load_yaml_mapping(ROLE / "meta" / "argument_specs.yml")
        main = cast(dict[str, Value], cast(dict[str, Value], spec["argument_specs"])["main"])
        options = cast(dict[str, dict[str, Value]], main["options"])
        enabled = options["tenants_paths_enabled"]
        self.assertEqual("list", enabled["type"])
        self.assertEqual("str", enabled["elements"])
        self.assertEqual([], enabled["default"])


class TheConfigDirectoryIsMadeFirst(unittest.TestCase):
    """The ssh config directory exists before any row writes into it, and only the path account
    can enter it.
    """

    def test_it_is_made_after_the_account_and_before_the_rows(self) -> None:
        names = [
            str(task.get("name", "")) for task in expressions.load_yaml_list(TASKS / "_ops1.yml")
        ]
        account = names.index("Create the path account on ops1")
        directory = names.index("Create the directory of the ssh configs")
        rows = names.index("Write each enabled row's ssh config and start its instance")
        self.assertLess(account, directory)
        self.assertLess(directory, rows)

    def test_its_owner_group_and_mode(self) -> None:
        task = ops1_task("Create the directory of the ssh configs")
        self.assertEqual(
            "ansible.builtin.file", next(key for key in task if key.startswith("ansible.builtin"))
        )
        args = cast(dict[str, Value], task["ansible.builtin.file"])
        self.assertEqual("{{ tenants_paths_config_dir }}", args["path"])
        self.assertEqual("directory", args["state"])
        self.assertEqual("root", args["owner"])
        self.assertEqual("{{ tenants_paths_user }}", args["group"])
        self.assertEqual("0750", args["mode"])


class TheFarHalfKeepsItsFilesAndRollsBack(unittest.TestCase):
    """The far half reads the files it replaces before it writes, and puts them back when sshd
    refuses the new ones.
    """

    def test_the_previous_files_are_kept_before_the_block_writes_anything(self) -> None:
        names = [
            str(task.get("name", "")) for task in expressions.load_yaml_list(TASKS / "_far.yml")
        ]
        kept = names.index("Keep the current sshd drop-in and authorized keys for a rollback")
        install = names.index("Install the far host's half")
        self.assertLess(kept, install)

    def test_the_write_block_rolls_back_in_its_rescue(self) -> None:
        task = far_task("Write the authorized keys and the sshd drop-in")
        rescue = cast(list[dict[str, Value]], task["rescue"])
        includes = [str(item.get("ansible.builtin.include_tasks", "")) for item in rescue]
        self.assertIn("_far_rollback.yml", includes)
        failures = [
            str(cast(dict[str, Value], item["ansible.builtin.fail"]).get("msg", ""))
            for item in rescue
            if "ansible.builtin.fail" in item
        ]
        self.assertTrue(any("TENANTS_PATHS_SSHD_REFUSED" in message for message in failures))

    def test_the_rollback_file_puts_back_both_files(self) -> None:
        text = (TASKS / "_far_rollback.yml").read_text(encoding="utf-8")
        self.assertIn("tenants_paths_prev.results[0].content", text)
        self.assertIn("tenants_paths_prev.results[1].content", text)
        self.assertIn("tenants_paths_before.results[0].stat.exists", text)


class AReloadThatWasOwedIsMade(unittest.TestCase):
    """A run cut short between the drop-in's write and the reload is finished by the next run."""

    def setUp(self) -> None:
        install = far_task("Install the far host's half")
        self.block = cast(list[dict[str, Value]], install["block"])
        self.names = [str(task.get("name", "")) for task in self.block]
        write = far_task("Write the authorized keys and the sshd drop-in")
        self.write = cast(list[dict[str, Value]], write["block"])

    def _reloads(self, keys: bool, dropin: bool, owed: bool, check: bool = False) -> bool:
        task = next(t for t in self.write if str(t["name"]).startswith("Reload sshd"))
        context: Context = {
            "ansible_check_mode": check,
            "tenants_paths_keys": {"changed": keys},
            "tenants_paths_dropin": {"changed": dropin},
            "tenants_paths_reload_owed": {"stat": {"exists": owed}},
        }
        return bool(expressions.evaluate(expressions.environment(), str(task["when"]), context))

    def test_the_marker_is_read_and_then_made_before_anything_is_written(self) -> None:
        order = [
            "Look for a reload of sshd that an earlier run still owes",
            "Ask whether the sshd drop-in is about to change",
            "Note that a reload of sshd is owed",
            "Write the authorized keys and the sshd drop-in, then check and reload sshd",
        ]
        places = [self.names.index(name) for name in order]
        self.assertEqual(places, sorted(places))

    def test_the_question_never_writes_the_drop_in(self) -> None:
        self.assertIs(far_task("Ask whether the sshd drop-in")["check_mode"], True)

    def test_an_owed_reload_is_made_when_no_file_changes(self) -> None:
        self.assertTrue(self._reloads(keys=False, dropin=False, owed=True))
        self.assertTrue(self._reloads(keys=False, dropin=True, owed=False))
        self.assertTrue(self._reloads(keys=True, dropin=False, owed=False))

    def test_a_finished_host_and_a_plan_reload_nothing(self) -> None:
        self.assertFalse(self._reloads(keys=False, dropin=False, owed=False))
        self.assertFalse(self._reloads(keys=True, dropin=True, owed=True, check=True))

    def test_the_marker_goes_last(self) -> None:
        last = self.write[-1]
        self.assertEqual(
            {"path": "{{ tenants_paths_reload_marker }}", "state": "absent"},
            last["ansible.builtin.file"],
        )


class TheUnitHoldsItsHardening(unittest.TestCase):
    """The unit carries each hardening setting of the role's list, with the same value."""

    def test_each_setting_is_in_the_unit(self) -> None:
        unit = (
            (ROLE / "files" / "branchleft-tenants-path@.service")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        hardening = cast(dict[str, object], expressions.role_variables()["tenants_paths_hardening"])
        for key, value in hardening.items():
            wanted = f"{key}={value}" if value != "" else f"{key}="
            self.assertIn(wanted, unit, key)


def task_names(path: Path) -> list[str]:
    """The names of a file's tasks in order, the tasks of each block included in place."""
    return [str(task.get("name", "")) for task in expressions.load_tasks(path)]


class TheStaleRowsAreFoundByFileName(unittest.TestCase):
    """The installed rows the switch does not name come from the host's files, not the table."""

    def setUp(self) -> None:
        self.task = expressions.find_task(
            expressions.load_yaml_list(TASKS / "_ops1_remove.yml"), "Note the installed rows"
        )
        self.configs = [
            {"path": "/etc/branchleft/tenants-paths/tenants-db.ssh_config"},
            {"path": "/etc/branchleft/tenants-paths/old-row.ssh_config"},
            {"path": "/etc/branchleft/tenants-paths/Bad_Name.ssh_config"},
        ]
        self.dropins = [
            {"path": "/etc/systemd/system/branchleft-tenants-path@tenants-db.service.d"},
            {"path": "/etc/systemd/system/branchleft-tenants-path@gone.service.d"},
        ]

    def _stale(self, enabled: list[str]) -> list[str]:
        context = expressions.role_variables(
            {
                "tenants_paths_found_configs": {"files": self.configs},
                "tenants_paths_found_dropins": {"files": self.dropins},
                "tenants_paths_enabled": enabled,
            }
        )
        value = expressions.set_fact_value(self.task, "tenants_paths_stale_rows", context)
        return sorted(str(item) for item in cast(list[Value], value))

    def test_an_installed_row_the_switch_does_not_name_is_stale(self) -> None:
        self.assertEqual(["gone", "old-row"], self._stale(["tenants-db"]))

    def test_an_enabled_row_is_never_stale(self) -> None:
        self.assertNotIn("tenants-db", self._stale(["tenants-db"]))

    def test_nothing_is_stale_when_the_switch_names_every_installed_row(self) -> None:
        self.assertEqual([], self._stale(["tenants-db", "old-row", "gone"]))

    def test_a_file_name_that_is_not_a_row_name_is_never_stale(self) -> None:
        self.assertNotIn("Bad_Name", self._stale([]))


class TheTurnOffOrder(unittest.TestCase):
    """A row is stopped before it is disabled and before its files go; a far host's files go
    before its account.
    """

    def test_ops1_turns_off_before_it_writes_the_rows(self) -> None:
        names = task_names(TASKS / "_ops1.yml")
        self.assertLess(
            names.index("Turn off each installed row the switch does not name"),
            names.index("Write each enabled row's ssh config and start its instance"),
        )

    def test_ops1_stops_then_disables_then_removes_the_files(self) -> None:
        names = task_names(TASKS / "_ops1_remove.yml")
        order = [
            "Stop the instance of each installed row",
            "Disable the instance of each installed row",
            "Remove the drop-in directory of each installed row",
            "Remove the ssh config of each installed row",
            "Remove the pinned known_hosts of each installed row",
        ]
        positions = [
            next(index for index, name in enumerate(names) if name.startswith(item))
            for item in order
        ]
        self.assertEqual(sorted(positions), positions)

    def test_the_far_teardown_order_is_the_pattern_order(self) -> None:
        names = task_names(TASKS / "_far_teardown.yml")
        order = [
            "Remove the sshd drop-in for the path account",
            "Remove the authorized keys",
            "Check the whole sshd configuration",
            "Reload sshd when the path's files were removed",
            "Read the effective sshd settings",
            "Assert sshd no longer applies",
            "End any connection the path account still holds open",
            "Remove the directory of the authorized keys",
            "Remove the path account",
        ]
        positions = [
            next(index for index, name in enumerate(names) if name.startswith(item))
            for item in order
        ]
        self.assertEqual(sorted(positions), positions)

    def test_the_far_half_takes_down_only_when_no_row_holds_a_key(self) -> None:
        task = expressions.find_task(
            expressions.load_yaml_list(TASKS / "_far.yml"), "Take down the far host's half"
        )
        self.assertEqual(
            "tenants_paths_far_rows | length == 0 and tenants_paths_far_installed | bool",
            task["when"],
        )


class FarTeardownRemovesEverything(unittest.TestCase):
    """The teardown's read-back fails while any of the path's settings remain for this host."""

    def setUp(self) -> None:
        self.task = expressions.find_task(
            expressions.load_yaml_list(TASKS / "_far_teardown.yml"), "Assert sshd no longer applies"
        )
        self.clean = [
            "authenticationmethods any",
            "authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2",
            "permitopen any",
        ]

    def _passes(self, lines: list[str]) -> bool:
        context = expressions.role_variables(
            {"enrolled_host": "dbt1", "tenants_paths_effective": {"stdout_lines": lines}}
        )
        return expressions.passes(self.task, context)

    def test_a_clean_account_passes(self) -> None:
        self.assertTrue(self._passes(self.clean))

    def test_a_forcecommand_left_behind_is_refused(self) -> None:
        self.assertFalse(self._passes(self.clean + ["forcecommand /usr/sbin/nologin"]))

    def test_a_permitopen_to_the_hosts_row_is_refused(self) -> None:
        self.assertFalse(self._passes(["permitopen 10.20.1.200:3306"]))

    def test_the_path_keys_file_left_behind_is_refused(self) -> None:
        self.assertFalse(
            self._passes(["authorizedkeysfile /etc/ssh/branchleft-tenants-path/authorized_keys"])
        )


class TheRemovalsNeverTouchAKeyOrTheUnit(unittest.TestCase):
    """No file the role removes is a key, and the account is removed only by the teardown."""

    def test_no_absent_task_names_a_key_or_the_unit_template(self) -> None:
        forbidden = ("private_key", "tunnel-keys", "id_ed25519", "branchleft-tenants-path@.service")
        for path in sorted(TASKS.glob("*.yml")):
            for task in expressions.load_tasks(path):
                module = task.get("ansible.builtin.file")
                if isinstance(module, dict) and module.get("state") == "absent":
                    text = str(module.get("path", ""))
                    for word in forbidden:
                        self.assertNotIn(word, text, f"{path.name} removes {word}")

    def test_the_path_account_is_removed_only_by_the_teardown(self) -> None:
        users = [
            path.name
            for path in sorted(TASKS.glob("*.yml"))
            if "ansible.builtin.user" in path.read_text(encoding="utf-8")
        ]
        self.assertEqual(["_account.yml", "_account_remove.yml"], users)
        self.assertIn(
            "_account_remove.yml", (TASKS / "_far_teardown.yml").read_text(encoding="utf-8")
        )


if __name__ == "__main__":
    unittest.main()
