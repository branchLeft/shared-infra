"""The units and paths the role installs, rendered from its real templates and vars.

Each case is one the second review found missing: a path unit that stops after a burst of
requests, no timer to take up a request that arrived during a run, an exchange directory inside
the controller's own state, and a storage key read from a path the sealed-value role does not
write.
"""

import os
import re
import unittest

import jinja2
import yaml  # type: ignore[import-untyped]

ROLE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def role_vars() -> dict[str, object]:
    with open(os.path.join(ROLE, "vars", "main.yml"), encoding="utf-8") as handle:
        loaded = yaml.safe_load(handle)
    if not isinstance(loaded, dict):
        raise TypeError
    return loaded


def render(name: str) -> str:
    values = role_vars()
    # A text template (systemd units and an env file), not HTML: autoescape has nothing to do.
    env = jinja2.Environment(  # noqa: S701
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True
    )
    with open(os.path.join(ROLE, "templates", name), encoding="utf-8") as handle:
        text = handle.read()
    # The role's vars refer to each other only through plain values here; the ones that name
    # another role's variable (the release directory) are not read by these templates.
    return env.from_string(text).render(**values)


class Units(unittest.TestCase):
    def test_the_path_unit_is_never_stopped_by_a_burst_of_requests(self) -> None:
        self.assertRegex(render("enrol-tenant-backup.path.j2"), r"(?m)^TriggerLimitIntervalSec=0$")

    def test_the_service_is_never_stopped_by_the_start_limit(self) -> None:
        self.assertRegex(render("enrol-tenant-backup.service.j2"), r"(?m)^StartLimitIntervalSec=0$")

    def test_a_timer_reruns_the_oneshot_so_nothing_waits_for_a_past_change(self) -> None:
        text = render("enrol-tenant-backup.timer.j2")
        values = role_vars()
        self.assertRegex(text, r"(?m)^OnUnitInactiveSec=\d+min$")
        self.assertRegex(text, r"(?m)^OnBootSec=\d+min$")
        self.assertIn(f"Unit={values['tenant_backup_enrol_service_name']}\n", text)

    def test_the_oneshot_gives_one_first_dump_its_whole_time(self) -> None:
        self.assertRegex(render("enrol-tenant-backup.service.j2"), r"(?m)^TimeoutStartSec=3h$")


class Layout(unittest.TestCase):
    def test_the_exchange_is_root_s_own_directory_outside_the_controllers_state(self) -> None:
        values = role_vars()
        base = str(values["tenant_backup_enrol_base_dir"])
        self.assertNotIn("provisioning-controller", base)
        self.assertEqual(os.path.dirname(str(values["tenant_backup_enrol_requests_dir"])), base)
        self.assertEqual(os.path.dirname(str(values["tenant_backup_enrol_results_dir"])), base)

    def test_the_storage_key_is_read_where_the_sealed_value_role_writes_it(self) -> None:
        values = role_vars()
        for name in (
            "tenant_backup_enrol_spare_key_id_file",
            "tenant_backup_enrol_spare_secret_file",
        ):
            self.assertRegex(str(values[name]), r"^/etc/branchleft/sealed/[a-z0-9-]+$")

    def test_the_controller_unit_may_write_the_requests_directory_the_role_makes(self) -> None:
        values = role_vars()
        unit = os.path.join(
            ROLE, "..", "provisioning_controller_host", "files", "provisioning-controller.service"
        )
        with open(unit, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn(f"ReadWritePaths=-{values['tenant_backup_enrol_requests_dir']}\n", text)

    def test_the_controller_config_names_the_base_the_role_makes(self) -> None:
        values = role_vars()
        template = os.path.join(
            ROLE, "..", "provisioning_controller_host", "templates", "config.json.j2"
        )
        with open(template, encoding="utf-8") as handle:
            text = handle.read()
        base = re.escape(str(values["tenant_backup_enrol_base_dir"]))
        self.assertTrue(re.search(rf'"backupEnrolDir": "{base}"', text))


def flat_tasks(items: list[object]) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for item in items:
        if not isinstance(item, dict):
            raise TypeError
        if "block" in item:
            block = item["block"]
            if not isinstance(block, list):
                raise TypeError
            out.extend(flat_tasks(block))
        else:
            out.append(item)
    return out


def module_args(task: dict[str, object], module: str) -> dict[str, object]:
    """The arguments of `module` in this task, or an empty mapping when the task has none."""
    args = task.get(module)
    return args if isinstance(args, dict) else {}


class ASecretFileIsNeverReadableByOthers(unittest.TestCase):
    """The environment file holds the storage key. A template onto a file that does not exist
    yet lands first at the default mode (0644) and gets its own mode afterwards, so another
    account can read the key in between. The file is therefore made empty, root-only, first: the
    key is only ever written over a file that already has its final owner and mode."""

    def tasks(self) -> list[dict[str, object]]:
        with open(os.path.join(ROLE, "tasks", "main.yml"), encoding="utf-8") as handle:
            return flat_tasks(yaml.safe_load(handle))

    def test_the_file_exists_empty_and_root_only_before_the_key_is_written_into_it(self) -> None:
        tasks = self.tasks()
        written = [
            i
            for i, t in enumerate(tasks)
            if "ansible.builtin.template" in t
            and module_args(t, "ansible.builtin.template").get("src")
            == "enrol-tenant-backup.env.j2"
        ]
        self.assertEqual(len(written), 1)
        before = tasks[: written[0]]
        made = [
            t
            for t in before
            if "ansible.builtin.copy" in t
            and module_args(t, "ansible.builtin.copy").get("dest")
            == "{{ tenant_backup_enrol_env_file }}"
        ]
        self.assertEqual(
            len(made),
            1,
            "no task makes the file empty and root-only before the key goes in",
        )
        args = module_args(made[0], "ansible.builtin.copy")
        self.assertEqual(args.get("content"), "")
        self.assertIs(args.get("force"), False)
        self.assertEqual(
            (args.get("owner"), args.get("group"), args.get("mode")),
            ("root", "root", "0600"),
        )

    def test_the_template_itself_asks_for_the_same_owner_and_mode(self) -> None:
        for task in self.tasks():
            args = module_args(task, "ansible.builtin.template")
            if args and args.get("src") == "enrol-tenant-backup.env.j2":
                self.assertEqual(
                    (args.get("owner"), args.get("group"), args.get("mode")),
                    ("root", "root", "0600"),
                )
                self.assertIs(task.get("no_log"), True)


if __name__ == "__main__":
    unittest.main()
