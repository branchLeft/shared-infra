"""The units and paths the role installs, rendered from its real templates and vars.

Each case is one the second review found missing: a path unit that stops after a burst of requests, no
timer to take up a request that arrived during a run, an exchange directory inside the controller's own
state, and a storage key read from a path the sealed-value role does not write.
"""

import os
import re
import unittest

import jinja2
import yaml

ROLE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def role_vars() -> dict[str, object]:
    with open(os.path.join(ROLE, "vars", "main.yml"), encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def render(name: str) -> str:
    values = role_vars()
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
    with open(os.path.join(ROLE, "templates", name), encoding="utf-8") as handle:
        text = handle.read()
    # The role's vars refer to each other only through plain values here; the ones that name another
    # role's variable (the release directory) are not read by these templates.
    return env.from_string(text).render(**values)


class Units(unittest.TestCase):
    def test_the_path_unit_is_never_stopped_by_a_burst_of_requests(self) -> None:
        self.assertRegex(render("enrol-tenant-backup.path.j2"), r"(?m)^TriggerLimitIntervalSec=0$")

    def test_the_service_is_never_stopped_by_the_start_limit(self) -> None:
        self.assertRegex(render("enrol-tenant-backup.service.j2"), r"(?m)^StartLimitIntervalSec=0$")

    def test_a_timer_starts_the_same_oneshot_again_so_nothing_waits_for_a_change_that_has_happened(self) -> None:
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
        for name in ("tenant_backup_enrol_spare_key_id_file", "tenant_backup_enrol_spare_secret_file"):
            self.assertRegex(str(values[name]), r"^/etc/branchleft/sealed/[a-z0-9-]+$")

    def test_the_controller_unit_may_write_the_requests_directory_the_role_makes(self) -> None:
        values = role_vars()
        unit = os.path.join(ROLE, "..", "provisioning_controller_host", "files", "provisioning-controller.service")
        with open(unit, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn(f"ReadWritePaths=-{values['tenant_backup_enrol_requests_dir']}\n", text)

    def test_the_controller_config_names_the_base_the_role_makes(self) -> None:
        values = role_vars()
        template = os.path.join(ROLE, "..", "provisioning_controller_host", "templates", "config.json.j2")
        with open(template, encoding="utf-8") as handle:
            text = handle.read()
        self.assertTrue(re.search(r'"backupEnrolDir": "%s"' % re.escape(str(values["tenant_backup_enrol_base_dir"])), text))


if __name__ == "__main__":
    unittest.main()
