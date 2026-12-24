"""Unit tests for how the tenant metrics reader is installed: its unit, timer, paths and flag agree.

These read the files the role installs and the exporter unit it names. They need no host, no
systemd and no Ansible run. They fail in seconds when a path, a flag or a hardening line drifts
between the program, the service, the timer, the role's variables and the exporter's unit.
"""

import importlib.util
import re
import unittest
from pathlib import Path
from types import ModuleType

ROLE = Path(__file__).resolve().parents[2]
FILES = ROLE / "files"
PROGRAM = FILES / "branchleft_tenant_metrics_reader.py"
SERVICE = FILES / "branchleft-tenant-metrics-reader.service"
TIMER = FILES / "branchleft-tenant-metrics-reader.timer"
TASKS = ROLE / "tasks" / "_tenant_metrics_reader.yml"
VARS = ROLE / "vars" / "main.yml"
EXPORTER_UNIT = ROLE.parents[2] / "hetzner" / "provision" / "node-exporter.service"
EXPORTER_COPY = FILES / "node-exporter.service"

TENANT_DIR = "/var/lib/branchleft/tenant-metrics-exporter"


def load_program() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "branchleft_tenant_metrics_reader_install", PROGRAM
    )
    if spec is None or spec.loader is None:
        raise ImportError(str(PROGRAM))
    module = importlib.util.module_from_spec(spec)
    import sys

    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def role_var(name: str) -> str:
    match = re.search(
        rf"^{re.escape(name)}: (\S+)$", VARS.read_text(encoding="utf-8"), re.MULTILINE
    )
    if match is None:
        raise KeyError(name)
    return match.group(1)


def unit_lines(path: Path, section: str) -> dict[str, str]:
    """Return the key=value lines of one section of a unit file, last value wins."""
    values: dict[str, str] = {}
    current = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            current = line
            continue
        if current == f"[{section}]" and "=" in line and not line.startswith("#"):
            key, _, value = line.partition("=")
            values[key] = value
    return values


class ExporterFlag(unittest.TestCase):
    def test_the_exporter_unit_names_the_tenant_directory_as_a_textfile_directory(self) -> None:
        exec_start = unit_lines(EXPORTER_UNIT, "Service")["ExecStart"]
        self.assertIn(f"--collector.textfile.directory={TENANT_DIR}", exec_start.split())

    def test_the_role_variable_names_the_same_directory(self) -> None:
        self.assertEqual(role_var("node_exporter_tenant_metrics_textfile_dir"), TENANT_DIR)

    def test_the_role_copy_of_the_exporter_unit_is_the_same_file(self) -> None:
        self.assertEqual(EXPORTER_COPY.resolve(), EXPORTER_UNIT.resolve())


class ReaderService(unittest.TestCase):
    def setUp(self) -> None:
        self.service = unit_lines(SERVICE, "Service")
        self.exec_start = self.service["ExecStart"].split()

    def test_it_runs_the_program_the_role_installs(self) -> None:
        self.assertEqual(self.exec_start[0], role_var("node_exporter_tenant_metrics_reader_bin"))

    def test_it_writes_to_the_tenant_directory_and_reads_the_docker_volumes(self) -> None:
        self.assertEqual(self.exec_start[self.exec_start.index("--output") + 1], TENANT_DIR)
        self.assertEqual(
            self.exec_start[self.exec_start.index("--volumes-root") + 1], "/var/lib/docker/volumes"
        )

    def test_the_program_defaults_match_the_unit(self) -> None:
        program = load_program()
        self.assertEqual(str(program.DEFAULT_OUTPUT), TENANT_DIR)
        self.assertEqual(str(program.DEFAULT_VOLUMES_ROOT), "/var/lib/docker/volumes")

    def test_it_is_hardened_like_the_slot_image_writer(self) -> None:
        self.assertEqual(self.service["Type"], "oneshot")
        self.assertEqual(self.service["User"], "root")
        self.assertEqual(self.service["NoNewPrivileges"], "true")
        self.assertEqual(self.service["ProtectSystem"], "strict")
        self.assertEqual(self.service["PrivateTmp"], "true")

    def test_its_only_writable_path_is_the_tenant_directory(self) -> None:
        self.assertEqual(self.service["ReadWritePaths"], TENANT_DIR)

    def test_a_run_that_hangs_is_stopped_well_before_the_next_timer_tick(self) -> None:
        # The timer fires every 60 seconds; a run stopped at 30 seconds leaves room for the next
        # one.
        self.assertEqual(self.service["TimeoutStartSec"], "30s")
        timer_interval = int(unit_lines(TIMER, "Timer")["OnUnitActiveSec"].removesuffix("s"))
        self.assertLessEqual(
            int(self.service["TimeoutStartSec"].removesuffix("s")) * 2, timer_interval
        )


class ReaderTimer(unittest.TestCase):
    def test_it_runs_every_sixty_seconds(self) -> None:
        timer = unit_lines(TIMER, "Timer")
        self.assertEqual(timer["OnUnitActiveSec"], "60s")
        self.assertEqual(timer["Persistent"], "true")

    def test_the_timer_is_wanted_by_the_timers_target(self) -> None:
        self.assertEqual(unit_lines(TIMER, "Install")["WantedBy"], "timers.target")


class RoleTasks(unittest.TestCase):
    def test_the_tasks_install_the_files_that_exist(self) -> None:
        text = TASKS.read_text(encoding="utf-8")
        self.assertTrue(PROGRAM.is_file())
        self.assertTrue(SERVICE.is_file() and TIMER.is_file())
        self.assertIn("src: branchleft_tenant_metrics_reader.py", text)
        self.assertIn("branchleft-tenant-metrics-reader.service", text)
        self.assertIn("branchleft-tenant-metrics-reader.timer", text)

    def test_the_timer_is_enabled_only_in_a_real_run(self) -> None:
        self.assertIn("when: not ansible_check_mode", TASKS.read_text(encoding="utf-8"))

    def test_the_program_is_installed_where_the_unit_runs_it(self) -> None:
        self.assertEqual(
            role_var("node_exporter_tenant_metrics_reader_bin"),
            "/usr/local/sbin/branchleft-tenant-metrics-reader",
        )


if __name__ == "__main__":
    unittest.main()
