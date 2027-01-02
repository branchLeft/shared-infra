"""Unit tests for the media_backup role's pins, units and gates.

The Molecule scenario proves the role on a host. These hold the things it
cannot see cheaply: the shape of every pin, the order and hardening of the
service unit, the one home of the request ceiling, and that no task reads a
secret.
"""

import re
import unittest
from pathlib import Path
from typing import Any

import yaml

ROLE = Path(__file__).resolve().parents[2]


def _load(name: str) -> dict[str, Any]:
    loaded: dict[str, Any] = yaml.safe_load((ROLE / name).read_text())
    return loaded


DEFAULTS = _load("defaults/main.yml")
VARS = _load("vars/main.yml")
SERVICE = (ROLE / "templates" / "branchleft-media-backup.service.j2").read_text()
TIMER = (ROLE / "templates" / "branchleft-media-backup.timer.j2").read_text()
TASKS = (ROLE / "tasks" / "main.yml").read_text()


PUBLISH_TASK = "Publish the public half of the manifest signing key, root-owned and world-readable"


class PinTests(unittest.TestCase):
    def test_the_commit_is_a_full_sha(self) -> None:
        self.assertRegex(str(DEFAULTS["media_backup_source_sha"]), r"\A[0-9a-f]{40}\Z")

    def test_every_file_has_a_checksum_and_the_release_holds_what_the_program_needs(self) -> None:
        files = DEFAULTS["media_backup_release_files"]
        paths = [f["path"] for f in files]
        self.assertEqual(len(paths), len(set(paths)))
        for f in files:
            self.assertRegex(f["sha256"], r"\A[0-9a-f]{64}\Z", f["path"])
        self.assertEqual(set(VARS["media_backup_required_paths"]), set(paths))

    def test_the_program_imports_only_files_in_the_release(self) -> None:
        # The program, its restore module, the storage shim, the recipients module and the
        # signer it loads by path: the five files, no more. A sixth import means a sixth pin.
        self.assertEqual(len(VARS["media_backup_required_paths"]), 5)


class UnitTests(unittest.TestCase):
    def test_the_check_runs_before_the_run(self) -> None:
        self.assertLess(SERVICE.index("ExecStartPre="), SERVICE.index("ExecStart="))
        self.assertIn("--check", SERVICE.split("ExecStartPre=")[1].splitlines()[0])
        self.assertNotIn("--check", SERVICE.split("\nExecStart=")[1].splitlines()[0])

    def test_the_service_is_hardened_like_the_nightly_worker(self) -> None:
        for line in (
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
            "CapabilityBoundingSet=",
            "UMask=0077",
            "TimeoutStartSec=12h",
        ):
            self.assertIn(line, SERVICE)

    def test_the_service_runs_as_the_service_account_not_root(self) -> None:
        self.assertRegex(SERVICE, r"(?m)^User=\{\{ media_backup_account \}\}$")
        self.assertNotRegex(SERVICE, r"(?m)^User=root")

    def test_no_value_is_in_the_unit(self) -> None:
        # The settings and the keys are in the owner-placed file. Only two names are set here, and
        # neither is a key.
        names = re.findall(r"(?m)^Environment=([A-Z_]+)=", SERVICE)
        self.assertEqual(
            sorted(names),
            ["MEDIA_BACKUP_MANIFEST_SIGNING_KEY_FILE", "MEDIA_BACKUP_MAX_REQUESTS_PER_SECOND"],
        )

    def test_the_timer_is_nightly_and_catches_up(self) -> None:
        # Owner's floor: "at worst nightly backups".
        self.assertIn("Persistent=true", TIMER)
        self.assertEqual(DEFAULTS["media_backup_calendar"], "*-*-* 05:00:00")


class CeilingTests(unittest.TestCase):
    def test_the_default_is_inside_the_range_the_program_accepts(self) -> None:
        # media_backup_weekly.py refuses outside 1..400 and the provider allows 750.
        self.assertEqual(VARS["media_backup_rate_max"], 400)
        rate = DEFAULTS["media_backup_max_requests_per_second"]
        self.assertTrue(1 <= rate <= 400)


class GateTests(unittest.TestCase):
    def test_no_task_reads_a_file_or_a_secret(self) -> None:
        forbidden = ("ansible.builtin.slurp", "lookup('file'", "lookup('ansible.builtin.file'")
        for text in (*forbidden, "ansible.builtin.shell"):
            self.assertNotIn(text, TASKS)

    def test_the_timer_task_is_held_by_the_disable_variable(self) -> None:
        block = TASKS.split("- name: Hold the weekly timer")[1]
        held = "media_backup_timer_enabled | bool or media_backup_timer_may_disable | bool"
        self.assertIn(held, block)

    def test_the_switch_reads_the_host_timer_state_as_well_as_the_variable(self) -> None:
        # Medium 5: with may_disable false the timer is left running, so the switch must read the
        # host's state, not only the variable. The probe comes before the switch write, and the write
        # is 1 when either says on. Sabotage: drop the probe term and this goes red.
        probe = TASKS.split("- name: Look at whether the weekly timer is enabled on the host")[1]
        probe, switch = probe.split("- name: Write the timer switch the alert rule reads")
        self.assertIn("systemctl", probe)
        self.assertIn("is-enabled", probe)
        self.assertIn("failed_when: false", probe)
        self.assertIn("media_backup_timer_enabled | bool or media_backup_timer_enabled_probe.rc == 0", switch)

    def test_enabling_is_refused_for_each_file_the_program_needs(self) -> None:
        names = (
            "media_backup_settings_file",
            "media_backup_folders_file",
            "media_backup_recipients_file",
            "media_backup_signing_key_file",
        )
        for name in names:
            self.assertIn("- '{{ " + name + " }}'", TASKS)

    def test_the_role_never_writes_the_recipients_file(self) -> None:
        files = VARS["media_backup_private_files"]
        self.assertNotIn("media_backup_recipients_file", " ".join(str(f["path"]) for f in files))

    def test_the_owner_placed_file_is_closed(self) -> None:
        by_path = {str(f["path"]): f for f in VARS["media_backup_private_files"]}
        folders = by_path["{{ media_backup_folders_file }}"]
        self.assertEqual(
            (folders["owner"], folders["group"], folders["mode"]),
            ("root", "{{ media_backup_account }}", "0640"),
        )

    def test_the_settings_file_is_sealed_and_never_written_by_the_role(self) -> None:
        # The settings file arrives sealed (host_age_identity). It is not an owner-placed file
        # of the role, so the role neither creates it nor sets its attributes.
        paths = [str(f["path"]) for f in VARS["media_backup_private_files"]]
        self.assertNotIn("{{ media_backup_settings_file }}", paths)
        self.assertNotIn("media_backup_env_file", VARS)
        self.assertEqual(
            DEFAULTS["media_backup_settings_file"], "/etc/branchleft/sealed/media-backup"
        )
        self.assertIs(DEFAULTS["media_backup_enabled"], False)


class SigningKeyTests(unittest.TestCase):
    def _task(self, name: str) -> str:
        return TASKS.split("- name: " + name)[1].split("\n- name: ")[0]

    def test_the_key_is_made_on_the_host_by_argument_list_never_a_shell(self) -> None:
        block = self._task("Make the manifest signing key on the host when it is absent")
        self.assertIn("ansible.builtin.command:", block)
        self.assertIn("argv:", block)
        self.assertIn("- ssh-keygen", block)
        self.assertIn("creates: '{{ media_backup_signing_key_file }}'", block)
        self.assertNotIn("shell", block)

    def test_the_key_is_not_an_owner_placed_file(self) -> None:
        paths = [str(f["path"]) for f in VARS["media_backup_private_files"]]
        self.assertNotIn("{{ media_backup_signing_key_file }}", paths)

    def test_the_key_is_root_owned_readable_by_the_account_group_only(self) -> None:
        block = self._task("Set the owner, group and mode of the manifest signing key")
        self.assertIn("path: '{{ media_backup_signing_key_file }}'", block)
        self.assertIn("owner: root", block)
        self.assertIn("group: '{{ media_backup_account }}'", block)
        self.assertIn("mode: '0640'", block)

    def test_the_key_is_made_after_the_directory_and_the_account_exist(self) -> None:
        self.assertLess(
            TASKS.index("Refuse a host with no service account"),
            TASKS.index("Make the manifest signing key on the host when it is absent"),
        )
        self.assertLess(
            TASKS.index("Create each owner-placed file empty when absent"),
            TASKS.index("Make the manifest signing key on the host when it is absent"),
        )

    def test_the_key_tool_package_is_installed_before_the_key_is_made(self) -> None:
        # The Molecule image has no ssh-keygen, so the role must provide the package itself.
        block = self._task("Install ssh-keygen, the key tool")
        self.assertIn("ansible.builtin.apt:", block)
        self.assertIn("name: '{{ media_backup_ssh_package }}'", block)
        self.assertEqual(VARS["media_backup_ssh_package"], "openssh-client")
        self.assertLess(
            TASKS.index("Install ssh-keygen, the key tool"),
            TASKS.index("Make the manifest signing key on the host when it is absent"),
        )

    def test_the_public_half_is_published_root_0644_not_derived(self) -> None:
        # ssh-keygen -y refuses the 0640 key, so the public half is never derived after it is set.
        self.assertNotIn("- -y", TASKS)
        self.assertNotIn("Read the public half of the manifest signing key", TASKS)
        refuse = self._task("Refuse a signing key with no public half beside it")
        self.assertIn("media_backup_signing_public_stat.stat.exists", refuse)
        publish = self._task(PUBLISH_TASK)
        self.assertIn("path: '{{ media_backup_signing_public_file }}'", publish)
        self.assertIn("owner: root", publish)
        self.assertIn("mode: '0644'", publish)
        self.assertLess(
            TASKS.index("Set the owner, group and mode of the manifest signing key"),
            TASKS.index(PUBLISH_TASK),
        )

    def test_the_public_path_is_not_the_private_key(self) -> None:
        self.assertEqual(
            VARS["media_backup_signing_public_file"],
            str(VARS["media_backup_signing_key_file"]) + ".pub",
        )

    def test_the_converge_never_removes_or_places_the_signing_key(self) -> None:
        # Idempotence must measure the role: a converge that deletes the key, or writes a stand-in
        # over it, would hide a regenerated key.
        converge = (ROLE / "molecule" / "default" / "converge.yml").read_text()
        self.assertNotIn("state: absent", converge)
        self.assertNotIn("media-backup-manifest-signing-key\n", converge)
        self.assertNotIn("media-backup-manifest-signing-key'", converge)


if __name__ == "__main__":
    unittest.main()
