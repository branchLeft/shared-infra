"""The demo gate role: off with no digest, held to its pinned files, and the key made once."""

import hashlib
import re
import unittest
from pathlib import Path
from typing import Any

import yaml

ROLE = Path(__file__).resolve().parents[2]
PINNED = ROLE / "files" / "ghost-platform"
PROVISION = PINNED / "demo-host" / "provision"


def load(path: Path) -> Any:  # noqa: ANN401
    """Return the parsed YAML of one role file."""
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def constants() -> dict[str, Any]:
    """Return the role's constants, which a caller cannot override."""
    loaded: dict[str, Any] = load(ROLE / "vars" / "main.yml")
    return loaded


def task_files() -> dict[str, list[dict[str, Any]]]:
    """Return each task file's tasks, by file name."""
    return {path.name: load(path) for path in sorted((ROLE / "tasks").glob("*.yml"))}


def python_constant(name: str) -> str:
    """Return one top-level string constant of the pinned launcher.

    Raises:
        LookupError: the launcher has no such constant.
    """
    text = (PROVISION / "demo_gate.py").read_text(encoding="utf-8")
    found = re.search(rf'^{name} = (?:f)?"([^"\n]*)"', text, re.MULTILINE)
    if found is None:
        raise LookupError(name)
    return found.group(1)


class OffByDefaultTests(unittest.TestCase):
    """No digest: nothing is written, and only the skip message runs."""

    def test_the_digest_defaults_to_empty(self) -> None:
        self.assertEqual("", load(ROLE / "defaults" / "main.yml")["demo1_gate_image_digest"])

    def test_every_write_is_behind_the_one_include_guarded_by_the_digest(self) -> None:
        files = task_files()
        main = files["main.yml"]
        install = [t for t in main if "ansible.builtin.include_tasks" in t]
        self.assertEqual(["_install.yml"], [t["ansible.builtin.include_tasks"] for t in install])
        self.assertEqual("demo1_gate_image_digest | length > 0", install[0].get("when"))
        writers = {
            "ansible.builtin.copy",
            "ansible.builtin.file",
            "ansible.builtin.command",
            "ansible.builtin.systemd_service",
        }
        for task in main:
            with self.subTest(task=task["name"]):
                self.assertFalse(writers & set(task))

    def test_nothing_includes_the_install_file_but_main(self) -> None:
        for name, tasks in task_files().items():
            for task in tasks:
                target = task.get("ansible.builtin.include_tasks")
                if target == "_install.yml":
                    self.assertEqual("main.yml", name)

    def test_the_malformed_digest_is_refused_before_anything_else(self) -> None:
        first = task_files()["main.yml"][0]
        self.assertIn("ansible.builtin.assert", first)
        text = "".join(first["ansible.builtin.assert"]["that"])
        self.assertIn("demo1_gate_digest_pattern", text)
        pattern = re.compile(
            constants()["demo1_gate_digest_pattern"].replace(r"\A", "^").replace(r"\Z", "$")
        )
        self.assertTrue(pattern.match("sha256:" + "a" * 64))
        for bad in ("sha256:" + "A" * 64, "sha256:" + "a" * 63, "latest", "x/y@sha256:" + "a" * 64):
            self.assertIsNone(pattern.match(bad), bad)


class PinnedFilesTests(unittest.TestCase):
    """The copies are the pinned bytes, and the role's paths are the launcher's own."""

    def test_each_copy_matches_its_pin_and_no_other_file_is_carried(self) -> None:
        pins = constants()["demo1_gate_files"]
        carried = sorted(str(p.relative_to(PINNED)) for p in PINNED.rglob("*") if p.is_file())
        self.assertEqual(sorted(p["path"] for p in pins), carried)
        for pin in pins:
            digest = hashlib.sha256((PINNED / pin["path"]).read_bytes()).hexdigest()
            self.assertEqual(pin["sha256"], digest, pin["path"])

    def test_the_unit_names_the_launcher_and_the_pin_and_key_the_role_writes(self) -> None:
        consts = constants()
        unit = (PROVISION / "branchleft-demo-gate.service").read_text(encoding="utf-8")
        self.assertIn(f"/usr/bin/python3 -I {consts['demo1_gate_program_dest']} run", unit)
        self.assertIn(f"AssertPathExists={consts['demo1_gate_pin_file']}", unit)
        self.assertIn(f"EnvironmentFile={consts['demo1_gate_pin_file']}", unit)
        self.assertIn(f"AssertPathExists={consts['demo1_gate_key_file']}", unit)

    def test_the_launcher_wants_the_pin_the_key_and_the_gate_uid_the_role_makes(self) -> None:
        consts = constants()
        self.assertEqual(consts["demo1_gate_pin_file"], python_constant("IMAGE_ENV_PATH"))
        self.assertEqual(consts["demo1_gate_key_dir"], python_constant("SIGNING_KEY_DIR"))
        self.assertEqual(consts["demo1_gate_image_name"], python_constant("GATE_IMAGE_NAME"))
        text = (PROVISION / "demo_gate.py").read_text(encoding="utf-8")
        self.assertIn(f"GATE_UID = {consts['demo1_gate_uid']}\n", text)
        self.assertIn("SIGNING_KEY_MODE = 0o400\n", text)
        self.assertGreaterEqual(consts["demo1_gate_key_bytes"], 32)
        self.assertEqual(consts["demo1_gate_uid"], consts["demo1_gate_gid"])

    def test_the_directories_the_role_makes_are_the_tmpfiles_entry(self) -> None:
        consts = constants()
        entries = {}
        for line in (
            (PROVISION / "branchleft-demo-gate.tmpfiles").read_text(encoding="utf-8").splitlines()
        ):
            if line.startswith("d "):
                _, path, mode, owner, group, _ = line.split()
                entries[path] = (mode, owner, group)
        loop = next(t for t in task_files()["_install.yml"] if t.get("loop"))
        owners = {
            row["path"].removeprefix("{{ ").removesuffix(" }}"): row["owner"]
            .removeprefix("{{ ")
            .removesuffix(" }}")
            for row in loop["loop"]
        }
        self.assertEqual(
            {
                "demo1_gate_state_dir": "root",
                "demo1_gate_traffic_dir": "demo1_gate_uid",
                "demo1_gate_key_dir": "root",
            },
            owners,
        )
        self.assertEqual("0755", loop["ansible.builtin.file"]["mode"])
        self.assertEqual(
            {
                consts["demo1_gate_state_dir"]: ("0755", "root", "root"),
                consts["demo1_gate_traffic_dir"]: ("0755", "1000", "1000"),
                consts["demo1_gate_key_dir"]: ("0755", "root", "root"),
            },
            entries,
        )
        self.assertEqual(1000, consts["demo1_gate_uid"])

    def test_the_role_names_no_registry_and_runs_no_docker_verb_that_fetches_or_loads(self) -> None:
        for name, tasks in task_files().items():
            text = yaml.safe_dump(tasks, width=10_000)
            with self.subTest(file=name):
                self.assertNotIn("ghcr.io", text)
                self.assertNotIn("community.docker", text)
            for task in tasks:
                argv = task.get("ansible.builtin.command", {}).get("argv", [])
                if argv and argv[0] == "/usr/bin/docker":
                    self.assertIn(argv[1], {"image", "container"}, task["name"])
                    self.assertEqual("inspect", argv[2], task["name"])


class KeyTests(unittest.TestCase):
    """The key is made once on the host, never read, and never in a variable."""

    def setUp(self) -> None:
        """Read the key tasks."""
        self.tasks = task_files()["_key.yml"]

    def by_name(self, fragment: str) -> dict[str, Any]:
        """Return the one task whose name holds the fragment."""
        found = [t for t in self.tasks if fragment in t["name"]]
        self.assertEqual(1, len(found), fragment)
        return found[0]

    def test_the_bytes_come_from_openssl_every_time_into_a_root_only_scratch_directory(
        self,
    ) -> None:
        made = self.by_name("random bytes")
        args = made["ansible.builtin.command"]
        self.assertEqual(["/usr/bin/openssl", "rand", "-out"], args["argv"][:3])
        self.assertNotIn("creates", args)  # a leftover scratch file is overwritten, never adopted
        scratch = self.by_name("scratch directory, root")["ansible.builtin.file"]
        self.assertEqual(
            ("root", "root", "0700"), (scratch["owner"], scratch["group"], scratch["mode"])
        )
        consts = constants()
        self.assertTrue(
            consts["demo1_gate_key_scratch_file"].startswith(
                consts["demo1_gate_key_scratch_dir"] + "/"
            )
        )
        self.assertTrue(
            consts["demo1_gate_key_scratch_dir"].startswith(consts["demo1_gate_key_dir"] + "/")
        )

    def test_the_key_has_its_owner_and_mode_before_it_reaches_the_open_directory(self) -> None:
        names = [t["name"] for t in self.tasks]
        mode_at = names.index(self.by_name("owner and mode while it is still")["name"])
        move_at = names.index(self.by_name("Move the key into place")["name"])
        make_at = names.index(self.by_name("random bytes")["name"])
        self.assertLess(make_at, mode_at)
        self.assertLess(mode_at, move_at)
        mode = self.tasks[mode_at]["ansible.builtin.file"]
        self.assertEqual("{{ demo1_gate_key_scratch_file }}", mode["path"])
        self.assertEqual(("{{ demo1_gate_uid }}", "0400"), (mode["owner"], mode["mode"]))
        argv = self.tasks[move_at]["ansible.builtin.command"]["argv"]
        self.assertEqual("/usr/bin/mv", argv[0])
        self.assertIn("--no-clobber", argv)
        self.assertEqual(
            ["{{ demo1_gate_key_scratch_file }}", "{{ demo1_gate_key_file }}"], argv[-2:]
        )

    def test_nothing_writes_the_key_by_copy_or_sets_its_mode_after_the_rename(self) -> None:
        for name, tasks in task_files().items():
            for task in tasks:
                with self.subTest(file=name, task=task["name"]):
                    for module in ("ansible.builtin.copy", "ansible.builtin.template"):
                        if module in task:
                            self.assertNotIn("key_file", str(task[module].get("dest", "")))
        after = self.tasks[
            [t["name"] for t in self.tasks].index(
                "Hold an existing key to the owner and mode the launcher requires"
            ) :
        ]
        for task in after:
            self.assertEqual("demo1_gate_key_usable", task["when"], task["name"])

    def test_a_key_is_made_only_when_none_usable_is_there_and_a_short_one_is_removed(self) -> None:
        for task in self.tasks:
            if any(m in task for m in ("ansible.builtin.command", "ansible.builtin.copy")):
                self.assertIn("not demo1_gate_key_usable", task["when"], task["name"])
        usable = self.by_name("whether a usable key")["ansible.builtin.set_fact"]
        self.assertIn(">= 32", usable["demo1_gate_key_usable"])
        gone = self.by_name("too short to be one")["ansible.builtin.file"]
        self.assertEqual("absent", gone["state"])

    def test_no_task_reads_hashes_registers_or_prints_the_key(self) -> None:
        for name, tasks in task_files().items():
            for task in tasks:
                text = yaml.safe_dump(task, width=10_000)
                if "key_file" not in text and "key_scratch_file" not in text:
                    continue
                with self.subTest(file=name, task=task["name"]):
                    self.assertNotIn("slurp", text)
                    self.assertNotIn("lookup", text)
                    self.assertNotIn("fetch", text)
                    if "ansible.builtin.stat" in task:
                        self.assertIs(False, task["ansible.builtin.stat"]["get_checksum"])
                    if "ansible.builtin.stat" not in task:
                        self.assertNotIn("register", task)

    def test_an_existing_key_is_held_to_owner_and_mode_only(self) -> None:
        held = self.by_name("Hold an existing key")["ansible.builtin.file"]
        self.assertEqual("file", held["state"])
        self.assertEqual("0400", held["mode"])
        self.assertNotIn("content", held)


class SignInTests(unittest.TestCase):
    """The gate is told where the portal signs a link, and has a folder for spent links."""

    def test_the_address_is_the_front_doors_own_open_path(self) -> None:
        owner = load(ROLE.parents[1] / "owner_vars" / "ops1.yml")
        host = owner["control_plane_db_identity_hostnames"]["frontdoor"]
        self.assertEqual(f"https://{host}/trial/open", constants()["demo1_gate_sign_in_url"])

    def test_a_drop_in_sets_it_and_the_pin_file_stays_one_line(self) -> None:
        tasks = task_files()["_install.yml"]
        drop_in = next(t for t in tasks if t["name"] == "Tell the gate where the portal signs in")
        copy = drop_in["ansible.builtin.copy"]
        self.assertEqual("{{ demo1_gate_sign_in_dropin }}", copy["dest"])
        self.assertEqual(
            "[Service]\nEnvironment=GATE_PORTAL_SIGN_IN_URL={{ demo1_gate_sign_in_url }}\n",
            copy["content"],
        )
        self.assertEqual("Reload systemd manager", drop_in["notify"])
        self.assertEqual(
            f"{constants()['demo1_gate_unit_dest']}.d/sign-in.conf",
            constants()["demo1_gate_sign_in_dropin"],
        )
        names = [t["name"] for t in tasks]
        self.assertLess(
            names.index(drop_in["name"]), names.index("Load the unit before it is handled")
        )
        pin = next(t for t in tasks if t["name"] == "Write the gate's image pin")
        self.assertEqual(1, pin["ansible.builtin.copy"]["content"].count("\n"))

    def test_the_spent_link_folder_is_the_gate_users_alone(self) -> None:
        tasks = task_files()["_install.yml"]
        made = next(t for t in tasks if t["name"] == "Make the folder of spent sign-in links")
        self.assertEqual(
            {
                "path": "{{ demo1_gate_invite_dir }}",
                "state": "directory",
                "owner": "{{ demo1_gate_uid }}",
                "group": "{{ demo1_gate_gid }}",
                "mode": "0700",
            },
            made["ansible.builtin.file"],
        )
        self.assertEqual(
            "/var/lib/branchleft/demo-gate/invites", constants()["demo1_gate_invite_dir"]
        )

    def test_a_changed_drop_in_restarts_a_running_gate(self) -> None:
        tasks = task_files()["_start.yml"]
        restart = next(t for t in tasks if t["name"].startswith("Restart a gate"))
        self.assertIn("demo1_gate_sign_in_result is changed", " ".join(restart["when"]))


class StartTests(unittest.TestCase):
    """The unit starts only on an image that is on the host, and must stay up."""

    def test_a_start_is_read_back_and_refused_unless_the_unit_is_active(self) -> None:
        tasks = task_files()["_start.yml"]
        refuse = next(t for t in tasks if t["name"] == "Refuse a gate that is not running")
        self.assertIn(
            "demo1_gate_active.stdout | trim == 'active'", refuse["ansible.builtin.assert"]["that"]
        )
        names = [t["name"] for t in tasks]
        self.assertLess(
            names.index(
                "Restart a gate that is running another image or an older launcher or unit"
            ),
            names.index(refuse["name"]),
        )

    def test_every_start_or_restart_waits_for_the_image(self) -> None:
        tasks = task_files()["_start.yml"]
        starts = [t for t in tasks if "ansible.builtin.systemd_service" in t]
        self.assertEqual(2, len(starts))
        for task in starts:
            self.assertIn("demo1_gate_image_inspect.rc == 0", task["when"], task["name"])

    def test_the_reads_run_in_check_mode_and_change_nothing(self) -> None:
        for task in task_files()["_start.yml"]:
            if "ansible.builtin.command" in task:
                self.assertIs(False, task["check_mode"], task["name"])
                self.assertIs(False, task["changed_when"], task["name"])


if __name__ == "__main__":
    unittest.main()
