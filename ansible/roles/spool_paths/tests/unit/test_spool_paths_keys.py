"""Tests that hold the key the role makes for a keyed host, and the jump hop that uses it.

Judged without a host: the key task is read from `tasks/main.yml` as shipped, the fixed list and
the shared jump account from `vars/main.yml`, and the client configuration is rendered from
`templates/path.conf.j2` with jinja2, the same engine Ansible uses. The shared jump account is held
equal to the name the ci_jump role makes on edge-t, which this test only reads.
"""

import unittest
from pathlib import Path
from typing import cast

import jinja2
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
TASKS = ROLE / "tasks" / "main.yml"
VARS = ROLE / "vars" / "main.yml"
TEMPLATE_DIR = ROLE / "templates"
CI_JUMP_VARS = ROLE.parent / "ci_jump" / "vars" / "main.yml"
KEY_TASK = "Make the keypair of each keyed host on this host, once"


def _load(path: Path) -> object:
    return YAML(typ="safe").load(path.read_text(encoding="utf-8"))


def _task(name: str) -> dict[str, object]:
    tasks = cast(list[object], _load(TASKS))
    found = [t for t in tasks if isinstance(t, dict) and t.get("name") == name]
    if len(found) != 1:
        raise LookupError(name)
    return dict(found[0])


def _render(context: dict[str, object]) -> str:
    # Not HTML: the template is ssh client configuration, so autoescape is off by design.
    env = jinja2.Environment(  # noqa: S701
        loader=jinja2.FileSystemLoader(str(TEMPLATE_DIR)), keep_trailing_newline=True
    )
    return env.get_template("path.conf.j2").render(**context)


class KeyTaskTest(unittest.TestCase):
    def setUp(self) -> None:
        self.task = _task(KEY_TASK)
        self.args = dict(self.task["community.crypto.openssh_keypair"])  # type: ignore[call-overload]

    def test_an_existing_key_is_never_regenerated(self) -> None:
        # Mechanism: regenerate never. Red when it is removed or set to a value that replaces a key.
        self.assertEqual("never", self.args.get("regenerate"))

    def test_the_key_task_never_shows_its_values(self) -> None:
        # Mechanism: no_log and diff false, so neither the log nor a diff holds the key.
        self.assertIs(True, self.task.get("no_log"))
        self.assertIs(False, self.task.get("diff"))

    def test_the_key_is_made_only_for_the_fixed_list(self) -> None:
        # Mechanism: the loop is the keyed hosts list, and a host not on it gets no key at all.
        self.assertEqual("{{ spool_paths_keyed_hosts }}", self.task.get("loop"))
        self.assertEqual(["appt1"], _load(VARS)["spool_paths_keyed_hosts"])  # type: ignore[index]

    def test_the_key_is_root_only_and_ed25519(self) -> None:
        self.assertEqual("ed25519", self.args.get("type"))
        self.assertEqual("0600", self.args.get("mode"))
        self.assertEqual("root", self.args.get("owner"))


class SharedJumpAccountTest(unittest.TestCase):
    def test_the_public_jump_name_is_the_one_the_ci_jump_role_makes(self) -> None:
        # Mechanism: a name typed twice would let the key's hop log in to an account nobody made.
        ci = _load(CI_JUMP_VARS)
        self.assertEqual(ci["ci_jump_spool_account"], _load(VARS)["spool_paths_shared_jump_user"])  # type: ignore[index]


class ClientConfigurationTest(unittest.TestCase):
    JUMP = {"host": "203.0.113.9", "port": 22, "host_key": "ssh-ed25519 AAAA"}
    BASE = {
        "spool_paths_dir": "/etc/branchleft/spool-paths",
        "spool_paths_key_suffix": ".key",
        "spool_paths_jump_key_suffix": ".jump.key",
        "spool_paths_jump_user_suffix": ".jump.user",
        "spool_paths_far_user": "spoolpath",
        "spool_paths_far_loopback": "127.0.0.1",
        "spool_paths_shim_port": 8080,
        "spool_paths_marker": "# marker",
        "spool_paths_keyed_hosts": ["appt1"],
        "spool_paths_shared_jump_user": "spool-jump",
    }

    def _item(self, slug: str, jump: bool) -> dict[str, object]:
        return {
            "slug": slug,
            "ssh_host": "10.20.1.210",
            "ssh_port": 22,
            "spool_port": 8095,
            "alias": "10.250.0.2",
            "jump": self.JUMP if jump else None,
        }

    def test_a_keyed_host_jumps_with_its_own_key_and_the_public_account(self) -> None:
        text = _render({**self.BASE, "item": self._item("appt1", True)})
        self.assertIn("User spool-jump", text)
        self.assertIn("IdentityFile /etc/branchleft/spool-paths/appt1.key\n", text)
        # Mechanism: no jump file is named, so no hand-placed file is needed.
        self.assertNotIn("appt1.jump.user", text)
        self.assertNotIn("appt1.jump.key", text)

    def test_a_host_off_the_list_keeps_its_hand_placed_jump_files(self) -> None:
        text = _render({**self.BASE, "item": self._item("other", True)})
        self.assertIn("Include /etc/branchleft/spool-paths/other.jump.user", text)
        self.assertIn("IdentityFile /etc/branchleft/spool-paths/other.jump.key", text)
        self.assertNotIn("spool-jump", text)


if __name__ == "__main__":
    unittest.main()
