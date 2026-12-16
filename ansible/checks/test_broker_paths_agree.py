"""The broker's directory paths, owner and modes agree between demo1_build and broker_deploy.

See test_broker_paths_agree.comments.md, block 1.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path
from typing import NoReturn, cast

from check_pins import load_yaml

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "ansible" / "roles" / "demo1_build"
BROKER = ROOT / "ansible" / "roles" / "broker_deploy"
UNIT = BROKER / "files" / "branchleft-broker.service"
SYSTEMD_STATE_ROOT = "/var/lib/"
JINJA_NAME = re.compile(r"\{\{\s*(\w+)\s*\}\}")
MODE_IN_ASSERT = re.compile(r"\.mode == '([0-7]{4})'")


class BrokerPathsError(Exception):
    """A file the check reads is missing, unparseable or not in the shape it needs."""


def refuse(message: str) -> NoReturn:
    """Stop the check with a message; always raises BrokerPathsError carrying it.

    Raises:
        BrokerPathsError: always, carrying the message.
    """
    raise BrokerPathsError(message)


def yaml_of(path: Path) -> object:
    """Return the parsed YAML of a file; raises BrokerPathsError when it is not readable YAML.

    Raises:
        BrokerPathsError: when the file cannot be read as YAML.
    """
    document, problem = load_yaml(path)
    if problem is not None:
        raise BrokerPathsError(problem)
    return document


def mapping_of(value: object) -> dict[str, object]:
    """Return a YAML mapping; raises BrokerPathsError when the value is not one.

    Raises:
        BrokerPathsError: when the value is not a mapping.
    """
    if not isinstance(value, dict):
        refuse("expected a YAML mapping")
    return cast("dict[str, object]", value)


def task_named(path: Path, name: str) -> dict[str, object]:
    """Return the one task called name in a task file; a renamed task raises, never passes.

    Raises:
        BrokerPathsError: unless the file holds exactly one task of that name.
    """
    document = yaml_of(path)
    tasks = document if isinstance(document, list) else []
    matches = [t for t in tasks if isinstance(t, dict) and t.get("name") == name]
    if len(matches) != 1:
        refuse(f"{path.name} must hold exactly one task named {name!r}")
    return mapping_of(matches[0])


def unit_value(text: str, key: str) -> str:
    """Return the value of one key in the unit file's text.

    Raises:
        BrokerPathsError: unless the unit sets the key exactly once.
    """
    found = re.findall(rf"^{key}=(.+)$", text, flags=re.MULTILINE)
    if len(found) != 1:
        refuse(f"the unit must set {key} exactly once")
    return str(found[0]).strip()


def facts(root: Path = ROOT) -> dict[str, str]:
    """Read every fact the two roles and the unit state about the broker's directories.

    Raises:
        BrokerPathsError: when a file the check reads is not in the expected shape.
    """
    demo_vars = mapping_of(yaml_of(root / DEMO.relative_to(ROOT) / "vars" / "main.yml"))
    broker_defaults = mapping_of(yaml_of(root / BROKER.relative_to(ROOT) / "defaults" / "main.yml"))
    broker_slots_task = mapping_of(
        task_named(
            root / BROKER.relative_to(ROOT) / "tasks" / "main.yml",
            "Create the broker's own slots directory",
        )["ansible.builtin.file"]
    )
    demo_state_task = mapping_of(
        task_named(
            root / DEMO.relative_to(ROOT) / "tasks" / "_dirs.yml",
            "Create the broker's state directory",
        )["ansible.builtin.file"]
    )
    precondition = mapping_of(
        task_named(
            root / DEMO.relative_to(ROOT) / "tasks" / "_preconditions.yml",
            "Refuse a broker slots directory that is not broker's, mode 0755",
        )["ansible.builtin.assert"]
    )
    slots_modes = [
        mode
        for condition in cast("list[object]", precondition["that"])
        for mode in MODE_IN_ASSERT.findall(str(condition))
    ]
    if len(slots_modes) != 1:
        refuse("the slots-directory refusal must test one mode")

    unit_text = (root / UNIT.relative_to(ROOT)).read_text(encoding="utf-8")
    broker_user = str(broker_defaults["broker_deploy_user"])
    demo_names = {key: str(value) for key, value in demo_vars.items()}
    broker_names = {"broker_deploy_user": broker_user}

    def resolve(value: object, names: dict[str, str]) -> str:
        return JINJA_NAME.sub(lambda m: names[m.group(1)], str(value))

    return {
        "demo1_build_broker_slots_dir": str(demo_vars["demo1_build_broker_slots_dir"]),
        "demo1_build_broker_state_dir": str(demo_vars["demo1_build_broker_state_dir"]),
        "demo1_build_flag_dir": str(demo_vars["demo1_build_flag_dir"]),
        "demo1_build_broker_user": str(demo_vars["demo1_build_broker_user"]),
        "demo1_build_broker_group": str(demo_vars["demo1_build_broker_group"]),
        "demo1_build_slots_dir_mode": slots_modes[0],
        "demo1_build_state_dir_owner": resolve(demo_state_task["owner"], demo_names),
        "demo1_build_state_dir_group": resolve(demo_state_task["group"], demo_names),
        "demo1_build_state_dir_mode": str(demo_state_task["mode"]),
        "broker_deploy_slots_dir": str(broker_defaults["broker_deploy_slots_dir"]),
        "broker_deploy_user": broker_user,
        "broker_deploy_user_home": str(broker_defaults["broker_deploy_user_home"]),
        "broker_deploy_slots_dir_owner": resolve(broker_slots_task["owner"], broker_names),
        "broker_deploy_slots_dir_group": resolve(broker_slots_task["group"], broker_names),
        "broker_deploy_slots_dir_mode": str(broker_slots_task["mode"]),
        "unit_state_dir": SYSTEMD_STATE_ROOT + unit_value(unit_text, "StateDirectory"),
        "unit_state_dir_mode": unit_value(unit_text, "StateDirectoryMode"),
        "unit_user": unit_value(unit_text, "User"),
        "unit_group": unit_value(unit_text, "Group"),
    }


PAIRS = [
    ("demo1_build_broker_slots_dir", "broker_deploy_slots_dir"),
    ("demo1_build_broker_state_dir", "broker_deploy_user_home"),
    ("demo1_build_broker_state_dir", "unit_state_dir"),
    ("demo1_build_broker_user", "broker_deploy_user"),
    ("demo1_build_broker_user", "unit_user"),
    ("demo1_build_broker_group", "broker_deploy_user"),
    ("demo1_build_broker_group", "unit_group"),
    ("demo1_build_state_dir_owner", "unit_user"),
    ("demo1_build_state_dir_group", "unit_group"),
    ("demo1_build_state_dir_mode", "unit_state_dir_mode"),
    ("demo1_build_slots_dir_mode", "broker_deploy_slots_dir_mode"),
    ("broker_deploy_slots_dir_owner", "broker_deploy_user"),
    ("broker_deploy_slots_dir_group", "broker_deploy_user"),
]


def disagreements(f: dict[str, str]) -> list[str]:
    """Return one line for each pair of copies that differ, naming both sides."""
    found = [
        f"{left} = {f[left]!r} but {right} = {f[right]!r}"
        for left, right in PAIRS
        if f[left] != f[right]
    ]
    flag, state = f["demo1_build_flag_dir"], f["demo1_build_broker_state_dir"]
    if not flag.startswith(state.rstrip("/") + "/"):
        found.append(
            f"demo1_build_flag_dir {flag!r} is not inside demo1_build_broker_state_dir {state!r}"
        )
    return found


class BrokerPathsAgreeTest(unittest.TestCase):
    def test_the_real_tree_agrees(self) -> None:
        self.assertEqual([], disagreements(facts()))

    def test_a_path_moved_on_one_side_alone_is_named(self) -> None:
        base = facts()
        for key in (
            "demo1_build_broker_slots_dir",
            "demo1_build_broker_state_dir",
            "demo1_build_flag_dir",
        ):
            with self.subTest(key=key):
                changed = dict(base, **{key: "/MOVED/" + base[key].lstrip("/")})
                found = disagreements(changed)
                self.assertTrue(any(key in line for line in found), found)

    def test_an_owner_or_mode_changed_on_one_side_alone_is_named(self) -> None:
        base = facts()
        for key in (
            "demo1_build_slots_dir_mode",
            "broker_deploy_slots_dir_mode",
            "demo1_build_state_dir_mode",
            "unit_state_dir_mode",
            "broker_deploy_slots_dir_owner",
            "demo1_build_broker_user",
            "unit_user",
            "unit_group",
            "demo1_build_broker_group",
        ):
            with self.subTest(key=key):
                found = disagreements(dict(base, **{key: "MOVED"}))
                self.assertTrue(any(key in line for line in found), found)

    def test_the_unit_state_directory_is_the_broker_home_and_the_demo_state_dir(self) -> None:
        base = facts()
        self.assertEqual("/var/lib/branchleft-broker", base["unit_state_dir"])
        self.assertEqual("0750", base["unit_state_dir_mode"])


# The demo domain: the DNS zone the demo mail and slot hosts sit under. Read from the zone file,
# the broker template and the slot provisioner, so one side moved alone is named.
DNS_DEMO_ZONE_FILE = ROOT / "hetzner" / "dns" / "trypublicpress.co.uk.json"
BROKER_ENV_TEMPLATE = BROKER / "templates" / "broker.env.j2"
SLOT_PROVISIONER = (
    DEMO / "files" / "ghost-platform" / "demo-host" / "provision" / "branchleft_slot.py"
)


def demo_domains(root: Path = ROOT) -> dict[str, str]:
    """Read the demo domain as the DNS zone, the broker and the slot provisioner each name it.

    Raises:
        BrokerPathsError: when a file is missing or does not name the value once.
    """
    zone = json.loads((root / DNS_DEMO_ZONE_FILE.relative_to(ROOT)).read_text(encoding="utf-8"))
    template = (root / BROKER_ENV_TEMPLATE.relative_to(ROOT)).read_text(encoding="utf-8")
    slot = (root / SLOT_PROVISIONER.relative_to(ROOT)).read_text(encoding="utf-8")
    slot_mail = re.findall(r'^DEMO_MAIL_DOMAIN = "([^"]+)"$', slot, flags=re.MULTILINE)
    if len(slot_mail) != 1:
        refuse("the slot provisioner must set DEMO_MAIL_DOMAIN exactly once")
    return {
        "dns_zone": str(zone["zone"]),
        "broker_demo_zone": unit_value(template, "BROKER_DEMO_ZONE"),
        "broker_owned_domains": unit_value(template, "BROKER_OWNED_DOMAINS"),
        "broker_demo_mail_domain": unit_value(template, "BROKER_DEMO_MAIL_DOMAIN"),
        "slot_demo_mail_domain": slot_mail[0],
    }


def demo_domain_disagreements(f: dict[str, str]) -> list[str]:
    """Return one line for each demo-domain copy that is not the DNS zone, naming both sides."""
    zone = f["dns_zone"]
    found = [
        f"{key} = {f[key]!r} but dns_zone = {zone!r}"
        for key in ("broker_demo_zone", "broker_demo_mail_domain", "slot_demo_mail_domain")
        if f[key] != zone
    ]
    owned = [d.strip() for d in f["broker_owned_domains"].split(",")]
    if zone not in owned:
        found.append(f"broker_owned_domains {f['broker_owned_domains']!r} omits dns_zone {zone!r}")
    return found


class DemoDomainAgreeTest(unittest.TestCase):
    def test_the_real_tree_names_the_dns_demo_zone_everywhere(self) -> None:
        self.assertEqual([], demo_domain_disagreements(demo_domains()))

    def test_a_broker_zone_on_a_subdomain_of_the_zone_is_named(self) -> None:
        # The renderer takes one label below the base; a slot under two labels is refused.
        base = demo_domains()
        for key in ("broker_demo_zone", "broker_demo_mail_domain", "slot_demo_mail_domain"):
            with self.subTest(key=key):
                found = demo_domain_disagreements(dict(base, **{key: "demo." + base["dns_zone"]}))
                self.assertTrue(any(key in line for line in found), found)

    def test_an_owned_domain_list_without_the_zone_is_named(self) -> None:
        base = demo_domains()
        found = demo_domain_disagreements(dict(base, broker_owned_domains="publicpress.co.uk"))
        self.assertTrue(any("broker_owned_domains" in line for line in found), found)


if __name__ == "__main__":
    unittest.main()
