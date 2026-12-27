"""The inputs role agrees with the collector role, the submission provisioner and ops1's order.

The repository is read from this file's own place, so the test needs nothing from ansible/checks
on its path. The three tests are: the submission user is the login the provisioner makes; the
input directory has the owner and mode the collector role gives it; the sealed files are opened
(host_age_identity) before this role runs.
"""

import ast
import re
import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]  # no stubs are installed here

ROLE_DIR = Path(__file__).resolve().parents[2]
ROLES_DIR = ROLE_DIR.parent
ANSIBLE_DIR = ROLES_DIR.parent
REPO_ROOT = ANSIBLE_DIR.parent
PLAYBOOK = ANSIBLE_DIR / "playbooks" / "ops1.yml"
PROVISION_SCRIPT = REPO_ROOT / "mail" / "provision" / "provision_collector_submission_credential.py"
CHECK_ROLE = "mail_collector_inputs"
COLLECTOR_ROLE = "mail_collector"


def load_document(path: Path) -> object:
    """Return the parsed YAML document at this path."""
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


STATE_FACT = "mail_collector_inputs_state"
STATE_WORDS = ("not-judged", "held", "ready")


def _state_words(document: object) -> set[str]:
    """Return the state words named in the tasks that mention the state fact."""
    found: set[str] = set()
    if not isinstance(document, list):
        return found
    for task in document:
        text = str(task)
        if STATE_FACT not in text:
            continue
        for word in STATE_WORDS:
            if re.search(rf"\b{word}\b", text):
                found.add(word)
    return found


def role_vars(role: str) -> dict[str, object]:
    """Return a role's vars/main.yml as a mapping, or an empty mapping."""
    document = load_document(ROLES_DIR / role / "vars" / "main.yml")
    if not isinstance(document, dict):
        return {}
    return {str(key): value for key, value in document.items()}


def applied_roles() -> list[str]:
    """Return the roles ops1's playbook applies, in the order it applies them."""
    document = load_document(PLAYBOOK)
    names: list[str] = []
    if not isinstance(document, list):
        return names
    for play in document:
        if not isinstance(play, dict):
            continue
        for entry in play.get("roles", []):
            if isinstance(entry, dict):
                names.append(str(entry["role"]).rsplit("/", 1)[-1])
    return names


def provisioned_login() -> str:
    """Return the login the submission-credential script makes, read from its constants."""
    tree = ast.parse(PROVISION_SCRIPT.read_text(encoding="utf-8"))
    constants: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name) and isinstance(node.value, ast.Constant):
                if isinstance(node.value.value, str):
                    constants[target.id] = node.value.value
    return f"{constants['COLLECTOR_ACCOUNT_LOCAL']}@{constants['COLLECTOR_ACCOUNT_DOMAIN']}"


def file_task_for(path_template: str) -> dict[str, object]:
    """Return the ansible.builtin.file task of the collector role that makes this path, or {}."""
    document = load_document(ROLES_DIR / COLLECTOR_ROLE / "tasks" / "main.yml")
    if not isinstance(document, list):
        return {}
    for task in document:
        if isinstance(task, dict):
            body = task.get("ansible.builtin.file")
            if isinstance(body, dict) and body.get("path") == path_template:
                return {str(key): value for key, value in body.items()}
    return {}


class AgreesWithOtherParts(unittest.TestCase):
    """The inputs role's constants equal the login and directory the other parts give."""

    def test_the_submission_user_is_the_login_the_provisioner_makes(self) -> None:
        inputs = role_vars(CHECK_ROLE)
        self.assertEqual(provisioned_login(), inputs.get("mail_collector_inputs_smtp_user"))

    def test_the_input_directory_has_the_owner_and_mode_the_collector_role_gives_it(self) -> None:
        inputs = role_vars(CHECK_ROLE)
        collector = role_vars(COLLECTOR_ROLE)
        task = file_task_for("{{ mail_collector_config_dir }}")
        self.assertTrue(task, "the collector role makes no file task for its config directory")
        self.assertEqual(
            collector.get("mail_collector_config_dir"),
            inputs.get("mail_collector_inputs_config_dir"),
        )
        self.assertEqual(task.get("owner"), inputs.get("mail_collector_inputs_dir_owner"))
        self.assertEqual(task.get("group"), inputs.get("mail_collector_inputs_dir_group"))
        self.assertEqual(task.get("mode"), inputs.get("mail_collector_inputs_dir_mode"))

    def test_the_sealed_files_are_opened_before_the_input_file_is_made(self) -> None:
        names = applied_roles()
        self.assertIn("host_age_identity", names)
        self.assertLess(names.index("host_age_identity"), names.index(CHECK_ROLE))

    def test_the_unit_waits_on_the_credentials_file_the_role_makes(self) -> None:
        unit_file = ROLES_DIR / COLLECTOR_ROLE / "files" / "mail-collector.service"
        self.assertIn(
            "ConditionFileNotEmpty=/etc/branchleft/mail-collector/credentials.env\n",
            unit_file.read_text(encoding="utf-8"),
        )

    def test_the_state_fact_and_its_words_are_the_same_in_both_roles(self) -> None:
        # The inputs role sets the fact and its three words; the collector reads them. Every word
        # the collector reads must be one the inputs role sets, and the inputs role sets all three.
        inputs = _state_words(load_document(ROLE_DIR / "tasks" / "main.yml"))
        collector = _state_words(load_document(ROLES_DIR / COLLECTOR_ROLE / "tasks" / "main.yml"))
        self.assertEqual({"not-judged", "held", "ready"}, inputs)
        self.assertLessEqual(collector, inputs)
        self.assertIn("ready", collector)
        self.assertIn("held", collector)


if __name__ == "__main__":
    unittest.main()
