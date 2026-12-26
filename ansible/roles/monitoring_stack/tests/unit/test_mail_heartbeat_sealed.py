"""The mail heartbeat address is read from the owner's sealed file on edge1,
never from a host input.

Holds three facts, read from the committed tree:

- edge1's owner vars list the sealed entry mail-heartbeat-address with the closed-list attributes,
  and its committed file is age ciphertext (armored, so it is text and holds no plaintext);
- the monitoring_stack tasks read /etc/branchleft/sealed/mail-heartbeat-address, write
  MAIL_HEARTBEAT_ADDRESS only when that file is there and holds a value, and never reference the
  retired host input;
- the optional variable is gone from the role's argument specs.

Red without the sealed file or its entry; red again if the task reads a host input instead.
"""

import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[5]
ROLE = ROOT / "ansible" / "roles" / "monitoring_stack"
SEALED_DIR = ROOT / "ansible" / "roles" / "host_age_identity" / "files" / "sealed" / "edge1"
AGE = SEALED_DIR / "mail-heartbeat-address.age"
SEALED_PATH = "/etc/branchleft/sealed/mail-heartbeat-address"


class MailHeartbeatSealed(unittest.TestCase):
    def test_edge1_lists_the_sealed_entry_with_the_closed_list_attributes(self) -> None:
        owner_vars = ROOT / "ansible" / "owner_vars" / "edge1.yml"
        doc = yaml.safe_load(owner_vars.read_text(encoding="utf-8"))
        entries = [
            e for e in doc["host_age_identity_sealed"] if e["name"] == "mail-heartbeat-address"
        ]
        self.assertEqual(1, len(entries))
        entry = entries[0]
        self.assertEqual("sealed/edge1/mail-heartbeat-address.age", entry["src"])
        self.assertEqual(SEALED_PATH, entry["dest"])
        self.assertEqual(["root", "root", "0600"], [entry["owner"], entry["group"], entry["mode"]])

    def test_the_committed_file_is_armored_age_ciphertext(self) -> None:
        self.assertTrue(AGE.is_file(), "the sealed file is missing")
        lines = AGE.read_text(encoding="ascii").splitlines()
        self.assertEqual("-----BEGIN AGE ENCRYPTED FILE-----", lines[0])
        self.assertEqual("-----END AGE ENCRYPTED FILE-----", lines[-1])

    def test_the_task_reads_the_sealed_file_and_writes_only_when_it_holds_a_value(self) -> None:
        tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        by_name = {t.get("name", ""): t for t in tasks if isinstance(t, dict)}
        stat = by_name["Look for the sealed mail heartbeat address"]
        self.assertEqual(SEALED_PATH, stat["ansible.builtin.stat"]["path"])
        slurp = by_name["Read the sealed mail heartbeat address"]
        self.assertEqual(SEALED_PATH, slurp["ansible.builtin.slurp"]["src"])
        write_name = (
            "Write the mail heartbeat address into the monitoring secrets file, "
            "when the sealed value is there"
        )
        write = by_name[write_name]
        self.assertEqual("^MAIL_HEARTBEAT_ADDRESS=", write["ansible.builtin.lineinfile"]["regexp"])
        when = write["when"]
        self.assertIn("monitoring_stack_heartbeat_sealed.stat.exists", when)
        self.assertTrue(any("length > 0" in c for c in when))
        for key in ("no_log",):
            self.assertIs(True, write[key])
        self.assertIs(False, write["diff"])

    def test_a_missing_or_empty_sealed_value_takes_the_line_out_of_the_secrets_file(self) -> None:
        tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
        by_name = {t.get("name", ""): t for t in tasks if isinstance(t, dict)}
        drop = by_name["Drop the mail heartbeat address when the sealed value is gone"]
        self.assertEqual("absent", drop["ansible.builtin.lineinfile"]["state"])
        self.assertEqual("^MAIL_HEARTBEAT_ADDRESS=", drop["ansible.builtin.lineinfile"]["regexp"])
        self.assertIs(True, drop["no_log"])
        when = drop["when"]
        self.assertTrue(any("stat.exists" in c and "not" in c for c in when))
        self.assertTrue(any("length == 0" in c for c in when))

    def test_the_retired_host_input_is_gone(self) -> None:
        text = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertNotIn("monitoring_stack_mail_heartbeat_address", text)
        specs = (ROLE / "meta" / "argument_specs.yml").read_text(encoding="utf-8")
        self.assertNotIn("monitoring_stack_mail_heartbeat_address", specs)


if __name__ == "__main__":
    unittest.main()
