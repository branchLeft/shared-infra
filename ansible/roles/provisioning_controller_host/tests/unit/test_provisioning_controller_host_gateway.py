"""The storage gateway's inputs, configuration section and tasks: off by default.

The role writes the controller's `storageGateway` section only when the two inputs are set. These
tests hold: with both empty the rendered configuration is byte-for-byte the one the role rendered
before the section existed (pinned by sha256 below, taken from the template as it was before this
change); with both set the section names the admin origin, the CA file, the controller's key file
and the ceiling; the shapes the inputs must have are refused by the same patterns the tasks use;
and the tasks refuse what the controller would refuse at start.
"""

import hashlib
import json
import re
import unittest
from typing import cast

import jinja2
import test_provisioning_controller_host_units as units

ROLE = units.ROLE
PREFIX = units.PREFIX
URL = PREFIX + "storage_gateway_url"
CA = PREFIX + "storage_gateway_ca_certificate"
# sha256 of the configuration the role rendered before the storageGateway section existed, for the
# values in `baseline_values` below. Off by default, the rendered text must still be this.
BASELINE_SHA256 = "6eb463ad598fd508b60d35e8f0ef463576e8941f9c0820739611f6030032e876"
GATEWAY_KEYS = {"adminUrl", "caFile", "keyFile", "uploadCeilingMib"}
REFUSE_UNSUPPORTED = "Refuse the storage gateway while the pinned bundle"
CERT = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBszCCAVmgAwIBAgIUb3BlbnNzbC10ZXN0LWNlcnQtMDEwDQYJKoZIhvcNAQEL\n"
    "BQAwFjEUMBIGA1UEAwwLZXhhbXBsZS10ZXN0MB4XDTI2MDEwMTAwMDAwMFoXDTI3\n"
    "-----END CERTIFICATE-----\n"
)


def baseline_values() -> dict[str, object]:
    """The values the baseline was rendered with: the role's variables and the two route users.

    The edge entry is held off: its section has its own tests, and this hash is about the gateway.
    """
    return {
        **units.role_vars(),
        PREFIX + "edge_entry_enabled": False,
        PREFIX + "edge1_jump_user": "jumpone",
        PREFIX + "edget_jump_user": "jumptwo",
    }


def rendered_text(overrides: dict[str, object] | None = None) -> str:
    """Render the configuration template with the baseline values and any overrides."""
    return units.render(units.CONFIG_TEMPLATE, {**baseline_values(), **(overrides or {})})


def on_values() -> dict[str, object]:
    """The values with the storage gateway set, as the owner would set them."""
    return {URL: "https://gateway.example.test", CA: CERT}


def pattern(name: str) -> re.Pattern[str]:
    """Return one of the role's shape patterns, compiled as Ansible's match applies it."""
    return re.compile(str(units.role_vars()[PREFIX + name]))


class DefaultsAreOff(unittest.TestCase):
    """With the inputs empty, the role changes nothing and the configuration is today's."""

    def test_both_inputs_default_to_empty(self) -> None:
        defaults = cast(dict[str, object], units.load_yaml(ROLE / "defaults" / "main.yml"))
        self.assertEqual(defaults[URL], "")
        self.assertEqual(defaults[CA], "")

    def test_off_the_configuration_is_byte_for_byte_today_s(self) -> None:
        text = rendered_text()
        self.assertEqual(hashlib.sha256(text.encode("utf-8")).hexdigest(), BASELINE_SHA256)
        self.assertNotIn("storageGateway", text)

    def test_the_template_names_the_section_only_behind_the_url(self) -> None:
        template = units.CONFIG_TEMPLATE.read_text(encoding="utf-8")
        self.assertEqual(template.count("storageGateway"), 1)
        self.assertIn(
            "{% if provisioning_controller_host_storage_gateway_url | length > 0 %}", template
        )


class SectionOn(unittest.TestCase):
    """With both inputs set, the section is rendered with the values the controller reads."""

    def setUp(self) -> None:
        self.config = cast(dict[str, object], json.loads(rendered_text(on_values())))

    def test_the_section_holds_exactly_the_four_keys_the_controller_reads(self) -> None:
        section = cast(dict[str, object], self.config["storageGateway"])
        self.assertEqual(set(section), GATEWAY_KEYS)

    def test_the_section_names_the_origin_the_files_and_the_ceiling(self) -> None:
        values = units.role_vars()
        section = cast(dict[str, object], self.config["storageGateway"])
        self.assertEqual(section["adminUrl"], "https://gateway.example.test")
        self.assertEqual(section["caFile"], values[PREFIX + "storage_gateway_ca_file"])
        self.assertEqual(section["keyFile"], values[PREFIX + "storage_gateway_key_file"])
        self.assertEqual(section["uploadCeilingMib"], 128)

    def test_the_section_needs_the_route_the_controller_reads_it_with(self) -> None:
        self.assertIn("sshEntry", self.config)
        self.assertIn("dbEntry", self.config)

    def test_the_rest_of_the_configuration_is_unchanged_by_the_section(self) -> None:
        off = json.loads(rendered_text())
        on = dict(self.config)
        del on["storageGateway"]
        self.assertEqual(on, off)


class InputShapes(unittest.TestCase):
    """The patterns accept the origin and the certificate, and refuse what the controller would."""

    def test_the_url_is_an_origin_and_nothing_else(self) -> None:
        url = pattern("storage_gateway_url_pattern")
        for good in ("https://gateway.example.test", "https://gw.example.test:8443"):
            with self.subTest(good):
                self.assertTrue(url.match(good))
        for bad in (
            "http://gateway.example.test",
            "https://gateway.example.test/",
            "https://gateway.example.test/admin",
            "https://gateway.example.test?x=1",
            "https://gateway.example.test#f",
            "https://user@gateway.example.test",
            "https://gateway.example.test\n",
            "",
        ):
            with self.subTest(bad):
                self.assertFalse(url.match(bad))

    def test_the_certificate_is_one_pem_certificate_and_never_a_key(self) -> None:
        ca = pattern("storage_gateway_ca_pattern")
        self.assertTrue(ca.match(CERT))
        self.assertTrue(ca.match(CERT.rstrip("\n")))
        key = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----\n"
        for bad in (
            key,
            CERT + key,
            CERT + CERT,
            "not a certificate\n",
            CERT + "trailing words\n",
            "",
        ):
            with self.subTest(bad[:30]):
                self.assertFalse(ca.match(bad))


class TaskTests(unittest.TestCase):
    """The tasks refuse bad inputs, keep the key hidden, and write the controller's files."""

    @staticmethod
    def task_named(text: str) -> dict[str, object]:
        """Return the one task whose name starts with the text."""
        (found,) = [t for t in units.tasks() if str(t.get("name", "")).startswith(text)]
        return found

    def test_the_inputs_are_refused_by_their_own_assert_tasks(self) -> None:
        for text in (
            "Refuse a storage gateway URL that is set",
            "Refuse a storage gateway CA certificate that is set",
            "Refuse a storage gateway CA certificate value that holds a private key",
            "Refuse a storage gateway URL and CA certificate that are not set together",
            "Refuse the storage gateway while the route is not configured",
        ):
            with self.subTest(text):
                task = self.task_named(text)
                self.assertEqual(units.module_of(task), "assert")

    def test_the_route_refusal_reads_the_route_flag_set_after_the_route_is_known(self) -> None:
        names = [str(t.get("name", "")) for t in units.tasks()]
        self.assertLess(
            names.index("Hold whether the route is configured"),
            names.index("Refuse the storage gateway while the route is not configured"),
        )

    def test_the_key_task_is_hidden_and_has_no_diff(self) -> None:
        task = self.task_named("Make the storage gateway's admin key")
        self.assertEqual(units.module_of(task), "provisioning_controller_host_gateway_key")
        self.assertIs(task.get("no_log"), True)
        self.assertIs(task.get("diff"), False)

    def test_the_public_half_is_written_0444_root_and_the_debug_prints_only_it(self) -> None:
        task = self.task_named("Write the public half of the storage gateway's admin key")
        args = cast(dict[str, object], task["ansible.builtin.copy"])
        self.assertEqual(args["mode"], "0444")
        self.assertEqual(args["owner"], "root")
        self.assertIn("public_key", str(args["content"]))
        debug = self.task_named("Record the public half of the storage gateway's admin key")
        self.assertNotIn("key_directory", json.dumps(debug))

    def test_the_ca_certificate_is_written_as_the_account_0444(self) -> None:
        task = self.task_named("Write the storage gateway's CA certificate")
        args = cast(dict[str, object], task["ansible.builtin.copy"])
        self.assertEqual(args["mode"], "0444")
        self.assertEqual(args["owner"], "{{ provisioning_controller_host_account }}")

    def test_the_gateway_section_is_the_only_config_change_and_no_task_names_a_secret(self) -> None:
        text = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
        self.assertNotIn("id_ed25519", text)
        self.assertEqual(units.forbidden_in(text), [])


class KeyWithoutTheGateway(unittest.TestCase):
    """The admin key and its public half come with every apply; only the configuration waits."""

    ENABLED = PREFIX + "storage_gateway_enabled"
    KEY_TASKS = [
        "Make the storage gateway's admin key",
        "Stop if the storage gateway key module refused",
        "Write the public half of the storage gateway's admin key",
        "Record the public half of the storage gateway's admin key",
    ]

    @staticmethod
    def when_of(text: str) -> str:
        """Return the task's `when` as one string, the way Ansible reads it."""
        (found,) = [t for t in units.tasks() if str(t.get("name", "")).startswith(text)]
        when = found.get("when", [])
        return " ".join(str(w) for w in (when if isinstance(when, list) else [when]))

    def test_the_key_and_its_checks_are_not_gated_on_the_gateway(self) -> None:
        for text in self.KEY_TASKS:
            with self.subTest(text):
                self.assertNotIn(self.ENABLED, self.when_of(text))

    def test_the_key_still_waits_for_its_directory_and_the_account(self) -> None:
        when = self.when_of("Make the storage gateway's admin key")
        self.assertIn(PREFIX + "key_ready", when)
        self.assertIn(PREFIX + "account_present", when)

    def test_the_configuration_and_the_ca_file_stay_gated_on_the_gateway(self) -> None:
        self.assertIn(self.ENABLED, self.when_of("Write the storage gateway's CA certificate"))
        (route,) = [
            t
            for t in units.tasks()
            if str(t.get("name", "")).startswith("Refuse the storage gateway while the route")
        ]
        self.assertIn(self.ENABLED, json.dumps(route["ansible.builtin.assert"]))

    def test_no_task_removes_the_key_or_its_folder(self) -> None:
        for task in units.tasks():
            text = json.dumps(task, sort_keys=True)
            with self.subTest(task.get("name")):
                if '"absent"' in text:
                    self.assertNotIn("storage_gateway", text)


class PinnedBundle(unittest.TestCase):
    """The pinned bundle does not read the section yet, so the inputs are refused until it does."""

    def holds(self, url: str, supported: bool) -> bool:
        (task,) = [
            t for t in units.tasks() if str(t.get("name", "")).startswith(REFUSE_UNSUPPORTED)
        ]
        that = str(cast(dict[str, object], task["ansible.builtin.assert"])["that"])
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701
        env.filters["bool"] = bool  # the values given here are already booleans
        values = {
            URL: url,
            CA: CERT if url else "",
            PREFIX + "storage_gateway_supported": supported,
        }
        return env.from_string("{{ " + that + " }}").render(**values) == "True"

    def test_the_inputs_are_refused_until_the_pinned_bundle_reads_the_section(self) -> None:
        set_url = "https://gateway.example.test"
        self.assertFalse(self.holds(set_url, supported=False))
        self.assertTrue(self.holds("", supported=False))
        self.assertTrue(self.holds(set_url, supported=True))
        self.assertIs(units.role_vars()[PREFIX + "storage_gateway_supported"], False)


class LibraryIsOwnCopy(unittest.TestCase):
    """The role's key module is its own copy: a role does not import another role's program."""

    def test_the_library_is_this_roles_own_copy(self) -> None:
        library = ROLE / "library"
        names = sorted(p.name for p in library.glob("*.py"))
        self.assertEqual(
            names,
            [
                "provisioning_controller_host_broker_key.py",
                "provisioning_controller_host_gateway_key.py",
                "provisioning_controller_host_ssh_key.py",
            ],
        )


if __name__ == "__main__":
    unittest.main()
