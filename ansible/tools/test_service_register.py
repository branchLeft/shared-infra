"""Tests of the service register checker and of the register the repository holds."""

from __future__ import annotations

import copy
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import date
from pathlib import Path

import service_register as sr
import yaml  # type: ignore[import-untyped]

TODAY = date(2026, 12, 8)
WORKFLOW = "ansible-delivery.yml"
ENVIRONMENT = "ansible-hosts"


def environment(hosts: tuple[str, ...] = ("mx1", "ops1")) -> sr.Environment:
    return sr.Environment(
        hosts=frozenset(hosts),
        workflows={WORKFLOW: f"jobs:\n  a:\n    with:\n      environment: {ENVIRONMENT}\n"},
        today=TODAY,
    )


def service(**overrides: object) -> dict[str, object]:
    row: dict[str, object] = {
        "id": "mail",
        "purpose": "Mail for the owner.",
        "hosts": ["mx1"],
        "data": ["personal-content", "credentials"],
        "live": True,
        "live_since": date(2026, 12, 7),
        "declared_by": "owner",
        "route": f"{WORKFLOW}:{ENVIRONMENT}",
        "content_paths": ["/var/lib/mail"],
    }
    row.update(overrides)
    return row


def other(**overrides: object) -> dict[str, object]:
    row = service(
        id="status",
        hosts=["ops1"],
        data=["public"],
        live=False,
        content_paths=[],
    )
    del row["live_since"], row["declared_by"]
    row.update(overrides)
    return row


def register(*rows: dict[str, object]) -> dict[str, object]:
    return {"services": [copy.deepcopy(row) for row in rows]}


def findings_of(document: object, env: sr.Environment | None = None) -> list[str]:
    return sr.parse_register(document, env or environment())[1]


class ValidRegisterTests(unittest.TestCase):
    def test_a_valid_register_has_no_findings(self) -> None:
        services, findings = sr.parse_register(register(service(), other()), environment())
        self.assertEqual([], findings)
        self.assertEqual(["mail", "status"], [s.id for s in services])

    def test_a_service_with_no_host_is_allowed(self) -> None:
        document = register(service(), other(), other(id="dns", hosts=[], route=service()["route"]))
        self.assertEqual([], findings_of(document))

    def test_a_service_with_no_host_adds_no_host_and_no_content_gap(self) -> None:
        bucket = other(id="buckets", hosts=[], data=["personal-content", "public"])
        services, findings = sr.parse_register(register(service(), other(), bucket), environment())
        self.assertEqual([], findings)
        self.assertEqual(["mx1", "ops1"], list(sr.host_protections(services)))
        self.assertEqual([], sr.content_path_gaps(services))

    def test_content_paths_on_a_service_with_no_host_are_refused(self) -> None:
        bucket = other(id="buckets", hosts=[], data=["personal-content"], content_paths=["/a"])
        self.assertTrue(
            any("no host" in f for f in findings_of(register(service(), other(), bucket)))
        )

    def test_content_paths_may_be_left_out(self) -> None:
        row = service()
        del row["content_paths"]
        self.assertEqual([], findings_of(register(row, other())))


class RefusalTests(unittest.TestCase):
    def assert_refused(
        self, document: object, text: str, env: sr.Environment | None = None
    ) -> None:
        findings = findings_of(document, env)
        self.assertTrue(any(text in finding for finding in findings), findings)

    def test_an_unknown_host_is_refused(self) -> None:
        self.assert_refused(register(service(hosts=["mx9"]), other()), "mx9")

    def test_a_host_no_service_names_is_refused(self) -> None:
        env = environment(("mx1", "ops1", "db1"))
        self.assert_refused(register(service(), other()), "host db1 is enrolled", env)

    def test_an_unknown_data_kind_is_refused(self) -> None:
        self.assert_refused(register(service(data=["secrets"]), other()), "unknown or repeated")

    def test_an_empty_data_list_is_refused(self) -> None:
        self.assert_refused(register(service(data=[]), other()), "non-empty list")

    def test_a_live_service_without_a_declaration_is_refused(self) -> None:
        row = service()
        del row["declared_by"]
        self.assert_refused(register(row, other()), "needs live_since and declared_by")

    def test_a_service_not_live_with_a_live_date_is_refused(self) -> None:
        document = register(service(), other(live_since=date(2026, 12, 7)))
        self.assert_refused(document, "not live carries live_since")

    def test_live_as_a_string_is_refused(self) -> None:
        self.assert_refused(register(service(live="true"), other()), "true or false")

    def test_a_live_date_in_the_future_is_refused(self) -> None:
        self.assert_refused(register(service(live_since=date(2027, 1, 1)), other()), "future")

    def test_a_live_date_that_is_not_a_date_is_refused(self) -> None:
        self.assert_refused(register(service(live_since="2026-12-07"), other()), "a date")

    def test_a_declaration_by_anyone_but_the_owner_is_refused(self) -> None:
        for value in ("https://example.test/x", "agent", "Owner", "", 5):
            with self.subTest(value=value):
                self.assert_refused(register(service(declared_by=value), other()), "must be one of")

    def test_content_paths_verified_is_accepted_only_as_false_beside_paths(self) -> None:
        self.assertEqual([], findings_of(register(service(content_paths_verified=False), other())))
        for value, paths in ((True, ["/a"]), ("no", ["/a"]), (False, [])):
            with self.subTest(value=value, paths=paths):
                row = service(content_paths_verified=value, content_paths=paths)
                self.assert_refused(register(row, other()), "content_paths_verified")

    def test_a_duplicate_id_is_refused(self) -> None:
        self.assert_refused(register(service(), other(id="mail")), "appears twice")

    def test_a_bad_id_is_refused(self) -> None:
        self.assert_refused(register(service(id="Mail Host"), other()), "id must be")

    def test_an_unknown_or_missing_field_is_refused(self) -> None:
        row = service(colour="red")
        del row["purpose"]
        findings = findings_of(register(row, other()))
        self.assertTrue(any("unknown fields: colour" in f for f in findings), findings)
        self.assertTrue(any("missing fields: purpose" in f for f in findings), findings)

    def test_a_two_line_purpose_is_refused(self) -> None:
        self.assert_refused(register(service(purpose="a\nb"), other()), "one line")

    def test_a_route_of_the_wrong_shape_is_refused(self) -> None:
        self.assert_refused(register(service(route="ansible-delivery"), other()), "route must be")

    def test_a_route_to_a_missing_workflow_is_refused(self) -> None:
        self.assert_refused(register(service(route="nope.yml:ansible-hosts"), other()), "nope.yml")

    def test_a_route_to_an_environment_the_workflow_lacks_is_refused(self) -> None:
        self.assert_refused(
            register(service(route=f"{WORKFLOW}:production"), other()), "production"
        )

    def test_an_environment_that_only_prefixes_a_name_is_refused(self) -> None:
        self.assert_refused(register(service(route=f"{WORKFLOW}:ansible"), other()), "ansible")

    def test_an_address_in_any_value_is_refused(self) -> None:
        for text in ("Reached at 192.0.2.7 today.", "Reached at 2001:db8::1 today."):
            with self.subTest(text=text):
                self.assert_refused(register(service(purpose=text), other()), "IP address")

    def test_an_address_in_a_path_is_refused(self) -> None:
        document = register(service(content_paths=["/srv/192.0.2.7"]), other())
        self.assert_refused(document, "IP address")

    def test_a_version_number_is_not_an_address(self) -> None:
        self.assertEqual([], findings_of(register(service(purpose="Stalwart 0.16.17."), other())))

    def test_a_bad_content_path_is_refused(self) -> None:
        for path in ("relative/path", "/a/../b", "/a/*", "/a/", "/", "/a//b", "/a b"):
            with self.subTest(path=path):
                document = register(service(content_paths=[path]), other())
                self.assert_refused(document, "content_paths must be")

    def test_content_paths_on_a_service_without_personal_content_is_refused(self) -> None:
        document = register(service(), other(content_paths=["/var/lib/status"]))
        self.assert_refused(document, "does not hold personal-content")

    def test_a_register_of_the_wrong_shape_is_refused(self) -> None:
        documents: list[object] = [None, [], {"services": []}, {"services": 3}]
        documents.append({"services": [service()], "more": 1})
        for document in documents:
            with self.subTest(document=document):
                self.assertNotEqual([], findings_of(document))

    def test_an_entry_that_is_not_a_mapping_is_refused(self) -> None:
        self.assert_refused({"services": ["mail"]}, "not a mapping")


class DerivedProtectionTests(unittest.TestCase):
    def protections(self, *rows: dict[str, object]) -> dict[str, sr.HostProtection]:
        services, findings = sr.parse_register(register(*rows), environment())
        self.assertEqual([], findings)
        return sr.host_protections(services)

    def test_a_host_with_one_live_service_is_live(self) -> None:
        second = other(id="notes", hosts=["mx1"])
        host = self.protections(service(), second, other())["mx1"]
        self.assertTrue(host.live)
        self.assertEqual(("mail", "notes"), host.services)

    def test_a_host_with_no_live_service_is_not_live(self) -> None:
        host = self.protections(service(), other())["ops1"]
        self.assertFalse(host.live)

    def test_a_host_with_personal_content_is_content_sensitive(self) -> None:
        protections = self.protections(service(), other())
        self.assertTrue(protections["mx1"].content_sensitive)
        self.assertFalse(protections["ops1"].content_sensitive)

    def test_a_host_takes_the_content_paths_of_its_content_services(self) -> None:
        shared = other(data=["personal-content"], content_paths=["/var/lib/files"])
        host = self.protections(service(hosts=["mx1", "ops1"]), shared)["ops1"]
        self.assertEqual(("/var/lib/files", "/var/lib/mail"), host.content_paths)

    def test_flipping_the_one_live_service_off_makes_its_host_not_live(self) -> None:
        row = service()
        del row["live_since"], row["declared_by"]
        row["live"] = False
        self.assertFalse(self.protections(row, other())["mx1"].live)

    def test_the_gaps_name_content_services_with_no_paths_or_unverified_paths(self) -> None:
        empty = service(content_paths=[])
        services, _ = sr.parse_register(register(empty, other()), environment())
        self.assertEqual(
            ["mail holds personal content and lists no content path"],
            sr.content_path_gaps(services),
        )
        unverified = service(content_paths_verified=False)
        services, _ = sr.parse_register(register(unverified, other()), environment())
        self.assertEqual(
            ["mail holds personal content and its content paths are unverified"],
            sr.content_path_gaps(services),
        )
        services, _ = sr.parse_register(register(service(), other()), environment())
        self.assertEqual([], sr.content_path_gaps(services))


class EnvironmentTests(unittest.TestCase):
    def test_a_host_with_a_playbook_and_no_inventory_entry_is_enrolled(self) -> None:
        hosts = sr.enrolled_hosts()
        self.assertIn("ops1", hosts)
        self.assertIn("mx1", hosts)

    def test_the_inventory_alone_enrols_a_host(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            inventory = root / "ansible" / "inventories" / "production"
            inventory.mkdir(parents=True)
            (root / "ansible" / "playbooks").mkdir()
            (inventory / "hosts.yml").write_text(
                "all:\n  children:\n    edge:\n      hosts:\n        edge1: {}\n"
            )
            self.assertEqual(frozenset({"edge1"}), sr.enrolled_hosts(root))


class RealRegisterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.services, self.findings = sr.check_register(sr.REGISTER, sr.ROOT, TODAY)

    def test_the_register_has_no_findings(self) -> None:
        self.assertEqual([], self.findings)

    def test_every_enrolled_host_is_in_the_register(self) -> None:
        named = {host for service_ in self.services for host in service_.hosts}
        self.assertEqual(set(), set(sr.enrolled_hosts()) - named)

    def test_the_hosts_the_owner_named_are_live(self) -> None:
        protections = sr.host_protections(self.services)
        for host in ("mx1", "ops1"):
            with self.subTest(host=host):
                self.assertTrue(protections[host].live)
                self.assertTrue(protections[host].content_sensitive)

    def test_the_public_sites_hold_visitor_identifiers_in_transit(self) -> None:
        by_id = {s.id: s for s in self.services}
        for name in ("website", "publicpress-website"):
            with self.subTest(service=name):
                self.assertIn("personal-identifiers", by_id[name].data)

    def test_the_object_storage_service_has_no_host(self) -> None:
        by_id = {s.id: s for s in self.services}
        self.assertEqual((), by_id["object-storage"].hosts)
        self.assertFalse(by_id["object-storage"].live)

    def test_the_register_names_the_owner_as_the_only_declarer(self) -> None:
        declared = {s.declared_by for s in self.services if s.live}
        self.assertEqual({"owner"}, declared)

    def test_the_register_file_parses_as_one_document_of_the_one_key(self) -> None:
        loaded = yaml.safe_load(sr.REGISTER.read_text(encoding="utf-8"))
        self.assertEqual(["services"], list(loaded))

    def test_the_inventory_entries_are_in_the_environment(self) -> None:
        hosts = sr.load_environment(sr.ROOT, TODAY).hosts
        self.assertIn("edge1", hosts)


class CommandTests(unittest.TestCase):
    def run_main(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = sr.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_check_passes_on_the_real_register(self) -> None:
        code, out, _ = self.run_main("check")
        self.assertEqual(0, code)
        self.assertIn("ok:", out)
        self.assertIn("note: mail holds personal content and its content paths are unverified", out)

    def test_hosts_lists_each_host(self) -> None:
        code, out, _ = self.run_main("hosts")
        self.assertEqual(0, code)
        self.assertIn("mx1: live, content-sensitive: mail", out)

    def test_check_fails_on_a_register_with_an_unknown_host(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "register.yml"
            path.write_text(yaml.safe_dump(register(service(hosts=["mx9"]), other())))
            code, _, err = self.run_main("check", "--register", str(path))
        self.assertEqual(1, code)
        self.assertIn("mx9", err)

    def test_a_file_that_is_not_yaml_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "register.yml"
            path.write_text("services: [unclosed\n")
            code, _, err = self.run_main("check", "--register", str(path))
        self.assertEqual(2, code)
        self.assertIn("cannot be read", err)


if __name__ == "__main__":
    unittest.main()
