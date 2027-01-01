"""Tests for dns_entry.py with a fake provider client. No network, no real DNS provider.

Run by CI: python3 -m unittest discover -s hetzner/dns-entry -p 'test_*.py' -v
"""

import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dns_entry  # noqa: E402
import records  # noqa: E402

VALUES = records.ProviderValues(
    spf=records.MX1_SPF,
    dkim_selector="bl",
    dkim_value="v=DKIM1; k=rsa; p=FIXTUREKEY",
    dmarc=records.MX1_DMARC,
)
Q_SPF = '"' + records.MX1_SPF + '"'
Q_DMARC = '"' + records.MX1_DMARC + '"'
# The shipped allow-list, read before any test patches it.
REAL_TENANT_ZONES = dns_entry.TENANT_ZONES
REAL_PULUMI_DECLARED = dns_entry.PULUMI_DECLARED
REAL_TENANT_SPACE = dns_entry.TENANT_SPACE


class FakeClient:
    def __init__(self, zones: List[Tuple[str, str]], existing: Optional[Dict[str, List[Any]]] = None) -> None:
        self._zones = [dns_entry.Zone(id=i, name=n) for n, i in zones]
        self._existing: Dict[str, List[Any]] = existing or {}
        self.creates: List[Tuple[str, str, str, str]] = []

    def zones(self) -> List[dns_entry.Zone]:
        return list(self._zones)

    def existing(self, zone: dns_entry.Zone) -> List[dns_entry.Existing]:
        return list(self._existing.get(zone.id, []))

    def create(self, zone: dns_entry.Zone, relative: str, rtype: str, value: str, ttl: int) -> None:
        self.creates.append((zone.name, relative, rtype, value))


def request(key: str = "k-1", hosts: Any = None) -> bytes:
    return json.dumps({"key": "publish", "id": "t1", "idempotencyKey": key,
                       "inputs": {"hostnames": hosts if hosts is not None else ["mail.example.test"]}}).encode()


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        # The fake zones in these tests are example.test: name it the tenant zone and tenant space for them.
        for name, value in (("TENANT_ZONES", frozenset({"example.test"})), ("TENANT_SPACE", "example.test")):
            patcher = mock.patch.object(dns_entry, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def path(self, name: str) -> str:
        return os.path.join(self.tmp, name)

    def token_file(self, body: str = "tok-FAKE", mode: int = 0o600) -> str:
        p = self.path("token")
        with open(p, "w") as handle:
            handle.write(body)
        os.chmod(p, mode)
        return p

    def values_file(self, mode: int = 0o600) -> str:
        p = self.path("values.json")
        with open(p, "w") as handle:
            json.dump({"spf": VALUES.spf, "dkimSelector": VALUES.dkim_selector,
                       "dkimValue": VALUES.dkim_value, "dmarc": VALUES.dmarc}, handle)
        os.chmod(p, mode)
        return p

    def state(self) -> str:
        return self.path("state")


class PublishTests(Base):
    def test_publishes_records_and_writes_marker(self) -> None:
        fake = FakeClient([("example.test", "z1")])
        rc = dns_entry.run(request(), self.token_file(), self.state(), lambda t: fake, VALUES)
        self.assertEqual(rc, dns_entry.EXIT_DONE)
        self.assertEqual(len(fake.creates), 3)
        self.assertIn(("example.test", "mail", "TXT", Q_SPF), fake.creates)
        self.assertIn(("example.test", "_dmarc.mail", "TXT", Q_DMARC), fake.creates)
        self.assertTrue(os.path.exists(dns_entry.marker_path(self.state(), "k-1")))

    def test_repeated_key_makes_no_second_write(self) -> None:
        fake = FakeClient([("example.test", "z1")])
        tok = self.token_file()
        dns_entry.run(request(), tok, self.state(), lambda t: fake, VALUES)
        first = len(fake.creates)
        rc = dns_entry.run(request(), tok, self.state(), lambda t: fake, VALUES)
        self.assertEqual(rc, dns_entry.EXIT_DONE)
        self.assertEqual(len(fake.creates), first)

    def test_existing_identical_record_is_not_rewritten(self) -> None:
        existing = {"z1": [dns_entry.Existing("@", "TXT", Q_SPF)]}
        fake = FakeClient([("example.test", "z1")], existing=existing)
        rc = dns_entry.run(request(hosts=["mail.example.test"]), self.token_file(), self.state(), lambda t: fake, VALUES)
        self.assertEqual(rc, dns_entry.EXIT_DONE)
        self.assertNotIn(("example.test", "@", "TXT", Q_SPF), fake.creates)

    def test_different_spf_already_at_name_is_refused_and_nothing_written(self) -> None:
        # Medium 4: a second SPF record makes receivers fail; refuse rather than add beside.
        existing = {"z1": [dns_entry.Existing("mail", "TXT", '"v=spf1 include:other.test ~all"')]}
        fake = FakeClient([("example.test", "z1")], existing=existing)
        rc = dns_entry.run(request(hosts=["mail.example.test"]), self.token_file(), self.state(), lambda t: fake, VALUES)
        self.assertEqual(rc, dns_entry.EXIT_REFUSED)
        self.assertEqual(fake.creates, [])

    def test_different_dmarc_already_at_name_is_refused(self) -> None:
        existing = {"z1": [dns_entry.Existing("_dmarc.mail", "TXT", '"v=DMARC1; p=reject"')]}
        fake = FakeClient([("example.test", "z1")], existing=existing)
        rc = dns_entry.run(request(), self.token_file(), self.state(), lambda t: fake, VALUES)
        self.assertEqual(rc, dns_entry.EXIT_REFUSED)
        self.assertEqual(fake.creates, [])

    def test_unknown_zone_is_permanent_refusal(self) -> None:
        fake = FakeClient([("other.test", "z9")])
        rc = dns_entry.run(request(), self.token_file(), self.state(), lambda t: fake, VALUES)
        self.assertEqual(rc, dns_entry.EXIT_REFUSED)
        self.assertEqual(fake.creates, [])

    def test_pulumi_owned_zone_is_refused(self) -> None:
        # Medium 5: a host outside the tenant space, in a zone Pulumi declares names in, is never written.
        fake = FakeClient([("publicpress.co.uk", "z2")])
        rc = dns_entry.run(request(hosts=["mail.publicpress.co.uk"]), self.token_file(), self.state(),
                           lambda t: fake, VALUES)
        self.assertEqual(rc, dns_entry.EXIT_REFUSED)
        self.assertEqual(fake.creates, [])

    def test_branchleft_zone_is_refused(self) -> None:
        # High 1: branchleft.co.uk is ours (hetzner/dns/zone.json). A request for it, or any name under it, is
        # refused, and nothing is written.
        for hosts in (["branchleft.co.uk"], ["mail.branchleft.co.uk"]):
            fake = FakeClient([("branchleft.co.uk", "z3")])
            rc = dns_entry.run(request(key="k-" + hosts[0], hosts=hosts), self.token_file(), self.state(),
                               lambda t: fake, VALUES)
            self.assertEqual(rc, dns_entry.EXIT_REFUSED)
            self.assertEqual(fake.creates, [])

    def test_zone_not_on_the_tenant_allow_list_is_refused(self) -> None:
        fake = FakeClient([("unlisted.test", "z4")])
        rc = dns_entry.run(request(hosts=["mail.unlisted.test"]), self.token_file(), self.state(),
                           lambda t: fake, VALUES)
        self.assertEqual(rc, dns_entry.EXIT_REFUSED)
        self.assertEqual(fake.creates, [])

    def test_pulumi_declared_names_match_the_publicpress_zone_file(self) -> None:
        import json as _json
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "..", "dns", "publicpress.co.uk.json")) as handle:
            doc = _json.load(handle)
        zone = doc["zone"]
        derived = set()
        for entry in list(doc["rrsets"]) + list(doc["hetzner_only"]):
            fqdn = zone if entry["name"] == "@" else entry["name"] + "." + zone
            derived.add((fqdn.lower(), entry["type"]))
        self.assertEqual(set(REAL_PULUMI_DECLARED), derived)

    def test_pulumi_zone_set_matches_every_zone_file(self) -> None:
        # Medium 5, pinned: the Pulumi-owned set is exactly the zone of every hetzner/dns/*.json, and no
        # tenant zone is one of them.
        import glob
        here = os.path.dirname(os.path.abspath(__file__))
        zones = set()
        for path in glob.glob(os.path.join(here, "..", "dns", "*.json")):
            with open(path) as handle:
                zones.add(json.load(handle)["zone"])
        self.assertEqual(set(dns_entry.PULUMI_OWNED_ZONES), zones)
        # The tenant zone is publicpress.co.uk (sites.md, D10). branchleft.co.uk is ours and never a tenant zone.
        self.assertEqual(set(REAL_TENANT_ZONES), {"publicpress.co.uk"})
        self.assertNotIn("branchleft.co.uk", REAL_TENANT_ZONES)

    def test_bad_request_is_refused(self) -> None:
        fake = FakeClient([("example.test", "z1")])
        rc = dns_entry.run(b"not json", self.token_file(), self.state(), lambda t: fake, VALUES)
        self.assertEqual(rc, dns_entry.EXIT_REFUSED)

    def test_missing_token_is_retried_not_refused(self) -> None:
        fake = FakeClient([("example.test", "z1")])
        rc = dns_entry.run(request(), self.path("absent"), self.state(), lambda t: fake, VALUES)
        self.assertEqual(rc, dns_entry.EXIT_FAILED)

    def test_provider_refusal_exits_permanent(self) -> None:
        class Refusing(FakeClient):
            def create(self, zone: Any, relative: str, rtype: str, value: str, ttl: int) -> None:
                raise dns_entry.Refused("provider refused the record")

        rc = dns_entry.run(request(), self.token_file(), self.state(),
                           lambda t: Refusing([("example.test", "z1")]), VALUES)
        self.assertEqual(rc, dns_entry.EXIT_REFUSED)

    def test_provider_outage_is_retried(self) -> None:
        class Down(FakeClient):
            def zones(self) -> List[dns_entry.Zone]:
                raise dns_entry.Failed("provider answered 503")

        rc = dns_entry.run(request(), self.token_file(), self.state(), lambda t: Down([]), VALUES)
        self.assertEqual(rc, dns_entry.EXIT_FAILED)


class ControllerKeyTests(Base):
    def test_controller_key_with_tenant_step_and_digest_is_accepted(self) -> None:
        # H1, pinned: the controller sends '<tenantId>/<step id>@<sha256>'. Every real call must not exit 3.
        key = "tenant-7f3a/publish-mail-dns@" + "a" * 64
        fake = FakeClient([("example.test", "z1")])
        rc = dns_entry.run(request(key=key, hosts=["acme.example.test"]), self.token_file(),
                           self.state(), lambda t: fake, VALUES)
        self.assertEqual(rc, dns_entry.EXIT_DONE)
        self.assertTrue(os.path.exists(dns_entry.marker_path(self.state(), key)))

    def test_key_with_a_space_or_semicolon_is_still_refused(self) -> None:
        for bad in ("tenant 1/step", "tenant;rm/step", "x" * 257):
            with self.subTest(key=bad):
                fake = FakeClient([("example.test", "z1")])
                rc = dns_entry.run(request(key=bad, hosts=["acme.example.test"]), self.token_file(),
                                   self.state(), lambda t: fake, VALUES)
                self.assertEqual(rc, dns_entry.EXIT_REFUSED)


class PrivateFileTests(Base):
    def test_group_readable_token_is_refused(self) -> None:
        with self.assertRaises(dns_entry.Failed):
            dns_entry.read_token(self.token_file(mode=0o640))

    def test_group_readable_values_file_is_refused(self) -> None:
        # Medium 7: the values file gets the same owner, mode and link check as the token.
        with self.assertRaises(dns_entry.Failed):
            dns_entry.load_values(self.values_file(mode=0o640))

    def test_symlinked_values_file_is_refused(self) -> None:
        target = self.values_file()
        link = self.path("link.json")
        os.symlink(target, link)
        with self.assertRaises(dns_entry.Failed):
            dns_entry.load_values(link)

    def test_private_values_file_loads(self) -> None:
        self.assertEqual(dns_entry.load_values(self.values_file()), VALUES)

    def test_main_reads_values_and_stdin(self) -> None:
        class FakeStdin:
            buffer = type("B", (), {"read": staticmethod(lambda n: request())})()

        fake = FakeClient([("example.test", "z1")])
        with mock.patch.object(sys, "stdin", FakeStdin()), \
                mock.patch.object(dns_entry, "HetznerClient", lambda t: fake):
            rc = dns_entry.main(["--token-file", self.token_file(), "--values-file", self.values_file(),
                                 "--state-dir", self.state()])
        self.assertEqual(rc, dns_entry.EXIT_DONE)


class HetznerClientTests(Base):
    """Requests the Cloud API client sends, against a fake connection. Pins the wire shape."""

    def fake_connection(self, script: List[Tuple[int, Any]], sent: List[Dict[str, Any]]) -> Any:
        class Resp:
            def __init__(self, status: int, body: Any) -> None:
                self.status = status
                self._data = json.dumps(body).encode() if body is not None else b""

            def read(self, n: int) -> bytes:
                return self._data

        class Conn:
            def __init__(self, host: str, timeout: float) -> None:
                sent.append({"host": host})

            def request(self, method: str, path: str, body: Any = None, headers: Any = None) -> None:
                sent[-1].update({"method": method, "path": path, "body": body, "headers": headers})

            def getresponse(self) -> Resp:
                status, body = script.pop(0)
                return Resp(status, body)

            def close(self) -> None:
                pass

        return Conn

    def test_cloud_api_host_bearer_token_and_zone_listing(self) -> None:
        sent: List[Dict[str, Any]] = []
        script = [(200, {"zones": [{"id": 7, "name": "Example.Test"}],
                         "meta": {"pagination": {"last_page": 1}}})]
        with mock.patch.object(dns_entry.http.client, "HTTPSConnection", self.fake_connection(script, sent)):
            zones = dns_entry.HetznerClient("tok-FAKE").zones()
        self.assertEqual(zones, [dns_entry.Zone("7", "example.test")])
        self.assertEqual(sent[0]["host"], "api.hetzner.cloud")
        self.assertEqual(sent[0]["method"], "GET")
        self.assertTrue(sent[0]["path"].startswith("/v1/zones?"))
        self.assertEqual(sent[0]["headers"]["Authorization"], "Bearer tok-FAKE")

    def test_existing_reads_every_page_of_rrsets(self) -> None:
        # Medium 6: a zone can hold more than one page of RRSets; none may be missed.
        sent: List[Dict[str, Any]] = []
        page1 = {"rrsets": [{"name": "@", "type": "TXT", "records": [{"value": Q_SPF}]}],
                 "meta": {"pagination": {"last_page": 2}}}
        page2 = {"rrsets": [{"name": "_dmarc.mail", "type": "TXT", "records": [{"value": Q_DMARC}]}],
                 "meta": {"pagination": {"last_page": 2}}}
        script = [(200, page1), (200, page2)]
        with mock.patch.object(dns_entry.http.client, "HTTPSConnection", self.fake_connection(script, sent)):
            got = dns_entry.HetznerClient("tok").existing(dns_entry.Zone("7", "example.test"))
        self.assertEqual(len(sent), 2)
        self.assertIn("page=2", sent[1]["path"])
        self.assertEqual({(e.name, e.value) for e in got}, {("@", Q_SPF), ("_dmarc.mail", Q_DMARC)})

    def test_create_posts_rrset_and_falls_back_to_add_records_on_conflict(self) -> None:
        sent: List[Dict[str, Any]] = []
        script = [(409, None), (201, {})]
        with mock.patch.object(dns_entry.http.client, "HTTPSConnection", self.fake_connection(script, sent)):
            dns_entry.HetznerClient("tok").create(dns_entry.Zone("7", "example.test"), "mail", "TXT", Q_SPF, 3600)
        self.assertEqual(sent[0]["method"], "POST")
        self.assertEqual(sent[0]["path"], "/v1/zones/7/rrsets")
        self.assertEqual(json.loads(sent[0]["body"]),
                         {"name": "mail", "type": "TXT", "ttl": 3600, "records": [{"value": Q_SPF}]})
        self.assertEqual(sent[1]["path"], "/v1/zones/7/rrsets/mail/TXT/actions/add_records")
        # Medium 3: add_records sends no ttl; the API takes the existing RRSet's TTL.
        self.assertEqual(json.loads(sent[1]["body"]), {"records": [{"value": Q_SPF}]})

    def test_get_409_is_a_failure_not_an_empty_zone(self) -> None:
        # Medium 2: only the create POST may answer 409 as a conflict. A GET answering 409 is a failure.
        sent: List[Dict[str, Any]] = []
        script = [(409, None)]
        with mock.patch.object(dns_entry.http.client, "HTTPSConnection", self.fake_connection(script, sent)):
            with self.assertRaises(dns_entry.Failed):
                dns_entry.HetznerClient("tok").existing(dns_entry.Zone("7", "example.test"))

    def test_add_records_409_is_a_failure_not_success(self) -> None:
        # Medium 2: an add_records answering 409 is not written; it must not be ignored.
        sent: List[Dict[str, Any]] = []
        script = [(409, None), (409, None)]
        with mock.patch.object(dns_entry.http.client, "HTTPSConnection", self.fake_connection(script, sent)):
            with self.assertRaises(dns_entry.Failed):
                dns_entry.HetznerClient("tok").create(dns_entry.Zone("7", "example.test"), "mail", "TXT", Q_SPF, 3600)


class RoundTripTests(Base):
    def test_long_dkim_value_is_published_quoted_in_strings_of_255(self) -> None:
        # High 2: a 2048-bit DKIM key is over 255 characters and must be sent as quoted strings.
        long_key = "v=DKIM1; k=rsa; p=" + "A" * 400
        values = records.ProviderValues(VALUES.spf, "bl", long_key, VALUES.dmarc)
        fake = FakeClient([("example.test", "z1")])
        rc = dns_entry.run(request(hosts=["mail.example.test"]), self.token_file(), self.state(), lambda t: fake, values)
        self.assertEqual(rc, dns_entry.EXIT_DONE)
        dkim = [c for c in fake.creates if c[1] == "bl._domainkey.mail"][0][3]
        self.assertTrue(all(len(s) <= 255 for s in re.findall(r'"((?:[^"\\]|\\.)*)"', dkim)))


if __name__ == "__main__":
    unittest.main()


class RealTenantTests(Base):
    """The shipped constants, not the test patches: publicpress.co.uk is writable under its tenant space only."""

    def setUp(self) -> None:
        super().setUp()
        for name, value in (("TENANT_ZONES", REAL_TENANT_ZONES), ("TENANT_SPACE", REAL_TENANT_SPACE)):
            patcher = mock.patch.object(dns_entry, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def publish_to(self, hosts: List[str]) -> Tuple[int, FakeClient]:
        fake = FakeClient([("publicpress.co.uk", "z2")])
        rc = dns_entry.run(request(key="r-" + hosts[0], hosts=hosts), self.token_file(), self.state(),
                           lambda t: fake, VALUES)
        return rc, fake

    def test_tenant_host_under_the_space_is_written(self) -> None:
        rc, fake = self.publish_to(["acme.sites.publicpress.co.uk"])
        self.assertEqual(rc, dns_entry.EXIT_DONE)
        names = {(c[0], c[1], c[2]) for c in fake.creates}
        self.assertEqual(names, {("publicpress.co.uk", "acme.sites", "TXT"),
                                 ("publicpress.co.uk", "bl._domainkey.acme.sites", "TXT"),
                                 ("publicpress.co.uk", "_dmarc.acme.sites", "TXT")})

    def test_space_apex_and_names_outside_it_are_refused(self) -> None:
        for hosts in (["sites.publicpress.co.uk"], ["mail.publicpress.co.uk"], ["www.publicpress.co.uk"],
                      ["branchleft.co.uk"], ["mail.branchleft.co.uk"]):
            rc, fake = self.publish_to(hosts)
            self.assertEqual(rc, dns_entry.EXIT_REFUSED, hosts)
            self.assertEqual(fake.creates, [], hosts)

    def test_name_and_type_pulumi_declares_is_never_written(self) -> None:
        # Pulumi declares this name and type inside the tenant space; the publisher must not touch it.
        declared = frozenset(REAL_PULUMI_DECLARED | {("acme.sites.publicpress.co.uk", "TXT")})
        with mock.patch.object(dns_entry, "PULUMI_DECLARED", declared):
            rc, fake = self.publish_to(["acme.sites.publicpress.co.uk"])
        self.assertEqual(rc, dns_entry.EXIT_REFUSED)
        self.assertEqual(fake.creates, [])

