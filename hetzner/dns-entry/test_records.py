"""Tests for records.py: pure, no I/O."""

import os
import re
import unittest

import records

HERE = os.path.dirname(os.path.abspath(__file__))
PROVISION = os.path.join(HERE, "..", "..", "mail", "provision", "provision_sending_domain.py")

VALUES = records.ProviderValues(
    spf=records.MX1_SPF,
    dkim_selector="bl",
    dkim_values={"mail.example.test": "v=DKIM1; k=rsa; p=FIXTUREKEY"},
    dmarc=records.MX1_DMARC,
)


class GoldenTests(unittest.TestCase):
    def test_four_records_per_host_sorted_and_quoted(self) -> None:
        out = records.build_records(["Mail.Example.Test"], VALUES)
        self.assertEqual(
            [(r.name, r.rtype, r.value) for r in out],
            [
                ("mail.example.test", "MX", "10 mx1.branchleft.co.uk."),
                ("mail.example.test", "TXT", '"v=spf1 mx -all"'),
                ("bl._domainkey.mail.example.test", "TXT", '"v=DKIM1; k=rsa; p=FIXTUREKEY"'),
                ("_dmarc.mail.example.test", "TXT", '"' + records.MX1_DMARC + '"'),
            ],
        )

    def test_duplicate_hosts_collapse(self) -> None:
        self.assertEqual(len(records.build_records(["mail.example.test", "mail.example.test"], VALUES)), 4)


class QuotingTests(unittest.TestCase):
    def test_long_value_is_split_into_quoted_strings_of_at_most_255(self) -> None:
        long_key = "v=DKIM1; k=rsa; p=" + "A" * 600
        quoted = records.quote_txt(long_key)
        strings = re.findall(r'"((?:[^"\\]|\\.)*)"', quoted)
        self.assertGreater(len(strings), 2)
        self.assertTrue(all(len(s) <= 255 for s in strings))
        self.assertEqual("".join(strings), long_key)

    def test_quote_and_backslash_are_escaped(self) -> None:
        self.assertEqual(records.quote_txt('a"b\\c'), '"a\\"b\\\\c"')

    def test_empty_value_is_refused(self) -> None:
        with self.assertRaises(records.RecordError):
            records.quote_txt("")


class RefusalTests(unittest.TestCase):
    def test_bad_hostname_refused(self) -> None:
        with self.assertRaises(records.RecordError):
            records.build_records(["localhost"], VALUES)

    def test_bad_selector_refused(self) -> None:
        bad = records.ProviderValues(VALUES.spf, "bl.x", VALUES.dkim_values, VALUES.dmarc)
        with self.assertRaises(records.RecordError):
            records.build_records(["a.example.test"], bad)

    def test_non_ascii_value_refused(self) -> None:
        bad = records.ProviderValues(VALUES.spf, "bl", {"a.example.test": "v=DKIM1; p=\u00e9"}, VALUES.dmarc)
        with self.assertRaises(records.RecordError):
            records.build_records(["a.example.test"], bad)


class DkimPerHostTests(unittest.TestCase):
    """Each hostname publishes its own key. A key is never shared, and a host without one is refused."""

    def test_each_host_gets_its_own_key(self) -> None:
        vals = records.ProviderValues(VALUES.spf, "bl", {"a.example.test": "v=DKIM1; p=AAA",
                                                         "b.example.test": "v=DKIM1; p=BBB"}, VALUES.dmarc)
        dkim = {r.name: r.value for r in records.build_records(["a.example.test", "b.example.test"], vals)
                if r.name.startswith("bl._domainkey.")}
        self.assertEqual(dkim, {"bl._domainkey.a.example.test": '"v=DKIM1; p=AAA"',
                                "bl._domainkey.b.example.test": '"v=DKIM1; p=BBB"'})

    def test_host_without_its_own_key_is_refused(self) -> None:
        vals = records.ProviderValues(VALUES.spf, "bl", {"a.example.test": "v=DKIM1; p=AAA"}, VALUES.dmarc)
        with self.assertRaises(records.RecordError):
            records.build_records(["a.example.test", "b.example.test"], vals)

    def test_mx_is_mx1_and_provision_publishes_the_same_host(self) -> None:
        with open(PROVISION, encoding="utf-8") as handle:
            source = handle.read()
        self.assertIn('"mx1.branchleft.co.uk"', source)
        self.assertEqual(records.MX1_HOST, "mx1.branchleft.co.uk")


class Mx1PinTests(unittest.TestCase):
    """The SPF and DMARC values are mx1's own (owner decision 24 Dec, workspace#5996). Pinned to the
    file that publishes them, so a change on either side fails here."""

    def setUp(self) -> None:
        with open(PROVISION, encoding="utf-8") as handle:
            self.source = handle.read()

    def test_spf_matches_mx1(self) -> None:
        self.assertIn('"v=spf1 mx -all"', self.source)
        self.assertEqual(records.MX1_SPF, "v=spf1 mx -all")

    def test_dmarc_matches_mx1(self) -> None:
        self.assertIn('DMARC_VALUE = "' + records.MX1_DMARC + '"', self.source)


if __name__ == "__main__":
    unittest.main()
