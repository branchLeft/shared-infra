"""Tests for records.py. Fixture values only; the real values are the owner's (workspace#4339)."""

import dataclasses
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import records  # noqa: E402

FIXTURE = records.ProviderValues(
    spf="v=spf1 include:_spf.example-provider.test ~all",
    dkim_selector="mx1",
    dkim_value="v=DKIM1; k=rsa; p=FIXTUREKEY",
    dmarc="v=DMARC1; p=none; rua=mailto:reports@example.test",
)

GOLDEN = [
    ("example.test", "TXT", FIXTURE.spf),
    ("mx1._domainkey.example.test", "TXT", FIXTURE.dkim_value),
    ("_dmarc.example.test", "TXT", FIXTURE.dmarc),
    ("news.example.test", "TXT", FIXTURE.spf),
    ("mx1._domainkey.news.example.test", "TXT", FIXTURE.dkim_value),
    ("_dmarc.news.example.test", "TXT", FIXTURE.dmarc),
]


def test_golden_for_two_hostnames() -> None:
    out = records.build_records(["news.example.test", "example.test"], FIXTURE)
    assert [(r.name, r.rtype, r.value) for r in out] == GOLDEN
    assert all(r.ttl == records.DEFAULT_TTL for r in out)


def test_output_is_deterministic_and_deduplicated() -> None:
    a = records.build_records(["Example.Test", "example.test"], FIXTURE)
    b = records.build_records(["example.test"], FIXTURE)
    assert a == b
    assert len(a) == 3


def test_dmarc_is_not_dropped() -> None:
    # Sabotage check: removing the DMARC record must turn this test red.
    names = {r.name for r in records.build_records(["example.test"], FIXTURE)}
    assert "_dmarc.example.test" in names


@pytest.mark.parametrize("bad", ["", "localhost", "-bad.example.test", "a b.example.test", "x" * 300 + ".test"])
def test_refuses_bad_hostname(bad: str) -> None:
    with pytest.raises(records.RecordError):
        records.build_records([bad], FIXTURE)


def test_refuses_no_hostnames() -> None:
    with pytest.raises(records.RecordError):
        records.build_records([], FIXTURE)


@pytest.mark.parametrize("field", ["spf", "dkim_value", "dmarc"])
def test_refuses_quote_or_empty_value(field: str) -> None:
    for bad in ['has "quote"', ""]:
        values = dataclasses.replace(FIXTURE, **{field: bad})
        with pytest.raises(records.RecordError):
            records.build_records(["example.test"], values)


def test_refuses_bad_selector() -> None:
    with pytest.raises(records.RecordError):
        records.build_records(["example.test"], dataclasses.replace(FIXTURE, dkim_selector="a.b"))
