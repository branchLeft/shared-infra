"""Tests for dns_entry.py with a fake provider client. No network, no real DNS provider."""

import json
import os
import stat
import sys
from typing import Any, List, Tuple

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dns_entry  # noqa: E402
import records  # noqa: E402

VALUES = records.ProviderValues(
    spf="v=spf1 include:_spf.example-provider.test ~all",
    dkim_selector="mx1",
    dkim_value="v=DKIM1; k=rsa; p=FIXTUREKEY",
    dmarc="v=DMARC1; p=none",
)


class FakeClient:
    def __init__(self, zones: List[Tuple[str, str]], existing: Any = None) -> None:
        self._zones = [dns_entry.Zone(id=i, name=n) for n, i in zones]
        self._existing: dict = existing or {}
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


def token_file(tmp_path: Any, body: str = "tok-FAKE", mode: int = 0o600) -> str:
    path = tmp_path / "token"
    path.write_text(body)
    os.chmod(path, mode)
    return str(path)


def values_file(tmp_path: Any) -> str:
    path = tmp_path / "values.json"
    path.write_text(json.dumps({"spf": VALUES.spf, "dkimSelector": VALUES.dkim_selector,
                                "dkimValue": VALUES.dkim_value, "dmarc": VALUES.dmarc}))
    return str(path)


def test_publishes_records_and_writes_marker(tmp_path: Any) -> None:
    fake = FakeClient([("example.test", "z1")])
    state = str(tmp_path / "state")
    rc = dns_entry.run(request(), token_file(tmp_path), state, lambda t: fake, VALUES)
    assert rc == dns_entry.EXIT_DONE
    assert len(fake.creates) == 3
    assert ("example.test", "mail", "TXT", VALUES.spf) in fake.creates
    assert os.path.exists(dns_entry.marker_path(state, "k-1"))


def test_repeated_key_makes_no_second_write(tmp_path: Any) -> None:
    fake = FakeClient([("example.test", "z1")])
    state = str(tmp_path / "state")
    tok = token_file(tmp_path)
    dns_entry.run(request(), tok, state, lambda t: fake, VALUES)
    first = len(fake.creates)
    rc = dns_entry.run(request(), tok, state, lambda t: fake, VALUES)
    assert rc == dns_entry.EXIT_DONE
    assert len(fake.creates) == first


def test_existing_identical_record_is_not_rewritten(tmp_path: Any) -> None:
    existing = {"z1": [dns_entry.Existing("@", "TXT", VALUES.spf)]}
    fake = FakeClient([("example.test", "z1")], existing=existing)
    rc = dns_entry.run(request(hosts=["example.test"]), token_file(tmp_path), str(tmp_path / "s"), lambda t: fake, VALUES)
    assert rc == dns_entry.EXIT_DONE
    assert ("example.test", "@", "TXT", VALUES.spf) not in fake.creates


def test_unknown_zone_is_permanent_refusal(tmp_path: Any) -> None:
    fake = FakeClient([("other.test", "z9")])
    rc = dns_entry.run(request(), token_file(tmp_path), str(tmp_path / "s"), lambda t: fake, VALUES)
    assert rc == dns_entry.EXIT_REFUSED
    assert fake.creates == []


def test_bad_request_is_refused(tmp_path: Any) -> None:
    fake = FakeClient([("example.test", "z1")])
    rc = dns_entry.run(b"not json", token_file(tmp_path), str(tmp_path / "s"), lambda t: fake, VALUES)
    assert rc == dns_entry.EXIT_REFUSED


def test_missing_token_is_retried_not_refused(tmp_path: Any) -> None:
    fake = FakeClient([("example.test", "z1")])
    rc = dns_entry.run(request(), str(tmp_path / "absent"), str(tmp_path / "s"), lambda t: fake, VALUES)
    assert rc == dns_entry.EXIT_FAILED


def test_group_readable_token_is_refused(tmp_path: Any) -> None:
    with pytest.raises(dns_entry.Failed):
        dns_entry.read_token(token_file(tmp_path, mode=0o640))


def test_provider_refusal_exits_permanent(tmp_path: Any) -> None:
    class Refusing(FakeClient):
        def create(self, zone: Any, relative: str, rtype: str, value: str, ttl: int) -> None:
            raise dns_entry.Refused("provider refused the record")

    rc = dns_entry.run(request(), token_file(tmp_path), str(tmp_path / "s"), lambda t: Refusing([("example.test", "z1")]), VALUES)
    assert rc == dns_entry.EXIT_REFUSED


def test_provider_outage_is_retried(tmp_path: Any) -> None:
    class Down(FakeClient):
        def zones(self) -> List[dns_entry.Zone]:
            raise dns_entry.Failed("provider answered 503")

    rc = dns_entry.run(request(), token_file(tmp_path), str(tmp_path / "s"), lambda t: Down([]), VALUES)
    assert rc == dns_entry.EXIT_FAILED


def test_main_reads_values_and_stdin(tmp_path: Any, monkeypatch: Any) -> None:
    class FakeStdin:
        buffer = type("B", (), {"read": staticmethod(lambda n: request())})()

    monkeypatch.setattr(sys, "stdin", FakeStdin())
    monkeypatch.setattr(dns_entry, "HetznerClient", lambda t: FakeClient([("example.test", "z1")]))
    rc = dns_entry.main(["--token-file", token_file(tmp_path), "--values-file", values_file(tmp_path),
                         "--state-dir", str(tmp_path / "s")])
    assert rc == dns_entry.EXIT_DONE
