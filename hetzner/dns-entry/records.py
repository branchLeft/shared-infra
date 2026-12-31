"""Pure record builder for the tenant's mail records at Hetzner DNS.

Given the hostnames a tenant sends mail from and the provider's published values
(SPF, DKIM selector and key, DMARC policy), it returns the TXT record set to
publish for each hostname. No I/O. The values are the owner's (workspace#4339);
tests use fixtures.

Record names are fully qualified and lower case:
  <host>                              TXT  SPF
  <selector>._domainkey.<host>        TXT  DKIM
  _dmarc.<host>                       TXT  DMARC
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, List, Sequence

DEFAULT_TTL = 3600
MAX_TXT_LENGTH = 4096
# A DKIM selector is one DNS label.
SELECTOR = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
LABEL = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
MAX_FQDN = 253


class RecordError(ValueError):
    """The input cannot make a record. Nothing is built."""


@dataclass(frozen=True)
class ProviderValues:
    """What the mail provider publishes. Owner-supplied (workspace#4339)."""

    spf: str
    dkim_selector: str
    dkim_value: str
    dmarc: str


@dataclass(frozen=True)
class RecordSpec:
    """One TXT record to publish: fully qualified name and its single value."""

    name: str
    rtype: str
    value: str
    ttl: int = DEFAULT_TTL


def _check_hostname(host: str) -> str:
    name = host.lower()
    labels = name.split(".")
    if len(name) > MAX_FQDN or len(labels) < 2 or not all(LABEL.match(x) for x in labels):
        raise RecordError("hostname is not a fully qualified name")
    return name


def _check_value(value: str) -> str:
    if not value or len(value) > MAX_TXT_LENGTH:
        raise RecordError("provider value is empty or too long")
    if any(not (32 <= ord(c) < 127) for c in value) or '"' in value:
        raise RecordError("provider value holds a character a TXT record may not carry")
    return value


def build_records(hostnames: Iterable[str], values: ProviderValues) -> List[RecordSpec]:
    """The sorted, de-duplicated TXT records for every hostname. Deterministic output."""
    if not SELECTOR.match(values.dkim_selector):
        raise RecordError("DKIM selector is not one DNS label")
    spf = _check_value(values.spf)
    dkim = _check_value(values.dkim_value)
    dmarc = _check_value(values.dmarc)
    hosts = sorted({_check_hostname(h) for h in hostnames})
    if not hosts:
        raise RecordError("no hostnames")
    out: List[RecordSpec] = []
    for host in hosts:
        out.append(RecordSpec(name=host, rtype="TXT", value=spf))
        out.append(RecordSpec(name=f"{values.dkim_selector}._domainkey.{host}", rtype="TXT", value=dkim))
        out.append(RecordSpec(name=f"_dmarc.{host}", rtype="TXT", value=dmarc))
    return out
