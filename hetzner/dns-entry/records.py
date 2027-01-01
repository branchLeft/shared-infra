"""Pure record builder for the tenant's mail records at Hetzner DNS (Cloud API zones).

Given the hostnames a tenant sends mail from and the mail provider's values (SPF, DKIM selector and
key, DMARC policy), it returns the TXT record set to publish for each hostname. No I/O.

Record names are fully qualified and lower case:
  <host>                              TXT  SPF
  <selector>._domainkey.<host>        TXT  DKIM
  _dmarc.<host>                       TXT  DMARC

A TXT value is sent in zone-file form: one or more double-quoted strings of at most 255 characters
each, separated by a space (the same rule as hetzner/dnsZone.ts TXT_VALUE). A value longer than 255
characters, such as a 2048-bit DKIM key, is split into several quoted strings.

The default values are mx1's own (mail/provision/provision_sending_domain.py, owner decision of
24 Dec on workspace#5996): SPF `v=spf1 mx -all` and DMARC as pinned below. The DKIM public key is
mx1's per-domain key, read from the mail server, not a fixed value; the caller supplies it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, List, Sequence

DEFAULT_TTL = 3600
MAX_TXT_LENGTH = 4096
MAX_TXT_STRING = 255
# A DKIM selector is one DNS label.
SELECTOR = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
LABEL = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
MAX_FQDN = 253

# mx1's own values, pinned to mail/provision/provision_sending_domain.py by test_records.py.
MX1_SPF = "v=spf1 mx -all"
MX1_DMARC = "v=DMARC1; p=none; rua=mailto:rob@branchleft.co.uk; adkim=s; aspf=s"


class RecordError(ValueError):
    """The input cannot make a record. Nothing is built."""


@dataclass(frozen=True)
class ProviderValues:
    """What the mail provider publishes. Supplied by the caller; mx1's values by default."""

    spf: str
    dkim_selector: str
    dkim_value: str
    dmarc: str


@dataclass(frozen=True)
class RecordSpec:
    """One TXT record to publish: fully qualified name and its value in zone-file form."""

    name: str
    rtype: str
    value: str
    ttl: int = DEFAULT_TTL


def quote_txt(value: str) -> str:
    """The zone-file form of a TXT value: quoted strings of at most 255 characters, space separated."""
    if not value:
        raise RecordError("provider value is empty")
    pieces = [value[i : i + MAX_TXT_STRING] for i in range(0, len(value), MAX_TXT_STRING)]
    return " ".join('"' + p.replace("\\", "\\\\").replace('"', '\\"') + '"' for p in pieces)


def _check_hostname(host: str) -> str:
    name = host.lower()
    labels = name.split(".")
    if len(name) > MAX_FQDN or len(labels) < 2 or not all(LABEL.match(x) for x in labels):
        raise RecordError("hostname is not a fully qualified name")
    return name


def _check_value(value: str) -> str:
    if not value or len(value) > MAX_TXT_LENGTH:
        raise RecordError("provider value is empty or too long")
    if any(not (32 <= ord(c) < 127) for c in value):
        raise RecordError("provider value holds a character a TXT record may not carry")
    return value


def build_records(hostnames: Iterable[str], values: ProviderValues) -> List[RecordSpec]:
    """The sorted, de-duplicated TXT records for every hostname. Deterministic output."""
    if not SELECTOR.match(values.dkim_selector):
        raise RecordError("DKIM selector is not one DNS label")
    spf = quote_txt(_check_value(values.spf))
    dkim = quote_txt(_check_value(values.dkim_value))
    dmarc = quote_txt(_check_value(values.dmarc))
    hosts = sorted({_check_hostname(h) for h in hostnames})
    if not hosts:
        raise RecordError("no hostnames")
    out: List[RecordSpec] = []
    for host in hosts:
        out.append(RecordSpec(name=host, rtype="TXT", value=spf))
        out.append(RecordSpec(name=f"{values.dkim_selector}._domainkey.{host}", rtype="TXT", value=dkim))
        out.append(RecordSpec(name=f"_dmarc.{host}", rtype="TXT", value=dmarc))
    return out
