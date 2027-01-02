#!/usr/bin/env python3
"""Cut the DKIM TXT record of the mail host's signing key out of a plan's log.

The look prints the public key of the mail host's DKIM key as an ssh-rsa line. This turns that
line into the TXT record a DNS zone file holds, and compares it with the zone file. It reads no
network, writes nothing, and holds no secret: the log carries the public half only.
The rationale and the usage are in dkim_from_look.md, beside this file.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import pathlib
import re
import sys
from dataclasses import dataclass
from typing import TextIO

ZONE_FILE = pathlib.Path(__file__).resolve().parent / "publicpress.co.uk.json"

FACT_NAME = "mx1-sites-dkim"
RECORD_NAME = "bl._domainkey.sites"
RECORD_TYPE = "TXT"
RECORD_TTL = 3600
TXT_STRING_MAX = 255
DKIM_PREFIX = "v=DKIM1; k=rsa; h=sha256; p="

# The DER of a SubjectPublicKeyInfo for RSA 2048 with exponent 65537, up to and including the
# modulus's leading zero byte. Every byte is fixed by the key's size and exponent, so the only
# variable part is the 256-byte modulus that follows, and the 5-byte exponent that closes it.
_SPKI_HEAD = bytes.fromhex(
    "3082" "0122"  # SubjectPublicKeyInfo, 290 bytes
    "300d" "0609" "2a864886f70d010101" "0500"  # rsaEncryption, NULL parameters
    "0382" "010f" "00"  # BIT STRING, 271 bytes, no unused bits
    "3082" "010a"  # RSAPublicKey, 266 bytes
    "0282" "0101" "00"  # modulus INTEGER, 257 bytes with its leading zero
)
_SPKI_EXPONENT = bytes.fromhex("0203010001")
_RSA_EXPONENT = b"\x01\x00\x01"
_MODULUS_BYTES = 256
_KEY_TYPE = b"ssh-rsa"

_LOOK_LINE = re.compile(
    r"look issue=[0-9]{1,8} name=" + re.escape(FACT_NAME) + r" kind=ssh_public_key result=(.*?)\s*$"
)


class Refusal(Exception):
    """The log or the key cannot give one record. The message names why, and never echoes input."""


@dataclass(frozen=True)
class Rrset:
    name: str
    type: str
    ttl: int
    values: list[str]

    def as_json(self) -> dict[str, object]:
        return {"name": self.name, "type": self.type, "ttl": self.ttl, "values": self.values}


def _ssh_fields(blob: bytes) -> list[bytes]:
    """Split an ssh wire blob into its length-prefixed fields, refusing any truncation."""
    fields: list[bytes] = []
    offset = 0
    while offset < len(blob):
        if offset + 4 > len(blob):
            raise Refusal("the key is truncated")
        size = int.from_bytes(blob[offset : offset + 4], "big")
        offset += 4
        if offset + size > len(blob):
            raise Refusal("the key is truncated")
        fields.append(blob[offset : offset + size])
        offset += size
    return fields


def der_from_ssh_rsa(key_blob_b64: str) -> bytes:
    """Return the SubjectPublicKeyInfo DER of an ssh-rsa key, refusing anything but RSA 2048/65537."""
    try:
        blob = base64.b64decode(key_blob_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise Refusal("the key is not base64") from exc
    fields = _ssh_fields(blob)
    if len(fields) != 3:
        raise Refusal("the key does not hold type, exponent and modulus")
    key_type, exponent, modulus = fields
    if key_type != _KEY_TYPE:
        raise Refusal("the key is not an ssh-rsa key")
    if exponent != _RSA_EXPONENT:
        raise Refusal("the exponent is not 65537")
    if len(modulus) != _MODULUS_BYTES + 1 or modulus[0] != 0 or modulus[1] < 0x80:
        raise Refusal("the modulus is not 2048 bits")
    return _SPKI_HEAD + modulus[1:] + _SPKI_EXPONENT


def txt_values(der: bytes) -> list[str]:
    """Return the record's quoted strings: the DKIM text cut into pieces of at most 255 characters."""
    text = DKIM_PREFIX + base64.b64encode(der).decode("ascii")
    pieces = [text[i : i + TXT_STRING_MAX] for i in range(0, len(text), TXT_STRING_MAX)]
    return [" ".join(f'"{piece}"' for piece in pieces)]


def record_from_log(log: str) -> Rrset:
    """Return the record for the one ssh-rsa line of the mail key in a job log."""
    results: set[str] = set()
    for line in log.splitlines():
        match = _LOOK_LINE.search(line)
        if match is not None:
            results.add(match.group(1))
    if not results:
        raise Refusal("the log has no line for the mail key")
    if len(results) > 1:
        raise Refusal("the log has lines for the mail key that differ")
    (result,) = results
    words = result.split()
    if len(words) != 2 or words[0] != "ssh-rsa":
        raise Refusal("the mail key's result is not an ssh-rsa key")
    der = der_from_ssh_rsa(words[1])
    return Rrset(RECORD_NAME, RECORD_TYPE, RECORD_TTL, txt_values(der))


def zone_record(zone_file: pathlib.Path) -> Rrset | None:
    """Return the record of the mail key as the zone file holds it, or None when there is none."""
    data = json.loads(zone_file.read_text(encoding="utf-8"))
    for entry in data["rrsets"]:
        if entry["name"] == RECORD_NAME and entry["type"] == RECORD_TYPE:
            return Rrset(entry["name"], entry["type"], int(entry["ttl"]), list(entry["values"]))
    return None


def main(
    argv: list[str] | None = None,
    stdin: TextIO | None = None,
    out: TextIO | None = None,
    err: TextIO | None = None,
    zone_file: pathlib.Path = ZONE_FILE,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("record", help="print the record cut from the log on stdin, as a zone file entry")
    sub.add_parser("check", help="compare the record cut from the log on stdin with the zone file")
    args = parser.parse_args(argv)
    stdout = out if out is not None else sys.stdout
    stderr = err if err is not None else sys.stderr
    try:
        record = record_from_log((stdin if stdin is not None else sys.stdin).read())
    except Refusal as refusal:
        print(f"refused: {refusal}", file=stderr)
        return 2
    if args.command == "record":
        stdout.write(json.dumps(record.as_json(), indent=2) + "\n")
        return 0
    existing = zone_record(zone_file)
    if existing is None:
        print(f"no record yet: {RECORD_NAME} {RECORD_TYPE} is not in the zone file", file=stdout)
        return 3
    if existing == record:
        print(f"same: the zone file holds the record cut from the log for {RECORD_NAME}", file=stdout)
        return 0
    print(f"different: the zone file's {RECORD_NAME} record is not the one cut from the log", file=stdout)
    return 1


if __name__ == "__main__":
    sys.exit(main())
