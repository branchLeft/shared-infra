#!/usr/bin/env python3
"""Capture a DNS zone from its authoritative servers, and compare two sets of
authoritative servers against the checked-in zone file record by record.
The rationale and the usage are in zonecheck.md, beside this file.
"""

from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import pathlib
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Iterable

DEFAULT_ZONE_FILE = pathlib.Path(__file__).resolve().parent / "zone.json"

# Every type the zone may carry, including ones it does not use today: a type
# that is never queried can differ between providers without any diff.
PROBE_TYPES = (
    "A",
    "AAAA",
    "CAA",
    "CNAME",
    "HTTPS",
    "MX",
    "NS",
    "PTR",
    "SRV",
    "SVCB",
    "TLSA",
    "TXT",
)

# Owned by whichever provider serves the zone, so they differ by construction.
PROVIDER_OWNED = {("@", "NS"), ("@", "SOA")}

# Zone-file key listing rrsets that exist at the Hetzner side only: declared and
# applied, never made at the registrar's servers. See `Zone.registrar_view`.
HETZNER_ONLY = "hetzner_only"

# Rdata fields holding a domain name, which DNS compares case-insensitively.
_NAME_FIELDS = {"CNAME": [0], "NS": [0], "PTR": [0], "MX": [1], "SRV": [3]}

# Older dig releases (macOS ships 9.10) do not know these mnemonics and read
# them as a second query *name*, which the server then refuses. The generic
# TYPEnn spelling is understood by every release.
_QUERY_TOKEN = {"HTTPS": "TYPE65", "SVCB": "TYPE64"}

_STATUS = re.compile(r"status: ([A-Z]+)")
_FLAGS = re.compile(r";; flags: ([a-z ]*);")


class QueryError(Exception):
    """A server that did not give an authoritative answer."""


@dataclass(frozen=True)
class Answer:
    rcode: str
    records: frozenset[tuple[int, str]]  # (ttl, normalised rdata)

    def values(self) -> frozenset[str]:
        return frozenset(rdata for _, rdata in self.records)


Runner = Callable[[list[str]], "subprocess.CompletedProcess[str]"]


def _run_dig(argv: list[str]) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(argv, capture_output=True, text=True, timeout=30)


def fqdn(name: str, zone: str) -> str:
    zone = zone.rstrip(".").lower()
    if name == "@":
        return f"{zone}."
    return f"{name.lower()}.{zone}."


def normalise_rdata(rtype: str, rdata: str) -> str:
    """One canonical spelling per record value, so equal records compare equal.

    TXT is kept exactly as served: its string boundaries are part of the value, and a re-split is a real change.
    """
    rdata = rdata.strip()
    if rtype == "TXT":
        return rdata
    if rtype == "AAAA":
        return str(ipaddress.IPv6Address(rdata))
    if rtype == "A":
        return str(ipaddress.IPv4Address(rdata))
    parts = rdata.split()
    for index in _NAME_FIELDS.get(rtype, []):
        if index < len(parts):
            name = parts[index].lower()
            parts[index] = name if name.endswith(".") else name + "."
    if rtype == "CAA" and len(parts) >= 2:
        parts[1] = parts[1].lower()
    return " ".join(parts)


def parse_dig(output: str, qname: str, qtype: str) -> tuple[str, set[str], set[tuple[int, str]]]:
    """(rcode, header flags, answer records of exactly qname/qtype)."""
    rcode = None
    flags: set[str] = set()
    records: set[tuple[int, str]] = set()
    for line in output.splitlines():
        if line.startswith(";"):
            status = _STATUS.search(line)
            if status:
                rcode = status.group(1)
            flag_match = _FLAGS.search(line)
            if flag_match:
                flags = set(flag_match.group(1).split())
            continue
        fields = line.split(None, 4)
        if len(fields) < 5 or fields[2] != "IN":
            continue
        owner, ttl, _, rtype, rdata = fields
        # A query for one type can carry others in the answer (a CNAME chain);
        # they belong to a different comparison.
        if owner.lower() != qname.lower() or rtype not in (qtype, _QUERY_TOKEN.get(qtype)):
            continue
        records.add((int(ttl), normalise_rdata(qtype, rdata)))
    if rcode is None:
        raise QueryError(output.strip().splitlines()[-1] if output.strip() else "no output from dig")
    return rcode, flags, records


def split_server(spec: str) -> tuple[str, int]:
    host, sep, port = spec.rpartition(":")
    if sep and port.isdigit() and ":" not in host:
        return host, int(port)
    return spec, 53


DEFAULT_DIG_TIME = 3
DEFAULT_DIG_TRIES = 2


def query(
    server: str,
    name: str,
    rtype: str,
    run: Runner = _run_dig,
    dig_time: int = DEFAULT_DIG_TIME,
    dig_tries: int = DEFAULT_DIG_TRIES,
) -> Answer:
    host, port = split_server(server)
    argv = [
        "dig",
        "+norec",
        "+noall",
        "+comments",
        "+answer",
        f"+time={dig_time}",
        f"+tries={dig_tries}",
        "-p",
        str(port),
        f"@{host}",
        name,
        _QUERY_TOKEN.get(rtype, rtype),
    ]
    result = run(argv)
    try:
        rcode, flags, records = parse_dig(result.stdout, name, rtype)
    except QueryError as error:
        raise QueryError(f"{server} {name} {rtype}: {error}") from None
    if rcode not in ("NOERROR", "NXDOMAIN"):
        raise QueryError(f"{server} {name} {rtype}: {rcode}")
    if "aa" not in flags:
        raise QueryError(
            f"{server} {name} {rtype}: answer is not authoritative -- "
            "this server does not serve the zone"
        )
    return Answer(rcode, frozenset(records))


# --------------------------------------------------------------------------
# The zone file
# --------------------------------------------------------------------------


@dataclass
class Zone:
    name: str
    rrsets: dict[tuple[str, str], tuple[int, frozenset[str]]]
    probe_names: list[str]
    extra: dict = field(default_factory=dict)

    def hetzner_only(self) -> set[tuple[str, str]]:
        return {(entry["name"], entry["type"]) for entry in self.extra.get(HETZNER_ONLY, [])}

    def registrar_view(self) -> "Zone":
        """The zone as the registrar's own servers should serve it: without the Hetzner-only rrsets.

        The probe list stays whole, so those names are still queried and must be absent there.
        """
        hidden = self.hetzner_only()
        return Zone(
            self.name,
            {key: value for key, value in self.rrsets.items() if key not in hidden},
            list(self.probe_names),
            self.extra,
        )

    def names(self) -> list[str]:
        seen = {name for name, _ in self.rrsets} | set(self.probe_names)
        return sorted(seen, key=lambda n: (n != "@", n))

    def _exists(self, name: str) -> bool:
        """RFC 4592: a name exists when a record sits at it or below it. The apex always does."""
        if name == "@":
            return True
        suffix = "." + name
        return any(owner == name or owner.endswith(suffix) for owner, _ in self.rrsets)

    def covering_wildcard(self, name: str) -> str | None:
        """The owner of the wildcard that answers `name`, or None (RFC 4592).

        A wildcard answers a name that does not exist itself. Its owner is `*.E`, where E is the
        closest encloser: the nearest proper ancestor that exists. Names between the two do not
        exist, by choice of E, so the wildcard is the only thing that can answer.
        """
        if name == "@" or self._exists(name):
            return None
        labels = name.split(".")
        for depth in range(1, len(labels) + 1):
            ancestor = "@" if depth == len(labels) else ".".join(labels[depth:])
            if self._exists(ancestor):
                owner = "*" if ancestor == "@" else f"*.{ancestor}"
                return owner if any(key[0] == owner for key in self.rrsets) else None
        return None

    def expected_rrset(self, name: str, rtype: str) -> tuple[int | None, frozenset[str]]:
        """The (ttl, values) a correct server gives for name and type; (None, empty) for none.

        A name with records of its own is answered from them. A name the wildcard covers is answered
        from the wildcard's rrset of the same type, or with nothing for a type it lacks.
        """
        if (name, rtype) in self.rrsets:
            ttl, values = self.rrsets[(name, rtype)]
            return ttl, values
        owner = self.covering_wildcard(name)
        if owner is not None and (owner, rtype) in self.rrsets:
            ttl, values = self.rrsets[(owner, rtype)]
            return ttl, values
        return None, frozenset()

    def expected_rcode(self, name: str) -> str:
        """NOERROR for a name that exists, or that a wildcard answers; NXDOMAIN otherwise."""
        if self._exists(name) or self.covering_wildcard(name) is not None:
            return "NOERROR"
        return "NXDOMAIN"


def load_zone(path: pathlib.Path) -> Zone:
    data = json.loads(path.read_text())
    rrsets: dict[tuple[str, str], tuple[int, frozenset[str]]] = {}
    for entry in data["rrsets"]:
        key = (entry["name"], entry["type"])
        if key in rrsets:
            raise ValueError(f"{path}: {key[0]} {key[1]} appears twice")
        if key in PROVIDER_OWNED:
            raise ValueError(f"{path}: {key[0]} {key[1]} is owned by the serving provider")
        values = frozenset(normalise_rdata(entry["type"], value) for value in entry["values"])
        rrsets[key] = (int(entry["ttl"]), values)
    extra = {k: v for k, v in data.items() if k not in ("zone", "rrsets", "probe_names")}
    probes = set(data.get("probe_names", []))
    for entry in extra.get(HETZNER_ONLY, []):
        key = (entry["name"], entry["type"])
        if key not in rrsets:
            raise ValueError(f"{path}: {HETZNER_ONLY} lists {key[0]} {key[1]}, which the zone does not declare")
        if key[0] not in probes:
            raise ValueError(f"{path}: {HETZNER_ONLY} lists {key[0]} {key[1]}, whose name is not in probe_names")
    return Zone(data["zone"], rrsets, list(data.get("probe_names", [])), extra)


def sites_name_traps(zone: Zone) -> list[str]:
    """Owners at or below a customer's `<slug>.sites` name, other than the wildcard itself.

    A record at or below a customer's name makes that name exist, and RFC 4592 then stops `*.sites`
    answering for it, so the customer's site disappears. The zone therefore declares none: `sites`
    and `*.sites` are the only owners allowed under the sites name.
    """
    traps = []
    for name, _rtype in zone.rrsets:
        labels = name.split(".")
        if len(labels) < 2 or labels[-1] != "sites":
            continue
        if labels[-2] == "*":
            continue
        traps.append(name)
    return sorted(set(traps))


def zone_to_json(zone: Zone) -> str:
    rrsets = [
        {"name": name, "type": rtype, "ttl": ttl, "values": sorted(values)}
        for (name, rtype), (ttl, values) in sorted(
            zone.rrsets.items(), key=lambda item: (item[0][0] != "@", item[0])
        )
    ]
    data = dict(zone.extra)
    data.update({"zone": zone.name, "rrsets": rrsets, "probe_names": sorted(set(zone.probe_names))})
    return json.dumps(data, indent=2) + "\n"


# --------------------------------------------------------------------------
# Capture and compare
# --------------------------------------------------------------------------


def capture(
    zone_name: str,
    server: str,
    names: Iterable[str],
    run: Runner = _run_dig,
    dig_time: int = DEFAULT_DIG_TIME,
    dig_tries: int = DEFAULT_DIG_TRIES,
) -> Zone:
    rrsets: dict[tuple[str, str], tuple[int, frozenset[str]]] = {}
    for name in names:
        for rtype in PROBE_TYPES:
            if (name, rtype) in PROVIDER_OWNED:
                continue
            answer = query(server, fqdn(name, zone_name), rtype, run, dig_time, dig_tries)
            if not answer.records:
                continue
            ttls = {ttl for ttl, _ in answer.records}
            if len(ttls) != 1:
                raise ValueError(f"{name} {rtype} is served with mixed TTLs {sorted(ttls)}")
            rrsets[(name, rtype)] = (ttls.pop(), answer.values())
    return Zone(zone_name, rrsets, list(names))


@dataclass(frozen=True)
class Diff:
    server: str
    name: str
    rtype: str
    expected: str
    got: str

    def __str__(self) -> str:
        return f"{self.server}  {self.name} {self.rtype}\n    expected: {self.expected}\n    got:      {self.got}"


def _describe(values: Iterable[str]) -> str:
    values = sorted(values)
    return " | ".join(values) if values else "(none)"


def diff_server(zone: Zone, server: str, answers: dict[tuple[str, str], Answer], check_ttl: bool) -> list[Diff]:
    diffs: list[Diff] = []
    for name in zone.names():
        rcode_answer = answers[(name, PROBE_TYPES[0])]
        expected_rcode = zone.expected_rcode(name)
        if rcode_answer.rcode != expected_rcode:
            diffs.append(Diff(server, name, "rcode", expected_rcode, rcode_answer.rcode))
        for rtype in PROBE_TYPES:
            if (name, rtype) in PROVIDER_OWNED:
                continue
            got = answers[(name, rtype)]
            ttl, expected_values = zone.expected_rrset(name, rtype)
            if got.values() != expected_values:
                diffs.append(Diff(server, name, rtype, _describe(expected_values), _describe(got.values())))
            elif check_ttl and expected_values and {t for t, _ in got.records} != {ttl}:
                got_ttls = sorted({t for t, _ in got.records})
                diffs.append(Diff(server, name, f"{rtype} ttl", str(ttl), ", ".join(map(str, got_ttls))))
    return diffs


def fetch(
    zone: Zone,
    server: str,
    run: Runner,
    dig_time: int = DEFAULT_DIG_TIME,
    dig_tries: int = DEFAULT_DIG_TRIES,
) -> dict[tuple[str, str], Answer]:
    keys = [(name, rtype) for name in zone.names() for rtype in PROBE_TYPES]
    # Serially this is several minutes per server; eight in flight stays well
    # inside what an authoritative server answers without rate limiting.
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = pool.map(
            lambda key: query(server, fqdn(key[0], zone.name), key[1], run, dig_time, dig_tries), keys
        )
        return dict(zip(keys, results))


def altered_copy(zone: Zone) -> tuple[Zone, tuple[str, str]]:
    """The zone with one record's value changed -- the control case."""
    key = sorted(zone.rrsets, key=lambda k: (k[0] != "@", k))[0]
    ttl, values = zone.rrsets[key]
    control = copy.deepcopy(zone)
    control.rrsets[key] = (ttl, frozenset({"control-case-altered-value"}))
    return control, key


@dataclass
class Report:
    diffs: list[Diff]
    control_failures: list[str]


def compare(
    zone: Zone,
    left: list[str],
    right: list[str],
    run: Runner = _run_dig,
    check_ttl: bool = False,
    dig_time: int = DEFAULT_DIG_TIME,
    dig_tries: int = DEFAULT_DIG_TRIES,
) -> Report:
    """Every server on both sides against the zone file, plus both controls.

    Each server is compared with the file, not with the other side, so a record both providers lost cannot agree with itself.
    """
    control_failures: list[str] = []
    apex = fqdn("@", zone.name)
    left_ns = {s: query(s, apex, "NS", run, dig_time, dig_tries).values() for s in left}
    right_ns = {s: query(s, apex, "NS", run, dig_time, dig_tries).values() for s in right}
    for l_server, l_ns in left_ns.items():
        for r_server, r_ns in right_ns.items():
            if l_ns == r_ns:
                control_failures.append(
                    f"{l_server} and {r_server} serve the same apex NS set, so they are not "
                    "two different providers -- a comparison between them proves nothing"
                )

    diffs: list[Diff] = []
    # The left servers are the registrar's: a Hetzner-only rrset must be absent there, which is a diff if it is not.
    registrar = zone.registrar_view()
    for server in [*left, *right]:
        expected = registrar if server in left else zone
        control, control_key = altered_copy(expected)
        answers = fetch(expected, server, run, dig_time, dig_tries)
        diffs.extend(diff_server(expected, server, answers, check_ttl))
        caught = [d for d in diff_server(control, server, answers, check_ttl) if (d.name, d.rtype) == control_key]
        if not caught:
            control_failures.append(
                f"{server}: a deliberately altered {control_key[0]} {control_key[1]} was not "
                "reported, so an empty diff from this server would mean nothing"
            )
    return Report(diffs, control_failures)


# --------------------------------------------------------------------------
# Transcripts: the raw capture, and the check that the zone file equals it
# --------------------------------------------------------------------------

# Queried at the apex only, beyond PROBE_TYPES: recorded so the transcript
# shows the serial and the provider's own records, but never declared.
TRANSCRIPT_APEX_EXTRA = ("SOA",)

_QUERY_HEADER = re.compile(r"^;;; QUERY (\S+) (\S+) @(\S+)$")


class Recorder:
    """Wraps a Runner and keeps every dig answer verbatim, in query order."""

    def __init__(self, run: Runner):
        self.run = run
        self.blocks: list[str] = []

    def __call__(self, argv: list[str]) -> "subprocess.CompletedProcess[str]":
        result = self.run(argv)
        host = argv[argv.index("-p") + 2]
        header = f";;; QUERY {argv[-2]} {argv[-1]} {host}"
        self.blocks.append(f"{header}\n{result.stdout.rstrip()}\n")
        return result

    def text(self) -> str:
        return "\n".join(self.blocks)


def parse_transcript(text: str) -> list[tuple[str, str, str]]:
    """(qname, qtype, raw dig output) for each query block, in file order."""
    blocks: list[tuple[str, str, list[str]]] = []
    for line in text.splitlines():
        header = _QUERY_HEADER.match(line)
        if header:
            blocks.append((header.group(1), header.group(2), []))
        elif blocks:
            blocks[-1][2].append(line)
        elif line.strip():
            raise QueryError("transcript has text before its first query header")
    return [(qname, qtype, "\n".join(lines)) for qname, qtype, lines in blocks]


_TOKEN_TYPE = {token: rtype for rtype, token in _QUERY_TOKEN.items()}


def zone_from_transcript(text: str, zone_name: str) -> tuple[Zone, set[tuple[str, str]], dict[str, str]]:
    """The records a transcript shows, which queries it holds, and each name's rcode."""
    suffix = "." + zone_name.rstrip(".").lower() + "."
    rrsets: dict[tuple[str, str], tuple[int, frozenset[str]]] = {}
    queried: set[tuple[str, str]] = set()
    rcodes: dict[str, str] = {}
    for qname, token, output in parse_transcript(text):
        qtype = _TOKEN_TYPE.get(token, token)
        lowered = qname.lower()
        if lowered == zone_name.rstrip(".").lower() + ".":
            name = "@"
        elif lowered.endswith(suffix):
            name = lowered[: -len(suffix)]
        else:
            raise QueryError(f"{qname} {qtype}: not inside {zone_name}")
        rcode, flags, records = parse_dig(output, qname, qtype)
        if "aa" not in flags:
            raise QueryError(f"{qname} {qtype}: transcript answer is not authoritative")
        queried.add((name, qtype))
        if qtype == PROBE_TYPES[0]:
            rcodes[name] = rcode
        if not records or qtype in TRANSCRIPT_APEX_EXTRA or (name, qtype) in PROVIDER_OWNED:
            continue
        ttls = {ttl for ttl, _ in records}
        if len(ttls) != 1:
            raise QueryError(f"{name} {qtype} is served with mixed TTLs {sorted(ttls)}")
        rrsets[(name, qtype)] = (ttls.pop(), frozenset(rdata for _, rdata in records))
    return Zone(zone_name, rrsets, []), queried, rcodes


def check_capture(transcript: str, declared: Zone) -> list[str]:
    """Differences between the zone file and what the transcript shows, both ways.

    The transcript must also hold every query the probe list implies, or a record dropped from both would still agree.
    """
    captured, queried, rcodes = zone_from_transcript(transcript, declared.name)
    problems: list[str] = []
    for key in sorted(declared.hetzner_only() & set(captured.rrsets)):
        problems.append(
            f"{key[0]} {key[1]}: listed in {HETZNER_ONLY}, but the transcript shows the registrar serving it: "
            f"drop it from {HETZNER_ONLY}"
        )
    declared = declared.registrar_view()
    for key in sorted(set(captured.rrsets) | set(declared.rrsets), key=lambda k: (k[0] != "@", k)):
        got = captured.rrsets.get(key)
        want = declared.rrsets.get(key)
        label = f"{key[0]} {key[1]}"
        if want is None:
            problems.append(f"{label}: in the transcript, not declared in the zone file: {_describe(got[1])} (ttl {got[0]})")
        elif got is None:
            problems.append(f"{label}: declared in the zone file, not in the transcript: {_describe(want[1])} (ttl {want[0]})")
        elif got != want:
            problems.append(
                f"{label}: declared {_describe(want[1])} (ttl {want[0]}), "
                f"transcript shows {_describe(got[1])} (ttl {got[0]})"
            )
    required = {(name, rtype) for name in declared.names() for rtype in PROBE_TYPES}
    required |= {("@", rtype) for rtype in TRANSCRIPT_APEX_EXTRA}
    for name, rtype in sorted(required - queried):
        problems.append(f"{name} {rtype}: probed by the zone file, absent from the transcript")
    for name in declared.names():
        if name in rcodes and rcodes[name] != declared.expected_rcode(name):
            problems.append(f"{name}: rcode {rcodes[name]} in the transcript, {declared.expected_rcode(name)} expected")
    return problems


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def _servers(value: str) -> list[str]:
    servers = [s.strip() for s in value.split(",") if s.strip()]
    if not servers:
        raise argparse.ArgumentTypeError("at least one server")
    return servers


def _add_dig_timings(parser: argparse.ArgumentParser) -> None:
    # Hetzner's servers rate-limit the checker at the defaults, so the cutover runbooks raise these.
    parser.add_argument("--dig-time", type=int, default=DEFAULT_DIG_TIME,
                        help="dig +time, seconds per try (default %(default)s)")
    parser.add_argument("--dig-tries", type=int, default=DEFAULT_DIG_TRIES,
                        help="dig +tries (default %(default)s)")


_MINIMAL_KEEP = re.compile(r"^(;;; QUERY |;; ->>HEADER<<- |;; flags: )")
_RECORD_LINE = re.compile(r"^[^;\s].*\sIN\s")


def strip_transcript(text: str) -> str:
    """The minimal form of a verbose capture transcript: what check-capture reads.

    Keeps each query header, its status and flags lines, and the answer records; drops banners, OPT sections, timings and blanks.
    """
    return "".join(
        line + "\n"
        for line in text.splitlines()
        if _MINIMAL_KEEP.match(line) or _RECORD_LINE.match(line)
    )


def main(argv: list[str] | None = None, run: Runner = _run_dig) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    cap = sub.add_parser("capture", help="read the zone from one authoritative server")
    cap.add_argument("--server", required=True)
    cap.add_argument("--zone-file", type=pathlib.Path, default=DEFAULT_ZONE_FILE,
                     help="its zone name and probe_names are reused; its records are not")
    cap.add_argument("--out", type=pathlib.Path, required=True)
    cap.add_argument("--transcript", type=pathlib.Path,
                     help="also write every dig answer verbatim, apex SOA and NS included")
    _add_dig_timings(cap)

    cmp_ = sub.add_parser("compare", help="diff two sets of authoritative servers against the zone file")
    cmp_.add_argument("--zone-file", type=pathlib.Path, default=DEFAULT_ZONE_FILE)
    cmp_.add_argument("--left", type=_servers, required=True)
    cmp_.add_argument("--right", type=_servers, required=True)
    cmp_.add_argument("--check-ttl", action="store_true",
                      help="also report TTLs that differ from the zone file")
    _add_dig_timings(cmp_)

    chk = sub.add_parser(
        "check-capture",
        help="exit 1 unless the zone file declares exactly what a capture transcript shows (no queries)",
    )
    chk.add_argument("--transcript", type=pathlib.Path, required=True)
    chk.add_argument("--zone-file", type=pathlib.Path, required=True)

    sub.add_parser(
        "strip-transcript",
        help="read a verbose capture transcript on stdin, write its minimal form to stdout (no queries)",
    )

    args = parser.parse_args(argv)
    if args.command == "strip-transcript":
        sys.stdout.write(strip_transcript(sys.stdin.read()))
        return 0
    try:
        existing = load_zone(args.zone_file)
        if args.command in ("check-capture", "compare"):
            traps = sites_name_traps(existing)
            if traps:
                for name in traps:
                    print(
                        f"REFUSED {name}: a record at or below a customer's sites name stops *.sites "
                        f"answering for it (RFC 4592); remove it from {args.zone_file.name}",
                        file=sys.stderr,
                    )
                return 1
        if args.command == "check-capture":
            problems = check_capture(args.transcript.read_text(), existing)
            for problem in problems:
                print(f"DIFF {problem}")
            if problems:
                print(f"{len(problems)} difference(s) between {args.zone_file.name} and {args.transcript.name}")
                return 1
            print(
                f"zone file equals transcript: {len(existing.rrsets)} rrsets, "
                f"{len(existing.names())} names, {len(PROBE_TYPES)} types"
            )
            return 0
        if args.command == "capture":
            recorder = Recorder(run) if args.transcript else None
            runner = recorder or run
            zone = capture(existing.name, args.server, existing.names(), runner, args.dig_time, args.dig_tries)
            if recorder:
                apex = fqdn("@", existing.name)
                for rtype in ("NS", *TRANSCRIPT_APEX_EXTRA):
                    query(args.server, apex, rtype, recorder, args.dig_time, args.dig_tries)
                args.transcript.write_text(recorder.text())
            zone.extra = dict(existing.extra)
            kept = [e for e in zone.extra.get(HETZNER_ONLY, []) if (e["name"], e["type"]) not in zone.rrsets]
            for entry in kept:
                zone.rrsets[(entry["name"], entry["type"])] = existing.rrsets[(entry["name"], entry["type"])]
            if HETZNER_ONLY in zone.extra:
                zone.extra[HETZNER_ONLY] = kept
                if not kept:
                    del zone.extra[HETZNER_ONLY]
            args.out.write_text(zone_to_json(zone))
            print(f"captured {len(zone.rrsets)} rrsets across {len(zone.names())} names from {args.server}")
            return 0
        report = compare(existing, args.left, args.right, run, args.check_ttl, args.dig_time, args.dig_tries)
    except QueryError as error:
        print(f"ERROR {error}", file=sys.stderr)
        return 2

    for failure in report.control_failures:
        print(f"CONTROL FAILED {failure}", file=sys.stderr)
    for diff in report.diffs:
        print(f"DIFF {diff}")
    if report.control_failures:
        return 3
    if report.diffs:
        print(f"{len(report.diffs)} difference(s)")
        return 1
    servers = len(args.left) + len(args.right)
    print(
        f"no differences: {len(existing.rrsets)} rrsets, {len(existing.names())} names, "
        f"{len(PROBE_TYPES)} types, {servers} servers; both controls caught"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
