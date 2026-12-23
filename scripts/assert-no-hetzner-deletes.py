#!/usr/bin/env python3
"""Fail if a `pulumi preview --json` plan would destroy a Hetzner resource.

See assert-no-hetzner-deletes.comments.md, block 1.
"""

import contextlib
import io
import json
import pathlib
import re
import sys

# Every instance of these types is protected, in every Hetzner stack. The
# comment on each is what deleting one costs.
PROTECTED_TYPES = {
    # mx1's sending reputation rebuilds in months, not hours; edge1 is the
    # only host terminating public traffic.
    "hcloud:index/server:Server",
    # Replacing the network detaches every attached server in one operation,
    # and a network cannot be moved or resized in place.
    "hcloud:index/network:Network",
    # The subnet type exposes no `deleteProtection` input, so Pulumi's
    # `protect: true` and this gate are the only things standing in the way.
    "hcloud:index/networkSubnet:NetworkSubnet",
    # Deleting a firewall leaves its host open to the internet with nothing
    # else noticing.
    "hcloud:index/firewall:Firewall",
    # A released primary IP is a DNS change at the registrar. Neither program
    # declares one today (Hetzner allocates them at server creation), but an
    # import or refactor can surface them as resources at any time.
    "hcloud:index/primaryIp:PrimaryIp",
    # Deleting or replacing a DNS zone takes the website, the edge and mail
    # down together. Its records (`hcloud:index/zoneRrset:ZoneRrset`) are
    # deliberately NOT protected: removing a record must stay an ordinary
    # apply, the same reasoning as the egress route below.
    "hcloud:index/zone:Zone",
    # See assert-no-hetzner-deletes.comments.md, block 2.
    "aws:s3/bucket:Bucket",
    "aws:s3/bucketVersioning:BucketVersioning",
}

# Constructors --verify-coverage expects in each program directory, keyed by
# basename. Not derived from PROTECTED_TYPES: a protected type can be unused
# here (PrimaryIp), and the estate's server arrives via `Host`, not a bare constructor.
COVERAGE_BY_DIR = {
    # mail/server.ts and mail/firewall.ts
    "mail": {"hcloud.Server", "hcloud.Firewall"},
    # hetzner/network.ts (network and subnet), estate.ts (edge1 via Host) and
    # dns.ts (zones); each project's `main` points at the file one level up.
    # releaseRecordsBucketResources.ts (the release-records bucket and its versioning).
    "hetzner": {
        "hcloud.Network",
        "hcloud.NetworkSubnet",
        "Host",
        "hcloud.Zone",
        "aws.s3.Bucket",
        "aws.s3.BucketVersioning",
    },
}

# Step kinds that leave the resource in place. Every other kind on a protected
# type is reported, including kinds this list has never heard of: the gate
# denies by default, so a new Pulumi op name cannot pass unseen.
HARMLESS_OPS = frozenset({"same", "create", "update", "read", "refresh", "import"})


def _split_urn(urn: str) -> tuple[str, str]:
    """Return (type token, logical name) from a Pulumi URN.

    Split from the right so a parent chain (`<parent>$<type>`) yields the leaf type.
    """
    parts = urn.rsplit("::", 2)
    if len(parts) != 3:
        raise ValueError(f"not a resource URN: {urn!r}")
    return parts[1].rsplit("$", 1)[-1], parts[2]


def destructive_steps(plan: dict) -> list[tuple[str, str]]:
    """Return (name, op) for every protected resource this plan would destroy.

    Raises:
        ValueError: if `plan` is not a preview plan, never an empty list.
    """
    steps = plan.get("steps")
    if not isinstance(steps, list):
        raise ValueError("no 'steps' array in the preview JSON")

    found: list[tuple[str, str]] = []
    for step in steps:
        if not isinstance(step, dict):
            raise ValueError(f"malformed step entry: {step!r}")
        op = step.get("op")
        urn = step.get("urn")
        if not isinstance(op, str) or not isinstance(urn, str):
            raise ValueError(f"step missing op/urn: {step!r}")
        if op in HARMLESS_OPS:
            continue
        type_token, name = _split_urn(urn)
        if type_token in PROTECTED_TYPES:
            found.append((name, op))
    return sorted(found)


def _declaration_pattern(constructor: str) -> re.Pattern[str]:
    """Match a resource *declaration*, not a mention of the same text.

    A substring search gives a false pass when a constructor survives as a comment.
    """
    return re.compile(rf"\bnew\s+{re.escape(constructor)}\s*\(")


def verify_coverage(program_dir: str) -> int:
    """Fail if a directory's expected constructors are no longer declared.

    A migrated resource must move the coverage map in the same change.
    """
    directory = pathlib.Path(program_dir)
    if not directory.is_dir():
        print(f"::error::not a directory: {program_dir}")
        return 1

    expected = COVERAGE_BY_DIR.get(directory.resolve().name)
    if expected is None:
        print(
            f"::error::no coverage expectations recorded for {program_dir!r} "
            f"(known: {', '.join(sorted(COVERAGE_BY_DIR))}). A program dir this "
            "guard has never heard of must be added to COVERAGE_BY_DIR, not "
            "waved through."
        )
        return 1

    sources = sorted(directory.glob("*.ts"))
    if not sources:
        print(f"::error::no .ts files found in {program_dir}; nothing was checked")
        return 1

    blob = "\n".join(path.read_text(encoding="utf-8") for path in sources)

    missing = [
        ctor for ctor in sorted(expected) if not _declaration_pattern(ctor).search(blob)
    ]
    if missing:
        print(
            f"::error::these constructors are expected in {program_dir}/*.ts but "
            f"no longer appear: {', '.join(missing)}. Either the resource moved "
            "and COVERAGE_BY_DIR was not updated -- in which case the guard's "
            "coverage map is stale -- or it was removed on purpose and belongs "
            "out of the map in the same change. A mention in a comment or an "
            "import does not count."
        )
        return 1

    print(
        f"OK: all {len(expected)} expected constructors still declared across "
        f"{len(sources)} program files in {program_dir}."
    )
    return 0


_STACK = "urn:pulumi:production::branchleft-mail::"
_URN_MX1 = f"{_STACK}hcloud:index/server:Server::mx1"
_URN_FIREWALL = f"{_STACK}hcloud:index/firewall:Firewall::mail-firewall"
_NET_STACK = "urn:pulumi:production::branchleft-hetzner-network::"
_URN_NETWORK = f"{_NET_STACK}hcloud:index/network:Network::platform"
_URN_SUBNET = f"{_NET_STACK}hcloud:index/networkSubnet:NetworkSubnet::platform-eu-central"
_URN_ROUTE = f"{_NET_STACK}hcloud:index/networkRoute:NetworkRoute::platform-internet-egress"
_ESTATE_STACK = "urn:pulumi:production::branchleft-hetzner-estate::"
# The estate's server is a child of the Host component, so its type segment
# carries the parent chain the URN splitter has to see through.
_URN_EDGE1 = (
    f"{_ESTATE_STACK}branchleft:hetznerHost:Host$hcloud:index/server:Server::edge1-server"
)
_RR_STACK = "urn:pulumi:production::branchleft-hetzner-release-records::"
_URN_RR_BUCKET = f"{_RR_STACK}aws:s3/bucket:Bucket::branchleft-release-records"
_URN_RR_VERSIONING = (
    f"{_RR_STACK}aws:s3/bucketVersioning:BucketVersioning::branchleft-release-records-versioning"
)
_URN_RR_POLICY = f"{_RR_STACK}aws:s3/bucketPolicy:BucketPolicy::branchleft-release-records-policy"
_MEDIA_STACK = "urn:pulumi:production::branchleft-hetzner-media::"
_URN_MEDIA_BUCKET = f"{_MEDIA_STACK}aws:s3/bucket:Bucket::branchleft-shared-media-1"
_PL_STACK = "urn:pulumi:production::branchleft-hetzner-promotion-ledger::"
_URN_PL_BUCKET = f"{_PL_STACK}aws:s3/bucket:Bucket::branchleft-promotion-ledger"
_URN_PL_VERSIONING = (
    f"{_PL_STACK}aws:s3/bucketVersioning:BucketVersioning::branchleft-promotion-ledger-versioning"
)
_DNS_STACK = "urn:pulumi:production::branchleft-hetzner-dns::"
_URN_ZONE = f"{_DNS_STACK}hcloud:index/zone:Zone::branchleft-co-uk"
_URN_RRSET = f"{_DNS_STACK}hcloud:index/zoneRrset:ZoneRrset::branchleft-co-uk-www-a"


def _plan(*steps: tuple[str, str]) -> dict:
    return {"steps": [{"op": op, "urn": urn} for op, urn in steps]}


def _quarantine(fn, *args):
    """Run fn with stdout captured, returning its result and what it printed.

    Failure fixtures emit `::error::` lines by design, so they are captured here.
    """
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        result = fn(*args)
    return result, buffer.getvalue()


def _print_quarantined(output: str, ok: bool) -> None:
    label = (
        "fixture output, expected -- not a gate failure"
        if ok
        else "fixture output -- this case FAILED, inspect"
    )
    lines = output.rstrip("\n").splitlines()
    if not lines:
        if not ok:
            print(f"    ({label}, but nothing was captured -- inspect verify_coverage)")
        return
    for line in lines:
        print(f"    {label}: {line}")


_MAIL_SOURCE = (
    "export const mx1 = new hcloud.Server('mx1', {});\n"
    "export const fw = new hcloud.Firewall('mail-firewall', {});\n"
)
_HETZNER_SOURCE = (
    "export const network = new hcloud.Network('platform', {});\n"
    "export const subnet = new hcloud.NetworkSubnet('platform-eu-central', {});\n"
    "export const edge1 = new Host({ name: 'edge1' });\n"
    "export const zone = new hcloud.Zone('branchleft-co-uk', {});\n"
    "export const bucket = new aws.s3.Bucket('branchleft-release-records', {});\n"
    "export const versioning = new aws.s3.BucketVersioning('branchleft-release-records-versioning', {});\n"
)


def _coverage_self_test() -> int:
    """Prove `--verify-coverage` still tells a declaration from a mention."""
    import tempfile

    refactored = _MAIL_SOURCE.replace("new hcloud.Server(", "new somethingElse(", 1) + (
        # The old constructor survives as a comment and an import -- the exact
        # shape that made a substring check report a clean pass.
        "\n// was new hcloud.Server before the refactor\n"
        "import * as hcloud from '@pulumi/hcloud';\n"
    )

    cases = [
        ("mail", "mail, everything declared", _MAIL_SOURCE, 0),
        ("hetzner", "hetzner, everything declared", _HETZNER_SOURCE, 0),
        ("mail", "mail, server refactored away but still mentioned", refactored, 1),
        ("hetzner", "hetzner, Host no longer constructed", _HETZNER_SOURCE.replace("new Host(", "new Ghost(", 1), 1),
        (
            "hetzner",
            "hetzner, release-records bucket no longer constructed",
            _HETZNER_SOURCE.replace("new aws.s3.Bucket(", "new somethingElse(", 1),
            1,
        ),
        (
            "hetzner",
            "hetzner, release-records versioning no longer constructed",
            _HETZNER_SOURCE.replace("new aws.s3.BucketVersioning(", "new somethingElse(", 1),
            1,
        ),
        (
            "hetzner",
            "hetzner, Zone no longer constructed",
            _HETZNER_SOURCE.replace("new hcloud.Zone(", "new somethingElse(", 1),
            1,
        ),
    ]

    failed = False
    with tempfile.TemporaryDirectory() as root:
        for dirname, name, source, expected in cases:
            directory = pathlib.Path(root) / name.replace(" ", "_").replace(",", "") / dirname
            directory.mkdir(parents=True)
            (directory / "program.ts").write_text(source, encoding="utf-8")
            actual, output = _quarantine(verify_coverage, str(directory))
            ok = actual == expected
            failed |= not ok
            print(f"{'PASS' if ok else 'FAIL'}: coverage, {name} -> exit {actual} (expected {expected})")
            _print_quarantined(output, ok)

        unknown = pathlib.Path(root) / "some-new-project"
        unknown.mkdir()
        (unknown / "program.ts").write_text(_MAIL_SOURCE, encoding="utf-8")
        actual, output = _quarantine(verify_coverage, str(unknown))
        ok = actual == 1
        failed |= not ok
        print(f"{'PASS' if ok else 'FAIL'}: coverage, unknown program dir -> exit {actual} (expected 1)")
        _print_quarantined(output, ok)

        empty = pathlib.Path(root) / "mail"
        empty.mkdir()
        actual, output = _quarantine(verify_coverage, str(empty))
        ok = actual == 1
        failed |= not ok
        print(f"{'PASS' if ok else 'FAIL'}: coverage, no .ts files -> exit {actual} (expected 1)")
        _print_quarantined(output, ok)

    return 1 if failed else 0


def self_test() -> int:
    cases: list[tuple[str, dict, list[tuple[str, str]]]] = [
        ("clean create-only plan", _plan(("create", _URN_MX1)), []),
        ("no-op plan", _plan(("same", _URN_MX1), ("same", _URN_FIREWALL)), []),
        ("updating the firewall's rules is not a destroy", _plan(("update", _URN_FIREWALL)), []),
        ("outright delete", _plan(("delete", _URN_MX1)), [("mx1", "delete")]),
        (
            "a step kind this gate has never seen, on a protected type",
            _plan(("zz-unknown-kind", _URN_MX1)),
            [("mx1", "zz-unknown-kind")],
        ),
        (
            "dropping a protected resource from state, which names neither 'delete' nor 'replace'",
            _plan(("discard", _URN_MX1)),
            [("mx1", "discard")],
        ),
        (
            "a step kind this gate has never seen, on an unprotected type, is an ordinary apply",
            _plan(("zz-unknown-kind", _URN_ROUTE)),
            [],
        ),
        (
            "replacement, which a regex gate keyed on '(delete)' would miss",
            _plan(("replace", _URN_NETWORK)),
            [("platform", "replace")],
        ),
        (
            "the create half of a replacement still counts",
            _plan(("create-replacement", _URN_SUBNET)),
            [("platform-eu-central", "create-replacement")],
        ),
        (
            "a component's child server is caught through the parent chain",
            _plan(("delete", _URN_EDGE1)),
            [("edge1-server", "delete")],
        ),
        (
            "the egress route is deliberately deletable",
            _plan(("delete", _URN_ROUTE)),
            [],
        ),
        (
            "one protected delete hidden among permitted churn",
            _plan(
                ("create", _URN_ROUTE),
                ("delete", _URN_ROUTE),
                ("update", _URN_MX1),
                ("delete", _URN_FIREWALL),
            ),
            [("mail-firewall", "delete")],
        ),
        ("outright delete of the DNS zone", _plan(("delete", _URN_ZONE)), [("branchleft-co-uk", "delete")]),
        (
            "replacement of the DNS zone",
            _plan(("replace", _URN_ZONE)),
            [("branchleft-co-uk", "replace")],
        ),
        (
            "a record delete is deliberately an ordinary apply",
            _plan(("delete", _URN_RRSET), ("update", _URN_RRSET)),
            [],
        ),
        (
            "outright delete of the release-records bucket",
            _plan(("delete", _URN_RR_BUCKET)),
            [("branchleft-release-records", "delete")],
        ),
        (
            "replacement of the release-records bucket",
            _plan(("replace", _URN_RR_BUCKET)),
            [("branchleft-release-records", "replace")],
        ),
        (
            "outright delete of a shared media bucket (the media stack)",
            _plan(("delete", _URN_MEDIA_BUCKET)),
            [("branchleft-shared-media-1", "delete")],
        ),
        (
            "replacement of a shared media bucket (the media stack)",
            _plan(("replace", _URN_MEDIA_BUCKET)),
            [("branchleft-shared-media-1", "replace")],
        ),
        (
            "destroying the bucket's versioning would suspend it",
            _plan(("delete", _URN_RR_VERSIONING)),
            [("branchleft-release-records-versioning", "delete")],
        ),
        (
            "a policy update is an ordinary apply, read by the owner in the plan",
            _plan(("update", _URN_RR_POLICY), ("create", _URN_RR_BUCKET)),
            [],
        ),
        (
            "outright delete of the promotion-ledger bucket",
            _plan(("delete", _URN_PL_BUCKET)),
            [("branchleft-promotion-ledger", "delete")],
        ),
        (
            "replacement of the promotion-ledger bucket",
            _plan(("replace", _URN_PL_BUCKET)),
            [("branchleft-promotion-ledger", "replace")],
        ),
        (
            "destroying the promotion-ledger bucket's versioning would suspend it",
            _plan(("delete", _URN_PL_VERSIONING)),
            [("branchleft-promotion-ledger-versioning", "delete")],
        ),
        ("empty plan", _plan(), []),
    ]

    failed = False
    for name, plan, expected in cases:
        actual = destructive_steps(plan)
        ok = actual == expected
        failed |= not ok
        print(f"{'PASS' if ok else 'FAIL'}: {name} -> {actual!r} (expected {expected!r})")

    for name, bad in [
        ("plan with no steps key", {}),
        ("steps is not a list", {"steps": "nope"}),
        ("step missing urn", {"steps": [{"op": "delete"}]}),
        ("urn is not a resource urn", {"steps": [{"op": "delete", "urn": "urn:pulumi:x"}]}),
    ]:
        try:
            destructive_steps(bad)
        except ValueError:
            print(f"PASS: {name} raises rather than reporting clean")
        else:
            failed = True
            print(f"FAIL: {name} returned clean instead of raising")

    failed |= _coverage_self_test() != 0

    if failed:
        print("\nThis gate no longer behaves as written. It would report success")
        print("against a plan that destroys a Hetzner production resource.")
    return 1 if failed else 0


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "--self-test":
        return self_test()
    if len(argv) == 3 and argv[1] == "--verify-coverage":
        return verify_coverage(argv[2])
    if len(argv) != 2:
        print(__doc__)
        return 2

    try:
        with open(argv[1], encoding="utf-8") as handle:
            plan = json.load(handle)
    except (OSError, json.JSONDecodeError) as error:
        # Must fail. Treating an unreadable plan as an empty one would report
        # "nothing will be destroyed" without having looked at anything.
        print(f"::error::cannot read preview JSON: {error}")
        return 1

    try:
        found = destructive_steps(plan)
    except ValueError as error:
        print(f"::error::preview JSON is not a plan this gate understands: {error}")
        return 1

    if found:
        detail = ", ".join(f"{name} ({op})" for name, op in found)
        print(
            f"::error::this apply would DESTROY Hetzner production infrastructure: {detail}. "
            "Nothing has been applied. If the destruction is genuinely intended it "
            "is a gated migration run by the platform owner, not a merge."
        )
        return 1

    steps = plan.get("steps", [])
    summary = plan.get("changeSummary", {})
    print(
        "OK: no protected Hetzner resource is destroyed by this plan "
        f"({len(steps)} steps checked, changeSummary={summary})."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
