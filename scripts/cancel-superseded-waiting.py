#!/usr/bin/env python3
"""Decide whether an older waiting run of ci.yml is superseded by this push.

Reads the run's jobs listing on stdin; prints `cancel: <reason>` or `keep: <reason>`.
"""

import argparse
import json
import sys

APPLY_PREFIX = "Apply ("

# Apply job name prefix -> the changes job output that says this push planned
# that stack. Each name is the job's `name:` in ci.yml.
STACK_OF_APPLY = (
    ("Apply (mail,", "mail"),
    ("Apply (hetzner network,", "hetzner_network"),
    ("Apply (hetzner estate,", "hetzner_estate"),
    ("Apply (hetzner dns,", "hetzner_dns"),
    ("Apply (hetzner tenants,", "hetzner_tenants"),
    ("Apply (hetzner release-records,", "hetzner_release_records"),
    ("Apply (hetzner media,", "hetzner_media"),
    ("Apply (hetzner promotion-ledger,", "hetzner_promotion_ledger"),
)


def stack_of(job_name):
    for prefix, stack in STACK_OF_APPLY:
        if job_name.startswith(prefix):
            return stack
    return None


def decide(jobs, planned):
    """Return (verdict, reason) for one older run's jobs.

    Keeps the run unless one apply is waiting on a stack this push planned.
    """
    applies = [j for j in jobs if j.get("name", "").startswith(APPLY_PREFIX)]
    if not applies:
        return "keep", "the run has no apply job"
    running = [j.get("name", "") for j in jobs if j.get("status") == "in_progress"]
    if running:
        return "keep", "job %r is in progress" % running[0]
    unplanned = [
        j.get("name", "")
        for j in applies
        if j.get("status") != "completed"
        and not planned.get(stack_of(j.get("name", "")), False)
    ]
    if unplanned:
        return "keep", (
            "apply %r is not complete and this push did not plan its stack"
            % unplanned[0]
        )
    waiting = [j.get("name", "") for j in applies if j.get("status") == "waiting"]
    if not waiting:
        return "keep", "no apply is waiting for approval"
    return "cancel", (
        "apply %r is waiting for approval on a stack this push planned"
        % waiting[0]
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--mail", required=True, choices=("true", "false"))
    parser.add_argument("--network", required=True, choices=("true", "false"))
    parser.add_argument("--estate", required=True, choices=("true", "false"))
    parser.add_argument("--dns", required=True, choices=("true", "false"))
    parser.add_argument("--tenants", required=True, choices=("true", "false"))
    parser.add_argument("--release-records", required=True, choices=("true", "false"))
    parser.add_argument("--media", required=True, choices=("true", "false"))
    parser.add_argument("--promotion-ledger", required=True, choices=("true", "false"))
    args = parser.parse_args(argv)
    try:
        jobs = json.load(sys.stdin)["jobs"]
        if not isinstance(jobs, list):
            raise TypeError("jobs is not a list")
    except (ValueError, KeyError, TypeError):
        return 1
    planned = {
        "mail": args.mail == "true",
        "hetzner_network": args.network == "true",
        "hetzner_estate": args.estate == "true",
        "hetzner_dns": args.dns == "true",
        "hetzner_tenants": args.tenants == "true",
        "hetzner_release_records": args.release_records == "true",
        "hetzner_media": args.media == "true",
        "hetzner_promotion_ledger": args.promotion_ledger == "true",
    }
    verdict, reason = decide(jobs, planned)
    print("%s: %s" % (verdict, reason))
    return 0


if __name__ == "__main__":
    sys.exit(main())
