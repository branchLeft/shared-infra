#!/usr/bin/python3
"""The provisioning controller's side of the backup enrolment, for the role's container test only.

The real controller is a Node program (branchLeft/ghost-platform, services/provisioning-controller);
it is not in this container. This script does what its backup enrolment does on the files, as the same
account and under the real unit's sandbox (the test runs it through the real provisioning-controller
unit with only the program swapped): it writes a request exactly as FileBackupRequests does, reads a
result as FileBackupRequests does, and probes what the controller must NOT be able to do.

The command is read from /run/scenario/controller-command, one line: `request <slug>`, `result <slug>`
or `probe`. Everything it says goes to stdout, which the unit sends to /run/scenario/controller.out.
"""

import json
import os
import sys
import uuid

BASE = "/var/lib/branchleft/backup-enrol"


def request(slug: str) -> int:
    request_id = uuid.uuid4().hex
    final = f"{BASE}/requests/{slug}.json"
    tmp = f"{BASE}/requests/.{slug}.json.tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write(json.dumps({"id": request_id, "slug": slug}) + "\n")
    os.chmod(tmp, 0o600)
    os.rename(tmp, final)
    print(f"REQUESTED {slug} {request_id}")
    return 0


def result(slug: str) -> int:
    try:
        with open(f"{BASE}/results/{slug}.json", encoding="utf-8") as handle:
            print("RESULT " + handle.read().strip())
        return 0
    except FileNotFoundError:
        print(f"RESULT none {slug}")
        return 0


def attempt(label: str, action: object) -> None:
    try:
        action()  # type: ignore[operator]
        print(f"PROBE {label} allowed")
    except OSError as exc:
        print(f"PROBE {label} denied {type(exc).__name__}")


def probe() -> int:
    def write_into(path: str) -> None:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{}")

    def read(path: str) -> None:
        with open(path, "rb") as handle:
            handle.read(1)

    attempt("write-a-result", lambda: write_into(f"{BASE}/results/probe.json"))
    attempt("write-in-the-base", lambda: write_into(f"{BASE}/probe.json"))
    attempt("replace-the-requests-dir", lambda: os.rename(f"{BASE}/requests", f"{BASE}/requests-moved"))
    attempt("list-the-identities", lambda: os.listdir("/etc/branchleft/restore-drill/identities"))
    attempt("read-the-worker-env", lambda: read("/etc/branchleft/backup-worker.env"))
    attempt("read-the-spare-key", lambda: read("/etc/branchleft/sealed/tenant-backup-spare-secret-access-key"))
    attempt("write-a-request", lambda: write_into(f"{BASE}/requests/.probe.tmp"))
    try:
        os.unlink(f"{BASE}/requests/.probe.tmp")
    except OSError:
        pass
    return 0


def main() -> int:
    with open("/run/scenario/controller-command", encoding="utf-8") as handle:
        words = handle.read().split()
    if words[:1] == ["request"] and len(words) == 2:
        return request(words[1])
    if words[:1] == ["result"] and len(words) == 2:
        return result(words[1])
    if words == ["probe"]:
        return probe()
    print("unknown command")
    return 2


if __name__ == "__main__":
    sys.exit(main())
