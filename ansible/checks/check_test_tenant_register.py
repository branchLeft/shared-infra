"""Check that the Town 1 test tenant has one id in the repository's three files (#4525, #4527).

The controller's register (provisioning_controller_host), the API's demo register and the API's
seed (control_plane, files/provisioning) name the same synthetic test tenant. An approval the API
records carries the API's tenant id, and the controller refuses it unless its own register holds
that same id, so the three must agree, and must be UUIDs. The demo entry must carry exactly the
API's fields, and the controller entry must keep the app host slot `demo-tenant`.

Exit 0 when they agree, 1 with one line per problem otherwise. Reads only; never prints a value
beyond the ids and names it checks.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CONTROLLER_REGISTER = (
    REPO_ROOT / "ansible" / "roles" / "provisioning_controller_host" / "files" / "register.json"
)
DEMO_REGISTER = REPO_ROOT / "ansible" / "roles" / "control_plane" / "files" / "provisioning" / "demos.json"
SEED = REPO_ROOT / "ansible" / "roles" / "control_plane" / "files" / "provisioning" / "seed.json"

UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
DEMO_FIELDS = {"tenantId", "demoId", "address", "state", "expiresAt"}
DEMO_STATES = {"LIVE", "EXTENDED", "EXPIRING"}
SLOT = "demo-tenant"


def _load(path: Path, problems: list[str]) -> object | None:
    try:
        loaded: object = json.loads(path.read_text(encoding="utf-8"))
        return loaded
    except (OSError, ValueError):
        problems.append(f"{path.name} is absent or not JSON")
        return None


def check(controller: Path, demos: Path, seed: Path) -> list[str]:
    """Return the problems with the three files, empty when they agree."""
    problems: list[str] = []
    ctl = _load(controller, problems)
    dem = _load(demos, problems)
    sed = _load(seed, problems)
    if problems:
        return problems

    ctl_entries = ctl.get("entries") if isinstance(ctl, dict) else None
    if not isinstance(ctl_entries, list) or len(ctl_entries) != 1:
        return ["controller register must hold exactly one entry"]
    entry = ctl_entries[0]
    tenant = entry.get("tenantId") if isinstance(entry, dict) else None
    if not isinstance(tenant, str) or not UUID.match(tenant):
        problems.append("controller register's tenantId is not a UUID")
    if not isinstance(entry, dict) or entry.get("appHostSlot") != SLOT:
        problems.append(f"controller register's entry must keep appHostSlot {SLOT}")

    demo_entries = dem.get("demos") if isinstance(dem, dict) else None
    if not isinstance(demo_entries, list) or len(demo_entries) != 1:
        problems.append("demo register must hold exactly one demo")
    else:
        demo = demo_entries[0]
        if not isinstance(demo, dict) or set(demo) != DEMO_FIELDS:
            problems.append("demo register's entry must have exactly the API's fields")
        else:
            if demo["tenantId"] != tenant:
                problems.append("demo register's tenantId differs from the controller register's")
            if not UUID.match(str(demo["demoId"])):
                problems.append("demo register's demoId is not a UUID")
            if demo["state"] not in DEMO_STATES:
                problems.append("demo register's state is not promotable")

    requests = sed.get("requests") if isinstance(sed, dict) else None
    if not isinstance(requests, list) or len(requests) != 1:
        problems.append("seed must hold exactly one request")
    else:
        request = requests[0]
        if not isinstance(request, dict) or request.get("tenantId") != tenant:
            problems.append("seed's tenantId differs from the controller register's")
        if isinstance(request, dict) and request.get("tier") != "essentials":
            problems.append("seed's tier must be essentials")
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--controller", type=Path, default=CONTROLLER_REGISTER)
    parser.add_argument("--demos", type=Path, default=DEMO_REGISTER)
    parser.add_argument("--seed", type=Path, default=SEED)
    args = parser.parse_args(argv)
    problems = check(args.controller, args.demos, args.seed)
    for problem in problems:
        print(f"check_test_tenant_register: {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
