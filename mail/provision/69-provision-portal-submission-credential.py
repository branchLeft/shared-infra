#!/usr/bin/env python3
"""Mint the tenant portal's Professional enquiry submission credential (send-as sales@).

See 69-provision-portal-submission-credential.comments.md, block 1.
"""

from __future__ import annotations

import os
import runpy
from pathlib import Path

PORTAL_PARAMETERS: dict[str, str] = {
    "SEND_AS_LOCAL": "sales",
    "CREDENTIAL_LABEL": "portal-support-smtp",
    "APP_PASSWORD_DESCRIPTION": "portal-support-transactional-submission",
}


def main() -> None:
    os.environ.update(PORTAL_PARAMETERS)
    provisioner = Path(__file__).resolve().parent / "provision_website_submission_credential.py"
    runpy.run_path(str(provisioner), run_name="__main__")


if __name__ == "__main__":
    main()
