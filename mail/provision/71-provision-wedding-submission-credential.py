#!/usr/bin/env python3
"""Mint the wedding site's submission credential (send-as info@ on its own domain).

See 71-provision-wedding-submission-credential.comments.md, block 1.
"""

from __future__ import annotations

import os
import runpy
from pathlib import Path

WEDDING_PARAMETERS: dict[str, str] = {
    "MAIL_DOMAIN": "robertandadele2026.co.uk",
    "SEND_AS_LOCAL": "info",
    "CREDENTIAL_LABEL": "wedding-website-smtp",
    "APP_PASSWORD_DESCRIPTION": "wedding-website-transactional-submission",
}


def main() -> None:
    os.environ.update(WEDDING_PARAMETERS)
    provisioner = Path(__file__).resolve().parent / "provision_website_submission_credential.py"
    runpy.run_path(str(provisioner), run_name="__main__")


if __name__ == "__main__":
    main()
