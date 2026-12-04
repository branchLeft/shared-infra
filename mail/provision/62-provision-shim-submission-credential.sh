#!/usr/bin/env bash
# Wrapper: mailgun-shim bulk-submission credential on blog@. A separate app
# password from 61, so either path can be revoked without touching the other.
# Logic lives in provision_website_submission_credential.py.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SEND_AS_LOCAL=blog \
CREDENTIAL_LABEL=blog-shim-bulk-submission \
APP_PASSWORD_DESCRIPTION=mailgun-shim-bulk-submission \
    python3 "$SCRIPT_DIR/provision_website_submission_credential.py"
