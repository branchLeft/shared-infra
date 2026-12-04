#!/usr/bin/env bash
# Wrapper: Nextcloud's send-as-noreply@ credential; logic in
# provision_website_submission_credential.py (see mail/RUNBOOK-mx1-provision.md).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SEND_AS_LOCAL=noreply \
CREDENTIAL_LABEL=nextcloud-smtp \
APP_PASSWORD_DESCRIPTION=nextcloud-transactional-submission \
    python3 "$SCRIPT_DIR/provision_website_submission_credential.py"
