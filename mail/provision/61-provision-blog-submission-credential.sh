#!/usr/bin/env bash
# Wrapper: blog's send-as-blog@ credential. Logic and idempotency live in
# provision_website_submission_credential.py; see mail/RUNBOOK-mx1-provision.md.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SEND_AS_LOCAL=blog \
CREDENTIAL_LABEL=blog-ghost-smtp \
APP_PASSWORD_DESCRIPTION=blog-ghost-transactional-submission \
    python3 "$SCRIPT_DIR/provision_website_submission_credential.py"
