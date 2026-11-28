#!/usr/bin/env bash
# Wrapper: Alertmanager's send-as-alerts@ credential; logic in
# provision_website_submission_credential.py. Listed in run-all.sh so a rebuilt
# host can send alerts: a host with the mailbox but no credential looks
# provisioned and sends none.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SEND_AS_LOCAL=alerts \
CREDENTIAL_LABEL=alerting-submission \
APP_PASSWORD_DESCRIPTION=monitoring-alert-relay \
    python3 "$SCRIPT_DIR/provision_website_submission_credential.py"
