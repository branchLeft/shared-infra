#!/usr/bin/env bash
# Installs an hourly cron.d entry for check_dnsbl_blocklist.py. A listed sending
# address silently kills deliverability, so a check must find it, not a complaint.
# Idempotent: writes only on change; Debian's cron picks up /etc/cron.d itself.
# Output: mail/RUNBOOK-mx1-provision.md, "DNSBL blocklist monitoring".
set -euo pipefail

DROPIN=/etc/cron.d/dnsbl-check
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

cat > "$TMP" <<EOF
# Managed by shared-infra/mail/provision/70-schedule-dnsbl-check.sh --
# re-running that script overwrites hand edits here.
SHELL=/bin/bash
5 * * * * root python3 $SCRIPT_DIR/check_dnsbl_blocklist.py >> /var/log/dnsbl-check.cron.log 2>&1
EOF

if [[ -f "$DROPIN" ]] && cmp -s "$TMP" "$DROPIN"; then
    echo "70-schedule-dnsbl-check: $DROPIN already up to date, no-op"
    exit 0
fi

install -m 644 "$TMP" "$DROPIN"
echo "70-schedule-dnsbl-check: wrote $DROPIN"
