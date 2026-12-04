#!/usr/bin/env bash
# See run-all.comments.md, block 1.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

for script in \
    00-harden-ssh.sh \
    05-configure-host-egress.sh \
    10-harden-updates-fail2ban.sh \
    20-install-docker.sh \
    30-install-deploy-tooling.sh
do
    echo "=== running $script ==="
    "$SCRIPT_DIR/$script"
done

echo "=== base provisioning complete ==="
echo "note: this set does not configure the estate's NAT gateway. If this host"
echo "      is the gateway, nat-gateway.sh has to be run as well; on every"
echo "      other host it must not be. RUNBOOK-provision-host.md says which."
