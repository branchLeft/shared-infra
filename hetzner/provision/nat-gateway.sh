#!/usr/bin/env bash
# See nat-gateway.comments.md, block 1.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

RECONCILER=/usr/local/sbin/branchleft-nat
UNIT=/etc/systemd/system/branchleft-nat.service

# Mode 0755 with root ownership is load-bearing rather than conventional:
# systemd runs this file as root at every boot, so a group- or world-writable
# copy is a root shell for whoever can write it.
if [[ -f "$RECONCILER" ]] && cmp -s "$SCRIPT_DIR/branchleft_nat.sh" "$RECONCILER"; then
    echo "nat-gateway: $RECONCILER already up to date, no-op"
else
    install -m 0755 -o root -g root "$SCRIPT_DIR/branchleft_nat.sh" "$RECONCILER"
    echo "nat-gateway: wrote $RECONCILER"
fi

if [[ -f "$UNIT" ]] && cmp -s "$SCRIPT_DIR/branchleft-nat.service" "$UNIT"; then
    echo "nat-gateway: $UNIT already up to date, no-op"
else
    install -m 0644 -o root -g root "$SCRIPT_DIR/branchleft-nat.service" "$UNIT"
    systemctl daemon-reload
    echo "nat-gateway: wrote $UNIT and reloaded systemd"
fi

systemctl enable branchleft-nat.service >/dev/null

# `restart`, not `start`. The unit is a RemainAfterExit oneshot, so once it has
# succeeded systemd considers it active and `start` is a no-op -- which would
# leave a freshly installed reconciler unrun until the next reboot.
systemctl restart branchleft-nat.service
systemctl --no-pager --lines=0 status branchleft-nat.service >/dev/null

echo "nat-gateway: done"
