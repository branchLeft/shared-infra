#!/usr/bin/env bash
# Locks SSH to key-only auth. Idempotent: compares byte-for-byte against a
# temp file and only writes/reloads when the drop-in actually needs to
# change.
set -euo pipefail

DROPIN=/etc/ssh/sshd_config.d/99-branchleft-hardening.conf
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

# Debian's stock sshd_config sets root to key-only, but leaves PasswordAuthentication
# at its compiled-in "yes" (`sshd -T` confirms it). This drop-in closes that gap for all accounts.
cat > "$TMP" <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PubkeyAuthentication yes
EOF

if [[ -f "$DROPIN" ]] && cmp -s "$TMP" "$DROPIN"; then
    echo "00-harden-ssh: $DROPIN already up to date, no-op"
    exit 0
fi

install -m 644 "$TMP" "$DROPIN"
echo "00-harden-ssh: wrote $DROPIN"

# The Include near the top of the stock sshd_config makes the drop-in win (first match wins).
# `sshd -t` validates the config without touching the running daemon.
if ! sshd -t -f /etc/ssh/sshd_config; then
    echo "00-harden-ssh: sshd -t reported a config error, refusing to reload" >&2
    exit 1
fi

systemctl reload ssh
echo "00-harden-ssh: sshd reloaded"
