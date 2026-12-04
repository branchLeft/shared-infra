#!/usr/bin/env bash
# Keeps SSH locked to key-only auth. Cloud-init writes this same drop-in at
# first boot; this script is what makes it stay true, and is safe to re-run.
set -euo pipefail

# `01-` on purpose: OpenSSH takes the first value of a keyword, and the Include glob
# expands in order, so a `99-` drop-in loses to cloud-init's `50-` file (which restores passwords).
#
# The drop-in path is the first argument only, never the environment: a root-writing script must not be redirected.
DROPIN="${1:-/etc/ssh/sshd_config.d/01-branchleft-hardening.conf}"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

# Debian's stock sshd_config leaves PasswordAuthentication at its default of yes;
# this closes that for every account. Root stays key-reachable: it is the provisioning identity.
cat > "$TMP" <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PubkeyAuthentication yes
EOF

if [[ -f "$DROPIN" ]] && cmp -s "$TMP" "$DROPIN"; then
    echo "00-harden-ssh: $DROPIN already up to date"
else
    install -m 644 "$TMP" "$DROPIN"
    echo "00-harden-ssh: wrote $DROPIN"
fi

# `sshd -t` resolves the config exactly as the running daemon would, without
# restarting anything.
if ! sshd -t -f /etc/ssh/sshd_config; then
    echo "00-harden-ssh: sshd -t reported a config error, refusing to reload" >&2
    exit 1
fi

systemctl reload ssh

# Checks the daemon's resolved values (sshd -T), so a sibling drop-in that outranks this one is caught.
#
# permitrootlogin is normalised: sshd -T echoes the deprecated `without-password` spelling.
normalize_permitrootlogin() {
    case "$1" in
        prohibit-password|without-password) printf 'prohibit-password' ;;
        *) printf '%s' "$1" ;;
    esac
}

effective="$(sshd -T)"
failed=0
while read -r keyword expected; do
    [[ -z "$keyword" ]] && continue
    actual="$(printf '%s\n' "$effective" | awk -v k="$keyword" '$1 == k {print $2; exit}')"
    if [[ "$keyword" == "permitrootlogin" ]]; then
        actual_cmp="$(normalize_permitrootlogin "$actual")"
        expected_cmp="$(normalize_permitrootlogin "$expected")"
    else
        actual_cmp="$actual"
        expected_cmp="$expected"
    fi
    if [[ "$actual_cmp" != "$expected_cmp" ]]; then
        echo "00-harden-ssh: effective $keyword is '${actual:-unset}', expected '$expected'" >&2
        failed=1
    fi
done <<'EOF'
passwordauthentication no
kbdinteractiveauthentication no
permitrootlogin prohibit-password
pubkeyauthentication yes
EOF

if [[ "$failed" -ne 0 ]]; then
    echo "00-harden-ssh: another drop-in in /etc/ssh/sshd_config.d/ outranks $DROPIN" >&2
    exit 1
fi

echo "00-harden-ssh: sshd reloaded, effective config verified"
