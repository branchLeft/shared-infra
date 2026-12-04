#!/usr/bin/env bash
# Deploys the mailgun-shim and Caddy stack via shim-compose.yml, a SEPARATE compose project from
# Stalwart's (30-deploy-stalwart.sh). Safe to re-run: compose files are byte-compared, the throttle
# seed is write-once (operator tuning is kept), and `up -d --wait` is a no-op when containers match.
# See mail/RUNBOOK-mx1-provision.md, "Mailgun shim".
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST_DIR=/etc/mailgun-shim
DEST_COMPOSE="$DEST_DIR/shim-compose.yml"
DEST_CADDYFILE="$DEST_DIR/Caddyfile"
DATA_DIR=/var/lib/mailgun-shim
THROTTLE_FILE="$DATA_DIR/throttle.json"

mkdir -p "$DATA_DIR" "$DEST_DIR"

# The shim image runs as the unprivileged `node` user (uid 1000), and the
# sqlite database lives on this bind mount -- without this the container
# crash-loops with SQLITE_CANTOPEN on a fresh host. Files inside stay
# root-owned (throttle.json is operator-edited, shim only reads it).
chown 1000:1000 "$DATA_DIR"

# Seed only if absent -- an operator's own throttle tuning (see the
# RUNBOOK's "Throttle tuning" section) must never be overwritten by a
# re-run of this script.
if [[ -f "$THROTTLE_FILE" ]]; then
    echo "63-deploy-mailgun-shim: $THROTTLE_FILE already exists, leaving operator state untouched"
else
    printf '{}\n' > "$THROTTLE_FILE"
    echo "63-deploy-mailgun-shim: seeded empty $THROTTLE_FILE"
fi

for src_dst in "$SCRIPT_DIR/shim-compose.yml|$DEST_COMPOSE" "$SCRIPT_DIR/Caddyfile|$DEST_CADDYFILE"; do
    src="${src_dst%%|*}"
    dst="${src_dst##*|}"
    if [[ -f "$dst" ]] && cmp -s "$src" "$dst"; then
        echo "63-deploy-mailgun-shim: $dst already up to date"
    else
        cp "$src" "$dst"
        echo "63-deploy-mailgun-shim: updated $dst"
    fi
done

# Refuse an unfilled image digest. Match only `image:` lines: a file-wide grep for PLACEHOLDER
# also matched the header comment and blocked deploys after the digest was filled in.
# This catches the shim image and any placeholder left in the caddy pin.
if grep -qE '^\s*image:.*PLACEHOLDER' "$DEST_COMPOSE"; then
    echo "63-deploy-mailgun-shim: $DEST_COMPOSE has an image line with an unfilled PLACEHOLDER digest -- fill it in before deploying (see mail/RUNBOOK-mx1-provision.md's 'Mailgun shim' section)" >&2
    exit 1
fi

# render_shim_env.py reads the digest from the compose file compose will use ($DEST_COMPOSE)
# and renders its contract from shim-env-contracts.json; it refuses, writing nothing, if unlisted.
SHIM_COMPOSE_PATH="$DEST_COMPOSE" python3 "$SCRIPT_DIR/render_shim_env.py"

docker compose -p mailgun-shim -f "$DEST_COMPOSE" up -d --wait

echo "63-deploy-mailgun-shim: verifying the shim answers on its host-side port"
curl -fsS http://127.0.0.1:8825/healthz
echo
echo "63-deploy-mailgun-shim: shim healthcheck OK"

# GENTLE: one connection per check. Stalwart's scan-ban treats a bare TLS connect as a port scan
# and would block the operator's own retries. Neither check is fatal: ACME can lag a few seconds.
echo "63-deploy-mailgun-shim: one gentle TLS check against Caddy on 8443"
shim_tls_output="$(openssl s_client -connect 127.0.0.1:8443 -servername mx1.branchleft.co.uk </dev/null 2>/dev/null || true)"
if echo "$shim_tls_output" | grep -q 'mx1\.branchleft\.co\.uk' && echo "$shim_tls_output" | grep -q 'Verify return code: 0'; then
    echo "63-deploy-mailgun-shim: 8443 is serving a verified mx1.branchleft.co.uk certificate"
else
    echo "63-deploy-mailgun-shim: WARNING -- could not confirm the mx1.branchleft.co.uk certificate on 8443 (a fresh ACME issuance can take a few seconds after the container reports healthy; re-check by hand before treating this as a real failure)" >&2
fi

echo "63-deploy-mailgun-shim: one gentle check that 443 still serves Stalwart, unaffected by this stack"
stalwart_tls_output="$(openssl s_client -connect 127.0.0.1:443 -servername mx1.branchleft.co.uk </dev/null 2>/dev/null || true)"
if echo "$stalwart_tls_output" | grep -q 'mx1\.branchleft\.co\.uk' && echo "$stalwart_tls_output" | grep -q 'Verify return code: 0'; then
    echo "63-deploy-mailgun-shim: 443 is still serving Stalwart's own verified certificate"
else
    echo "63-deploy-mailgun-shim: WARNING -- could not confirm Stalwart's own certificate on 443 -- investigate before assuming mail delivery is unaffected" >&2
fi

echo "63-deploy-mailgun-shim: done"
