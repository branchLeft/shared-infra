#!/usr/bin/env bash
# See branchleft_host_egress.comments.md, block 1.
set -euo pipefail

# Hetzner's own recursive resolvers -- documented, estate-independent
# addresses, not a value this repo derives. Overridable so the tests can
# point the write at a throwaway path; production always gets the default,
# since nothing sets these in the environment.
NAMESERVER_1="${BRANCHLEFT_EGRESS_NAMESERVER_1:-185.12.64.1}"
NAMESERVER_2="${BRANCHLEFT_EGRESS_NAMESERVER_2:-185.12.64.2}"
RESOLVER_HEAD="${BRANCHLEFT_EGRESS_RESOLVER_HEAD:-/etc/resolvconf/resolv.conf.d/head}"

# The metadata service's own address, which DHCP delivers as a host route
# alongside the subnet route this script wants -- hardcoded because it is
# Hetzner's, not the estate's, the same reasoning `egress.ts` uses for the
# public-interface gateway address it refuses.
METADATA_ADDRESS="169.254.169.254"

is_private_v4() {
    case "$1" in
        10.*|192.168.*|127.*|169.254.*) return 0 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
        *) return 1 ;;
    esac
}

has_public_interface=0
while read -r address; do
    [[ -z "$address" ]] && continue
    if ! is_private_v4 "$address"; then
        has_public_interface=1
    fi
done < <(ip -4 -o addr show scope global | awk '{ split($4, a, "/"); print a[1] }')

if [[ "$has_public_interface" -eq 1 ]]; then
    echo "branchleft-host-egress: this host has a public interface, no-op"
    exit 0
fi

# Checked up front: `resolvconf -u` runs unguarded under set -e inside a systemd unit,
# so a missing binary would otherwise surface as exit 127 with no name in the output.
if ! command -v resolvconf >/dev/null 2>&1; then
    echo "branchleft-host-egress: resolvconf is not installed -- install the resolvconf package on this host and re-run" >&2
    exit 1
fi

# See branchleft_host_egress.comments.md, block 2.
ROUTE_WAIT_SECONDS="${BRANCHLEFT_EGRESS_ROUTE_WAIT_SECONDS:-120}"
ROUTE_POLL_SECONDS="${BRANCHLEFT_EGRESS_ROUTE_POLL_SECONDS:-5}"
if (( ROUTE_POLL_SECONDS < 1 )); then
    ROUTE_POLL_SECONDS=1
fi

find_candidate_routes() {
    ip -4 route show \
        | grep ' via ' \
        | grep -v '^default ' \
        | grep -v "^${METADATA_ADDRESS} " \
        || true
}

candidate_routes="$(find_candidate_routes)"
polls_left=$(( ROUTE_WAIT_SECONDS / ROUTE_POLL_SECONDS ))
if [[ -z "$candidate_routes" && "$polls_left" -gt 0 ]]; then
    echo "branchleft-host-egress: no private subnet route yet, waiting up to ${ROUTE_WAIT_SECONDS}s for it" >&2
fi
while [[ -z "$candidate_routes" && "$polls_left" -gt 0 ]]; do
    sleep "$ROUTE_POLL_SECONDS"
    polls_left=$(( polls_left - 1 ))
    candidate_routes="$(find_candidate_routes)"
done

if [[ -z "$candidate_routes" ]]; then
    echo "branchleft-host-egress: no private subnet route found to derive a gateway from" >&2
    exit 1
fi

if [[ "$(printf '%s\n' "$candidate_routes" | grep -c '^')" -gt 1 ]]; then
    echo "branchleft-host-egress: more than one candidate subnet route, refusing to guess:" >&2
    printf '%s\n' "$candidate_routes" | sed 's/^/  /' >&2
    exit 1
fi

route="$candidate_routes"
gateway="$(awk '{ for (i = 1; i <= NF; i++) if ($i == "via") { print $(i + 1); exit } }' <<< "$route")"
iface="$(awk '{ for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit } }' <<< "$route")"

if [[ -z "$gateway" || -z "$iface" ]]; then
    echo "branchleft-host-egress: subnet route carries no gateway or device: $route" >&2
    exit 1
fi

current_default="$(ip -4 route show default)"
if [[ "$current_default" == "default via $gateway dev $iface"* ]]; then
    echo "branchleft-host-egress: default route already via $gateway dev $iface, no-op"
else
    ip route replace default via "$gateway" dev "$iface"
    echo "branchleft-host-egress: default route set via $gateway dev $iface"
fi

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
printf 'nameserver %s\nnameserver %s\n' "$NAMESERVER_1" "$NAMESERVER_2" > "$TMP"
if [[ -f "$RESOLVER_HEAD" ]] && cmp -s "$TMP" "$RESOLVER_HEAD"; then
    echo "branchleft-host-egress: $RESOLVER_HEAD already up to date, no-op"
else
    install -d -m 0755 "$(dirname "$RESOLVER_HEAD")"
    install -m 0644 "$TMP" "$RESOLVER_HEAD"
    resolvconf -u
    echo "branchleft-host-egress: wrote $RESOLVER_HEAD and refreshed resolv.conf"
fi

echo "branchleft-host-egress: private-only host egress configured"
