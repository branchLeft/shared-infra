#!/usr/bin/env bash
# App-host DOCKER-USER isolation: container forwarded reach is confined to db1:3306, and the
# mail spool's drain bridge may open nothing. On ops1 non-gateway sources are refused on the control-plane ports.
# Run at boot with no arguments. Refuses to run on edge1. Idempotent. Procedures live in the private operator runbooks.
set -euo pipefail

# Overridable for tests; production uses the defaults. db1's and the gateway's addresses
# mirror hetzner-host/addressPlan.ts HOST_IPS, restated because this script has no Pulumi context.
SUBNET="${BRANCHLEFT_DOCKER_USER_POLICY_SUBNET:-10.20.1.0/24}"
DB_PORT="${BRANCHLEFT_DOCKER_USER_POLICY_DB_PORT:-3306}"
GATEWAY_PRIVATE_IP="${BRANCHLEFT_DOCKER_USER_POLICY_GATEWAY_IP:-10.20.1.10}"

# Space-separated: a second non-tenant app host is one value away. ops1 is the only one today.
# A host here skips the db1 exception, decided by recognising its own address.
NO_DB_EXCEPTION_ADDRESSES="${BRANCHLEFT_DOCKER_USER_POLICY_NO_DB_EXCEPTION_ADDRESSES:-10.20.1.50}"

# ops1's control-plane ports are reachable from the gateway alone. A host holding PROTECTED_ADDRESS
# gets one drop per port for other sources. The address, ports, compose.yml and sites.ts move together.
PROTECTED_ADDRESS="${BRANCHLEFT_DOCKER_USER_POLICY_PROTECTED_ADDRESS:-10.20.1.50}"
PROTECTED_PORTS="${BRANCHLEFT_DOCKER_USER_POLICY_PROTECTED_PORTS:-8300 8301 8302}"

# The spool's one non-internal network, a bridge with this fixed name so a
# host rule can match it (render-core's MAIL_SPOOL_DRAIN_BRIDGE). Docker needs
# it only to publish the spool's drain port on host loopback; the spool opens
# no connection of its own, so everything it opens off this bridge is refused.
MAIL_SPOOL_BRIDGE="${BRANCHLEFT_DOCKER_USER_POLICY_MAIL_SPOOL_BRIDGE:-br-mailspool}"

# The metadata service's own address, hardcoded because it is Hetzner's, not
# the estate's -- the same reasoning branchleft_host_egress.sh uses for it.
METADATA_ADDRESS="169.254.169.254"

# Debian ships no iptables in the cloud image; it arrives as a dependency of
# docker-ce. Named explicitly because the alternative is exit 127 from inside
# a systemd oneshot, which reads as a broken unit rather than a missing step.
if ! command -v iptables >/dev/null 2>&1; then
    echo "branchleft-docker-user-policy: iptables is not installed -- run 20-install-docker.sh first" >&2
    exit 1
fi

# The role guard. "Holds a public address" is not the test: app1 has one too,
# for CI SSH deploys. What identifies edge1 is its address, 10.20.1.10
# (hetzner-host/addressPlan.ts HOST_IPS.edge1), which no app host holds.
holds_gateway_address=0
holds_no_db_exception_address=0
holds_protected_address=0
while read -r address; do
    [[ "$address" == "$GATEWAY_PRIVATE_IP" ]] && holds_gateway_address=1
    [[ "$address" == "$PROTECTED_ADDRESS" ]] && holds_protected_address=1
    for candidate in $NO_DB_EXCEPTION_ADDRESSES; do
        [[ "$address" == "$candidate" ]] && holds_no_db_exception_address=1
    done
done < <(ip -4 -o addr show scope global | awk '{ split($4, a, "/"); print a[1] }')

if [[ "$holds_gateway_address" -eq 1 ]]; then
    echo "branchleft-docker-user-policy: this host holds the estate's gateway address ($GATEWAY_PRIVATE_IP) -- it is edge1, not an app host, and this policy is scoped to app hosts only" >&2
    exit 1
fi

# `${VAR+x}`, not `-v`: bash 3.2 (the tests run under macOS) has no `-v`. It
# separates "set, even to empty" from "unset". An explicit caller override,
# empty included, wins over self-identification, which only supplies the
# default for a host that was never told anything (every real boot).
if [[ -n "${BRANCHLEFT_DOCKER_USER_POLICY_DB_HOST+x}" ]]; then
    DB_HOST="$BRANCHLEFT_DOCKER_USER_POLICY_DB_HOST"
elif [[ "$holds_no_db_exception_address" -eq 1 ]]; then
    DB_HOST=""
else
    DB_HOST="10.20.1.20"
fi

# DOCKER-USER exists only under dockerd's iptables backend (nftables is the future default).
# No substitute chain: FORWARD would filter traffic that is not any container's.
if ! iptables -t filter -S DOCKER-USER >/dev/null 2>&1; then
    echo "branchleft-docker-user-policy: no DOCKER-USER chain in iptables -- either Docker is not installed yet (run 20-install-docker.sh first) or its nftables firewall backend is active instead of iptables, and there is no safe substitute chain for this policy" >&2
    exit 1
fi

ensure_rule_at() {
    local tool="$1" pos="$2" table="$3" chain="$4"
    shift 4
    if "$tool" -t "$table" -C "$chain" "$@" 2>/dev/null; then
        echo "branchleft-docker-user-policy: $tool $table/$chain already carries: $*"
    else
        "$tool" -t "$table" -I "$chain" "$pos" "$@"
        echo "branchleft-docker-user-policy: $tool inserted into $table/$chain at $pos: $*"
    fi
}

ensure_rule() {
    local table="$1" chain="$2"
    shift 2
    ensure_rule_at iptables 1 "$table" "$chain" "$@"
}

# Written in reverse evaluation order: each insert lands at position 1, so the call that runs last is matched first.
# The decided order is (1) established traffic, (2) db1, (3) drop the rest.

# Drops name the subnet and metadata address: a blanket deny would break updates, ACME and registry pulls.
ensure_rule filter DOCKER-USER -d "$METADATA_ADDRESS" -j DROP
ensure_rule filter DOCKER-USER -d "$SUBNET" -j DROP

# The one destination a tenant legitimately opens: TCP to MySQL's port on db1, not the address alone.
# Skipped when DB_HOST is explicitly empty, which makes this a deny-all-to-the-subnet policy.
if [[ -n "$DB_HOST" ]]; then
    ensure_rule filter DOCKER-USER -d "$DB_HOST" -p tcp --dport "$DB_PORT" -j ACCEPT
fi

# Must be the first rule: a published port's reply has a dst inside the subnet, and only
# conntrack tells it apart from a tenant-initiated connection. Reversing it against the drops is an outage.
ensure_rule filter DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Published ports on the protected address refuse every source but the gateway. Docker's DNAT skips INPUT,
# so this matches the original destination via conntrack; it sits under the conntrack accept (position 2).
if [[ "$holds_protected_address" -eq 1 ]]; then
    for port in $PROTECTED_PORTS; do
        ensure_rule_at iptables 2 filter DOCKER-USER -p tcp -m conntrack --ctorigdst "$PROTECTED_ADDRESS" --ctorigdstport "$port" ! -s "$GATEWAY_PRIVATE_IP" -j DROP
    done
fi

# The spool's drain bridge may open nothing, forwarded or to the host itself.
# IPv6 has no accept of ours, so its drop goes at position 1, above Docker's RETURN.
ensure_spool_rules() {
    local tool="$1" forward_pos="$2"
    command -v "$tool" >/dev/null 2>&1 || {
        echo "branchleft-docker-user-policy: $tool is not installed" >&2
        return 1
    }
    if "$tool" -t filter -S DOCKER-USER >/dev/null 2>&1; then
        ensure_rule_at "$tool" "$forward_pos" filter DOCKER-USER -i "$MAIL_SPOOL_BRIDGE" ! -o "$MAIL_SPOOL_BRIDGE" -j DROP
    else
        echo "branchleft-docker-user-policy: no $tool DOCKER-USER chain, so Docker forwards no such traffic yet; forward drop skipped"
    fi
    ensure_rule_at "$tool" 1 filter INPUT -i "$MAIL_SPOOL_BRIDGE" -j DROP
    ensure_rule_at "$tool" 1 filter INPUT -i "$MAIL_SPOOL_BRIDGE" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
}
ensure_spool_rules iptables 2
ensure_spool_rules ip6tables 1

echo "branchleft-docker-user-policy: app-host isolation applied in DOCKER-USER"
