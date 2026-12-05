# Comments moved from `firewalls.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `type Rule = hcloud.types.input.FirewallRule;`)

```text
Per-role inbound rule sets for Hetzner Cloud firewalls.

The constraint that shapes all of them: **a Hetzner Cloud firewall filters
the public interface only.** Traffic arriving over the private network is
never evaluated against these rules, so nothing here isolates one host from
another. Private-side exposure is controlled by what a service binds to —
a database or an exporter binds its private address, never `0.0.0.0` — and
that is a property of the host's Compose file, not of this file.

Egress is left unrestricted deliberately. Hetzner's default with only
inbound rules present is to allow all outbound; adding any outbound rule
switches the host to default-deny, which silently breaks package updates,
ACME, registry pulls and outbound mail at the moment it is applied. That is
a change worth making with a specific allow-list per role, not as a
side effect of adding an inbound rule.
```

## Block 2 (above `const SSH: Rule = {`)

```text
Management access is open to the internet on every role because deploys run
from GitHub-hosted runners, whose egress addresses are a large published
range that changes without notice — pinning it would turn a routine runner
pool change into an outage of the deploy path. Key-only auth, no root
login and fail2ban are what actually carry this exposure; see
provision/00-harden-ssh.sh.
```

## Block 3 (above `export const EDGE_RULES: Rule[] = [`)

```text
The only role that terminates public traffic. Port 80 is not redundant
with 443: HTTP-01 challenge validation arrives there, and every certificate
the edge holds renews over HTTP-01. DNS-01 needs the zone served by an
API-driven provider (`hetzner/dns/`); closing 80 is only safe once every
hostname has moved to it.
```

## Block 4 (above `export const INTERNAL_RULES: Rule[] = [SSH, ICMP];`)

```text
App, database and monitoring hosts publish nothing publicly. Their service
ports are reachable from the edge and from each other over the private
network, which these rules neither permit nor deny — see the note above.
```

## Block 5 (above `const NEVER_A_SSH_SOURCE: readonly (readonly [string, number])[] = [`)

```text
Address ranges that are never a sensible single SSH source: this-network,
private, shared (CGNAT), loopback, link-local, IETF protocol, benchmarking,
multicast and reserved space. A host that wants SSH from "the other host"
names that host's public address; an address from one of these ranges is a
mistake that would either match nothing or, worse, match something local.
Documentation ranges (TEST-NET) are allowed: they match nothing on the
internet, so they cannot widen access.
```

## Block 6 (above `export function assertSshSourceAddress(address: string): string {`)

```text
Validates the one address a host may be reached by SSH from, and returns it
unchanged. Strict on purpose: a dotted-quad IPv4 address only (`isIPv4` from
`node:net` refuses leading zeros, which different parsers read as octal or
decimal), then not private, loopback, link-local, shared, multicast,
reserved or unspecified. A CIDR, an IPv6 address, a hostname and the empty
string are not dotted quads, so they are refused by the first test.
```

## Block 7 (above `export function sshRestrictedRules(rules: readonly Rule[], address: s...`)

```text
The rule set with its one SSH rule narrowed to a single address. Nothing
else changes: this can narrow SSH and cannot add a port, widen a source or
drop another rule. A rule set that does not hold exactly one SSH rule is
refused rather than guessed at.
```

## Block 8 (above `export function sshFromOneAddressViolations(rules: readonly Rule[], a...`)

```text
What a rule set must look like for a host reached by SSH from one address
and serving the web: returns one message per departure, so an empty list is
a pass. The inbound ports are exactly 22, 80, 443 and ICMP; the port-22 rule
has exactly the one /32 as its source; and no rule other than 80, 443 and
ICMP has an any-source. It reads plain rule values, so a caller resolves
outputs first.
```

## Block 9 (above `export function privateOnlyViolations(`)

```text
What a private-only host must look like on its public side: returns one message per
departure, so an empty list is a pass. The host has no public interface (both address
families off), no primary IP of its own, and a firewall whose only inbound rules are
SSH and ICMP. A Hetzner firewall filters the public interface only, so a rule for a
service port on a host with no public interface does nothing today, and is exactly the
line someone adds when they mean to publish that service: it is refused here, so the
day a public address and such a rule arrive together is a red test, not a review
finding. It reads resolved values, so a caller resolves outputs first.
```
