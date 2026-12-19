# Comments moved from `egress.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `/** The default route. Anything more specific is a peering decision, ...`)

```text
The network-side half of the estate's outbound internet path.

A host created without public networking has no public interface at all, so
its default route can only be the private network's own gateway. Hetzner
resolves that route against the network's route table, which is empty until
something declares a default in it — until then a private-only host reaches
nothing beyond the subnet, and that includes the Debian and Docker apt
repositories its own provisioning needs and the security updates
`unattended-upgrades` fetches for the rest of its life.

The route is only half the mechanism. It names a gateway address; the host
at that address has to forward and source-NAT the traffic, which is
`ansible/roles/egress_nat/files/branchleft_nat.py`.

IPv4 only. Hetzner networks carry no IPv6 range, so there is no v6 default
to declare here and a private-only host is v4-only end to end.
```

## Block 2 (above `const PUBLIC_INTERFACE_GATEWAY = '172.31.1.1';`)

```text
The gateway Hetzner puts on the *public* interface of every server. The
route API rejects it as a route gateway, and it is rejected here first so
the failure is a preview failure rather than an apply failure.
```

## Block 3 (above `function parseIpv4(address: string): number {`)

```text
Strict dotted-quad only. Leading zeros are refused rather than tolerated:
`010.20.1.10` is octal to some resolvers and decimal to others, so a value
that parses differently in the validator and at the provider is a gateway
pointing at a host nobody intended.
```

## Block 4 (above `function parseCidr(cidr: string): { base: number; mask: number } {`)

```text
The prefix is matched before it is converted, not after. `Number` accepts
an empty string as `0`, leading whitespace, exponents and hex — so
`10.20.0.0/` reads as `/0`, whose mask is zero and whose range check then
accepts every address on the internet. A digits-only match is what keeps
the strictness this module exists for from having a hole under it.
```

## Block 5 (above `export function internetEgressRoute(`)

```text
Validates a gateway address against the constraints the route API enforces,
and returns the route arguments for it.

Every rejection here is one the provider would otherwise raise mid-apply.
That matters more than usual for this resource: it is created against a
`protect: true` network whose other resources are applied approximately
never, so an apply that fails partway is an operator holding a wedged
update of the one stack nobody wants to be in.

`networkCidr` is a parameter with the estate's own range as its default
because the whole judgement here is "is this address inside that range" —
a range baked into the body would leave the malformed-range case decidable
by nothing but an edit to the address plan.
```
