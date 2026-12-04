# Comment narrative for `addressPlan.ts`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-9)

```text
Static private addressing for the Hetzner estate.

Hetzner's DHCP hands out addresses from the low end of the subnet in
allocation order, so an address assigned that way changes if a host is
ever rebuilt. Firewall rules, Caddy upstreams, MySQL grants and Prometheus
scrape targets all name peers by address, so every host declares its own
fixed IP here instead and nothing derives one at runtime.
```

## Block 2 (source lines 37-51)

```text
`10.20.1.40` is not listed above and is not free either.

It was mx1's reservation, from when the estate and the mail host were
expected to share this network. They cannot: mx1 lives in its own hcloud
project, networks do not span projects, and the only cross-project path
Hetzner offers is a Robot vSwitch this programme has no dedicated-server
side for. So the Ghost→shim hop stays on the public internet permanently,
and an address here for mx1 would be a number that resolves to nothing
while looking exactly like one that resolves to a host.

It is left unallocated rather than handed to the next host, so that a
firewall rule or scrape target still carrying the old value fails to match
anything instead of quietly reaching whatever took the address over.
```

## Block 3 (source lines 65-73)

```text
The tenants project's hosts. The tenants project has its own network, and a
network does not span projects, so it reuses the estate's range
(`NETWORK_CIDR`, the owner's ruling 5a of 2 Nov 2026). The two projects therefore
share one address space without sharing a network, and nothing but the
register below stops one address being given to a host in each. Both sit
clear of the estate's own hosts, and `edgeT` is the tenants network's one
NAT gateway and public host.
```

## Block 4 (source lines 116-123)

```text
The locations in Hetzner's `eu-central` network zone, which is the zone
`SUBNET_CIDR` is scoped to. A server outside the zone cannot attach to the
subnet, and the provider reports that at apply time rather than in the
preview. `HostArgs.location` is typed as this, so it is a compile error
instead — the narrowing only bites because nothing widens it back to
`string` on the way through.
```

## Block 5 (source lines 134-142)

```text
The one location every host in the estate is created in: Nuremberg, with the
mail host, so the bulk-mail hop stays inside the private network. `location`
is create-time-only, and a stack that has already applied keeps its hosts
where they were created, so `estateLocation` in the applied stack's outputs
is the fact and this constant is the intention. Why it is a constant, and
the substitute location, are in `hetzner-host/README.md`, "Where the estate
is placed".
```
