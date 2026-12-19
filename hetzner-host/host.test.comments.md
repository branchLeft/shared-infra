# Comments moved from `host.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `type Created = { type: string; name: string; inputs: Record<string, u...`)

```text
`Host` has three branches that fail silently at apply time: the firewall rule set,
the primary IPs of `publicNetworking`, and the firewall declared on the server.
The reasoning: hetzner-host/README.md, "Notes kept from the source".
```

## Block 2 (above `const { host, resources } = await build({`)

```text
With no public interface and no inline network, Hetzner refuses to
start the server ("no public or private network interfaces found") —
the separate attachment resource lands after creation, which is too
late. The empty aliasIps is load-bearing: left undefined, the provider
detaches and reattaches the network on every apply.
```

## Block 3 (above `const { resources } = await build({`)

```text
A private-only host's DHCP lease never carries a default route
(hetzner/egress.ts), so first-boot package installation has nowhere to
reach unless cloud-init's userData carries the bootstrap
renderCloudInit adds for `privateOnly: true`. This is the only thing
wiring `publicNetworking` on `Host` to that flag; a regression here is
silent until a private-only host's first apt run fails.
```

## Block 4 (above `const before = created.length;`)

```text
The validation lives in cloudInit.ts and is unit-tested there. This
asserts the component routes through it rather than interpolating the
raw value, and that it does so synchronously — a throw from inside an
`apply` would surface as an unhandled rejection during serialization,
after the firewall and the primary IPs had already been registered.
```

## Block 5 (above `it.each(['import', 'converge'] as const)(`)

```text
The replacement control. userData, sshKeys and image are create-time-only at
the provider: a console-made server differs from the component on all three,
and a diff on any of them proposes destroying a live host. Red when any is
dropped from the list; firewallIds is the fourth, because the owner's own
firewall is on the server and the component must never plan to rewrite the set.
```

## Block 6 (above `it.each(['import', 'converge'] as const)(`)

```text
The power-off-and-delete control. The provider reads a server without ever
setting its public_net, so an adopted server has none in state and the first
apply sees the declared publicNets as changed. It then powers the server off,
unassigns the primary IP on it and, because the old set held no id, deletes
that primary IP before trying to assign the id it just deleted. Red when
publicNets is dropped from the list for an adopted server at either stage.
```
