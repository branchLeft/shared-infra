# Comments moved from `host.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `/**`)

```text
The create pattern for a platform host: server, firewall, private-network attachment
at a fixed address. Per-role host stacks consume it; this project creates no host.
The reasoning: hetzner-host/README.md, "Notes kept from the source".
```

## Block 2 (above `export interface AdoptArgs {`)

```text
Adopt a server the owner made by hand instead of creating one.

Adoption is two stages, because Pulumi refuses an import whose inputs differ
from the live resource, and a console-made server differs from this component's
declaration in exactly the properties the component sets itself (protection,
labels, address names). `import` imports with those properties left alone;
`converge` is the same program with them declared, an ordinary in-place update.
`publicNets` is the exception: ignored at both stages, because the provider never
reads it into state and would power the server off and delete its primary IP.
Stay on `converge` for the life of the host: the ids stay, and the firewall
attachment below is part of how the host is held, so removing adoption config
would detach the firewall.
```

## Block 3 (above `const IMPORT_STAGE_IGNORED_SERVER = ['deleteProtection', 'rebuildProt...`)

```text
Properties a console-made server or primary IP differs on, and which the
`converge` stage then updates in place. Ignored while importing, so the import
is checked against identity (name, type, location, addresses) and nothing the
component merely sets.
```

## Block 4 (above `location: pulumi.Input<EuCentralLocation>;`)

```text
Hetzner location. Narrowed to the subnet's own network zone: a location
outside it produces a server the attachment below cannot reach, and the
provider reports that at apply time rather than at preview. As a union it
is a compile error, which is only true while nothing widens it back to
`string` between here and `hcloud.Server`.
```

## Block 5 (above `deployPublicKey?: pulumi.Input<string>;`)

```text
The CI deploy key's public half. Required unless `enrolment` is set, and
refused when it is: an enrolled host is deployed by the pull and has no
`deploy` account, so the two never exist together.
```

## Block 6 (above `enrolment?: Enrolment;`)

```text
Bring the host under the gated pull at first boot (an `edge` host only).
Absent, the first-boot document is exactly what it was before this
field. See `Enrolment`.
```

## Block 7 (above `sshSourceIp?: pulumi.Input<string>;`)

```text
Narrows the role's SSH rule to this one public IPv4 address (as a /32).
Absent, the rule set is the role's own, byte for byte. Present, it is the
same set with the SSH source replaced and nothing else changed: the input
can narrow SSH and cannot widen a source or add a port, which is why it is
a typed address and not a free list of rules. A bare dotted-quad only; a
CIDR, an IPv6 address, a hostname or a private, loopback, link-local,
shared or reserved address is refused. A plain string is refused before any
resource exists; an output (another stack's value) is checked when it
resolves. Refused on a host with no public networking, which has no public
SSH rule to narrow.
```

## Block 8 (above `publicNetworking?: boolean;`)

```text
Defaults on: deploy is SSH from GitHub-hosted runners. Set `false` only on a host no
deploy path touches. Choose at creation: flipping it on a live host wedges the stack.
To change it later, apply with `protection: false`, then with `publicNetworking: false`.
```

## Block 9 (above `/**`)

```text
Which estate the host belongs to. Drives the `env` label, so a lab host
is not labelled as production — cost attribution and any label-selector
firewall rule both read that label, and a lying one is worse than a
missing one.
```

## Block 10 (above `protection?: boolean;`)

```text
Delete and rebuild protection, at the API and on the primary IPs.

Defaulted on, and must stay on for anything in the production estate.
Lab and scratch hosts set it to `false`: with it on, `pulumi destroy`
cannot tear a spike down without an edit to this component, which turns
every throwaway host into a manual cleanup.
```

## Block 11 (above `adopt?: AdoptArgs;`)

```text
Adopt a server (and, for a public host, its two primary IPs) that already
exists, instead of creating them. See `AdoptArgs`. Absent, every resource is
created exactly as before. `userData`, `sshKeys` and `image` are ignored
either way, so cloud-init does not run on an adopted host: whatever it would
have done is the owner's hand bootstrap.
```

## Block 12 (above `public readonly networkAttachment?: hcloud.ServerNetwork;`)

```text
Present only when the host has public networking. A private-only host
carries its network inline on the server (see the `networks` input
below), so there is no separate attachment resource to expose.
```

## Block 13 (above `public readonly publicIpv4?: pulumi.Output<string>;`)

```text
Present only when the host has public networking. Optional rather than
an empty string, so a consumer wiring DNS or an SSH target off it fails
to compile against a private-only host instead of silently emitting "".
```

## Block 14 (above `if (wantsPublicNetworking) {`)

```text
Declared as their own resources: Hetzner's server-creation allocation releases the
address when the server goes, and a changed address breaks HTTP-01 issuance and
mail reputation for every hostname that names it.
```

## Block 15 (above `firewallIds: adopt === undefined ? [this.firewall.id.apply((id) => Nu...`)

```text
Declared on the server rather than through a separate attachment
resource: this is the only place the provider treats the firewall
as being in effect from the moment the server first boots. An
attachment applied afterwards leaves a window in which a
freshly created host is on the public internet unfiltered.

An adopted server is the exception: its firewalls were attached when the
owner made it, `firewallIds` is create-time intent at the provider, and
the firewall of a public adopted server is attached by `FirewallAttachment`
below instead, in addition to the owner's no-inbound one, which the owner
detaches only afterwards. A private-only host gets no attachment (see below).
```

## Block 16 (above `ignoreChanges: [`)

```text
Not `protect: true`, which is right for the imported mail host and
wrong here: these hosts are cattle whose whole value is that the
create pattern can rebuild them. `deleteProtection` makes a destroy
a two-step, deliberate act wherever it is on, and the CI apply path
carries a plan gate that refuses a destroying preview.
```

## Block 17 (above `'sshKeys',`)

```text
Create-time only at the provider, which proposes a destroy and
recreate for any change. Adding a second owner key would
otherwise plan a replacement of every host, which a protected
host's API then refuses — leaving the stack wedged mid-update.
Keys are added to a running host by writing authorized_keys over
SSH; RUNBOOK-provision-host.md carries the procedure, and it is
the only path that works on a host this component created.
```

## Block 18 (above `...(adopt === undefined ? [] : ['publicNets']),`)

```text
An adopted server never has a public interface in state: the provider's read
does not set it, so the first apply sees the declared `publicNets` as changed
and runs its public-interface update. That update powers the server off, then
unassigns the primary IP on it and, because the old set held no address id,
deletes that primary IP before trying to assign the id it just deleted. It
would take a live address from a running host, at either stage and on a
private-only host too. The addresses are held by the imported `PrimaryIp`
resources above, which is where they are checked and updated.
```

## Block 19 (above `if (adopt !== undefined && wantsPublicNetworking) {`)

```text
The firewall of an adopted public server. Attached in addition to the firewalls already
on the server, never in place of them, so the server is filtered at every moment: the
owner's holding firewall (no inbound rule at all) stays on until this one is attached
and checked, and is detached by hand after.

A private-only host gets no attachment at any stage. A Hetzner Cloud Firewall filters
only a server's public interface, and a private-only host has none, so the provider
refuses the attachment: "no public network interfaces found, firewall cannot be attached
to server with ID ... (private_net_only_server...)". The stack's own Firewall for the
host is still declared, since it costs nothing and keeps its live object from being
deleted. The owner's `hold-no-inbound` stays on the host as an inert second line: it
filters nothing now, and would again if a public interface were ever added.
```
