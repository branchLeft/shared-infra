# Comments moved from `estate.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const verified = <T>(value: pulumi.Input<T>): pulumi.Output<T> =>`)

```text
Resolves to `value` only once the project check has passed. An ungated
resource is registered even when the check refuses, so every input that
reaches a provider resource goes through this or through `gateRegistration`.
```

## Block 2 (above `export const GATED_PROPERTY: Record<string, string> = {`)

```text
Makes the firewall's name, the server's type and the primary IPs' names wait
on the check, so a refused check registers none of them. Applied to each
Host below, whose children these are.
```

## Block 3 (above `const networkStack = new pulumi.StackReference(`)

```text
The network stack's outputs. A DIY (non-Pulumi-Cloud) backend fixes the
organisation segment to the literal `organization`.

Read rather than configured: a hand-copied network id is a value that can be
stale, and `requireOutput` fails the preview if the network stack has not
been applied instead of planning an attachment to nothing.
```

## Block 4 (above `export const edge1 = new Host(`)

```text
The front door, and the only host in this estate that terminates public
traffic. Caddy, CrowdSec and the monitoring stack are delivered onto it
separately; nothing here installs them.
```

## Block 5 (above `aliases: [{ name: 'nextcloud1' }],`)

```text
The host was created as `nextcloud1`, and its resources' URNs in state
still carry that name. Without this alias a rename plans a new server
and the deletion of the live one; with it, the server and firewall are
updated in place. Their children inherit it because both names start
with the component's own (`ops1`, `ops1-firewall`). estate.test.ts pins
the exact URNs this must match. It can go only after the production
stack has applied the rename; before that, removing it is a replace.
```

## Block 6 (above `export const estateLocation = edge1.server.location;`)

```text
Read from the created server rather than re-exported from `ESTATE_LOCATION`.

The constant is where the estate is *meant* to be; this is where `edge1`
actually is, and the two diverge the moment anyone edits the constant after
an apply — the host stays where it was created, because `location` is
create-time-only. A stack reference in another repository reading this gets
the applied fact, so a divergence is detectable there instead of being
papered over by both stacks quoting the same line of source.
```
