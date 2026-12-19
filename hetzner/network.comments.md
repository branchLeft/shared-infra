# Comments moved from `network.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export const network = new hcloud.Network(`)

```text
The private network every platform host attaches to.

Two properties of Hetzner networking make this resource unusually
load-bearing, and both are the reason for `protect: true`:

- A network cannot be moved or resized in place, so a change to `ipRange`
  is a replacement, and replacing it detaches every attached server in one
  operation.
- Networks do not span hcloud projects. Anything that needs to reach a
  host over private addressing must live in the same project as this
  network, which makes the project boundary and the network boundary the
  same boundary. That is why mx1 is not on this network and cannot be: it
  is in the mail project, and the estate is in its own. `projectGuard.ts`
  is what stops this program being applied on the wrong side of it.
```

## Block 2 (above `export const subnet = new hcloud.NetworkSubnet(`)

```text
Subnets are scoped to a network zone, not a location, so every host in
`eu-central` can share this one regardless of which of the zone's
locations it ends up in. That is what makes the location choice a capacity
decision rather than a topology decision.
```
