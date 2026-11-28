# Comment narrative for `branchleft_host_egress.sh`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-18)

```text
Gives a private-only host (no public interface) a default route via the
estate's private network gateway, plus Hetzner's own recursive resolvers.

Installed as /usr/local/sbin/branchleft-host-egress by
05-configure-host-egress.sh and re-run at every boot by
branchleft-host-egress.service. Neither the route nor the resolver config
survives a reboot on its own -- the route is kernel state nothing persists,
and cloud-init's own first-boot fix for the resolver (see
hetzner-host/cloudInit.ts) runs once and never again -- so this is what
keeps both true for the rest of the host's life.

A no-op, and the only thing it does, on any host that already has a public
interface: nothing here is meant to touch such a host's routing at all.

This is only the host half. The network half is the default route declared
for the estate's private network (hetzner/egress.ts), and the far end is
`provision/branchleft_nat.sh` on the gateway host.
```

## Block 2 (source lines 67-82)

```text
The subnet route DHCP delivers alongside the metadata route above -- the
only other gateway-bearing entry a private-only host's table carries.
Read from the table rather than assumed: the hand-repair this script
replaces pointed at 10.20.0.1 because that happened to be live when it was
written, and restating that address here would be exactly the hardcoding
this script exists to avoid.
A plain variable rather than an array (`mapfile`/`readarray` need bash 4,
and the only guarantee about the bash on a Debian cloud image is that it is
*a* bash) -- `set -e` would otherwise abort here on a host with no
candidate at all, since an empty match makes `grep` itself the pipeline's
failing last command inside a plain command substitution.
The subnet route is not always in the table when this runs: at boot the
network brings it up after network-online.target has been reached, so one
look is not enough. Polled for a bounded total, then given up on. Both
values are overridable so the tests can run the wait in a second; production
takes the defaults (120 s total, one look every 5 s).
```
