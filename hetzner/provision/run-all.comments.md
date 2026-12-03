# Comment narrative for the base run sequence

The source keeps a pointer to each block here.

## Block 1 (source lines 2-21)

```text
Runs the base provisioning sequence in order. Safe to re-run: every script
it calls checks current state before changing anything.

This is the host *base*, common to every role. Role-specific provisioning
(Caddy and CrowdSec on the edge, MySQL on the database host, the Prometheus
stack on the monitoring host) runs after this and lives with the stack that
owns that role.

The configure-host-egress step (05) runs ahead of the harden-updates step (10)
deliberately: that is the first script in the set that needs apt, and apt
is exactly what a private-only host cannot reach without it. Unlike
the gateway step below, it belongs in this set -- it no-ops cleanly on any
host with a public interface, so every role can run it unconditionally.

The gateway step is the one script in this directory that is neither base nor
role-specific, and it is not called below. Exactly one host in the estate is
the gateway, and a second one masquerading the subnet builds a path nothing
routes to -- which no guard in either script catches. The closing notice is
there because a rebuilt gateway otherwise comes back fully provisioned, with
no forwarding and no warning that any is missing.
```
