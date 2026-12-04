# Comment narrative for `test_egress_nat_single_gateway.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-17)

```text
Check that each network has exactly one NAT gateway, and no other host plays that role.

The role installs the gateway half (the NAT reconciler and its unit) only when
`egress_nat_gateway_enabled` is true, and its default is false. A second gateway on one network
is a routing loop that takes that network's egress (the NAT shell script in the hetzner provisioning folder), so
the switch is set in one place per network: the gateway's own play vars, pinned by
`HOST_PLAY_VARS` in the owner-only checks (R2). A network does not span hcloud projects, so the
estate's network (gateway edge1) and the tenants network (gateway edget, the server edge-t) each
have one. This test holds each playbook, the table, the host's list in `host_roles/` and
every other file under `ansible/` to that one home per network. A change to one alone fails
here, a host that names the switch without being a listed gateway is refused by name whichever
file it is written in, and a second gateway for a network that already has one is refused.

The role itself is not the switch. A host that is not a gateway may apply `egress_nat` as a bare
role entry with the switch unset: the host egress reconciler alone, which the role installs with
the switch at its default. db-t1 does this (`dbt1`), and the tests below pin it.
```

## Block 2 (source lines 95-102)

```text
The paths under ansible/ that name the switch outside its homes.

Its homes are the role, the checks and each gateway's own playbook.

Markdown is prose and is not read. Every other file is, so an inventory, a group or host
variable file, an owner_vars or trust file, a pattern, another role or another playbook
that sets the switch is found whatever its name.
```
