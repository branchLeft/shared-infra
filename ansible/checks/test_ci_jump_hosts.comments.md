# Comment narrative for `test_ci_jump_hosts.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-24)

```text
Pins on the hosts that apply the ci_jump role: edge1 and edge-t (the logical host edget).

The role is one: it writes the jump account's key options and the sshd Match block from one
destination list, and `molecule/default` proves over a real sshd that a destination not on the list
is refused. That proof covers every host only if the role has no branch on the host and every jump
host applies it as a plain role entry. This file holds both, and holds the two data rules the
pipeline's route rests on (the 2 Nov ruling):

* edge1's list may hold edge-t's public address and never a tenants private address, so the runner
  cannot be sent from edge1 straight to a tenants host and must go on through edge-t;
* edget's own address is the one the address plan gives edge-t, and each of its other
  destinations is a tenants address whose host has an enrolled playbook (the logical name is the
  address plan's name in lower case: dbT1 is dbt1, edgeT is edget). The address may be in
  TENANTS_RESERVED_HOST_IPS (micros1: enrolled, but not yet a scrape target), and edge1's list
  refuses it as it refuses every tenants address.

It holds one more rule, for the hosts the gated run pushes to: a host that takes its commit as a
pushed bundle (pull_trigger_bundle_hosts, demo1 today) is a leaf of the route, never a hop. It is
never in JUMP_HOSTS and its playbook does not apply ci_jump, so the runner goes through edge1 to
reach it. The list is read from the pull_trigger role's vars, its one home. A last pin holds the
README's secret names to the workflow that passes them, so a rename cannot leave the page stale.

The tenants addresses are read from hetzner-host/addressPlan.ts (TENANTS_HOST_IPS), their one home,
and never copied here. Each pin is shown red on a sabotaged copy of the files it reads, and green
again on the copy left alone, which is also the real tree.
```
