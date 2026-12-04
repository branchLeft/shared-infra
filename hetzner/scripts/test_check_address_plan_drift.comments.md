# Comment narrative for `test_check_address_plan_drift.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-16)

```text
Unit tests for check-address-plan-drift.

Every fault this checker looks for is silent in production -- a stale literal
looks like a passing NAT script or a passing runbook check, never like an
error -- so the tests are written the other way round from the usual: each
one builds the drifted layout and asserts the checker *notices*, because a
checker that has stopped noticing is indistinguishable from a clean tree.

The one that matters most is not a drift case at all: a missing or malformed
`addressPlan.ts` has to fail loudly. A checker that finds nothing to compare
and exits 0 is worse than no checker, because it reports health for exactly
the tree it could not actually examine.

No network. No subprocess.
```

## Block 2 (source lines 575-580)

```text
The regression this guards: a DOCKER-USER accept rule naming one
host renders back as `<addr>/32` from `iptables -S`, which is
CIDR-shaped and falls inside NETWORK_CIDR -- exactly what the
SUBNET_CIDR check's own literal scan would otherwise flag as a
stale copy of the subnet, on no stronger basis than sharing its
shape with one.
```
