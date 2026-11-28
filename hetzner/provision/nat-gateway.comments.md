# Comment narrative for `nat-gateway.sh`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-12)

```text
Turns this host into the estate's NAT gateway: installs the rule reconciler
and the unit that reasserts it at boot, then runs it once.

Deliberately outside run-all.sh, which is the base every role gets. Exactly
one host in the estate is the gateway -- the address the network stack's
default route names -- and running this anywhere else either fails the
reconciler's own guard or, on a second public host, quietly builds a path
nothing routes to. RUNBOOK-provision-host.md says which host and when.

Idempotent: both files are compared byte-for-byte before being replaced, and
the reconciler it installs is itself idempotent.
```
