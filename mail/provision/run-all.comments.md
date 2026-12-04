# Comment narrative for the mail base run sequence

The source keeps a pointer to each block here.

## Block 1 (source lines 2-11)

```text
Runs the full provisioning sequence in order. Safe to re-run: every script
it calls checks current state before changing anything.

The order is the list below, not the numeric prefixes: 64 runs before 63.
Every credential step is grouped ahead of the shim deploy deliberately. This
runs under `set -e`, and 63 ends in a registry pull plus a container health
wait -- the most failure-prone step here. Behind it, a shim-deploy failure
would leave a rebuilt host with alerts@ and its forwarding script but no
credential for Alertmanager to authenticate with: fully provisioned to look
at, and unable to send the alert that would tell anyone.
```
