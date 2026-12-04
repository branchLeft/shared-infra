# Comment narrative for `test_crowdsec_replay.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-19)

```text
Replays Ghost admin traffic and admin probes against the edge's own CrowdSec.

What it proves: a person using our own Ghost admin is not banned, and a probe
still is. It starts the `crowdsec` service of `stack/compose.yml` exactly as the
host runs it (same image, same environment, same mounted files), with two
changes an isolated runner needs: no port bound to edge1's private address, and
Caddy's log volume replaced by a directory this test writes. It then plays two
kinds of traffic:

- AppSec: the requests Caddy's bouncer forwards to the AppSec listener, header
  for header, so the Core Rule Set sees what it sees on the host.
- The access log: Caddy JSON access-log lines, which the log scenarios read.

Every case has its own source address, so a ban names the case that caused it.

It needs a Docker engine that can start containers, which a workstation here
does not have, so it is skipped unless `BRANCHLEFT_CROWDSEC_REPLAY=1`; CI's
`edge-config-validate` job sets it (the owner ruled "skip-locally").
```
