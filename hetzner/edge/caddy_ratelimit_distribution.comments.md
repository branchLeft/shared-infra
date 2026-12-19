# Comments moved from `caddy_ratelimit_distribution.py`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `from __future__ import annotations`)

```text
Print the request distribution per client address and minute of a Caddy JSON access log.

Reads the log on stdin. Used by the pre-apply go/no-go check in
hetzner/RUNBOOK-edge.md. It prints counts and percentiles only, never a client
address, so client IPs stay on the host.
```
