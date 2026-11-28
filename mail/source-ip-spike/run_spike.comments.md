# Comment narrative for `run_spike.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 4-10)

```text
The lab stands in for mx1: a privileged docker:dind container (`spike-host`) with one
NIC, IP1 as its primary address and IP2 added as a /32 secondary, beside an SMTP sink
(`spike-sink`) that records the TCP peer of every message. The experiments, the
refusals and what the spike does not prove are in README.md.

The Docker experiments run only with SPIKE_DOCKER=1. The judging and refusal functions
are pure and are what test_run_spike.py pins.
```
