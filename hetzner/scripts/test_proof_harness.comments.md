# Comment narrative for `test_proof_harness.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-8)

```text
Unit tests for the shared harness of the Docker proofs.

The harness decides what a proof reports: which checks pass, which fail, how
the summary reads and what exit code comes out. Those are driven here with
fake checks. The stand-in's command line and the counters that read iptables
output are checked too. No docker, no network.
```
