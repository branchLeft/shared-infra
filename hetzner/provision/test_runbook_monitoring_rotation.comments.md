# Comment narrative for `test_runbook_monitoring_rotation.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-8)

```text
Each path is `seed_host_inputs.py --host edge1 --set KEY`, which changes that key alone in the
host's inputs file. The test holds the runbook's section 3 to that: every one of the six keys has
exactly one `--set` line, no other key has one, and each key is a name the edge1 row of the
host's inputs carries and the seed tool routes. SNDS_DATA_URL is left out on purpose: section 14
rotates it, and it is not one of the six.
```
