# Comment narrative for `test_ci_select.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-6)

```text
Tests for the choice of Ansible shards (ci_select.py).

A shard wrongly left out is a gate that passes without running, so these tests are written
from that side: each rule is shown to run what it must, on the real tree, and the controls
show that a run which should be narrow is narrow.
```

## Block 2 (source lines 38-42)

```text
Return the shards of the real tree, listed by the program the workflow runs.

Raises:
AssertionError: list_shards.py cannot be loaded.
```

## Block 3 (source lines 1125-1130)

```text
Each rule of the structured scan, broken in the source, turns its own case red.

A selection that wrongly skips a shard is a gate that passes without running, so each rule
is shown to be the thing that keeps its case right: the real source selects what the case
expects, and the source with that one rule removed does not.
```
