# Comment narrative for `test_ci_skip.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-9)

```text
Pin tests for the changed-path skip in ci.yml and the files split out of it.

A wrong path map skips a required check silently, so this file proves the map
two ways and proves the proof: the real code and workflow pass every invariant,
and each mutant (a deliberate break, applied in memory to the decision code, to
the map or to the ci.yml text) must make the same invariant checker raise.
Read test_ci_skip.md for what each group pins and why.
```
