# Comment narrative for `test_ci_selection_docs.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-7)

```text
Tests that the prose on which changes run every shard matches ci_select.py.

EVERY_SHARD in ci_select.py is the one home of that rule. The header of
.github/workflows/ansible.yml and the "What runs" row of ansible/README.md describe it in
prose. A sentence that names the checks folder as a whole, or leaves out one of the checks
files the shards read, describes a gate wrongly, so these tests fail on it.
```
