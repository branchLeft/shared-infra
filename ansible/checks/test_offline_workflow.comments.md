# Comment narrative for `test_offline_workflow.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-7)

```text
ansible-offline.yml renders templates on a runner and tells the reader what is wrong with
them. It must stay a workflow that holds nothing worth stealing: read-only token, no secret,
no environment, no SSH, no trigger that runs a fork's code with more than that. Each rule is
checked on the parsed file, and proven by mutating a copy of the real one: a rule that does
not fail on its mutation is not a rule.
```
