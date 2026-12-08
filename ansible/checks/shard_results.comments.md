# Comment narrative for `shard_results.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-10)

```text
Read the container test results of an Ansible workflow run from the Actions API.

Two programs share this: the report job (the step summary of every run) and the daily summary
job. Both only read; the token comes from the environment. A shard's job is named
``Harness: <shard id>``.
Standard library only.

    shard_results.py report --run-id N     # prints the step summary as Markdown
```
