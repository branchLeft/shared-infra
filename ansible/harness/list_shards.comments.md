# Comment narrative for `list_shards.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 29-34)

```text
Return the scenarios a role or pattern is run with: ``default``, then every other one.

    ``default`` is always listed, whether or not the directory has a ``molecule/``
    directory: a role with no scenario still gets a shard, and the harness fails it at
    ``scenario-limits``, so it cannot pass untested.
```
