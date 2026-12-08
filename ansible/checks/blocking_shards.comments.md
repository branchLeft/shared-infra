# Comment narrative for `blocking_shards.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-5)

```text
Say which container tests (harness shards) fail the required check, from one list.

The list is ansible/checks/blocking_shards.json, the register of the lock-out shards. Every
shard a run selects is blocking: the required check waits for it and fails with it, on a pull
request, in the merge queue, in the scheduled sweep and in a manual run. There is no advisory
kind. The register is checked against what is selected, so a lock-out role that is selected
runs every scenario it has. ansible/checks/blocking_shards.md has the rules and the reasons.

Standard library only, because the discover job installs nothing.

    blocking_shards.py validate --all-file all-shards.json
    blocking_shards.py split --event E --all-file A --selection-file S

``split`` prints the job outputs of the discover job as ``name=value`` lines.
```

## Block 2 (source lines 47-51)

```text
    Return the blocking shard ids in the file, in file order.

    Raises:
        ListError: The file is missing, is not JSON, or does not hold exactly one key.
```

## Block 3 (source lines 79-83)

```text
    Return the entries of a matrix document ({"include": [...]}).

    Raises:
        ListError: The text is not a matrix of string-valued entries.
```

## Block 4 (source lines 120-124)

```text
    Return the shards ci_select.py chose, from the output lines it printed.

    Raises:
        ListError: The output has no ``matrix=`` line.
```

## Block 5 (in `main`)

```text
    The workflow still reads the ``advisory`` outputs, and still passes --summary-file, until
    its advisory job is removed; they are printed empty and accepted unused. They go with that
    job.
```

## Block 6 (source lines 105-110)

```text
    Return the listed shards a selected role or pattern leaves out of the selection.

    A listed shard belongs to a role or pattern by the ``path`` the matrix gives it. When any
    shard of that path is selected, every listed shard of it must be. The selector keeps the
    scenarios of a role together, so this is empty; it is the check that says so if a change
    to the selector ever splits one.
```
