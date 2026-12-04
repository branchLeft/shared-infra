# Comment narrative for `blocking_shards.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-18)

```text
Say which container tests (harness shards) fail the required check, from one list.

The list is ansible/checks/blocking_shards.json. Every shard runs on every pull request;
a shard on the list is a blocking shard, and the required check waits for it and fails
with it. Every other shard is advisory: it runs, it shows red on its own check line when
it fails, and the required check does not wait for it. A scheduled or manual run treats
every shard as blocking. One exception on a pull request: when a run-everything file changed
(ci_select.py prints ``direct=``), an advisory shard that the pull request's own role or
pattern files do not select is left to the nightly run, and the step summary says so.
ansible/checks/blocking_shards.md has the rules and the reasons.

Standard library only, because the discover job installs nothing.

    blocking_shards.py validate --all-file all-shards.json
    blocking_shards.py split --event E --all-file A --selection-file S [--summary-file F]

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

## Block 5 (source lines 134-138)

```text
    Return the JSON list of strings on the ``key=`` line of the selection, or None.

    None covers a missing line and a line that is not a list of strings alike, so a
    selection that cannot be read as asked leaves every advisory shard running.
```

## Block 6 (source lines 154-159)

```text
    Return the advisory shards as (run now, left to the nightly run).

    Only a pull request whose selection named the shards its own files choose (``direct``,
    printed by ci_select.py when a run-everything file changed) defers anything, and it
    defers the advisory shards not among them. Every other case runs every advisory shard.
```
