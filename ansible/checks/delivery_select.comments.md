# Comment narrative for `delivery_select.py`

The source keeps a pointer to each block here. Blocks 2 to 6, 8 and 10 to 12 described code that
the push delivery used and that has been deleted, so their numbers are not reused.

## Block 1 (source lines 1-4)

```text
Git helpers that release_cut.py, release_gate.py and release_select.py share.

The release checks read commits through these few helpers: a commit id is recognised, a git
command's output is read or refused as one error, and the files that differ between two commits
are listed. Each caller turns a SelectionError into its own refusal.
```

## Block 7 (source lines 24-28, the docstring of git)

```text
    Return the standard output of one git command in ``root``.

    Raises:
        SelectionError: git exits with an error.
```

## Block 9 (source lines 44-50, the docstring of changed_since)

```text
    Return the files that differ between two commits, renames shown as a delete and an add.

    Raises:
        SelectionError: git cannot diff the two commits.
```
