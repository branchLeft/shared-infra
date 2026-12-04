# Comment narrative for `test_ci_watched_paths.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-14)

```text
Tests for the Ansible path filter.

The filter in .github/workflows/ansible.yml decides whether the Ansible lint job runs, and
ci_select.py decides which shards run. A role test that reads a file outside ansible/ must
run when that file changes, so every such path has to be inside what the filter watches. The
scan that finds those paths is ci_select.reads_by_path, the one the shard choice uses, so the
filter and the choice cannot disagree about what a role reads. These tests fail when a path
a role reads is outside the filter.

The lint job also runs checks that read the whole tree, not a named path: one lists every
tracked file, two walk the checkout. A change to any file can break such a check, so when one
exists the filter must cover every tracked file, which its ``.`` entry does. The scan that finds
those checks reads the checks' own sources, so a new one is found with no list to edit.
```

## Block 2 (source lines 52-57)

```text
Return the reads the filter does not name.

A read is named when the filter lists it exactly, lists a directory that holds it, or
lists files under it (a directory a verify step only reads the parts of). The ``.`` entry
names every path.
```

## Block 3 (source lines 103-107)

```text
Return the paths the lint job's checks read: the whole tree, or the paths they name.

A check that enumerates the checkout reads every tracked file. Otherwise the paths outside
ansible/ that the checks' own text names are the reads.
```
