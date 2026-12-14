# delivery_select.py: the git helpers of the release checks

Nothing selects shards any more: `release.yml` runs no delivery shard, and the program that chose
them (and the push delivery it served) is deleted. What remains is four helpers that
`release_cut.py`, `release_gate.py` and `release_select.py` call, and nothing else calls:

- `is_commit(value)`: true for 40 lowercase hex digits that are not the all-zero null commit.
- `git(root, *args)`: the standard output of one git command in `root`; a command that exits
  with an error raises `SelectionError`.
- `changed_since(root, base, sha)`: the files that differ between two commits, a rename shown as
  a delete and an add, so a rename can never hide a file from a check.
- `SelectionError`: what the helpers raise when git cannot answer. Each caller turns it into its
  own refusal; none of them runs anything in its place.

`test_delivery_select.py` shows each helper on a real temporary repository.
