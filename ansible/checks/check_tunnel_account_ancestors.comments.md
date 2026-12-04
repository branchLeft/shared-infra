# Comment narrative for `check_tunnel_account_ancestors.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-7)

```text
Check that tunnel_account_inputs_ancestors is the parents of tunnel_account_inputs_dir.

The role refuses an input path whose parent is not root's, so the list of parents must
match the inputs path exactly, root first. Both values are read from the role's vars and
resolved from the `{{ name }}` references between them, so a change to either one that
leaves the other behind fails here rather than in a run on a host.
```
