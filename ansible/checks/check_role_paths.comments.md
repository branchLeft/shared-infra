# Comment narrative for `check_role_paths.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-7)

```text
Check that no two roles write the same path: a path has one home, in one role.

It reads the tasks of every role under ansible/roles, finds the modules that put content
at a path, and resolves `{{ name }}` from the roles' defaults and vars (names carry the role
prefix, ANS-7). A path that still holds a template after that (a loop item, a filter) is not
compared. A directory made by two roles is not a write: only content and links count.
```
