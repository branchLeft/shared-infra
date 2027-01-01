# lint_select.py

The `lint` job's six legs each take 4 to 12 runner-minutes. On a pull request `lint_select.py`
leaves out the two role unit test legs, `units` and `heavy`, when no changed file is one a role or
pattern unit test reads. The other four legs always run: they hold the static checks and the
checks that walk the whole tree.

The rule names what is **unread**, not what is covered, so a new path runs every leg until someone
adds it here. Unread: `.github/` (but not `ansible.yml` or `release.yml`), `.release/`, `docs/`,
`scripts/` and the Markdown files at the top of the repository. `test_lint_select.py` fails when a
role or pattern test, or a tool one of them names, names a file in one of those places.

The merge queue, the daily sweep and a manual run run all six legs, so nothing merges without
them. An unknown diff or an empty one runs all six.

## Turning it off

In `.github/workflows/ansible.yml`, step "Choose the lint legs", set `LINT_BY_PATH` to `'false'`.
Every run then runs all six legs, as before. Set it to `'true'` to turn it back on.
