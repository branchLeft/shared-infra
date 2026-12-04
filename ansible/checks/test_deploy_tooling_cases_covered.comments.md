# Comment narrative for `test_deploy_tooling_cases_covered.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-13)

```text
Check that every case of the deploy_tooling Molecule test runs in exactly one scenario.

The role's cases are split between scenarios so that each shard stays well inside its time
limit (`molecule/<name>/skip-steps.txt`; `ansible/README.md`, "Sharing steps between
scenarios"). A split can lose a case silently: a case file that no scenario's verify play
reaches, or that a scenario reaches but leaves out by skipping `verify`, is a case that never
runs and a job that is still green. A case that two scenarios reach runs twice and costs the
time the split saved. This check reads the include graph of each scenario's verify play and
fails on both. It also holds the reason for the split: the case that waits on the compose
unit's own timers shares its scenario with no other case.

It reads the files only; it starts no container and takes no time.
```
