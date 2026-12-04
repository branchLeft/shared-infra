# Comment narrative for `probe.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 4-7)

```text
Subcommands, one per workflow step: `gate`, `up`, `check`, `destroy`. The
rationale, the files this leaves on the runner and the failure directions are in
README.md beside this file. The destroy step runs on every outcome, so it must
leave the job red for any resource it could not remove.
```
