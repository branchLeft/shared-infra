# Comment narrative for `test_runbook_monitoring_hand_blocks.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-10)

```text
Each hand block that writes the secrets file, copies the stack or installs a drop-in
carries `<!-- interim-hand-block: NAME -->` above its fence, and NAME is listed in
INTERIM below. An unmarked fence, an unlisted or unfenced marker, or a listed name
without a marker fails. The STALWART block is also run as bash against a temporary file.
The SNDS rotation is not a hand block: it goes through the seeding tool into the host's
inputs file, so the runbook's section 14 must hold no fence that writes the secrets file.
The roles are the target; see ansible/roles/monitoring_stack/README.md.
```
