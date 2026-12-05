# Comments moved from `ci_key_line.py`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `from __future__ import annotations`)

```text
Build and verify the two forced-command key lines of a CI account's authorized_keys.

`build` makes one line from a public key file; `verify` rebuilds both and requires a read-back
to match byte for byte.
Prints reason codes only, never a key; see ansible/tools/README.md.
```
