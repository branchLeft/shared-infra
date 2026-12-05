# Comments moved from `pubkey_only.py`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `from __future__ import annotations`)

```text
Check that a file holds exactly one SSH public key and nothing else.

Prints a verdict and the fingerprint, never file text, so a private key handed in by mistake is
not echoed.
What it refuses is in ansible/tools/README.md.
```
