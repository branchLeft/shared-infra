# Comments moved from `spool_image_gate.py`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `from __future__ import annotations`)

```text
Stop a bootstrap that would start the mail spool with no image on the host.

`ref` prints the digest-pinned image; `check` reads `docker image inspect` output on stdin and
prints the gate verdict.
Nothing else is read or printed. See ansible/tools/README.md.
```
