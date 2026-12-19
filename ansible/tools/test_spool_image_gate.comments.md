# Comments moved from `test_spool_image_gate.py`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `from __future__ import annotations`)

```text
Tests for the gate that stops the demo1 bootstrap while the mail spool's image is not there.

Fixtures are real `docker image inspect` output. Each bad state is refused with its own reason
code, and a pass-everything stand-in must go red on each. The pattern and service are held to the
demo1_egress_spool role.
```
