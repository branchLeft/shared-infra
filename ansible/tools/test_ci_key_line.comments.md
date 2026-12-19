# Comments moved from `test_ci_key_line.py`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `from __future__ import annotations`)

```text
Tests for the builder and verifier of a CI account's two forced-command key lines.

The verifier must refuse each deviation from the two built lines, including another host's
stop-gap shared key; a stand-in that accepts everything must go red on each. Also covers the
runbook's invocations, a private-key leak test, and constants held to the ci_login and
pull_trigger roles.
```
