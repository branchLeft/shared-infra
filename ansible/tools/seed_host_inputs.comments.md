# Comments moved from `seed_host_inputs.py`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `words = line.split()`)

```text
A stack, an ed25519 public key (type, then base64), an optional comment, then the literal
word adopt if already run.

The comment is dropped; a comment that is exactly ``adopt`` is read as the flag. This refuses a
line that cannot be one at the prompt.
```
