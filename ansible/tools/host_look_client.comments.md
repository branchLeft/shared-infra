# Comments moved from `host_look_client.py`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `from __future__ import annotations`)

```text
The workflow's end of the look: ask one host for one check and print only its allowed fields.

`host-look.yml` runs this with the two choices and the secrets in the environment and nothing on
the command line. The host is looked up by name in a closed list, the target address comes from a
secret map, and the one word sent over the connection is the check name, which the look program on
the host looks up again in its own closed table. No shell is used, so nothing that is typed can
become part of a command. The look key's forced command on the host is what bounds a stolen key;
this program is the convenience in front of it, held to the same lists.

The job log is world-readable, so nothing the host or ssh printed is passed on as it came: each
line is kept only if it is a field of the check's schema in `host_look.py` with a value of its
type. Any other line (an ssh error with an address, a line a changed host program printed) is
dropped and only counted, so the log holds the fields and nothing else.
```
