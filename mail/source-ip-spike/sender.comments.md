# Comment narrative for `sender.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 4-11)

```text
It is the 20-line client of the spike. With `--source` it binds the socket to that local
address before connecting; without it the kernel chooses. The outcome line carries the
errno of a failed bind or connect, because "the address is not on this interface" is
a result the spike reports, not a crash.

With `--auth-user` and `--auth-password` it logs in first (STARTTLS is used when offered,
without verifying the certificate: the target is a throwaway server in the lab). This is
how the spike submits through Stalwart.
```
