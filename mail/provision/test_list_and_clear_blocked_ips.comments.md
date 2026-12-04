# Comment narrative for `test_list_and_clear_blocked_ips.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 120-125)

```text
run() turns a failed API call into one stderr line and exit status 1,
classified by what the failure says about the server: no answer (network),
an answer with an error status (HTTP), or a local problem such as a missing
file or binary. Each test fails inside the real _jmap_call by faking only
urlopen, so the Authorization header is built before the failure.
```
