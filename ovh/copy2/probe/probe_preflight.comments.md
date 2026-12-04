# Comment narrative for `probe_preflight.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-7)

```text
`up` runs this before Pulumi touches anything. The OVH provider wraps a failed
role read without its HTTP status, so a refused read would only say "calling
Get". This module makes the same two calls the provider makes, token first and
then `GET /cloud/project/<id>/role`, and reports the status in plain words.
Nothing is created: it is a read. Offline tests pass a fake `Send`.
```
