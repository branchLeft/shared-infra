# Comment narrative for `test_publish_hetzner_host.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-7)

```text
Pin tests for publish-hetzner-host.yml: it attests the tarball it publishes, and holds no more than that needs.

The workflow is parsed with the strict loader from test_workflow_concurrency, never
grepped, except the one `uses:` line, whose version comment a parser drops.
problems() is the whole set of pins, so a damaged copy of the file can be fed to
it. The rules are written up in test_publish_hetzner_host.md.
```
