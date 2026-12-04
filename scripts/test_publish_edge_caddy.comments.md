# Comment narrative for `test_publish_edge_caddy.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-8)

```text
Pin tests for publish-edge-caddy.yml: what it refuses, and that each refusal can fail.

The workflow is parsed with the strict loader from test_workflow_concurrency, never
grepped. problems() is the whole set of pins, so a mutated copy of the file can be
fed to it; the step bodies that decide a refusal are also run under bash with a fake
docker. The rules are written up in test_publish_edge_caddy.md.
```

## Block 2 (source lines 340-344)

```text
Every pin the workflow text breaks, or [] for a file that holds them all.

A missing job, step or key is a problem, never a pass. others are the other
workflows' top-level concurrency groups, as test_workflow_concurrency.others_for returns them.
```
