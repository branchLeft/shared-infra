# Comment narrative for `test_ntfy_page_priority.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-5)

```text
ntfy v2.28.0 reads a file template's priority only from its `priority` key, so
the stack's template must carry it and the compose file must mount it over the
built-in template of the same name. The CI publish step must mount the same
directory and read the priority back from the published message, so a page
that drops to default priority fails in CI and not on the owner's phone.
```
