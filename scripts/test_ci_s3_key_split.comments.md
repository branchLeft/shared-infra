# Comment narrative for `test_ci_s3_key_split.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-7)

```text
Guard the S3 key split in ci.yml.

mail-* jobs read MAIL_S3_* secrets; hetzner-* jobs read HETZNER_S3_*. No job
may read both, so code running in one stack cannot reach the other's key.
ci.yml is read as text (stdlib only): jobs are the two-space keys under `jobs:`.
```
