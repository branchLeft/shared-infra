# Comment narrative for `test_branchleft_deploy_digest_exemption.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 4-7, module docstring body)

```text
See branchleft_deploy.md, "UNATTESTED_STACK_DIGESTS". The exemption lets one stack
redeploy one exact image digest with no attestation check, and nothing else. The
last class is the guard that ends it: once ops1's control plane pin names any
other digest, the entry must go in the same change.
```
