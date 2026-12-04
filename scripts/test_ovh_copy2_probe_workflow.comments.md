# Comment narrative for `test_ovh_copy2_probe_workflow.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-7)

```text
Pin tests for the OVHcloud lock-probe workflow.

The workflow creates paid cloud resources with a service-account secret, so its
shape is the control: dispatch-only, held by a protected environment, secrets in
three steps and no more, and a destroy step that runs on every outcome. The
rule narrative is in ovh/copy2/probe/README.md.
```
