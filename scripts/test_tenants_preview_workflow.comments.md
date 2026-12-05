# Comment narrative for `test_tenants_preview_workflow.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-8)

```text
Pin tests for .github/workflows/tenants-preview.yml, read as parsed YAML.

The workflow is the manual way to plan and apply the tenants stack. These tests hold that
it starts only by `workflow_dispatch`, that neither job can run off main, that the apply
waits in `production` behind the ungated-environment check, and that every step is the
step ci.yml's own tenants jobs run.
```
