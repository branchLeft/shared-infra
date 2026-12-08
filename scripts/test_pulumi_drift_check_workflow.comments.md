# Comment narrative for `test_pulumi_drift_check_workflow.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-6)

```text
Pin tests for .github/workflows/pulumi-drift-check.yml, read as parsed YAML.

The workflow is the nightly check that each Pulumi stack still matches main. These tests hold
that each stack's job runs in the environment of that stack's plan job in ci.yml, with exactly
that job's credentials, working directory and Pulumi CLI, in the concurrency group of that
stack's apply job and never cancelling; that nothing in it can write state, config, a resource
or an issue; that every action is pinned by a full commit id; and that the overview job reads
a stack job that gave no verdict as red. The release-records stack is the one plan job left out.
Each loosening has a test that makes it and expects it found.
```
