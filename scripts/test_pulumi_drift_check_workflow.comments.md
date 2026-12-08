# Comment narrative for `test_pulumi_drift_check_workflow.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-6)

```text
Pin tests for .github/workflows/pulumi-drift-check.yml, read as parsed YAML.

The workflow is the nightly check that each Pulumi stack still matches main. These tests hold
that each stack's job runs in the environment of that stack's plan job in ci.yml, with exactly
that job's credentials, working directory and Pulumi CLI; that its concurrency group is its own,
never cancelling, and equal to no group of ci.yml, tenants-preview.yml or
tenants-state-rewrap.yml (a check in an apply's group could replace a pending apply); that it
waits for the guard job, which holds no credential and only `actions: read`; that nothing in it
can write state, config, a resource or an issue; that every action is pinned by a full commit id;
that the guard watches the apply jobs by the names ci.yml gives them; that the verdict script is
the owner's in CODEOWNERS; and that the overview job reads a stack job that gave no verdict as
red. The release-records stack is the one plan job left out. Each loosening has a test that makes
it and expects it found.
```
