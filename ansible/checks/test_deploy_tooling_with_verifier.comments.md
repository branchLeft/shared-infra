# Comment narrative for `test_deploy_tooling_with_verifier.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-11)

```text
Check that a host which runs the deploy verifier also runs the deploy tooling.

The verifier checks images for the deploy wrapper, and the deploy_tooling role is the only role
that installs the wrapper and the compose template unit. A host that applies the verifier and not
the tooling gets its wrapper and unit from the hand-run installer, so a change to either reaches
it by hand, or not at all. This file holds each host's list in checks/host_roles/, and each
host's playbook, to the pair. A host is exempt only by a named entry in EXEMPT_HOSTS with its
reason, and an entry for a host that does not need it is itself a finding, so the list cannot go
stale. Each check returns the findings it made; the tests run it on the real files (none) and on
copies with one edit (the finding).
```
