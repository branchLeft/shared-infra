# Comment narrative for `test_probe_project_isolation.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 184-190)

```text
Against a literal, not `probe.marker()` itself -- the whole run
above uses `marker()` to build its own fixtures and its own
expectations, so it would stay green even if `marker()` started
translating '-' to '_' the way `token_env` correctly does. The
marker is a Console-created firewall name, unlike the env var: it
must keep the project's own hyphen, or the runbook's step 3 name
and the probe's expectation would silently diverge.
```
