# Comment narrative for `test_deploy_tooling_edge1_class.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-9)

```text
Check that edge1 plays the deploy_tooling role as class gateway, and only edge1 does.

The role takes `deploy_tooling_host_class` with no default (ANS-7). The playbook sets it in
the play's vars and the enrolment checker pins it per host in `HOST_PLAY_VARS` (R2), so the
value is stated twice by design. This test holds the playbook, the table and the host's list
in `host_roles/` to each other, so a change to one alone fails here. Other hosts may name
their own class; none may name gateway. app1 is class app with the standard policy variant,
and the same three are held to each other for it.
```
