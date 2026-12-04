# Comment narrative for `test_deploy_tooling_internal_class.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-9)

```text
Checks that the deploy_tooling role's class internal gets the gateway's files, not the policy.

Class internal is a third host class beside app and gateway. It installs what the hand-run
deploy-tooling script installs on a host with no DOCKER-USER policy program: the wrapper, the
template unit, the directories and the sudoers read. It never gets the policy program, its unit
or the firewall read-back. The directories and the sudoers read are not gated by class at all,
so every class reads the drop-in and none writes it. Each check returns the problems it found;
the tests run it on the real role (no problems) and on the role with one edit (the problem).
```
