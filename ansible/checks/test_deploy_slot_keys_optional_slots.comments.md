# Comment narrative for `test_deploy_slot_keys_optional_slots.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-9)

```text
deploy_slot_keys_slots is optional: undefined installs the program and never revokes.

A host that is not given a slot list (appt1 holds the slot program for tenant_entry's key step,
and has no list of its own) must install the program and skip the reconcile. The skip is the
reconcile task's `when`, so these tests evaluate that expression with Jinja2, the engine Ansible
uses for `when`, for an undefined list, a declared one, and a sabotaged copy in which undefined
means an empty list. The sabotage must make the same assertion fail, or the assertion proves
nothing.
```
