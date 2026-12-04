# Comment narrative for `check_role_imports.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-15)

```text
Check that no role imports another role except as a capability role (ANS-12).

A role under ansible/roles or ansible/patterns may not apply, import or depend on another
role, with one exception: it may include (include_role) a capability role, a role that
declares its inputs in meta/argument_specs.yml, is given every input, owns no service and
restarts nothing, and whose README names the roles that call it. Any other composition is in
a playbook. The molecule/ directories are playbooks and may name roles. The check reads the
literal keys of tasks/, handlers/ and meta/; a role loaded through a templated name is not
seen, and a templated include_role name is refused.

The inputs are the task's own ``vars`` keyword beside include_role; a ``vars`` inside the
include_role mapping, or on an enclosing block, is refused. "Restarts" is read from notify and
service-module tasks only: a restart through command, shell or a Compose tool is review only.
Review only, not checked here: that a capability role writes only the paths its inputs name.
```

## Block 2 (source lines 103-107)

```text
    Return why an include_role is refused, or None when it names a capability role fully.

    The inputs are the task's own ``vars`` keyword, beside ``include_role``: Ansible rejects a
    ``vars`` inside the include_role mapping. A ``vars`` on an enclosing block is not counted.
```
