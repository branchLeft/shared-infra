# Comment narrative for `test_deploy_tooling_single_owner.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-12)

```text
Check that the deploy_tooling role is the single owner of the programs it installs.

The programs each have one home in `hetzner/provision/` and one installing role. Another role
is a second writer of the same host files if it links to or copies a program, reads one from its
home (by path, file name or variable), or names a path this role installs under any key, in a
free-form string, a shell string or an argument list. A playbook is read as a role's code is.
A command that only runs the wrapper is not a write and is not found. The README's named
limits say what these checks cannot see. One role is allowed for now, and only for the policy
program and its unit: it is retired by its own follow-up after this role has run on the host.
demo1_build is allowed to read and name the compose template unit, and nothing else of the
owner's, as ALLOWED_SECOND_OWNER_PROGRAMS says; it is still refused a copy or a link of it.
tenant_mail_spool may give the policy unit's bare name to systemd, as ALLOWED_UNIT_NAMES says;
it is still refused the unit's path, a copy and a link.
```

## Block 2 (source lines 122-127)

```text
Return the variables a role's code can see, as far as they load: shared, then its own.

Every YAML file under the role's `defaults/` and `vars/` is read, at any depth, not only
`main.yml`: a file there is loaded by `include_vars` or `vars_files`, so a path set in
`vars/other.yml` is as much the role's as one in `vars/main.yml`.
```

## Block 3 (source lines 175-181)

```text
Return ``text`` with every path-shaped word written in its one normal spelling.

`/usr/local//sbin/x` and `/usr/local/./sbin/x` name the same file as `/usr/local/sbin/x`,
so a path is compared only after `posixpath.normpath`. A word is a run of characters a path
is made of that holds a slash, wherever it sits in the string (a `dest=...` or a shell
string included).
```

## Block 4 (source lines 186-192)

```text
Say whether a string names an install path.

The value of a `name` key is a task's label unless it is the path alone (the file module
takes `name` for `path`). Anywhere else the path is looked for inside the string, so a
free-form `dest=...`, a shell string and an argument all count, and a longer name that only
begins with the path does not.
```
