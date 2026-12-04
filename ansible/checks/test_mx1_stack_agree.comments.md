# Comment narrative for `test_mx1_stack_agree.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-11)

```text
The role places the mail host's resolver drop-in, its DNSBL cron entry, the shim's environment
file and the two Compose projects. Each of those is also written by a hand script under
mail/provision until the role is applied, so every copy stays and this test holds the two in step
(the cross-role references are not allowed, ANS-12, but a role may not drift from the script that
it replaces either). It also holds the audit: every host file a container reads, in either
compose file, has a row in mx1_stack_container_inputs that says what a change to it must do, and
every row names something a compose file holds. A compose file that gains a bind mount, an
env_file or a ${VAR} without a row fails here, so a new input cannot be added without deciding it
(the Caddyfile that never restarted Caddy was exactly such an input).
```

## Block 2 (source lines 300-303)

```text
Compose says nothing about whether a bind mount is a file or a directory, so the row's kind is
the only statement of it. The role's own tasks are the other statement: a path a task makes
with state: directory is a directory, and a path a copy or template writes is a file. A path no
task names is left out, and the audit makes no claim about it.
```

## Block 3 (source lines 339-340)

```text
A bind_file must be a file the role writes and a bind_dir a directory the role makes. A single
file mounted under a bind_dir label is therefore red, as is a directory under a bind_file label.
```

## Block 4 (source lines 416-418)

```text
The two read one table, and each renders every contract in it. Both are compared contract by
contract, so a drift in one environment line, or in the table the role was handed, is named,
and so is a digest pinned in shim-compose.yml that either renderer would refuse.
```
