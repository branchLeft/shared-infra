# Comment narrative for `test_host_inputs_registry.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-9)

```text
Tests that the host_inputs loader, its per-host rows and the host role lists agree.

The rows in the role's vars/main.yml, the literal keys of its one set_fact task and the
host's list in checks/host_roles/HOST.yml must say the same thing. A name in a row must be a
required argument, with no default (ANS-16), of a role on that host's list, and a host with
a row must apply the loader. The role's tasks are held to structure too: nothing skippable,
content-touching tasks hidden, every check before the first input is set. Each mutation
edits a small copy of the tree and must produce its own finding.
```

## Block 2 (source lines 382-388)

```text
The order is the point: the loader sets the four SMTP facts the website role requires and
the slots the slot-keys role requires, so both must follow it, and all must follow the
two pull roles (check_enrolment R11). The host baseline installs Docker, which the
website role needs, so it too sits before the role. The deploy tooling goes before the
slot keys: the slot program needs the wrapper the tooling installs. The host applier
(promote_host) follows the slot keys, because it hands each move to that wrapper. The
export bundler follows, then the node exporter, last of all.
```
