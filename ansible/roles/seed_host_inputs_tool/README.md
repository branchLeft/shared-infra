# seed_host_inputs_tool

Keeps the host-inputs seeding tool, `ansible/tools/seed_host_inputs.py`, installed at its one fixed
root-only path on a tenant host, so that any gated delivery replaces a stale copy.

This README is written for a maintainer who is new to the repository. It follows the order the
standard sets for a role README (ANS-14).

## What the role does, and what it does not

The role copies the tool from the signed checkout the playbook runs from to
`/usr/local/sbin/seed_host_inputs.py`, owner root, group root, mode `0700`. The owner's bootstrap
(`playbooks/bootstrap/HOST.yml`, pinned by `checks/check_enrolment.py` R12) installs the same file at
the same path with the same mode, once, on a fresh host. A host enrolled before the bootstrap did
this holds an older hand copy that a gated delivery never refreshed; with this role every delivery
replaces it. A plan runs in check mode and shows the copy as a change when the installed file
differs.

It reads no host-inputs file, sets no fact and takes no input, so it holds nothing back when
`/etc/branchleft/host-inputs.json` is missing or wrong, and it runs after the loader (`host_inputs`)
in the host's playbook. It never runs the tool and never writes the inputs file. It is applied on
the two tenant hosts, `dbt1` and `appt1`, and on no other: `edget` and the older hosts keep their
own copy by hand.

## Interface

The role has no variable a caller sets. The path, the owner and the mode are constants in
`vars/main.yml`, which outranks a play or an inventory value, and the pull route has no `-e`.
`meta/argument_specs.yml` declares no option.

No variable of this role is a secret. The tool is a program and holds none.

## Requirements

- ansible-core at the version pinned in `ansible/requirements.txt`; the role's
  `min_ansible_version` is that version and the harness checks it.
- No collections beyond `ansible.builtin`.
- Target systems: any Linux system with Python 3 and a root-owned `/usr/local/sbin`.

## What it changes on a host

- The file `/usr/local/sbin/seed_host_inputs.py`: a copy of `ansible/tools/seed_host_inputs.py`,
  root:root, `0700`. A file of another owner or mode, or with other text, is replaced.
- The directory `/etc/host-record.d` (root, `0755`) and the file `seed_host_inputs_tool.dirs` in it
  (root, `0644`), one line, `/usr/local/sbin`: the directory this role manages, declared to the host
  record program (the `host_record` role). Nothing reads it until that program runs.

No services, ports or users.

## How to test it

From the repository root, with the tools installed as `ansible/README.md` describes:

```text
python3 ansible/harness/run_harness.py ansible/roles/seed_host_inputs_tool
```

The container test plants a stale copy (other text, owned by another account, mode `0644`), runs the
role in check mode, applies it, applies it a second time (which must report no change), and requires
the installed file to be root's, mode `0700`, and byte for byte the checkout's tool.

`ansible/roles/pull_trigger/tests/unit/test_pull_trigger_look.py`
(`test_the_seeding_tool_is_looked_at_where_the_bootstrap_installs_it`) holds this role's path, mode
and owner to the bootstrap playbooks' `dest` and to the path the look declares for each host, and
requires each tenant host's playbook and role list to apply the role.

## How it is delivered

Through the gated workflow only (ANS-17). The role comes right after `host_inputs` on `dbt1` and `appt1`:
second in `checks/host_roles/dbt1.yml` and `appt1.yml` (R9), fourth in the playbooks, after the two pull roles. Both hosts show the copy in their
plan whenever the installed file differs from the commit's.

## How to change it safely

1. Change the path or the mode in `vars/main.yml` and in both bootstrap playbooks together; the
   unit test above fails when they disagree.
2. Keep the task able to run under `--check --diff`.
3. Extend `molecule/default/verify.yml` so it asserts the new outcome.
