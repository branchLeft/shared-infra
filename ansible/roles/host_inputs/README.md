# host_inputs

The one loader of a pulled host's private role inputs. A host that pulls its own
playbook has no operator and no `-e`, so a role that needs a secret or a private
address as a required argument has no way to receive it. This role reads one
root-only file that the owner places on the host, checks that the file is what the
owner left, and sets each value in it as a host fact under the name of the role
argument it feeds. The roles that follow take their inputs from those facts and
need no change.

This README is written for a maintainer who is new to the repository. It follows
the order the standard sets for a role README (ANS-14). The decision it carries out
is the owner's, option A: one root-only file per host,
written by the owner at bootstrap and edited by hand to rotate, read at run time by
one shared loader.

## What the role does, and what it does not

In this order, and each step before the first input is set:

1. Looks the host up in its row table (`host_inputs_required_by_host` in
   `vars/main.yml`) by `enrolled_host`. A host with no row is refused.
2. Checks every directory above the file (`/`, `/etc`, `/etc/branchleft`): a real
   directory, owned by uid 0, writable by neither its group nor others. A missing one is
   refused only on a host that reads a required input; a host whose inputs are all optional
   may run before its directory exists, and the role that writes the directory makes it.
3. Checks the file `/etc/branchleft/host-inputs.json`: it exists, it is a regular file
   (a link, even to a good file, and a directory are refused), owned by uid 0 and gid
   0, with mode exactly `0600`.
4. Reads it and parses it as one JSON document. A read or parse failure is a fixed
   message; the text is never shown.
5. Requires one JSON object whose keys are exactly this host's row: a key outside the
   row (the protected keys `pull_trigger_signers` and `enrolled_host` included) is
   refused, and so is a key that is missing or has no value (null, `false`, `0`, an
   empty or blank string, an empty list or object).
6. Sets one fact per key, under the name of the role argument, then drops its own
   copies of the file's text.

It never writes a file, never prints, diffs or defaults a value, and never sets a
name that is not in the row of the host it runs on. It does not create the file or
rotate a value: the owner does, as root, on the host, with `ansible/tools/seed_host_inputs.py`
(see "Bootstrap and rotation"). It does not check that a
value is right for the role that takes it; that role's own input check does.

A refusal names a path, or the name of an input from the row, and never a value. Each
starts with a code, so that a test can tell one from another:

| Code                        | Meaning                                                                |
| --------------------------- | ---------------------------------------------------------------------- |
| `host_inputs[no-host-row]`  | `enrolled_host` is undefined, or the host has no row                   |
| `host_inputs[dir]`          | a directory above the file is missing, a link, not root's, or writable |
| `host_inputs[file-missing]` | the file does not exist, and the host has a required input             |
| `host_inputs[file-mode]`    | not a regular file, not owned by root:root, or the mode is not `0600`  |
| `host_inputs[parse]`        | the file could not be read, or is not exactly one JSON document        |
| `host_inputs[shape]`        | the document is not a JSON object                                      |
| `host_inputs[unknown-key]`  | the file holds a key outside the host's row (the key is not shown)     |
| `host_inputs[missing-key]`  | an input of the row is missing or has no value (its name is given)     |

### Classes of input

`host_inputs_class_by_host` (in `vars/main.yml`) gives every input of a row one class: `shared`
(another host needs the same value, typed once per host) or `supplied` (a person or a supplier
issues it, as before). `tests/unit/test_host_input_classes.py` fails when a key has no class, and
when the shared keys are not exactly the ends of the shared pairs. Counts today: 8 shared, 50
supplied (58 keys). Every key has an escrow copy, under the owner's ruling of 18 Dec 2026;
each key's class says where its value comes from today.

### Optional inputs

`host_inputs_optional_by_host` (in `vars/main.yml`) names inputs of a host's row that the
file may leave out. Today that is `ci_jump_user` (edge1 and edget), `ntfy_pager_mx1_token` (edge1),
`mx1_abuse_page_token` (mx1), `ci_jump_spool_user` (edget), `export_bundler_controller_key` (demo1: ops1's public key, one `ssh-ed25519` line, for the restricted export account), the seven `wedding_website_app1_*` names (app1), the two `provisioning_controller_host_*_jump_user` names (ops1), `control_plane_frontdoor_problem_email` (ops1: the front door's problem-report address, one plain line; unset, no line is written), the two `mail_collector_complaints_*` names (ops1: the Sweego complaint path's receiver URL and Sweego host, set together or not at all), and nothing else. (dbt1 had two optional registry inputs until 26 Nov 2026; its image is public and pulled with no login, so the inputs and the code that read them are gone.) An
absent optional input is not set, which leaves its role's argument unset, and the play goes
on. A host whose every input in its row is optional (demo1 today, and edget, whose two inputs are
`ci_jump_user` and `ci_jump_spool_user`) runs without the file at all: no file loads as an empty set of inputs and the
run goes on. A host with one required input still stops with `host_inputs[file-missing]`. A file
that is present is checked exactly as before. One that is in the file must still hold a usable value (an empty string, null or white
space is `host_inputs[missing-key]`), and a key outside the row is refused as ever.

Why it exists: the tool that writes the file (`seed_host_inputs.py`) reaches a host only
inside a commit that a gated apply has delivered, and the gated plan runs this loader first.
An input that was required the moment its role landed stopped the plan of that very commit, so
the tool could never be delivered and the input never seeded (edge1's plan failed as exit 30,
`playbook-failed`). An input may be optional only if its role is inert without it and
refuses by itself when it is switched on without it (`ci_jump`: `ci_jump[user-missing]`). The
registry test (`checks/test_host_inputs_registry.py`) holds an optional name to be in the host's
row and declared, and not required, by a role on the host's list; the pins test of `ci_jump`
holds that role's guard and its warning.

## Interface

The role has no argument of its own ([`meta/argument_specs.yml`](meta/argument_specs.yml)
documents one entry point and no option). The host is the playbook's `enrolled_host`.
Everything else is a constant in [`vars/main.yml`](vars/main.yml): role variables
outrank every play and inventory value, and the pull route has no `-e`
(`check_enrolment` R2), so a caller cannot move the file or loosen what is asked of
it.

The file is one JSON object, for db1:

```text
{
  "db1_stack_exporter_password": "<string>",
  "db1_grants_tenants": ["<slug>", "<slug>"],
  "db1_grants_ops1_host": "<IPv4 address>"
}
```

JSON, not YAML, so that no value is coerced to another type and the file is written with
`json.dumps`, never from a value typed into a command line. For app1
the file is one JSON object of four strings, the port included (`"587"`, not `587`,
because the website role's argument is a string), and the list of deploy slots the
`deploy_slot_keys` role makes the host hold:

```text
{
  "website_app1_smtp_host": "<string>",
  "website_app1_smtp_port": "<string>",
  "website_app1_smtp_user": "<string>",
  "website_app1_smtp_password": "<string>",
  "deploy_slot_keys_slots": [
    {"stack": "<stack name>", "public_key": "<one OpenSSH public key>", "adopt_existing": false}
  ]
}
```

`deploy_slot_keys_slots` must hold at least one slot, because this loader counts an empty
list as no value (`host_inputs[missing-key]`) and stops the whole pull, the website role
included. The role's own rule that an empty list means "not declared" never comes into play on
this route. A slot is exactly the argument spec of `deploy_slot_keys`: `stack` and `public_key`
are required, and `adopt_existing` is a JSON boolean that must be `true` only for a stack the
host already runs.

For edge1 the file is one JSON object of thirteen keys, each the name of an argument
of `monitoring_stack` (seven), `ntfy_pager` (five) or `ci_jump` (one, `ci_jump_user`, the CI
jump account's name, which is held out of the repository and every log). The fifth `ntfy_pager`
key, `ntfy_pager_mx1_token`, is the publish-only token of the mail host; it is optional, and
without it the ntfy server config carries no grant for the mail host. The values must equal
what is live on the host now, or the first apply rewrites `monitoring.env` and `ntfy-pager.env`
with others. `ci_jump_user` is not read from a live file: the owner types it once, hidden, with
`seed_host_inputs.py --host edge1 --set ci_jump_user` (see `ansible/tools/README.md`); the mail
host's token is placed the same way with `--set ntfy_pager_mx1_token`. Both are optional
inputs (above): until they are seeded the file holds eleven keys, the plan and the apply go on,
and the roles stay inert. Seeded, the file is:

```text
{
  "monitoring_stack_smtp_username": "<string>",
  "monitoring_stack_smtp_password": "<string>",
  "monitoring_stack_healthchecks_ping_url": "<string>",
  "monitoring_stack_alert_recipient_email": "<string>",
  "monitoring_stack_mailhost_ping_url": "<string>",
  "monitoring_stack_grafana_admin_password": "<string>",
  "monitoring_stack_snds_data_url": "<string>",
  "ntfy_pager_pager_token": "<string>",
  "ntfy_pager_watcher_token": "<string>",
  "ntfy_pager_owner_password_hash": "<string>",
  "ntfy_pager_machine_password_hash": "<string>",
  "ntfy_pager_mx1_token": "<string>",
  "ci_jump_user": "<string>"
}
```

For mx1 the file is one JSON object of one key, `mx1_abuse_page_token`, the token that lets the
mail host publish to the abuse topic of the pager and nothing else. It is an optional input: the
file itself must exist (a run stops with `host_inputs[file-missing]` until the owner has seeded
it, with `seed_host_inputs.py --host mx1`), but a file without the key lets the plan and the
apply go on, and the `mx1_abuse_page` role leaves its timer off.

For ops1 the file is one JSON object of twenty keys, each the name of a required argument of
`backup_worker` (ten) or `backup_restore` (ten). `backup_worker_tenants` is a list; the rest
are strings:

```text
{
  "backup_worker_db_host": "<string>",
  "backup_worker_db_user": "<string>",
  "backup_worker_db_password": "<string>",
  "backup_worker_db_ca_pem": "<string>",
  "backup_worker_bucket": "<string>",
  "backup_worker_s3_endpoint": "<string>",
  "backup_worker_s3_region": "<string>",
  "backup_worker_s3_access_key_id": "<string>",
  "backup_worker_s3_secret_access_key": "<string>",
  "backup_worker_tenants": [{"slug": "<slug>", "recipient": "<public key>"}],
  "backup_restore_state_copy_recipient": "<string>",
  "backup_restore_state_copy_dest_access_key_id": "<string>",
  "backup_restore_state_copy_estate_bucket": "<string>",
  "backup_restore_state_copy_estate_endpoint": "<string>",
  "backup_restore_state_copy_estate_region": "<string>",
  "backup_restore_state_copy_estate_access_key_id": "<string>",
  "backup_restore_state_copy_tenant_bucket": "<string>",
  "backup_restore_state_copy_tenant_endpoint": "<string>",
  "backup_restore_state_copy_tenant_region": "<string>",
  "backup_restore_state_copy_tenant_access_key_id": "<string>"
}
```

A value
is set exactly as the file gave it: a string stays a string, a list stays a list, and
braces or `{%` in a string are not evaluated a second time.

ops1's file may also hold three optional keys, `provisioning_controller_host_edge1_jump_user`,
`provisioning_controller_host_edget_jump_user` (the names of the two jump accounts the provisioning
controller logs in as) and `provisioning_controller_host_demo_tenant_owner_email` (the address of the
person who owns the demo tenant's Ghost, which the controller's secrets file carries). They are optional: a file without them is complete, and the controller's role
stays unconfigured. They are never in the repository or in a log. The owner adds each once with
`seed_host_inputs.py --host ops1 --set KEY` (see `ansible/tools/README.md`), and the role that takes
them delivers the value at the next gated apply.

ops1's file may also hold the optional `control_plane_trial_invitees`: the addresses invited to try the platform, separated by
commas, which `control_plane` adds to the front door's account list and the trial mail list.

## Requirements

- ansible-core at the version pinned in `ansible/requirements.txt`; the role's
  `min_ansible_version` is that version and the harness checks it.
- No collection beyond `ansible.builtin`.
- Target: any Linux host with Python 3, run as root.
- A row for the host in `vars/main.yml`, the host's entry in `checks/host_roles.yml`
  listing `host_inputs`, and the loader as the first role after the two pull roles in
  the host's playbook (`check_enrolment` R11).

## What it changes on a host

Nothing. It reads one file and sets facts in memory for the run. No file, package,
service, user or port is touched.

## How to test it

From the repository root, with the tools installed as `ansible/README.md` describes:

```text
python3 ansible/harness/run_harness.py ansible/roles/host_inputs
```

The container test places the file as the owner does, runs the role, then runs it once
for each state it must refuse (about fifty: a missing file, a file of another owner or
group, modes 0640, 0644, 0400, 0700 and 0666, a link to a good file, a directory in the
file's place, a group-writable or missing directory above, empty and malformed text, a
JSON array, an unknown or protected key, each key missing or empty, a host with no row)
and requires each to stop with its own code, to have set no input, and to hold no
value from the file in its message. It then reads the log of the whole scenario, at
verbosity 3, and fails if any value from the file is in it.
`checks/test_host_inputs_registry.py` holds the role's three tables to each other and
checks the structure of its tasks (nothing can be skipped, every task that touches the
content hides its result, every check precedes the first input).

## How it is delivered

It is applied by the host's pulled playbook (ANS-17), after the two pull roles, and by
nothing else. The playbooks of edge1, edget, ops1, db1, app1 and mx1 apply it. On edget (edge-t)
its two inputs are `ci_jump_user` and `ci_jump_spool_user`, the names of the two jump accounts of
the `ci_jump` role, both optional. That makes edget's run go on whether or not the owner has placed
`/etc/branchleft/host-inputs.json` (root:root, `0600`, the keys above), and the `ci_jump` role stays
inert until the owner seeds it. db1 also needs its signer in
`ansible/trust/db1.yml` before any pull runs. On app1 the file holds the four SMTP keys above
and `deploy_slot_keys_slots` with at least one slot; until a slot is there the run stops with
`host_inputs[missing-key]`. The tool places it: `seed_host_inputs.py --host app1`
reads the four keys from the `website.env` that the website role's env file holds (the same four
`CONTACT_SMTP_*` lines), so the values equal what is live, and it takes the slots at a hidden
prompt, one line each (`stack public_key [adopt]`), so the public keys are never typed into a
command line or committed.

## Bootstrap and rotation

The owner places the file once, on the host, as root: one JSON object whose keys are exactly
the names in the host's row in `vars/main.yml`, owned by root:root with mode `0600`, in
directories only root can write. The role never writes it. For edge1, edget, ops1 and app1 the writer is
`ansible/tools/seed_host_inputs.py --host edge1` (or `edget`, `ops1`, `app1` or `mx1`), which:

- takes each key's value from the live file the hand install wrote (its one table of
  key-to-file is held by a test to this row and to the roles that write those files), so the
  values equal what is live and the first apply changes nothing;
- asks a hidden prompt only for a key it cannot find live, and writes nothing at all if any key
  is still missing;
- writes the file in one atomic step, refuses to overwrite an existing file unless `--replace`,
  and prints key names only, never a value.

db1 is not seeded by the tool: its file exists already and there is no live file to read, so it is
written with `json.dumps` from values read into the shell, never typed into a command line.

To rotate one value, `seed_host_inputs.py --host H --set KEY` asks for the new value at a hidden
prompt and changes that key only. It writes a new file beside the old one, renames it over the old
one, then reads the result back. If the read-back fails, the tool prints "inspect it" and exits
non-zero; the new file stays in place and the old one is not restored. The loader refuses a file
that is not regular `root:root` 0600, is not one JSON object, or whose keys are not exactly the
row's; it does not check values, so the owner inspects the file after a failed read-back. The
next pull reads it, and the role that takes the input delivers it at the next gated apply. Do
not run the fill step again (`--replace`) between a `--set` and the apply that delivers it: it
fills from the live files, which still hold the old value. After the first apply of a commit that
holds the tool, it is at `/var/lib/pull-trigger/current/ansible/tools/seed_host_inputs.py` on the
host; before that, the pull request that adds the tool carries the step that copies it there.

A run on a host with a required input, before the file exists, stops at
`host_inputs[file-missing]`, which is how the first pull proves the file is in place before the
roles that need it run. A host whose every input is optional (demo1, edget) does not stop there.

## How to change it safely

1. A new host, or a new input for a host, is one edit to its row in `vars/main.yml`, one
   line in the literal keys of the "Set each input" task, and the host's entries in
   `checks/host_roles.yml` and its playbook. The registry test fails when they disagree.
   The name must be a required argument of a role on the host's list with no default, unless it
   is listed in `host_inputs_optional_by_host` (see "Optional inputs"): then the role must declare
   it, must not require it, and must refuse by itself when its switch is on and it is absent.
2. Never template a key, never loop the task that sets the inputs, and never add a `when`,
   `ignore_errors` or `failed_when` to any task: a templated key is refused by
   `check_enrolment` R6, set_fact of a whole templated mapping sets nothing and does not
   fail, and the registry test fails on the others.
3. Every task that reads or sets a value keeps `no_log: true` and `diff: false`. A message
   names a path or a name from the row and never a value.
4. This directory is the owner's alone in `.github/CODEOWNERS`: every host's private values
   pass through it as root, and a check that fails open here exposes them all.

## Known limits

- Whoever lands a malicious signed commit gets root on the host and can read any file on
  it, this one included. This option does not change that; the pull's signer list does.
- POSIX ACLs are not inspected. The check is mode `0600` exactly, owner and group root,
  in directories only root can write.
- Between the check of the file and its read, root could swap it; no one else can, because
  every directory above it is root's and closed.
- The facts the loader sets stay in memory for the rest of the play. A later task that
  handles one must keep its own `no_log`.
- An input that is `false` or `0` is refused as empty. The inputs this role carries are
  strings and lists of strings, so none is.
