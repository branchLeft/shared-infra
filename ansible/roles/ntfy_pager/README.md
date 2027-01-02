# ntfy_pager

This role is the part of the ntfy pager install that runs on the edge host: it
writes the four ntfy credential lines into its own secrets file and
delivers the Alertmanager renderer that the monitoring stack's unit runs before
it starts. It restarts nothing. It ports sections 2 and 3 of the install
runbook, `ntfy-pager-install-runbook.md` in the private docs repository, into a
role a maintainer can read and rerun. The runbook's other sections (the
credentials, the edge site block, the DNS record, the phone, the test messages)
are not in this role.

This README is written for a maintainer who is new to the repository. It
follows the order the standard sets for a role README (ANS-14).

## What the role does, and what it does not

1. It creates `/etc/branchleft` and `/etc/branchleft/ntfy-pager.env` when they
   are absent, closed to `root:root` mode `0600` before any value is written,
   and then writes one line per key, `NTFY_PAGER_TOKEN`, `NTFY_WATCHER_TOKEN`,
   `NTFY_OWNER_PASSWORD_HASH` and `NTFY_MACHINE_PASSWORD_HASH`, with the values
   the caller gives. A fifth line, `NTFY_MX1_TOKEN`, is the mail host's
   publish-only token. It is the token of the pager's `mx1` machine user, whose only
   grant is write-only on the abuse topic (`hetzner/monitoring/stack/ntfy/server.yml.tmpl`,
   `auth-access` and `auth-tokens`). The server reads the value from its own config,
   so the value is made by whoever gives it to this role. Its form is `tk_` plus 29
   lowercase letters or digits, 32 characters in all (`hetzner/monitoring/stack/render_alertmanager_config.py`,
   `NTFY_TOKEN_PATTERN`). The role checks only that the value is one line; the form is
   checked by the renderer at render time. A malformed value, or one equal to another
   token, does not stop the pager: the renderer drops that one line from the rendered
   config and names `NTFY_MX1_TOKEN` on standard error, so the mail host can then
   publish nothing (`hetzner/monitoring/stack/render_alertmanager_config.md`, "The mail
   host's publish token is optional"). An absent value drops the line too, and nothing
   is printed for it. The line is written when the optional input
   `ntfy_pager_mx1_token` is given and removed when it is not, so a token that is
   no longer supplied stops being a grant. Any other line in the file is left in place. The file is
   this role's alone: `/etc/branchleft/monitoring.env` is written by
   `monitoring_stack`, and no two roles write one path
   (`ansible/checks/check_role_paths.py`). The monitoring unit's drop-in loads
   both files.
2. It creates the project directory `/opt/branchleft/monitoring` and copies one
   file into it, `render_alertmanager_config.py`, owned by root with mode `0644`.
   The unit's drop-in runs that renderer before the stack starts, and this role
   is its single delivery owner.

It does not write a credential it was not given: there is no default for any of
the four values, and the role never reads, generates or stores one. It does not
install the unit's drop-in, deliver the stack's other eight files, render a
template, delete a file, change the network, or restart or start anything.

### Order

`ntfy_pager` runs first, and `monitoring_stack` second. `ansible/playbooks/edge1.yml`
runs both, in that order, after `edge_stack` and `exporters_and_collectors`, with
`monitoring_stack` last. The order is held by the playbook, by
`test_check_host_roles` and by the pair of tests below. The four inputs come from
the `host_inputs` loader's edge1 row.

- This role creates its secrets file when it is absent. `monitoring_stack`
  creates the directory with the same owner, group and mode, so whichever runs
  first creates it and the second changes nothing; the file is this role's alone.
  The order is therefore not needed to get the file; it is needed so that the
  file `monitoring_stack` hashes already holds the four `NTFY_` lines, and so that
  the renderer is on the host before a restart.
- `monitoring_stack` decides every restart of the monitoring unit. It hashes this
  role's secrets file (read only, never written by it) and the renderer this role
  delivers, so a changed `NTFY_` line or a changed renderer restarts the unit on
  that role's next run. This role has no handler and no restart task.

`ansible/checks/test_monitoring_single_home.py` holds the split: it fails if this
role lists one of the stack's eight files, or if any role other than
`monitoring_stack` names the monitoring unit.

### How it relates to the patterns

The role follows the recipes of two patterns in `ansible/patterns/`, and does not
call them (a pattern is a recipe, not a library; ANS-12 keeps composition in
playbooks):

- `files_and_units`: explicit owner, group and mode on every file and directory.
  The unit and its restart are `monitoring_stack`'s.
- `secrets_and_no_log`: the values are inputs that have no default, every task
  that handles a value sets `no_log: true` and `diff: false`, and no value is
  printed or registered.

## Interface

[`meta/argument_specs.yml`](meta/argument_specs.yml) declares the variables. The
role has four required inputs, which have no default, and one optional input:

| Variable                           | Default        | Meaning                                                                |
| ---------------------------------- | -------------- | ---------------------------------------------------------------------- |
| `ntfy_pager_pager_token`           | none, required | The value of `NTFY_PAGER_TOKEN` (`no_log`)                             |
| `ntfy_pager_watcher_token`         | none, required | The value of `NTFY_WATCHER_TOKEN` (`no_log`)                           |
| `ntfy_pager_owner_password_hash`   | none, required | The value of `NTFY_OWNER_PASSWORD_HASH` (`no_log`)                     |
| `ntfy_pager_machine_password_hash` | none, required | The value of `NTFY_MACHINE_PASSWORD_HASH` (`no_log`)                   |
| `ntfy_pager_mx1_token`             | none, optional | The value of `NTFY_MX1_TOKEN` (`no_log`), or none or empty for no line |

When host_age_identity judged the sealed entry `ntfy-pager-mx1-token` ok in this run (edge1, once the owner seals it), that value is used in place of the input above. Until then the input stays the source. Test: `tests/unit/test_mx1_sealed_route.py`.

`vars/main.yml` holds the constants: the one file the role delivers, the project
directory it goes into (`ntfy_pager_project_dir`, `/opt/branchleft/monitoring`),
the four key names, and the path of the pager's secrets file
(`ntfy_pager_env_file`, `/etc/branchleft/ntfy-pager.env`). They are not inputs.
Both paths are constants because the unit reads what `monitoring_stack`
fingerprints. A caller that moved the secrets file would send rotated credentials
to a file no restart looks at. A caller that moved the project directory would put
a new renderer where the unit does not run it, while `monitoring_stack` went on
hashing the old one at its own constant path: the fingerprint would not change,
and the stale renderer would stay in use with no signal. Inventory and play
variables override a default but not a value in `vars/`. The `monitoring_stack` scenario asserts that the two
roles' copies of each path are equal to each other and to the unit template, and
this role's scenario asserts that a play variable does not move the renderer. A
role parameter or an extra variable still outranks `vars/`: the constant stops an
inventory or play value, which is the realistic way a path gets moved, and nothing
stops a caller who passes a role parameter on purpose.

Each of the four values must be a non-empty single line. The role checks that
before it writes anything, and refuses an empty value, a value of spaces only, or
one with a line break, naming the key and never the value.

### Where the four values come from

The values are not in this repository, not in a playbook, and not in a test. The
`host_inputs` loader sets them from the host's root-only file, and the role must not
be given a default for them.

### Making the value of NTFY_MX1_TOKEN

The value is made by the person who gives it, once, with the two blocks below. No
command runs on the ntfy server: the server reads the value from its own config.
The first block makes the value in a shell variable and prints only its length; it
does not print the value. The printed line must be `32`.

```sh
NTFY_MX1_TOKEN="tk_$(LC_ALL=C tr -dc 'a-z0-9' < /dev/urandom | head -c 29)" && echo ${#NTFY_MX1_TOKEN}
```

The second block copies the value to the clipboard without printing it, then clears
the variable. `pbcopy` is the macOS clipboard command: the blocks are written for a Mac.
Save the value at once: nothing else keeps it. The same value is the one typed at the
hidden prompt on edge1 and on mx1, as `ansible/tools/README.md` describes. Once it is
saved and typed, copy something else, so the value does not stay on the clipboard.

```sh
printf %s "$NTFY_MX1_TOKEN" | pbcopy && unset NTFY_MX1_TOKEN
```

## Requirements

- ansible-core at the version pinned in `ansible/requirements.txt`; `min_ansible_version`
  is that version and the harness checks it.
- No collections beyond `ansible.builtin`.
- Target: Debian 13 with Python 3 and systemd. The role runs as root.
- The renderer comes from this repository through the link in `files/`, so the
  role must run from a checkout of the whole repository, as the gated pull provides.

## What it changes on a host

- `/etc/branchleft` (`root:root`, mode `0755`) and `/etc/branchleft/ntfy-pager.env`,
  created if absent (`root:root`, mode `0600`, with the access and modification
  times preserved so a second run changes nothing). The four `NTFY_` lines are
  replaced in place or added at the end; every other line is kept.
- `/opt/branchleft/monitoring` (`root:root`, mode `0755`), holding
  `render_alertmanager_config.py` (`root:root`, mode `0644`), copied from the
  repository.
- No unit is started, stopped or restarted, and no drop-in is installed.

## Where this differs from the runbook, and why

Each difference is a choice the runbook's shell made that this role does not copy.

- **The credential lines are written one key at a time with `lineinfile`.** The
  runbook removed every `NTFY_` line with `grep -v`, appended four, and checked the
  count with `grep -c`. A `lineinfile` per key keeps the other keys of the file in
  place, is idempotent, and does not write a temporary copy of the whole file. The
  count check moved to the test: `verify.yml` checks each key once.
- **The file is closed before the values are written.** The runbook wrote to a
  temporary file under `umask 077` and then moved it. The role sets the owner and
  mode first, so no value is written to a file that is wider.
- **Only the renderer is delivered, not the stack.** The runbook synced the whole
  stack. The stack's eight other files are `monitoring_stack`'s, which does not
  delete either: a deletion needs its own decision (see the named limits).
- **The unit is not restarted here.** The runbook restarted it each time.
  `monitoring_stack` restarts it by fingerprint, so a change of a `NTFY_` line or
  of the renderer reaches the unit on that role's next run, and a second run with
  no change restarts nothing.
- **The runbook's post-restart journal check is not carried over.** Section 3 of
  the runbook greps the unit's journal for the line "ntfy pager is DISABLED" after
  the restart and expects no match. This role restarts nothing, so it has no
  restart to check; `monitoring_stack` reads the unit back as active before it
  records a restart, and does not read the journal text.

## One home for the stack

`files/stack` is a link to `hetzner/monitoring/stack`, the same link the
`monitoring_stack` role uses, so the role holds no copy of the file. The list in
`vars/main.yml` is one entry, `render_alertmanager_config.py`, because the unit's
`ExecStartPre` runs it: the unit rewrites `alertmanager.yml` and the ntfy
`server.yml` from the `NTFY_` values this role writes. The renderer is the ninth
file in that directory; the eight others are `monitoring_stack`'s alone.

Three files of the stack are left out of this role: `render_alertmanager_config.md`,
the notes beside the renderer, which nothing on the host runs;
`snds/collect_snds_metrics.py`, which the `snds-collector` timer runs and which
belongs to the exporters and collectors work; and the eight files above.

## How to test it

From the repository root, with the tools installed as `ansible/README.md`
describes (Docker running locally, Python 3.12 or later):

```text
python3 -m venv .venv
# Install the lock with the one recipe: ansible/README.md, "Install, and install with no network".
.venv/bin/python ansible/harness/run_harness.py ansible/roles/ntfy_pager
.venv/bin/python -m unittest discover -s ansible/checks
```

The harness lints the role and runs `molecule/default/` on one systemd container
(the same Debian 13 image and settings as `monitoring_stack`). It removes its
container when it finishes and never touches a host.

What each part of the scenario does:

- `prepare.yml` writes an earlier pager secrets file (an old `NTFY_PAGER_TOKEN`
  and an `UNOWNED_KEY` line the role must keep, in mode `0644`), writes
  `monitoring.env` as `monitoring_stack` leaves it (mode `0644`, with an old
  `NTFY_` line the role must not touch) and creates the project directory. It installs no unit: this role touches none.
- `converge.yml` applies the role with four literal sentinel values. They are test
  strings, not credentials, and are literals so a second converge writes the same
  lines.
- `idempotence`: a second converge reports zero changed tasks.
- `converge.yml` ends with a harmless command given a canary argument, with no
  `no_log`. It is the control of the log scan.
- `molecule.yml` writes the Ansible log of the run to the scenario's directory at
  verbosity 3, so a task's arguments are in it.
- `verify.yml`: each `NTFY_` key holds its sentinel once, the other key is kept
  (the file is read under `no_log` and no value is printed); the file is `root:root`
  `0600`; `monitoring.env` is exactly as `prepare.yml` left it (mode and lines);
  the renderer is `root:root` `0644` and equal to its source through the
  role's link, the source read on the controller; the project directory holds
  exactly the one renderer, a literal list in the test (it is not derived from
  `ntfy_pager_files`, so a file added to that list is noticed); the log holds the
  canary and the role's task name, and holds none of the four sentinel values. Four
  sets of inputs, each with one bad value in a different input (an empty pager
  token, a watcher token of spaces, an owner hash and a machine hash with a second
  line), are each refused with the file still holding the converge's four lines
  and no second line in it. A first play applies the role with a play variable
  that names another project directory: the other directory must not exist and the
  renderer must stay where it was, because the path is a constant. The
  log scan is the proof that `no_log` is on the tasks that handle a value:
  removing it from the task that writes the lines makes the scan fail.
- `check-fresh`, `check-configured` and `molecule-check` run the role under
  `--check --diff` against the fresh and the configured container.

Three sabotage rows are named for this scenario, each run in a fresh container with
the edit reverted afterwards: the secrets-file task given mode `0644` fails `verify`
at "Assert the secrets file is owned by root and closed to everyone else", a second
stack file (`compose.yml`) added to `ntfy_pager_files` fails `verify` at "Assert the
project directory holds the renderer and nothing else", and `ntfy_pager_project_dir`
moved back from `vars/main.yml` to `defaults/main.yml` fails `verify` at "Assert a
play variable did not move the project directory". The record of a particular
head is in the pull request body. The seam with
`monitoring_stack` is tested in that role's scenario, which runs this role.

## Named limits

- **Real Compose and a real host are not exercised.** The test never starts the
  stack, never runs the renderer and never reaches ntfy. The first live apply is
  the proof (ANS-17).
- **A removed stack file stays on the host.** There is no delete.
- **Other `NTFY_` keys are not removed.** The runbook removed every `NTFY_` line;
  this role removes none. A key of another name left in the file by an earlier
  release stays until someone removes it.
- **The values are checked for emptiness and line breaks, not for content.** Each
  must be a non-empty single line; beyond that the role writes what it is given.
  The shell-quoting characters of a raw value are not checked (accepted, as in
  `monitoring_stack`).
- **A silent skip passes.** The line task is skipped in check mode when the file
  does not exist yet, because there is nothing to edit; the harness does not see
  that, and review does.
- **The image is the third-party Debian 13 systemd base the `files_and_units`
  pattern records, trusted by digest; nothing here bumps it.**

## How it is delivered

Only the gated workflow applies this role, against `main`, after the approval of
its protected environment (ANS-17). A plan job shows the host's diff in check mode
first; after approval the host pulls that exact commit and applies it, and a
second run must report zero changes. Nothing is applied from a laptop.

## How to change it safely

1. To change the renderer, change `hetzner/monitoring/stack/render_alertmanager_config.py`.
   Do not add one of the stack's eight other files to `ntfy_pager_files`: the test in
   `ansible/checks` fails, because `monitoring_stack` is their one home.
2. Keep every task able to run under `--check --diff`, the modes explicit, and every
   task that handles a value under `no_log: true`.
3. If a task reports changed on a second run, fix the task with a module,
   `changed_when`, `creates` or `removes`. Never weaken the idempotence step.
4. Run the test command above before opening a pull request.
