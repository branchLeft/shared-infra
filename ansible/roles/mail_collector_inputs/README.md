# mail_collector_inputs

This role makes the input file of the mail collector on `ops1` from two sealed files, once a host is
listed in the owner's list, then checks that file and the directory of descriptors the collector
drains from, and stops the run if either is wrong. It returns no value. In a plan it opens no sealed
file and writes nothing. It exists so that the collector is never started with a real
dead-man's-switch URL and no host to drain, which would withhold every ping and page, and so that a
credential file with the wrong owner, mode or shape is found in the plan the owner approves and not
at the first start.

This README is written for a maintainer who is new to the repository. It follows the order the
standard sets for a role README (ANS-14).

## What the role does, and what it does not

The role runs one read-only module, `mail_collector_inputs_check`, and acts on what it returns:

0. With a host listed, it first makes the input file's directory and the descriptor directory with the
   owner and mode the collector's role gives them, unless either is a link, and then:
   - both sealed files `/etc/branchleft/sealed/collector-smtp-password` and
     `/etc/branchleft/sealed/collector-heartbeat-url` are read. Each must be a plain root file with mode
     0600 and one name, hold one line (its end taken off) that is not empty, and pass the value shape
     (the URL the plain ping address);
   - the input file is written from them, by a rename from a temporary file with mode 0600, and is
     left alone when its content is already the same;
   - an input file that is not a plain root file is refused and never replaced.
   - **Held** codes, for a sealed file that is missing or bad, are `sealed-missing:<names>`,
     `sealed-file:<name>` (not a plain root file, or a link) and `sealed-value:<name>` (empty, more than
     one line, or the wrong shape). A held run writes nothing and leaves an existing input file exactly
     as it is. The play does not stop for them; the role says in one line which codes held it. The codes
     name a file, never its content.
   - **Problems** stop the run: the input file or its directory is a link or not the owner's, a line is
     malformed, or a key is missing or of the wrong shape.
     0a. With no host listed, it reads the sealed files and removes the input file only when all of these hold:
     both sealed files are there and read cleanly; the input file is a plain root file with mode 0600 and
     one name; its content is byte for byte the content the two sealed files make now; and no descriptor
     is in the descriptor directory. A descriptor means a collector in use.
   - Taking the last host off the list therefore removes the file on the apply after the one that
     removes the last descriptor. The inputs role runs before the collector's role, so on the first apply
     the descriptor is still there, and the file stays until the next apply.
   - Anything else removes nothing, and the run reports it by a code. A missing or bad sealed file, or a
     file that is not the one this role makes, is held: nothing is written or removed, and the file stays.
     A held code by itself stops nothing. A kept file that names no host is held with `no-host-named`, never
     a problem: the collector role holds the collector off when no host is listed, so the play goes on. A
     file with a drain token line, or with any content this role does not write, is held with its own code
     and never replaced. A link, or a file of another owner or mode, is refused by the check as before.
   - In a plan, no sealed file is opened. The plan says the apply decides, and refuses nothing about the
     file, because the apply may remove it. Where the file is absent, it says "would write" only when the
     file is absent and the sealed files are present.
   - **A changed password takes effect only when the collector restarts.** Nothing restarts the unit
     when `credentials.env` changes: the inputs role does not notify it, and the collector's role
     restarts it only when its own settings change. The container reads the file when it starts.
1. If the input file does not exist, it says so and changes nothing. That is the state before a
   host is listed, and the collector is not meant to run yet.
2. If the file exists, it requires: the directory above it is root's and not writable by group or
   others; the file is a plain file with one name, owned by root, mode exactly `0600`, and not a link;
   every line is blank, a comment, or `KEY=VALUE` with a key of the collector's own namespace
   (`COLLECTOR_` and capitals, digits and underscores); no key twice; the drain token, the
   dead-man's-switch URL, the submission user and the submission password each present and of a
   safe shape; the URL a Healthchecks ping address; the drain token at least 32 characters.
3. Once the file exists and holds the URL, it requires a host to be named: at least one plain
   `*.json` file in the descriptor directory, or at least one host in the owner's list,
   `mail_collector_hosts`. A collector given a real URL and an empty drain list pings nothing, so the
   check turns Down and pages, by the standing ruling "zero hosts pages"; the role refuses that pair in
   the plan instead. The list counts because the collector's role writes the descriptors after this
   check runs (see "Where it runs"), so on first setup a listed host has no file yet. Without that
   allowance the owner could not place the file before the apply that writes the descriptor, and the
   plan after it would refuse.

It does **not**: install, start or stop the collector (the collector's own role does), write a
descriptor, read a value into a variable, a fact, a log or a return value,
check that a credential is right (only mx1 and Healthchecks can say that), or touch Healthchecks.
It does not alert: the page for a silent collector is the owner's Healthchecks check and its
notification route, which only the owner can create and test (see "What pages, and where").

## Interface

The role takes no argument ([`meta/argument_specs.yml`](meta/argument_specs.yml)). Its two paths are
constants in [`vars/main.yml`](vars/main.yml): role variables outrank every play and inventory value,
and the pull route has no `-e`, so a caller cannot point the check at another file.

| Constant                                 | Value                                            |
| ---------------------------------------- | ------------------------------------------------ |
| `mail_collector_inputs_credentials_path` | `/etc/branchleft/mail-collector/credentials.env` |
| `mail_collector_inputs_descriptor_dir`   | `/etc/branchleft/mail-collector/descriptors`     |

The descriptor path is the collector's `COLLECTOR_DESCRIPTOR_DIR`, and the credentials file is the
one the collector's unit passes to the container with `--env-file`. Both paths must equal what the
collector's own role uses: `ansible/checks/test_mail_collector_paths_agree.py` holds the two roles to
one literal each, so a rename in either role alone goes red.

The role also reads one variable it never sets, `mail_collector_hosts`, the owner's list of hosts to
drain (the collector's role takes it from `owner_vars/ops1.yml`), and passes only its length, a
count, to the module. With the collector's role absent the variable is undefined and the count is
zero.

## What the file looks like

One line per key, no quotes, no spaces, none of `$`, a backslash or a backtick in a value (the
container runtime and Compose read those differently, so the check refuses them):

```text
COLLECTOR_HEARTBEAT_URL=https://hc-ping.com/CHECK_UUID
COLLECTOR_SMTP_USER=ALL_CAPS_PLACEHOLDER
COLLECTOR_SMTP_PASS=ALL_CAPS_PLACEHOLDER
```

The token is letters, digits and `. _ ~ + / = -`. The URL is `https://hc-ping.com/<uuid>` or
`https://hc-ping.com/<ping-key>/<slug>`; a `/start`, `/fail` or `/log` ending, or a numeric exit
status, is refused because it is not the plain ping. This role makes the file from the two sealed
files, so no one types a value on a host; no value is in this repository. The file holds no drain token: a `COLLECTOR_DRAIN_TOKEN` line that is there holds the input file, and
the file is never replaced (code `drain-token-line`).

## The codes

The sealed-file codes name a sealed file by its name, and the input file's codes name a line number or
a key: `sealed-missing:<names>` (one or both sealed files absent), `sealed-file:<name>` (not a plain root
file with mode 0600 and one name, or a link), `sealed-value:<name>` (empty, more than one line, or the
wrong shape), `credentials-not-placed` (the input file is there and is not a plain root file, so it is
never replaced). A refusal names a code, and at most a key the collector defines or a line number. It never shows a
line or a value.

| Code                      | Meaning                                                                                                                                                                              |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `directory-mode`          | The directory above the file is missing, a link, not root's, or group/other-writable                                                                                                 |
| `file-mode`               | Not a plain file, not root's, not mode `0600`, a link, or has a second name                                                                                                          |
| `file-unreadable`         | The file exists and could not be opened                                                                                                                                              |
| `line-shape:N`            | Line N is neither blank, a comment, nor `KEY=VALUE`                                                                                                                                  |
| `unknown-key:N`           | Line N names a key outside the collector's namespace                                                                                                                                 |
| `duplicate-key:KEY`       | A key is set twice                                                                                                                                                                   |
| `missing-key:KEY`         | A required key is absent or empty                                                                                                                                                    |
| `value-shape:KEY`         | A value holds a space, quote, backslash, `$` or backtick, or the token's characters are outside its set                                                                              |
| `heartbeat-url-shape`     | The URL is not a plain Healthchecks ping address                                                                                                                                     |
| `drain-token-short`       | The drain token is under 32 characters                                                                                                                                               |
| `descriptor-dir`          | The descriptor directory is missing or cannot be listed                                                                                                                              |
| `no-host-named` (held)    | The URL is set, no plain `*.json` file is in the descriptor directory and no host is listed; a kept file is held, never a problem, so the play goes on and the collector is held off |
| `not-ours`                | The input file holds content this role does not write, so a person looks at it (held, not replaced)                                                                                  |
| `drain-token-line`        | The input file holds a drain token line, so a person looks at it (held, not replaced)                                                                                                |
| `descriptor-in-use`       | A descriptor is in the directory, so the input file is not removed (held)                                                                                                            |
| `unknown-removal-in-plan` | In a plan the apply decides the removal, and nothing is refused (an action, not a code)                                                                                              |

## Judged values, and the state the collector reads

The host-age check (`host_age_identity`) decides which sealed values are usable. Its facts reach this
role as `host_age_identity_sealed_ok` (the names accepted) and `host_age_identity_sealed_judged` (true
only after a real run). Both may be undefined: an undefined list is empty and an undefined judged flag
is false.

In a real run with a host listed, a sealed value is used only when the check has judged it and its
name is accepted. Otherwise the run is held and nothing is read, written or removed:

- `sealed-not-judged`: the check has not judged the values yet;
- `sealed-refused:<name>`: the check judged the value and refused it.

With no host listed, the same rule applies to the removal path: a refused or unjudged value holds the
removal, so the input file stays. A host with no list and no input file stays silent, as before.

The role also sets `mail_collector_inputs_state` on every path, first task first:

- `not-judged` in check mode;
- `held` by default, and after any refusal, hold or problem;
- `ready` only as the last task of a real run with a host listed, values usable, nothing held, no
  problem and the input file present.

The `mail_collector` role reads that state and runs the unit only when it is `ready`, or when the unit
was already running before the run (see its README).

A credentials file that already holds the same content is not written again, so its inode and mtime
stay as they were. A held run writes nothing at all, not even that.

## What pages, and where

The collector pings the owner's Healthchecks check only once every host its descriptors name has
completed a poll cycle (the dead-man's-switch module in `branchLeft/ghost-platform`). Silence
turns the check Late, then Down, and Healthchecks pages through the notification route the owner set
on the check. That route is in the owner's Healthchecks account, not in this repository, and no
Prometheus metric stands behind it: the collector serves `/healthz` only, and a liveness probe of
that answers while the loop is wedged, which is the failure the switch exists to catch. So this
role adds no Alertmanager rule. The page register and the Alertmanager route are not changed.

## Requirements

- ansible-core as pinned in `ansible/requirements.txt`; `min_ansible_version` is that version.
- No collection beyond `ansible.builtin`.
- Target: Debian 13, Python 3.13 (the module's floor).
- `/etc/branchleft`, made by `host_inputs`, which goes first on `ops1`.

## What it changes on a host

Nothing. It reads two paths and writes none. A plan and an apply report zero changes, and the
Molecule scenario's idempotence step holds that.

## How the values are kept out of every log

The input file's lines are read inside the module and never leave it. The task that calls it has
`no_log: true` and `diff: false`; the codes are shown by a second task that reads only the returned
codes. The Molecule scenario runs at Ansible verbosity 3, places three made-up values, drives eight
refusals and one control, and then requires that none of the three is in the log and that a control
text is (so an empty scan would not pass).

## How to test it

From the repository root, with the pinned tools installed as `ansible/README.md` describes:

```text
.venv/bin/python ansible/harness/run_harness.py ansible/roles/mail_collector_inputs
```

The module has unit tests. From `ansible/roles/mail_collector_inputs`:

```text
PYTHONPATH=files:library python -m unittest discover -b -s tests/unit -p 'test_*.py'
```

Six controls are proven by sabotage; break the named line, see the named test go red, restore:

| Break                                                                             | Test that goes red                                                     |
| --------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| In `check_inputs`, drop `and count == 0` so no host is needed                     | `test_heartbeat_with_no_descriptor_is_held_not_a_problem`              |
| In `check_inputs`, drop `and declared_hosts <= 0` so only a file names a host     | `test_a_host_the_owner_listed_counts_before_its_descriptor_is_written` |
| In `check_inputs`, change `declared_hosts <= 0` to `declared_hosts < 0` (too lax) | `test_no_host_listed_and_no_descriptor_is_still_refused`               |
| In `placed_by_owner`, drop the mode comparison                                    | `test_group_readable_file_is_refused`                                  |
| In `parse`, drop the `COLLECTOR_KEY` match                                        | `test_unknown_key_is_refused`                                          |
| In `parse`, put the line's text into the `line-shape` code                        | `test_no_result_carries_a_value`                                       |

## How it is delivered

`ansible/playbooks/ops1.yml` applies it just before the ring controller's role (which stays last), and `ansible/checks/host_roles.yml` lists it for
`ops1`. When the collector's role is applied too, this role goes immediately before it (see "Where it
runs"). A merge of this role changes nothing on a host: delivery is a gated plan, the `ansible-hosts`
approval, an apply, then a second run that reports zero changes. Until a host is listed, the
role's only output is the line saying the collector's inputs are not placed yet.

## Where it runs

Before the collector's role, immediately. The check is read-only, and a refusal stops the play for
the whole host, so putting it first means a wrong file is refused before the collector's role writes
a descriptor or asks for the unit to start. That is why the listed hosts count (above): the
descriptors are written by the role that runs after. `test_mail_collector_paths_agree.py` holds the
order once both roles are applied on `ops1`.

First setup, with no hand step: the owner lists a host in `owner_vars/ops1.yml` and the delivery
applies it. This role makes `credentials.env` from the two sealed files, the collector's role writes
the descriptor, and the unit starts once both exist. No file is placed by hand.

Taking the last host off the list is an ordinary change, and it takes effect on the apply after the last descriptor
is gone (see 0a). A collector that still runs goes on with an empty list, sends no report, and so sets
off the alarm. That is right, because no mail is collected then.

No host is listed before the collector can run on this file. That needs a descriptor directory with one
token per host, and a collector image pinned to read that directory. Until both exist, no collector can
run on this file, and a demo host, which is asked with the shared token, is not served by it.

## How to change it safely

- A new required key: add it to `REQUIRED_KEYS` and to the table above, and add a case to the unit
  test and the Molecule scenario. Do not add a way to return a value.
- A new code: add a constant, a row in the table and a test that it is the only code returned for the
  fault.
- The two paths: change `vars/main.yml`, the scenario's `group_vars` and the module's callers
  together; the scenario spells the paths out so that a changed constant fails it.

## Named limits

- The two paths are held equal to the collector's role by `test_mail_collector_paths_agree.py`; one
  constant each changes here and there together.
- The role cannot tell a real credential from a made-up one of the right shape. Only mx1 (for the
  submission pair), the spool (for the drain token) and Healthchecks (for the URL) can.
- Descriptors are counted, not validated: a `.json` file that the collector's own schema check
  refuses still counts as naming a host. The collector reports that on its own `/healthz`.
- In a plan the `ansible-hosts` approver reads, a refusal stops the plan for the whole host, so a
  wrong file placed early holds the host's later roles back until it is corrected. The role goes
  near the end for that reason.

## Clauses this role exercises

ANS-3 (modules, no shell), ANS-9 (a custom module only where no built-in reads a file this way),
ANS-10 (check mode: the module reads in both), ANS-12 (no import of another role), ANS-15 (container
test), ANS-16 (no value in any output).
