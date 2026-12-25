# host_look

Keeps on a host what the read-only look needs: the look program, its own locked account, a sudoers
file that lets that account run that one program and nothing else, and, once the owner has a key, the
account's one forced-command key line. The workflow `host-look.yml` uses it.

This README is written for a maintainer who is new to the repository. It follows the order the
standard sets for a role README (ANS-14).

## What the role does, and what it does not

- **Program.** Copies `ansible/tools/host_look.py` from the signed checkout to
  `/usr/local/sbin/host-look`, owner root, group root, mode `0755`. A file of another owner or mode,
  or with other text, is replaced. The file has one home, `ansible/tools/`; the role holds no copy.
- **Account.** `ansible-look`: a system account with a home and the real shell `/bin/bash`, its
  password locked. It is its own account, never the pipeline account `ansible-ci`, so a look key can
  never run a check or an apply, and the pipeline's two key lines and sudoers file are not touched.
- **Sudoers.** `/etc/sudoers.d/ansible-look`, owner root, mode `0440`. The look reports its owner, group
  and mode only, never a digest: its text is rendered from a template, so a digest could be tested
  against guessed text. Checked by `visudo -csf`
  before it replaces anything, holding exactly two lines: the `env_keep` line that keeps
  `SSH_ORIGINAL_COMMAND` through sudo for this program, and a `NOPASSWD` grant of
  `/usr/local/sbin/host-look ""`. The empty `""` is sudo's way of saying "with no argument", so sudo
  itself refuses the program with any argument, and refuses every other command.
- **Key, only when `host_look_public_key` is set.** The account's `authorized_keys` becomes exactly
  one line: `restrict,command="sudo /usr/local/sbin/host-look" KEY`. The role refuses a value that is
  not one ed25519 key on one line (options in front, a short body, another type, a line break). With
  the value empty the role writes no key and removes the key file an earlier release wrote (see
  "What it removes when a release stops delivering it"), so the account can be logged into by nobody.

It does not install `sudo` or an SSH server, edit `/etc/sudoers` or `sshd_config`, run the program,
or read any of the host's secrets. What the program does when it runs, and the rules that keep it
read-only, are in `ansible/tools/host_look.py` and `ansible/tools/README.md` ("The host look").

## Host keys

The look's workflow checks each host's SSH key strictly. Beside its repository secret it trusts
`ansible/tools/look_known_hosts`, one `NAME ssh-ed25519 KEY` line per host (public keys, by host name,
no address). The role is what makes a line there trustworthy: on each run, in a plan as in an apply, it
reads the host's own `/etc/ssh/ssh_host_ed25519_key.pub` and, for the host the playbook names
(`enrolled_host`), compares it with that host's line in the signed checkout.

- A line that is not the host's key, or a second line for the host, stops the run at "Refuse a
  committed line that is not this host's key" and prints the host's key line. The plan fails before
  any apply. A committed line for a host with no readable key file stops it too.
- A host with no line is not stopped. The role's task prints `host_look_hostkey: no committed line
for this host; add this line to ansible/tools/look_known_hosts: NAME ssh-ed25519 KEY`, but the plan
  log relays task output only for a host that changes, so a clean plan does not show it. The line
  that always reaches the plan log is the look fact `NAME-ssh-host-key` (`ansible/tools/look/facts.json`,
  kind `ssh_public_key`, path `/etc/ssh/ssh_host_ed25519_key.pub`), printed as `look ...
name=NAME-ssh-host-key kind=ssh_public_key result=ssh-ed25519 KEY`. The delivery reached the host
  under strict host-key checking, so that key came from the host. Copy `NAME ssh-ed25519 KEY` into the file.
- A play that sets no `enrolled_host` (a role test) does nothing here.

The tasks only read: they change nothing on the host, in check mode or not. The key is public and the
output is meant to be read. A host that is rebuilt gets a new key, so its line must change in the same
pull request as the rebuild; until then its plan stops, which is the point. The constants
(`host_look_hostkey_file`, `host_look_committed_keys_src`) are in `vars/main.yml`.

## What it removes when a release stops delivering it

The role records what it delivered with the `owned_paths` module
([`ansible/patterns/owned_paths/README.md`](../../patterns/owned_paths/README.md), the one home of
its rules) in `/var/lib/branchleft/owned_paths/host_look.json`, root-only. Each run, before the key
is written, it removes a path that the record lists, that the present release does not declare
(`host_look_declared` in `vars/main.yml`) and that still holds the bytes recorded. The program is
always declared; the account's key file, `/home/ansible-look/.ssh/authorized_keys`, only while
`host_look_public_key` is set. So a host that is put back to a release with no key loses the key file
the newer release wrote, and is left as a host that never had it.

- **Only what the role wrote.** The record names the paths; nothing is found by scanning. The root
  of the key file is the account's `.ssh` and allows the one name `authorized_keys`, so another file
  there (such as `authorized_keys2`) is never touched. A key file that changed since the role wrote it
  is moved to the module's quarantine (`/var/lib/branchleft/owned_paths/quarantine/host_look/`),
  never deleted, and the run says so.
- **The directory.** The module never removes a root, so the role removes the account's `.ssh` with
  `rmdir` (never recursive) after the key file has gone, and only when nothing else is in it. A
  directory with another file in it stays, and the run says so.
- **First adoption.** A host with no record adopts what it has on its first run and removes nothing:
  a key file written before the record began is recorded when a release declares the key, and is
  removed by a later release that declares none. A host that never ran a release with the key is
  left as it is.
- **Plan and apply.** Both tasks run in check mode: the plan shows the key file and the directory as
  changes, and nothing is removed. A run with nothing to remove changes nothing.
- The account's home is set on the account (`/home/ansible-look`) so the recorded path and the path
  the key module writes are one.
- Not recorded: the sudoers file (`/etc/sudoers.d` is too shallow a root for the module) and the
  account, which are always delivered and are not paths the module removes.

## The accepted risk: no source address limit

The key line carries no `from=` option, as the pipeline account's key lines carry none: GitHub's
runners have no fixed address, and the route goes through the jump host. What bounds a stolen key is
the forced command, `restrict`, and a sudoers grant of one program with no argument, which can run
only a named read-only check. `checks/test_host_look_pins.py` fails if a `from` option or any other
option appears in the key line, so the missing limit stays visible.

## Interface

[`meta/argument_specs.yml`](meta/argument_specs.yml) declares the one variable and
[`defaults/main.yml`](defaults/main.yml) holds its default:

| Variable               | Default | Meaning                                                                       |
| ---------------------- | ------- | ----------------------------------------------------------------------------- |
| `host_look_public_key` | `''`    | The look key's public half, one ed25519 key on one line. Empty writes no key. |

The program path, the account and sudoers names, the two sudoers lines and the key shape are
constants in [`vars/main.yml`](vars/main.yml), so a play or an inventory cannot change them. The
constants are held equal to `ansible/tools/host_look.py` by `checks/test_host_look_pins.py`. The
owner sets the key by changing the default in a reviewed change once the key pair exists; it is a
public key, not a secret, but every task that handles it sets `no_log: true` and `diff: false`
(ANS-16). The program's own task hides its diff (the program holds the sudoers grant text, whose
`NOPASSWD: ` beside the program path reads like an assignment to the plan scan; owner ruling,
choice A on the plan scan).
The sudoers task shows its diff on purpose: it holds command paths, so the plan shows the owner the
grant line by line, and the pins test fails if `no_log` or `diff: false` returns on it.

## Requirements

- ansible-core as pinned in `ansible/requirements.txt`; `ansible.posix` from the pinned `ansible`
  package, for `authorized_key`.
- Target: a Debian-family host with `sudo` (the role calls `/usr/sbin/visudo`), `getent` and
  Python 3. The program's shebang is `/usr/bin/python3`. The test image is Debian 13, the release the
  production hosts run.

## What it changes on a host

- `/usr/local/sbin/host-look`.
- The account `ansible-look` and its home, `/etc/sudoers.d/ansible-look`.
- With a key declared: `<home>/.ssh` (mode `0700`) and `<home>/.ssh/authorized_keys` (mode `0600`).
- `/var/lib/branchleft/owned_paths/host_look.json` (the record) and, only when it removes a file
  that changed, the module's quarantine directory beside it.
- With no key declared, after an earlier release declared one: removes the key file and the empty
  `<home>/.ssh`.

No service, port or firewall rule, and `/etc/sudoers` is never opened.

## How to test it

From the repository root, with Docker running and the tools installed as `ansible/README.md`
describes (the harness runs in CI, never against a host):

```text
.venv/bin/python ansible/harness/run_harness.py ansible/roles/host_look
```

The scenario starts from a host with a stale program of the wrong owner and mode and no account. It
proves the role replaces the program byte for byte, makes the locked account, writes the sudoers
file and the one key line exactly, and removes a key it was not given. Then, as the look account
and through sudo: a request that is not a check name is refused by the program (exit 20), a named
check runs as root, and sudo itself refuses the program with an argument, any other command, a
shell and an interactive root shell. It refuses a key with options in front, a short body, another
type, a trailing line break and a second key behind a line break, each at the named task, with the
key file unchanged. It keeps every key body out of the log, with a canary that proves the log was
read. It then returns the host to a release with no key, in a plan (nothing removed) and an apply: the key
file goes, a file of the account's `.ssh` the role did not write stays with its directory, and with
nothing else in it the directory goes too, while the program, the sudoers file and the account stay.
The unit suite (`tests/unit/test_host_look_retire.py`, which needs no container) replays the role's
sweep and record against a throwaway host: it holds that the first run removes nothing, that an
empty key removes the key file and no other, that a changed key file is quarantined, and that a
second run changes nothing. Run it from the role directory with
`PYTHONPATH=library ../../../.venv/bin/python -m unittest discover -b -s tests/unit`.
`tests/unit/test_host_look_retire_sabotage.py` breaks a copy of the role one control per row (the
declared list, the roots and their name prefixes, the account's home pin, the record, the order of
the steps in `tasks/main.yml`, plan before apply, `rmdir` against a recursive removal) and requires
the named test red for each, and the unbroken copy green.
The forced command needs an SSH server, which the image has not, so the key line is pinned by
`checks/test_host_look_pins.py`, which fails for each sabotage of the command, the options and the
sudoers lines.

## How it is delivered

Only through the gated workflow (ANS-17): the role is on the host list of each of the nine hosts the
look may be asked of (`checks/host_roles/<host>.yml`: `app1`, `appt1`, `db1`, `dbt1`, `demo1`, `edge1`,
`edget`, `micros1`, `ops1`) and applied by that host's playbook. The plan shows the sudoers diff first. Never `mx1`.
On `edge1` and `edget`, which face the internet, the role is the same as everywhere else, with no
branch on the host; the owner's ruling that allowed it is the `Read-only look at the estate's hosts`
row of `AUTHORISATIONS.md`.

## Named limits

- **The forced command is reviewed and pinned, not run.** The image has no SSH server.
- **Check mode skips `validate`.** A sudoers file `visudo` would refuse looks like an ordinary change
  in the plan; the container test runs the real check.
- **Check mode on a host with no account** cannot write the key, so the key task skips there; the
  real run makes the account first.
- **A key written before the record began.** A host whose key file was written by a release that
  predates this record has no manifest entry for it. The first run of this release adopts the file
  when a key is declared; with none declared the file is left, as the module never removes a path it
  cannot show the role delivered. Declare the key once, then remove it.
- **The program and the account are not returned.** The program is recorded, so a release that stops
  declaring it removes it; the account, its home and the sudoers file are not paths the module
  removes.
- **A key body is checked for shape, not for being the right key.**
- **A host is held to the committed file only from the run after a line is committed for it.** Until
  then the plan only shows the line to add (the look fact above).

## How to change it safely

Change the tasks, the argument spec, the defaults and the molecule plays together, run the scenario,
and break the control you touched to see its test fail. Do not add a `from` option or any option to
the key line without an owner ruling, and update the pins test with it. Do not widen the sudoers
grant: it is one program with no argument, and the program itself, not the grant, decides which checks
exist.
