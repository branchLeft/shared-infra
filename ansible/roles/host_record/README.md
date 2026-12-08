# host_record

Installs the host record program, `/usr/local/sbin/host-record`, root-only. After an apply the
program writes a deterministic record of what the host has; later it compares the host with that
record and names each difference. This role only puts the program on the host. Nothing runs it.

This README is written for a maintainer who is new to the repository. It follows the order the
standard sets for a role README (ANS-14).

## What the role does, and what it does not

The role copies `files/host_record.py` from the signed checkout to `/usr/local/sbin/host-record`,
owner root, group root, mode `0700`, and makes `/etc/host-record.d` (root, `0755`) with one
declaration file in it for the role's own directory (below).

It never runs the program, adds no timer or hook, and reads nothing from the host. No playbook
applies it yet, and `checks/host_roles/` lists it for no host: wiring it into a delivery, and the
call after an apply, are separate changes.

## The program

```text
host-record record COMMIT     write the record of this host for COMMIT
host-record compare COMMIT    compare this host with the record of COMMIT
host-record list              the commits that have a record, newest first
```

`COMMIT` is 40 lower-case hex digits, as the pull program takes it. The program must run as root.

| Exit | Meaning                                                                                                                                                                                                                                                                                  |
| ---- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0    | `record`: the record was written. `compare`: the host matches; it prints `clean`.                                                                                                                                                                                                        |
| 1    | `compare` only: at least one difference; each is printed on its own line.                                                                                                                                                                                                                |
| 2    | The program could not do what was asked: a collector crashed or answered wrongly, a command it needs failed, the store or a record is unsafe or malformed, there is no record for the commit, or a bad argument. Nothing is printed on stdout, and a failure is never reported as clean. |

A difference is one plain line, in a fixed order (section, then name):

```text
added unit foo.timer
missing package bar:amd64
changed unit ssh.service active active -> failed
changed package foo:amd64 version 2.0 -> 2.1
changed file /etc/x mode 0644 -> 0600
changed file /etc/x content
added symlink /etc/y
```

A change of file content is named without either hash. Names are printed with every character
outside printable ASCII, and the backslash, as an escape (`\x0a`), so a name cannot forge a line.

## What is recorded

One file per commit, `/var/lib/host-record/COMMIT.json` (root, `0600`, in a root-only `0700`
directory), as canonical JSON: sorted keys, one fixed layout, ASCII only. The last 10 are kept
(`KEEP` in the program); the newest is found by modification time. Each is written to a temporary
name, flushed, and renamed over the final name, so a crash leaves the old record or none and never
half of one.

Every section maps a name to a few string attributes, so one comparison serves all of them:

| Section            | Name                                                                                  | Attributes                                                                   |
| ------------------ | ------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| `units`            | systemd service, timer, socket and path units                                         | `enabled` (the unit file state), `active`                                    |
| `ports`            | `tcp 0.0.0.0:22`, `tcp6 [::]:22`, `udp ...`                                           | none                                                                         |
| `packages`         | `name:architecture`, installed (`ii`) only                                            | `version`                                                                    |
| `users`            | account name, from `/etc/passwd`                                                      | `uid`, `gid`, `home`, `shell`                                                |
| `groups`           | group name, from `/etc/group`                                                         | `gid`, sorted `members`                                                      |
| `compose_projects` | Docker Compose project                                                                | none                                                                         |
| `compose_services` | `project/service`                                                                     | `image_ids`, `refs` (the image as the container names it), `states`          |
| `files`            | the full path of each entry under a declared directory, the directory itself included | `type`, `mode`, `owner`, `group`, and `sha256` (a file) or `target` (a link) |

The record also holds `schema`, `commit` and `declared_dirs`. It has no time, no process id and no
host name. Only a hash of a file is kept, never its content, and no password field is read: the
files section stores mode, owner and the sha256, and the users section never reads the shadow
file. A record of a host is as sensitive as the host's file list, so it is root-only; the hash of a
short secret can be guessed by someone who can read the record, which is why nobody else can.

### What is left out, by rule

- **Units:** a transient unit (`Transient=yes`), a name the host has no file for (`LoadState` is
  `not-found`), a template (`name@.service`; its running instances are recorded), a login's own
  units (`user@N.service`, `user-runtime-dir@N.service`), and every other kind of unit (scope,
  slice, mount, device, swap). A service that has a timer of its own name, and a oneshot service that
  does not stay active, are recorded `idle` unless `failed`, because they start and stop by
  themselves; their timer is still compared.
- **Ports:** a socket that is not listening, and a port at or above 32768 (the ephemeral range).
- **Packages:** anything not fully installed.
- **Containers:** a container's id, name, creation and start time, restart count and environment;
  a one-off container (`docker compose run`); a container that belongs to no project. Image
  digests are kept. Where `/usr/bin/docker` is absent the sections are empty; where it is present
  and fails, the run fails.
- **Files:** a name matching `__pycache__`, `*.pyc`, `*.swp`, `*.swo`, `*~`, `*.tmp` or `.#*`; the
  contents of a directory that is on another filesystem than its declared root (the mount point is
  listed). Size, times and inode numbers are never recorded.

## How the directories are declared

The files section covers the directories the roles manage, and the program does not guess them. A
role that has something to record puts one file, `/etc/host-record.d/ROLE.dirs` (root, `0644`), in
its tasks, naming its directories one per line, as an absolute path of at least two components
(`/etc/sudoers.d`, not `/etc`), with `#` for a comment. The program reads every `*.dirs` file in
that directory at `record` time, and stores the sorted list in the record. `compare` scans the
directories the record names, not the files that exist now, so a comparison after a return is made
against what was recorded.

The program refuses (exit 2) a directory that is not a plain path (`..`, `//`, a space, a trailing
`/`), that is under `/proc`, `/sys`, `/dev`, `/run`, `/tmp`, `/var/tmp`, `/var/run`,
`/var/lib/docker`, `/var/lib/containerd` or its own store, a declaration file that is a link, that
is not root's, or that others can write, and a declaration directory that others can write.

The unit tests (`tests/unit/test_host_record_pins.py`) hold the program's declaration directory, and each
declaring role's copy of it, equal, and every declared path valid. Today two roles declare:
`host_record` (its own `/etc/host-record.d`) and `seed_host_inputs_tool` (`/usr/local/sbin`). Every
other role under `ansible/roles` has still to declare the directories it manages; until it does,
what it writes there is outside the files section.

## Safety of a root program that reads the host

- **No link is followed.** Each declared path is opened one component at a time with
  `O_NOFOLLOW`, a link among the parents is a failure, and a declared directory that is itself a link is
  recorded as a link and not entered. Inside a directory every entry is read with `lstat` relative to the
  open directory, so nothing outside the declared directories is opened; a link is recorded with its
  target and is never read through.
- **What was checked is what is used.** A directory or a file is opened, then its device and inode are
  compared with the ones listed; a pipe, socket or device is listed and never opened.
- **Bounds.** At most 100,000 entries and 24 levels; more is a failure, never a short record.
- **Commands** are fixed argument lists with no shell, a fixed environment and a 120 second limit;
  their output is never repeated, and an error names the command and its exit status only.
- **The store** is made `0700` if absent, and refused if it is a link, not root's, or open to
  others; a record that others can read, a link, or a file that is not exactly the shape `record`
  writes is refused. A second writer is refused while one holds the store.

## Interface

The role has no variable a caller sets. The program's path, owner, mode and the declaration directory
are constants in `vars/main.yml`, which outranks a play or an inventory value, and the pull route has no
`-e`. `meta/argument_specs.yml` declares no option. No value is a secret.

## Requirements

- ansible-core as pinned in `ansible/requirements.txt`; no collection beyond `ansible.builtin`.
- Target: Debian 13 (Python 3.13 at `/usr/bin/python3`, `systemctl`, `dpkg-query`), run as root.
  The program uses the standard library only and needs no network.

## What it changes on a host

- `/usr/local/sbin/host-record`: a copy of `files/host_record.py`, root:root, `0700`.
- `/etc/host-record.d` (root, `0755`) and `host_record.dirs` in it (root, `0644`).

When the program is run it also makes `/var/lib/host-record` (root, `0700`) and the records in it.
No service, timer, port or user.

## How to test it

From the repository root, with the tools installed as `ansible/README.md` describes:

```text
python3 ansible/harness/run_harness.py ansible/roles/host_record
```

The unit tests (`tests/unit/`) run on fixtures and temporary directories, with no host:
parsers, canonical text and strict reading, the comparison, the walk (links, pipes, sockets,
mounts, limits), the declarations, the store (mode, pruning, a crash while writing, a second
writer, a link in place of the store) and the whole program through `main`. The sabotage test breaks one control at a time in a copy of
the program (no link followed, a linked directory entered, exit status one on a difference, a crash
as a failure, record mode, a record others can read, the ephemeral rule, an added name, a missing
name, a printed hash) and requires the probe of that control to go red.

The container test installs the role on a systemd image, records, and requires `compare` to
exit 0 and print `clean`. Then it adds a unit, changes a file's mode, changes its content, adds a link
to a file of secrets, and removes a package, each in turn, and requires exit 1 with exactly the
line that names it; puts each back and requires clean; and requires exit 2 for a commit with no
record and for a record others can read.

## How it is delivered

Only through the gated workflow (ANS-17). No playbook applies this role yet.

## Named limits

- **Nothing runs it.** Calling `record` after an apply and `compare` after a return is another change.
- **Roles still to declare.** Every role except `host_record` and `seed_host_inputs_tool`.
- **A role removed from a host leaves its declaration.** The directory is still recorded; if it
  no longer exists the files simply have no entries.
- **A declaration is read at `record` time.** A directory declared after a record is not in it.
- **The record is only as good as the declaration.** A path a role writes and does not declare is
  not compared.
- **Units are read from systemd as it is.** A service that has failed is recorded `failed`.
- **Docker's own view.** Image digests are the ones the daemon reports for each container.
- **Debian only.** The package and unit collectors call `dpkg-query` and `systemctl`.

## How to change it safely

1. Add a section by adding its name to `SECTION_ORDER`, its word to `NOUNS`, a pure parser with a
   fixture test, and a collector in `production_collectors`. Raise `SCHEMA` for a change of shape;
   `compare` refuses a record of another schema.
2. State a new exclusion in the list above and test it on a fixture.
3. Break a control in `tests/unit/test_host_record_sabotage.py` before trusting the test of it.
4. Keep the program standard-library only and typed (`mypy --strict`).
