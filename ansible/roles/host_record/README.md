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
host-record record [--replace] [--no-files] COMMIT   write the record of this host for COMMIT
host-record compare COMMIT                           compare this host with the record of COMMIT
host-record list                                     the commits that have a record, newest first
host-record pin COMMIT                               never prune the record of COMMIT
host-record unpin COMMIT                             let the record of COMMIT be pruned again
```

`COMMIT` is 40 lower-case hex digits, as the pull program takes it. The program must run as root.

| Exit | Meaning                                                                                                                                                                                                                                                                                                                                                         |
| ---- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0    | `record`, `pin`, `unpin`: done. `compare`: the host matches; it prints `clean`.                                                                                                                                                                                                                                                                                 |
| 1    | `compare` only: at least one difference; each is printed on its own line.                                                                                                                                                                                                                                                                                       |
| 2    | The program could not do what was asked: a collector crashed or answered wrongly, a command it needs failed, the host did not settle, the store or a record is unsafe or malformed, there is no record for the commit, a bad argument, or a `--no-files` record was compared. Nothing is printed on stdout (one case below), and it is never reported as clean. |

The one case of exit 2 with output on stdout is `compare` of a record made with `--no-files`: it
prints the differences it found in the other sections, then the line
`files not compared: the record was made with --no-files`, and exits 2. A caller that reads exit
2 as "could not tell" is right, and one that reads stdout sees why.

A difference is one plain line, in a fixed order (section, then name):

```text
added unit foo.timer
missing package bar:amd64
changed unit ssh.service active active -> failed
upgraded package foo:amd64 2.0 -> 2.1
downgraded package foo:amd64 2.1 -> 2.0
changed file /etc/x mode 0644 -> 0600
changed file /etc/x content
added symlink /etc/y
```

A change of file content is named without either hash. Names are printed with every character
outside printable ASCII, and the backslash, as an escape (`\x0a`), so a name cannot forge a line.

An `upgraded package` or `downgraded package` line is a package whose version changed between
`record` and `compare`, ordered by Debian's own rule for versions. `host_baseline` turns on
unattended upgrades, so such a line is often the host's own upgrade and not what a release left
behind; the caller can tell the two apart by the word. It is still a difference, and still exit 1:
the program does not hide it.

## What is recorded

One file per commit, `/var/lib/host-record/COMMIT.json` (root, `0600`, in a root-only `0700`
directory), as canonical JSON: sorted keys, one fixed layout, ASCII only. Each is written to a
temporary name, flushed, and renamed over the final name, so a crash leaves the old record or none
and never half of one. Beside them, `index.json` (same mode, written the same way) holds the
order of the records and the pins:

- **Order.** Each `record` takes the next sequence number, kept in the index. Pruning and `list` go
  by that number and never by a file's modification time, so a clock that steps back, a touched
  file or a restored backup cannot reorder them. A record file the index does not know ranks last.
- **Pruning.** After each `record`, the newest 10 unpinned records are kept (`KEEP` in the
  program) and older ones removed. The record just written is never removed. A pinned record is
  never removed and does not count against the 10; at most 10 records can be pinned.
- **No silent overwrite.** `record` for a commit that already has a record exits 2 unless
  `--replace` is given, and a pinned record is never replaced: unpin it first.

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

The record also holds `schema`, `commit`, `declared_dirs` and `files_compared`. It has no time, no
process id and no host name. Only a hash of a file is kept, never its content, and no password
field is read: the files section stores mode, owner and the sha256, and the users section never
reads the shadow file. A record of a host is as sensitive as the host's file list, so it is
root-only; the hash of a short secret can be guessed by someone who can read the record, which is
why nobody else can.

### Determinism: the host is settled first

A compare right after a return would otherwise read a host mid-transition and print a difference
that is only timing. So before it reads the units, the program waits (at most 60 seconds, looking
every second) until `systemctl list-jobs` shows no pending job and no unit is `activating`,
`deactivating`, `reloading` or `refreshing`. If the host has not settled by then the run exits 2
and names the units (the first 10). Containers are read the same way: the program reads them again
while one is `restarting` or being `removing`. Both compose sections come from one reading.

A unit that the record leaves out, or folds to `idle` as below, never holds the wait: what it is
doing cannot change the comparison.

There is no retry in the program and the trigger must add none: a compare that is clean the
second time and not the first would be a program that is not deterministic. The container test
compares once after `systemctl is-system-running --wait`, and then twenty more times, each a
single run, and every one must be clean.

### What is left out, by rule

- **Units:** a transient unit (`Transient=yes`), a name the host has no file for (`LoadState` is
  `not-found`), a template (`name@.service`, `name@.socket` and so on; its running instances are
  recorded), a login's own units (`user@N.service`, `user-runtime-dir@N.service`), and every other
  kind of unit (scope, slice, mount, device, swap).
  A service that starts and stops by itself is recorded `idle`, whether it is running or not,
  unless it is `failed`. That is a oneshot that does not stay active (`Type=oneshot` with
  `RemainAfterExit=no`), and any service something else starts: a timer of its own name or of
  any other name, a socket or a path unit (each of these is in the unit's `TriggeredBy`), or a bus
  name (`BusName`, which covers the `hostnamed`, `timedated` and `localed` family). The trigger
  unit itself is still compared, so a socket or timer that went away is still named; what is not
  seen is a service that is up when it was down, because that is what it does on demand.
- **Ports:** a socket that is not listening, a port at or above 32768 (the ephemeral range), and
  every listening port that a system service does not own. The owner is found from the kernel:
  the inode of each listening socket in `/proc/net/{tcp,tcp6,udp,udp6}` is matched to the
  processes that hold it (`/proc/PID/fd`), and the control group of each (`/proc/PID/cgroup`)
  says what it belongs to. A port is recorded only if one holder is in a `*.service` that is not
  below `user.slice`, or is the system manager itself (`init.scope`, which holds the sockets of
  socket activation). A forward a login opened (an `ssh -L` or `ssh -R`, an X11 forward on 6010 and
  above), a listener of a container's own scope, a socket no process holds, and a socket whose
  holder cannot be read are left out. This is a rule, not a guess: the owner's own login during a
  return can no longer read as `added port`. The cost is that a service started in a login
  session, such as a hand-run `python -m http.server` in a shell, is not recorded either.
- **Packages:** anything not fully installed.
- **Containers:** a container's id, name, creation and start time, restart count and environment;
  a one-off container (`docker compose run`); a container that belongs to no project. Image
  digests are kept. Where `/usr/bin/docker` is absent the sections are empty; where it is present
  and fails, the run fails.
- **Files:** a name matching `__pycache__`, `*.pyc`, `*.swp`, `*.swo`, `*~`, `*.tmp` or `.#*`; the
  contents of a directory that is on another filesystem than its declared root (the mount point is
  listed); and any entry that is, or is below, a forbidden root or the record store. Size, times
  and inode numbers are never recorded.

## How the directories are declared

The files section covers the directories the roles manage, and the program does not guess them. A
role that has something to record puts one file, `/etc/host-record.d/ROLE.dirs` (root, `0644`), in
its tasks, naming its directories one per line, as an absolute path of at least two components
(`/etc/sudoers.d`, not `/etc`), with `#` for a comment. The program reads every file in that
directory at `record` time, and stores the sorted list in the record. `compare` scans the
directories the record names, not the files that exist now, so a comparison after a return is made
against what was recorded.

`record` exits 2, and writes nothing, when:

- the declaration directory is absent, or holds no directory at all (an empty directory, or only
  comments). A record that covers no file must not exist by accident. Give `--no-files` to make
  one on purpose: it records `files_compared: false` and an empty files section, and `compare` of
  it prints `files not compared: ...` and exits 2, never 0;
- the declaration directory holds an entry that is not a file named
  `[a-z0-9][a-z0-9_.-]*.dirs` (a capital letter, a leading dot, a `.bak`, a subdirectory): the
  entry is named, and nothing is skipped silently;
- a declared directory does not exist at `record` time (a link, even a dangling one, is an entry),
  which catches a misspelt declaration;
- a declared path is not a plain path (`..`, `//`, a space, a trailing `/`), or is, is below, **or
  is a parent of** `/proc`, `/sys`, `/dev`, `/run`, `/tmp`, `/var/tmp`, `/var/run`,
  `/var/lib/docker`, `/var/lib/containerd` or the record store. A parent is refused because its
  walk would enter the child: `/var/lib` holds Docker's tree and the store. The walk also skips
  such an entry whatever declared the directory above it;
- a declaration file is a link, not root's, or writable by others, or the declaration directory
  is writable by others, so that no unprivileged user can widen or narrow what is recorded.

A declared directory that has gone by `compare` time is not a failure: it is `missing dir` plus a
`missing` line for each recorded entry, exit 1.

The unit tests (`tests/unit/test_host_record_pins.py`) hold the program's declaration directory,
and each declaring role's copy of it, equal, and every declared path valid. Today one role
declares: `host_record` (its own `/etc/host-record.d`). Every other role under `ansible/roles` has
still to declare the directories it manages; until it does, what it writes there is outside the
files section.

## How the trigger program should use it

`record` runs first, at the start of each apply, while the host is still on the outgoing release,
so that the record is of the outgoing commit and becomes "last good". `compare` runs after a
return to that commit.

```text
host-record record OUTGOING        # at the start of an apply; exit 2 if OUTGOING already has one
host-record pin OUTGOING           # the record to return to must not be pruned meanwhile
... apply, and if it fails, return ...
host-record compare OUTGOING       # exit 0 clean, 1 differences, 2 could not tell
host-record unpin OUTGOING         # once a later release is good and OUTGOING is no longer needed
```

- Do not pass `--replace` as a habit. A second apply that starts on a host a failed return left
  dirty would overwrite the good record of that commit with the dirty host, and the later compare
  would read clean. The refusal is the safeguard: when `record OUTGOING` exits 2 because the record
  exists, the existing record is the last good one; read `list` to confirm it, and carry on. Use
  `--replace` only on purpose, for a commit whose record is known to be wrong, and unpin first.
- Treat only exit 0 as clean. Exit 1 is "the host is not what it was" and exit 2 is "could not
  tell"; neither may be read as clean. Do not retry a compare that printed differences.
- Run the program under the trigger's own timeout and read a timeout as exit 2.
- On a host that has never recorded, `list`, `compare`, `pin` and `unpin` exit 2 (there is no store
  yet); only `record` makes it.
- `list` prints one commit per line, newest first, `COMMIT` or `COMMIT pinned`. Before an apply
  the trigger may check that the last good commit is in it, and refuse to start when it is not.
- Pin the last good record at the start of an apply and unpin the one before it when the new
  release is accepted, so at most two or three pins exist; at most 10 can.

## Output may name a tenant: keep it out of public logs

There is no secret in a record or in `compare` output, and no hash is ever printed. But a record
and each compare line carry file names, unit names, compose project names and image references. If
a declared directory holds files named for a tenant, or a project is named for one, a compare line
names that tenant. The output of `compare` (and of `list`, and a failure's message, which names
units and paths) must stay in the host's own journal, and out of public logs, issues, pull
requests and the Desk unless it has been read first. A caller that must publish a result should
publish the exit status and the section that differed (the first word and the noun of each line),
not the line.

## Safety of a root program that reads the host

- **No link is followed.** Each declared path is opened one component at a time with
  `O_NOFOLLOW`, a link among the parents is a failure, and a declared directory that is itself a link is
  recorded as a link and not entered. Inside a directory every entry is read with `lstat` relative to the
  open directory, so nothing outside the declared directories is opened; a link is recorded with its
  target and is never read through.
- **What was checked is what is used.** A directory or a file is opened, then its device and inode are
  compared with the ones listed; a pipe, socket or device is listed and never opened.
- **Bounds.** At most 100,000 entries and 24 levels, checked while a directory is read and before it
  is sorted; a file larger than 512 MiB, or one that takes more than 60 seconds to hash, fails the
  run and is named; more is a failure, never a short record. The wait for the host to settle is
  at most 60 seconds.
- **A terminate signal** at any point, including while the arguments are read, is exit 2.
- **Commands** are fixed argument lists with no shell, a fixed environment and a 120 second limit;
  their output is never repeated, and an error names the command and its exit status only.
- **The store** is made `0700` if absent, and refused if it is a link, not root's, or open to
  others; a record or an index that others can read, a link, or a file that is not exactly the
  shape the program writes is refused. A second writer is refused while one holds the store, which
  also covers `pin` and `unpin`.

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
writer, a link in place of the store, pins, the order of records) and the whole program through
`main`. The sabotage test breaks one control at a time in a copy of the program (no link followed,
a linked directory entered, the device and inode checks, a forbidden root below a walked directory,
exit status one on a difference, a crash as a failure, record mode, a record others can read, the
ephemeral rule, the owner of a port, the settle wait, the folding of on-demand services, pruning
and pins, the refusal to replace, the refusal of a record with no files, a printed hash, the word
`upgraded`) and requires the probe of that control to go red by a wrong answer, never by a
crash of the copy.

The container test installs the role on a systemd image, waits for `systemctl is-system-running
--wait`, records, and requires `compare` to exit 0 and print `clean`; then twenty more single
compares, each of which must be clean (there is no retry). Then it refuses a second record, pins and
unpins, adds a unit, changes a file's mode, changes its content, adds a link to a file of secrets,
and removes a package, each in turn, and requires exit 1 with exactly the line that names it; puts
each back and requires clean; and requires exit 2 for a commit with no record and for a record
others can read, and for a `--no-files` record that it prints `files not compared` and exits 2.

## How it is delivered

Only through the gated workflow (ANS-17). No playbook applies this role yet.

## Named limits

- **Nothing runs it.** Calling `record` after an apply and `compare` after a return is another change.
- **Roles still to declare.** Every role except `host_record`. A role that is applied to a host
  today is not touched by this change: declaring is a change to that role, made on its own.
- **A role removed from a host leaves its declaration.** The directory is still recorded; if it
  no longer exists the files simply have no entries.
- **A declaration is read at `record` time.** A directory declared after a record is not in it.
- **The record is only as good as the declaration.** A path a role writes and does not declare is
  not compared.
- **A service that runs on demand is `idle`.** If a socket-activated or timer-started service is
  stopped for good, only its trigger unit shows it; a service that has `failed` is recorded
  `failed`.
- **Ports of a login or a container are not seen.** See the rule under ports above.
- **No ACLs, extended attributes or file capabilities** are recorded, only owner, group, mode and
  hash. A declared directory that is itself a link is recorded as a link and not entered, so a
  declaration should name the real directory. A declaration naming `/lib/...` or `/bin/...` fails
  for good on Debian 13, where those are links.
- **A pinned record whose file is lost** is not listed. `unpin` still clears the pin.
- **Docker's own view.** Image digests are the ones the daemon reports for each container.
- **Debian only.** The package and unit collectors call `dpkg-query` and `systemctl`.

## How to change it safely

1. Add a section by adding its name to `SECTION_ORDER`, its word to `NOUNS`, a pure parser with a
   fixture test, and a collector in `production_collectors`. Raise `SCHEMA` for a change of shape;
   `compare` refuses a record of another schema, and `INDEX_SCHEMA` for the index.
2. State a new exclusion in the list above and test it on a fixture.
3. Break a control in `tests/unit/test_host_record_sabotage.py` before trusting the test of it.
4. Keep the program standard-library only and typed (`mypy --strict`).
