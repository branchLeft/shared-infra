# Pattern: removing what an older release no longer delivers

This directory is the one home of the module `owned_paths`, which a role uses to keep a host-side
record of what it delivered and, on a later run, to remove what that record lists and the present
release no longer declares. The point is a return: applying an older release after a newer one
leaves the host as a fresh install of the older release would, because the older release reads
the newer one's record and cleans up after it. The directory is also a small role that the harness
runs like `roles/`, to prove the module on two containers. It is a pattern: it is never applied to
a host and no playbook names it. Three roles use it so far (see "Roles that use it").

## What it deletes, and what it never does

It deletes, from a host that has run a release of a role and is then given a release that
declares less, only a path that all of these are true of:

- The role's own earlier record (its manifest) lists the path, and the present release does not
  declare it. It never scans a directory for strangers.
- The path is inside a directory the role declared as its own (a root), and is not the root.
- The path is a file, a link, a systemd unit file or an empty directory of the kind the manifest
  recorded, reached without passing a link.
- No other role's manifest lists the path.
- The path is not marked secret or state.
- A file or unit still has the sha256 the manifest recorded. A link still has its recorded target.
- The manifest recorded it as delivered. A path a release declared and a run died before recording
  is `pending`: no sweep touches it (see "Pending").
- A unit file is removed only after the role says it has stopped and disabled the unit.

It never:

- deletes a file that has changed since it was recorded, or one whose hash was never recorded. It
  moves that file to `/var/lib/branchleft/owned_paths/quarantine/ROLE/TIME/` and reports it. A
  quarantine name is the path with its slashes written as two underscores; past 200 bytes it is
  cut and ends with `~` and 16 hex digits of the sha256 of the whole name, so it is always the same
  for one path and never too long for the filesystem.
- forgets a path it refused to remove while the path still exists (see "Retained").
- touches a path marked `secret` or `state`: it does not open, hash, move or remove it. A secret
  that something else holds the other half of (a database login, a write-once key) stays.
- removes a directory that holds anything, or removes anything recursively.
- follows a symbolic link, in the path or at the path.
- acts on a path outside the roots, or in a root that is shallow (fewer than three parts), a
  system directory, a mount point, a link, inside another root, or around the manifests.
- treats a missing, damaged, linked or wrong-owner manifest as empty.
- stops a unit, reloads systemd, restarts anything, removes a package, an account, a database
  object, a firewall rule, a volume or a container. A role does the first two; the rest are not
  paths.

## The steps, in the order a role keeps

| Step                | Who                                     | Does                                                                                                           | Check mode                             |
| ------------------- | --------------------------------------- | -------------------------------------------------------------------------------------------------------------- | -------------------------------------- |
| 1. `plan`           | module                                  | Reads the manifest and says what would go: `to_remove`, `to_quarantine`, `units_to_stop`, the rest             | runs; changes nothing                  |
| 2. stop and disable | role, `ansible.builtin.systemd_service` | Stops and disables each unit in `units_to_stop`, first                                                         | as the module does                     |
| 3. `apply`          | module                                  | Removes and quarantines; then, if it changed, writes old entries plus declared, marking refused paths retained | reports the same lists; writes nothing |
| 4. deliver          | role                                    | Places the release's own files, directories and units                                                          | as the role does                       |
| 5. reload           | role, `systemd_service`                 | `daemon_reload`, when `reload_needed` or a unit file was placed                                                | as the module does                     |
| 6. start            | role                                    | Enables and starts the declared units                                                                          | as the module does                     |
| 7. `record`         | module                                  | Writes the manifest as the declared entries, with the sha256 each file has now, plus the retained              | does nothing                           |

`apply` takes `stopped_units`, the names the role stopped. It refuses to remove a unit file whose
name is not in it, so a role that skips step 2 does not remove a running unit's file: the unit
is reported as refused with `unit_not_stopped`.

Why two writes of the manifest. A crash can come between any two steps, and the next run recovers:

| Crash after                    | State left                                                         | Next run                                                                                                 |
| ------------------------------ | ------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------- |
| plan                           | nothing changed                                                    | the same plan                                                                                            |
| stop and disable, before apply | a unit stopped, its file present                                   | stops again (no change), removes it                                                                      |
| part of apply                  | some paths removed, manifest still the old one                     | a removed path is `gone`, the rest are removed                                                           |
| apply, before delivery         | files removed; the manifest the old entries plus the declared ones | delivers; record writes the final manifest                                                               |
| part of delivery               | the manifest lists what the release may have placed, as pending    | an older release leaves it, names it in `undelivered`, forgets it                                        |
| delivery, before reload        | a unit file gone or new, systemd not told                          | `reload_needed` is true while the manifest lists a unit the release does not declare, so the reload runs |
| the manifest's temporary file  | the old manifest whole, a stray `.OWNER.json.*`                    | the next write removes the stray and writes by rename                                                    |
| record                         | the manifest as `apply` left it                                    | record runs again                                                                                        |

The choice, and why. The manifest is changed only after the removals it describes have
succeeded, never before, so a run that dies half-way never forgets a path it still has to remove.
The first write (`apply`) is the old entries plus the declared ones, so a crash during delivery
leaves a manifest that covers everything the release may have placed. Only the last write
(`record`) drops what was removed, and it runs after the reload. It keeps what was refused and
still exists. Both writes are a temporary file in the same directory, fsynced, then renamed over
the manifest and the directory fsynced: a reader sees the old file or the new one, never half of
either.

## The first run, and a deleted manifest

A missing manifest is the first run only when the module has never written one for the role. The
module writes a marker, `/var/lib/branchleft/owned_paths/ROLE.adopted`, after its first manifest
and never removes it. So:

| Manifest | Marker  | Meaning                                                                                   |
| -------- | ------- | ----------------------------------------------------------------------------------------- |
| missing  | missing | The first run, or no manifest directory at all: adopt and remove nothing.                 |
| missing  | present | The manifest was deleted. Every step refuses and changes nothing.                         |
| present  | either  | A normal run. A crash between the two writes leaves no marker, which the next write adds. |

An operator who means to start again (for example after restoring a host) removes both files.

## Refusals that stop the run, with nothing changed

All of these are an error, never an empty manifest: the manifest is missing with its marker
present, is a symbolic link, is not a regular file, is owned by anyone but root, can be used by
group or others, is larger than 4 MiB, is not JSON, has another format than 1, names another
owner, lists a path that is not absolute and normal, has a key this version does not know, lists a
path twice, or marks a path protected and also carries a hash for it. The directory is refused if
it is a link, has a link above it, is not owned by root or can be entered by group or others.
Another role's manifest that cannot be read stops a run that has anything to remove, because
the module cannot then tell whose a path is.

A single listed path the module will not touch is not an error. It is skipped and named in
`refused` with its reason: `outside_roots`, `name_not_allowed`, `is_a_root`,
`claimed_by_another_owner`, `link_in_path`, `not_a_regular_file`, `not_a_link`,
`not_a_directory`, `not_empty`, `mount_point`, `unit_not_stopped`, `changed_during_run`. Each is
also a warning in the run's output. What happens to it next is in "Retained".

## Retained

A refused path that still exists is not forgotten. `apply` marks its manifest entry `retained`
with the reason, `record` keeps it though no release declares it, and every later run judges it
again and names it in `retained` (and in a warning) until one of these is true:

- it is removed or quarantined, which happens when the reason has cleared (a directory emptied, a
  unit stopped, a root declared again, the path put back as recorded);
- it is gone, which the module reads without following a link, from `/` down;
- a release declares it again, which makes it an ordinary entry.

A path that is not there is never retained, whatever the reason: for `outside_roots` and
`name_not_allowed` the module cannot act on the path, only read whether it exists. Two reasons
are never retained: `is_a_root` (a root is the role's own, and is never removed) and
`claimed_by_another_owner` (the other owner's manifest lists it and removes it, and two
retaining owners would each wait for the other). A run with nothing changed since the last one
changes nothing: the manifest bytes are the same and `changed` is false, though each retained path
is still reported.

## Pending

`apply` writes a path a release declares, and the manifest has not listed as delivered, as
`pending`: no hash, and nothing says the module put what is there. A run that dies before `record`
leaves it so. No sweep touches a pending entry: it is not removed, not quarantined. A later release
that no longer declares it leaves whatever is at the path, names it in `undelivered`, and drops
the entry; a release that declares it again keeps it pending until `record` has hashed what the
role placed, and then it is an ordinary entry. This is the cost of never moving a file the module
cannot show it delivered: after a crash in delivery, an older release leaves what the newer one
had placed, and says so.

## The manifest

`/var/lib/branchleft/owned_paths/ROLE.json`, root, `0600`, in a root-only `0700` directory. Format
1 is frozen: a test holds the exact bytes, and every later version must read a version 1 file.
Two optional keys of an entry, `status` and `reason`, were added to format 1 before any role
adopted the module, so no host holds a manifest without them; from the first adoption nothing is
added to format 1. The format is an integer: `true` and `1.0` are refused, not read as 1. Entries
are sorted by path and the file holds no timestamp, so a round trip leaves it byte-identical.

```json
{
  "entries": [
    { "kind": "file", "path": "/opt/ROLE/files/app.conf", "sha256": "64 hex digits" },
    { "kind": "unit", "path": "/etc/systemd/system/ROLE.timer", "sha256": "64 hex digits" },
    { "kind": "link", "path": "/opt/ROLE/files/current", "target": "releases/1" },
    { "kind": "directory", "path": "/opt/ROLE/files/extra.d" },
    { "kind": "file", "path": "/etc/ROLE/key", "protect": "secret" },
    { "kind": "file", "path": "/opt/ROLE/files/new.conf", "status": "pending" },
    {
      "kind": "directory",
      "path": "/opt/ROLE/files/old.d",
      "reason": "not_empty",
      "status": "retained"
    }
  ],
  "format": 1,
  "owner": "ROLE"
}
```

`status` is `pending` or `retained`; `reason` is only on a retained entry, and is one of the
refusal reasons that retain. A pending entry has no hash or target, and a protected entry has no
status. It holds paths, kinds, hashes of non-secret files, link targets, those two marks and
nothing else. A path
marked `secret` or `state` carries no hash, because a hash of a small secret can be guessed, and
the module never reads the file.

## Interface

The module's own interface is its `DOCUMENTATION` block, which `ansible-doc` renders:

```text
.venv/bin/ansible-doc -t module -M ansible/patterns/owned_paths/library owned_paths
```

`meta/argument_specs.yml` declares the one variable of the pattern's own role, `owned_paths_release`.
It exists only for the test.

## Requirements

- ansible-core at the version pinned in `ansible/requirements.txt`.
- Python 3.13 on the target, the floor of every host (PY-3).
- Root on the target: the manifest and its directory must be root's.
- A Linux filesystem with `openat` semantics (`O_NOFOLLOW`, `dir_fd`), which every host has.

## What it changes on a host

The pattern's own role, at release A, makes `/opt/owned_paths_example/files` and writes
`base.conf` and one service unit, `owned_paths_example_base.service`, enabled and started. At
release B it adds `extra.conf`, a directory `extra.d` holding `inner.conf`, a service unit and a
timer. The module writes `/var/lib/branchleft/owned_paths/owned_paths_example.json` and its
marker. Applying A after B removes what B added, quarantines the file the scenario edits by hand,
and leaves the rest.

## How to run the test

From the repository root, with the virtual environment the harness README describes:

```text
.venv/bin/python ansible/harness/run_harness.py ansible/patterns/owned_paths
```

The scenario has two containers. `round_trip` is converged at release B, a file B added is edited
by hand, release A is applied in check mode (which must list the removals and change nothing), and
then release A is applied. `fresh` is converged at release A only. `verify.yml` asserts that the
two are equal in every path under the release's directories, the unit files and enable links,
the units systemd holds and the manifest, and that the hand-edited file is in quarantine with its
edit. The one difference allowed is the quarantine directory.

The unit tests need no container and run from this directory with `library/` on the path:

```text
cd ansible/patterns/owned_paths
PYTHONPATH=library ../../../.venv/bin/python -m unittest discover -b -s tests/unit
../../../.venv/bin/mypy --strict library tests/unit
```

The role that links the module runs these tests in its own unit suite too. The test
`ansible/checks/test_owned_paths_pattern.py` runs them, lints them, and breaks the module in 40
named ways, one for each guard. Each break must turn red the unit test named for it. When a
guard is changed, its row there changes with it.

## How it is delivered

It is not delivered to a host as a pattern. A role carries the module by a symbolic link in its
own `library/`, and a host receives it with the role, from the signed checkout.

## How to change it safely

A change here changes every role that links the module, and `ansible/checks/ci_select.py` reads
the links, so the shard of each of them runs. Every guard above has a unit test and a
row in `ansible/checks/test_owned_paths_pattern.py` that breaks it. A change to a guard breaks the
row: change both, and run the check. A change to the manifest format is a new format number, never
an edit of format 1.

## Roles that use it

- `slot_image_textfile`: links `roles/slot_image_textfile/library/owned_paths.py` and this directory's unit
  test. It records the program and the two units it places, in `/usr/local/sbin` and
  `/etc/systemd/system`, each root limited to names that start with `branchleft-slot-image-textfile`.
- `erasure_late_textfile`: links `roles/erasure_late_textfile/library/owned_paths.py`. It records the reader and its
  two units, in `/usr/local/sbin` and `/etc/systemd/system` (each root limited to names starting with
  `branchleft-erasure-late-textfile`), and the switch file in the node_exporter textfile directory (limited to names
  starting with `branchleft_erasure_late_switch`); a switch off removes them.
- `ci_jump`: links `roles/ci_jump/library/owned_paths.py` and this directory's unit test. It records
  the key file and the sshd drop-in of each jump account whose flag is on, in `/etc/ssh/authorized_keys.d`
  and `/etc/ssh/sshd_config.d`, each root limited to the names the role gives its files, so that a
  release which no longer manages the keys removes them. It removes in one apply, checks and reloads
  sshd after it, and puts the files back from memory if the check or the reload fails: the module
  removes paths and the role orders the rest around it. The key directory is a root, which the
  module never removes, so the role proves it made the directory with its own mark file.
- `host_baseline`: links `roles/host_baseline/library/owned_paths.py` (not this directory's unit
  test: the role's other unit test imports Ansible's controller code, which changes what this
  one sees in the same process). It records its two sshd drop-ins in `/etc/ssh/sshd_config.d`,
  the root limited to `01-branchleft-` and `02-branchleft-`, orders the removal, `sshd -t`, the
  reload and the rollback as `ci_jump` does, and records last in the sshd half.

The first adopter freezes the manifest bytes in its own unit test, and proves in its Molecule
scenario that the first apply on an instance with no manifest removes nothing, that a release which
stops declaring a path removes that file alone, and that a path outside the roots is refused.

## How a role uses it

1. Link the module into the role: `ln -s ../../../patterns/owned_paths/library/owned_paths.py
library/owned_paths.py` from the role's directory, and the unit test as `restart_stamp` does.
2. Build `declared` from the variables the delivery loops already read, so the list and the
   delivery cannot disagree, and keep the owner's name and the roots in `vars/main.yml`.
3. Copy the task order of `tasks/main.yml`: plan, stop and disable, apply, deliver, reload,
   start, record. Read `reload_needed` and the placement results; use no `notify`.
4. Mark every secret and every write-once or state path `protect: secret` or `protect: state`.
   Anything a database, a volume or a person holds the other half of is one of these.
5. A directory other roles write into, such as `/etc/systemd/system`, is a root only with
   `name_prefixes`, and the role's files there must start with one.

## Named limits

- It removes paths. It cannot return an account, a package, a database object, a firewall rule
  or a container, and a release that adds one of those is not returnable by it.
- The first release that adopts it is not returnable: no earlier manifest exists. The record is
  only as old as the role's adoption of the module.
- A path the role stopped listing in `declared` before it adopted the module is never found.
- A removed unit's instances (`name@.service`) are not stopped by the module: it names no
  template, and the role must stop the instances it started.
- One writer at a time is assumed. The pull route runs one apply per host.
- The quarantine is never pruned. It holds only what an operator changed by hand, and the run
  reports it.
- A check-mode `apply` reports a directory as removable when everything in it is going too.
- A retained path is reported on every run until it clears, and nothing here clears it for the
  role: a directory a person keeps filling stays named. The module has no way to give a path up.
- A pending path is left behind when a run dies in delivery and an older release then returns
  (see "Pending"); the run names it, once.
- The module runs as root and trusts root's own files: an attacker who is already root can
  forge a manifest, and `refused` is not a defence against that.
