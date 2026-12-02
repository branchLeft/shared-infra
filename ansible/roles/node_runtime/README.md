# node_runtime

This role puts one pinned Node release on a host's PATH, so that a program that starts
with `#!/usr/bin/env node` runs. The ring controller's and the provisioning controller's
bundles on ops1 are such programs, and no other role of ops1 installs Node.

It is not the private Node that `broker_deploy` and `tenant_entry` unpack under their own
directories. Those stay as they are, and carry copies of the same pin (see "Changing the
pin"). This README follows the order the standard sets for a role README (ANS-14).

## What the role does

In this order, and each step changes only what it names.

1. Reads the machine (`uname -m`) and refuses any other than `x86_64` and `aarch64`, the two
   builds nodejs.org publishes a pinned digest for here.
2. Asks `<install root>/node-<version>-linux-<arch>/bin/node --version`. A directory that
   reports the pinned version is left alone and nothing is downloaded: a configured host
   plans no change. A missing or broken directory reads as "not installed".
3. When it is not installed: installs `xz-utils` (the tarball is `.tar.xz`), makes the
   root-owned release directory, downloads
   `https://nodejs.org/dist/<version>/node-<version>-linux-<arch>.tar.xz` with `get_url`
   holding it to the sha256 pinned in `vars/main.yml` (a mismatch fails the task and nothing
   is unpacked), unpacks it with `--no-same-owner` so every file is root's, and removes the
   tarball.
4. Points `/usr/local/bin/node` at that release's `bin/node`. `/usr/local/bin` is on
   systemd's default PATH and on sudo's `secure_path`, so a unit or a `sudo` reaches it.
5. Runs `/usr/local/bin/node --version` and stops the run unless it prints the pinned version.

It installs no `npm` or `npx` link, starts no service, opens no port, makes no account and
reads no secret.

## Inputs

None. The version, the two digests, the download address and the paths are constants in
`vars/main.yml`, because a role variable outranks the play's and inventory's, and an input
that could move the digest or the address could put an unpinned runtime on PATH. A role
variable would still lose to a `-e` extra variable; the pull route passes none of its own
(`pull_trigger` README).

## What it changes on a host

- `/usr/local/lib/nodejs/` (root, 0755), and under it one `node-<version>-linux-<arch>/`
  directory (root, 0755) holding the release.
- `/usr/local/bin/node`, a link to that release's `bin/node`.
- `/var/tmp/branchleft-node-runtime.tar.xz`, while it installs; removed after the unpack.
- The `xz-utils` package, only when the release is not yet installed.

A new release is unpacked beside the old one and the link moves. The role never removes an
older release directory.

## Check mode, and what a plan does not show

- The two reads (the machine, the version) run in check mode, so a configured host shows no
  change.
- On a host with no release, the plan shows the package, the directories, the download, the
  tarball's removal and the link as changes. The unpack is skipped in check mode (ANS-10),
  for the module's reason: `unarchive` needs its tarball to exist even under `--check`, and a
  plan has not downloaded it. The link is forced in a plan only, because the release it names
  is not there yet.
- The final `node --version` proof is skipped in check mode: there is nothing to run until an
  apply has unpacked the release.

## Failure modes

- A tarball that does not match the pin: `get_url` fails, the release directory stays empty,
  the link is not made, and the next run starts again.
- A regular file at `/usr/local/bin/node` (a hand install): the link task fails and the file is
  kept. Moving it aside is a person's decision.
- A host with no route to nodejs.org (the estate's private hosts reach package hosts through
  edge1's NAT, see `hetzner/RUNBOOK-provision-host.md`): the download fails before anything is
  changed beyond the empty directory.

## Changing the pin

A new Node release is one change in three places: `vars/main.yml` here, `defaults/main.yml`
of `broker_deploy` and `vars/main.yml` of `tenant_entry`, and the version written out in this
role's `molecule/default/verify.yml`. `tests/unit/test_node_runtime_pins.py` fails when the
three copies differ. The digests come from the `SHASUMS256.txt` nodejs.org publishes beside the
release, never from the tarball you downloaded.

## How to run the test

From the repository root, with the pinned tools installed as `ansible/README.md` describes:

```text
.venv/bin/python ansible/harness/run_harness.py ansible/roles/node_runtime
```

The scenario downloads the real tarball from nodejs.org into a Debian 13 container with no
systemd, applies the role, applies it again (zero changes), and verifies the directories, the
link, that a non-root account's `env node` prints the pinned version, and that the tarball is
gone. The unit test runs with the role unit suites.

## How it is delivered

Only through the gated workflow (ANS-17). `playbooks/ops1.yml` applies it, right after `spool_paths`
and before the two controller roles, so the runtime exists when their units are installed. Live is a gated apply that reached ops1, then a second run with
zero changes.
