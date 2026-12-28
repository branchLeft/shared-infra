# node_exporter

This role installs Prometheus's `node_exporter` on a host, as a native binary and a
systemd unit bound to the host's own estate-subnet address. It replaces the
install steps (sections 1 to 3) of the db1 node_exporter runbook.

It is native, not a Compose service, because ops1 runs the `DOCKER-USER` policy
that drops every forwarded packet to the subnet. A published container port is
forwarded traffic; a process bound to the host's own address and reached over
`INPUT` is not.

This README is written for a maintainer who is new to the repository. It follows
the order the standard sets for a role README (ANS-14).

## What the role does

It runs in this order, and each step changes only what it names.

1. Refuses its inputs before it changes anything: the version, the digest, the
   subnet prefix and the stop percentage must have the shape the role takes.
2. Refuses to install when the host has no address in the estate subnet, so the
   exporter can never bind a public interface. The role gathers the network and
   hardware facts it reads itself (`ansible.builtin.setup` with those two
   subsets), so the play may run with `gather_facts: false`, as the pulled
   playbooks do.
3. Refuses to install when a real mount of the host is at or above the stop
   percentage (70 by default). This is the first section of the db1 runbook, now
   a check the role makes.
4. Installs the pinned node_exporter binary. If the installed binary already
   reports the pinned version, nothing is downloaded. Otherwise the release
   tarball is downloaded with its sha256 digest checked by `get_url`, extracted
   into a directory the role removes afterwards, and the binary is installed as
   `/usr/local/bin/node_exporter`, owned by root, mode 0755.
5. Creates the system user `node-exporter` with no home and no login shell, only
   when it is absent.
6. Creates `/var/lib/branchleft/backup-worker-exporter` (root, 0755) for the
   textfile collector, and `/var/lib/branchleft/support-access-exporter` (root,
   0755), the second directory the unit names. The second is the one the
   break-glass textfile writer of `breakglass_grant_host` replaces its file in on
   an app host (it makes the directory too); on every other host it stays empty.
7. Writes `/etc/default/node-exporter` with the one line
   `NODE_EXPORTER_LISTEN_ADDRESS=<the host's private address>`, rewritten every
   run so a rebuilt host does not keep a stale address.
8. Installs `node-exporter.service` as `/etc/systemd/system/node_exporter.service`,
   the same unit file on every host. Changing the binary, the environment file or
   the unit restarts the exporter once; systemd is reloaded first. The unit gained a
   third textfile flag for the hold gauge directory (`/var/lib/branchleft/ring-controller-exporter`),
   so each host that applies this role restarts the exporter once on the first run after that change.
9. Enables `node_exporter.service` and starts it.

## Where the files come from

The unit file is not copied into this role. `files/node-exporter.service` is a
symbolic link to `hetzner/provision/node-exporter.service`, the one copy the
repository has.

## Inputs

Set in `defaults/main.yml`, and listed with their rules in `meta/argument_specs.yml`:

- `node_exporter_version` and `node_exporter_sha256` pin the release. The digest is
  copied from the upstream release's own checksum list. Nothing else is accepted.
- `node_exporter_download_url` is the release tarball.
- `node_exporter_subnet_prefix` is the estate subnet, as a prefix ending in a dot.
  It is `10.20.1.` in production.
- `node_exporter_disk_stop_percent` is the disk stop, `70` in production.

The paths and the port are in `vars/main.yml`, not in `defaults/`. The unit file
names them. None of the variables is a secret.

## Where it is applied

- `ops1`, last, in `ansible/playbooks/ops1.yml`.
- `db1`, after the database stack and the backup timers and before `db1_grants`, in
  `ansible/playbooks/db1.yml`. A disk refusal here also holds back a grants change.
  That is fail-safe: the grants then stay as they were.
- `edge1`, before `exporters_and_collectors`, in `ansible/playbooks/edge1.yml`.
- `app1`, last, in `ansible/playbooks/app1.yml`, so a disk refusal holds nothing back.

- `dbt1`, `appt1` and `edget`, the tenants project's three hosts (ws#1810).
  On `dbt1` it comes before `db_t1`, so a refusal in the database role holds monitoring back
  from nothing; on `appt1` and `edget` it is last. The tenants network reuses the estate's
  range, so the default subnet prefix `10.20.1.` finds the host's own address there too. The
  tenant hosts are in `hetzner/monitoring/render.ts` as `expectedUp: false`; the flip is made
  when each is enrolled and read back answering live.

On `ops1`, the last role, a disk refusal holds nothing else back.

## Deliberate differences from the scripts

The port is one-to-one for files, modes, owners, units and order. These differ,
and each is why:

- The download is verified by `get_url` with `checksum:`, and extracted with
  `unarchive`. The script ran `sha256sum` or `shasum` itself.
- The private address comes from the facts (`ansible_all_ipv4_addresses`), not
  from `ip -4 -o addr show`. The shell `ip` command is not a task here (ANS-3).
- The disk check reads `ansible_mounts`, with the size and the space available.
  `df` can differ from this check by the reserved blocks of a volume. A mount's
  figure is rounded up, as `df` rounds it.
- The restart rule is a handler, not a `systemctl is-active` branch. The effect
  is the same: a change restarts the exporter, and an unchanged run does not.
- Check mode skips the download and the extraction, with the reason stated in the
  task file (ANS-10). A check-mode run still reports the unit and the environment
  file.

## What the role leaves out, and why

- **The `expected_up` flip** (db1 runbook sections 6 and 8). Flipping
  `expected_up` is a change to the monitoring render, which the monitoring stack's
  own runbook owns. The flip and the rollback stay as owner steps.
- **The read-back and the gate** (db1 runbook sections 4 and 5). Those are reads
  made by a person against the live Prometheus, and the role does not run them.

## What the test proves, and what it does not

The Molecule scenario runs the role in one systemd container on the estate's
Debian release. Its `verify.yml` reads every installed file, compares the unit with
its source in the repository, checks the binary's owner and mode, reads the
exporter's environment file for the container's bridge address, and asks systemd
that the exporter is active and enabled.

It does not prove:

- the three refusals (no estate-subnet address, a mount at or above the stop, a
  download with a wrong digest). Their assertions are in `tasks/main.yml` and
  `tasks/_node_exporter.yml`;
- that the exporter binds the estate address on a real host, because the test
  uses the container's bridge address;
- the scrape, the textfile collector and the alerts, which are the db1 runbook's
  read-back, section 4.

## The provisioning gauge directory

The role reads a fourth textfile directory, `/var/lib/branchleft/provisioning-controller-exporter`, the provisioning controller's step-stopped gauge. This role makes it if absent, without an owner, and the provisioning_controller_host role keeps the owner it sets. The unit also names it on the command line in `hetzner/provision/node-exporter.service`.

## Owner steps

None beyond the gate approval of the pull that applies the role.
