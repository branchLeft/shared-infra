# health_collector_host

This role installs ops1's half of the portal's health collector: one program, its service and its
timer. Once running, the program reads each tenant's drain-sidecar health text over the estate
subnet and hands it to the portal's collector inside the console container, which records each
tenant's health and version.

**The timer runs once the estate's tenant hosts are listed, and not before.** The program takes no
argument: it reads the tenants from the portal's own placement record on every run, so no tenant is
ever an input here, and onboarding stays no-touch. It needs one per-host fact, the estate's tenant
hosts and their private addresses (`HEALTH_HOSTS` in `/etc/branchleft/health-collect.env`). The role
writes that file from `health_collector_host_hosts`, which the owner sets in
`ansible/owner_vars/ops1.yml`, then enables and starts the timer. While the list is empty the role
writes no file, so the service could not start, and it holds the timer disabled and stopped.

This README is written for a maintainer who is new to the repository. It follows the order the
standard sets for a role README (ANS-14).

## What the role does, and what it does not

The program is a native host program for the reason in its own document in ghost-platform
(`portal/host/branchleft-health-collect.md`): ops1's `DOCKER-USER` policy drops every packet a
container forwards to the estate subnet, so only a host process can fetch from a tenant host, and
the control-plane database publishes no port, so only the container can write to it. The program
holds no credential: it runs `docker ps` and `docker exec` and nothing else.

The role:

1. Hashes the three vendored files where the role runs and stops, before anything is written, if
   one is missing, is not a plain file or does not match its pin.
2. Refuses a host list whose name is not the program's host-name shape, whose address is not a
   private IPv4 address (10/8, 172.16/12 or 192.168/16, dotted, no leading zero), or that names a
   host twice. The program refuses each of these too, so a bad list would otherwise stop every run.
3. Checks, and never makes or changes, `/etc/branchleft`: a real directory, root's, not writable by
   group or others. `host_inputs` makes it, first in the play.
4. Installs the program at `/usr/local/sbin/branchleft-health-collect` (root, `0700`) and the two
   units under `/etc/systemd/system/` (root, `0644`), byte for byte the pinned files, and loads
   systemd.
5. With a host list set: writes `/etc/branchleft/health-collect.env` (root, `0600`) with the one
   line `HEALTH_HOSTS="<name>=<address> ..."`, then enables and starts the timer. With it empty:
   says in the run that the collector is not running, and holds the timer disabled and stopped.

It does not take a tenant list, build the program, make the portal's half (the control plane role
delivers the console image that holds it), or make a sidecar reachable from ops1. It does not
remove an environment file when the list is emptied again: the timer is stopped, which is what
keeps the program from running.

## Interface

`health_collector_host_hosts` is a list of `{name, address}` entries, one for each host that runs
tenants. It is a fact about hosts, never about a tenant: a new tenant on a listed host adds nothing,
and a new tenant app host is one more entry. The default is the empty list, which keeps the
collector off. The owner sets it in `ansible/owner_vars/ops1.yml`, where `check_enrolment.py` reads
it as an optional list; today it holds app-t1 at the address `hetzner-host/addressPlan.ts` holds
(`TENANTS_HOST_IPS.appT1`), and a unit test holds the two equal. The names are the short names the
portal records in a tenant's placement.

`health_collector_host_source_sha` in `meta/argument_specs.yml` is the ghost-platform commit the
copies were taken from, provenance only: nothing fetches it at run time.

## Requirements

- ops1 with `/etc/branchleft` made by `host_inputs`, systemd and the host's own Python 3.

## What it changes on a host

1. `/usr/local/sbin/branchleft-health-collect` (root, `0700`).
2. `/etc/systemd/system/branchleft-health-collect.service` and `.timer` (root, `0644`).
3. With the host list set: `/etc/branchleft/health-collect.env` (root, `0600`), and the timer enabled
   and running. With it empty: the timer disabled and stopped.

Skips in check mode, stated (ANS-10): the timer's start (or its disable and stop) while the unit file
is not yet on the host (a fresh host).

## Vendored files

The program, the service and the timer are copies of `portal/host/branchleft-health-collect.py`,
`.service` and `.timer` in `branchLeft/ghost-platform`, kept under `files/ghost-platform` at the
same paths. The commit is `health_collector_host_source_sha` in `defaults/main.yml` and each file's
sha256 is in `vars/main.yml`. `ansible/checks/check_vendored_ghost_platform.py` fetches that commit
and fails when a copy differs from it by a byte. To move to a new program, change the commit, the
three files and the three checksums in one change.

## How to test it

- `tests/unit/test_health_collector_host.py` holds each vendored file to its pin and the pin list
  to the files on disk; the service's `ExecStart` to the role's program path and its
  `EnvironmentFile` to the file the role writes; the role to a host list and no tenant input; the
  name and address patterns to the program's own and to the three private ranges; the owner's list
  to app-t1 at the address plan's address; and the timer to being held off while the list is empty
  and started, after the file is written, once it is set.
- `molecule/default` applies the role with no list and reads the host: owner, mode and content of
  the program and the units against the pins, no environment file, the timer loaded, disabled and
  not running.
- `molecule/enabled` applies the role with two hosts and reads the host: the environment file's
  owner, mode and exact line, and the timer loaded, enabled and running.
  The harness runs its plan, idempotence and check steps over each, so a second apply changes nothing.

## How it is delivered

Through the gated apply (ANS-17) once ops1's playbook names the role and its host role list holds
it; both are in the same change. A gated apply installs the units, and with the owner's list set it
writes the host list and starts the timer. The first runs show in the journal and in the host-look
`journal-health` check.

## How to change it safely

- A path in a unit file moves with `vars/main.yml` and the test that holds them equal.
- Never edit a file under `files/ghost-platform` by hand: the check against ghost-platform fails.
- Do not add a tenant input, or an environment file the owner fills, to turn the collector on: the
  tenants come from the portal's placement record, and `HEALTH_HOSTS` is a per-host fact.
- The name and address patterns follow the program (`HOST`, `parse_hosts`); change them with the
  program's, in one re-vendoring change.

## Named limits

- A listed host's health router must be reachable from ops1 over the estate subnet, on the tenant's
  health port (`app_host_port + 2`). A tenant on a host that is not listed, or one that cannot be
  reached, is recorded as `unknown`, never healthy.
- A demo slot's sidecar is on a unix socket in a directory only that slot's health router can
  enter, so its tenant cannot be read until a private address for it exists. That is separate
  host work.
- The test container has no Docker and no console container, so Molecule shows the delivery only:
  the timer's service fails there, and the scenarios do not read it.

## Clauses this role exercises

ANS-1, ANS-3, ANS-10, ANS-11, ANS-12, ANS-14, ANS-15.
