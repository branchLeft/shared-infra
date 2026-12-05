# health_collector_host

This role installs ops1's half of the portal's health collector: one program, its service and its
timer. Once running, the program reads each tenant's drain-sidecar health text over the estate
subnet and hands it to the portal's collector inside the console container, which records each
tenant's health and version.

**The timer is held disabled and stopped, because the role does not yet write the host list.** The
program takes no argument: it reads the tenants from the portal's own placement record on every run,
so no tenant is ever an input here, and onboarding stays no-touch. It needs one per-host fact, the
estate's tenant hosts and their private addresses (`HEALTH_HOSTS` in
`/etc/branchleft/health-collect.env`). The role writes no environment file, so the service cannot
start, and it holds the timer off. Turning the collector on is the change that writes that host list
(see "Named limits").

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
2. Checks, and never makes or changes, `/etc/branchleft`: a real directory, root's, not writable by
   group or others. `host_inputs` makes it, first in the play.
3. Installs the program at `/usr/local/sbin/branchleft-health-collect` (root, `0700`) and the two
   units under `/etc/systemd/system/` (root, `0644`), byte for byte the pinned files, and loads
   systemd.
4. Says in the run that the collector is not running, and holds the timer disabled and stopped.

It does not write `/etc/branchleft/health-collect.env` or `HEALTH_HOSTS`, take a tenant list, build the program, make
the portal's half (the control plane role delivers the console image that holds it), or make a
sidecar reachable from ops1.

## Interface

The role has no input to set. `health_collector_host_source_sha` in `meta/argument_specs.yml` is
the ghost-platform commit the copies were taken from, provenance only: nothing fetches it at run time.

## Requirements

- ops1 with `/etc/branchleft` made by `host_inputs`, systemd and the host's own Python 3.

## What it changes on a host

1. `/usr/local/sbin/branchleft-health-collect` (root, `0700`).
2. `/etc/systemd/system/branchleft-health-collect.service` and `.timer` (root, `0644`).
3. The timer: disabled and stopped.

Skips in check mode, stated (ANS-10): the timer's disable and stop while the unit file is not yet
on the host (a fresh host).

## Vendored files

The program, the service and the timer are copies of `portal/host/branchleft-health-collect.py`,
`.service` and `.timer` in `branchLeft/ghost-platform`, kept under `files/ghost-platform` at the
same paths. The commit is `health_collector_host_source_sha` in `defaults/main.yml` and each file's
sha256 is in `vars/main.yml`. `ansible/checks/check_vendored_ghost_platform.py` fetches that commit
and fails when a copy differs from it by a byte. To move to a new program, change the commit, the
three files and the three checksums in one change.

## How to test it

- `tests/unit/test_health_collector_host.py` holds each vendored file to its pin and the pin list
  to the files on disk; the service's `ExecStart` to the role's program path; and the role to
  having no tenant input, no environment file and a timer held disabled and stopped.
- `molecule/default` applies the role and reads the host: owner, mode and content of the program
  and the units against the pins, no environment file, the timer loaded, disabled and not running.
  The harness runs its plan, idempotence and check steps over it, so a second apply changes nothing.

## How it is delivered

Through the gated apply (ANS-17) once ops1's playbook names the role and its host role list holds
it; both are in the same change. A gated apply installs the units and leaves the collector off.

## How to change it safely

- A path in a unit file moves with `vars/main.yml` and the test that holds them equal.
- Never edit a file under `files/ghost-platform` by hand: the check against ghost-platform fails.
- Do not add a tenant input, or an environment file the owner fills, to turn the collector on: the
  tenants come from the portal's placement record, and `HEALTH_HOSTS` is a per-host fact (below).

## Named limits

- The collector does not run yet. It reads the tenants from the portal's placement record inside
  the console container, but it needs `HEALTH_HOSTS`, the estate's tenant hosts and their private
  addresses, a fact about hosts and never about a tenant. This role does not write it yet; the change
  that writes it from the estate's host record also turns the timer on.
- A demo slot's sidecar is on a unix socket in a directory only that slot's health router can
  enter, so its tenant cannot be read until a private address for it exists. That is separate
  host work.
- The test container has no Docker and no console container, so Molecule shows the delivery only.

## Clauses this role exercises

ANS-1, ANS-3, ANS-10, ANS-11, ANS-12, ANS-14, ANS-15.
