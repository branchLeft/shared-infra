# health_collector_host

This role installs ops1's half of the portal's health collector: one program, its service and its
timer. Once a minute the program reads each tenant's drain-sidecar health text over the estate
subnet and hands it to the portal's collector inside the console container, which records each
tenant's health and version. The portal and the console read those records.

**The timer is held off until the tenant list is set.** The service refuses to start without the
one line the list makes. With the list unset the role installs the program and both units,
removes the environment file, and holds the timer disabled and stopped, and the run says so. Setting
the list is the one step that turns the collector on.

This README is written for a maintainer who is new to the repository. It follows the order the
standard sets for a role README (ANS-14).

## What the role does, and what it does not

The program is a native host program for the reason in its own document in ghost-platform
(`portal/host/branchleft-health-collect.md`): ops1's `DOCKER-USER` policy drops every packet a
container forwards to the estate subnet, so only a host process can fetch from a tenant host, and
the control-plane database publishes no port, so only the container can write to it. The program
holds no credential: it runs `docker ps` and `docker exec` and nothing else. A colour it cannot
read is recorded as `unknown`, never healthy.

The role:

1. Reads the tenants input (unset counts as empty) and refuses a value that is not one or more
   `<slug>=<address>` words.
2. Hashes the three vendored files where the role runs and stops, before anything is written, if
   one is missing, is not a plain file or does not match its pin.
3. Checks, and never makes or changes, `/etc/branchleft`: a real directory, root's, not writable by
   group or others. `host_inputs` makes it, first in the play.
4. Installs the program at `/usr/local/sbin/branchleft-health-collect` (root, `0700`) and the two
   units under `/etc/systemd/system/` (root, `0644`), byte for byte the pinned files, and loads
   systemd.
5. With the tenants set, writes `/etc/branchleft/health-collect.env` (root, `0600`), the one line
   `HEALTH_TENANTS=<tenants>`, and enables and starts the timer. With them unset, removes that file
   and disables and stops the timer.

It does not build the program, make the portal's half (the control plane role delivers the console
image that holds it), make a sidecar reachable from ops1, or run anything by hand.

## Interface

The input is in `meta/argument_specs.yml`.

| Variable                           | Default | Meaning                                                                                                                                                                          |
| ---------------------------------- | ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `health_collector_host_tenants`    | none    | Private. Space-separated `<slug>=http://<private address>:<port>/metrics`, with a second address after a comma for the other colour. From `host_inputs`, optional, not required. |
| `health_collector_host_source_sha` | the pin | The ghost-platform commit the copies were taken from. Provenance only; nothing fetches it at run time.                                                                           |

The tenants are the owner's: a slug and the private address of its sidecar are tenant-identifying,
so they are in the host's root-only inputs file and never in the repository, a log or a diff. Every
task that reads them has `no_log`, and the one that writes them also has `diff: false` (ANS-16).
The owner adds the key once with `seed_host_inputs.py --host ops1 --set health_collector_host_tenants`
(`ansible/tools/README.md`).

## Requirements

- ops1 with `/etc/branchleft` made by `host_inputs`, Docker, systemd and the host's own Python 3.
- The control plane's console container running, for the program to hand the report to. Without it
  the unit fails each run and records nothing, which is how the failure shows.
- A tenant's sidecar `/metrics` reachable from ops1 over the estate subnet. A colour it cannot read
  is recorded as `unknown`.

## What it changes on a host

1. `/usr/local/sbin/branchleft-health-collect` (root, `0700`).
2. `/etc/systemd/system/branchleft-health-collect.service` and `.timer` (root, `0644`).
3. With the tenants set, `/etc/branchleft/health-collect.env` (root, `0600`); with them unset, it is
   removed.
4. The timer: enabled and started with the tenants set, disabled and stopped without.

Skips in check mode, stated (ANS-10): the timer's enable and start while the unit file is not yet
on the host (a fresh host), and the timer's restart handler (check mode writes no unit).

## Vendored files

The program, the service and the timer are copies of `portal/host/branchleft-health-collect.py`,
`.service` and `.timer` in `branchLeft/ghost-platform`, kept under `files/ghost-platform` at the
same paths. The commit is `health_collector_host_source_sha` in `defaults/main.yml` and each file's
sha256 is in `vars/main.yml`. `ansible/checks/check_vendored_ghost_platform.py` fetches that commit
and fails when a copy differs from it by a byte. To move to a new program, change the commit, the
three files and the three checksums in one change.

## How to test it

- `tests/unit/test_health_collector_host.py` holds each vendored file to its pin and the pin list
  to the files on disk; the service's `ExecStart` and `EnvironmentFile` to the role's paths; the
  template to the variable the service expands; and the tenants shape to what the program takes and
  to the texts that could break out of the environment file.
- `molecule/default` applies the role with the tenants set and reads the host: owner, mode and
  content of the program and the units against the pins, the environment file as exactly one
  line, the timer enabled and active, five refusal cases, and a scan of the scenario's log for a
  tenant's slug and address. The harness runs its plan, idempotence and check steps over it.
- `molecule/inert` applies it with the tenants unset, over an environment file an earlier apply
  left, and requires the program and units installed, the file gone and the timer off and stopped,
  and a second apply that changes nothing.

Not shown by either: that the program reads real sidecars and the console container records the
result. That is the first live read on ops1, through the `journal-health` host look.

## How it is delivered

Through the gated apply (ANS-17) once ops1's playbook names the role and its host role list holds
it; both are in the same change. The owner then sets the tenants input on ops1 once. With the input
unset a gated apply installs the units and leaves the collector off.

## How to change it safely

- A path in a unit file moves with `vars/main.yml` and the test that holds them equal.
- Never edit a file under `files/ghost-platform` by hand: the check against ghost-platform fails.
- Do not turn the timer on without the environment file: the service would fail every minute.
- The tenants shape keeps a quote, a dollar sign, a hash, a backslash and a line break out of the
  environment file. Widen it only with a test of what it newly admits.

## Named limits

- The tenants are a host input, so a tenant added to the portal is read only once the owner adds it
  to that input. The collector reads what it is given, never what the portal lists.
- A demo slot's sidecar is on a unix socket in a directory only that slot's health router can
  enter, so its tenant cannot be listed until a private address for it exists. That is separate
  host work.
- The test container has no Docker and no console container, so the Molecule scenarios cannot show
  a run recording a reading; they show the delivery.

## Clauses this role exercises

ANS-1, ANS-3, ANS-10, ANS-11, ANS-12, ANS-14, ANS-15, ANS-16.
