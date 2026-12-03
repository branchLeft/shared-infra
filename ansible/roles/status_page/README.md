# status_page

This role delivers the status page of the estate: a Gatus container that probes every
hostname in the site registry once a minute and shows the result, with a history that
survives a restart. The page is published on one of two addresses: ops1's private address,
which the edge proxies to over the private network (the default), or loopback, reached
through an SSH tunnel. No public address is allowed, and the public route is the edge's work,
not this role's.

## What it does, and what it does not

It writes two Gatus configuration files and one Compose file into a project directory,
brings the stack up when the content it delivers is not the content last recorded as
healthy, and records the content only after the page answers `200` on `/health` from the
host itself. Before that, every service must have a container that runs, and a container that
reports `unhealthy` or `starting` stops the run. The Gatus image declares no healthcheck, so that
term does not bite today; it judges a healthcheck if one is ever declared. A run that fails
part-way is followed by a run that tries again.

The stack has two services, both from the one pinned image. `gatus` is the page. The
`status-test-target` service is a second Gatus that answers `/health`, and the page probes
it as a component called TEST. Stopping it is the control case: a TEST incident opens
within about two probe intervals, and starting it again resolves the incident. Incidents
open and close from probe state alone, which is the rule in
`hetzner/monitoring/statusIncidents.ts`: Gatus records an event at the first changed
result, so no alert threshold is set.

It does not install Docker or the Compose plugin, publish the page on any address but
a public address, route a public hostname to it, send an alert, hold a secret, or remove a
volume. It runs no `down`, removes no orphan container and renews no anonymous volume. The
existing Prometheus and Alertmanager path stays the pager.

## Interface

[`meta/argument_specs.yml`](meta/argument_specs.yml) declares the variables and
[`defaults/main.yml`](defaults/main.yml) holds their defaults. There are two, and no secret:

- `status_page_listen_address`: `10.20.1.50`, ops1's private address (the default, so edge1 can
  reach the page), or `127.0.0.1` for a tunnel only. Any other value is refused by the specification.
  The Molecule scenario sets loopback, because its container holds no ops1 address. The role asserts it again against `status_page_allowed_listen_addresses`
  in `vars/main.yml`, and reads the Compose file as rendered and refuses any published port that
  does not start with the listen address, so the check holds if the specification is ever switched off.
- `status_page_wait_timeout`: seconds the stack may take to become healthy, used for the
  Compose wait and for the health check.

The image, the port (`8303`), the project directory (`/opt/branchleft/status`) and the
Compose project name are constants in [`vars/main.yml`](vars/main.yml), so a caller's
variable cannot move them. The image is Gatus v5.37.0, pinned by its index digest; the
image is a scratch image with no shell, so it cannot carry a Compose healthcheck, which is
why the health check runs from the host.

## Where its recipe comes from

The tasks are a copy of the `compose_stack` pattern's recipe in `ansible/patterns/compose_stack`
with this page's names, its template and its two configuration files. A role may not apply
another role (ANS-12), so a change to the recipe is carried here by hand. The parts that differ
on purpose are:

- The endpoint check is always on, and its URL is the page's `/health` on the listen address
  (`status_page_listen_address`: `10.20.1.50` by default, `127.0.0.1` only in the Molecule scenario
  or an SSH tunnel). A request to loopback gets nothing by default, because the page does not listen
  there. The
  pattern's check is optional and is skipped when its URL is empty.
- Its delay is the role's constant, floored at one second, so a delay of 0 retries without a
  division by zero. The pattern's `compose_stack_http_check_delay` has no floor.
- There are no secret files and no list of services to recreate: the page has neither.

The container check is the pattern's, including its `unhealthy` and `starting` term. The stamp covers the compose file and both configuration files with their modes, so
the first apply after a change to this copy brings the stack up once, recreating its two
containers; the `status-data` volume is kept.

## Requirements

The host has Docker with the Compose plugin, and the `community.docker` collection from the
pinned Ansible lock. The role creates no user or group; the files belong to root.

## What it changes on a host

- `/opt/branchleft/status/compose.yml`, checked by `docker compose config` on a temporary
  copy before it replaces the old one.
- `/opt/branchleft/status/stack/config.yaml` and `target.yaml`, copied from
  `hetzner/status/stack/` through the link `files/stack`. They are generated by
  `hetzner/status/render.ts` from `sites.ts`, so the hostname list has one home. Run
  `pnpm run render` in `hetzner/` after changing a hostname, and commit the result;
  `hetzner/status/render.test.ts` fails if the committed files drift.
- `/opt/branchleft/status/.status_page_stamp`, the digest of the content last brought up
  and found healthy, written last.
- The Compose project `status`: the page, the TEST target and the named volume
  `status-data`, which holds the page's history.
- The 90-day uptime collector: `/opt/branchleft/status-uptime/`, `/var/lib/branchleft/status-uptime/`
  (samples and `report.json`), and the two units in `/etc/systemd/system/` (see "The 90-day uptime").

Both services run with a read-only root file system, every capability dropped,
`no-new-privileges`, a memory limit and `restart: unless-stopped`. Neither mounts the
Docker socket, and the only host files they mount are the configuration, read-only.

## How the stack is brought up

A bring-up is due when the stamp differs from the digest of the Compose file and the two
configuration files as the repository holds them, or when a delivery task changed a file in
this run. The second case covers a file edited by hand and put back, because a container
that bind-mounts a file keeps the inode it started with. The role then recreates the
containers, checks that every service in the Compose file is running, and asks
`/health` from the host, retrying until the wait timeout. Only a `200` writes the stamp.

A plan (check mode) brings nothing up, so when a bring-up is due the running stack still holds
the content of the last apply. The plan then does not ask `/health`, and prints that it did not
and why: asking would judge the old content at the address the new content publishes, and a
plan that moves the listen address would fail although the apply brings the stack up first.
When no bring-up is due, the plan asks, so a page that is down still fails the plan. An apply
always asks.

## Run the test

From the repository root, with the tools installed as `ansible/README.md` describes:

```text
.venv/bin/python ansible/harness/run_harness.py ansible/roles/status_page
```

The test needs Docker, and the machine that runs it must not be a production host. The
scenario in `molecule/default/` replaces `docker` with a stand-in that records its calls and
runs no container, and replaces the page with a small web server that answers `/health`. It
proves the files, the arguments of every Compose call, that nothing removes data, the
refusal of a wide bind, a digest-less image and an override file, that a page which does not
answer leaves no stamp, that a container reporting `unhealthy` is refused, that a health delay
of 0 completes, and, in two `ansible-playbook --check` runs of `plan.yml`, that a plan with a
bring-up due passes without asking the page while one with none due still refuses a page that
does not answer. It does not prove that Gatus accepts the configuration or
probes anything; the first live apply does.

The listen-address refusal is the safety-class case. To see it red, remove the `choices` from
the specification and the first assert task from `tasks/main.yml`: the scenario then fails
because the role accepts `0.0.0.0`. With both restored it passes.

The renderer has its own test, run from `hetzner/` with `pnpm test`.

## The 90-day uptime

Gatus v5.37.0 does not show uptime for 90 days. It keeps hourly uptime rows for 30 days and
deletes anything older than 32 days, and its uptime API and badges accept `30d`, `7d`, `24h`
and `1h` only (its README, "Uptime", and `storage/store/sql` at that tag). So the figure is
made from samples this role's program records itself:
[`files/branchleft_status_uptime.py`](files/branchleft_status_uptime.py).

- `collect` reads the page's latest results (the last 100 per endpoint, one a minute) and
  appends each probe once to a file per endpoint (a line of unix time and 1 or 0). It must run at
  least every 100 minutes to miss none.
- `report` prints, per endpoint, the samples in the last 90 days, how many passed, the uptime
  that gives, and `coverage_percent`, the share of the window's expected probes that were
  recorded. A stretch with no sample lowers the coverage and leaves the uptime alone: it is
  never read as an outage or as a pass.

`tests/unit/test_status_page_uptime.py` checks the figure against a count made by a separate
loop over the same samples, and a seeded outage of 90 failed probes in 90 days against its
hand-worked 99.9306%. To see them red, change `WINDOW_DAYS` to 30, count a failed
probe as a pass, move the window start from `<` to `<=`, or let a sample be appended twice: each
turns tests red.

### How it reaches the host

`tasks/_uptime.yml` runs last, after the page answered `200` and the stack was recorded healthy:

- the program, copied byte for byte to `/opt/branchleft/status-uptime/branchleft_status_uptime.py`;
- the state directory `/var/lib/branchleft/status-uptime` (`0755`) and, in it, the samples
  directory (`0750`, root only);
- the oneshot service `branchleft-status-uptime-collect.service`, which runs `collect` against the
  address the page is published on (`status_page_listen_address`, port `8303`), then `report --out`
  to rewrite `/var/lib/branchleft/status-uptime/report.json` (`0644`) in one step. A failed
  collection leaves the previous report in place;
- the timer `branchleft-status-uptime-collect.timer`, enabled and started, every 30 minutes
  (`OnCalendar=*:0/30`, `Persistent=true`), well inside the 100 minutes after which the page would
  have dropped results.

The report file is the route to the figure on the host: it is the document `report` prints, and
whatever shows the 90-day figure reads it. Publishing it on a public hostname is the edge's work
and a separate change; this role holds no hostname. Until that exists the figure is read on ops1.

`tests/unit/test_status_page_uptime_timer.py` fails if the program is not copied, the timer is not
installed, enabled and started, the units do not collect from the page's own address, or the
service does not write the report. To see it red, delete the include of `_uptime.yml` from
`tasks/main.yml` or the task that enables the timer. The Molecule scenario runs under systemd, has
systemd verify both units, runs the service once against a stand-in page and reads the report.

## How it is delivered

The role is listed in the playbook of the control-plane host, after the roles that bring
that host under the gated pull and after `control_plane`, and in `ansible/checks/host_roles.yml`.
The order is the control: the page is published on the private address, and the DOCKER-USER
drop that confines that port to the gateway is installed by the last tasks of `control_plane`,
so a run that stops in `control_plane` never reaches the bind. `tests/unit/test_status_page_order.py`
fails if the page is moved before it.

The order alone is not enough, because `control_plane` restarts the firewall policy only when the
policy script or its unit changed. After a restart that failed, the next run sees no change, passes
`control_plane`, and would bind with the drop not loaded. So, when the listen address is the private
one, the role first reads the live chain with `iptables -w 10 -t filter -C DOCKER-USER` for the exact
rule the host's isolation policy inserts for the page's port (TCP, conntrack original destination, every source
but the gateway dropped) and stops the play, before it writes anything, if the rule is absent. The
read changes nothing and reports no change. In a plan the refusal cannot fire (the first plan runs
before `control_plane` has loaded the rule), so a plan prints that the apply would refuse instead
(ANS-10). Loopback needs no drop and skips the check. To see it red, remove the refusal task:
`tests/unit/test_status_page_drop_guard.py` fails, and it also fails if the rule the role looks for
changes: the test pins it as a literal. The policy that loads the rule is owned elsewhere: the
current bash installer does not carry the page's port, and the program that replaces it must insert
exactly the pinned rule. Until it does, the guard stops a private bind on ops1 and the route is
unreachable; that is the guard working, not a fault. A merge to `main`
queues the gated apply, which waits for the owner's approval. After the apply, the page is
reached at its public hostname through edge1 (the private bind on ops1 is what edge1 uses),
and still through an SSH tunnel to the loopback port. The TEST target is stopped and started
once to see an incident open and resolve.

## How to change it safely

- A new hostname goes in `sites.ts`, then `pnpm run render` in `hetzner/`. Do not edit
  `hetzner/status/stack/` by hand.
- A new Gatus version is a new digest in `vars/main.yml`. Read the release notes for the
  configuration keys first, and read the first apply's result: Gatus rejecting the
  configuration shows up there and nowhere earlier.
- Do not add a published port, a bind other than the two allowed addresses, a volume that is a host path,
  or an alerting block without changing the argument specification, the assert and the
  scenario together.
- Publishing the page on a public hostname is a separate change: it needs a registry entry,
  DNS, a certificate and a firewall rule for the port.
