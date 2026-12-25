# tenant_health_router

Runs the tenant-mode health router on an app host, one systemd unit per claimed tenant. The router
is ghost-platform's `demo-host/provision/health_router.py` at the commit in
`tenant_health_router_source_sha` (ghost-platform PR 1502, tenant mode: GET `/healthz` on the
claim's health port, and the collector's header).

## What the role does, and what it does not

- Off by default: `tenant_health_router_enabled` is `false`. With it off, the role reads and writes
  nothing.
- When on, it refuses a bind address that is not one private IPv4 address. The address is the host's
  own, read from `/etc/branchleft/tenant-entry/bind-address`, which `tenant_entry` writes.
- It reads each claim marker in the tenant register (`<slug>.json`: `uid` and the app port) and
  refuses a marker whose uid is outside 30000 to 30999 or whose port is outside a claim block.
- It refuses a register that holds any name other than a claim marker or `bind-address` (rule
  `register-names`), before it writes anything. The entry program's hidden files are not listed. If it
  fires, the register has a file this role does not know, so the entry program may have changed how it
  names markers; read `tenant_entry`'s current markers and the file's name, and update
  `tenant_health_router_marker_name_pattern` with the entry program. The routers already running stay up.
  The refusal also fires in the plan (check mode), so a stray name in the register stops the delivery of every role to that host until it is dealt with.
- It installs the program at `/usr/local/lib/branchleft-tenant-health/health_router.py`, held to the
  sha256 in `tenant_health_router_program_sha256`. The copy under `files/` is the ghost-platform bytes
  at that commit.
- Per claim, it writes `/etc/branchleft/tenant-health/<uid>.env` (the app port, the health port
  which is the app port plus two, and the bind address), and it runs
  `branchleft-tenant-health@<uid>.service`.
- It starts only a router that is not active. A start is reported as a change only when the read a few
  seconds later finds the router active. A router that is active but not enabled is enabled, not started.
- A router that is not active a few seconds after its start stops the play at the end of this role. The
  refusal is the role's last task, so a later role (on appt1, node_exporter) does not run in that release:
  it keeps its installed version and settings and is never left half changed. Restarts notified before the
  refusal still run, because the refusal first flushes the handlers. The role records the result as facts
  only: how many routers are not active and one fixed reason word, chosen by plain text tests in a fixed
  order: `no account for its user` (systemd's exit status 217, which ends the start before the router can write
  a line), `address in use`, `address not available`, `bad setting`, or `reason not named by the journal`.
  A reason read from the journal comes from the lines of this start alone (the unit's invocation id), so an
  old line cannot name a new failure.
- The refusal is raised by `tasks/_refuse.yml`, the role's last include, not by a handler. A handler is
  flushed by any later role's `flush_handlers` (node_exporter does), so a refusal there would not hold the
  play. There is one refusal task per reason word, and each name is static and holds the reason, so the
  release log prints it as `TASK [tenant_health_router : NAME]`, because the log prints the name of a
  failed task. The refusal's message holds the router's place in the register,
  its systemd state and the reason, and no tenant uid, unit name, address or journal line. The release
  goes red for that host with this reason, and the next apply shows the same reason until the router is
  fixed. This names the cause; it does not cure it.
- A router that is restarted by the handler gets the same few seconds' wait as one that is started,
  before its state is read. The wait only makes a read later, never earlier.
- In check mode nothing is started and nothing is read after a start. A plan reports each start or
  enable that an apply would make, and does not predict a start that would fail.
- Every router runs as the role's own locked system account, `branchleft-tenant-health`. It does not run
  as the claim's uid: that uid owns the tenant's volumes and has no account on the host, and systemd
  refuses a unit whose user has none (exit status 217). The router needs no filesystem access, and the
  unit adds `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict` and `ProtectHome`.

Every apply also stops and disables the router of each tenant that is no longer claimed, and removes its
env file. With the switch off, every router is stopped and disabled, and the unit file, the program, the
env files and the routers' account are removed. So a customer who leaves loses their listener on the next
apply, and switching off leaves nothing running. The role does not switch itself on; the switch is set by
the owner in the playbook or an owner-merged vars file.

## How to see it

After a gated release with the switch on, `journal-health` on ops1 shows each tenant recorded, and
on the app host `systemctl status branchleft-tenant-health@<uid>` is `active`. The collector's probe
of `port_health` returns 200 for a colour that answers, and 503 otherwise.
