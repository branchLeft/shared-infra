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
- It installs the program at `/usr/local/lib/branchleft-tenant-health/health_router.py`, held to the
  sha256 in `tenant_health_router_program_sha256`. The copy under `files/` is the ghost-platform bytes
  at that commit.
- Per claim, it writes `/etc/branchleft/tenant-health/<uid>.env` (the app port, the health port
  which is the app port plus two, and the bind address), and it runs
  `branchleft-tenant-health@<uid>.service`.
- It starts only a router that is not active. A start is reported as a change only when the read a few
  seconds later finds the router active. A router that is active but not enabled is enabled, not started.
- A router that is not active a few seconds after its start does not stop the play. The rest of the
  host's roles still run. At the end of the play, after every role, the play fails once, naming each such
  router by its place in the register, its systemd `Result`, `ExecMainStatus` and `NRestarts`, and the
  reason the journal gives: `address in use`, `address not available`, `bad setting`, or
  `reason not named by the journal`. The message holds no tenant uid and no unit name, and no journal
  line is printed, because a journal line can hold a bind address. The release goes red for that host with
  this reason, and the next apply shows the same reason until the router is fixed.
- In check mode nothing is started and nothing is read after a start. A plan reports each start or
  enable that an apply would make, and does not predict a start that would fail.
- The unit runs as the claim's own uid (`User=%i`). The register allocated that uid, so no fixed
  uid is used. The router needs no filesystem access, and the unit adds `NoNewPrivileges`,
  `PrivateTmp`, `ProtectSystem=strict` and `ProtectHome`.

Every apply also stops and disables the router of each tenant that is no longer claimed, and removes its
env file. With the switch off, every router is stopped and disabled, and the unit file, the program and the
env files are removed. So a customer who leaves loses their listener on the next apply, and switching off
leaves nothing running. The role does not switch itself on; the switch is set by the owner in the playbook
or an owner-merged vars file.

## How to see it

After a gated release with the switch on, `journal-health` on ops1 shows each tenant recorded, and
on the app host `systemctl status branchleft-tenant-health@<uid>` is `active`. The collector's probe
of `port_health` returns 200 for a colour that answers, and 503 otherwise.
