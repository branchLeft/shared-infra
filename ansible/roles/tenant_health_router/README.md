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
