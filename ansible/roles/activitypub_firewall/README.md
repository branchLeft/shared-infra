# activitypub_firewall

Loads the own-chain rules that confine the ActivityPub service's traffic on app-t1, and
re-applies them at boot. The rules live in two chains this role owns:
`BRANCHLEFT_ACTIVITYPUB` (forwarded traffic, reached by a jump from `DOCKER-USER`) and
`BRANCHLEFT_ACTIVITYPUB_IN` (traffic to this host, reached by a jump from `INPUT`).
`DOCKER-USER` and `INPUT` are never flushed; other tenants' rules in them are untouched.

## It takes

Every value is set by the caller for the host, never defaulted (`defaults/main.yml` holds
empty values, and the apply refuses while any is empty):

- `activitypub_firewall_service_address`: the service's **fixed** container address. It is
  the same value as the host's `ACTIVITYPUB_IPV4_ADDRESS` in the activitypub environment file,
  which `activitypub_app/files/compose.yml` pins on its named network. Set both to one value.
- `activitypub_firewall_service_port`: the container port edge-t reaches (the DNAT target).
- `activitypub_firewall_edge_address`: edge-t.
- `activitypub_firewall_app_t1_address`, `activitypub_firewall_other_tenant_ports`: the
  app-t1 address, and the published ports of other tenants on it.
- `activitypub_firewall_db_address`, `activitypub_firewall_db_port`: db-t1 and the
  database's port.
- `activitypub_firewall_estate_addresses`: every other estate host.
- `activitypub_firewall_service_environment`: the service's environment as a dictionary.
  It has no default; the caller passes it, so the bypass check always has something to read.
- `activitypub_firewall_dns_gateway` (optional): the Docker bridge gateway, set only if the
  service must resolve names through this host. Empty (the default) writes no DNS rule.

Defaults that need no caller value: the private ranges (10/8, 172.16/12, 192.168/16,
169.254/16, 100.64/10), the metadata address `169.254.169.254`, and the file paths.

## It changes

- Creates the directory of the rules file (`root:root`, `0700`).
- Renders `templates/activitypub.rules.j2` to the rules file: declares and empties only the
  two own chains (`iptables-restore --noflush`).
- Renders `templates/apply.sh.j2` to `/usr/local/sbin/activitypub-firewall-apply` (`0700`).
  The script restores the rules, then ensures `DOCKER-USER` and `INPUT` each jump to their
  own chain, placed below the parent's last `DROP` rule, not at the top: a jump found above it
  is removed and inserted again below. A packet those drops refuse never reaches our chain. It
  is idempotent.
- Renders `templates/activitypub-firewall.service.j2` to a systemd unit: `Type=oneshot`,
  `RemainAfterExit=yes`, `After=docker.service`. It runs the same script at boot.
- **Runs the script on every apply**, whether or not a file changed.
- Enables the unit.

## It refuses

- Any required address or port that is empty or zero: the apply stops before rendering.
- `ALLOW_PRIVATE_ADDRESS` or `SKIP_SIGNATURE_VERIFICATION` as a key of the service's
  environment: the apply stops before rendering.

## The rules

First match decides within a chain; no match RETURNs to Docker's own rules (forward) or the
host's default (input).

Forward chain, after DNAT (so `-d` is the service and `--dport` its container port):

1. Established and related connections are accepted.
2. edge-t may open new connections to the service on its port. Any other new connection to
   the service is dropped.
3. The service may not reach other tenants' ports on app-t1 (rejected).
4. The service may reach db-t1 on the database's port only. This accept comes before the
   drops that follow.
5. The service may not reach db-t1 on any other port or protocol (dropped).
6. The service may not reach any estate host, the metadata address, or any private, link-local
   or CGNAT range (dropped).
7. Everything else from the service falls through: public destinations are allowed.

Input chain, traffic from the service to this host:

1. If `activitypub_firewall_dns_gateway` is set: the service may reach the gateway on port 53
   (udp and tcp).
2. Everything else from the service to this host is dropped.

## Covered and not covered

Covered: which addresses may reach the service and on which port; the service's reach into
app-t1 (other tenants' published ports), db-t1, the estate, the metadata address, and private,
link-local and CGNAT space; and the service's traffic to this host, except DNS if set.
Rules survive a reboot through the unit, after Docker starts.

Not covered:

- **Other tenants' published ports are only partly covered.** Only the ports the caller lists
  in `activitypub_firewall_other_tenant_ports` get their own refusal. The other ports on app-t1
  are refused only if app-t1's address is also in `activitypub_firewall_estate_addresses`; the
  caller must list every other tenant's port, or the rules do not stop the service reaching it.
- **Connections already open when the rules load are not cut.** The established accept
  keeps them.
- **Public destinations are allowed**, by design. The service can still open connections to any
  public address, including services on the internet that are not estate hosts.
- **The rules match on addresses, not names.** A name the service resolves to a private address
  is caught; a public name that points to an estate address is not.
- **The probe table models the rules; it does not run them against the kernel.** Proof on a real
  host is the gated apply's own check, not this test.
- **The role is not in any host's role list.** Adding it to `ansible/checks/host_roles` for a
  host is the owner's merge. The pending script that these rules replace is untouched.

## Tests

`tests/unit/test_activitypub_firewall_rules.py` renders the templates with test addresses from
the documentation ranges, parses both chains in file order, and runs a probe table through
them, including control rows that must be allowed. It also checks that the apply script never
flushes `DOCKER-USER` or `INPUT`, that the jumps are check-then-insert, that the unit re-applies
after Docker, that the apply is not gated on a change, that the defaults hold no estate value,
and that the bypass check is in the tasks. It sends no packet and touches no host.

```text
cd ansible/roles/activitypub_firewall
python3 -m unittest discover -b -s tests/unit -p 'test_*.py'
```
