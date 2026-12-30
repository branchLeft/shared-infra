# activitypub_firewall

Loads the DOCKER-USER rules that confine the ActivityPub service's traffic on app-t1.
The service may be reached by edge-t only, and it may not reach other tenants' ports,
db-t1 on any port but the database's, the estate hosts, or the link-local range that
holds the cloud metadata address. A public address is allowed, as a control.

## It takes

Every value is set by the caller for the host, never defaulted (`defaults/main.yml` holds
empty values, and the apply refuses while any is empty):

- `activitypub_firewall_service_address`, `activitypub_firewall_service_port`: the
  service's container address on its Docker network, and the port edge-t reaches it on.
- `activitypub_firewall_edge_address`: edge-t.
- `activitypub_firewall_app_t1_address`, `activitypub_firewall_other_tenant_ports`: the
  app-t1 address, and the published ports of other tenants on it.
- `activitypub_firewall_db_address`, `activitypub_firewall_db_port`: db-t1 and the
  database's port.
- `activitypub_firewall_estate_addresses`: every other estate host.
- `activitypub_firewall_service_environment`: the service's environment as a dictionary.
  It has no default; the caller passes it, so the bypass check always has something to read.

`activitypub_firewall_metadata_network` (169.254.0.0/16) and
`activitypub_firewall_rules_file` have defaults.

## It changes

- Creates the directory of the rules file (`root:root`, `0700`).
- Renders `templates/docker_user.rules.j2` to the rules file (`root:root`, `0600`).
- When the file changed, runs `iptables-restore --noflush` on it. The file empties the
  DOCKER-USER chain and refills it; no other chain is touched.

## It refuses

- Any required address or port that is empty or zero: the apply stops before rendering.
- `ALLOW_PRIVATE_ADDRESS` or `SKIP_SIGNATURE_VERIFICATION` as a key of the service's
  environment: the apply stops before rendering.

## The rules

In order, first match decides; no match falls through to Docker's own forward rules.

1. Established and related connections are accepted (replies to connections already admitted).
2. Only edge-t reaches the service, on its port. Any other new connection to the service is dropped.
3. The service may not reach other tenants' ports on app-t1.
4. The service may reach db-t1 on the database's port only; every other destination on db-t1 is rejected.
5. The service may not reach any estate host.
6. The service may not reach the link-local range.

The public control, reached from the service, falls through and is allowed.

## Tests

`tests/unit/test_activitypub_firewall_rules.py` renders the template with test addresses
from the documentation ranges, parses the rule list, and runs a probe table through it.
It also checks that the defaults hold no estate value and that the bypass check is in the
tasks. It sends no packet and touches no host.

```text
cd ansible/roles/activitypub_firewall
python3 -m unittest discover -b -s tests/unit -p 'test_*.py'
```

## Not done

- The role is not in any host's role list. Adding it to `ansible/checks/host_roles` for a
  host is the owner's merge.
- The rules are loaded at runtime only. Nothing makes them survive a reboot; that needs a
  persistence step the owner chooses.
- The probe table models the rules; it does not run them against the kernel. Proof on a
  real host is the gated apply's own check, not this test.
- Address values are not validated as addresses before rendering; they are inventory
  values the caller sets.
