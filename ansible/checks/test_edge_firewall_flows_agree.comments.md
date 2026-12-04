# Comment narrative for `test_edge_firewall_flows_agree.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-18)

```text
Check that the edge_firewall role's port lists agree with what edge1 publishes and serves.

The role accepts a short list of TCP ports on edge1: the control port, the public ports, and four
ports published on edge1's private address that reach containers through Docker. Each is a
claim about the rest of the repository, so each is held to its source here:

- the Compose files (`hetzner/edge/stack/compose.yml`, `hetzner/monitoring/stack/compose.yml`):
  every port published on a host address is accepted by a rule, or named as reaching its
  container by DNAT alone, and every rule has a publication behind it;
- the Hetzner firewall (`hetzner-host/firewalls.ts`, EDGE_RULES): the control port and the public
  ports are the ones it opens;
- the monitoring renderer (`hetzner/monitoring/render.ts`) and the Caddyfile: the scrape and
  upstream ports on edge1's private address are among the accepted ones.

A published port with no rule is a flow that default-drop would shut; a rule with no publication
is an opening for nothing. Both fail by name. Red then green: delete the 2586 rule from the
role's vars, or add a published port to a Compose file, and a test below fails.
```

## Block 2 (source lines 40-48)

```text
The Caddyfile the edge stack mounts, read from the caddy service's /etc/caddy bind mount.

Reading it from compose, not from a fixed path, means a later move of the file cannot leave
this test checking a stale copy: a missing file fails here, loudly, instead of passing.

Raises:
    LookupError: the edge compose file has no /etc/caddy bind mount, or the mount has no
        Caddyfile.
```
