# Comment narrative for `test_sweego_receiver_wiring.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-9)

```text
Check how the sweego_receiver role is wired to edge1, and what that lets through.

The role has two host ports it takes from the host's owner variables. This test holds them to the
three other places that decide who can reach a port on edge1: the edge's list of ports it may
proxy to (hetzner/edge/render.ts), the public cloud firewall (hetzner-host/firewalls.ts), and the
role's own place in the playbook and in the host's role list. The webhook port is one the edge
proxies to; the drain port is reachable from ops1 alone (the role's DOCKER-USER rules) and must
never become an edge upstream, nor be opened to the internet.
```
