# demo1_edge

Runs the demo edge on demo1: Caddy (the `demo-edge` image, Caddy with the Hetzner DNS-01 module) serving one wildcard site, `*.<base>`, behind the demo gate. Refs branchLeft/workspace#1254.

**Off by default.** With `demo1_edge_enabled: false` (the default) the role prints a stated skip and changes nothing on demo1.

## What it does with the switch on

Every refusal comes before any write.

1. Refuses an image that is not `name@sha256:<64 hex>`.
2. Refuses a host with no `/usr/bin/docker`.
3. Refuses a DNS token that is not placed at `/etc/branchleft/secrets/demo-zone-caddy-demo1-wildcard` as a plain, root-owned, non-empty file with group root or 65532 and mode 0640 at most. The token is never read. It arrives by the gated apply's push delivery (`demo1-dns-token`), placed by `demo1_build`.
4. Refuses a missing candidate Caddyfile at `/var/lib/branchleft/demo-candidates/Caddyfile`, which `demo1_build` stages and judges.
5. Refuses an image not loaded on the host under the pinned digest. The role never pulls.
6. Checks the candidate: a copy in a root-only scratch directory, run through `caddy validate` in the pinned image with `--network none`. A refusal removes the copy and changes nothing live. Caddy's message is withheld.
7. Writes `/etc/systemd/system/branchleft-demo-edge.service`: `docker run --pull never --network host --user 65532:65532 --cap-drop ALL --cap-add NET_BIND_SERVICE`, with read-only mounts of the live Caddyfile and the token and writable `/data` and `/config`.
8. Starts the edge only when the live Caddyfile exists, and restarts it when the unit changed.

## What it never does

- It never writes the live Caddyfile at `/etc/branchleft/demo-edge/Caddyfile`. Only the owner's go-live step places it (`demo_go_live.py --install`). That step refuses while any test stand-in is loaded. A role that wrote the live file would open the demo without that check.
- It never pulls, loads or tags an image, never touches DNS, never reads the token, and never runs go-live.
- The unit has `ConditionPathExists` on the live Caddyfile, so nothing starts before go-live.

## Stated limits

- Validation does not mount the token. `caddy validate` does not read it, so a missing token file is judged by the refusal in step 3 instead.
- `demo1_build`'s judge (`judge_caddy_config.py`) is not run here; it runs at staging, in the same apply.
- A change to the live Caddyfile made by go-live does not restart the edge. The owner restarts the unit.

## Tests

- `molecule/default`: switch off; a run with no token (refused with its own message); the token, candidate and a stand-in image; the unit is written with the pinned image, no pull, and the candidate check runs with no network. The live Caddyfile is never written and the edge is not started. Caddy itself is not run here; the stand-in docker records the calls.
- `ansible/checks/test_demo1_edge_wired.py`: the role is in demo1's playbook after `demo1_gate`, and in the host's role list.
