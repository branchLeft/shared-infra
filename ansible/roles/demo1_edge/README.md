# demo1_edge

Runs the demo edge on demo1: Caddy (the `demo-edge` image, Caddy with the Hetzner DNS-01 module) serving one wildcard site, `*.<base>`, behind the demo gate.

**Off by default.** With `demo1_edge_enabled: false` (the default) the role prints a stated skip and changes nothing on demo1.

## The switches

| Switch               | Default | Set by         | What it does                                                                                                                                                                                                                                        |
| -------------------- | ------- | -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `demo1_edge_enabled` | true    | a pull request | The role's master switch. False writes nothing.                                                                                                                                                                                                     |
| `demo1_edge_open`    | false   | a pull request | Opens the demo to visitors. go-live runs with no own-trial door.                                                                                                                                                                                    |
| `demo1_edge_private` | true    | a pull request | Opens the trials of people on the approved list (not only ours): go-live runs with `--own-trial-only` and exactly the slots of `demo1_build_edge_slots` (all of 0 to 6 by default). An empty list means `none`: the front door refuses every trial. |

**On** (`enabled` true, one of `open` or `private` true): the role checks the candidate and runs the pinned go-live program. The live Caddyfile is written only by go-live. The edge is restarted when the copy of the Caddyfile it last started with (`loaded.Caddyfile` in the state directory) is not the live file, so a run that failed after go-live is finished by the next run.

**Off** (`enabled` true, `open` and `private` both false): the role removes the live Caddyfile, stops the edge and disables its unit, so no reboot starts it. Closing needs no DNS token, candidate or image: it checks only the pin and docker.

**Refused, before any write, whether or not the edge is enabled:**

- `demo1_edge_open` and `demo1_edge_private` both true.
- `demo1_edge_private` true with a slot list that is missing, is not a list, has more than seven slots, or names a slot outside 0 to 6, or repeats one.

## Turning it on, and off

- **Private, for the approved list:** `demo1_edge_enabled: true` and `demo1_edge_private: true`, with `demo1_build_edge_slots` set to the slot numbers 0 to 6 (or `[]` for none). Merge it through the owner's gate. Needs the image pin (shared-infra#2100) before the role will write anything.
- **Off:** set `demo1_edge_private: false` (and `demo1_edge_open: false`). The next apply removes the live Caddyfile and stops the edge. Leaving `demo1_edge_enabled` true keeps the unit installed and disabled.
- **Open to visitors:** `demo1_edge_open: true` alone. It is the owner's decision and is not set by any trial.

## What it does with the switch on

Every refusal comes before any write.

1. Refuses an image that is not `name@sha256:<64 hex>`. The name is `branchleft/demo-edge`, the name the front door's pin file gives. The pin is empty until demo-edge-image.yml's first signed digest on main sets it; empty means off.
2. Refuses a host with no `/usr/bin/docker`.
3. Refuses a DNS token that is not placed at `/etc/branchleft/secrets/demo-zone-caddy-demo1-wildcard` as a plain, root-owned, non-empty file with group root or 65532 and mode 0640 at most. The token is never read. It arrives by the gated apply's push delivery (`demo1-dns-token`), placed by `demo1_build`.
4. Ends with a stated wait, writing nothing, while the pinned image is not on the host (`No such image`) and no live Caddyfile is placed. Otherwise refuses an image not loaded under the pinned digest, and a pin file (`/etc/branchleft/demo-edge.image.env`) that does not hold `DEMO_EDGE_IMAGE=` with the same image. The unit starts that image from the pin file. The role never pulls.
5. Refuses a missing candidate Caddyfile at `/var/lib/branchleft/demo-candidates/front-door.Caddyfile`, which `demo1_build` stages and judges.
6. Checks the candidate: a copy in a root-only scratch directory, run through `caddy validate` in the pinned image with `--network none`. A refusal removes the copy and changes nothing live. Caddy's message is withheld.
7. With `demo1_edge_open` or `demo1_edge_private` true, runs the pinned go-live program (see "The switches"). A refusal by go-live stops the apply with its own sentence and leaves the live file as it was.
8. Writes `/etc/systemd/system/branchleft-demo-edge.service`: `docker run --pull never --network host --user 65532:65532 --cap-drop ALL --cap-add NET_BIND_SERVICE`, with read-only mounts of the live Caddyfile and the token and writable `/data` and `/config`.
9. Starts the edge only when the live Caddyfile exists. It restarts the edge when `loaded.Caddyfile` differs from the live file, or is missing; the copy is written after the edge starts. A changed image pin (`loaded.image.env`) or a replaced DNS token restarts it too, because Caddy reads the token only at start. The token is compared by the time its file was last written (`loaded.token-time`), never by its content. A changed unit file alone takes effect at the next restart.
10. With both switches false, closes the door instead: removes the live Caddyfile, stops the edge and disables its unit (see "The switches").

## Opening the demo: `demo1_edge_open`

- Default false. The value is a repository value, set by a pull request, merged once by the owner.
- When true, the role runs the pinned `demo_go_live.py` (the release's copy, exported by demo1_build as the play fact `demo1_build_release_provision_dir`) after the candidate check. The program places the live Caddyfile at `/etc/branchleft/demo-edge/Caddyfile`, and it refuses while any test stand-in is loaded. That refusal stops the role with the program's own message. The role does not bypass it.
- Ruling of 4 Oct 2026 (the owner's, on the go-live question): install now with the stand-ins, on condition that the go-live step refuses while any stand-in remains.

## What it never does

- With the switch off it never writes the live Caddyfile.
- With the private switch it routes no slot beyond the list it is given: go-live reads the finished configuration and refuses any other route.
- It never pulls, loads or tags an image, never touches DNS, and never reads the token.
- The unit has `ConditionPathExists` on the live Caddyfile, so nothing starts before go-live places it.

## Stated limits

- Validation does not mount the token. `caddy validate` does not read it, so a missing token file is judged by the refusal in step 3 instead.
- `demo1_build`'s judge (`judge_caddy_config.py`) is not run here; it runs at staging, in the same apply.
- The image is not fetched here: the release carries the pinned image to demo1. While docker answers `No such image` for the pin and no live Caddyfile is placed, the role says it waits and ends, changing nothing; otherwise a pin that is not loaded is refused by name.

## Tests

- `tests/unit/test_private_switch.py`: the switches are off by default; both switches true, or a bad slot list, is refused before any install task; closing removes the live Caddyfile and disables the edge; the private switch runs go-live with `--own-trial-only`; a go-live refusal stops the apply; a restart happens when the edge's loaded copy differs from the live file; a switch off stops and disables a running edge.
- `molecule/default` (CI only): switch off; a closed run with no token; the open switch with no token (refused with its own message); the token, candidate and a stand-in image; the private switch with no slots (the stand-in go-live records `--own-trial-only none` and installs the file); a closed run removes the live file and disables the edge. Caddy itself is not run here; the stand-in docker records the calls.
- `ansible/checks/test_demo1_edge_wired.py`: the role is in demo1's playbook after `demo1_gate`, and in the host's role list.
