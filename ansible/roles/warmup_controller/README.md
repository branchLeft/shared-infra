# warmup_controller

This role delivers the IP2 warm-up stage controller to `ops1`, and installs the timer that runs it
once a day. The decision code lives in `branchLeft/ghost-platform` at `services/warmup-controller`
and is fetched here at one pinned commit, each module checked against its pinned digest. This role
holds no copy of it.

## What the role does

1. Makes `/opt/branchleft/warmup-controller` (its package directory and its state directory,
   `/var/lib/branchleft/warmup-controller`) and `/etc/branchleft/warmup-controller` (private to root,
   `0700`).
2. Fetches the nine modules of the controller at the pinned commit (`vars/main.yml`) and checks each
   against its pinned SHA-256. In check mode it reports each module a real run would fetch and fetches
   nothing (ANS-10).
3. Copies `warmup-controller.service` and `warmup-controller.timer` into `/etc/systemd/system`, reloads
   systemd, and enables and starts the timer.

## What it does not do

- It places no secret and reads none. The heartbeat URL is an owner-placed root-only file,
  `/etc/branchleft/warmup-controller/heartbeat.curlrc`, a curl config line `url = "..."`.
- It does not write the day's evidence file. The readers write `/var/lib/branchleft/warmup-controller/evidence.json`.
- It does not add itself to `checks/host_roles.yml`. Adding a role to a host is the owner's merge (R9).
  Until the owner adds it, nothing runs on `ops1`.
- It does not send the dead-man's-switch alert on `edge1`. That is a separate change.

## Fail closed

The service runs only when all three paths exist: the controller's `__main__.py`, the heartbeat config,
and the evidence file. A missing one holds the unit inactive, not failed. The heartbeat is sent
(`ExecStartPost`) only after the controller exits 0. A refusal (exit 2) or a ledger fault (exit 3)
sends no ping, so the dead-man's switch fires.

## Named limits

- The service runs as root, and the state files are root's. A dedicated account is a follow-up.
- The owner's cards document is not passed. A stop cannot be resumed through this unit until a
  follow-up adds it, so a stop holds until then (safe, not automatic).
- The collector's read path for `published-state.json` is set by the owner in a follow-up.

## Proof

`tests/unit/test_warmup_controller.py` reads the unit files and the vars and fails when a
guard is removed, a ping is moved before the controller runs, a schedule drifts, or a module has no
pinned digest. Run from the worktree:

```sh
python3 -m unittest discover -s ansible/roles/warmup_controller/tests/unit -p 'test_*.py'
```
