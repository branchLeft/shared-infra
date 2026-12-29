# nextcloud_backup

Installs the Nextcloud on-host backup program on the control host and holds its nightly
timer to a variable. The timer is off by default.

## What the role does

1. Refuses a timer switch that is not a boolean, and a source not pinned to a full commit
   and a sha256.
2. Downloads `control/provision/nextcloud_backup.py` from `branchLeft/ghost-platform` at the
   pinned commit (`nextcloud_backup_source_sha`), held to `nextcloud_backup_source_sha256`,
   into `/opt/branchleft/nextcloud-backup/`, root-owned, mode 0755.
3. Installs `branchleft-nextcloud-backup.service` (runs `nextcloud_backup.py run`) and
   `branchleft-nextcloud-backup.timer` (04:10 UTC, randomised by up to 5 minutes).
4. Holds the timer: `nextcloud_backup_timer_enabled: true` starts and enables it;
   `false` leaves a running timer alone unless `nextcloud_backup_timer_may_disable: true`.

## What it does not do

- It never seals the backup, never copies it off the host, never creates a key, a secret or
  a bucket. The off-host copy is the owner's (spend, London bucket) and is not in this role.
- It never starts a run. The first take-and-verify on the control host is the owner's proof.
- It adds no failure alert. The program's `run` prunes older on-host copies with `--keep`.

## Turning the timer on

`nextcloud_backup_timer_enabled: true` is a production apply: it starts a nightly take of
production data on the control host. Apply it through the gated workflow only.

## Tests

- `tests/unit/test_nextcloud_backup_role.py` checks the units, the pinned source and the
  default-off switch. Red when the role's units or defaults are broken.
- `molecule/default` applies the role in a systemd container (CI only; no Docker on the
  build machine).
