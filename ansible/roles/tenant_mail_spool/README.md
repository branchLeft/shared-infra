# tenant_mail_spool

Runs the tenant app host's one mail spool from a Compose file pinned to a ghost-platform commit.
The spool opens no connection of its own: a collector on ops1 fetches the mail later, by a path
that is not part of this role.

The switch is `tenant_mail_spool_enabled`, off by default. Off, the role holds its vendored
Compose file to its sha256 and writes nothing, starts nothing. On, it does the rest of this file.

## Inputs

- `tenant_mail_spool_enabled`: the switch, a boolean.
- `tenant_mail_spool_drain_token_sha256`: the SHA-256 of the drain token, 64 lower-case hex digits.
  Required when the switch is on; an empty or misshapen value is refused before anything is
  written. The token is never an input and never on the host: ops1 makes it and keeps it, and this
  host gets only the hash.

The pins (the ghost-platform commit `fa5a99b009b20fdf4b55d5134eceee832c15bf71`, and the sha256 of
the Compose file) are in `vars/main.yml`. Before the switch is turned on, the commit pin moves to the
commit on ghost-platform's main that holds this file. `files/ghost-platform/` holds the golden Compose file
byte for byte.

## How to switch it on

The change that sets `tenant_mail_spool_enabled` to true also removes the stack's entry from `ansible/tools/health/explained.json` and adds `mail-spool-for-all-tenant-sites` to `compose` in `ansible/tools/health/appt1.json`, with the service `mail-spool`, so the health gate then judges it.

## What it does, when on

1. Refuses an input in the wrong shape, then holds the vendored Compose file to its sha256.
2. Refuses a host without the shared Compose unit or the DOCKER-USER policy unit.
3. Checks the golden's posture: the image is pinned by digest; `restart: unless-stopped`; one
   published port, `127.0.0.1:8095:8081`; the drain token only as the interpolation
   `${SHIM_DRAIN_TOKEN_SHA256:?...}`; the drain network and the 64 slot networks 30000 to 30063, no
   more; the queue volume.
4. Writes the Compose file (unchanged from the golden), the image pin file
   `/etc/branchleft/mail-spool-for-all-tenant-sites.image.env` (one `IMAGE=` line taken from the golden, 0600, rewritten
   on every apply), and the drain token's hash file `/etc/branchleft/mail-spool-for-all-tenant-sites.env` (one
   `SHIM_DRAIN_TOKEN_SHA256=` line, 0600). The hash file is written with no_log and no diff.
5. Makes the queue volume `branchleft-mail-spool-data` once, if absent, and gives its data directory
   to uid and gid 31000.
6. Writes a drop-in for `branchleft-compose@mail-spool-for-all-tenant-sites.service` only. It orders the unit after and
   wants `branchleft-docker-user-policy.service`, adds five `iptables -C` checks before the
   start, and stops the container after a clean stop or a failed start. The shared template unit is not touched.
7. Enables and starts the unit (or restarts it when its stamp is missing or differs), then reads the container back:
   the unit is active, enabled and ordered after the policy unit; the container runs the golden's
   image; it is healthy; `docker port` shows only `8081/tcp -> 127.0.0.1:8095`; its networks are the
   drain network and the 64 slot networks. Any failure stops the apply, by name.
8. Runs `register-all` of the shared mail key module (installed by `tenant_entry`) once the read-back and
   the stamp have passed: every claimed site with mail on has its key registered again, so a spool that
   lost its queue needs no hand step. It prints counts only. One site without a key raises an alarm and
   does not stop the apply, but the step then reports a change on every run, so the delivery's second run
   is not clean and the delivery ends red for this server. A spool that does not answer stops the apply. Not run in check mode. With the
   switch off, the alarm's metric file is removed.

## The five firewall checks

The policy program writes these rules for the spool's bridge `br-mailspool` and for the mail
range `10.231.204.0/23`. Each start checks all five with `iptables -C` and refuses to start the
spool while one is missing:

- in `DOCKER-USER`: `-i br-mailspool ! -o br-mailspool -j DROP`, which stops the spool dialling
  out. Docker rebuilds that chain when it restarts, so it can be missing while the others stand.

In `INPUT`:

- `-i br-mailspool -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT`
- `-i br-mailspool -j DROP`
- `-s 10.231.204.0/23 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT`
- `-s 10.231.204.0/23 -j DROP`

## The image

The golden is the only source of the image. The shared unit pulls it with `--policy missing`, by
digest, with the registry read key the host holds. The role never pulls, and no override file is
written. There is no signature check: the digest is reviewed in the golden, and the read key's
right to this package has not been tried. If the pull fails, the read-back fails the apply by name.

## Boot

The drop-in closes the boot order for this instance. Its limit: after a power cut, dockerd starts the
container by itself from its start until this unit's checks have run. The shared unit's pull comes
before the checks; with the image on the host the pull returns at once, so the window is short.

The drop-in cannot change dockerd's own start of an `unless-stopped` container. The policy unit is
wanted (`Wants=`) and ordered before this unit (`After=`), not required: a policy unit that fails does
not cancel this unit's start, the five checks decide, and `ExecStopPost=docker compose stop` stops the
container when a rule is missing. `ExecStopPost` also runs after a clean stop. `PartOf=` keeps what
`Requires=` gave: a stop or restart of the policy unit stops or restarts the spool.

## The restart

The spool is restarted when its stamp is missing or differs, not when this run changed a file. The
stamp is one SHA-256 over the golden Compose file, the image pin line, the hash line and the drop-in,
as this run wants them. It is kept in `.tenant_mail_spool_stamp` in the project directory (root, 0600),
and it is written only after the read-back has passed, so a run that stops before that is made good by
the next run. The read-back compares the container's own drain token hash with the one the host holds;
the hash is not shown.

## Switched off later

- Switch off, with the drop-in on the host: the unit is stopped and disabled. The spool's container is
  stopped by its name with `docker stop`, for 30 seconds (the golden names no grace period, so 30 seconds is this role's choice), whatever
  state the unit is in. Then the container is read back, and the role fails by name if it still runs
  or if Docker does not answer: only `stopped` or `no such object` passes.
  The Compose file, the image pin file, the hash file, the drop-in, the queue volume and the queue are
  kept.
- Switch off, with no drop-in on the host: nothing is done, and nothing is written.
- A missing container is nothing to stop.
- In a plan: the container an apply would stop is named, and nothing is stopped.

## Not in this role

The path from ops1, and monitoring. The sites' keys are registered by `tenant_entry`'s stack step and by
step 8 above, not here. The switch itself is a value in
`ansible/owner_vars/appt1.yml`, `false` for now.

## Tests

- `tests/unit/`: reads the role's files, with no Ansible and no Docker. The golden's pin, its posture,
  the five firewall checks, the hash gate, the token line, the switch's gate, the drop-in's ordering
  (`Wants=`, `After=`, `PartOf=`, no `Requires=`) and `ExecStopPost=`, the switch-off stop and its
  read-back, the restart decided by the stamp and written after the read-back, and the token
  comparison in the read-back.
- `molecule/default`: converges on a stand-in docker with the five rules loaded in the container's own
  network namespace, then verifies them with `-C`. Its gate case takes each rule out in turn and asserts
  that the unit's restart fails before `compose up`, that `compose stop` runs, and that the stand-in's
  container is stopped. Then further cases: (b) the policy unit fails with a rule missing: the
  start is tried, refused by a check, and `compose stop` runs; (c) the switch is off with the unit failed
  and the container running: the container is stopped by its name and the unit does not run; (d) the
  stamp is removed: the next apply restarts the spool and writes the stamp back; (e) the switch is off
  and Docker does not answer: the role fails; (f) the switch is off and there is no container: the role
  passes. CI runs it; it was not
  run on the author's machine.
- `molecule/refuse`: an empty hash is refused by the input assert, and nothing is written.

Sabotages, each on a copy and each expected red on its named test: the drop-in's `ExecStopPost=` removed
(`test_exec_stop_post_stops_the_container_and_there_is_no_exec_stop`); `Wants=` made `Requires=`
(`test_the_policy_unit_is_not_required_so_its_failure_does_not_cancel_the_start`); the switch-off stop
removed (`test_the_container_is_stopped_by_its_name_whatever_the_unit_state`); the restart made to
depend on `changed` (`test_the_start_is_a_restart_when_the_stamp_says_so_and_not_when_a_task_changed`);
the stamp written before the read-back (`test_the_stamp_is_written_only_after_the_read_back`); the
token comparison removed (`test_the_container_drain_token_hash_is_compared_with_the_wanted_one_unshown`);
the switch-off read-back made to pass (`test_the_container_is_read_back_after_the_stop_and_the_role_fails_by_name`).

The vendored-file check (`ansible/checks/check_vendored_ghost_platform.py`) compares this role's
copy with `fa5a99b009b20fdf4b55d5134eceee832c15bf71` on GitHub.
