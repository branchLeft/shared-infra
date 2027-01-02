# tenant_backup_enrol

Lets the provisioning controller enrol a new tenant in backups on ops1 with no hand step.

**Off by default** (`tenant_backup_enrol_enabled: false`). Off, the role stops and removes the request watcher, its timer and its oneshot, and removes the program and the environment file. The host's identity, the exchange directories and the first-dump unit stay. The controller's side is off by the same switch: its configuration names the exchange (`backupEnrolDir`) only while this one is on.

## How a request is carried out

The controller has no privilege here, and it never waits on a dump.

1. The controller writes `requests/<slug>.json` (`{"id": <32 hex>, "slug": <slug>}`) into `/var/lib/branchleft/backup-enrol/requests/`. That directory is root's, outside the controller's own state directory (which the controller owns, so root refuses any path through it); only `requests/` is the controller's, and the controller's unit may write nothing else there.
2. `branchleft-enrol-tenant-backup.path` sees the change and starts `branchleft-enrol-tenant-backup.service`, a root oneshot; `branchleft-enrol-tenant-backup.timer` starts it again every ten minutes. The path unit is exempt from the start limit (a burst of requests would otherwise stop it for good), and the program looks again for new requests when it finishes one, so a request that arrives during a run, or a run that is killed, waits at most the timer's interval. Its own limit is three hours: one first dump is two hours ten minutes, and the program starts a request only if it can finish inside the limit.
3. The oneshot (`/usr/local/sbin/branchleft-enrol-tenant-backup-entry`, no argument) processes each request that is valid. For each request it runs the backup worker's enrolment with `--from-database-server`, so the customer comes from the database server. No controller record is read or copied. After the requests, it lists the identities on the host that have no line in the tenants file. If the identity directory is unreadable, or the tenants file is unreadable while an identity is present, it refuses the run (logs `refused: unlisted-escrow-unreadable` and exits 1) rather than report that every tenant is backed up. An old unlisted identity is reported with an `ALERT` line and exits 3 so the unit shows as failed.
4. It writes `results/<slug>.json` (root-owned, 0644): `status` is `enrolled` (first dump verified, with `dump` and `recipient`), `incomplete` (the first dump failed or was deferred; the next run completes it from the same key, no second key is made) or `refused` (the owner looks), with the enrolment's exit `code`. A request that finished (`enrolled`, `refused`) is never run again; one that is `incomplete` is run again by every later run. A store that cannot be reached for a moment (the enrolment's exit 7) is `incomplete` too, not a refusal.

After its requests the oneshot also looks, read-only, for a private identity older than six hours whose tenant is not in the tenants file (the state a death between the key and the listing leaves, and one the nightly run cannot see: it runs as the backup account, which cannot open the key directory). It prints an `ALERT` line and ends with exit 3, so the unit shows as failed; it removes and changes nothing, and never stops an enrolment. 5. The controller reads the result on its next pass. Only `enrolled` with a verified dump counts as done. Otherwise the step stays incomplete and is requested again.

### What the root side does not trust

Every path component from `/` down is checked with `lstat`: a real directory, owned by root (or the controller account where it must be), not writable by group or others. The release that `current` points to is resolved once, every component of the resolved path is checked, and the resolved path is what runs. Request files are opened without following links, must be plain files the controller owns, are capped at 512 bytes, and at most 64 pending requests are started per run (finished ones do not count; at most 1024 names are looked at). Their name, their keys, their slug and their id are each checked. Results are written to a temporary name and renamed, after removing any stale one.

### What a compromised controller could do

At most enrol an extra slug whose `ghost_<slug>` database exists on the database server, since the enrolment asks the database server (`--from-database-server`), not the controller. That includes a retired customer's database that was not dropped. It cannot invent a tenant the database server does not hold. It cannot touch another customer's key: an enrolled or half-enrolled tenant is never replaced, and a repair only completes a tenant with the identity file already on the host. It cannot read a key, because the controller is not given one, and it cannot write a result, because results are root's.

## What it installs when on

- `/usr/local/sbin/branchleft-enrol-tenant-backup-entry` (root, 0755): the program above.
- `/etc/systemd/system/branchleft-enrol-tenant-backup.path`, `.timer` and `.service`.
- `/etc/systemd/system/branchleft-backup-worker-first-dump@.service`: the release's own first-dump unit, run as the backup account (backup_worker installs only the nightly pair).
- `/var/lib/branchleft/backup-enrol/` (root, 0755), with `requests/` owned by the controller account (0700) and `results/` (root, 0755).
- `/etc/branchleft/restore-drill/identities/` (root, 0700): one private identity per enrolled tenant. The nightly run never opens it.
- `/etc/branchleft/enrol-tenant-backup.env` (root, 0600): the spare store's settings and its key, read from the values host_age_identity wrote.

## Committed settings and the sealed storage key

| Setting                                                   | Where                                                                                                                                                                                           | Status                                                                                           |
| --------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| bucket `branchleft-backup-spare`, endpoint, region `hel1` | `defaults/main.yml`                                                                                                                                                                             | committed; the bucket is declared in `hetzner/releaseRecordsBucketResources.ts`                  |
| wrapping key public line                                  | `defaults/main.yml` (`tenant_backup_enrol_wrapping_recipient`)                                                                                                                                  | given (post-quantum `age1pq1...` line, pasted by the owner 30 Dec); the role refuses while empty |
| sha256 of the public line                                 | computed by the template                                                                                                                                                                        | not typed                                                                                        |
| access key ID and secret                                  | two `host_age_identity_sealed` entries, written by host_age_identity to `/etc/branchleft/sealed/tenant-backup-spare-access-key-id` and `.../tenant-backup-spare-secret-access-key` (root, 0600) | not sealed yet (owner step); the role refuses by name while either is absent                     |

Each value is one line; the role checks its shape before it writes the environment file, and never prints it. The environment file has one `NAME=VALUE` per line, the shape the enrolment reads.

## Owner steps, in order

1. Done 30 Dec: the wrapping key's public line is committed in `tenant_backup_enrol_wrapping_recipient` (post-quantum `age1pq1...`). The private half stays with the owner in Proton Pass.
2. Create the storage key limited to `branchleft-backup-spare`, and seal its access key ID and its secret to ops1's key in one run with `python3 -I ansible/tools/seal_host_value.py ops1 tenant-backup-spare-access-key-id:root tenant-backup-spare-secret-access-key:root`. Type each value and press Enter, then copy the printed text into the card. An agent places the two files and adds their entries to `ansible/owner_vars/ops1.yml`.
3. Create a read-only key (get and list) on the dump bucket for the restore drill and give it to `backup_restore` (`backup_restore_drill_access_key_id` and its secret, with `backup_restore_drill_env_enabled: true`). The enrolment reads each customer's first dump with it, to check that the dump opens with the customer's own key and no other. The role refuses by name while `/etc/branchleft/restore-drill.env` is absent.
4. After steps 2 and 3 are applied on ops1, and the ghost-platform change is merged and a controller bundle that knows `backupEnrolDir` is released, bump `backup_worker_source_sha` and its pins to that commit. Then a follow-up PR sets `tenant_backup_enrol_enabled: true` in `ansible/owner_vars/ops1.yml` (it is `false` in this change). That one switch turns on both sides.

Nothing is typed on ops1. host_age_identity opens each sealed value with the host's identity and writes it root-only.

## What is missing on ops1 today

- `host_age_identity` runs on ops1, which has made its key. No value is sealed to it yet.
- The root program asks the enrolment for `--from-database-server` and copies no record. The backup worker's release it runs must carry that flag, or the enrolment refuses on usage (fails closed). The backup worker pin (`backup_worker_source_sha`) names a ghost-platform commit with the flag and the post-quantum recipient check (61895b9d); this change moves it there, with every release checksum.

## Tests

- `molecule/default`: one host with the real accounts, owners and modes, the real systemd units, the real root program, the real enrolment and the real nightly run. Two customers one after the other; a third whose first dump fails, completed by a later timer run with no new request; a fifth that asks while the fourth's first dump is running; an apply of the backup worker that keeps all of them; then the nightly run with all seven, as its own account with the key directory closed to it. The controller side runs through the controller's real unit as its real account, with only the program swapped for `files/controller_standin.py` (the real one is a Node program), which also probes what the controller must not be able to do. Stand-ins: the object store (`files/fake_s3.py`), Percona's `mysqldump` (`files/mysqldump`), and the controller's program. The programs are the real release files: the scenario fetches each from the pinned commit of `branchLeft/ghost-platform` (`tenant_backup_enrol_scenario_source_sha` in `vars/test.yml`) and refuses one whose sha256 is not its pin in `inputs/release.json` (the same list as `backup_worker_release_files`). No copy is committed here; when the pins move, both move with them. The container cannot run seccomp-based unit hardening (no `CAP_SYS_ADMIN`, and a scenario may not add one), so the test-only drop-ins turn off those directives and no others.
- `tests/unit/test_entry.py`: the root program against a temporary tree with real links, real modes and real files. The enrolment program is replaced by a fake runner.
- `tests/unit/test_units.py` and `tests/unit/test_env_render.py`: the units, the layout and the environment file, rendered from the real templates.
- `backup_worker/tests/unit/test_merge_render.py`: the merge that keeps enrolled tenants, rendered from the real tasks and templates.
