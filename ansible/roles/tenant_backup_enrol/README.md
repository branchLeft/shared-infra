# tenant_backup_enrol

Lets the provisioning controller enrol a new tenant in backups on ops1 with no hand step. Refs branchLeft/workspace#1803.

**Off by default** (`tenant_backup_enrol_enabled: false`). Off, the role removes the sudoers rule, the program, the environment file, the sealed copy and root's copy of the record, and nothing else.

## What it installs when on

1. `/usr/local/sbin/branchleft-enrol-tenant-backup-entry` (root, 0755): takes exactly one argument, a tenant slug. It refuses anything else, refuses a record it cannot check (a link, a file another user can write, a path through a directory another user can write), and then runs the backup worker release's `enrol_tenant_backup.py --controller-record`.
2. `/etc/sudoers.d/branchleft-enrol-tenant-backup`: lets `provisioning-controller` run that one program as root. The rule names the program and passes any argument; the program is the check on the argument.
3. `/etc/branchleft/tenant-backup-enrol/controller-stack.json` (root, 0640): root's copy of the controller's record of tenants, copied from the controller's inputs file at apply time.
4. `/etc/branchleft/enrol-tenant-backup.env` (root, 0600): the spare store's settings. Bucket, endpoint and region are committed in `defaults/main.yml`. The wrapping key's public line is committed there too, once the owner gives it, and its sha256 is computed from that line. The access key and secret are decrypted from step 5.

## Committed settings and the one sealed file

| Setting                                                   | Where                                                          | Status                                                              |
| --------------------------------------------------------- | -------------------------------------------------------------- | ------------------------------------------------------------------- |
| bucket `branchleft-backup-spare`, endpoint, region `hel1` | `defaults/main.yml`                                            | committed; the bucket is declared in `hetzner/backupSpareBucket.ts` |
| wrapping key public line                                  | `defaults/main.yml` (`tenant_backup_enrol_wrapping_recipient`) | empty until the owner gives it; the role refuses while empty        |
| sha256 of the public line                                 | computed by the template                                       | not typed                                                           |
| access key ID and secret                                  | `files/spare-store.env.age`, encrypted to ops1's public key    | not committed until the owner seals it                              |

The sealed file holds exactly two lines, `ENROL_BACKUP_SPARE_ACCESS_KEY_ID=...` and `ENROL_BACKUP_SPARE_SECRET_ACCESS_KEY=...`. The role checks the decrypted text has exactly those two lines before it uses them.

## Owner steps (once each)

1. Give the wrapping key's public `age1...` line. The private half stays with the owner in Proton Pass. Whether it was ever made is not recorded anywhere (see the PR).
2. Create one storage key limited to `branchleft-backup-spare`, then encrypt its two values to ops1's public key from `/etc/branchleft/host-age.pub`, and commit `files/spare-store.env.age`.

The owner's values need no typing on ops1. The host's own identity (host_age_identity) opens the sealed file, and nothing is placed by hand.

## What is missing on ops1 today

- `host_age_identity` is not on ops1 yet: the role exists on `main`, but it is wired into the four rebuild playbooks by shared-infra#1659, which is open. Until then ops1 has no identity and no `/etc/branchleft/host-age.pub`, so nothing can be sealed to it.
- The enrolment program's release (the backup worker's pin) is the one before the `--controller-record` mode, so the pin must be bumped after the ghost-platform PR merges.

## Limits

- The root copy of the record is taken at apply time. A tenant the controller adds is enrolled only after the next apply, as the controller's stack file already needs.
- The tenants and recipients files that `backup_worker` writes are merged with what the enrolment already listed, never replaced; a listed tenant is never removed by an apply (see `backup_worker`).
- Molecule and the Python tests are recorded in the PR.
