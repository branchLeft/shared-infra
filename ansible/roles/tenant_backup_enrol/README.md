# tenant_backup_enrol

Lets the provisioning controller enrol a new tenant in backups on ops1 with no hand step. Refs branchLeft/workspace#1803.

**Off by default** (`tenant_backup_enrol_enabled: false`). Off, the role removes the sudoers rule, the program, the environment file, the sealed copy and root's copy of the record, and nothing else.

## What it installs when on

1. `/usr/local/sbin/branchleft-enrol-tenant-backup-entry` (root, 0755): takes exactly one argument, a tenant slug. It refuses anything else, refuses a record it cannot check (a link, a file another user can write, a path through a directory another user can write), and then runs the backup worker release's `enrol_tenant_backup.py --controller-record`.
2. `/etc/sudoers.d/branchleft-enrol-tenant-backup`: lets `provisioning-controller` run that one program as root. The rule names the program and passes any argument; the program is the check on the argument.
3. `/etc/branchleft/tenant-backup-enrol/controller-stack.json` (root, 0640): root's copy of the controller's record of tenants, copied from the controller's inputs file at apply time.
4. `/etc/branchleft/enrol-tenant-backup.env` (root, 0600): the spare store's settings. Bucket, endpoint and region are committed in `defaults/main.yml`. The wrapping key's public line is committed there too, once the owner gives it, and its sha256 is computed from that line. The access key and secret are decrypted from step 5.

## Committed settings and the one sealed file

| Setting                                                   | Where                                                                                                                                                                                                    | Status                                                                       |
| --------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| bucket `branchleft-backup-spare`, endpoint, region `hel1` | `defaults/main.yml`                                                                                                                                                                                      | committed; the bucket is declared in `hetzner/backupSpareBucket.ts`          |
| wrapping key public line                                  | `defaults/main.yml` (`tenant_backup_enrol_wrapping_recipient`)                                                                                                                                           | empty until the owner gives it; the role refuses while empty                 |
| sha256 of the public line                                 | computed by the template                                                                                                                                                                                 | not typed                                                                    |
| access key ID and secret                                  | two `host_age_identity_sealed` entries, written by host_age_identity to `/etc/branchleft/host-age/sealed/tenant-backup-spare-access-key-id` and `.../tenant-backup-spare-secret-access-key` (root, 0600) | not sealed yet (owner step); the role refuses by name while either is absent |

Each value is one line; the role checks its shape before it writes the environment file, and never prints it.

## Owner steps (once each)

1. Give the wrapping key's public `age1...` line. The private half stays with the owner in Proton Pass. Whether it was ever made is not recorded anywhere (see the PR).
2. Create one storage key limited to `branchleft-backup-spare`, then seal its access key ID and its secret each to ops1's public key as a `host_age_identity_sealed` entry in `ansible/owner_vars/ops1.yml` (with `dest` set to the two paths above), and commit the sealed files. The route is the one in shared-infra#1668, stacked on #1659.

Nothing is typed on ops1. host_age_identity opens each sealed value with the host's identity and writes it root-only.

## What is missing on ops1 today

- `host_age_identity` is not on ops1 yet: the role exists on `main`, but it is wired into the four rebuild playbooks by shared-infra#1659, which is open. Until then ops1 has no identity and no `/etc/branchleft/host-age.pub`, so nothing can be sealed to it.
- The enrolment program's release (the backup worker's pin) is the one before the `--controller-record` mode, so the pin must be bumped after the ghost-platform PR merges.

## Limits

- The root copy of the record is taken at apply time. A tenant the controller adds is enrolled only after the next apply, as the controller's stack file already needs.
- The tenants and recipients files that `backup_worker` writes are merged with what the enrolment already listed, never replaced; a listed tenant is never removed by an apply (see `backup_worker`).
- Molecule and the Python tests are recorded in the PR.
