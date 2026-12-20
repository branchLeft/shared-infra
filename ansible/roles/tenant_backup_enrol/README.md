# tenant_backup_enrol

Lets the provisioning controller enrol a new tenant in backups on ops1 with no hand step. Refs branchLeft/workspace#1803.

**Off by default** (`tenant_backup_enrol_enabled: false`). Off, the role removes the sudoers rule, the program, the environment file and root's copy of the record, and nothing else.

## What it installs when on

1. `/usr/local/sbin/branchleft-enrol-tenant-backup-entry` (root, 0755): a program that takes exactly one argument, a tenant slug. It refuses anything else, refuses a record it cannot check (a link, a file another user can write, a path through a directory another user can write), and then runs the backup worker release's `enrol_tenant_backup.py --controller-record`.
2. `/etc/sudoers.d/branchleft-enrol-tenant-backup`: lets `provisioning-controller` run that one program as root. The rule names the program and passes any argument; the program is the check on the argument.
3. `/etc/branchleft/tenant-backup-enrol/controller-stack.json` (root, 0640): root's copy of the controller's record of tenants, copied from the controller's own inputs file at apply time.
4. `/etc/branchleft/enrol-tenant-backup.env` (root, 0600): the spare store's settings, written from the owner's values.

## Owner values

Set in the host's private inputs (`ansible/roles/host_inputs`, optional for ops1, placed with `ansible/tools/seed_host_inputs.py`). The role refuses to switch on while any is missing or malformed, and never shows a value. Each is set once; none is per tenant.

| Input                                         | What it is                                                 |
| --------------------------------------------- | ---------------------------------------------------------- |
| `tenant_backup_enrol_spare_bucket`            | the spare store's bucket; must not be a dump copy's bucket |
| `tenant_backup_enrol_spare_endpoint`          | the bucket's endpoint                                      |
| `tenant_backup_enrol_spare_region`            | the bucket's region                                        |
| `tenant_backup_enrol_spare_access_key_id`     | an access key for that bucket only                         |
| `tenant_backup_enrol_spare_secret_access_key` | that key's secret                                          |
| `tenant_backup_enrol_wrapping_recipient`      | the wrapping key's public half, one `age1...` line         |
| `tenant_backup_enrol_wrapping_sha256`         | sha256 of that recipient line, 64 lower-case hex           |

The owner's sources and each value's status in the password manager are in the private register (ops-docs `runbooks/credential-naming-register.md`).

## Limits

- The root copy of the record is taken at apply time. A tenant the controller adds is enrolled only after the next apply, as the controller's stack file already needs.
- The enrolment program comes from the backup worker's pinned release (`backup_worker_source_sha`). It must be pinned to a commit that has the `--controller-record` mode before this role is switched on. That pin bump follows the ghost-platform merge and is not in this change.
- Molecule was not run for this change (no container runtime here); the program's unit tests were run.
