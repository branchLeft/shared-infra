# tenant_backup_enrol

Lets the provisioning controller enrol a new tenant in backups on ops1 with no hand step. Refs branchLeft/workspace#1803.

**Off by default** (`tenant_backup_enrol_enabled: false`). Off, the role stops and removes the request watcher and its oneshot, and removes the program and the environment file. The host's identity and the request and result directories stay.

## How a request is carried out

The controller has no privilege here, and it never waits on a dump.

1. The controller writes `requests/<slug>.json` (`{"id": <32 hex>, "slug": <slug>}`), in its own state directory.
2. `branchleft-enrol-tenant-backup.path` sees the change and starts `branchleft-enrol-tenant-backup.service`, a root oneshot. Its own limit is three hours: one first dump is two hours ten minutes, and the program starts a request only if it can finish inside the limit.
3. The oneshot (`/usr/local/sbin/branchleft-enrol-tenant-backup-entry`, no argument) processes each request that is valid. Before a request runs, it copies the controller's record (`inputs/stack.json`) now, validates it through the enrolment program, and removes the copy afterwards. A tenant added after the last apply is therefore enrolled.
4. It writes `results/<slug>.json` (root-owned, 0644): `status` is `enrolled` (first dump verified, with `dump` and `recipient`), `already-enrolled`, `incomplete` (try again) or `refused` (the owner looks), with the enrolment's exit `code`.
5. The controller reads the result on its next pass. Only `enrolled` with a verified dump counts as done. Otherwise the step stays incomplete and is requested again.

### What the root side does not trust

Every path component from `/` down is checked with `lstat`: a real directory, owned by root (or the controller account where it must be), not writable by group or others. The release that `current` points to is resolved once, every component of the resolved path is checked, and the resolved path is what runs. Request files are opened without following links, must be plain files the controller owns, are capped at 512 bytes, and at most 64 are read per run. Their name, their keys, their slug and their id are each checked. Results are written to a temporary name and renamed, after removing any stale one.

### What a compromised controller could do

At most enrol an extra slug: an empty backup entry for a tenant the controller invents, if the enrolment accepts it. It cannot touch another customer's key: an enrolled or half-enrolled tenant is never replaced, and a repair only completes a tenant with the identity file already on the host. It cannot read a key, because the controller is not given one, and it cannot write a result, because results are root's.

## What it installs when on

- `/usr/local/sbin/branchleft-enrol-tenant-backup-entry` (root, 0755): the program above.
- `/etc/systemd/system/branchleft-enrol-tenant-backup.path` and `.service`.
- `/var/lib/branchleft/provisioning-controller/backup-enrol/` (root, 0755), with `requests/` owned by the controller account (0700) and `results/` (root, 0755).
- `/etc/branchleft/enrol-tenant-backup.env` (root, 0600): the spare store's settings and its key, read from the values host_age_identity wrote.

## Committed settings and the sealed storage key

| Setting                                                   | Where                                                                                                                                                                                                    | Status                                                                       |
| --------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| bucket `branchleft-backup-spare`, endpoint, region `hel1` | `defaults/main.yml`                                                                                                                                                                                      | committed; the bucket is declared in `hetzner/backupSpareBucket.ts`          |
| wrapping key public line                                  | `defaults/main.yml` (`tenant_backup_enrol_wrapping_recipient`)                                                                                                                                           | empty until the owner gives it; the role refuses while empty                 |
| sha256 of the public line                                 | computed by the template                                                                                                                                                                                 | not typed                                                                    |
| access key ID and secret                                  | two `host_age_identity_sealed` entries, written by host_age_identity to `/etc/branchleft/host-age/sealed/tenant-backup-spare-access-key-id` and `.../tenant-backup-spare-secret-access-key` (root, 0600) | not sealed yet (owner step); the role refuses by name while either is absent |

Each value is one line; the role checks its shape before it writes the environment file, and never prints it. The environment file has one `NAME=VALUE` per line, the shape the enrolment reads.

## Owner steps (once each)

1. Give the wrapping key's public `age1...` line. The private half stays with the owner in Proton Pass. Whether it was ever made is not recorded anywhere (see the PR).
2. Create one storage key limited to `branchleft-backup-spare`, then seal its access key ID and its secret each to ops1's public key as a `host_age_identity_sealed` entry in `ansible/owner_vars/ops1.yml` (with `dest` set to the two paths above), and commit the sealed files. The route is the one in shared-infra#1668, stacked on #1659.

Nothing is typed on ops1. host_age_identity opens each sealed value with the host's identity and writes it root-only.

## What is missing on ops1 today

- `host_age_identity` is not on ops1 yet: the role exists on `main`, but it is wired into the rebuild playbooks by shared-infra#1659, which is open. Until then ops1 has no identity and no sealed value.
- The enrolment program in the backup worker's release must carry `--controller-record` and the repair path before the program is switched on, or the enrolment refuses on usage (fails closed). The pin is bumped after the ghost-platform PR merges.

## Tests

- `tests/unit/test_entry.py`: the root program against a temporary tree with real links, real modes and real files (26 tests). The enrolment program is replaced by a fake runner.
- `tests/unit/test_env_render.py`: the environment file, rendered from the real template and read with the enrolment's own line rule.
- `backup_worker/tests/unit/test_merge_render.py`: the merge that keeps enrolled tenants, rendered from the real tasks and templates. Red on main's templates, green on these.
- Molecule is not run here (the pinned ansible is not on this index). `systemd-analyze verify` for the units is not run here either: it is not available on this machine.
