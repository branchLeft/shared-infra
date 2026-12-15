# owner_login_keys

Adds the owner's public login keys to root's `authorized_keys` on every host
the Ansible estate manages, and removes no line.

## What it does

- Reads one list, `owner_login_keys_public_keys` in `vars/main.yml`: public keys,
  not secrets, one ed25519 key per line.
- Refuses before touching the file: an empty list, a line that is not one
  ed25519 public key on one line, or the same key listed twice.
- Adds each key with `ansible.posix.authorized_key`, `exclusive: false`,
  `manage_dir: true`. Every other line in `/root/.ssh/authorized_keys`, the
  owner's existing key included, stays.
- Runs in check mode without changing anything.

## Why additive

The owner's new key is not yet proven on every server. Until it is, the old
key must keep working. A later PR may set `exclusive: true` so the list becomes
the whole file; removing the old key is then a one-line change.

## Inputs

None. The keys are fixed in `vars/main.yml` (role vars, so a caller cannot move
them). A change of key is a PR to that file plus a release.

## Tests

`molecule/default` runs in a container with a root `authorized_keys` that holds a
made-up old key and one comment line. Converge runs the role in check mode first,
then for real. Verify asserts the old key is present once, the comment line is
untouched, each listed key is present once, and the file has exactly the expected
number of lines. It also reads the log: the canary must appear and no key body may.
Molecule's idempotence step re-runs converge and fails on any change.

Sabotage: with `exclusive: true` the old key is removed and the "old key kept"
assertion goes red.

## Limits

- The refusals (empty list, bad line, duplicate) are not exercised by the
  container test; they are reviewed.
- Hosts with no Ansible playbook are not reached by this role.
