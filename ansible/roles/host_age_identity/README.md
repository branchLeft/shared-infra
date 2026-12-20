# host_age_identity

Gives a host its own age key pair, made on the host, and publishes only the public half at a fixed
path. It is the first step of the "encrypt to each host" design: a value that a host must receive is
encrypted to that host's public key, and only that host can decrypt it.

This README is written for a maintainer who is new to the repository. It follows the order the
standard sets for a role README (ANS-14).

## What the role does, and what it does not

1. When `host_age_identity_enabled` is false (the default) it includes no task. A playbook that does
   not turn it on changes nothing on the host.
2. Installs `age` from the Debian archive (not in check mode).
3. Makes `/etc/branchleft/host-age`, root-only, mode 0700.
4. Makes the identity `/etc/branchleft/host-age/identity.txt` once, with `age-keygen -o`, and only
   while that file is absent. The task has `creates:` on the same path and is `no_log`, `diff: false`.
5. Keeps the identity mode 0600 by changing only its mode and owner. No content is written, so an
   identity that is already there stays byte-identical.
6. Derives the public half with `age-keygen -y` and publishes it at `/etc/branchleft/host-age.pub`
   (root, mode 0644). Only that file is world-readable.

It does not copy, fetch or print the identity, does not reach any other host, and does not turn itself on
for any host. Its one read of the identity is `age -d -i` on the values sealed to it (section "Sealed
values"), whose output is written root-only and never printed. Each host's playbook must set the switch, which
the owner does per host.

## Files, per host

| Path                                    | Owner | Mode | Holds                                       |
| --------------------------------------- | ----- | ---- | ------------------------------------------- |
| `/etc/branchleft/host-age`              | root  | 0700 | the directory                               |
| `/etc/branchleft/host-age/identity.txt` | root  | 0600 | the private identity, never leaves the host |
| `/etc/branchleft/host-age.pub`          | root  | 0644 | the public key only                         |

## Variables

| Variable                        | Default                                 | Meaning                                  |
| ------------------------------- | --------------------------------------- | ---------------------------------------- |
| `host_age_identity_enabled`     | `false`                                 | the owner's per-host switch              |
| `host_age_identity_dir`         | `/etc/branchleft/host-age`              | directory of the identity                |
| `host_age_identity_file`        | `/etc/branchleft/host-age/identity.txt` | the private identity                     |
| `host_age_identity_public_file` | `/etc/branchleft/host-age.pub`          | the public half, read by host-look       |
| `host_age_identity_package`     | `age`                                   | the Debian package that has `age-keygen` |

## Tests

`tests/unit/test_host_age_identity.py` reads the role's YAML and holds the rules the behaviour
depends on: the switch is off by default, the identity is made only when absent with `creates:`, no
task writes the identity's content, the key tasks are `no_log` and `diff: false`, and only the public
file is world-readable.

## Sealed values

A value a host must receive is sealed on the owner's machine to the host's public key, committed as
`files/sealed/ops1/<name>.age`, and listed in `host_age_identity_sealed`. Each entry states `name`, `src`
(the file under `files/`), `dest` (always `/etc/branchleft/sealed/<name>`), `owner`, `group` and `mode`,
and only one of these pairs is allowed, read by one group at most:

| access (owner, group, mode)         | who can read it                 |
| ----------------------------------- | ------------------------------- |
| root, root, 0600                    | root only                       |
| root, provisioning-controller, 0640 | root and the controller's group |

The first task refuses any entry outside this list before anything is copied.

**Sealing (the owner's one command).** `ansible/tools/seal_host_value.py` reads the recipient itself:
it takes the newest successful `host-age-key` look of ops1 on main, prints that run's link and the key's
fingerprint, and stops unless the run holds exactly one well-formed key. The value is typed at the
terminal and ends at Ctrl-D: every byte is kept, newlines included, and nothing is echoed. It refuses an
empty value and an existing `.age` file (an old value is never overwritten), and prints the byte count,
never the value. The card is one line:

    python3 ansible/tools/seal_host_value.py NAME ACCESS

where ACCESS is `root` or `provisioning-controller`. Then the owner commits the new `.age` file under
`files/sealed/ops1/` and adds its entry to `host_age_identity_sealed`.

**Decrypting (on the host).** The apply copies each file, decrypts it with the identity into a root-only
working file, checks the entry's attributes, installs the value at `dest`, and removes the working file.
A file this identity does not open is refused by name, and nothing is installed for it. No task prints
or logs a value (`no_log`, `diff: false`).

**What is public for good.** A sealed file is public once committed: it is ciphertext for this host's
key, and anyone with the repository can read it. If ops1's private identity ever leaked, every value ever
sealed to that key could be opened from the repository. Then each of those values must be replaced at its
source (the service that issues it), not only resealed: a new key pair is made for the host (the owner removes the
identity file and the published public half together, since the role refuses to make a new identity beside an
old public half; the next apply makes and publishes a new pair), every sealed file is
resealed to the new key with the same card, and the old values are revoked where they are used.
