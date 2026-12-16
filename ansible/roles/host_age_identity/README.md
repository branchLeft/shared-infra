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

It does not read, copy, fetch or print the identity, does not decrypt anything, does not reach any
other host, and does not turn itself on for any host. Each host's playbook must set the switch, which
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
