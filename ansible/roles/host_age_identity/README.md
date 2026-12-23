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
values"), whose output is written root-only, in memory, removed before the role ends, and never printed.
Each host's playbook must set the switch, which the owner does per host.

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
`files/sealed/<host>/<name>.age`, and listed in `host_age_identity_sealed`. Each entry states `name`, `src`
(the file under `files/`), `dest` (always `/etc/branchleft/sealed/<name>`), `owner`, `group` and `mode`,
and only one of these pairs is allowed, read by one group at most:

| access (owner, group, mode)         | who can read it                 |
| ----------------------------------- | ------------------------------- |
| root, root, 0600                    | root only                       |
| root, provisioning-controller, 0640 | root and the controller's group |

`provisioning-controller` is for ops1 only: that group exists only there, and the tool refuses it for any other host.

The first task refuses any entry outside this list before anything is copied.

**Sealing (the owner's one command).** `ansible/tools/seal_host_value.py` is given the host, the name and
the access, and nothing else; it never takes a typed or pasted key. HOST is one of `ops1`, `db1`, `edge1`
and `app1`, the four hosts whose playbook runs this role; any other host is refused. It takes the recipient
from the newest successful `host-look.yml` dispatch on `main` whose log has the line for that HOST and check
`host-age-key`. If that one run holds no single well-formed key it refuses, and never tries an older run.
It shows the host, the run's link and time, and the key with its sha256, and reads the value only after
the owner types `yes`. The value is read with echo off up to Ctrl-D, every byte kept, and goes to `age` on
a pipe: no file on the owner's machine holds it, and it is in no argument, log or message. It refuses an
empty value and an existing `.age` file. To replace a value on purpose the owner adds `--replace`, which
says which file and which previous ciphertext it replaced (rotate the credential at its source first;
the old file stays in git history). The card is one line:

    python3 ansible/tools/seal_host_value.py HOST NAME ACCESS

where ACCESS is `root` or `provisioning-controller` (ops1 only). Then the owner commits the new `.age` file
under `files/sealed/<host>/` and adds its entry to `host_age_identity_sealed`. Entries go only in that host's `ansible/owner_vars/<host>.yml`, never in a play's or a role's vars,
a group file or a trust file. A host's playbook must load that file through `vars_files` before it can
hold an entry: `db1` and `app1` do not load theirs yet, so neither can hold one until they do.

**The access word.** What is sealed is one line, `branchleft-sealed-v1 access=<word>`, then the value. The
word is the entry's group, so a file sealed as `root` and listed with the controller's group (or the other
way round) is refused by name before anything is installed.

**Decrypting (on the host).** When an entry names the controller's group the role makes that system group first (`provisioning_controller_host` makes the same group later, with the same arguments), and any owner or group an entry names that the host does not have is refused by name before anything is opened. The role makes `/etc/branchleft/sealed/` (root, mode 0711: traverse only; each
value carries its own owner, group and mode). It copies each file, decrypts it with the identity into a
root-only folder under `/run` (memory), checks the access word, drops that line, refuses an empty value,
makes the value in a root-only staging folder (`/etc/branchleft/sealed/.staging`, 0700) with its entry's final owner, group and mode, and renames it to `dest` (one step on one filesystem), so no account can read a value at any moment and a stop between the write and the rename leaves nothing at `dest`; and removes the folder in an `always` section, so a refusal or a failure for
one entry leaves no plaintext. A file this identity does not open is refused by name, and nothing is
installed for it. Nothing here runs in check mode. No task prints or logs a value (`no_log`, `diff:
false`). Values are bytes: a trailing newline or a non-text byte is kept.

**Tested end to end.** The Molecule scenario seals a made-up value with the real sealing program (against
a fixture cut from a real look log, key made up) to the key the role just made, has the role decrypt it,
and checks the bytes, the owners and modes, the folder mode, a mismatched access word, that no working file
is left and that the value is not in the log.

**What is public for good.** A sealed file is public once committed: it is ciphertext for this host's
key, and anyone with the repository can read it. If ops1's private identity ever leaked, every value ever
sealed to that key could be opened from the repository. Then each of those values must be replaced at its
source (the service that issues it), not only resealed: a new key pair is made for the host (the owner removes the
identity file and the published public half together, since the role refuses to make a new identity beside an
old public half; the next apply makes and publishes a new pair), every sealed file is
resealed to the new key with the same card, and the old values are revoked where they are used.
