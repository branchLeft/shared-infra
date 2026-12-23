# tunnel_keys

This role makes the keypairs of ops1's tunnels. Each name in `vars/main.yml` gets one ed25519
pair, made once on the host, for a tunnel that is added later. The public half is read by the
delivery's look (`ansible/tools/look/facts.json`), so it can be seen in a plan or drift run.

A key gives access to nothing by itself: no server trusts it. The tunnel that uses it is added in a
later change.

## What the role does, and what it does not

The role:

1. Checks its names (Interface): each one short and lower-case, and none repeated. A wrong name
   stops the run before anything is written.
2. Checks that `/etc/branchleft` is root's and that no one else can change it (`host_inputs` makes
   it, first in the play).
3. Makes `/etc/branchleft/tunnel-keys` and one directory per name inside it (root's, `0700`).
4. Makes each name's ed25519 keypair there, once. An existing key is never replaced. No task reads
   either half, and the key's output is kept out of the log.

What it does not do, each on purpose:

- It never reads, prints, copies or removes either half of a key.
- It installs no unit, no account and nothing else.
- It never removes or replaces a key.
- It does not point anything at a key; the tunnel that uses one is a later change.

## Interface

The names are constants in [`vars/main.yml`](vars/main.yml). A caller cannot change them. There
are no inputs.

| Variable            | Meaning                                                             |
| ------------------- | ------------------------------------------------------------------- |
| `tunnel_keys_names` | The names, one keypair each. Each matches `^[a-z][a-z0-9-]{0,30}\Z` |
| `tunnel_keys_root`  | The directory that holds one directory per name                     |

## The keys, and how the look reads them

For each name the paths are `/etc/branchleft/tunnel-keys/NAME/id_ed25519` and `id_ed25519.pub`, both
`root:root` `0600`: the task's mode is applied to both files. The public half of each name's key is the look fact listed in
[`ansible/tools/look/facts.json`](../../tools/look/facts.json); `pull_trigger` prints only that one
file, never the private half.

## How to test it

From the role's directory, one test file at a time:

```text
python3 -m unittest tests/unit/test_tunnel_keys.py
```

`molecule/default` runs the role on a documentation host with `ssh-keygen`. `prepare.yml` runs a
check run on a fresh host and requires that it makes nothing. `converge.yml` makes the keys.
`verify.yml` reads back the modes and owners, applies the role again and requires the same public
half, scans the run's log for a private key header, and requires the role to refuse a linked
`/etc/branchleft`.

## Requirements

- ansible-core as pinned in `ansible/requirements.txt`; `min_ansible_version` is that version.
- `community.crypto`, from the `ansible` package the lock pins.
- Target: Debian 13 with `ssh-keygen`.
- `/etc/branchleft` made by `host_inputs`, first on ops1.

## What it changes on a host

| Path                                              | Owner | Mode   | What                        |
| ------------------------------------------------- | ----- | ------ | --------------------------- |
| `/etc/branchleft/tunnel-keys`                     | root  | `0700` | The directory of the names  |
| `/etc/branchleft/tunnel-keys/NAME`                | root  | `0700` | One directory per name      |
| `/etc/branchleft/tunnel-keys/NAME/id_ed25519`     | root  | `0600` | The private half, made once |
| `/etc/branchleft/tunnel-keys/NAME/id_ed25519.pub` | root  | `0600` | The public half, made once  |

It installs nothing else and enables nothing.

## Limits

- The keys are made on the host and nowhere else. A key's public half is only what the look shows.
- Molecule and the host round trip run in CI, not on the workstation.

## Licence

PolyForm Shield 1.0.0.
