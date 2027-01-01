# demo1_gate

Installs the demo gate on demo1: its launcher, its unit, its tmpfiles entry, its image pin and
its cookie-signing key, from pinned copies of `branchLeft/ghost-platform` files. It is **off**
until `demo1_gate_image_digest` is set, and then it starts the gate only once the gate's image
is on the host. It is written for a maintainer new to the repository, in the order ANS-14 sets.

## What the role does, and what it does not

With no digest (the default) the role asserts its one input, says "Demo gate NOT installed"
(a stated skip, ANS-10) and writes nothing: a host is left exactly as it is. With a digest, in
order (`tasks/_install.yml`):

1. Holds the three pinned files to their sha256 where the role runs (`_vendored.yml`), before
   the host is read. They are `demo_gate.py`, `branchleft-demo-gate.service` and
   `branchleft-demo-gate.tmpfiles`, at `demo1_gate_source_sha`.
2. Refuses an `/etc/branchleft` that is missing or writable by others, and a host without
   `/usr/bin/docker`.
3. Writes the pin file `/etc/branchleft/demo-gate.image.env`, one line,
   `DEMO_GATE_IMAGE=branchleft/demo-gate@<digest>` (root, `0644`). It goes first: the slot
   wrapper names a pushed gate only when this file already pins the digest.
4. Installs the launcher (`/usr/local/lib/branchleft/demo_gate.py`, `0755`), the tmpfiles entry
   and the unit, and declares the directories the entry makes, so a plan shows them. It sets
   `GATE_PORTAL_SIGN_IN_URL` by a unit drop-in (`sign-in.conf`, so the pin file stays one line) and
   makes the folder of spent sign-in links, `0700` and the gate user's. A launcher that does not
   know the variable ignores it.
5. Makes the signing key (`_key.yml`): `openssl rand` writes 48 bytes into a root-only scratch
   directory, and `copy` moves them to `/etc/branchleft/demo-gate/signing.key` owned by uid 1000,
   `0400`, with `force: false`. The key is made on this host once and never leaves it. No task
   reads, hashes, registers or prints it; the move has `no_log` and `diff: false`. An existing
   key is never replaced, only held to the owner and mode the launcher requires.
6. Starts the unit (`_start.yml`) only when `docker image inspect` finds the pinned digest. It
   enables and starts it, and restarts a running gate whose container is on another image or
   whose launcher or unit changed. Without the image it says "Demo gate NOT started".

It does not pull, load or push an image (the push is a separate step: ghost-platform's
`controlPlaneGatePushCli.ts`, with the owner's key), does not touch the demo edge's live
Caddyfile, does not run `demo_go_live.py`, opens no port and does not read the DNS token.
`ansible/playbooks/demo1.yml` applies the role, and `checks/host_roles/demo1.yml` lists it.

## Interface

- `demo1_gate_image_digest` (default empty): `sha256:` and 64 lower-case hex digits, or empty.
  Anything else is refused, naming the rule.
- `vars/main.yml` holds the constants (paths, uid, pins). A caller cannot override them.

## Tests

- `tests/unit/test_demo1_gate.py`: off by default (every write is behind the one guarded
  include); the copies equal their pins; the role's paths, pin, key owner and mode equal the
  launcher's and the unit's; the key tasks (once, never read); the start waits for the image.
- `molecule/default`: converge with no digest, then verify reads the host back: nothing written;
  a digest with no image installs everything, makes the key at `0400` uid 1000 and starts
  nothing; the image arrives and the gate starts; a further run changes nothing and keeps the
  key; a new digest moves the running gate; four malformed digests are refused. Docker and the
  unit's command are stand-ins (`prepare.yml`); the real launcher and a real gate image are not
  run here.
- Sabotage: delete the `when:` on the `_install.yml` include and the scenario goes red at
  "Assert that the role with no digest wrote none of them", and the unit test at
  `test_every_write_is_behind_the_one_include_guarded_by_the_digest`.

## Limits

- Check mode skips the key's `openssl` and `copy`; a plan says "would be made" instead.
- `checks/check_vendored_ghost_platform.py` finds every role with a `files/ghost-platform` folder,
  so this role's copies are compared with ghost-platform's bytes at its pin.
- ghost-platform's `demo_gate.md`, "The signing key: the owner's decision", is stale: the key is
  made here, on the host. That file is in `branchLeft/ghost-platform`, so it is corrected there.
