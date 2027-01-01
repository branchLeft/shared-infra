# ops1_image_push

The control plane's own signing key and the timer that sends the listed images to the demo host.
The images come through the broker's existing `POST /image` route; the list is
`ansible/images/carried_images.json`.

## What the role does

- Makes `push.key` (32 random bytes, `root`, `0600`) once, on the host, with `files/make_push_key.py`.
  It never replaces an existing key; a key with no public half gets its public half derived again. The public half is written to `push.pub.hex`.
- Copies the list to `/etc/branchleft/image-push/carried_images.json`.
- Installs `/usr/local/sbin/branchleft-listed-image-verify`, which runs the installed verifier with
  `--bundle-from-oci`, as the sender calls it with three arguments and ops1 holds no GitHub credential.
- With `ops1_image_push_program_src` and `ops1_image_push_program_sha256` set, copies the push program
  (`listedImagePush.mjs` from a CI-built broker release) to `ops1_image_push_program_dest` and stops the run
  unless the installed bytes hash to the pinned sha256.
- Installs a service and a ten-minute timer. The timer is enabled only when `ops1_image_push_command` is
  set. With the image list empty the command prints `{"listed":0}` and does nothing else.

The pull uses `DOCKER_CONFIG`. Its default is `/etc/branchleft/registry/docker`, the directory the owner
places a registry read key in, as `deploy_verifier` and `branchleft-compose@` do; the role does not place that.

The ghcr.io read token is the exception the role does place, and only from a sealed value:

- When `ghcr-read-token` is in `host_age_identity_sealed_ok` this run, the role writes
  `/etc/branchleft/image-push/docker/config.json` for `ghcr.io` alone (root 0600, directory root 0700). Its
  `auth` is base64 of `x-access-token:<token>`, the token with its surrounding whitespace stripped. The unit's
  `DOCKER_CONFIG` then points at that directory.
- When the entry is still listed but not usable this run, a file an earlier run wrote stays and the unit keeps
  pointing at it. When the entry is no longer listed, the file is removed and the default is used again.
- Docker sends the token for every ghcr.io pull, the public images included. An expired or revoked token
  therefore stops all of them: renew it before it expires, or take the entry off the list.
- With no sealed value the role says so in one line and does not fail. In check mode it judges nothing and
  changes nothing.
- Every task that touches the token is `no_log` and `diff: false`, and its facts are emptied in an `always`
  section. The token never reaches a log, a diff or a fact that outlives the task.

The owner's pull request adds the entry (sealed to `ops1` with the access word `root`): name
`ghcr-read-token`, src `sealed/ops1/ghcr-read-token.age`, dest `/etc/branchleft/sealed/ghcr-read-token`,
owner `root`, group `root`, mode `'0600'`.

## What the role does not do

- The key, its directories and the push program are not gated: they are made on every run, so the
  public half can be pinned before anything is sent. The list, the verify wrapper and the timer stay behind
  `ops1_image_push_command`. Its name is on `checks/host_roles/ops1.yml`, which is owner-owned and merges first.
- Its Molecule scenarios are `molecule/default` (no sealed token: default directory, no file) and
  `molecule/token` (a made-up usable token: the config's shape, modes, the stripped token, and the unit line; the
  token is never printed). The entry removal is checked by hand, not in a scenario, because a scenario that
  converges a usable value and then removes it cannot pass the harness's idempotence step.
- The Python tools are tested under `files/` and `tests/unit` with unittest.

## The two ends

The defaults run the installed program with the host's Node against `http://127.0.0.1:18090`, the
local end of `broker_tunnel_client`. demo1's broker trusts this host's `push.pub.hex` for the image
route only (`broker_deploy`, `files/ops1-image-push-key.hex`). A new key on ops1 needs a new pin there.
