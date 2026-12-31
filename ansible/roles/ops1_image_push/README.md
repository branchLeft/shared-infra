# ops1_image_push

The control plane's own signing key and the timer that sends the listed images to the demo host.
The images come through the broker's existing `POST /image` route; the list is
`ansible/images/carried_images.json`.

## What the role does

- Makes `push.key` (32 random bytes, `root`, `0600`) once, on the host, with `files/make_push_key.py`.
  It never replaces an existing key; a key with no public half gets its public half derived again. The public half is written to `push.pub.hex`; the owner pins it
  on the demo host as the broker's image-only key (`BROKER_IMAGE_VERIFY_KEY_FILE`, see below).
- Copies the list to `/etc/branchleft/image-push/carried_images.json`.
- Installs `/usr/local/sbin/branchleft-listed-image-verify`, which runs the installed verifier with
  `--bundle-from-oci`, as the sender calls it with three arguments and ops1 holds no GitHub credential.
- With `ops1_image_push_program_src` and `ops1_image_push_program_sha256` set, copies the push program
  (`listedImagePush.mjs` from a CI-built broker release) to `ops1_image_push_program_dest` and stops the run
  unless the installed bytes hash to the pinned sha256.
- Installs a service and an hourly timer. The timer is enabled only when `ops1_image_push_command` is
  set. With the list empty the command prints `{"listed":0}` and does nothing else.

The pull uses the registry read key the owner places at `/etc/branchleft/registry/docker`, through
`DOCKER_CONFIG`, as `deploy_verifier` and `branchleft-compose@` do. The role does not place it.

## What the role does not do

- The key, its directories and the push program are not gated: they are made on every run, so the owner can
  pin the public half with the command still empty. The list, the verify wrapper and the timer stay behind
  `ops1_image_push_command`. 
- The command and base URL are set in `defaults/main.yml`; the owner sets the key pin and registry key above.
- Its Molecule scenario is under `molecule/default`. The Python tools are tested under `files/` with unittest.

## Switched on

The command is `/usr/local/bin/node` running the push program the role installs from the pinned broker
release (`broker_deploy` 0.2.6, `listedImagePush.mjs`, sha256 held in `defaults/main.yml`). The base URL is
the 127.0.0.1:18090 forward to demo1's broker. The hourly timer sends `carried_images.json`; a release
delivers the images with no hand copy.

## The owner's steps

1. Pin ops1's public key (`push.pub.hex`) on demo1's broker as `BROKER_IMAGE_VERIFY_KEY_FILE` (the
   image-only key, through the demo host's broker deploy). Until then every push is refused and the
   timer's runs exit 1.
2. Place the registry read key at `/etc/branchleft/registry/docker` on ops1. Until then the pull fails.
3. Set `demo1_gate_image_digest` (the attested demo-gate digest, through `ansible/tools/carry_demo_gate.py`).
   The demo-gate entry in the list is still empty, so it is not pushed.
