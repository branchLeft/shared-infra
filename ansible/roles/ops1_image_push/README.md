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
  `ops1_image_push_command`. Its name is on `checks/host_roles/ops1.yml`, which is owner-owned and merges first.
- It does not set `ops1_image_push_command`. That is the owner's choice of image for the command.
- Its Molecule scenario is under `molecule/default`. The Python tools are tested under `files/` with unittest.

## The owner's steps

1. Pin ops1's public key (`push.pub.hex`) on the demo host: the image-only key, in a reviewed change to
   the demo host's broker deploy, with a broker release that reads `BROKER_IMAGE_VERIFY_KEY_FILE`.
2. Set `ops1_image_push_command` and `ops1_image_push_base_url` (a follow-up PR; the role is already wired).
