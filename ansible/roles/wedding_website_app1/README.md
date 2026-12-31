# wedding_website_app1

This role puts the wedding website's Compose stack on `app1`, the way
[`publicpress_website_app1`](../publicpress_website_app1/README.md) puts the publicpress.co.uk
site there. The stack is one container, a login gate: it signs guests in by an emailed link and
serves pages and photos from a private bucket to the addresses on the guest list. The pages, the
photos and the list are in the bucket, never in the image and never in this repository.

## It is off until the owner turns it on

`wedding_website_app1_enabled` is `false`, and then the role touches nothing on the host. The
order is:

1. This role merges and is applied. Nothing changes on `app1` except that the seeding tool
   learns the seven input names.
2. The owner seeds the inputs (see "Inputs") and grants the deploy slot (see "The deploy slot").
3. A pull request sets `wedding_website_app1_enabled: true` in `playbooks/app1.yml`.
4. The first deploy runs from the wedding site's own repository.

## What the role does when it is on

1. Refuses, before anything is written: a path that is not a plain absolute path, an image that is
   not `ghcr.io/branchleft/wedding-website` pinned by digest, an input the host does not hold (by
   name), a value with a character systemd or Compose could read differently, and a signing secret
   shorter than 32 characters.
2. Creates `/etc/branchleft` (root, `0755`) and writes `/etc/branchleft/wedding-website.env`
   (root, `0600`, no backup).
3. Creates `/opt/branchleft/wedding-website` (root, `0755`) and copies `files/compose.yml` into it
   (root, `0644`).
4. Enables `branchleft-compose@wedding-website.service`. It does not start it.
5. When `wedding_website_app1_image` is set and the content differs from the content last
   deployed, runs `sudo -n /usr/local/sbin/branchleft-deploy wedding-website <image>`, requests
   `/api/health` until it returns 200, and then records a stamp. `app1`'s play sets no image.

It never writes an image reference of its own and never removes the volume, which holds the
record of sign-in links already used.

## The port

The app listens on `10.20.1.100:8082`, the private address of `app1`, the next port after the
publicpress.co.uk site's 8081. `tests/unit/test_wedding_website_app1_contract.py` fails when
another stack, edge site or monitoring target takes it.

## Inputs

See [`meta/argument_specs.yml`](meta/argument_specs.yml). The `host_inputs` loader sets seven from
the host's inputs file. All are optional there, so a host without them still runs its other roles,
and the owner adds each with `seed_host_inputs.py --host app1 --set NAME`:

| Input                                       | What it is                                                                    |
| ------------------------------------------- | ----------------------------------------------------------------------------- |
| `wedding_website_app1_mail_from`            | The address the site sends as, and its SMTP login                             |
| `wedding_website_app1_contact_email`        | Who receives a request to remove a photo                                      |
| `wedding_website_app1_smtp_password`        | The site's own send-only mail credential (`mail_reconcilers`, `wedding`)      |
| `wedding_website_app1_s3_access_key_id`     | The bucket's read-only key                                                    |
| `wedding_website_app1_s3_secret_access_key` | The same key's secret                                                         |
| `wedding_website_app1_gate_secret`          | Signs sessions and links; new, random, 32 characters or more                  |
| `wedding_website_app1_legacy_auth_secret`   | The old site's secret, so links it emailed keep working until 9 February 2027 |

The mail server's address and port are the ones the branchleft.co.uk site already uses from this
host (`website_app1_smtp_host`, `website_app1_smtp_port`). The login and password are not shared:
the credential can send as one address of the wedding site's domain and nothing else.

## Requirements

- The Docker CLI and Compose plugin, `branchleft-compose@.service` and
  `/usr/local/sbin/branchleft-deploy`, installed by the host provisioning and `deploy_tooling`.
- The image is attested by the wedding site's own workflow (`ATTESTED_IMAGES` in
  `hetzner/provision/branchleft_deploy.py`). `app1` holds no registry key, so the package must be
  public, or the owner places the read key. The image holds no guest data.

## The deploy slot

The deploy job's key is a slot key, as for publicpress.co.uk: its `authorized_keys` line forces
`branchleft-deploy --slot wedding-website`, so it can deploy this stack and nothing else. The
owner adds the slot to `deploy_slot_keys_slots`. If the role has already been applied turned on,
the entry must set `adopt_existing` to `true`.

## What the test proves, and what it does not

The Molecule scenario runs in a systemd container with no Docker. Its converge checks that a tag,
another repository's image, a value with a quote and a short signing secret are each refused with
no file written, and that the role turned off writes nothing. Then it applies the role with
sentinel values and verifies the directories, the compose file byte for byte, the environment
file's mode, owner and exact content, no stamp, and an enabled unit that was not started. A second
apply must report no change.

It does not prove the deploy, the mail or the bucket. Those are proven only by a live run.
