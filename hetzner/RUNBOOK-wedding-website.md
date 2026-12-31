# RUNBOOK: move the wedding website onto the estate

The site is a fixed copy of its pages and photos in a private bucket, behind a login gate on `app1`.
The gate, the capture and the upload live in the `branchLeft/wedding-website` repository (its
`docs/deployment/static-site.md`). This repository holds the parts around it:

| Part                | Where                                                                                    |
| ------------------- | ---------------------------------------------------------------------------------------- |
| Private bucket      | `hetzner/weddingWebsiteBucket.ts`, in the release-records stack                          |
| Container on app1   | `ansible/roles/wedding_website_app1`, off until `wedding_website_app1_enabled` is `true` |
| Mailbox, mail login | `mail/provision/provision_mailboxes.py`, `71-provision-wedding-submission-credential.py` |
| Edge site, DNS zone | the go-live pull request (Part 5)                                                        |

The old site keeps serving until Part 6, so every part before it can stop or be undone with nobody
noticing. No part adds a charge: the bucket is inside the object storage the account already pays for.

## Part 1. The bucket's key (owner, before this change merges)

1. Hetzner Console, new project `branchLeft wedding-website gate`. Object Storage, Security, generate
   credentials. Save the secret key in the password manager. Note the project's numeric id.
2. Set the repository variable `WEDDING_WEBSITE_GATE_KEY` in `branchLeft/shared-infra` to
   `PROJECT:ACCESS_KEY` (the numeric id, one colon, the access key id). It is an identifier, not a secret.

The merge then plans one bucket, with its ACL, versioning and policy, and the apply waits for the owner
in `production`. With no variable the plan has no bucket in it: set the variable and re-run the plan job.
The gate's key can read and list. Only the bucket-admin key can write or delete.

## Part 2. The mail domain, mailbox and login (owner, on mx1, after the gated apply)

As root on the mail host, in `/root/mail-provision`, in this order:

    python3 provision_sending_domain.py robertandadele2026.co.uk
    python3 provision_mailboxes.py --domain robertandadele2026.co.uk --only info
    python3 71-provision-wedding-submission-credential.py

The first prints the DNS records, with the DKIM public key the go-live pull request needs. The second
makes `info@`, which keeps mail and forwards a copy to the owner's mailbox. The third records the
site's mail password in `/root/.stalwart-service-credentials` under `wedding-website-smtp`.

Mail sent to the domain from other servers goes on arriving at the old provider until Part 6.

## Part 3. The inputs and the deploy slot (owner, on app1)

Run `seed_host_inputs.py --host app1 --set NAME` once for each name in the role's README
("Inputs"), then add the slot `wedding-website` to `deploy_slot_keys_slots`. The private half of the
slot's key is the secret `HETZNER_APP1_DEPLOY_SSH_KEY` of `branchLeft/wedding-website`.

## Part 4. Turn the role on, deploy, upload

1. A pull request sets `wedding_website_app1_enabled: true` in `ansible/playbooks/app1.yml`, moves the
   stack from `ansible/tools/health/explained.json` to `app1.json`, and registers the service.
2. The wedding repository's deploy job runs. `app1` holds no registry key, so its package is made
   public first. The image holds no page, photo or address.
3. Upload a fresh capture with the bucket-admin key (`npm run static:upload`).

## Part 5. The edge site and the DNS zone

The go-live pull request adds the site to `sites.ts`, the probes and the status page, and the zone to
Hetzner DNS. The zone declares where the site is going, not where it is: nothing resolves through it
until the nameservers change.

Merge it when Part 6 can follow within the hour. The edge can only get the site's certificate once the
name points at it, and it waits longer after each failed try, up to several hours.

## Part 6. The switch (owner, at the registrar)

Change the domain's nameservers to the three Hetzner ones. That moves the website and the mail
together. Some resolvers keep the old answer for up to 48 hours and reach the old site, which is why
it stays up until then. Keep the domain registration at the registrar: only its mail product ends.

Check, from outside: a sign-in link arrives and works, a photo opens, a signed-out visitor sees only
the public pages, and a message to `info@` arrives.

To go back, put the old site's addresses in the zone file (TTL 300). Do not change the nameservers
back: that takes up to 48 hours.
