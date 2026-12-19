# RUNBOOK: the promotion-ledger bucket

Stack `branchleft-hetzner-promotion-ledger` (`hetzner/promotion-ledger/Pulumi.yaml`, program `hetzner/promotionLedger.ts`).
Creates `branchleft-promotion-ledger` in `nbg1`: public for reads, never listable, versioned, never force-destroyed,
with the access policy from `hetzner/promotionLedgerBucket.ts`. Issue: branchLeft/workspace#4788 (part of
branchLeft/workspace#4499). Design: `ghost-platform-docs/31-promotion-ledger-publication.md`.

What it is for. The ring controller on ops1 signs a promotion ledger and writes two objects into the folder
`promotion-ledger/v1/`: `ledger.json` and `ledger.json.sig`. `promote_host` on an app host fetches both over https,
checks the signature with `ssh-keygen -Y verify` against the one key its role placed, and only then acts. The address is
the bucket's path-style address on the Object Storage endpoint, which `promotionLedgerUrl()` in the program's policy
module builds:

    https://nbg1.your-objectstorage.com/branchleft-promotion-ledger/promotion-ledger/v1/ledger.json

GitHub is not in the path. The signature, not the address, is what makes the ledger trusted: if the policy were widened
to let anyone write, the host would still refuse every file the controller's key did not sign. The controller's code
is `ghost-platform/services/ring-controller/` (`ledgerS3Sink.ts`).

Two named keys, each alone in a Hetzner project of its own, because object ownership is by project:

| Key      | Held by                    | May                                                                           |
| -------- | -------------------------- | ----------------------------------------------------------------------------- |
| anyone   | no key at all              | `GetObject` and `GetObjectVersion` under `promotion-ledger/v1/`, never a list |
| writer   | the ring controller (ops1) | `PutObject` under `promotion-ledger/v1/`, nothing else                        |
| operator | the bucket-admin key       | configure and delete                                                          |

## What the gated apply does, and what it cannot

CI applies this stack like the others (`.github/workflows/ci.yml`, `.github/workflows/ci.md`): a merge to `main` that
touches the stack's inputs starts `hetzner-promotion-ledger-plan`, which makes the stack on its first run, sets its
configuration from the secrets of Part 2, and writes the real plan to its job summary. `hetzner-promotion-ledger-apply`
then waits in `production` for the owner, applies, and ends by reading the bucket back from Hetzner. Nobody runs
`pulumi` against this stack by hand, and the stack's passphrase, bucket-admin key and key identifiers reach no
workstation. It runs after the release-records apply, because both applies wait in `production` and one approval
releases every job waiting in an environment for a run.

It cannot do the rest, each for a reason:

- Hetzner has no API for projects or S3 keys, so the writer key is made in the Console (Part 1), and Hetzner shows a
  secret key once. No Pulumi resource can make a key.
- A repository secret, an environment and a protection rule are GitHub settings: the owner's (Part 2).
- The writer's secret key is held by the ring controller on ops1 alone, never by the apply, so the key probes (Part 4)
  cannot run in it.
- The apply is paused in `production` for the owner, and its first run is the owner's by rule: a bucket's settings and
  a stack's first deploy are on the never-list in `AUTHORISATIONS.md`, and the spend gate does not class an object
  storage resource as free, so the reviewer App never answers this stack.

Cost. None added. Hetzner bills Object Storage once per account whatever the number of buckets or projects
(`ghost-platform-docs/21-storage-decision.md`, Decision 1, "Cost"). The ledger is two objects of a few kilobytes, and
the version history grows by two small objects a day at most. The writer's project counts towards the account's limit
of 20 projects, and its key towards the 200 credentials.

## Part 1. Make the writer key (Hetzner Console, owner)

The bucket-admin key already exists (`branchLeft storage`).

1. Console, new project `branchLeft promotion-ledger writer`. Object Storage, Security, generate credentials. Save the
   secret key in Proton Pass as the entry `hetzner object storage / promotion-ledger-writer`, fields `access key id`
   and `secret key`. Note the project's numeric id.

The key lives alone in its project. The program refuses the writer and the operator in one project, or the same key
twice. Good looks like: Console shows one new project holding one Object Storage credential, and the Proton Pass entry
holds both fields.

## Part 2. Give the gated apply its credentials (owner, once, before the PR that adds the jobs merges)

In `branchLeft/shared-infra`, make the environment `promotion-ledger-plan`: deployments from `main` only, no required
reviewer (the plan runs unattended after a merge). The apply uses the existing `production` environment.

    gh api --method PUT repos/branchLeft/shared-infra/environments/promotion-ledger-plan -F 'deployment_branch_policy[protected_branches]=false' -F 'deployment_branch_policy[custom_branch_policies]=true'
    gh api --method POST repos/branchLeft/shared-infra/environments/promotion-ledger-plan/deployment-branch-policies -f name=main -f type=branch

Then five repository secrets. Read each value into the shell and pass it on standard input, so it never sits in a
process list or in history:

| Secret                                            | Value                                                                                                                                      |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `PULUMI_PASSPHRASE_HETZNER_PROMOTION_LEDGER`      | A new high-entropy passphrase, kept per `RUNBOOK-new-stack.md` ("Before you start", item 3, and step 3: password manager first, read back) |
| `PROMOTION_LEDGER_BUCKET_ADMIN_ACCESS_KEY_ID`     | Entry `hetzner object storage / branchleft-storage / bucket-admin`, field `access key id`                                                  |
| `PROMOTION_LEDGER_BUCKET_ADMIN_SECRET_ACCESS_KEY` | The same entry, field `secret key`                                                                                                         |
| `PROMOTION_LEDGER_ADMIN_KEY`                      | `PROJECT:ACCESS_KEY` of the bucket-admin key: the project's numeric id, one colon, the access key id                                       |
| `PROMOTION_LEDGER_WRITER_KEY`                     | `PROJECT:ACCESS_KEY` of the writer key from Part 1                                                                                         |

    read -rs V; printf '%s' "$V" | gh secret set PROMOTION_LEDGER_WRITER_KEY --repo branchLeft/shared-infra; unset V

(one such line per secret, with its own name). The two `PROJECT:ACCESS_KEY` values are identifiers, not secrets; they
are secrets here only because they name every principal the policy admits and stay out of the repository.

Only `hetzner-promotion-ledger-plan` and `hetzner-promotion-ledger-apply` may name these secrets, and
`scripts/test_ci_apply_environments.py` fails any other job that does. Merging the PR that adds the jobs before these
exist makes the plan job fail at "Verify the deploy secrets are present", which changes nothing; after they exist,
re-run that failed job. Good looks like: `gh secret list --repo branchLeft/shared-infra` shows the five names, and the
environment `promotion-ledger-plan` lists one branch policy, `main`.

## Part 3. The apply (the gated apply; the owner reads and approves)

On the first merge after Part 2, the plan job makes the stack (empty), previews, and writes the plan to its summary. The
owner reads it before approving the apply in `production`. It must show one bucket, one ACL, one versioning, one
lifecycle and one policy resource, and no delete or replace. The delete guard (`scripts/assert-no-hetzner-deletes.py`)
refuses a delete or replace of the bucket or its versioning, and `forceDestroy` is false, so a bucket that holds a
ledger is never removed by an apply.

The apply's last step, `Read the bucket back from Hetzner and compare it with the program`, refreshes every resource
from the live bucket and fails on any difference from the program. Hetzner can store something other than what was
sent, so a red there is the signal to stop: do not re-apply over it. Record it on branchLeft/workspace#4788 and fix the
program through a pull request, not by hand in the Console.

## Part 4. Probe the keys (owner, after the first apply and after Part 5; kept by hand)

Kept by hand because it needs the writer's secret key, which the apply never holds. The writer probes run with that
key's credentials in the environment (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_DEFAULT_REGION=nbg1`,
`--endpoint-url https://nbg1.your-objectstorage.com`), against a throwaway object
`promotion-ledger/v1/probe-<today>.json` that holds the text `probe`. The anonymous probes use no credentials. Record the
results on branchLeft/workspace#4788.

| Key (credentials in the environment) | Command                                                                           | Must                      |
| ------------------------------------ | --------------------------------------------------------------------------------- | ------------------------- |
| writer                               | `s3api put-object` of the throwaway object                                        | succeed                   |
| writer                               | `s3api put-object` of `elsewhere/probe.json`                                      | be refused (AccessDenied) |
| writer                               | `s3api get-object` of the throwaway                                               | succeed (public folder)   |
| writer                               | `s3api list-objects-v2`, `delete-object` of the throwaway                         | each be refused           |
| none (no credentials)                | `curl -sS -o /dev/null -w '%{http_code}'` of the throwaway object's https address | print 200                 |
| none (no credentials)                | `--no-sign-request s3api list-objects-v2`                                         | be refused                |
| none (no credentials)                | `--no-sign-request s3api put-object` of `promotion-ledger/v1/probe-anon.json`     | be refused                |

Remove the throwaway object last, with the bucket-admin key (`s3api delete-object --version-id` for each version;
versioning keeps a delete marker otherwise).

## Part 5. Where the writer key goes (owner, on ops1)

The controller holds the writer key as a file it reads at the start of a tick, the way the hold sink holds its App key:
the role never creates, reads or copies it (`ansible/roles/ring_controller_host/README.md`, "The ledger's host side").
The file has two lines, the access key id and then the secret key, is owned by `ring-controller` and is mode 0400. Read
each value into the shell, so neither sits in history or a process list, then write the file as root:

    read -rs ID; read -rs SECRET
    printf '%s\n%s\n' "$ID" "$SECRET" | sudo install -o ring-controller -g ring-controller -m 0400 /dev/stdin /etc/branchleft/ring-controller/ledger-writer.key
    unset ID SECRET

(`ID` and `SECRET` are the `access key id` and `secret key` of the Proton Pass entry
`hetzner object storage / promotion-ledger-writer`.) Good looks like: `sudo ls -l /etc/branchleft/ring-controller/ledger-writer.key`
shows `-r-------- 1 ring-controller ring-controller`, and `sudo wc -l` of it prints `2`.

Then set the endpoint in `ansible/owner_vars/ops1.yml`:

    ring_controller_host_ledger_endpoint: 'https://nbg1.your-objectstorage.com'

Merging that and the next gated apply of ops1 writes `RING_CONTROLLER_LEDGER_S3_ENDPOINT` into the controller's
environment file. With the endpoint set and the key file missing, loose or malformed, the controller's tick refuses and
runs nothing, naming the refusal. The controller does not publish until the code that decides what the ledger says
(adapter 4, branchLeft/workspace#4285) is wired into a tick.

## Part 6. Turn on the app host (owner, once)

In `ansible/owner_vars/app1.yml`, set `promote_host_ledger_url` to the address at the top of this runbook, and
`promote_host_signer_key` to the `ssh-ed25519` line derived from the public half the `ring_controller_host` role printed
on ops1 (`ghost-platform/services/ring-controller`, `sshPublicKeyLine`). This is what turns the app host's timer on
(branchLeft/workspace#3132).

## What this does not do

- It does not decide what the ledger says. That is adapter 4 (branchLeft/workspace#4285).
- It does not make the key or place it: Hetzner has no API for projects or keys, and the secret key is shown once.
- The bucket holds no ledger until the controller first publishes. An anonymous GET of the address before then is
  refused or not found (the bucket is not listable, and an object store may answer a missing object with the same
  refusal as a forbidden one). The host treats either as no ledger and changes nothing.
